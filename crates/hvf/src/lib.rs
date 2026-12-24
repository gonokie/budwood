//! Minimal safe bindings to Apple's Hypervisor.framework on Apple Silicon.
//!
//! The framework allows one VM per process. [`Vm`] owns it, and each [`Vcpu`]
//! borrows the [`Vm`], so vCPUs are always destroyed before the VM. A vCPU may
//! only be used from the thread that created it, so [`Vcpu`] is neither `Send`
//! nor `Sync`; other threads stop it through its [`VcpuHandle`].
//!
//! The calling binary must be signed with the `com.apple.security.hypervisor`
//! entitlement, otherwise [`Vm::new`] fails with [`HvError::Denied`].

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
compile_error!("the hvf crate only supports macOS on Apple Silicon");

mod ffi;

use core::ffi::c_void;
use core::fmt;
use core::marker::PhantomData;
use core::ptr::{self, NonNull};

/// An error code returned by Hypervisor.framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvError {
    /// `HV_ERROR`: unspecified failure.
    Error,
    /// `HV_BUSY`: the resource is in use (for example, a VM already exists).
    Busy,
    /// `HV_BAD_ARGUMENT`: an argument was invalid.
    BadArgument,
    /// `HV_NO_RESOURCES`: the system ran out of a resource.
    NoResources,
    /// `HV_NO_DEVICE`: no hypervisor is available.
    NoDevice,
    /// `HV_DENIED`: the process lacks the hypervisor entitlement.
    Denied,
    /// `HV_UNSUPPORTED`: the operation is not supported on this system.
    Unsupported,
    /// Any code not listed above.
    Unknown(u32),
}

impl HvError {
    fn from_code(code: ffi::HvReturn) -> Self {
        // `hv_return_t` values are defined as unsigned hex constants.
        match code.cast_unsigned() {
            0xfae9_4001 => Self::Error,
            0xfae9_4002 => Self::Busy,
            0xfae9_4003 => Self::BadArgument,
            0xfae9_4005 => Self::NoResources,
            0xfae9_4006 => Self::NoDevice,
            0xfae9_4007 => Self::Denied,
            0xfae9_400f => Self::Unsupported,
            other => Self::Unknown(other),
        }
    }
}

/// A failed Hypervisor.framework call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// The framework function that failed.
    pub call: &'static str,
    /// The code it returned.
    pub code: HvError,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} failed: {:?}", self.call, self.code)?;
        if self.code == HvError::Denied {
            write!(
                f,
                " (is the binary signed with com.apple.security.hypervisor?)"
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, Error>;

fn check(call: &'static str, code: ffi::HvReturn) -> Result<()> {
    if code == ffi::HV_SUCCESS {
        Ok(())
    } else {
        Err(Error {
            call,
            code: HvError::from_code(code),
        })
    }
}

/// Stage-2 access permissions for a guest physical mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemFlags(u64);

impl MemFlags {
    /// `HV_MEMORY_READ`.
    pub const READ: Self = Self(1 << 0);
    /// `HV_MEMORY_WRITE`.
    pub const WRITE: Self = Self(1 << 1);
    /// `HV_MEMORY_EXEC`.
    pub const EXEC: Self = Self(1 << 2);
}

impl core::ops::BitOr for MemFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// The process-wide virtual machine.
#[derive(Debug)]
pub struct Vm {
    _private: (),
}

impl Vm {
    /// Creates the VM with the default configuration.
    pub fn new() -> Result<Self> {
        // SAFETY: a null config selects the framework defaults.
        check("hv_vm_create", unsafe {
            ffi::hv_vm_create(ptr::null_mut())
        })?;
        Ok(Self { _private: () })
    }

    /// The maximum number of vCPUs one VM may hold at once.
    pub fn max_vcpu_count() -> Result<u32> {
        let mut count = 0;
        // SAFETY: `count` is a valid out-pointer for the duration of the call.
        check("hv_vm_get_max_vcpu_count", unsafe {
            ffi::hv_vm_get_max_vcpu_count(&mut count)
        })?;
        Ok(count)
    }

    /// The number of guest physical address bits available with the default
    /// configuration (36 on current Apple Silicon, a 64 GiB space).
    pub fn default_ipa_bits() -> Result<u32> {
        let mut bits = 0;
        // SAFETY: `bits` is a valid out-pointer for the duration of the call.
        check("hv_vm_config_get_default_ipa_size", unsafe {
            ffi::hv_vm_config_get_default_ipa_size(&mut bits)
        })?;
        Ok(bits)
    }

    /// Maps `size` bytes of host memory at `host` to guest physical address
    /// `ipa`.
    ///
    /// # Safety
    ///
    /// `host..host + size` must be a live host allocation that stays mapped
    /// until it is unmapped with [`Vm::unmap`] or the VM is dropped. The guest
    /// can read and write it at any time while a vCPU runs. `host`, `ipa` and
    /// `size` must be aligned to the host page size (16 KiB).
    pub unsafe fn map(
        &self,
        host: NonNull<u8>,
        ipa: u64,
        size: usize,
        flags: MemFlags,
    ) -> Result<()> {
        // SAFETY: the caller's guarantees are the handle's.
        unsafe { self.stage2().map(host, ipa, size, flags) }
    }

    /// A handle that changes the VM's guest physical mappings, for code
    /// that cannot borrow the VM.
    pub fn stage2(&self) -> Stage2 {
        Stage2 { _private: () }
    }

    /// Makes each of `vcpus` stop running guest code: [`Vcpu::run`] returns
    /// [`VcpuExit::Canceled`] now if the vCPU is running, or at once the
    /// next time it is run otherwise. Callable from any thread.
    ///
    /// The vCPUs must still exist: a handle outlives its vCPU.
    pub fn exit_vcpus(&self, vcpus: &[VcpuHandle]) -> Result<()> {
        let count = u32::try_from(vcpus.len()).map_err(|_| Error {
            call: "hv_vcpus_exit",
            code: HvError::BadArgument,
        })?;
        // SAFETY: `VcpuHandle` is a transparent `hv_vcpu_t`, so the slice is
        // a valid array of `count` IDs for the duration of the call.
        check("hv_vcpus_exit", unsafe {
            ffi::hv_vcpus_exit(vcpus.as_ptr().cast(), count)
        })
    }

    /// Removes the guest physical mapping at `ipa..ipa + size`.
    pub fn unmap(&self, ipa: u64, size: usize) -> Result<()> {
        self.stage2().unmap(ipa, size)
    }
}

/// Changes the guest physical mappings of the VM it came from
/// ([`Vm::stage2`]). Its calls fail once that VM is destroyed, so it must
/// not outlive the VM if another may be created after it.
#[derive(Debug, Clone, Copy)]
pub struct Stage2 {
    _private: (),
}

impl Stage2 {
    /// [`Vm::map`].
    ///
    /// # Safety
    ///
    /// As for [`Vm::map`].
    pub unsafe fn map(
        &self,
        host: NonNull<u8>,
        ipa: u64,
        size: usize,
        flags: MemFlags,
    ) -> Result<()> {
        // SAFETY: the caller guarantees the host range is valid for the
        // lifetime of the mapping.
        check("hv_vm_map", unsafe {
            ffi::hv_vm_map(host.as_ptr().cast::<c_void>(), ipa, size, flags.0)
        })
    }

    /// [`Vm::unmap`].
    pub fn unmap(&self, ipa: u64, size: usize) -> Result<()> {
        // SAFETY: unmapping only removes guest access; it cannot invalidate
        // host memory.
        check("hv_vm_unmap", unsafe { ffi::hv_vm_unmap(ipa, size) })
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: every `Vcpu` borrows this `Vm`, so none are alive here.
        let code = unsafe { ffi::hv_vm_destroy() };
        debug_assert_eq!(code, ffi::HV_SUCCESS, "hv_vm_destroy failed");
    }
}

/// A general-purpose or special register (`hv_reg_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reg(u32);

impl Reg {
    /// The program counter.
    pub const PC: Self = Self(31);
    /// The floating-point control register.
    pub const FPCR: Self = Self(32);
    /// The floating-point status register.
    pub const FPSR: Self = Self(33);
    /// The current program status register.
    pub const CPSR: Self = Self(34);

    /// General-purpose register `Xn`.
    ///
    /// # Panics
    ///
    /// Panics if `n > 30`.
    pub const fn x(n: u8) -> Self {
        assert!(n <= 30, "AArch64 has general-purpose registers X0-X30");
        Self(n as u32)
    }
}

/// A system register (`hv_sys_reg_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysReg(u16);

#[allow(missing_docs)] // The names are the architectural register names.
impl SysReg {
    pub const SCTLR_EL1: Self = Self(0xc080);
    pub const CPACR_EL1: Self = Self(0xc082);
    pub const TTBR0_EL1: Self = Self(0xc100);
    pub const TTBR1_EL1: Self = Self(0xc101);
    pub const TCR_EL1: Self = Self(0xc102);
    pub const SPSR_EL1: Self = Self(0xc200);
    pub const ELR_EL1: Self = Self(0xc201);
    pub const SP_EL0: Self = Self(0xc208);
    pub const ESR_EL1: Self = Self(0xc290);
    pub const FAR_EL1: Self = Self(0xc300);
    pub const MAIR_EL1: Self = Self(0xc510);
    pub const VBAR_EL1: Self = Self(0xc600);
    pub const TPIDR_EL1: Self = Self(0xc684);
    pub const CNTKCTL_EL1: Self = Self(0xc708);
    pub const TPIDR_EL0: Self = Self(0xde82);
    pub const SP_EL1: Self = Self(0xe208);
}

/// Why [`Vcpu::run`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuExit {
    /// Another thread requested the exit.
    Canceled,
    /// The guest took a synchronous exception to EL2.
    Exception {
        /// The syndrome (`ESR_EL2`).
        syndrome: u64,
        /// The faulting virtual address, when the syndrome provides one.
        virtual_address: u64,
        /// The faulting guest physical address, when the syndrome provides one.
        physical_address: u64,
    },
    /// The guest's virtual timer fired.
    VtimerActivated,
    /// An exit reason this crate does not know.
    Unknown(u32),
}

/// A vCPU's ID, usable from any thread to stop it with [`Vm::exit_vcpus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct VcpuHandle(u64);

/// Number of SIMD and floating-point registers (`V0`-`V31`).
pub const SIMD_FP_REGS: u8 = 32;

/// A virtual CPU, usable only on the thread that created it.
#[derive(Debug)]
pub struct Vcpu<'vm> {
    id: u64,
    exit: NonNull<ffi::HvVcpuExit>,
    _vm: PhantomData<&'vm Vm>,
    /// Makes the type `!Send` and `!Sync`.
    _thread_bound: PhantomData<*const ()>,
}

impl<'vm> Vcpu<'vm> {
    /// Creates a vCPU on the calling thread.
    pub fn new(_vm: &'vm Vm) -> Result<Self> {
        let mut id = 0;
        let mut exit: *const ffi::HvVcpuExit = ptr::null();
        // SAFETY: both out-pointers are valid; a null config selects defaults.
        check("hv_vcpu_create", unsafe {
            ffi::hv_vcpu_create(&mut id, &mut exit, ptr::null_mut())
        })?;
        let exit = NonNull::new(exit.cast_mut()).ok_or(Error {
            call: "hv_vcpu_create",
            code: HvError::Error,
        })?;
        let vcpu = Self {
            id,
            exit,
            _vm: PhantomData,
            _thread_bound: PhantomData,
        };
        // The guest's virtual counter is the host's `mach_absolute_time`.
        // SAFETY: `id` is this thread's vCPU.
        check("hv_vcpu_set_vtimer_offset", unsafe {
            ffi::hv_vcpu_set_vtimer_offset(id, 0)
        })?;
        Ok(vcpu)
    }

    /// A handle for stopping this vCPU from another thread.
    pub fn handle(&self) -> VcpuHandle {
        VcpuHandle(self.id)
    }

    /// Runs the guest until it exits to the host.
    pub fn run(&mut self) -> Result<VcpuExit> {
        // SAFETY: `self` is used on its creating thread (the type is !Send).
        check("hv_vcpu_run", unsafe { ffi::hv_vcpu_run(self.id) })?;
        // SAFETY: the framework owns the exit record for the vCPU's lifetime
        // and fills it before `hv_vcpu_run` returns.
        let exit = unsafe { self.exit.read() };
        Ok(match exit.reason {
            ffi::HV_EXIT_REASON_CANCELED => VcpuExit::Canceled,
            ffi::HV_EXIT_REASON_EXCEPTION => VcpuExit::Exception {
                syndrome: exit.exception.syndrome,
                virtual_address: exit.exception.virtual_address,
                physical_address: exit.exception.physical_address,
            },
            ffi::HV_EXIT_REASON_VTIMER_ACTIVATED => VcpuExit::VtimerActivated,
            other => VcpuExit::Unknown(other),
        })
    }

    /// Reads a general-purpose or special register.
    pub fn reg(&self, reg: Reg) -> Result<u64> {
        let mut value = 0;
        // SAFETY: `value` is a valid out-pointer; called on the owning thread.
        check("hv_vcpu_get_reg", unsafe {
            ffi::hv_vcpu_get_reg(self.id, reg.0, &mut value)
        })?;
        Ok(value)
    }

    /// Writes a general-purpose or special register.
    pub fn set_reg(&mut self, reg: Reg, value: u64) -> Result<()> {
        // SAFETY: called on the owning thread.
        check("hv_vcpu_set_reg", unsafe {
            ffi::hv_vcpu_set_reg(self.id, reg.0, value)
        })
    }

    /// Reads a system register.
    pub fn sys_reg(&self, reg: SysReg) -> Result<u64> {
        let mut value = 0;
        // SAFETY: `value` is a valid out-pointer; called on the owning thread.
        check("hv_vcpu_get_sys_reg", unsafe {
            ffi::hv_vcpu_get_sys_reg(self.id, reg.0, &mut value)
        })?;
        Ok(value)
    }

    /// Reads SIMD and floating-point register `Vn`.
    ///
    /// # Panics
    ///
    /// Panics if `n` is not below [`SIMD_FP_REGS`].
    pub fn simd_fp_reg(&self, n: u8) -> Result<u128> {
        assert!(n < SIMD_FP_REGS, "AArch64 has V0-V31");
        let mut value = ffi::SimdFp::default();
        // SAFETY: `value` is a valid out-pointer with the vector's size and
        // alignment; called on the owning thread.
        check("hv_vcpu_get_simd_fp_reg", unsafe {
            ffi::hv_vcpu_get_simd_fp_reg(self.id, n.into(), &mut value)
        })?;
        Ok(u128::from_le_bytes(value.0))
    }

    /// Writes SIMD and floating-point register `Vn`.
    ///
    /// # Panics
    ///
    /// Panics if `n` is not below [`SIMD_FP_REGS`].
    pub fn set_simd_fp_reg(&mut self, n: u8, value: u128) -> Result<()> {
        assert!(n < SIMD_FP_REGS, "AArch64 has V0-V31");
        let value = ffi::SimdFp(value.to_le_bytes());
        // SAFETY: `value` is valid for the duration of the call; called on
        // the owning thread.
        check("hv_vcpu_set_simd_fp_reg", unsafe {
            ffi::budwood_hv_vcpu_set_simd_fp_reg(self.id, n.into(), &value)
        })
    }

    /// Writes a system register.
    pub fn set_sys_reg(&mut self, reg: SysReg, value: u64) -> Result<()> {
        // SAFETY: called on the owning thread.
        check("hv_vcpu_set_sys_reg", unsafe {
            ffi::hv_vcpu_set_sys_reg(self.id, reg.0, value)
        })
    }
}

impl Drop for Vcpu<'_> {
    fn drop(&mut self) {
        // SAFETY: the vCPU is destroyed on its creating thread (the type is
        // !Send) and is not used afterwards.
        let code = unsafe { ffi::hv_vcpu_destroy(self.id) };
        debug_assert_eq!(code, ffi::HV_SUCCESS, "hv_vcpu_destroy failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_decode() {
        assert_eq!(
            HvError::from_code(0xfae9_4002_u32.cast_signed()),
            HvError::Busy
        );
        assert_eq!(
            HvError::from_code(0xfae9_4007_u32.cast_signed()),
            HvError::Denied
        );
        assert_eq!(HvError::from_code(0x1234), HvError::Unknown(0x1234));
    }

    #[test]
    fn denied_error_mentions_entitlement() {
        let message = Error {
            call: "hv_vm_create",
            code: HvError::Denied,
        }
        .to_string();
        assert!(
            message.contains("com.apple.security.hypervisor"),
            "{message}"
        );
    }

    #[test]
    fn handles_are_plain_vcpu_ids() {
        // `exit_vcpus` passes a slice of handles as an array of IDs.
        assert_eq!(size_of::<VcpuHandle>(), size_of::<u64>());
        assert_eq!(align_of::<VcpuHandle>(), align_of::<u64>());
    }

    #[test]
    #[should_panic(expected = "X0-X30")]
    fn register_index_is_bounded() {
        let _ = Reg::x(31);
    }
}
