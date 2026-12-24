//! Raw declarations from `<Hypervisor/Hypervisor.h>` (macOS SDK 26.5).
//!
//! Only the calls this project uses are declared. Values are copied from
//! `hv_error.h`, `hv_types.h` and `hv_vcpu_types.h`.

use core::ffi::c_void;

/// `hv_simd_fp_uchar16_t`, a 16-byte vector, as memory: same size and
/// alignment.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SimdFp(pub(crate) [u8; 16]);

/// `hv_return_t` (a `mach_error_t`).
pub(crate) type HvReturn = i32;

pub(crate) const HV_SUCCESS: HvReturn = 0;

/// `hv_vcpu_exit_exception_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct HvVcpuExitException {
    pub(crate) syndrome: u64,
    pub(crate) virtual_address: u64,
    pub(crate) physical_address: u64,
}

/// `hv_vcpu_exit_t`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct HvVcpuExit {
    pub(crate) reason: u32,
    pub(crate) exception: HvVcpuExitException,
}

pub(crate) const HV_EXIT_REASON_CANCELED: u32 = 0;
pub(crate) const HV_EXIT_REASON_EXCEPTION: u32 = 1;
pub(crate) const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    pub(crate) fn hv_vm_get_max_vcpu_count(max_vcpu_count: *mut u32) -> HvReturn;
    pub(crate) fn hv_vm_create(config: *mut c_void) -> HvReturn;
    pub(crate) fn hv_vm_destroy() -> HvReturn;
    pub(crate) fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> HvReturn;
    pub(crate) fn hv_vm_unmap(ipa: u64, size: usize) -> HvReturn;
    pub(crate) fn hv_vm_config_get_default_ipa_size(ipa_bit_length: *mut u32) -> HvReturn;

    pub(crate) fn hv_vcpu_create(
        vcpu: *mut u64,
        exit: *mut *const HvVcpuExit,
        config: *mut c_void,
    ) -> HvReturn;
    pub(crate) fn hv_vcpu_destroy(vcpu: u64) -> HvReturn;
    pub(crate) fn hv_vcpu_run(vcpu: u64) -> HvReturn;
    pub(crate) fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *mut u64) -> HvReturn;
    pub(crate) fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) -> HvReturn;
    pub(crate) fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u16, value: *mut u64) -> HvReturn;
    pub(crate) fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u16, value: u64) -> HvReturn;
    pub(crate) fn hv_vcpu_set_vtimer_offset(vcpu: u64, offset: u64) -> HvReturn;
    pub(crate) fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut SimdFp) -> HvReturn;
    pub(crate) fn hv_vcpus_exit(vcpus: *const u64, vcpu_count: u32) -> HvReturn;
}

// `hv_vcpu_set_simd_fp_reg` takes its value as a vector, passed in `v0`
// (AAPCS64), which stable Rust cannot pass through FFI. This shim takes a
// pointer to the 16 bytes instead, loads them into `q0` and tail-calls the
// framework with `x0` (vCPU) and `w1` (register) untouched.
core::arch::global_asm!(
    ".p2align 2",
    ".globl _budwood_hv_vcpu_set_simd_fp_reg",
    "_budwood_hv_vcpu_set_simd_fp_reg:",
    "ldr q0, [x2]",
    "b _hv_vcpu_set_simd_fp_reg",
);

unsafe extern "C" {
    /// `hv_vcpu_set_simd_fp_reg(vcpu, reg, *value)`.
    pub(crate) fn budwood_hv_vcpu_set_simd_fp_reg(
        vcpu: u64,
        reg: u32,
        value: *const SimdFp,
    ) -> HvReturn;
}
