//! End-to-end checks of the bindings against the real hypervisor.
//!
//! Hypervisor.framework allows one VM per process, so everything runs inside a
//! single test function. The binary must carry the hypervisor entitlement;
//! cargo's runner (`scripts/codesign-run.sh`) signs it.

use core::ptr::NonNull;

use hvf::{HvError, MemFlags, Reg, SysReg, Vcpu, VcpuExit, Vm};

const HOST_PAGE: usize = 16 * 1024;
const CODE_IPA: u64 = 0x1_0000;

/// `movz x0, #42`
const MOVZ_X0_42: u32 = 0xd280_0540;
/// `hvc #7`
const HVC_7: u32 = 0xd400_00e2;
/// EL1h with D, A, I and F masked.
const CPSR_EL1H_MASKED: u64 = 0x3c5;
/// ESR exception class for HVC from AArch64.
const EC_HVC64: u64 = 0x16;

struct HostPage(NonNull<u8>);

impl HostPage {
    fn new() -> Self {
        // SAFETY: anonymous private mapping with no address hint.
        let ptr = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                HOST_PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED, "mmap failed");
        Self(NonNull::new(ptr.cast()).expect("mmap returned null"))
    }

    fn write_code(&mut self, words: &[u32]) {
        assert!(words.len() * 4 <= HOST_PAGE);
        for (i, word) in words.iter().enumerate() {
            // SAFETY: `i` words are within the page (asserted above).
            let slot = unsafe { self.0.as_ptr().cast::<u32>().add(i) };
            // SAFETY: `slot` is in bounds, 4-byte aligned and not aliased.
            unsafe { slot.write(*word) };
        }
    }
}

impl Drop for HostPage {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping created in `new`.
        unsafe { libc::munmap(self.0.as_ptr().cast(), HOST_PAGE) };
    }
}

#[test]
fn vm_lifecycle_and_guest_execution() {
    assert!(Vm::default_ipa_bits().expect("query IPA size") >= 36);
    assert!(Vm::max_vcpu_count().expect("query max vCPU count") >= 1);

    let mut page = HostPage::new();
    page.write_code(&[MOVZ_X0_42, HVC_7]);

    let vm = Vm::new().expect("create VM");
    assert_eq!(
        Vm::new().expect_err("a second VM must be refused").code,
        HvError::Busy,
        "Hypervisor.framework allows one VM per process"
    );

    // SAFETY: `page` outlives `vm` (declared earlier, dropped later) and is
    // aligned to the 16 KiB host page.
    unsafe {
        vm.map(
            page.0,
            CODE_IPA,
            HOST_PAGE,
            MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC,
        )
    }
    .expect("map guest page");

    let mut vcpu = Vcpu::new(&vm).expect("create vCPU");
    vcpu.set_reg(Reg::PC, CODE_IPA).unwrap();
    vcpu.set_reg(Reg::CPSR, CPSR_EL1H_MASKED).unwrap();

    vcpu.set_sys_reg(SysReg::TPIDR_EL0, 0xfeed_f00d).unwrap();
    assert_eq!(vcpu.sys_reg(SysReg::TPIDR_EL0).unwrap(), 0xfeed_f00d);

    match vcpu.run().expect("run vCPU") {
        VcpuExit::Exception { syndrome, .. } => {
            assert_eq!(syndrome >> 26 & 0x3f, EC_HVC64, "syndrome {syndrome:#x}");
            assert_eq!(syndrome & 0xffff, 7, "HVC immediate");
        }
        other => panic!("unexpected exit {other:?}"),
    }
    assert_eq!(vcpu.reg(Reg::x(0)).unwrap(), 42);
    // The runtime relies on the guest resuming after the HVC instruction.
    assert_eq!(vcpu.reg(Reg::PC).unwrap(), CODE_IPA + 8);

    drop(vcpu);
    vm.unmap(CODE_IPA, HOST_PAGE).expect("unmap guest page");
}
