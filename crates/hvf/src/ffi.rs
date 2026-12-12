//! Raw declarations from `<Hypervisor/Hypervisor.h>` (macOS SDK 26.5).
//!
//! Only the calls this project uses are declared. Values are copied from
//! `hv_error.h`, `hv_types.h` and `hv_vcpu_types.h`.

use core::ffi::c_void;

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
}
