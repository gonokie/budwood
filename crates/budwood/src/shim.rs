//! The EL1 shim: the only code that runs in the guest besides the program.
//!
//! It never touches general-purpose registers. Every exception vector is
//! `hvc #<vector index>; eret`: the host handles the exception while the vCPU
//! is stopped, reading and writing guest registers directly, and the `eret`
//! returns to the program (`ELR_EL1` already points past an `svc`, or at a
//! faulting instruction to retry). This keeps the guest side minimal and the
//! exit path as short as Hypervisor.framework allows.
//!
//! Two entry points exist besides the vectors:
//!
//! - **boot**: the vCPU starts here at EL1 with the MMU off. Hypervisor.framework
//!   only honours `SCTLR_EL1.M` when the guest sets it, so the host passes the
//!   final `SCTLR_EL1` in `x0` and the shim installs it, clears `x0`, and enters
//!   the program at EL0.
//! - **flush**: when the host has removed or weakened a translation, or made
//!   new code executable, it resumes the vCPU here instead of at the vector's
//!   `eret`, so stale TLB and I-cache entries are invalidated first.
//!
//! The shim page is identity mapped (virtual address == guest physical
//! address), so the instruction after the boot code's `msr sctlr_el1` fetches
//! correctly once translation is on.

use lx::arch::insn;
use lx::layout::{PAGE_SIZE, to_usize};

/// Offset of the boot code in the shim page.
pub const BOOT_OFFSET: u64 = 0x000;
/// Offset of the flush routine.
pub const FLUSH_OFFSET: u64 = 0x100;
/// Offset of the vector table (`VBAR_EL1` requires 2 KiB alignment).
pub const VECTORS_OFFSET: u64 = 0x800;
/// Bytes per vector table entry.
const VECTOR_STRIDE: u64 = 0x80;
/// Number of vector table entries.
const VECTOR_COUNT: u16 = 16;

/// Vector index of "synchronous exception from a lower EL in AArch64 state",
/// the entry for system calls and user faults. Other indices are interrupts,
/// `SError`s, or exceptions taken in the shim itself, none of which should
/// happen.
pub const VECTOR_LOWER_EL_SYNC: u16 = 8;
/// HVC immediate emitted by `BOOT` once the MMU is enabled and `x0` is zero,
/// right before its `eret`. The host waits for this exit before exposing the
/// vCPU to cross-thread kicks so a signal cannot overwrite `x0` while it
/// still holds `SCTLR_EL1`.
pub const VECTOR_BOOT_DONE: u16 = VECTOR_COUNT;
/// Offset of an `eret` that returns to the program: the one after the
/// system call vector's `hvc`. The host resumes a vCPU it stopped in the
/// program here, after moving the program's pc and pstate to `ELR_EL1` and
/// `SPSR_EL1`.
pub const RETURN_OFFSET: u64 = VECTORS_OFFSET + VECTOR_LOWER_EL_SYNC as u64 * VECTOR_STRIDE + 4;

const BOOT: [u32; 7] = [
    insn::IC_IALLU, // discard instructions cached before the program was loaded
    insn::DSB_ISH,
    insn::MSR_SCTLR_EL1_X0, // MMU and caches on
    insn::ISB,
    insn::MOV_X0_ZERO, // Linux starts programs with zeroed registers
    insn::hvc(VECTOR_BOOT_DONE),
    insn::ERET, // to ELR_EL1 (entry point) at EL0
];

const FLUSH: [u32; 6] = [
    insn::DSB_ISH,
    insn::TLBI_VMALLE1IS,
    insn::IC_IALLUIS,
    insn::DSB_ISH,
    insn::ISB,
    insn::ERET,
];

fn place(page: &mut [u8], offset: u64, code: &[u32]) {
    for (i, word) in code.iter().enumerate() {
        let at = to_usize(offset) + i * 4;
        page[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
}

/// Assembles the shim into one 4 KiB page.
pub fn assemble() -> Vec<u8> {
    let mut page = vec![0u8; to_usize(PAGE_SIZE)];
    place(&mut page, BOOT_OFFSET, &BOOT);
    place(&mut page, FLUSH_OFFSET, &FLUSH);
    for index in 0..VECTOR_COUNT {
        let entry = VECTORS_OFFSET + u64::from(index) * VECTOR_STRIDE;
        place(&mut page, entry, &[insn::hvc(index), insn::ERET]);
    }
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(page: &[u8], offset: u64) -> u32 {
        let at = to_usize(offset);
        u32::from_le_bytes(page[at..at + 4].try_into().unwrap())
    }

    #[test]
    fn routines_do_not_overlap() {
        assert!(BOOT_OFFSET + 4 * BOOT.len() as u64 <= FLUSH_OFFSET);
        assert!(FLUSH_OFFSET + 4 * FLUSH.len() as u64 <= VECTORS_OFFSET);
        assert_eq!(VECTORS_OFFSET % 0x800, 0, "VBAR_EL1 alignment");
        assert!(VECTORS_OFFSET + u64::from(VECTOR_COUNT) * VECTOR_STRIDE <= PAGE_SIZE);
    }

    #[test]
    fn every_vector_reports_its_index() {
        let page = assemble();
        for index in 0..VECTOR_COUNT {
            let entry = VECTORS_OFFSET + u64::from(index) * VECTOR_STRIDE;
            assert_eq!(word(&page, entry), insn::hvc(index));
            assert_eq!(word(&page, entry + 4), insn::ERET);
        }
        assert_eq!(
            VECTORS_OFFSET + u64::from(VECTOR_LOWER_EL_SYNC) * VECTOR_STRIDE,
            VECTORS_OFFSET + 0x400
        );
    }

    #[test]
    fn entry_points_end_in_eret() {
        let page = assemble();
        assert_eq!(
            word(&page, BOOT_OFFSET + 4 * (BOOT.len() as u64 - 1)),
            insn::ERET
        );
        assert_eq!(
            word(&page, FLUSH_OFFSET + 4 * (FLUSH.len() as u64 - 1)),
            insn::ERET
        );
        assert_eq!(word(&page, BOOT_OFFSET + 8), insn::MSR_SCTLR_EL1_X0);
        assert_eq!(word(&page, RETURN_OFFSET), insn::ERET);
    }
}
