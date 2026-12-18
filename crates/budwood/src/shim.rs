//! The EL1 shim: the only code that runs in the guest besides the program.
//!
//! It preserves every general-purpose register across exceptions (the flush
//! routines temporarily borrow `x0` to read the active ASID from `TTBR0_EL1`
//! and park the guest's `x0` in EL1-only `TPIDR_EL1`). Every exception vector
//! is `hvc #<vector index>; eret`: the host handles the exception while the
//! vCPU is stopped, reading and writing guest registers directly, and the
//! `eret` returns to the program (`ELR_EL1` already points past an `svc`, or
//! at a faulting instruction to retry). This keeps the guest side minimal and
//! the exit path as short as Hypervisor.framework allows.
//!
//! Three entry points exist besides the vectors:
//!
//! - **boot**: the vCPU starts here at EL1 with the MMU off. Hypervisor.framework
//!   only honours `SCTLR_EL1.M` when the guest sets it, so the host passes the
//!   final `SCTLR_EL1` in `x0` and the shim installs it, clears `x0`, and enters
//!   the program at EL0.
//! - **flush_tlb**: when the host has removed or weakened a translation, it
//!   resumes the vCPU here instead of at the vector's `eret`, invalidating
//!   only non-global TLB entries for the active ASID (`TLBI ASIDE1IS`) without
//!   touching the instruction cache or other address spaces' TLB entries.
//! - **flush_icache**: when the host has mapped or made new code executable,
//!   it resumes here to invalidate both the active ASID's TLB entries and the
//!   instruction cache (`IC IALLUIS`).
//!
//! The shim page is identity mapped (virtual address == guest physical
//! address), so the instruction after the boot code's `msr sctlr_el1` fetches
//! correctly once translation is on.

use lx::arch::insn;
use lx::layout::{PAGE_SIZE, to_usize};

/// Offset of the boot code in the shim page.
pub const BOOT_OFFSET: u64 = 0x000;
/// Offset of the ASID-scoped TLB flush routine (no I-cache invalidation).
pub const FLUSH_TLB_OFFSET: u64 = 0x100;
/// Offset of the ASID-scoped TLB + I-cache flush routine.
pub const FLUSH_ICACHE_OFFSET: u64 = 0x180;
/// Offset of the synchronous ASID-scoped TLB flush routine, which exits via
/// [`VECTOR_FLUSH_DONE`] instead of `eret` (used before starting a forked child).
pub const FLUSH_TLB_SYNC_OFFSET: u64 = 0x200;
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
/// HVC immediate emitted by `FLUSH_TLB_SYNC` once `TLBI ASIDE1IS; DSB ISH; ISB`
/// has completed and guest `x0` has been restored.
pub const VECTOR_FLUSH_DONE: u16 = VECTOR_COUNT + 1;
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

const FLUSH_TLB: [u32; 9] = [
    insn::MSR_TPIDR_EL1_X0, // park guest x0 in EL1-only scratch
    insn::MRS_X0_TTBR0_EL1, // active 16-bit ASID is in bits [63:48]
    insn::AND_X0_ASID_MASK, // zero bits [47:0] (RES0 for TLBI ASIDE1IS)
    insn::DSB_ISH,
    insn::TLBI_ASIDE1IS_X0,
    insn::DSB_ISH,
    insn::ISB,
    insn::MRS_X0_TPIDR_EL1, // restore guest x0
    insn::ERET,
];

const FLUSH_ICACHE: [u32; 10] = [
    insn::MSR_TPIDR_EL1_X0,
    insn::MRS_X0_TTBR0_EL1,
    insn::AND_X0_ASID_MASK,
    insn::DSB_ISH,
    insn::TLBI_ASIDE1IS_X0,
    insn::IC_IALLUIS,
    insn::DSB_ISH,
    insn::ISB,
    insn::MRS_X0_TPIDR_EL1,
    insn::ERET,
];

const FLUSH_TLB_SYNC: [u32; 9] = [
    insn::MSR_TPIDR_EL1_X0,
    insn::MRS_X0_TTBR0_EL1,
    insn::AND_X0_ASID_MASK,
    insn::DSB_ISH,
    insn::TLBI_ASIDE1IS_X0,
    insn::DSB_ISH,
    insn::ISB,
    insn::MRS_X0_TPIDR_EL1,
    insn::hvc(VECTOR_FLUSH_DONE),
];

/// If `offset` (relative to `KERNEL_BASE`) lies inside a flush routine after
/// guest `x0` has been parked in `TPIDR_EL1` and before its final `eret`,
/// returns the starting offset of that routine so the host can restore `x0`
/// from `TPIDR_EL1` and restart the flush cleanly.
pub const fn flush_scratch_start(offset: u64) -> Option<u64> {
    let tlb_end = FLUSH_TLB_OFFSET + 4 * (FLUSH_TLB.len() as u64 - 1);
    if offset > FLUSH_TLB_OFFSET && offset < tlb_end {
        return Some(FLUSH_TLB_OFFSET);
    }
    let icache_end = FLUSH_ICACHE_OFFSET + 4 * (FLUSH_ICACHE.len() as u64 - 1);
    if offset > FLUSH_ICACHE_OFFSET && offset < icache_end {
        return Some(FLUSH_ICACHE_OFFSET);
    }
    None
}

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
    place(&mut page, FLUSH_TLB_OFFSET, &FLUSH_TLB);
    place(&mut page, FLUSH_ICACHE_OFFSET, &FLUSH_ICACHE);
    place(&mut page, FLUSH_TLB_SYNC_OFFSET, &FLUSH_TLB_SYNC);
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
        assert!(BOOT_OFFSET + 4 * BOOT.len() as u64 <= FLUSH_TLB_OFFSET);
        assert!(FLUSH_TLB_OFFSET + 4 * FLUSH_TLB.len() as u64 <= FLUSH_ICACHE_OFFSET);
        assert!(FLUSH_ICACHE_OFFSET + 4 * FLUSH_ICACHE.len() as u64 <= FLUSH_TLB_SYNC_OFFSET);
        assert!(FLUSH_TLB_SYNC_OFFSET + 4 * FLUSH_TLB_SYNC.len() as u64 <= VECTORS_OFFSET);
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
            word(&page, FLUSH_TLB_OFFSET + 4 * (FLUSH_TLB.len() as u64 - 1)),
            insn::ERET
        );
        assert_eq!(
            word(
                &page,
                FLUSH_ICACHE_OFFSET + 4 * (FLUSH_ICACHE.len() as u64 - 1)
            ),
            insn::ERET
        );
        assert_eq!(word(&page, BOOT_OFFSET + 8), insn::MSR_SCTLR_EL1_X0);
        assert_eq!(
            word(
                &page,
                FLUSH_TLB_SYNC_OFFSET + 4 * (FLUSH_TLB_SYNC.len() as u64 - 1)
            ),
            insn::hvc(VECTOR_FLUSH_DONE)
        );
        assert_eq!(word(&page, RETURN_OFFSET), insn::ERET);
    }

    #[test]
    fn flush_scratch_window_matches_parked_x0_region() {
        // Before msr tpidr_el1, x0: x0 is still live.
        assert_eq!(flush_scratch_start(FLUSH_TLB_OFFSET), None);
        assert_eq!(flush_scratch_start(FLUSH_ICACHE_OFFSET), None);
        // After msr tpidr_el1, x0 and up to mrs x0, tpidr_el1: x0 is parked.
        for i in 1..(FLUSH_TLB.len() as u64 - 1) {
            assert_eq!(
                flush_scratch_start(FLUSH_TLB_OFFSET + 4 * i),
                Some(FLUSH_TLB_OFFSET)
            );
        }
        for i in 1..(FLUSH_ICACHE.len() as u64 - 1) {
            assert_eq!(
                flush_scratch_start(FLUSH_ICACHE_OFFSET + 4 * i),
                Some(FLUSH_ICACHE_OFFSET)
            );
        }
        // At eret: x0 has already been restored.
        assert_eq!(
            flush_scratch_start(FLUSH_TLB_OFFSET + 4 * (FLUSH_TLB.len() as u64 - 1)),
            None
        );
        assert_eq!(
            flush_scratch_start(FLUSH_ICACHE_OFFSET + 4 * (FLUSH_ICACHE.len() as u64 - 1)),
            None
        );
        assert_eq!(flush_scratch_start(RETURN_OFFSET), None);
    }
}
