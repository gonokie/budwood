//! The EL1 shim: the only code that runs in the guest besides the program.
//!
//! For synchronous exceptions from EL0 (`VECTOR_LOWER_EL_SYNC`, covering system
//! calls and user faults), the vector stores `x0`–`x5`, `x8`, `ESR_EL1`,
//! `FAR_EL1`, and `SP_EL0` into a per-vCPU [`TrapSlot`] addressed by `SP_EL1`
//! inside the shim's EL1 data page, executes `hvc #8`, then reloads `x0` from
//! the slot and runs `eret`. On the common syscall and page-fault fast paths
//! the host reads trap state and writes the syscall return value directly in
//! host memory, reducing Hypervisor.framework FFI to `hv_vcpu_run` alone. All
//! other general-purpose and SIMD registers stay untouched in the vCPU across
//! the trap.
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
//! The shim region is identity mapped (virtual address == guest physical
//! address), so the instruction after the boot code's `msr sctlr_el1` fetches
//! correctly once translation is on.

use core::sync::atomic::{AtomicU64, Ordering};

use lx::arch::insn;
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, PAGE_SIZE, to_usize};

/// Offset of the boot code in the shim page.
pub const BOOT_OFFSET: u64 = 0x000;
/// Offset of the ASID-scoped TLB flush routine (no I-cache invalidation).
pub const FLUSH_TLB_OFFSET: u64 = 0x100;
/// Offset of the ASID-scoped TLB + I-cache flush routine.
pub const FLUSH_ICACHE_OFFSET: u64 = 0x180;
/// Offset of the synchronous ASID-scoped TLB + I-cache flush routine, which
/// exits via [`VECTOR_FLUSH_DONE`] instead of `eret` (used before starting a
/// forked child, for whatever flush the parent has yet to perform).
pub const FLUSH_SYNC_OFFSET: u64 = 0x200;
/// Offset of the routine that drops every address space's TLB entries, which
/// also exits via [`VECTOR_FLUSH_DONE`]. It leaves the guest's registers alone.
pub const FLUSH_EVERY_OFFSET: u64 = 0x280;
/// Offset of the vector table (`VBAR_EL1` requires 2 KiB alignment).
pub const VECTORS_OFFSET: u64 = 0x800;
/// Bytes per vector table entry.
const VECTOR_STRIDE: u64 = 0x80;
/// Number of vector table entries.
const VECTOR_COUNT: u16 = 16;

/// Offset of the per-vCPU [`TrapSlot`] array inside the shim's EL1 RW data page.
pub const TRAP_SLOTS_OFFSET: u64 = HOST_PAGE_SIZE;
/// Byte stride between adjacent [`TrapSlot`] entries (two Apple Silicon cache
/// lines to prevent false sharing between worker vCPUs).
pub const TRAP_SLOT_STRIDE: usize = 128;
/// Maximum number of per-vCPU trap slots that fit in the EL1 data page.
pub const MAX_TRAP_SLOTS: usize = to_usize(KERNEL_SIZE - TRAP_SLOTS_OFFSET) / TRAP_SLOT_STRIDE;

/// Per-vCPU EL1 register save slot written by `LOWER_EL_SYNC` before `hvc #8`
/// and read/updated directly in host memory by the owning worker thread.
#[repr(C, align(128))]
#[derive(Debug, Default)]
pub struct TrapSlot {
    /// Guest `x0` on trap entry; reloaded into `x0` right before `eret` so the
    /// host writes syscall return values here on the fast path.
    x0: AtomicU64,
    /// Guest `x1` (syscall arg 1).
    x1: AtomicU64,
    /// Guest `x2` (syscall arg 2).
    x2: AtomicU64,
    /// Guest `x3` (syscall arg 3).
    x3: AtomicU64,
    /// Guest `x4` (syscall arg 4).
    x4: AtomicU64,
    /// Guest `x5` (syscall arg 5).
    x5: AtomicU64,
    /// Guest `x8` (syscall number).
    x8: AtomicU64,
    /// `ESR_EL1` captured on trap entry.
    esr_el1: AtomicU64,
    /// `FAR_EL1` captured on trap entry.
    far_el1: AtomicU64,
    /// `SP_EL0` captured on trap entry.
    sp_el0: AtomicU64,
    _pad: [u64; 6],
}

impl TrapSlot {
    /// Reads the saved `ESR_EL1`.
    pub fn esr_el1(&self) -> u64 {
        self.esr_el1.load(Ordering::Relaxed)
    }

    /// Reads the saved `FAR_EL1`.
    pub fn far_el1(&self) -> u64 {
        self.far_el1.load(Ordering::Relaxed)
    }

    /// Reads the saved `SP_EL0`.
    pub fn sp_el0(&self) -> u64 {
        self.sp_el0.load(Ordering::Relaxed)
    }

    /// Reads the saved syscall number (`x8`).
    pub fn syscall_number(&self) -> u64 {
        self.x8.load(Ordering::Relaxed)
    }

    /// Reads the saved syscall argument registers (`x0`–`x5`).
    pub fn syscall_args(&self) -> [u64; 6] {
        [
            self.x0.load(Ordering::Relaxed),
            self.x1.load(Ordering::Relaxed),
            self.x2.load(Ordering::Relaxed),
            self.x3.load(Ordering::Relaxed),
            self.x4.load(Ordering::Relaxed),
            self.x5.load(Ordering::Relaxed),
        ]
    }

    /// Reads guest `x0` from the slot.
    pub fn x0(&self) -> u64 {
        self.x0.load(Ordering::Relaxed)
    }

    /// Writes guest `x0` in the slot (reloaded into `x0` right before `eret`).
    pub fn set_x0(&self, value: u64) {
        self.x0.store(value, Ordering::Relaxed);
    }
}

const _: () = {
    assert!(size_of::<TrapSlot>() == TRAP_SLOT_STRIDE);
    assert!(align_of::<TrapSlot>() == TRAP_SLOT_STRIDE);
    assert!(MAX_TRAP_SLOTS >= 64);
};

/// Guest virtual (and physical) address of worker `slot`'s [`TrapSlot`],
/// installed into that worker's `SP_EL1`.
pub const fn trap_slot_guest_addr(slot: usize) -> u64 {
    assert!(slot < MAX_TRAP_SLOTS, "worker slot index out of range");
    KERNEL_BASE + TRAP_SLOTS_OFFSET + (slot * TRAP_SLOT_STRIDE) as u64
}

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
/// HVC immediate emitted by `FLUSH_SYNC` and `FLUSH_EVERY` once their
/// invalidations have completed and guest `x0` is as it was.
pub const VECTOR_FLUSH_DONE: u16 = VECTOR_COUNT + 1;
/// Offset of `VECTOR_LOWER_EL_SYNC` within the shim page.
const LOWER_EL_SYNC_OFFSET: u64 = VECTORS_OFFSET + VECTOR_LOWER_EL_SYNC as u64 * VECTOR_STRIDE;
/// Offset of `ldr x0, [sp]; eret` right after `VECTOR_LOWER_EL_SYNC`'s `hvc #8`.
pub const RELOAD_RETURN_OFFSET: u64 = LOWER_EL_SYNC_OFFSET + 4 * (LOWER_EL_SYNC.len() as u64 - 2);
/// Offset of an `eret` that returns directly to EL0 using the vCPU's current
/// `x0` (skipping the slot reload).
pub const RETURN_OFFSET: u64 = LOWER_EL_SYNC_OFFSET + 4 * (LOWER_EL_SYNC.len() as u64 - 1);

// AArch64 encodings for `LOWER_EL_SYNC` (checked with `llvm-mc -triple=aarch64 -show-encoding`).
const STP_X0_X1_SP_0: u32 = 0xa900_07e0;
const STP_X2_X3_SP_16: u32 = 0xa901_0fe2;
const STP_X4_X5_SP_32: u32 = 0xa902_17e4;
const STR_X8_SP_48: u32 = 0xf900_1be8;
const MRS_X0_ESR_EL1: u32 = 0xd538_5200;
const STR_X0_SP_56: u32 = 0xf900_1fe0;
const MRS_X0_FAR_EL1: u32 = 0xd538_6000;
const STR_X0_SP_64: u32 = 0xf900_23e0;
const MRS_X0_SP_EL0: u32 = 0xd538_4100;
const STR_X0_SP_72: u32 = 0xf900_27e0;
const LDR_X0_SP_0: u32 = 0xf940_03e0;

/// Vector 8 (`VECTOR_LOWER_EL_SYNC`): saves syscall/fault registers into this
/// vCPU's [`TrapSlot`] at `SP_EL1`, traps to EL2 via `hvc #8`, then reloads
/// `x0` from the slot and returns to EL0.
const LOWER_EL_SYNC: [u32; 13] = [
    STP_X0_X1_SP_0,
    STP_X2_X3_SP_16,
    STP_X4_X5_SP_32,
    STR_X8_SP_48,
    MRS_X0_ESR_EL1,
    STR_X0_SP_56,
    MRS_X0_FAR_EL1,
    STR_X0_SP_64,
    MRS_X0_SP_EL0,
    STR_X0_SP_72,
    insn::hvc(VECTOR_LOWER_EL_SYNC),
    LDR_X0_SP_0,
    insn::ERET,
];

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
    insn::MRS_X0_TTBR0_EL1, // active ASID is in bits [63:48]
    insn::AND_X0_ASID_MASK, // zero bits [47:0] (RES0 for TLBI ASIDE1IS)
    insn::DSB_ISH,
    insn::TLBI_ASIDE1IS_X0,
    insn::DSB_ISH,
    insn::ISB,
    insn::MRS_X0_TPIDR_EL1, // restore guest x0
    insn::ERET,
];

/// Invalidates the address space's TLB entries and the I-cache, and then
/// leaves by `exit`.
const fn flush_all(exit: u32) -> [u32; 10] {
    [
        insn::MSR_TPIDR_EL1_X0,
        insn::MRS_X0_TTBR0_EL1,
        insn::AND_X0_ASID_MASK,
        insn::DSB_ISH,
        insn::TLBI_ASIDE1IS_X0,
        insn::IC_IALLUIS,
        insn::DSB_ISH,
        insn::ISB,
        insn::MRS_X0_TPIDR_EL1,
        exit,
    ]
}

const FLUSH_ICACHE: [u32; 10] = flush_all(insn::ERET);
const FLUSH_SYNC: [u32; 10] = flush_all(insn::hvc(VECTOR_FLUSH_DONE));

const FLUSH_EVERY: [u32; 5] = [
    insn::DSB_ISH,
    insn::TLBI_VMALLE1IS,
    insn::DSB_ISH,
    insn::ISB,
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

/// Whether `offset` (relative to `KERNEL_BASE`) lies inside the
/// `LOWER_EL_SYNC` save prologue before `hvc #8` has executed. A `Canceled`
/// exit here must resume so the guest finishes saving its trap state and hits
/// `hvc #8` rather than dropping a syscall or fault.
pub const fn in_trap_entry(offset: u64) -> bool {
    offset >= LOWER_EL_SYNC_OFFSET && offset < RELOAD_RETURN_OFFSET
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
    place(&mut page, FLUSH_SYNC_OFFSET, &FLUSH_SYNC);
    place(&mut page, FLUSH_EVERY_OFFSET, &FLUSH_EVERY);
    for index in 0..VECTOR_COUNT {
        let entry = VECTORS_OFFSET + u64::from(index) * VECTOR_STRIDE;
        if index == VECTOR_LOWER_EL_SYNC {
            place(&mut page, entry, &LOWER_EL_SYNC);
        } else {
            place(&mut page, entry, &[insn::hvc(index), insn::ERET]);
        }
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
        assert!(FLUSH_ICACHE_OFFSET + 4 * FLUSH_ICACHE.len() as u64 <= FLUSH_SYNC_OFFSET);
        assert!(FLUSH_SYNC_OFFSET + 4 * FLUSH_SYNC.len() as u64 <= FLUSH_EVERY_OFFSET);
        assert!(FLUSH_EVERY_OFFSET + 4 * FLUSH_EVERY.len() as u64 <= VECTORS_OFFSET);
        assert_eq!(VECTORS_OFFSET % 0x800, 0, "VBAR_EL1 alignment");
        assert!(VECTORS_OFFSET + u64::from(VECTOR_COUNT) * VECTOR_STRIDE <= PAGE_SIZE);
    }

    #[test]
    fn every_vector_reports_its_index() {
        let page = assemble();
        for index in 0..VECTOR_COUNT {
            let entry = VECTORS_OFFSET + u64::from(index) * VECTOR_STRIDE;
            if index == VECTOR_LOWER_EL_SYNC {
                assert!(4 * LOWER_EL_SYNC.len() as u64 <= VECTOR_STRIDE);
                assert_eq!(
                    word(&page, RELOAD_RETURN_OFFSET - 4),
                    insn::hvc(VECTOR_LOWER_EL_SYNC)
                );
                assert_eq!(word(&page, RELOAD_RETURN_OFFSET), LDR_X0_SP_0);
                assert_eq!(word(&page, RETURN_OFFSET), insn::ERET);
            } else {
                assert_eq!(word(&page, entry), insn::hvc(index));
                assert_eq!(word(&page, entry + 4), insn::ERET);
            }
        }
        assert_eq!(
            VECTORS_OFFSET + u64::from(VECTOR_LOWER_EL_SYNC) * VECTOR_STRIDE,
            VECTORS_OFFSET + 0x400
        );
    }

    #[test]
    fn trap_slot_offsets_and_entry_window() {
        assert_eq!(core::mem::offset_of!(TrapSlot, x0), 0);
        assert_eq!(core::mem::offset_of!(TrapSlot, x1), 8);
        assert_eq!(core::mem::offset_of!(TrapSlot, x2), 16);
        assert_eq!(core::mem::offset_of!(TrapSlot, x3), 24);
        assert_eq!(core::mem::offset_of!(TrapSlot, x4), 32);
        assert_eq!(core::mem::offset_of!(TrapSlot, x5), 40);
        assert_eq!(core::mem::offset_of!(TrapSlot, x8), 48);
        assert_eq!(core::mem::offset_of!(TrapSlot, esr_el1), 56);
        assert_eq!(core::mem::offset_of!(TrapSlot, far_el1), 64);
        assert_eq!(core::mem::offset_of!(TrapSlot, sp_el0), 72);
        assert_eq!(trap_slot_guest_addr(0), KERNEL_BASE + HOST_PAGE_SIZE);
        assert_eq!(
            trap_slot_guest_addr(1),
            KERNEL_BASE + HOST_PAGE_SIZE + TRAP_SLOT_STRIDE as u64
        );
        assert!(in_trap_entry(LOWER_EL_SYNC_OFFSET));
        assert!(in_trap_entry(RELOAD_RETURN_OFFSET - 4));
        assert!(!in_trap_entry(RELOAD_RETURN_OFFSET));
        assert!(!in_trap_entry(RETURN_OFFSET));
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
            word(&page, FLUSH_SYNC_OFFSET + 4 * (FLUSH_SYNC.len() as u64 - 1)),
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
