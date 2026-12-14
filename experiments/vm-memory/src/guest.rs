//! The guest side: a few loops over guest memory, assembled into this
//! binary and copied into each VM, and the page tables they run under.
//!
//! Each entry runs at EL1 with x1-x4 as arguments, leaves its result in x0
//! and ends with `hvc #0`. The MMU must be on for exclusives and atomics to
//! be coherent (memory is Device memory without it), and Hypervisor.framework
//! wants the guest to turn it on itself, so every entry starts by writing
//! x20 to `SCTLR_EL1`.

use core::arch::global_asm;

// One symbol, so the linker cannot split or reorder the code (Mach-O
// treats each symbol as an atom). It starts with a table: the offset of
// each entry, in the order of `Entry`, then the length of the whole blob.
global_asm!(
    ".arch_extension lse",
    ".p2align 4",
    ".globl _vm_memory_guest",
    "_vm_memory_guest:",
    ".word Lfill - _vm_memory_guest",
    ".word Lverify - _vm_memory_guest",
    ".word Ladd_lse - _vm_memory_guest",
    ".word Ladd_exclusive - _vm_memory_guest",
    ".word Ladd_plain - _vm_memory_guest",
    ".word Lproduce - _vm_memory_guest",
    ".word Lconsume - _vm_memory_guest",
    ".word Lstore - _vm_memory_guest",
    ".word Lcall - _vm_memory_guest",
    ".word Lend - _vm_memory_guest",
    ".macro enter",
    "    msr sctlr_el1, x20",
    "    isb",
    ".endm",
    // fill(address, bytes, pattern): stores the pattern over the range.
    "Lfill:",
    "    enter",
    "0:  stp x3, x3, [x1], #16",
    "    subs x2, x2, #16",
    "    b.hi 0b",
    "    mov x0, #0",
    "    hvc #0",
    // verify(address, bytes, pattern): x0 = the 8-byte words that differ.
    "Lverify:",
    "    enter",
    "    mov x0, #0",
    "0:  ldp x4, x5, [x1], #16",
    "    cmp x4, x3",
    "    cinc x0, x0, ne",
    "    cmp x5, x3",
    "    cinc x0, x0, ne",
    "    subs x2, x2, #16",
    "    b.hi 0b",
    "    hvc #0",
    // Counts this vCPU in at [x3], then waits until [x4] is nonzero, so that
    // the workers start together.
    "Lwait_go:",
    "    mov x5, #1",
    "    stadd x5, [x3]",
    "0:  ldar x5, [x4]",
    "    cbz x5, 0b",
    "    ret",
    // add_lse(counter, n, ready, go): adds 1 to the counter n times.
    "Ladd_lse:",
    "    enter",
    "    bl Lwait_go",
    "    mov x5, #1",
    "0:  stadd x5, [x1]",
    "    subs x2, x2, #1",
    "    b.ne 0b",
    "    mov x0, #0",
    "    hvc #0",
    // add_exclusive(counter, n, ready, go): the same with LDXR and STXR.
    "Ladd_exclusive:",
    "    enter",
    "    bl Lwait_go",
    "0:  ldxr x5, [x1]",
    "    add x5, x5, #1",
    "    stxr w6, x5, [x1]",
    "    cbnz w6, 0b",
    "    subs x2, x2, #1",
    "    b.ne 0b",
    "    mov x0, #0",
    "    hvc #0",
    // add_plain(counter, n, ready, go): the same with a plain load and
    // store, which loses increments when two vCPUs race: the control that
    // shows the workers really run at once.
    "Ladd_plain:",
    "    enter",
    "    bl Lwait_go",
    "0:  ldr x5, [x1]",
    "    add x5, x5, #1",
    "    str x5, [x1]",
    "    subs x2, x2, #1",
    "    b.ne 0b",
    "    mov x0, #0",
    "    hvc #0",
    // Message passing through [base] (data), [base + 128] (flag) and
    // [base + 256] (acknowledgement), all zero at the start.
    //
    // produce(base, n, ready, go): for each i in 1..=n, waits for the
    // acknowledgement of i - 1, writes i as data, then releases it as flag.
    "Lproduce:",
    "    enter",
    "    bl Lwait_go",
    "    add x6, x1, #128",
    "    add x7, x1, #256",
    "    mov x8, #1",
    "0:  sub x9, x8, #1",
    "1:  ldar x5, [x7]",
    "    cmp x5, x9",
    "    b.ne 1b",
    "    str x8, [x1]",
    "    stlr x8, [x6]",
    "    add x8, x8, #1",
    "    cmp x8, x2",
    "    b.ls 0b",
    "    mov x0, #0",
    "    hvc #0",
    // consume(base, n, ready, go): for each i, acquires flag i, reads the
    // data and acknowledges it. x0 = the messages whose data was not i.
    "Lconsume:",
    "    enter",
    "    bl Lwait_go",
    "    add x6, x1, #128",
    "    add x7, x1, #256",
    "    mov x0, #0",
    "    mov x8, #1",
    "0:  ldar x5, [x6]",
    "    cmp x5, x8",
    "    b.ne 0b",
    "    ldr x5, [x1]",
    "    cmp x5, x8",
    "    cinc x0, x0, ne",
    "    stlr x8, [x7]",
    "    add x8, x8, #1",
    "    cmp x8, x2",
    "    b.ls 0b",
    "    hvc #0",
    // store(address, _, value): one store.
    "Lstore:",
    "    enter",
    "    str x3, [x1]",
    "    mov x0, #0",
    "    hvc #0",
    // call(address): runs the code at the address, which another process
    // wrote, so the instruction cache is cleaned first.
    "Lcall:",
    "    enter",
    "    ic ialluis",
    "    dsb ish",
    "    isb",
    "    br x1",
    "Lend:",
);

unsafe extern "C" {
    /// The offset table at the start of the guest code.
    static vm_memory_guest: [u32; Entry::ALL.len() + 1];
}

/// An entry point of the guest code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    Fill,
    Verify,
    AddLse,
    AddExclusive,
    AddPlain,
    Produce,
    Consume,
    Store,
    Call,
}

impl Entry {
    /// Every entry, in the order of the offset table.
    pub(crate) const ALL: [Self; 9] = [
        Self::Fill,
        Self::Verify,
        Self::AddLse,
        Self::AddExclusive,
        Self::AddPlain,
        Self::Produce,
        Self::Consume,
        Self::Store,
        Self::Call,
    ];

    /// The name the worker protocol uses.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Fill => "fill",
            Self::Verify => "verify",
            Self::AddLse => "add-lse",
            Self::AddExclusive => "add-exclusive",
            Self::AddPlain => "add-plain",
            Self::Produce => "produce",
            Self::Consume => "consume",
            Self::Store => "store",
            Self::Call => "call",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|entry| entry.name() == name)
    }

    /// The entry's offset in [`code`].
    pub(crate) fn offset(self) -> u64 {
        table()[self as usize].into()
    }
}

fn table() -> &'static [u32; Entry::ALL.len() + 1] {
    // SAFETY: the symbol is the table `global_asm!` above defines, in the
    // read-only text section, never written.
    unsafe { &vm_memory_guest }
}

/// The guest code, offset table included.
pub(crate) fn code() -> &'static [u8] {
    let table = table();
    let len = table[Entry::ALL.len()] as usize;
    // SAFETY: the blob is `len` bytes of code that starts with the table
    // (the assembler computed `len` from its labels), in the text section,
    // which is readable and never written.
    unsafe { core::slice::from_raw_parts(table.as_ptr().cast(), len) }
}

/// The encoding of `movz x0, #imm`.
pub(crate) const fn movz_x0(imm: u16) -> u32 {
    0xd280_0000 | (imm as u32) << 5
}

/// The encoding of `hvc #0`.
pub(crate) const HVC_0: u32 = 0xd400_0002;

/// Where each worker's boot memory sits in the guest: code, then tables.
pub(crate) const BOOT_IPA: u64 = 0x1000_0000;
/// The size of the boot memory, a few host pages.
pub(crate) const BOOT_SIZE: usize = 0x1_0000;
const L0_OFFSET: usize = 0x8000;
const L1_OFFSET: usize = 0x9000;
/// The guest physical addresses the stage-1 tables map: the first 64 GiB,
/// which a 36-bit IPA space holds.
const MAPPED_GIB: usize = 64;

/// `TTBR0_EL1`: the level-0 table.
pub(crate) const TTBR0: u64 = BOOT_IPA + L0_OFFSET as u64;

/// A level-1 block descriptor mapping `gib` GiB of guest physical memory
/// at the same virtual address: Normal write-back memory (`MAIR_EL1` index
/// 1), inner shareable, accessed, EL1 read-write and executable.
pub(crate) const fn block(gib: u64) -> u64 {
    const VALID_BLOCK: u64 = 0b01;
    const ATTR_NORMAL: u64 = 1 << 2;
    const INNER_SHAREABLE: u64 = 0b11 << 8;
    const ACCESSED: u64 = 1 << 10;
    gib << 30 | ACCESSED | INNER_SHAREABLE | ATTR_NORMAL | VALID_BLOCK
}

/// The boot memory's contents: the guest code, and an identity map of the
/// first 64 GiB in 1 GiB blocks.
pub(crate) fn boot_image() -> Vec<u8> {
    const TABLE: u64 = 0b11;
    let mut image = vec![0; BOOT_SIZE];
    let code = code();
    image[..code.len()].copy_from_slice(code);
    let l1 = BOOT_IPA + L1_OFFSET as u64;
    image[L0_OFFSET..L0_OFFSET + 8].copy_from_slice(&(l1 | TABLE).to_le_bytes());
    for gib in 0..MAPPED_GIB {
        let at = L1_OFFSET + gib * 8;
        image[at..at + 8].copy_from_slice(&block(gib as u64).to_le_bytes());
    }
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(image: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(image[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn the_code_and_its_entries() {
        let code = code();
        assert!(code.len() < L0_OFFSET, "the code overlaps the tables");
        assert_eq!(code.len() % 4, 0);
        let offsets: Vec<u64> = Entry::ALL.iter().map(|e| e.offset()).collect();
        assert!(
            offsets[0] >= 4 * (Entry::ALL.len() as u64 + 1),
            "after the table"
        );
        assert!(offsets.windows(2).all(|w| w[0] < w[1]), "{offsets:?}");
        assert!(*offsets.last().unwrap() < code.len() as u64);
        // Every entry starts with `msr sctlr_el1, x20`.
        for entry in Entry::ALL {
            let at = usize::try_from(entry.offset()).unwrap();
            assert_eq!(
                &code[at..at + 4],
                &0xd518_1014u32.to_le_bytes(),
                "{entry:?}"
            );
        }
    }

    #[test]
    fn entries_by_name() {
        for entry in Entry::ALL {
            assert_eq!(Entry::from_name(entry.name()), Some(entry));
        }
        assert_eq!(Entry::from_name("nothing"), None);
    }

    #[test]
    fn the_page_tables() {
        let image = boot_image();
        assert_eq!(&image[..code().len()], code());
        assert_eq!(word(&image, L0_OFFSET), 0x1000_9003);
        assert_eq!(word(&image, L0_OFFSET + 8), 0, "one level-0 entry");
        assert_eq!(word(&image, L1_OFFSET), 0x705);
        assert_eq!(word(&image, L1_OFFSET + 8), 0x4000_0705);
        assert_eq!(word(&image, L1_OFFSET + 63 * 8), 63 << 30 | 0x705);
        assert_eq!(word(&image, L1_OFFSET + 64 * 8), 0, "64 GiB mapped");
    }

    #[test]
    fn instruction_encodings() {
        assert_eq!(movz_x0(42), 0xd280_0540);
        assert_eq!(HVC_0, 0xd400_0002);
    }
}
