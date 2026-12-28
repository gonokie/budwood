//! Stage-1 translation tables: 4 KiB granule, 39-bit virtual addresses, three
//! levels (levels 1, 2, and 3).
//!
//! The tables live in guest RAM, where the vCPU's table walker reads them,
//! and they are the only record of what is mapped. Lookups walk the same
//! tables in software, so the runtime's view can never drift from the
//! hardware's.
//!
//! Intermediate tables are never freed; an empty table costs one frame, as on
//! Linux.

use crate::arch::sysreg::MAIR_NORMAL_INDEX;
use crate::layout::{PAGE_SIZE, USER_VA_END, align_down, to_usize};
use crate::mem::{GuestRam, OutOfMemory};

/// First translation level for a 39-bit VA with 4 KiB pages (`T0SZ = 25`).
const ROOT_LEVEL: u32 = 1;
const ENTRIES_PER_TABLE: u64 = 512;
/// The memory one leaf table maps.
const LEAF_TABLE_SPAN: u64 = ENTRIES_PER_TABLE * PAGE_SIZE;
const DESC_VALID: u64 = 1 << 0;
/// Bit 1 marks a table descriptor at levels 0-2 and a page descriptor at level 3.
const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
const DESC_ATTR_INDEX: u64 = MAIR_NORMAL_INDEX << 2;
/// `AP[1]`: EL0 may access the page.
const DESC_AP_EL0: u64 = 1 << 6;
/// `AP[2]`: the page is read-only.
const DESC_AP_RO: u64 = 1 << 7;
const DESC_SH_INNER: u64 = 0b11 << 8;
const DESC_AF: u64 = 1 << 10;
/// Not global: the entry belongs to the current address space (ASID).
const DESC_NG: u64 = 1 << 11;
const DESC_PXN: u64 = 1 << 53;
const DESC_UXN: u64 = 1 << 54;
/// Output address bits \[47:12\].
const DESC_ADDR_MASK: u64 = 0x0000_ffff_ffff_f000;
/// Software bit in an *invalid* leaf descriptor: the page has a frame but no
/// access is allowed (`PROT_NONE`). The hardware ignores every bit of an
/// invalid descriptor, so the frame address is kept alongside.
const DESC_SW_INACCESSIBLE: u64 = 1 << 55;

/// Whether a leaf descriptor records a page, accessible or not.
fn is_present(desc: u64) -> bool {
    desc & (DESC_VALID | DESC_SW_INACCESSIBLE) != 0
}

/// The access rights of a mapped page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagePerm {
    /// A user page. User pages are always readable and never executable at
    /// EL1.
    User {
        /// EL0 may write.
        write: bool,
        /// EL0 may execute.
        exec: bool,
    },
    /// A user page that keeps its frame but allows no access (`PROT_NONE`).
    /// The hardware sees an invalid entry, so every access faults.
    UserInaccessible,
    /// Runtime code: read-only and executable at EL1, invisible to EL0.
    KernelCode,
    /// Runtime data: read-write at EL1, invisible to EL0, never executable.
    KernelData,
}

impl PagePerm {
    fn descriptor_bits(self) -> u64 {
        let common = DESC_VALID | DESC_TABLE_OR_PAGE | DESC_ATTR_INDEX | DESC_SH_INNER | DESC_AF;
        match self {
            Self::User { write, exec } => {
                let ap = if write {
                    DESC_AP_EL0
                } else {
                    DESC_AP_EL0 | DESC_AP_RO
                };
                let uxn = if exec { 0 } else { DESC_UXN };
                common | DESC_NG | ap | DESC_PXN | uxn
            }
            Self::UserInaccessible => DESC_SW_INACCESSIBLE,
            Self::KernelCode => common | DESC_AP_RO | DESC_UXN,
            Self::KernelData => common | DESC_PXN | DESC_UXN,
        }
    }

    /// The leaf descriptor mapping a page to the frame at `ipa`.
    fn leaf(self, ipa: u64) -> u64 {
        ipa | self.descriptor_bits()
    }

    fn from_descriptor(desc: u64) -> Self {
        if desc & DESC_VALID == 0 {
            Self::UserInaccessible
        } else if desc & DESC_AP_EL0 != 0 {
            Self::User {
                write: desc & DESC_AP_RO == 0,
                exec: desc & DESC_UXN == 0,
            }
        } else if desc & DESC_AP_RO != 0 {
            Self::KernelCode
        } else {
            Self::KernelData
        }
    }

    /// Whether replacing `self` with `new` removes a right some TLB entry may
    /// still grant, so that stale entries must be invalidated.
    pub fn is_downgraded_by(self, new: Self) -> bool {
        match (self, new) {
            (
                Self::User {
                    write: w0,
                    exec: x0,
                },
                Self::User {
                    write: w1,
                    exec: x1,
                },
            ) => (w0 && !w1) || (x0 && !x1),
            (Self::UserInaccessible, _) => false,
            (old, new) => old != new,
        }
    }
}

/// A valid page translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    /// Guest physical address of the page.
    pub ipa: u64,
    /// Its access rights.
    pub perm: PagePerm,
}

/// What [`PageTables::copy_to`] makes of one page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copied {
    /// Its rights where it was.
    pub here: PagePerm,
    /// Its rights in the copy.
    pub child: PagePerm,
}

/// Why [`PageTables::map`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapError {
    /// No frame was left for an intermediate table.
    OutOfMemory,
    /// The page is already mapped.
    AlreadyMapped,
}

impl From<OutOfMemory> for MapError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// A set of translation tables, identified by its level-1 root table.
#[derive(Debug)]
pub struct PageTables {
    root: u64,
}

fn index(va: u64, level: u32) -> u64 {
    (va >> (39 - 9 * level)) & (ENTRIES_PER_TABLE - 1)
}

fn check_va(va: u64) {
    assert!(
        va.is_multiple_of(PAGE_SIZE) && va < USER_VA_END,
        "invalid page address {va:#x}"
    );
}

impl PageTables {
    /// Allocates an empty level-1 root table.
    pub fn new(ram: &GuestRam) -> Result<Self, OutOfMemory> {
        Ok(Self {
            root: ram.alloc_frame()?,
        })
    }

    /// Guest physical address of the level-1 root table, the value for `TTBR0_EL1`.
    pub fn root(&self) -> u64 {
        self.root
    }

    /// Guest physical address of the level-3 entry for `va`, allocating
    /// intermediate tables when `create` is set.
    fn leaf_entry(
        &self,
        ram: &GuestRam,
        va: u64,
        create: bool,
    ) -> Result<Option<u64>, OutOfMemory> {
        let mut table = self.root;
        for level in ROOT_LEVEL..3 {
            let entry = table + index(va, level) * 8;
            let desc = ram.read_u64(entry);
            table = if desc & DESC_VALID != 0 {
                desc & DESC_ADDR_MASK
            } else if create {
                let next = ram.alloc_frame()?;
                ram.write_u64(entry, next | DESC_VALID | DESC_TABLE_OR_PAGE);
                next
            } else {
                return Ok(None);
            };
        }
        Ok(Some(table + index(va, 3) * 8))
    }

    /// Read-only variant of [`Self::leaf_entry`].
    fn find_leaf_entry(&self, ram: &GuestRam, va: u64) -> Option<u64> {
        let mut table = self.root;
        for level in ROOT_LEVEL..3 {
            let desc = ram.read_u64(table + index(va, level) * 8);
            if desc & DESC_VALID == 0 {
                return None;
            }
            table = desc & DESC_ADDR_MASK;
        }
        Some(table + index(va, 3) * 8)
    }

    /// Maps the page at `va` to the frame at `ipa`.
    ///
    /// # Panics
    ///
    /// Panics if `va` or `ipa` is not page aligned or `va` is outside the
    /// 39-bit space.
    pub fn map(
        &mut self,
        ram: &GuestRam,
        va: u64,
        ipa: u64,
        perm: PagePerm,
    ) -> Result<(), MapError> {
        check_va(va);
        assert!(
            ipa.is_multiple_of(PAGE_SIZE) && ipa & !DESC_ADDR_MASK == 0,
            "invalid frame {ipa:#x}"
        );
        let entry = self.leaf_entry(ram, va, true)?.expect("created on demand");
        if is_present(ram.read_u64(entry)) {
            return Err(MapError::AlreadyMapped);
        }
        ram.write_u64(entry, perm.leaf(ipa));
        Ok(())
    }

    /// Removes the mapping at `va`, returning what it translated to.
    pub fn unmap(&mut self, ram: &GuestRam, va: u64) -> Option<Translation> {
        check_va(va);
        let entry = self.find_leaf_entry(ram, va)?;
        let desc = ram.read_u64(entry);
        if !is_present(desc) {
            return None;
        }
        ram.write_u64(entry, 0);
        Some(Translation {
            ipa: desc & DESC_ADDR_MASK,
            perm: PagePerm::from_descriptor(desc),
        })
    }

    /// Changes the rights of the page at `va`, returning the old translation,
    /// or `None` if the page is not mapped.
    pub fn protect(&mut self, ram: &GuestRam, va: u64, perm: PagePerm) -> Option<Translation> {
        self.rewrite(ram, va, |old| (old.ipa, perm))
    }

    /// Points the mapped page at `va` at the frame at `ipa` instead, with
    /// `perm`, returning the old translation, or `None` (changing nothing)
    /// if the page is not mapped.
    pub fn replace(
        &mut self,
        ram: &GuestRam,
        va: u64,
        ipa: u64,
        perm: PagePerm,
    ) -> Option<Translation> {
        self.rewrite(ram, va, |_| (ipa, perm))
    }

    /// Rewrites the entry of the mapped page at `va` with the frame and
    /// rights `new` makes of its translation, returning the old one, or
    /// `None` (changing nothing) if the page is not mapped.
    fn rewrite(
        &mut self,
        ram: &GuestRam,
        va: u64,
        new: impl FnOnce(Translation) -> (u64, PagePerm),
    ) -> Option<Translation> {
        check_va(va);
        let entry = self.find_leaf_entry(ram, va)?;
        let desc = ram.read_u64(entry);
        if !is_present(desc) {
            return None;
        }
        let old = Translation {
            ipa: desc & DESC_ADDR_MASK,
            perm: PagePerm::from_descriptor(desc),
        };
        let (ipa, perm) = new(old);
        ram.write_u64(entry, perm.leaf(ipa));
        Some(old)
    }

    /// Gives `child`, empty in `start..end` (both page aligned), an entry
    /// for every page mapped here in that range, as `fork` does. For each,
    /// `copy` gets the page's address and translation and returns the
    /// rights the page keeps here and the rights it gets in the child, at
    /// the same frame. Each of the child's leaf tables is found once, not
    /// once per page, and absent tables here are skipped whole.
    ///
    /// Out of memory for one of the child's tables, it stops: the pages
    /// before have been copied, the rest not.
    ///
    /// # Panics
    ///
    /// Panics if the child already maps a page in the range.
    pub fn copy_to(
        &mut self,
        child: &mut Self,
        ram: &GuestRam,
        start: u64,
        end: u64,
        mut copy: impl FnMut(u64, Translation) -> Copied,
    ) -> Result<(), OutOfMemory> {
        let mut va = start;
        while let Some(first) = self.next_present(ram, va, end) {
            // The leaf tables holding `first`, here and in the child, and
            // where the range they cover ends.
            let at = index(first, 3) * 8;
            let here = self.find_leaf_entry(ram, first).expect("present") - at;
            let there = child.leaf_entry(ram, first, true)?.expect("created") - at;
            let stop = (align_down(first, LEAF_TABLE_SPAN) + LEAF_TABLE_SPAN).min(end);
            for va in (first..stop).step_by(to_usize(PAGE_SIZE)) {
                let slot = index(va, 3) * 8;
                let desc = ram.read_u64(here + slot);
                if !is_present(desc) {
                    continue;
                }
                assert!(
                    !is_present(ram.read_u64(there + slot)),
                    "copying onto mapped page {va:#x}"
                );
                let ipa = desc & DESC_ADDR_MASK;
                let perm = PagePerm::from_descriptor(desc);
                let copied = copy(va, Translation { ipa, perm });
                if copied.here != perm {
                    ram.write_u64(here + slot, copied.here.leaf(ipa));
                }
                ram.write_u64(there + slot, copied.child.leaf(ipa));
            }
            va = stop;
        }
        Ok(())
    }

    /// The first mapped page in `start..end` (both page aligned), skipping
    /// absent tables whole: a sparse range costs a few reads per table it
    /// lacks, not one per page.
    pub fn next_present(&self, ram: &GuestRam, start: u64, end: u64) -> Option<u64> {
        let mut va = start;
        'search: while va < end.min(USER_VA_END) {
            let mut table = self.root;
            for level in ROOT_LEVEL..3 {
                let desc = ram.read_u64(table + index(va, level) * 8);
                if desc & DESC_VALID == 0 {
                    // Nothing under this entry: on to the next one.
                    let span = PAGE_SIZE << (9 * (3 - level));
                    va = (va & !(span - 1)) + span;
                    continue 'search;
                }
                table = desc & DESC_ADDR_MASK;
            }
            loop {
                if is_present(ram.read_u64(table + index(va, 3) * 8)) {
                    return Some(va);
                }
                va += PAGE_SIZE;
                if va >= end || index(va, 3) == 0 {
                    continue 'search;
                }
            }
        }
        None
    }

    /// Frees every table, after handing `page` the frame of each page
    /// mapped, accessible or not. The tables are gone after this: any other
    /// use of them panics.
    pub fn release(&mut self, ram: &GuestRam, mut page: impl FnMut(u64)) {
        fn walk(ram: &GuestRam, table: u64, level: u32, page: &mut impl FnMut(u64)) {
            for i in 0..ENTRIES_PER_TABLE {
                let desc = ram.read_u64(table + i * 8);
                if level < 3 {
                    if desc & DESC_VALID != 0 {
                        walk(ram, desc & DESC_ADDR_MASK, level + 1, page);
                    }
                } else if is_present(desc) {
                    page(desc & DESC_ADDR_MASK);
                }
            }
            ram.free_frame(table);
        }
        walk(ram, self.root, ROOT_LEVEL, &mut page);
        // No RAM is at 0, so any later walk panics.
        self.root = 0;
    }

    /// Looks up the translation of the page containing `va`.
    pub fn translate(&self, ram: &GuestRam, va: u64) -> Option<Translation> {
        if va >= USER_VA_END {
            return None;
        }
        let page = va & !(PAGE_SIZE - 1);
        let desc = ram.read_u64(self.find_leaf_entry(ram, page)?);
        is_present(desc).then(|| Translation {
            ipa: desc & DESC_ADDR_MASK,
            perm: PagePerm::from_descriptor(desc),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAM_BASE: u64 = 0x1_0000_0000;
    const RW: PagePerm = PagePerm::User {
        write: true,
        exec: false,
    };
    const RX: PagePerm = PagePerm::User {
        write: false,
        exec: true,
    };

    fn setup() -> (GuestRam, PageTables) {
        let ram = GuestRam::new(RAM_BASE, 64 * PAGE_SIZE).unwrap();
        let tables = PageTables::new(&ram).unwrap();
        (ram, tables)
    }

    #[test]
    fn release_frees_every_table_and_reports_every_page() {
        let (ram, mut pt) = setup();
        let before = ram.allocated_frames();
        let pages = [0x1000, 0x7000_0000, 0x7000_1000, USER_VA_END - PAGE_SIZE];
        let mut frames = Vec::new();
        for va in pages {
            let frame = ram.alloc_frame().unwrap();
            pt.map(&ram, va, frame, RW).unwrap();
            frames.push(frame);
        }
        // A page without access keeps its frame, and is reported too.
        pt.protect(&ram, 0x1000, PagePerm::UserInaccessible)
            .unwrap();
        let tables = ram.allocated_frames() - before - frames.len() as u64;
        assert!(tables > 0);
        let mut reported = Vec::new();
        pt.release(&ram, |frame| reported.push(frame));
        reported.sort_unstable();
        frames.sort_unstable();
        assert_eq!(reported, frames);
        // Every table is free, the root included; the pages are the
        // caller's.
        assert_eq!(ram.allocated_frames(), before - 1 + frames.len() as u64);
    }

    #[test]
    fn copy_to_copies_the_range_and_its_rights() {
        let (ram, mut parent) = setup();
        let mut child = PageTables::new(&ram).unwrap();
        // Two pages in one leaf table, one in another far off, one outside
        // the range.
        let pages = [0x1000, 0x3000, 0x40_0000_0000, 0x50_0000_0000];
        for va in pages {
            parent
                .map(&ram, va, ram.alloc_frame().unwrap(), RW)
                .unwrap();
        }
        let ro = PagePerm::User {
            write: false,
            exec: false,
        };
        let mut seen = Vec::new();
        parent
            .copy_to(&mut child, &ram, 0, 0x50_0000_0000, |va, page| {
                seen.push((va, page.perm));
                Copied {
                    here: ro,
                    child: if va == 0x3000 { RX } else { ro },
                }
            })
            .unwrap();
        assert_eq!(seen, [(0x1000, RW), (0x3000, RW), (0x40_0000_0000, RW)]);
        for va in &pages[..3] {
            let (here, there) = (
                parent.translate(&ram, *va).unwrap(),
                child.translate(&ram, *va).unwrap(),
            );
            assert_eq!(here.ipa, there.ipa);
            assert_eq!(here.perm, ro);
        }
        assert_eq!(child.translate(&ram, 0x3000).unwrap().perm, RX);
        assert_eq!(child.translate(&ram, 0x2000), None);
        assert_eq!(child.translate(&ram, 0x50_0000_0000), None, "past the end");
        assert_eq!(parent.translate(&ram, 0x50_0000_0000).unwrap().perm, RW);
    }

    #[test]
    fn copy_to_stops_when_out_of_memory() {
        let ram = GuestRam::new(RAM_BASE, 8 * PAGE_SIZE).unwrap();
        let mut parent = PageTables::new(&ram).unwrap();
        // Parent root + L2 + L3 + data frame (4), child root (1), two spares
        // (2): one frame remains, while the child's first page needs two tables.
        parent
            .map(&ram, 0x1000, ram.alloc_frame().unwrap(), RW)
            .unwrap();
        let mut child = PageTables::new(&ram).unwrap();
        let _spare1 = ram.alloc_frame().unwrap();
        let _spare2 = ram.alloc_frame().unwrap();
        let copied = parent.copy_to(&mut child, &ram, 0, 0x2000, |_, page| Copied {
            here: page.perm,
            child: page.perm,
        });
        assert_eq!(copied, Err(OutOfMemory));
        assert_eq!(child.translate(&ram, 0x1000), None);
    }

    #[test]
    #[should_panic(expected = "copying onto mapped page 0x1000")]
    fn copy_to_refuses_mapped_pages() {
        let (ram, mut parent) = setup();
        let mut child = PageTables::new(&ram).unwrap();
        parent
            .map(&ram, 0x1000, ram.alloc_frame().unwrap(), RW)
            .unwrap();
        child
            .map(&ram, 0x1000, ram.alloc_frame().unwrap(), RW)
            .unwrap();
        let _ = parent.copy_to(&mut child, &ram, 0, 0x2000, |_, page| Copied {
            here: page.perm,
            child: page.perm,
        });
    }

    #[test]
    fn replace_changes_the_frame_and_rights() {
        let (ram, mut pt) = setup();
        let (old, new) = (ram.alloc_frame().unwrap(), ram.alloc_frame().unwrap());
        assert_eq!(pt.replace(&ram, 0x1000, new, RX), None, "nothing mapped");
        assert_eq!(pt.translate(&ram, 0x1000), None);
        pt.map(&ram, 0x1000, old, RW).unwrap();
        assert_eq!(
            pt.replace(&ram, 0x1000, new, RX),
            Some(Translation { ipa: old, perm: RW })
        );
        assert_eq!(
            pt.translate(&ram, 0x1000),
            Some(Translation { ipa: new, perm: RX })
        );
    }

    #[test]
    #[should_panic(expected = "outside guest RAM")]
    fn released_tables_cannot_be_used() {
        let (ram, mut pt) = setup();
        pt.release(&ram, |_| {});
        let _ = pt.translate(&ram, 0x1000);
    }

    #[test]
    fn descriptor_bits_follow_the_architecture() {
        // Read-write user data: valid page, Normal memory, inner shareable,
        // accessed, not global, EL0 RW, never executable at either level.
        assert_eq!(RW.descriptor_bits(), 0x0060_0000_0000_0f47);
        // User code: EL0 read-only and executable, not executable at EL1.
        assert_eq!(RX.descriptor_bits(), 0x0020_0000_0000_0fc7);
        assert_eq!(
            PagePerm::KernelCode.descriptor_bits(),
            0x0040_0000_0000_0787
        );
        assert_eq!(
            PagePerm::KernelData.descriptor_bits(),
            0x0060_0000_0000_0707
        );
    }

    #[test]
    fn permissions_round_trip_through_descriptors() {
        for perm in [
            RW,
            RX,
            PagePerm::User {
                write: false,
                exec: false,
            },
            PagePerm::User {
                write: true,
                exec: true,
            },
            PagePerm::UserInaccessible,
            PagePerm::KernelCode,
            PagePerm::KernelData,
        ] {
            assert_eq!(PagePerm::from_descriptor(perm.descriptor_bits()), perm);
        }
    }

    #[test]
    fn map_translate_unmap() {
        let (ram, mut pt) = setup();
        let frame = ram.alloc_frame().unwrap();
        pt.map(&ram, 0x7000_0000, frame, RW).unwrap();

        let t = pt.translate(&ram, 0x7000_0123).expect("mapped");
        assert_eq!(
            t,
            Translation {
                ipa: frame,
                perm: RW
            }
        );
        assert_eq!(pt.translate(&ram, 0x7000_1000), None, "neighbouring page");
        assert_eq!(
            pt.map(&ram, 0x7000_0000, frame, RW),
            Err(MapError::AlreadyMapped)
        );

        assert_eq!(
            pt.unmap(&ram, 0x7000_0000),
            Some(Translation {
                ipa: frame,
                perm: RW
            })
        );
        assert_eq!(pt.translate(&ram, 0x7000_0000), None);
        assert_eq!(pt.unmap(&ram, 0x7000_0000), None);
    }

    #[test]
    fn tables_are_built_once_per_region() {
        let (ram, mut pt) = setup();
        let before = ram.allocated_frames();
        let frame = ram.alloc_frame().unwrap();
        pt.map(&ram, 0x4000_0000, frame, RW).unwrap();
        // Levels 2 and 3 were created, plus the data frame.
        assert_eq!(ram.allocated_frames(), before + 3);
        let frame2 = ram.alloc_frame().unwrap();
        pt.map(&ram, 0x4000_1000, frame2, RW).unwrap();
        assert_eq!(
            ram.allocated_frames(),
            before + 4,
            "same level-3 table reused"
        );
    }

    #[test]
    fn extreme_addresses_use_distinct_entries() {
        let (ram, mut pt) = setup();
        let low = ram.alloc_frame().unwrap();
        let high = ram.alloc_frame().unwrap();
        pt.map(&ram, 0, low, RW).unwrap();
        pt.map(&ram, USER_VA_END - PAGE_SIZE, high, RX).unwrap();
        assert_eq!(pt.translate(&ram, 0).unwrap().ipa, low);
        assert_eq!(pt.translate(&ram, USER_VA_END - 1).unwrap().ipa, high);
        assert_eq!(pt.translate(&ram, USER_VA_END), None);
    }

    #[test]
    fn protect_changes_rights_but_not_frame() {
        let (ram, mut pt) = setup();
        let frame = ram.alloc_frame().unwrap();
        pt.map(&ram, 0x1000_0000, frame, RW).unwrap();
        let old = pt.protect(&ram, 0x1000_0000, RX).unwrap();
        assert_eq!(old.perm, RW);
        assert_eq!(
            pt.translate(&ram, 0x1000_0000),
            Some(Translation {
                ipa: frame,
                perm: RX
            })
        );
        assert_eq!(pt.protect(&ram, 0x2000_0000, RX), None);
    }

    #[test]
    fn inaccessible_pages_keep_their_frame() {
        let (ram, mut pt) = setup();
        let frame = ram.alloc_frame().unwrap();
        pt.map(&ram, 0x5000_0000, frame, RW).unwrap();
        pt.protect(&ram, 0x5000_0000, PagePerm::UserInaccessible)
            .unwrap();
        let t = pt.translate(&ram, 0x5000_0000).expect("still recorded");
        assert_eq!(
            t,
            Translation {
                ipa: frame,
                perm: PagePerm::UserInaccessible
            }
        );
        // The hardware must see an invalid entry.
        assert_eq!(PagePerm::UserInaccessible.descriptor_bits() & DESC_VALID, 0);
        assert_eq!(
            pt.map(&ram, 0x5000_0000, frame, RW),
            Err(MapError::AlreadyMapped)
        );
        pt.protect(&ram, 0x5000_0000, RW).unwrap();
        assert_eq!(pt.unmap(&ram, 0x5000_0000).unwrap().ipa, frame);
    }

    #[test]
    fn downgrade_detection() {
        let rwx = PagePerm::User {
            write: true,
            exec: true,
        };
        let ro = PagePerm::User {
            write: false,
            exec: false,
        };
        assert!(RW.is_downgraded_by(ro));
        assert!(rwx.is_downgraded_by(RW));
        assert!(!ro.is_downgraded_by(RW), "adding rights needs no TLB flush");
        assert!(!RW.is_downgraded_by(RW));
        assert!(PagePerm::KernelData.is_downgraded_by(RW));
        assert!(RW.is_downgraded_by(PagePerm::UserInaccessible));
        assert!(
            !PagePerm::UserInaccessible.is_downgraded_by(RW),
            "no TLB entry can exist"
        );
    }

    #[test]
    #[should_panic(expected = "invalid page address")]
    fn rejects_unaligned_va() {
        let (ram, mut pt) = setup();
        let frame = ram.alloc_frame().unwrap();
        let _ = pt.map(&ram, 0x1001, frame, RW);
    }

    #[test]
    fn out_of_memory_is_reported() {
        let ram = GuestRam::new(RAM_BASE, 4 * PAGE_SIZE).unwrap();
        let mut pt = PageTables::new(&ram).unwrap();
        let frame = ram.alloc_frame().unwrap();
        let _spare = ram.alloc_frame().unwrap();
        // One frame remains, but a fresh region needs two tables (L2 and L3).
        assert_eq!(
            pt.map(&ram, 0x4000_0000, frame, RW),
            Err(MapError::OutOfMemory)
        );
    }

    #[test]
    fn next_present_skips_what_is_absent() {
        let (ram, mut pt) = setup();
        const GIB: u64 = 1 << 30;
        const TABLE: u64 = 2 << 20; // one level-3 table's reach
        let top = USER_VA_END - PAGE_SIZE;
        let pages = [
            0x4000_0000,                     // the first page of a table
            0x4000_0000 + TABLE - PAGE_SIZE, // its last
            0x4000_0000 + TABLE + 5 * PAGE_SIZE,
            7 * GIB + 3 * PAGE_SIZE, // under another level-1 entry
            top,
        ];
        for (i, &va) in pages.iter().enumerate() {
            pt.map(&ram, va, RAM_BASE + (i as u64 + 1) * PAGE_SIZE, RW)
                .unwrap();
        }
        let all: Vec<u64> = core::iter::successors(pt.next_present(&ram, 0, USER_VA_END), |&va| {
            pt.next_present(&ram, va + PAGE_SIZE, USER_VA_END)
        })
        .collect();
        assert_eq!(all, pages);
        // Limits are honoured at both ends.
        assert_eq!(pt.next_present(&ram, 0x4000_1000, pages[1]), None);
        assert_eq!(
            pt.next_present(&ram, 0x4000_1000, pages[1] + PAGE_SIZE),
            Some(pages[1])
        );
        assert_eq!(pt.next_present(&ram, pages[2] + PAGE_SIZE, 7 * GIB), None);
        // An unmapped page in a live table is passed over.
        pt.unmap(&ram, pages[0]).unwrap();
        assert_eq!(pt.next_present(&ram, 0, USER_VA_END), Some(pages[1]));
        assert_eq!(pt.next_present(&ram, top, u64::MAX), Some(top));
        // Past the top, nothing: the indices must not wrap to low pages.
        assert_eq!(pt.next_present(&ram, top + PAGE_SIZE, u64::MAX), None);
        assert_eq!(pt.next_present(&ram, 5, 5), None, "empty");
    }
}
