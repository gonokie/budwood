//! The virtual memory area (VMA) map: which address ranges a process has
//! mapped, with what protection.
//!
//! VMAs record intent; page table entries are created lazily when a page is
//! first touched. Adjacent VMAs with identical attributes are not merged:
//! merging only saves memory, and its absence never changes behavior.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound;
use std::sync::Arc;

use crate::shared::{Window, WriteMapGuard};
use crate::userfaultfd::Registration;

/// Memory protection, as in `mmap(2)` and `mprotect(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Prot {
    /// Readable.
    pub read: bool,
    /// Writable.
    pub write: bool,
    /// Executable.
    pub exec: bool,
}

const PROT_READ: u64 = 0x1;
const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;

impl Prot {
    /// No access.
    pub const NONE: Self = Self {
        read: false,
        write: false,
        exec: false,
    };
    /// Read-only.
    pub const R: Self = Self {
        read: true,
        write: false,
        exec: false,
    };
    /// Read-write.
    pub const RW: Self = Self {
        read: true,
        write: true,
        exec: false,
    };
    /// Read-execute.
    pub const RX: Self = Self {
        read: true,
        write: false,
        exec: true,
    };

    /// Decodes Linux `PROT_*` bits, rejecting unknown ones.
    pub fn from_linux(bits: u64) -> Option<Self> {
        (bits & !(PROT_READ | PROT_WRITE | PROT_EXEC) == 0).then_some(Self {
            read: bits & PROT_READ != 0,
            write: bits & PROT_WRITE != 0,
            exec: bits & PROT_EXEC != 0,
        })
    }

    /// Whether any access is allowed. AArch64 page tables cannot express
    /// write-only or execute-only user pages, so, as on Linux/arm64, write
    /// and execute both imply read.
    pub fn is_accessible(self) -> bool {
        self.read || self.write || self.exec
    }

    /// Whether this protection permits `access`.
    pub fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self.is_accessible(),
            Access::Write => self.write,
            Access::Exec => self.exec,
        }
    }

    /// The union of two protections.
    pub fn union(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
            exec: self.exec || other.exec,
        }
    }
}

/// A kind of memory access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// A load.
    Read,
    /// A store.
    Write,
    /// An instruction fetch.
    Exec,
}

/// What a VMA holds, for diagnostics and special handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaKind {
    /// Segments of the executable.
    Image,
    /// The `brk` heap.
    Heap,
    /// The main thread's stack.
    Stack,
    /// An anonymous `mmap`.
    Anonymous,
    /// A file `mmap`.
    File,
    /// The runtime's EL1 region, reserved so programs cannot map over it.
    Reserved,
    /// The page holding the `rt_sigreturn` trampoline.
    SigPage,
    /// The page holding the vDSO.
    Vdso,
}

/// The contents of a mapped file, as the address space needs them: pages
/// are copied in when first touched, unless there is a window to read them
/// through.
pub trait FileContents: fmt::Debug + Send + Sync {
    /// Reads into `buf` from `offset`, returning the number of bytes read (0
    /// at or past the end of the file).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;

    /// The path `/proc/self/maps` shows for the mapping.
    fn name(&self) -> &[u8];
}

/// Where a VMA's pages come from when first touched.
#[derive(Debug, Clone, Default)]
pub enum Backing {
    /// Zero-filled memory.
    #[default]
    Anonymous,
    /// A private copy of a file's contents. Pages past the end of the file
    /// raise `SIGBUS`, as on Linux.
    File {
        /// The file.
        file: Arc<dyn FileContents>,
        /// The file offset of the VMA's first page.
        offset: u64,
        /// The window that pages not written yet are read through, if there
        /// is one. It may have less of the file than the VMA.
        window: Option<Arc<Window>>,
    },
    /// A file's own pages, through a window (`MAP_SHARED`). Pages wholly
    /// past the end of the file raise `SIGBUS`.
    Shared {
        /// The window on the file, which covers the VMA.
        window: Arc<Window>,
        /// The file offset of the VMA's first page.
        offset: u64,
        /// Tracks a live writable shared mapping on files that care (memfds).
        write_guard: Option<WriteMapGuard>,
    },
}

impl Backing {
    /// Builds a [`Backing::Shared`], tracking a live writable mapping when
    /// `window` may write to its file.
    pub fn shared(window: Arc<Window>, offset: u64) -> Self {
        let write_guard = window
            .writable()
            .then(|| window.file().track_writable_map())
            .flatten();
        Self::Shared {
            window,
            offset,
            write_guard,
        }
    }

    /// The backing of the part of a VMA that starts `bytes` further in.
    pub fn advanced(&self, bytes: u64) -> Self {
        match self {
            Self::Anonymous => Self::Anonymous,
            Self::File {
                file,
                offset,
                window,
            } => Self::File {
                file: Arc::clone(file),
                offset: offset + bytes,
                window: window.clone(),
            },
            Self::Shared {
                window,
                offset,
                write_guard,
            } => Self::Shared {
                window: Arc::clone(window),
                offset: offset + bytes,
                write_guard: write_guard.clone(),
            },
        }
    }
}

impl PartialEq for Backing {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Anonymous, Self::Anonymous) => true,
            (
                Self::File {
                    file: a, offset: x, ..
                },
                Self::File {
                    file: b, offset: y, ..
                },
            ) => Arc::ptr_eq(a, b) && x == y,
            (
                Self::Shared {
                    window: a,
                    offset: x,
                    ..
                },
                Self::Shared {
                    window: b,
                    offset: y,
                    ..
                },
            ) => Arc::ptr_eq(a, b) && x == y,
            _ => false,
        }
    }
}

impl Eq for Backing {}

/// What `fork` does with a VMA, as `madvise(2)` sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ForkAdvice {
    /// `MADV_DONTFORK`: the child doesn't get the range at all.
    pub dont_copy: bool,
    /// `MADV_WIPEONFORK` (private anonymous memory only): the child gets the
    /// range, empty, so it reads as zeros.
    pub wipe: bool,
}

/// A `madvise(2)` advice that changes what `fork` does with a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkChange {
    /// `MADV_DONTFORK`.
    DontFork,
    /// `MADV_DOFORK`.
    DoFork,
    /// `MADV_WIPEONFORK`.
    WipeOnFork,
    /// `MADV_KEEPONFORK`.
    KeepOnFork,
}

impl ForkAdvice {
    fn apply(&mut self, change: ForkChange) {
        match change {
            ForkChange::DontFork => self.dont_copy = true,
            ForkChange::DoFork => self.dont_copy = false,
            ForkChange::WipeOnFork => self.wipe = true,
            ForkChange::KeepOnFork => self.wipe = false,
        }
    }
}

/// One mapped range, `start..end`, both page aligned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma {
    /// First address.
    pub start: u64,
    /// One past the last address.
    pub end: u64,
    /// Protection.
    pub prot: Prot,
    /// What the range holds.
    pub kind: VmaKind,
    /// Where its pages come from.
    pub backing: Backing,
    /// The name given to anonymous memory with `PR_SET_VMA_ANON_NAME`.
    pub name: Option<Arc<str>>,
    /// The userfaultfd that handles its missing pages, if any.
    pub uffd: Registration,
    /// What `fork` does with it.
    pub fork: ForkAdvice,
    /// Whether `mlock` locked it.
    pub locked: bool,
}

/// The range overlaps an existing VMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlap;

/// Part of the range is not mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotMapped;

/// Why [`VmaSet::set_name`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// Part of the range is not mapped.
    NotMapped,
    /// Part of the range maps a file.
    FileBacked,
}

/// A set of non-overlapping VMAs, keyed by start address.
#[derive(Debug, Default)]
pub struct VmaSet {
    vmas: BTreeMap<u64, Vma>,
}

impl VmaSet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The VMA containing `addr`.
    pub fn find(&self, addr: u64) -> Option<&Vma> {
        self.vmas
            .range(..=addr)
            .next_back()
            .map(|(_, vma)| vma)
            .filter(|vma| addr < vma.end)
    }

    /// Iterates over the VMAs in address order.
    pub fn iter(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.values()
    }

    /// Whether no VMA intersects `start..end`.
    pub fn is_free(&self, start: u64, end: u64) -> bool {
        debug_assert!(start < end);
        let previous_ends_before = self
            .vmas
            .range(..start)
            .next_back()
            .is_none_or(|(_, v)| v.end <= start);
        let none_starts_inside = self.vmas.range(start..end).next().is_none();
        previous_ends_before && none_starts_inside
    }

    /// Adds a VMA that must not overlap any existing one.
    pub fn insert(&mut self, vma: Vma) -> Result<(), Overlap> {
        assert!(vma.start < vma.end, "empty VMA {vma:?}");
        if !self.is_free(vma.start, vma.end) {
            return Err(Overlap);
        }
        let (start, end) = (vma.start, vma.end);
        self.vmas.insert(start, vma);
        self.merge(start, end);
        Ok(())
    }

    /// Whether `upper`, which must start where `lower` ends, can join it:
    /// Linux merges such neighbors when nothing distinguishes them, so
    /// toggling a page's protection back and forth leaves one VMA.
    fn mergeable(lower: &Vma, upper: &Vma) -> bool {
        debug_assert_eq!(lower.end, upper.start);
        let continuous = match (&lower.backing, &upper.backing) {
            (Backing::Anonymous, Backing::Anonymous) => true,
            (
                Backing::File {
                    file: a,
                    offset: x,
                    window: v,
                },
                Backing::File {
                    file: b,
                    offset: y,
                    window: w,
                },
            ) => Arc::ptr_eq(a, b) && v == w && x + (lower.end - lower.start) == *y,
            (
                Backing::Shared {
                    window: a,
                    offset: x,
                    ..
                },
                Backing::Shared {
                    window: b,
                    offset: y,
                    ..
                },
            ) => Arc::ptr_eq(a, b) && x + (lower.end - lower.start) == *y,
            _ => false,
        };
        continuous
            && lower.prot == upper.prot
            && lower.kind == upper.kind
            && lower.kind != VmaKind::Reserved
            && lower.name == upper.name
            && lower.uffd == upper.uffd
            && lower.fork == upper.fork
            && lower.locked == upper.locked
    }

    /// Merges what can be merged among the VMAs in `start..end` and the
    /// neighbors touching that range.
    fn merge(&mut self, start: u64, end: u64) {
        let first = self
            .vmas
            .range(..start)
            .next_back()
            .filter(|(_, v)| v.end == start)
            .map_or(start, |(&s, _)| s);
        let starts: Vec<u64> = self.vmas.range(first..=end).map(|(&s, _)| s).collect();
        let mut iter = starts.into_iter();
        let Some(mut lower) = iter.next() else {
            return;
        };
        for upper in iter {
            let (Some(a), Some(b)) = (self.vmas.get(&lower), self.vmas.get(&upper)) else {
                unreachable!("both were just listed");
            };
            if a.end == b.start && Self::mergeable(a, b) {
                let end = b.end;
                self.vmas.remove(&upper);
                self.vmas.get_mut(&lower).expect("listed").end = end;
            } else {
                lower = upper;
            }
        }
    }

    /// Splits the VMA containing `addr`, if any, so that a VMA starts at
    /// `addr`.
    fn split_at(&mut self, addr: u64) {
        let Some(vma) = self.find(addr).cloned() else {
            return;
        };
        if vma.start == addr {
            return;
        }
        let upper = Vma {
            start: addr,
            backing: vma.backing.advanced(addr - vma.start),
            ..vma.clone()
        };
        self.vmas.insert(vma.start, Vma { end: addr, ..vma });
        self.vmas.insert(addr, upper);
    }

    /// Removes everything in `start..end`, splitting VMAs that straddle the
    /// edges. Holes in the range are allowed, as with `munmap(2)`.
    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.split_at(start);
        self.split_at(end);
        let doomed: Vec<u64> = self.vmas.range(start..end).map(|(&s, _)| s).collect();
        for s in doomed {
            self.vmas.remove(&s);
        }
    }

    /// Sets the protection of `start..end`, which must be fully mapped, as
    /// with `mprotect(2)`. Returns the VMAs that were changed, with their old
    /// protection, so the caller can update page tables.
    pub fn protect(&mut self, start: u64, end: u64, prot: Prot) -> Result<Vec<Vma>, NotMapped> {
        if !self.is_fully_mapped(start, end) {
            return Err(NotMapped);
        }
        self.split_at(start);
        self.split_at(end);
        let mut old = Vec::new();
        for (_, vma) in self.vmas.range_mut(start..end) {
            old.push(vma.clone());
            vma.prot = prot;
        }
        self.merge(start, end);
        Ok(old)
    }

    /// Names the anonymous VMAs in `start..end`, which must be fully mapped
    /// (`None` clears the name). Fails without changing anything if a VMA
    /// in the range maps a file, shared or not.
    pub fn set_name(
        &mut self,
        start: u64,
        end: u64,
        name: Option<&Arc<str>>,
    ) -> Result<(), NameError> {
        if !self.is_fully_mapped(start, end) {
            return Err(NameError::NotMapped);
        }
        if self
            .overlapping(start, end)
            .any(|v| !matches!(v.backing, Backing::Anonymous))
        {
            return Err(NameError::FileBacked);
        }
        self.split_at(start);
        self.split_at(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.name = name.cloned();
        }
        self.merge(start, end);
        Ok(())
    }

    /// Changes what `fork` does with the VMAs in `start..end` (holes are
    /// skipped), splitting those that straddle the edges.
    pub fn advise_fork(&mut self, start: u64, end: u64, change: ForkChange) {
        self.split_at(start);
        self.split_at(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.fork.apply(change);
        }
        self.merge(start, end);
    }

    /// Locks or unlocks the VMAs in `start..end` (holes are skipped),
    /// splitting those that straddle the edges.
    pub fn set_locked(&mut self, start: u64, end: u64, locked: bool) {
        self.split_at(start);
        self.split_at(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.locked = locked;
        }
        self.merge(start, end);
    }

    /// Registers the VMAs in `start..end` with `uffd` (holes are skipped),
    /// splitting those that straddle the edges.
    pub fn set_registration(&mut self, start: u64, end: u64, uffd: &Registration) {
        self.split_at(start);
        self.split_at(end);
        for (_, vma) in self.vmas.range_mut(start..end) {
            vma.uffd = uffd.clone();
        }
        self.merge(start, end);
    }

    /// The VMAs that intersect `start..end`.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Vma> {
        let first = if start < end {
            self.vmas
                .range(..start)
                .next_back()
                .filter(|(_, v)| v.end > start)
                .map_or(start, |(&s, _)| s)
        } else {
            end
        };
        self.vmas.range(first..end).map(|(_, vma)| vma)
    }

    /// Whether every address in `start..end` belongs to some VMA.
    pub fn is_fully_mapped(&self, start: u64, end: u64) -> bool {
        let mut cursor = start;
        while cursor < end {
            match self.find(cursor) {
                Some(vma) => cursor = vma.end,
                None => return false,
            }
        }
        true
    }

    /// Finds the highest free, `len`-byte range that lies within
    /// `lowest..highest`, like Linux's top-down `mmap` allocator.
    pub fn find_free_top_down(&self, len: u64, lowest: u64, highest: u64) -> Option<u64> {
        let mut gap_end = highest;
        // Walk VMAs from the top; each VMA ends a candidate gap above it.
        let mut iter = self
            .vmas
            .range((Bound::Unbounded, Bound::Excluded(highest)))
            .rev();
        loop {
            let (gap_start, next_end) = match iter.next() {
                Some((_, vma)) => (vma.end.min(gap_end), vma.start),
                None => (lowest, lowest),
            };
            let gap_start = gap_start.max(lowest);
            if gap_end >= gap_start && gap_end - gap_start >= len {
                return Some(gap_end - len);
            }
            if next_end <= lowest {
                return None;
            }
            gap_end = gap_end.min(next_end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::to_usize;

    fn vma(start: u64, end: u64, prot: Prot) -> Vma {
        Vma {
            start,
            end,
            prot,
            kind: VmaKind::Anonymous,
            backing: Backing::Anonymous,
            name: None,
            uffd: Registration::default(),
            fork: ForkAdvice::default(),
            locked: false,
        }
    }

    fn ranges(set: &VmaSet) -> Vec<(u64, u64)> {
        set.iter().map(|v| (v.start, v.end)).collect()
    }

    #[test]
    fn prot_decoding() {
        assert_eq!(Prot::from_linux(0x3), Some(Prot::RW));
        assert_eq!(Prot::from_linux(0), Some(Prot::NONE));
        assert_eq!(Prot::from_linux(0x8), None, "unknown bits are rejected");
        assert!(
            Prot {
                write: true,
                ..Prot::NONE
            }
            .allows(Access::Read),
            "write implies read"
        );
        assert!(!Prot::R.allows(Access::Write));
        assert!(!Prot::RW.allows(Access::Exec));
        assert!(!Prot::NONE.allows(Access::Read));
        assert_eq!(Prot::R.union(Prot::RX), Prot::RX);
    }

    #[test]
    fn compatible_neighbors_merge() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x2000, Prot::RW)).unwrap();
        set.insert(vma(0x3000, 0x4000, Prot::RW)).unwrap();
        set.insert(vma(0x2000, 0x3000, Prot::RW)).unwrap();
        assert_eq!(
            ranges(&set),
            [(0x1000, 0x4000)],
            "filling the gap joins all three"
        );

        // Toggling a page's protection splits and then rejoins, which is
        // what lets Bionic's atexit array grow with mremap afterwards.
        set.protect(0x2000, 0x3000, Prot::R).unwrap();
        assert_eq!(
            ranges(&set),
            [(0x1000, 0x2000), (0x2000, 0x3000), (0x3000, 0x4000)]
        );
        set.protect(0x2000, 0x3000, Prot::RW).unwrap();
        assert_eq!(ranges(&set), [(0x1000, 0x4000)]);

        // A different protection, kind or backing keeps neighbors apart.
        set.insert(vma(0x4000, 0x5000, Prot::R)).unwrap();
        set.insert(Vma {
            kind: VmaKind::Heap,
            ..vma(0x5000, 0x6000, Prot::R)
        })
        .unwrap();
        set.insert(Vma {
            kind: VmaKind::Reserved,
            ..vma(0x6000, 0x7000, Prot::R)
        })
        .unwrap();
        set.insert(Vma {
            kind: VmaKind::Reserved,
            ..vma(0x7000, 0x8000, Prot::R)
        })
        .unwrap();
        assert_eq!(
            ranges(&set),
            [
                (0x1000, 0x4000),
                (0x4000, 0x5000),
                (0x5000, 0x6000),
                (0x6000, 0x7000),
                (0x7000, 0x8000)
            ]
        );
    }

    #[test]
    fn file_neighbors_merge_only_when_their_offsets_continue() {
        #[derive(Debug)]
        struct Empty;
        impl FileContents for Empty {
            fn read_at(&self, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn name(&self) -> &[u8] {
                b"/empty"
            }
        }
        let file: Arc<dyn FileContents> = Arc::new(Empty);
        let mapping = |start, end, offset| Vma {
            kind: VmaKind::File,
            backing: Backing::File {
                file: Arc::clone(&file),
                offset,
                window: None,
            },
            ..vma(start, end, Prot::R)
        };
        let mut set = VmaSet::new();
        set.insert(mapping(0x1000, 0x2000, 0)).unwrap();
        set.insert(mapping(0x2000, 0x3000, 0x1000)).unwrap();
        set.insert(mapping(0x3000, 0x4000, 0x5000)).unwrap();
        let other: Arc<dyn FileContents> = Arc::new(Empty);
        set.insert(Vma {
            backing: Backing::File {
                file: other,
                offset: 0x6000,
                window: None,
            },
            ..mapping(0x4000, 0x5000, 0)
        })
        .unwrap();
        assert_eq!(
            ranges(&set),
            [(0x1000, 0x3000), (0x3000, 0x4000), (0x4000, 0x5000)]
        );
        // The merged VMA still reads the right part of the file when split.
        set.protect(0x2000, 0x3000, Prot::RW).unwrap();
        assert_eq!(
            set.find(0x2000).unwrap().backing,
            mapping(0x2000, 0x3000, 0x1000).backing
        );
    }

    #[test]
    fn names_split_and_skip_files() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x4000, Prot::RW)).unwrap();
        let name: Arc<str> = Arc::from("scudo:primary");
        set.set_name(0x2000, 0x3000, Some(&name)).unwrap();
        let names: Vec<_> = set.iter().map(|v| v.name.as_deref()).collect();
        assert_eq!(names, [None, Some("scudo:primary"), None]);
        set.set_name(0x2000, 0x3000, None).unwrap();
        assert!(set.iter().all(|v| v.name.is_none()));
        assert_eq!(
            ranges(&set),
            [(0x1000, 0x4000)],
            "unnamed again, the pieces merge"
        );
        assert_eq!(
            set.set_name(0x3000, 0x5000, Some(&name)),
            Err(NameError::NotMapped)
        );
        #[derive(Debug)]
        struct Empty;
        impl FileContents for Empty {
            fn read_at(&self, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
            fn name(&self) -> &[u8] {
                b"/empty"
            }
        }
        set.insert(Vma {
            backing: Backing::File {
                file: Arc::new(Empty),
                offset: 0,
                window: None,
            },
            ..vma(0x4000, 0x5000, Prot::R)
        })
        .unwrap();
        assert_eq!(
            set.set_name(0x1000, 0x5000, Some(&name)),
            Err(NameError::FileBacked)
        );
        assert!(set.iter().all(|v| v.name.is_none()), "nothing changed");
    }

    #[test]
    fn insert_rejects_overlap() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x3000, Prot::RW)).unwrap();
        assert_eq!(set.insert(vma(0x2000, 0x4000, Prot::RW)), Err(Overlap));
        assert_eq!(set.insert(vma(0x0, 0x1001, Prot::RW)), Err(Overlap));
        set.insert(vma(0x3000, 0x4000, Prot::R)).unwrap();
        set.insert(vma(0x0, 0x1000, Prot::R)).unwrap();
        assert_eq!(
            ranges(&set),
            vec![(0, 0x1000), (0x1000, 0x3000), (0x3000, 0x4000)]
        );
    }

    #[test]
    fn find_respects_half_open_ranges() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x3000, Prot::RW)).unwrap();
        assert!(set.find(0xfff).is_none());
        assert_eq!(set.find(0x1000).unwrap().start, 0x1000);
        assert_eq!(set.find(0x2fff).unwrap().start, 0x1000);
        assert!(set.find(0x3000).is_none());
    }

    #[test]
    fn remove_splits_straddling_vmas() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x5000, Prot::RW)).unwrap();
        set.remove(0x2000, 0x3000);
        assert_eq!(ranges(&set), vec![(0x1000, 0x2000), (0x3000, 0x5000)]);
        // Holes in the range are fine.
        set.remove(0x0, 0x10000);
        assert!(ranges(&set).is_empty());
    }

    #[test]
    fn protect_requires_full_coverage_and_splits() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x4000, Prot::RW)).unwrap();
        assert_eq!(set.protect(0x3000, 0x5000, Prot::R), Err(NotMapped));
        assert_eq!(
            ranges(&set),
            vec![(0x1000, 0x4000)],
            "failed protect changes nothing"
        );

        let old = set.protect(0x2000, 0x3000, Prot::R).unwrap();
        assert_eq!(old, vec![vma(0x2000, 0x3000, Prot::RW)]);
        assert_eq!(
            ranges(&set),
            vec![(0x1000, 0x2000), (0x2000, 0x3000), (0x3000, 0x4000)]
        );
        assert_eq!(set.find(0x2800).unwrap().prot, Prot::R);
        assert_eq!(set.find(0x3800).unwrap().prot, Prot::RW);
    }

    #[test]
    fn top_down_search() {
        let mut set = VmaSet::new();
        assert_eq!(
            set.find_free_top_down(0x1000, 0x1000, 0x10000),
            Some(0xf000)
        );
        set.insert(vma(0xe000, 0x10000, Prot::RW)).unwrap();
        assert_eq!(
            set.find_free_top_down(0x1000, 0x1000, 0x10000),
            Some(0xd000)
        );
        set.insert(vma(0x3000, 0xd000, Prot::RW)).unwrap();
        // Only 0x1000..0x3000 is left.
        assert_eq!(
            set.find_free_top_down(0x2000, 0x1000, 0x10000),
            Some(0x1000)
        );
        assert_eq!(set.find_free_top_down(0x3000, 0x1000, 0x10000), None);
        // VMAs above `highest` are ignored, as are gaps below `lowest`.
        assert_eq!(set.find_free_top_down(0x1000, 0x2000, 0x3000), Some(0x2000));
    }

    #[test]
    fn top_down_search_handles_vma_straddling_highest() {
        let mut set = VmaSet::new();
        set.insert(vma(0x8000, 0x20000, Prot::RW)).unwrap();
        assert_eq!(
            set.find_free_top_down(0x1000, 0x1000, 0x10000),
            Some(0x7000)
        );
    }

    /// Randomized check of `find_free_top_down` against a page-by-page model.
    #[test]
    fn top_down_search_matches_model() {
        const PAGES: u64 = 64;
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..500 {
            let mut set = VmaSet::new();
            let mut used = [false; to_usize(PAGES)];
            for _ in 0..(next() % 8) {
                let start = next() % PAGES;
                let len = 1 + next() % 6;
                let end = (start + len).min(PAGES);
                if set
                    .insert(vma(start * 0x1000, end * 0x1000, Prot::RW))
                    .is_ok()
                {
                    used[to_usize(start)..to_usize(end)].fill(true);
                }
            }
            let len = 1 + next() % 8;
            let lowest = next() % 16;
            let highest = PAGES - next() % 16;
            let expected = (lowest..=highest.saturating_sub(len))
                .rev()
                .find(|&p| (p..p + len).all(|q| !used[to_usize(q)]))
                .map(|p| p * 0x1000);
            assert_eq!(
                set.find_free_top_down(len * 0x1000, lowest * 0x1000, highest * 0x1000),
                expected,
                "len {len} in {lowest}..{highest}, used {used:?}"
            );
        }
    }

    #[test]
    fn empty_ranges_do_not_yield_split_or_panic() {
        let mut set = VmaSet::new();
        set.insert(vma(0x1000, 0x4000, Prot::RW)).unwrap();
        assert_eq!(set.overlapping(0x2000, 0x2000).count(), 0);
        assert_eq!(set.overlapping(0x3000, 0x2000).count(), 0);
        set.remove(0x2000, 0x2000);
        assert_eq!(set.iter().count(), 1, "empty remove must not split");
        // Advising an unmapped range must not panic in merge().
        set.advise_fork(0x8000, 0x9000, ForkChange::DontFork);
        assert_eq!(set.iter().count(), 1);
    }

    #[test]
    fn shared_backing_equality_and_merging() {
        use crate::fs::OpenFile;
        use crate::layout::HOST_PAGE_SIZE;
        use crate::shared::{WindowSpace, testing::Recorder};

        let file = Arc::new(OpenFile::memfd(b"m", 0o600, 0).unwrap());
        file.truncate(HOST_PAGE_SIZE).unwrap();
        let space = WindowSpace::new(Box::new(Recorder::default()));
        let window = space.open(file.clone(), 0, HOST_PAGE_SIZE, true).unwrap();

        let a = Backing::shared(Arc::clone(&window), 0);
        let b = Backing::shared(Arc::clone(&window), 0);
        let c = Backing::shared(Arc::clone(&window), 0x1000);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, Backing::Anonymous);

        let mut set = VmaSet::new();
        set.insert(Vma {
            backing: a,
            kind: VmaKind::File,
            ..vma(0x1000, 0x2000, Prot::RW)
        })
        .unwrap();
        set.insert(Vma {
            backing: c,
            kind: VmaKind::File,
            ..vma(0x2000, 0x3000, Prot::RW)
        })
        .unwrap();
        assert_eq!(ranges(&set), vec![(0x1000, 0x3000)]);
        drop(b);
        assert!(file.is_writably_mapped());
        set.remove(0x1000, 0x3000);
        assert!(!file.is_writably_mapped());
    }
}
