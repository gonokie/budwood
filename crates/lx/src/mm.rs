//! A process address space: the VMA map, the page tables that implement it,
//! and the guest RAM behind them.
//!
//! Memory is demand paged. Mapping only records a VMA; the first access
//! faults, and [`AddressSpace::handle_fault`] gives the page a frame: zeroed
//! for anonymous memory, or filled from the file for a file mapping (a
//! private copy, so later writes stay in the process).
//!
//! The guest caches translations in its TLBs (tagged by this address space's
//! ASID) and instructions in its I-cache, and only the guest can
//! invalidate them. Whenever a change could leave either stale (a translation
//! removed or weakened, or a frame newly mapped executable), the address space
//! records whether only the TLB or also the I-cache must be invalidated, and
//! the caller must have the guest run that invalidation before it resumes (see
//! [`AddressSpace::take_flush_request`]).
//!
//! With several vCPUs, another one may still hold a stale translation to a
//! frame that was just unmapped until the broadcast invalidation runs, so
//! unmapped frames are not reused until then: they travel in the [`Flush`]
//! and return to the allocator through [`AddressSpace::finish_flush`].

use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::asid::{Asid, Asids, Switch};
use crate::errno::Errno;
use crate::layout::{
    HOST_PAGE_SIZE, MMAP_MIN_ADDR, MMAP_TOP, PAGE_SIZE, USER_VA_END, align_down, align_up,
    is_page_aligned, to_usize,
};
use crate::mem::{GuestRam, OutOfMemory};
use crate::mmu::{Copied, MapError, PagePerm, PageTables};
use crate::shared::{SharedFile, Window, WindowSpace};
use crate::userfaultfd::{Registration, Userfaultfd};
use crate::vma::{
    Access, Backing, FileContents, ForkAdvice, ForkChange, NameError, Prot, Vma, VmaKind, VmaSet,
};

/// Where to place a new mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Anywhere; prefer this address if it is free (0 for no preference).
    Hint(u64),
    /// Exactly here, replacing anything already mapped (`MAP_FIXED`).
    Fixed(u64),
    /// Exactly here, failing with `EEXIST` if anything is mapped
    /// (`MAP_FIXED_NOREPLACE`).
    FixedNoReplace(u64),
}

/// Where `mremap` may put the resized mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remap {
    /// Only where it is (no `MREMAP_MAYMOVE`).
    InPlace,
    /// Anywhere (`MREMAP_MAYMOVE`).
    MayMove,
    /// Exactly here, replacing anything mapped (`MREMAP_FIXED`).
    Fixed(u64),
}

/// The result of a page fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The page is now accessible; the faulting instruction can be retried.
    Resolved,
    /// The access is not allowed; the process gets `SIGSEGV`.
    Segv(SegvCode),
    /// The page lies wholly past the end of its file, or the file cannot be
    /// read, or it is missing from a range a userfaultfd handles with
    /// `SIGBUS`; the process gets `SIGBUS`.
    Bus,
    /// The page is missing from a range this userfaultfd handles: the
    /// thread waits for it, then retries.
    Userfault(Arc<Userfaultfd>),
}

/// What fills missing pages in a userfaultfd range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fill {
    /// A copy of the memory at this address (`UFFDIO_COPY`).
    Copy(u64),
    /// Zeros (`UFFDIO_ZEROPAGE`).
    Zeros,
}

/// Why a page could not be given a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PopulateError {
    OutOfMemory,
    /// Past the end of the backing file, or a read error.
    Bus,
}

impl PopulateError {
    /// What a system call that needs the page returns.
    fn errno(self) -> Errno {
        match self {
            Self::OutOfMemory => Errno::ENOMEM,
            Self::Bus => Errno::EFAULT,
        }
    }
}

impl From<OutOfMemory> for PopulateError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// The `si_code` of a `SIGSEGV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegvCode {
    /// No mapping at the address (`SEGV_MAPERR`).
    MapErr,
    /// The mapping forbids the access (`SEGV_ACCERR`).
    AccErr,
}

/// The page permissions that implement a VMA protection.
fn page_perm(prot: Prot) -> PagePerm {
    if prot.is_accessible() {
        PagePerm::User {
            write: prot.write,
            exec: prot.exec,
        }
    } else {
        PagePerm::UserInaccessible
    }
}

/// Validates a page-aligned user range, returning its end.
fn user_range(addr: u64, len: u64) -> Option<u64> {
    let end = addr.checked_add(len)?;
    (is_page_aligned(addr) && is_page_aligned(len) && len > 0 && end <= USER_VA_END).then_some(end)
}

/// Validates a userfaultfd range as Linux's `validate_range` does, returning
/// its end. Only `dst` ranges must start on a page.
pub fn userfault_range(start: u64, len: u64, aligned: bool) -> Result<u64, Errno> {
    let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
    let valid = (!aligned || is_page_aligned(start))
        && is_page_aligned(len)
        && len > 0
        && start >= MMAP_MIN_ADDR
        && end <= USER_VA_END;
    if valid { Ok(end) } else { Err(Errno::EINVAL) }
}

/// Whether a userfaultfd may handle `vma`'s missing pages: private
/// anonymous memory only.
fn can_userfault(vma: &Vma) -> bool {
    matches!(vma.backing, Backing::Anonymous)
        && !matches!(
            vma.kind,
            VmaKind::Reserved | VmaKind::SigPage | VmaKind::Vdso
        )
}

/// How many bytes around a page of a file read for the first time are mapped
/// with it, if the file is read through a window: what Linux does, as what is
/// next to it is likely to be read too.
const FAULT_AROUND: u64 = 16 * PAGE_SIZE;

/// The memory behind a page, for a copy.
#[derive(Debug, Clone)]
enum Memory {
    /// A frame of guest RAM.
    Frame(u64),
    /// A page of a shared file, in host memory.
    Host(NonNull<u8>),
    /// The page of a file at this offset, mapped private and not written. It
    /// is read from the file, as another program may cut that short.
    File(Arc<dyn FileContents>, u64),
}

/// How a user copy treats the VMA's protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// On behalf of the process: the protection must allow the access.
    User(Access),
    /// On behalf of the runtime (loading a program): any user VMA is
    /// writable.
    Loader,
}

/// What invalidation the guest must run before it resumes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingFlush {
    /// Nothing is stale.
    None,
    /// Only TLB entries for this address space's ASID may be stale.
    Tlb,
    /// Both TLB entries and the instruction cache may be stale.
    TlbAndIcache,
}

/// How many bytes of its mappings a process has in memory, by what they
/// map, as `/proc/<pid>/status` breaks its resident set down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResidentSet {
    /// Private anonymous memory.
    pub anonymous: u64,
    /// Files' pages. A private mapping's are here even once written, which
    /// lx does not see.
    pub file: u64,
    /// Shared memory with no file of its own: memfds and shared anonymous
    /// mappings.
    pub shared_memory: u64,
}

impl ResidentSet {
    /// All of it.
    pub fn total(self) -> u64 {
        self.anonymous + self.file + self.shared_memory
    }
}

/// A process address space.
#[derive(Debug)]
pub struct AddressSpace {
    ram: Arc<GuestRam>,
    tables: PageTables,
    asid: Asid,
    vmas: VmaSet,
    brk_start: u64,
    brk: u64,
    /// How many of the program's pages are present, and the most that
    /// ever were.
    resident: u64,
    peak_resident: u64,
    pending_flush: PendingFlush,
    /// The last flush taken, the last known to have been performed, and
    /// the last taken that covers the I-cache, counting from 1. Each covers
    /// every change before it was taken.
    last_flush: u64,
    performed_flush: u64,
    last_icache_flush: u64,
    /// Frames unmapped since the last flush request, not yet reusable.
    retired: Vec<u64>,
    /// Where windows on shared files go, once the runtime says how: the
    /// VM's window space, which other address spaces share.
    windows: Option<Arc<WindowSpace>>,
    /// The windows that VMAs use.
    open_windows: Vec<Arc<Window>>,
    /// Windows no VMA uses since the last flush request, still mapped.
    retired_windows: Vec<Arc<Window>>,
}

impl Drop for AddressSpace {
    /// Returns every frame the address space holds to the guest RAM it
    /// shares with others. Its threads have stopped, so no vCPU still uses
    /// its translations. Its windows close as it lets go of them, unless
    /// another address space still uses them.
    fn drop(&mut self) {
        let ram = Arc::clone(&self.ram);
        // Windows and the runtime's own pages are not guest RAM.
        self.tables.release(&ram, |frame| {
            if ram.contains(frame) {
                ram.free_frame(frame);
            }
        });
        for frame in self.retired.drain(..) {
            ram.free_frame(frame);
        }
    }
}

/// A TLB (and optionally I-cache) invalidation the guest must perform before
/// it resumes, with the frames and windows that become free once it has.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the frames return to the allocator only through finish_flush"]
pub struct Flush {
    /// Which of the address space's flushes it is.
    number: u64,
    frames: Vec<u64>,
    windows: Vec<Arc<Window>>,
    icache: bool,
}

impl Flush {
    /// Whether the instruction cache must be invalidated along with this
    /// address space's TLB entries (a frame was newly mapped or made
    /// executable).
    pub fn needs_icache(&self) -> bool {
        self.icache
    }

    /// Which of its address space's flushes it is, for
    /// [`AddressSpace::take_flush_request`].
    pub fn number(&self) -> u64 {
        self.number
    }

    /// Combines another unperformed flush into this one so neither set of
    /// frames or windows (nor any required I-cache invalidation) is lost if a
    /// second flush is scheduled before the first runs.
    pub fn extend(&mut self, other: Self) {
        self.number = self.number.max(other.number);
        self.frames.extend(other.frames);
        self.windows.extend(other.windows);
        self.icache |= other.icache;
    }
}

impl AddressSpace {
    /// Creates an empty address space whose memory comes from `ram`, which
    /// other address spaces may share.
    pub fn new(ram: Arc<GuestRam>) -> Result<Self, OutOfMemory> {
        let tables = PageTables::new(&ram)?;
        Ok(Self {
            ram,
            tables,
            asid: Asid::default(),
            vmas: VmaSet::new(),
            brk_start: 0,
            brk: 0,
            resident: 0,
            peak_resident: 0,
            pending_flush: PendingFlush::None,
            last_flush: 0,
            performed_flush: 0,
            last_icache_flush: 0,
            retired: Vec::new(),
            windows: None,
            open_windows: Vec::new(),
            retired_windows: Vec::new(),
        })
    }

    /// Sets the window space shared files are mapped through: the VM's,
    /// shared with its other address spaces. Until then, files cannot be
    /// mapped shared.
    pub fn set_window_space(&mut self, space: Arc<WindowSpace>) {
        self.windows = Some(space);
    }

    /// The guest RAM backing this address space.
    pub fn ram(&self) -> &GuestRam {
        &self.ram
    }

    /// What CPU number `cpu` does to run in this address space.
    pub(crate) fn take_on(&mut self, asids: &Asids, cpu: usize) -> Switch {
        let flush_all;
        (self.asid, flush_all) = asids.take_on(cpu, self.asid);
        Switch {
            ttbr0: self.translation_table_base(),
            flush_all,
        }
    }

    /// The value for `TTBR0_EL1`: the ASID, which is 0 before a CPU takes the
    /// address space on, from bit 48 and the root page table's guest physical
    /// address in bits \[47:0\].
    pub fn translation_table_base(&self) -> u64 {
        let root = self.tables.root();
        debug_assert_eq!(root >> 48, 0, "table root must fit in 48 bits");
        (u64::from(self.asid.number()) << 48) + root
    }

    /// The mapped ranges, in address order.
    pub fn vmas(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.iter()
    }

    /// The mapped range containing `addr`, if any.
    pub fn vma_at(&self, addr: u64) -> Option<&Vma> {
        self.vmas.find(addr)
    }

    fn request_tlb_flush(&mut self) {
        if self.pending_flush == PendingFlush::None {
            self.pending_flush = PendingFlush::Tlb;
        }
    }

    fn request_icache_flush(&mut self) {
        self.pending_flush = PendingFlush::TlbAndIcache;
    }

    /// Whether a thread that last performed flush `seen` needs to flush the TLB
    /// (and possibly I-cache) before resuming guest code.
    pub fn needs_flush(&self, seen: u64) -> bool {
        self.pending_flush != PendingFlush::None || self.last_flush > self.performed_flush.max(seen)
    }

    /// Returns the invalidation the guest must perform before a thread
    /// resumes, if any, and clears the request. Once the guest has performed
    /// it (the vCPU that ran the flush exits again), pass it to
    /// [`AddressSpace::finish_flush`].
    ///
    /// `seen` is the [`Flush::number`] of the last flush this thread took,
    /// or 0. A flush another thread took since may not have been performed
    /// yet, and until it is, this thread could read a page where it was
    /// before: the thread flushes for itself then.
    pub fn take_flush_request(&mut self, seen: u64) -> Option<Flush> {
        let pending = core::mem::replace(&mut self.pending_flush, PendingFlush::None);
        debug_assert!(
            pending != PendingFlush::None
                || (self.retired.is_empty() && self.retired_windows.is_empty())
        );
        if pending != PendingFlush::None {
            self.last_flush += 1;
        } else if self.last_flush <= self.performed_flush.max(seen) {
            return None;
        }
        if pending == PendingFlush::TlbAndIcache {
            self.last_icache_flush = self.last_flush;
        }
        // Once performed, it stands for every flush up to it, so it covers
        // the I-cache if one yet to be performed does.
        let icache = self.last_icache_flush > self.performed_flush;
        Some(Flush {
            number: self.last_flush,
            frames: core::mem::take(&mut self.retired),
            windows: core::mem::take(&mut self.retired_windows),
            icache,
        })
    }

    /// Frees the frames, and closes the windows, of a flush the guest has
    /// performed.
    pub fn finish_flush(&mut self, flush: Flush) {
        self.performed_flush = self.performed_flush.max(flush.number);
        for frame in flush.frames {
            self.ram.free_frame(frame);
        }
        // Each closes now unless another address space still uses it.
        drop(flush.windows);
    }

    /// Returns an unperformed flush to the address space (for example, when
    /// the thread that took it exits before running the invalidation) so the
    /// next thread performs it or drop releases the frames.
    pub fn return_flush(&mut self, flush: Flush) {
        if flush.icache {
            self.request_icache_flush();
        } else {
            self.request_tlb_flush();
        }
        self.retired.extend(flush.frames);
        self.retired_windows.extend(flush.windows);
    }

    /// Shuts down the window space, for when the VM is about to go: every
    /// window leaves guest physical memory, for this address space and
    /// every other that shares the space. The mappings stay, but the guest
    /// can no longer reach them.
    pub fn close_windows(&mut self) {
        if let Some(space) = self.windows.take() {
            space.shut_down();
        }
        self.open_windows.clear();
        self.retired_windows.clear();
    }

    /// Maps `len` bytes of `file` from `offset`, shared, and returns the
    /// address, as `mmap(2)` with `MAP_SHARED` does. The mapping may be
    /// made writable only if `writable`: the file is open for writing.
    pub fn map_shared(
        &mut self,
        placement: Placement,
        len: u64,
        prot: Prot,
        file: Arc<dyn SharedFile>,
        offset: u64,
        writable: bool,
    ) -> Result<u64, Errno> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        let window = self.open_window(file, offset, len, writable)?;
        let backing = Backing::shared(Arc::clone(&window), offset);
        match self.map(placement, len, prot, VmaKind::File, backing) {
            Ok(addr) => {
                self.open_windows.push(window);
                Ok(addr)
            }
            // Nothing translates to it yet: it closes as it goes.
            Err(error) => Err(error),
        }
    }

    /// Maps `len` bytes of `file` from `offset`, private, and returns the
    /// address, as `mmap(2)` with `MAP_PRIVATE` does.
    pub fn map_file<F: FileContents + SharedFile + 'static>(
        &mut self,
        placement: Placement,
        len: u64,
        prot: Prot,
        file: Arc<F>,
        offset: u64,
    ) -> Result<u64, Errno> {
        let windows = self.windows.as_ref();
        let backing = Backing::File {
            window: windows.and_then(|w| w.of_file(&file, offset, len)),
            file,
            offset,
        };
        self.map(placement, len, prot, VmaKind::File, backing)
    }

    /// Opens a window on `offset..offset + len` of `file`, rounded out to
    /// host pages.
    fn open_window(
        &mut self,
        file: Arc<dyn SharedFile>,
        offset: u64,
        len: u64,
        writable: bool,
    ) -> Result<Arc<Window>, Errno> {
        let end = offset.checked_add(len).ok_or(Errno::EOVERFLOW)?;
        let first = align_down(offset, HOST_PAGE_SIZE);
        let last = align_up(end, HOST_PAGE_SIZE).ok_or(Errno::EOVERFLOW)?;
        self.windows
            .as_ref()
            .ok_or(Errno::ENODEV)?
            .open(file, first, last - first, writable)
    }

    /// Retires those of `windows` that none of this address space's VMAs use
    /// any more: it lets go of them once the guest has flushed its
    /// translations to them. Other address spaces may still use them.
    fn retire_unused(&mut self, mut windows: Vec<Arc<Window>>) {
        if windows.is_empty() {
            return;
        }
        for vma in self.vmas.iter() {
            if let Backing::Shared { window: used, .. } = &vma.backing {
                windows.retain(|window| !Arc::ptr_eq(window, used));
            }
        }
        if !windows.is_empty() {
            self.open_windows
                .retain(|open| !windows.iter().any(|window| Arc::ptr_eq(window, open)));
            self.request_tlb_flush();
            self.retired_windows.append(&mut windows);
        }
    }

    /// Whether guest physical address `ipa` is a page of a file: one the
    /// guest cannot reach is past the file's end, as another program cut it.
    pub fn is_of_a_file(&self, ipa: u64) -> bool {
        self.windows.as_ref().is_some_and(|w| w.has_open(ipa))
    }

    /// Takes away the pages of mappings of the file `identity` that lie
    /// wholly past `size`, as truncating a file does: touching them again
    /// raises `SIGBUS`. Private mappings lose those they wrote too.
    pub fn truncate_shared(&mut self, identity: (u64, u64), size: u64) {
        let kept = align_up(size, PAGE_SIZE).unwrap_or(u64::MAX);
        let doomed: Vec<(u64, u64)> = self
            .vmas
            .iter()
            .filter_map(|vma| match &vma.backing {
                Backing::Shared { window, offset, .. }
                | Backing::File {
                    window: Some(window),
                    offset,
                    ..
                } if window.file().identity() == identity => {
                    let start = vma.start.saturating_add(kept.saturating_sub(*offset));
                    (start < vma.end).then_some((start, vma.end))
                }
                _ => None,
            })
            .collect();
        for (start, end) in doomed {
            self.drop_pages(start, end);
        }
    }

    /// The windows of the shared file pages in `start..end`, each once, and
    /// whether all of it is mapped (`ENOMEM` if not).
    pub fn windows_in(&self, start: u64, end: u64) -> (Vec<Arc<Window>>, Result<(), Errno>) {
        let mut windows: Vec<Arc<Window>> = Vec::new();
        let mut covered = start;
        let mut gap = false;
        for vma in self.vmas.overlapping(start, end) {
            gap |= vma.start > covered;
            covered = vma.end;
            if let Backing::Shared { window, .. } = &vma.backing
                && !windows.iter().any(|other| Arc::ptr_eq(other, window))
            {
                windows.push(Arc::clone(window));
            }
        }
        let mapped = if gap || covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        };
        (windows, mapped)
    }

    /// Identity-maps runtime memory at guest physical address `base`
    /// (outside guest RAM): `code_len` bytes of EL1 code followed by
    /// `data_len` bytes of EL1 data. The range is reserved so the program
    /// cannot map over it.
    pub fn map_reserved(
        &mut self,
        base: u64,
        code_len: u64,
        data_len: u64,
    ) -> Result<(), MapError> {
        let end = base + code_len + data_len;
        assert!(
            user_range(base, end - base).is_some(),
            "invalid reserved range"
        );
        self.vmas
            .insert(Vma {
                start: base,
                end,
                prot: Prot::NONE,
                kind: VmaKind::Reserved,
                backing: Backing::Anonymous,
                name: None,
                uffd: Registration::default(),
                fork: ForkAdvice::default(),
                locked: false,
            })
            .map_err(|_| MapError::AlreadyMapped)?;
        for page in (base..end).step_by(to_usize(PAGE_SIZE)) {
            let perm = if page < base + code_len {
                PagePerm::KernelCode
            } else {
                PagePerm::KernelData
            };
            self.tables.map(&self.ram, page, page, perm)?;
        }
        Ok(())
    }

    /// Maps `len` bytes of zero-filled anonymous memory and returns the
    /// address, as `mmap(2)` does for `MAP_PRIVATE | MAP_ANONYMOUS`.
    pub fn map_anonymous(
        &mut self,
        placement: Placement,
        len: u64,
        prot: Prot,
        kind: VmaKind,
    ) -> Result<u64, Errno> {
        self.map(placement, len, prot, kind, Backing::Anonymous)
    }

    /// Maps `len` bytes with the given backing and returns the address, as
    /// `mmap(2)` does for private mappings.
    pub fn map(
        &mut self,
        placement: Placement,
        len: u64,
        prot: Prot,
        kind: VmaKind,
        backing: Backing,
    ) -> Result<u64, Errno> {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        let start = match placement {
            Placement::Fixed(addr) | Placement::FixedNoReplace(addr) => {
                if !is_page_aligned(addr) {
                    return Err(Errno::EINVAL);
                }
                if addr < MMAP_MIN_ADDR {
                    return Err(Errno::EPERM);
                }
                let end = user_range(addr, len).ok_or(Errno::ENOMEM)?;
                if self.overlaps_reserved(addr, end) {
                    return Err(Errno::ENOMEM);
                }
                if !self.vmas.is_free(addr, end) {
                    if matches!(placement, Placement::FixedNoReplace(_)) {
                        return Err(Errno::EEXIST);
                    }
                    self.release(addr, end);
                }
                addr
            }
            Placement::Hint(hint) => self.choose_address(hint, len).ok_or(Errno::ENOMEM)?,
        };
        self.vmas
            .insert(Vma {
                start,
                end: start + len,
                prot,
                kind,
                backing,
                name: None,
                uffd: Registration::default(),
                fork: ForkAdvice::default(),
                locked: false,
            })
            .expect("range checked free");
        Ok(start)
    }

    /// Finds a free, `align`-aligned range of `len` bytes, top-down below
    /// the stack, as an unhinted `mmap` would.
    pub fn find_free(&self, len: u64, align: u64) -> Option<u64> {
        debug_assert!(align.is_power_of_two() && align >= PAGE_SIZE);
        let padded = len.checked_add(align - PAGE_SIZE)?;
        let top = self
            .vmas
            .find_free_top_down(padded, MMAP_MIN_ADDR, MMAP_TOP)?;
        align_up(top, align)
    }

    fn choose_address(&self, hint: u64, len: u64) -> Option<u64> {
        if let Some(hint) = align_up(hint, PAGE_SIZE).filter(|&h| h >= MMAP_MIN_ADDR)
            && let Some(end) = user_range(hint, len)
            && self.vmas.is_free(hint, end)
        {
            return Some(hint);
        }
        self.vmas.find_free_top_down(len, MMAP_MIN_ADDR, MMAP_TOP)
    }

    fn overlaps_reserved(&self, start: u64, end: u64) -> bool {
        self.vmas
            .overlapping(start, end)
            .any(|v| v.kind == VmaKind::Reserved)
    }

    /// Unmaps every page in `start..end` and drops the VMAs.
    fn release(&mut self, start: u64, end: u64) {
        let (windows, _) = self.windows_in(start, end);
        // The guest may hold translations to these until it flushes.
        for vma in self.vmas.overlapping(start, end) {
            if let Backing::File {
                window: Some(window),
                ..
            } = &vma.backing
            {
                self.retired_windows.push(Arc::clone(window));
            }
        }
        if !self.retired_windows.is_empty() {
            self.request_tlb_flush();
        }
        let pieces: Vec<(u64, u64)> = self
            .vmas
            .overlapping(start, end)
            .map(|v| (v.start.max(start), v.end.min(end)))
            .collect();
        for (from, to) in pieces {
            self.drop_pages(from, to);
        }
        self.vmas.remove(start, end);
        self.retire_unused(windows);
    }

    /// Unmaps and frees the pages present in `start..end`, keeping the VMAs:
    /// the next touch faults them in afresh.
    fn drop_pages(&mut self, start: u64, end: u64) {
        let mut cursor = start;
        while let Some(page) = self.tables.next_present(&self.ram, cursor, end) {
            let old = self.tables.unmap(&self.ram, page).expect("present");
            self.resident -= 1;
            // A shared page stays in its file.
            if self.ram.contains(old.ipa) {
                self.retired.push(old.ipa);
            }
            self.request_tlb_flush();
            cursor = page + PAGE_SIZE;
        }
    }

    /// Checks a `madvise(2)` range: `addr` page aligned and the range,
    /// rounded up to pages, entirely mapped (trivially so when empty).
    /// Returns its end.
    pub fn advice_range(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        if !is_page_aligned(addr) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(addr);
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::EINVAL)?;
        let end = user_range(addr, len).ok_or(Errno::EINVAL)?;
        if self.overlaps_reserved(addr, end) || !self.vmas.is_fully_mapped(addr, end) {
            return Err(Errno::ENOMEM);
        }
        Ok(end)
    }

    /// For each page of `addr..addr + len` up to the end of the mapping at
    /// `addr`, 1 if it is in memory: `ENOMEM` if nothing is mapped there. A
    /// file's page not used yet counts as being there, as Linux tells whoever
    /// may not write the file: macOS keeps its cache.
    pub fn in_memory(&self, addr: u64, len: u64) -> Result<Vec<u8>, Errno> {
        let end = user_range(addr, len).ok_or(Errno::ENOMEM)?;
        let vma = self.vma_at(addr).filter(|v| v.kind != VmaKind::Reserved);
        let vma = vma.ok_or(Errno::ENOMEM)?;
        let file = !matches!(vma.backing, Backing::Anonymous);
        let pages = (addr..end.min(vma.end)).step_by(to_usize(PAGE_SIZE));
        Ok(pages
            .map(|page| u8::from(file || self.tables.translate(&self.ram, page).is_some()))
            .collect())
    }

    /// Drops the pages of `addr..addr + len`, as `MADV_DONTNEED` does for
    /// private mappings: anonymous memory reads as zeros afterwards and file
    /// mappings reread the file. Like Linux, it discards what is mapped even
    /// when part of the range is not, and then reports `ENOMEM`.
    pub fn discard(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        self.discard_range(addr, len, false)
    }

    /// Drops private anonymous pages in `addr..addr + len`, as `MADV_FREE`
    /// allows, refusing file-backed or shared mappings with `EINVAL`.
    pub fn discard_anonymous(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        self.discard_range(addr, len, true)
    }

    /// Makes the pages of shared files in `addr..addr + len` zeros, in the
    /// files too, as `MADV_REMOVE` does: `EINVAL` for other memory and for
    /// locked pages, `EACCES` for a mapping that may never be written.
    pub fn remove(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        let (pieces, checked) = self.advised_pieces(addr, len)?;
        for vma in pieces {
            let Backing::Shared { window, offset, .. } = &vma.backing else {
                return Err(if matches!(vma.backing, Backing::File { .. }) {
                    Errno::EACCES
                } else {
                    Errno::EINVAL
                });
            };
            if vma.locked {
                return Err(Errno::EINVAL);
            }
            if !window.writable() {
                return Err(Errno::EACCES);
            }
            window.file().punch(*offset, vma.end - vma.start)?;
        }
        checked
    }

    fn discard_range(&mut self, addr: u64, len: u64, anonymous_only: bool) -> Result<(), Errno> {
        let (pieces, checked) = self.advised_pieces(addr, len)?;
        if anonymous_only
            && pieces
                .iter()
                .any(|v| !matches!(v.backing, Backing::Anonymous))
        {
            return Err(Errno::EINVAL);
        }
        for vma in pieces {
            self.drop_pages(vma.start, vma.end);
        }
        checked
    }

    /// Counts `pages` more of the program's pages as present.
    fn count_resident(&mut self, pages: u64) {
        self.resident += pages;
        self.peak_resident = self.peak_resident.max(self.resident);
    }

    /// How many bytes the program's mappings cover, touched or not.
    pub fn mapped_bytes(&self) -> u64 {
        self.vmas
            .iter()
            .filter(|v| v.kind != VmaKind::Reserved)
            .map(|v| v.end - v.start)
            .sum()
    }

    /// How many bytes of its mappings the program has in memory.
    pub fn resident_bytes(&self) -> u64 {
        self.resident * PAGE_SIZE
    }

    /// The most bytes it ever had in memory at once.
    pub fn peak_resident_bytes(&self) -> u64 {
        self.peak_resident * PAGE_SIZE
    }

    /// [`Self::resident_bytes`], by what is mapped. This looks at every
    /// page present.
    pub fn resident_set(&self) -> ResidentSet {
        let mut set = ResidentSet::default();
        for vma in self.vmas.iter().filter(|v| v.kind != VmaKind::Reserved) {
            let bytes = match &vma.backing {
                Backing::Anonymous => &mut set.anonymous,
                Backing::Shared { window, .. } if window.file().is_memory() => {
                    &mut set.shared_memory
                }
                Backing::File { .. } | Backing::Shared { .. } => &mut set.file,
            };
            let mut cursor = vma.start;
            while let Some(page) = self.tables.next_present(&self.ram, cursor, vma.end) {
                *bytes += PAGE_SIZE;
                cursor = page + PAGE_SIZE;
            }
        }
        debug_assert_eq!(set.total(), self.resident_bytes(), "counted as it came");
        set
    }

    /// How much of `addr..addr + len` is locked, in bytes.
    pub fn locked_bytes(&self, addr: u64, len: u64) -> Result<u64, Errno> {
        let (pieces, _) = self.advised_pieces(addr, len)?;
        Ok(locked_in(&pieces))
    }

    /// How much memory is locked in all, in bytes.
    pub fn total_locked(&self) -> u64 {
        locked_in(self.vmas.iter())
    }

    /// Locks or unlocks `addr..addr + len`, as `mlock(2)` and `munlock(2)`
    /// do. Like Linux, it changes what is mapped even when part of the
    /// range is not, and then reports `ENOMEM`.
    pub fn set_locked(&mut self, addr: u64, len: u64, locked: bool) -> Result<(), Errno> {
        let (pieces, checked) = self.advised_pieces(addr, len)?;
        for vma in pieces {
            self.vmas.set_locked(vma.start, vma.end, locked);
        }
        checked
    }

    /// The program's VMAs in `addr..addr + len`, cut to the range, for
    /// advice that acts on what is mapped even when part of the range is
    /// not, as Linux's does; and then the range's check, `ENOMEM` if part of
    /// it is not mapped. Errors that stop the advice altogether come first.
    fn advised_pieces(&self, addr: u64, len: u64) -> Result<(Vec<Vma>, Result<(), Errno>), Errno> {
        let (end, checked) = match self.advice_range(addr, len) {
            Ok(end) => (end, Ok(())),
            Err(Errno::ENOMEM) => (
                addr + align_up(len, PAGE_SIZE).expect("checked"),
                Err(Errno::ENOMEM),
            ),
            Err(error) => return Err(error),
        };
        let pieces = self
            .vmas
            .overlapping(addr, end)
            .filter(|v| v.kind != VmaKind::Reserved)
            .map(|v| Vma {
                start: v.start.max(addr),
                end: v.end.min(end),
                backing: v.backing.advanced(addr.saturating_sub(v.start)),
                ..v.clone()
            })
            .collect();
        Ok((pieces, checked))
    }

    /// Removes mappings in `addr..addr + len`, as `munmap(2)`.
    pub fn unmap(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        if !is_page_aligned(addr) || len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::EINVAL)?;
        let end = user_range(addr, len).ok_or(Errno::EINVAL)?;
        if self.overlaps_reserved(addr, end) {
            return Err(Errno::EINVAL);
        }
        self.release(addr, end);
        Ok(())
    }

    /// Resizes or moves the mapping at `old..old + old_len` to `new_len`
    /// bytes, as `mremap(2)` does for private mappings. Pages move with
    /// their contents; nothing is copied. With `keep_old`
    /// (`MREMAP_DONTUNMAP`), the mapping always moves and the old range
    /// stays mapped, empty and unlocked. A moved mapping stays locked if it
    /// was, and is registered with no userfaultfd.
    pub fn remap(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        how: Remap,
        keep_old: bool,
    ) -> Result<u64, Errno> {
        if !is_page_aligned(old) {
            return Err(Errno::EINVAL);
        }
        let old_len = align_up(old_len, PAGE_SIZE).ok_or(Errno::EINVAL)?;
        let new_len = align_up(new_len, PAGE_SIZE).ok_or(Errno::EINVAL)?;
        if new_len == 0 {
            return Err(Errno::EINVAL);
        }
        let old_end = old.checked_add(old_len).filter(|&end| end <= USER_VA_END);
        let vma = self
            .vmas
            .find(old)
            .filter(|v| old_end.is_some_and(|end| end <= v.end) && v.kind != VmaKind::Reserved)
            .ok_or(Errno::EFAULT)?
            .clone();
        let old_end = old_end.expect("checked");
        // A zero `old_len` maps a shared mapping's pages a second time.
        if old_len == 0 {
            if !matches!(vma.backing, Backing::Shared { .. }) {
                return Err(Errno::EINVAL);
            }
            let new = match how {
                Remap::InPlace => return Err(Errno::ENOMEM),
                Remap::MayMove => self.find_free(new_len, PAGE_SIZE).ok_or(Errno::ENOMEM)?,
                Remap::Fixed(new) => new,
            };
            if !is_page_aligned(new) || user_range(new, new_len).is_none() || new < MMAP_MIN_ADDR {
                return Err(Errno::EINVAL);
            }
            if self.overlaps_reserved(new, new + new_len) {
                return Err(Errno::EINVAL);
            }
            return self.remap_shared(vma, old, 0, new, new_len, true);
        }

        if let Remap::Fixed(new) = how {
            if !is_page_aligned(new) {
                return Err(Errno::EINVAL);
            }
            let new_end = user_range(new, new_len).ok_or(Errno::EINVAL)?;
            if new < old_end && old < new_end {
                return Err(Errno::EINVAL);
            }
            if new < MMAP_MIN_ADDR || self.overlaps_reserved(new, new_end) {
                return Err(Errno::EINVAL);
            }
            if matches!(vma.backing, Backing::Shared { .. }) {
                return self.remap_shared(vma, old, old_len, new, new_len, keep_old);
            }
            self.release(new, new_end);
            if new_len < old_len {
                self.release(old + new_len, old_end);
            }
            return self.move_pages(&vma, old, old_len.min(new_len), new, new_len, keep_old);
        }
        let shared = matches!(vma.backing, Backing::Shared { .. });
        if keep_old {
            let new = self.find_free(new_len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
            if shared {
                return self.remap_shared(vma, old, old_len, new, new_len, true);
            }
            return self.move_pages(&vma, old, old_len, new, new_len, true);
        }

        if new_len <= old_len {
            self.release(old + new_len, old_end);
            return Ok(old);
        }
        let grown_end = user_range(old, new_len);
        if let Some(grown_end) = grown_end
            && old_end == vma.end
            && grown_end <= MMAP_TOP
            && self.vmas.is_free(old_end, grown_end)
        {
            if shared {
                return self.remap_shared(vma, old, old_len, old, new_len, false);
            }
            self.vmas
                .insert(Vma {
                    start: old_end,
                    end: grown_end,
                    backing: vma.backing.advanced(old_end - vma.start),
                    ..vma
                })
                .expect("range checked free");
            return Ok(old);
        }
        if how == Remap::InPlace {
            return Err(Errno::ENOMEM);
        }
        let new = self.find_free(new_len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        if shared {
            return self.remap_shared(vma, old, old_len, new, new_len, false);
        }
        self.move_pages(&vma, old, old_len, new, new_len, false)
    }

    /// Remaps `old..old + old_len`, part of shared mapping `vma`, at
    /// `new..new + new_len`, which is free or replaceable (or, growing in
    /// place, starts at `old`). Nothing moves, since the pages are the
    /// file's: the new range gets a window of its own, and the old one goes
    /// unless `keep_old`.
    fn remap_shared(
        &mut self,
        vma: Vma,
        old: u64,
        old_len: u64,
        new: u64,
        new_len: u64,
        keep_old: bool,
    ) -> Result<u64, Errno> {
        let Backing::Shared { window, offset, .. } = &vma.backing else {
            unreachable!("a shared mapping");
        };
        let (file, writable) = (Arc::clone(window.file()), window.writable());
        let offset = offset + (old - vma.start);
        let (prot, kind, fork, locked) = (vma.prot, vma.kind, vma.fork, vma.locked);
        // The old window can close once its VMAs go.
        drop(vma);
        let window = self.open_window(file, offset, new_len, writable)?;
        let backing = Backing::shared(Arc::clone(&window), offset);
        if keep_old {
            self.vmas.set_locked(old, old + old_len, false);
        } else {
            self.release(old, old + old_len);
        }
        self.release(new, new + new_len);
        self.vmas
            .insert(Vma {
                start: new,
                end: new + new_len,
                prot,
                kind,
                backing,
                name: None,
                uffd: Registration::default(),
                fork,
                locked,
            })
            .expect("the range was released");
        self.open_windows.push(window);
        Ok(new)
    }

    /// Moves the `len` bytes at `old`, part of `vma`, to a free range at
    /// `new` that becomes `new_len` bytes long; the old range stays mapped
    /// if `keep_old`.
    fn move_pages(
        &mut self,
        vma: &Vma,
        old: u64,
        len: u64,
        new: u64,
        new_len: u64,
        keep_old: bool,
    ) -> Result<u64, Errno> {
        let mut cursor = old;
        while let Some(page) = self.tables.next_present(&self.ram, cursor, old + len) {
            let offset = page - old;
            if self.move_page(page, new + offset).is_err() {
                // Out of frames for page tables: put back what moved (all
                // there is in the new range, which was free). The old
                // tables still exist, so this needs no memory.
                let mut back = new;
                while let Some(moved) = self.tables.next_present(&self.ram, back, new + offset) {
                    self.move_page(moved, old + (moved - new))
                        .expect("the old page tables are still there");
                    back = moved + PAGE_SIZE;
                }
                return Err(Errno::ENOMEM);
            }
            cursor = page + PAGE_SIZE;
        }
        if keep_old {
            self.vmas.set_locked(old, old + len, false);
        } else {
            self.vmas.remove(old, old + len);
        }
        self.vmas
            .insert(Vma {
                start: new,
                end: new + new_len,
                backing: vma.backing.advanced(old - vma.start),
                // Without UFFD_FEATURE_EVENT_REMAP, a move drops it.
                uffd: Registration::default(),
                ..vma.clone()
            })
            .expect("caller freed the range");
        Ok(new)
    }

    /// Moves the translation of page `from`, if any, to page `to`.
    fn move_page(&mut self, from: u64, to: u64) -> Result<(), MapError> {
        let Some(page) = self.tables.translate(&self.ram, from) else {
            return Ok(());
        };
        self.tables.map(&self.ram, to, page.ipa, page.perm)?;
        self.tables.unmap(&self.ram, from);
        self.request_tlb_flush();
        Ok(())
    }

    /// Names the anonymous memory at `addr..addr + len`, or clears its name,
    /// as `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` does.
    pub fn name_anonymous(
        &mut self,
        addr: u64,
        len: u64,
        name: Option<&Arc<str>>,
    ) -> Result<(), Errno> {
        if !is_page_aligned(addr) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::EINVAL)?;
        let end = user_range(addr, len).ok_or(Errno::EINVAL)?;
        if self.overlaps_reserved(addr, end) {
            return Err(Errno::ENOMEM);
        }
        self.vmas.set_name(addr, end, name).map_err(|e| match e {
            NameError::NotMapped => Errno::ENOMEM,
            NameError::FileBacked => Errno::EBADF,
        })
    }

    /// Registers `start..end` with `uffd`, for missing-page faults
    /// (`UFFDIO_REGISTER`). The range must reach some VMA, and those it
    /// does reach must be anonymous and not registered elsewhere; holes are
    /// skipped, as on Linux.
    pub fn register_userfaultfd(
        &mut self,
        uffd: &Arc<Userfaultfd>,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        self.check_userfault_range(start, end, |vma| {
            if vma.uffd.context().is_some() && !vma.uffd.is(uffd) {
                return Err(Errno::EBUSY);
            }
            Ok(())
        })?;
        self.vmas
            .set_registration(start, end, &Registration::to(uffd));
        Ok(())
    }

    /// Unregisters what `uffd` registered in `start..end`
    /// (`UFFDIO_UNREGISTER`), waking the threads waiting for its pages
    /// there.
    pub fn unregister_userfaultfd(
        &mut self,
        uffd: &Userfaultfd,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        self.check_userfault_range(start, end, |_| Ok(()))?;
        let mine: Vec<(u64, u64)> = self
            .vmas
            .overlapping(start, end)
            .filter(|vma| vma.uffd.is(uffd))
            .map(|vma| (vma.start.max(start), vma.end.min(end)))
            .collect();
        for (from, to) in mine {
            self.vmas
                .set_registration(from, to, &Registration::default());
        }
        uffd.wake(start, end);
        Ok(())
    }

    /// Checks the VMAs of a range to register or unregister: `ENOMEM` if
    /// none lies at or past `start`, `EINVAL` if none lies in the range or
    /// one there is not anonymous, or what `check` says of each.
    fn check_userfault_range(
        &self,
        start: u64,
        end: u64,
        check: impl Fn(&Vma) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let mut vmas = self.vmas.overlapping(start, end).peekable();
        if vmas.peek().is_none() {
            let any_above = self.vmas.iter().any(|vma| vma.end > start);
            return Err(if any_above {
                Errno::EINVAL
            } else {
                Errno::ENOMEM
            });
        }
        for vma in vmas {
            if !can_userfault(vma) {
                return Err(Errno::EINVAL);
            }
            check(vma)?;
        }
        Ok(())
    }

    /// Fills the missing pages of `dst..dst + len`, which must lie in one
    /// registered VMA (`ENOENT` otherwise), as `UFFDIO_COPY` and
    /// `UFFDIO_ZEROPAGE` do. Returns how many bytes were filled: all of
    /// them, or those before a page that was there already (`EEXIST`) or
    /// could not be copied (`EFAULT`). The error comes back only when
    /// nothing was filled.
    pub fn fill_missing(&mut self, dst: u64, len: u64, fill: Fill) -> Result<u64, Errno> {
        let vma = self
            .vmas
            .find(dst)
            .filter(|vma| dst + len <= vma.end && vma.uffd.context().is_some())
            .cloned()
            .ok_or(Errno::ENOENT)?;
        for done in (0..len).step_by(to_usize(PAGE_SIZE)) {
            let source = match fill {
                Fill::Copy(src) => Some(src + done),
                Fill::Zeros => None,
            };
            if let Err(error) = self.fill_page(dst + done, &vma, source) {
                return if done == 0 { Err(error) } else { Ok(done) };
            }
        }
        Ok(len)
    }

    /// Gives missing `page` of `vma` a copy of the page at `source`, or
    /// zeros. Linux copies before it looks at the page, so a bad source
    /// wins over a page that is there.
    fn fill_page(&mut self, page: u64, vma: &Vma, source: Option<u64>) -> Result<(), Errno> {
        let mut contents = [0u8; to_usize(PAGE_SIZE)];
        if let Some(source) = source {
            self.read_user(source, &mut contents)?;
        }
        if self.tables.translate(&self.ram, page).is_some() {
            return Err(Errno::EEXIST);
        }
        self.install(page, vma, &contents)
            .map_err(|OutOfMemory| Errno::ENOMEM)?;
        Ok(())
    }

    /// Changes the protection of `addr..addr + len`, as `mprotect(2)`.
    pub fn protect(&mut self, addr: u64, len: u64, prot: Prot) -> Result<(), Errno> {
        if !is_page_aligned(addr) {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let len = align_up(len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        let end = user_range(addr, len).ok_or(Errno::ENOMEM)?;
        if self.overlaps_reserved(addr, end) {
            return Err(Errno::ENOMEM);
        }
        if !self.vmas.is_fully_mapped(addr, end) {
            return Err(Errno::ENOMEM);
        }
        // A shared mapping of a file not open for writing never writes it.
        let read_only = |vma: &Vma| matches!(&vma.backing, Backing::Shared { window, .. } if !window.writable());
        if prot.write && self.vmas.overlapping(addr, end).any(read_only) {
            return Err(Errno::EACCES);
        }
        let changed = self
            .vmas
            .protect(addr, end, prot)
            .expect("checked fully mapped");
        for vma in changed {
            let mut cursor = vma.start;
            while let Some(page) = self.tables.next_present(&self.ram, cursor, vma.end) {
                let ipa = self.tables.translate(&self.ram, page).expect("present").ipa;
                let new = self.perm_for(ipa, &vma, prot);
                let old = self.tables.protect(&self.ram, page, new).expect("present");
                if prot.exec && !vma.prot.exec {
                    self.request_icache_flush();
                } else if old.perm.is_downgraded_by(new) {
                    self.request_tlb_flush();
                }
                cursor = page + PAGE_SIZE;
            }
        }
        Ok(())
    }

    /// Changes what `fork` does with `addr..addr + len`, as `madvise(2)`'s
    /// `MADV_DONTFORK`, `MADV_DOFORK`, `MADV_WIPEONFORK` and
    /// `MADV_KEEPONFORK` do. Only private anonymous memory can be wiped.
    /// Like Linux, it changes what is mapped even when part of the range is
    /// not, and then reports `ENOMEM`.
    pub fn advise_fork(&mut self, addr: u64, len: u64, change: ForkChange) -> Result<(), Errno> {
        let (pieces, checked) = self.advised_pieces(addr, len)?;
        if change == ForkChange::WipeOnFork
            && pieces
                .iter()
                .any(|v| !matches!(v.backing, Backing::Anonymous))
        {
            return Err(Errno::EINVAL);
        }
        for vma in pieces {
            self.vmas.advise_fork(vma.start, vma.end, change);
        }
        checked
    }

    /// A copy of this address space for a child process, as `fork(2)`
    /// makes, in the same guest RAM and window space. Private pages are not
    /// copied: their frames are shared, read-only in both, until one side
    /// writes. Shared mappings keep their file's pages. `MADV_DONTFORK`
    /// ranges are left out, `MADV_WIPEONFORK` ones start empty, and no
    /// userfaultfd registration or lock is inherited.
    ///
    /// Entries here lose write access, so the guest must flush before this
    /// address space's threads run on, and the child must not run until it
    /// has: a thread here may hold a writable translation, and a write
    /// through it would reach a frame the child shares, or one it is copying.
    pub fn fork(&mut self) -> Result<Self, OutOfMemory> {
        let mut child = Self::new(Arc::clone(&self.ram))?;
        child.windows.clone_from(&self.windows);
        (child.brk_start, child.brk) = (self.brk_start, self.brk);
        let kept: Vec<Vma> = self
            .vmas
            .iter()
            .filter(|vma| !vma.fork.dont_copy)
            .map(|vma| Vma {
                uffd: Registration::default(),
                locked: false,
                ..vma.clone()
            })
            .collect();
        let mut downgraded = false;
        let mut copied = 0;
        let mut result = Ok(());
        for vma in &kept {
            child
                .vmas
                .insert(vma.clone())
                .expect("copied from a valid set");
            if vma.fork.wipe || result.is_err() {
                continue;
            }
            let ram = &self.ram;
            let counts = u64::from(vma.kind != VmaKind::Reserved);
            result = self
                .tables
                .copy_to(&mut child.tables, ram, vma.start, vma.end, |_, page| {
                    copied += counts;
                    // The runtime's pages and windows are not guest RAM.
                    if !ram.contains(page.ipa) {
                        return Copied {
                            here: page.perm,
                            child: page.perm,
                        };
                    }
                    // A frame of guest RAM is a private mapping's.
                    ram.share_frame(page.ipa);
                    let perm = match page.perm {
                        PagePerm::User { write: true, exec } => {
                            downgraded = true;
                            PagePerm::User { write: false, exec }
                        }
                        perm => perm,
                    };
                    Copied {
                        here: perm,
                        child: perm,
                    }
                });
        }
        // Entries already changed are changed, whether or not the rest were.
        if downgraded {
            self.request_tlb_flush();
        }
        result?;
        child.count_resident(copied);
        child.open_windows = self
            .open_windows
            .iter()
            .filter(|window| {
                kept.iter().any(|vma| {
                    matches!(&vma.backing, Backing::Shared { window: w, .. } if Arc::ptr_eq(w, window))
                })
            })
            .cloned()
            .collect();
        Ok(child)
    }

    /// Creates a fresh empty address space sharing guest RAM, window space,
    /// and reserved (shim) mappings with `self`, for `execve`.
    pub fn empty_for_exec(&mut self) -> Result<Self, OutOfMemory> {
        let mut fresh = Self::new(Arc::clone(&self.ram))?;
        fresh.windows.clone_from(&self.windows);
        let reserved: Vec<Vma> = self
            .vmas
            .iter()
            .filter(|vma| vma.kind == VmaKind::Reserved)
            .cloned()
            .collect();
        for vma in &reserved {
            fresh
                .vmas
                .insert(vma.clone())
                .expect("copied from a valid set");
            self.tables.copy_to(
                &mut fresh.tables,
                &self.ram,
                vma.start,
                vma.end,
                |_, page| Copied {
                    here: page.perm,
                    child: page.perm,
                },
            )?;
        }
        Ok(fresh)
    }

    /// Sets the initial program break, just above the executable.
    pub fn init_brk(&mut self, start: u64) {
        debug_assert!(is_page_aligned(start));
        self.brk_start = start;
        self.brk = start;
    }

    /// Moves the program break, as the `brk` system call: returns the new
    /// break on success and the unchanged break on failure.
    pub fn brk(&mut self, requested: u64) -> u64 {
        if requested < self.brk_start {
            return self.brk;
        }
        let (Some(old_end), Some(new_end)) = (
            align_up(self.brk, PAGE_SIZE),
            align_up(requested, PAGE_SIZE),
        ) else {
            return self.brk;
        };
        if new_end > old_end {
            if new_end > MMAP_TOP || !self.vmas.is_free(old_end, new_end) {
                return self.brk;
            }
            let heap = Vma {
                start: old_end,
                end: new_end,
                prot: Prot::RW,
                kind: VmaKind::Heap,
                backing: Backing::Anonymous,
                name: None,
                uffd: Registration::default(),
                fork: ForkAdvice::default(),
                locked: false,
            };
            self.vmas.insert(heap).expect("range checked free");
        } else if new_end < old_end {
            self.release(new_end, old_end);
        }
        self.brk = requested;
        requested
    }

    /// Handles a fault at `addr`: gives a lazily allocated page its frame, or
    /// reports a segmentation fault.
    pub fn handle_fault(&mut self, addr: u64, access: Access) -> Result<FaultOutcome, OutOfMemory> {
        let Some(vma) = self.vmas.find(addr).cloned() else {
            return Ok(FaultOutcome::Segv(SegvCode::MapErr));
        };
        if vma.kind == VmaKind::Reserved || !vma.prot.allows(access) {
            return Ok(FaultOutcome::Segv(SegvCode::AccErr));
        }
        let page = align_down(addr, PAGE_SIZE);
        if let Some(present) = self.tables.translate(&self.ram, page) {
            if access == Access::Write && !matches!(vma.backing, Backing::Shared { .. }) {
                // The entry may withhold a write the VMA allows because fork
                // shared the frame, or the page is still the file's.
                match self.write_private(page, &vma, present.ipa) {
                    Ok(_) => {}
                    Err(PopulateError::OutOfMemory) => return Err(OutOfMemory),
                    Err(PopulateError::Bus) => return Ok(FaultOutcome::Bus),
                }
            }
            // Otherwise the page tables already allow the access, so a stale
            // TLB entry from before a permission upgrade caused the fault.
            self.request_tlb_flush();
        } else if let Some(uffd) = vma.uffd.context() {
            return Ok(if uffd.raises_sigbus() {
                FaultOutcome::Bus
            } else {
                FaultOutcome::Userfault(uffd)
            });
        } else {
            match self.populate(page, &vma, access == Access::Write) {
                Ok(_) => {}
                Err(PopulateError::OutOfMemory) => return Err(OutOfMemory),
                Err(PopulateError::Bus) => return Ok(FaultOutcome::Bus),
            }
        }
        Ok(FaultOutcome::Resolved)
    }

    /// The rights for the page of `vma` at `ipa`, of protection `prot`: never writable while a
    /// private page has other owners, so that the first write copies it.
    /// Every entry for a page already present takes its rights from here.
    fn perm_for(&self, ipa: u64, vma: &Vma, prot: Prot) -> PagePerm {
        match page_perm(prot) {
            PagePerm::User { write: true, exec } if self.is_anothers(ipa, vma) => {
                PagePerm::User { write: false, exec }
            }
            perm => perm,
        }
    }

    /// Whether the page of `vma` at `ipa` must be copied before a write: a
    /// frame of guest RAM some other address space owns too, or a page of
    /// a file mapped private.
    fn is_anothers(&self, ipa: u64, vma: &Vma) -> bool {
        if self.ram.contains(ipa) {
            self.ram.frame_refs(ipa) > 1
        } else {
            !matches!(vma.backing, Backing::Shared { .. })
        }
    }

    /// Makes present `page` of private `vma`, at `ipa`, this address space's
    /// alone, for a write: a copy if it is another's too, or else the frame
    /// itself, made writable if `vma` allows. Returns the frame now mapped.
    /// The guest must flush before it runs on.
    fn write_private(&mut self, page: u64, vma: &Vma, ipa: u64) -> Result<u64, PopulateError> {
        debug_assert!(!matches!(vma.backing, Backing::Shared { .. }));
        let perm = page_perm(vma.prot);
        // Either way, TLBs may hold the read-only entry, which faults again.
        self.request_tlb_flush();
        if !self.is_anothers(ipa, vma) {
            self.tables.protect(&self.ram, page, perm).expect("present");
            return Ok(ipa);
        }
        let is_frame = self.ram.contains(ipa);
        let copy = match &vma.backing {
            Backing::File { file, offset, .. } if !is_frame => {
                let mut contents = [0u8; to_usize(PAGE_SIZE)];
                match file.read_at(offset + (page - vma.start), &mut contents) {
                    Ok(0) | Err(_) => return Err(PopulateError::Bus),
                    Ok(_) => {}
                }
                let copy = self.ram.alloc_frame()?;
                self.ram.write(copy, &contents);
                copy
            }
            _ => self.ram.duplicate_frame(ipa)?,
        };
        self.tables
            .replace(&self.ram, page, copy, perm)
            .expect("present");
        // The fresh frame may have held other code before it was freed.
        if vma.prot.exec {
            self.request_icache_flush();
        }
        // Other threads may read the old frame through their TLBs until the
        // flush, so this address space lets go of it only then. A window
        // stays as long as `vma` does.
        if is_frame {
            self.retired.push(ipa);
        }
        Ok(copy)
    }

    /// Gives `page` of `vma` a frame holding its initial contents, or the page
    /// of its file, unless a private mapping `writes` it.
    fn populate(&mut self, page: u64, vma: &Vma, writes: bool) -> Result<u64, PopulateError> {
        let mut contents = [0u8; to_usize(PAGE_SIZE)];
        let filled = match &vma.backing {
            Backing::Shared { window, offset, .. } => {
                return self.map_shared_page(page, vma, window, offset + (page - vma.start));
            }
            Backing::Anonymous => 0,
            Backing::File {
                window: Some(window),
                offset,
                ..
            } if !writes && window.covers(offset + (page - vma.start)) => {
                return self.map_file_pages(page, vma, window, *offset);
            }
            Backing::File { file, offset, .. } => {
                let at = offset + (page - vma.start);
                match file.read_at(at, &mut contents) {
                    Ok(0) | Err(_) => return Err(PopulateError::Bus),
                    Ok(n) => n,
                }
            }
        };
        Ok(self.install(page, vma, &contents[..filled])?)
    }

    /// Points `page` of private `vma`, which starts at `offset` in the file
    /// behind `window`, at the file's page, and those around it that are not
    /// there yet at theirs.
    fn map_file_pages(
        &mut self,
        page: u64,
        vma: &Vma,
        window: &Window,
        offset: u64,
    ) -> Result<u64, PopulateError> {
        let size = window.file().size().map_err(|_| PopulateError::Bus)?;
        let at = |page| offset + (page - vma.start);
        if at(page) >= size {
            return Err(PopulateError::Bus);
        }
        let ipa = window.ipa_of(at(page));
        let perm = self.perm_for(ipa, vma, vma.prot);
        match self.tables.map(&self.ram, page, ipa, perm) {
            Ok(()) => {}
            Err(MapError::OutOfMemory) => return Err(PopulateError::OutOfMemory),
            Err(MapError::AlreadyMapped) => unreachable!("populating a mapped page"),
        }
        let first = align_down(page, FAULT_AROUND);
        let around = first.max(vma.start)..(first + FAULT_AROUND).min(vma.end);
        let mut mapped = 1;
        for page in around.step_by(to_usize(PAGE_SIZE)) {
            if at(page) < size && window.covers(at(page)) {
                let ipa = window.ipa_of(at(page));
                // One that is there stays, and any may be left out.
                mapped += u64::from(self.tables.map(&self.ram, page, ipa, perm).is_ok());
            }
        }
        self.count_resident(mapped);
        // The Mac may have read the file to where other code was.
        if vma.prot.exec {
            self.request_icache_flush();
        }
        Ok(ipa)
    }

    /// Points `page` of `vma` at the byte at `offset` in the file behind
    /// `window`, unless the page lies wholly past the end of the file.
    fn map_shared_page(
        &mut self,
        page: u64,
        vma: &Vma,
        window: &Window,
        offset: u64,
    ) -> Result<u64, PopulateError> {
        let size = window.file().size().map_err(|_| PopulateError::Bus)?;
        if offset >= size {
            return Err(PopulateError::Bus);
        }
        let ipa = window.ipa_of(offset);
        match self.tables.map(&self.ram, page, ipa, page_perm(vma.prot)) {
            Ok(()) => {}
            Err(MapError::OutOfMemory) => return Err(PopulateError::OutOfMemory),
            Err(MapError::AlreadyMapped) => unreachable!("populating a mapped page"),
        }
        self.count_resident(1);
        // Another mapping may have written code there.
        if vma.prot.exec {
            self.request_icache_flush();
        }
        Ok(ipa)
    }

    /// Maps a new frame at `page` of `vma`, holding `contents` and then
    /// zeros.
    fn install(&mut self, page: u64, vma: &Vma, contents: &[u8]) -> Result<u64, OutOfMemory> {
        let frame = self.ram.alloc_frame()?;
        self.ram.write(frame, contents);
        match self.tables.map(&self.ram, page, frame, page_perm(vma.prot)) {
            Ok(()) => {}
            Err(MapError::OutOfMemory) => {
                self.ram.free_frame(frame);
                return Err(OutOfMemory);
            }
            Err(MapError::AlreadyMapped) => unreachable!("populating a mapped page"),
        }
        self.count_resident(1);
        // The frame may have held other code; the I-cache must not serve it.
        if vma.prot.exec {
            self.request_icache_flush();
        }
        Ok(frame)
    }

    /// Resolves the memory behind the page at `page` for a copy, populating
    /// it when the copy writes or the page comes from a file. `Ok(None)`
    /// means the page is untouched anonymous memory, which reads as zeros.
    fn memory_for_copy(&mut self, page: u64, mode: Mode) -> Result<Option<Memory>, Errno> {
        let vma = self.vmas.find(page).cloned().ok_or(Errno::EFAULT)?;
        let writes = match mode {
            Mode::User(access) => {
                if vma.kind == VmaKind::Reserved || !vma.prot.allows(access) {
                    return Err(Errno::EFAULT);
                }
                access == Access::Write
            }
            Mode::Loader => {
                // A read-only window is read-only host memory.
                let read_only = matches!(&vma.backing,
                    Backing::Shared { window, .. } if !window.writable());
                if vma.kind == VmaKind::Reserved || read_only {
                    return Err(Errno::EFAULT);
                }
                true
            }
        };
        let ipa = match self.tables.translate(&self.ram, page) {
            Some(t) if writes && self.is_anothers(t.ipa, &vma) => {
                // As a write by the guest would, the runtime's copies it.
                self.write_private(page, &vma, t.ipa)
                    .map_err(PopulateError::errno)?
            }
            Some(t) => t.ipa,
            // A system call cannot wait for the page, nor take the signal.
            None if vma.uffd.context().is_some() => return Err(Errno::EFAULT),
            None if writes || !matches!(vma.backing, Backing::Anonymous) => self
                .populate(page, &vma, writes)
                .map_err(PopulateError::errno)?,
            None => return Ok(None),
        };
        Ok(Some(match &vma.backing {
            Backing::Shared { window, offset, .. } => {
                // Another program may have cut the file: reaching for what
                // it no longer has would end the runtime.
                if offset + (page - vma.start) >= window.file().size()? {
                    return Err(Errno::EFAULT);
                }
                Memory::Host(window.host_at(ipa))
            }
            Backing::File { file, offset, .. } if !self.ram.contains(ipa) => {
                Memory::File(Arc::clone(file), offset + (page - vma.start))
            }
            _ => Memory::Frame(ipa),
        }))
    }

    /// Splits `addr..addr + len` at page boundaries, calling `f` with each
    /// page's memory (if any), the offset into the page, and the range of
    /// the overall copy it covers.
    fn for_each_page(
        &mut self,
        addr: u64,
        len: usize,
        mode: Mode,
        mut f: impl FnMut(&GuestRam, Option<Memory>, u64, core::ops::Range<usize>),
    ) -> Result<(), Errno> {
        let end = addr
            .checked_add(len as u64)
            .filter(|&e| e <= USER_VA_END)
            .ok_or(Errno::EFAULT)?;
        let mut cursor = addr;
        while cursor < end {
            let page = align_down(cursor, PAGE_SIZE);
            let chunk_end = (page + PAGE_SIZE).min(end);
            let memory = self.memory_for_copy(page, mode)?;
            let done = to_usize(cursor - addr);
            let range = done..done + to_usize(chunk_end - cursor);
            f(&self.ram, memory, cursor - page, range);
            cursor = chunk_end;
        }
        Ok(())
    }

    /// Checks, without touching memory, that the process may perform `access`
    /// on all of `addr..addr + len`. System calls that consume input before
    /// copying it out (such as `read`) check first, so a bad buffer cannot
    /// lose data.
    pub fn check_user(&self, addr: u64, len: u64, access: Access) -> Result<(), Errno> {
        let end = addr
            .checked_add(len)
            .filter(|&e| e <= USER_VA_END)
            .ok_or(Errno::EFAULT)?;
        let mut cursor = addr;
        while cursor < end {
            let vma = self.vmas.find(cursor).ok_or(Errno::EFAULT)?;
            if vma.kind == VmaKind::Reserved || !vma.prot.allows(access) {
                return Err(Errno::EFAULT);
            }
            cursor = vma.end;
        }
        Ok(())
    }

    /// Copies user memory at `addr` into `buf` with the process's rights,
    /// stopping at the first page that cannot be read. Returns how many bytes
    /// were copied and the error that stopped it, if any.
    pub fn read_user_prefix(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<Errno>) {
        let mut done = 0usize;
        while done < buf.len() {
            let Some(cursor) = addr.checked_add(done as u64) else {
                return (done, Some(Errno::EFAULT));
            };
            let page = align_down(cursor, PAGE_SIZE);
            let memory = match self.memory_for_copy(page, Mode::User(Access::Read)) {
                Ok(memory) => memory,
                Err(errno) => return (done, Some(errno)),
            };
            let offset = cursor - page;
            let step = to_usize(PAGE_SIZE - offset).min(buf.len() - done);
            let out = &mut buf[done..done + step];
            match memory {
                Some(Memory::Frame(ipa)) => self.ram.read(ipa + offset, out),
                Some(Memory::Host(host_page)) => {
                    // SAFETY: the page is a live shared mapping, and the
                    // copy stays inside it.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            host_page.as_ptr().wrapping_add(to_usize(offset)),
                            out.as_mut_ptr(),
                            out.len(),
                        );
                    }
                }
                Some(Memory::File(file, at)) => match file.read_at(at + offset, out) {
                    // The rest of the file's last page.
                    Ok(n) if n > 0 || offset > 0 => out[n..].fill(0),
                    _ => return (done, Some(Errno::EFAULT)),
                },
                None => out.fill(0),
            }
            done += step;
        }
        (done, None)
    }

    /// The private memory from `addr` on, up to `len` bytes: less if a page
    /// has not been written, or is a file's.
    pub(crate) fn peek(&self, addr: u64, len: u64) -> Vec<u8> {
        let end = addr.saturating_add(len);
        let mut bytes = Vec::new();
        let mut cursor = addr;
        while cursor < end {
            let page = align_down(cursor, PAGE_SIZE);
            let page_there = self.tables.translate(&self.ram, page);
            // Those of files are elsewhere.
            let Some(frame) = page_there.filter(|page| self.ram.contains(page.ipa)) else {
                break;
            };
            let next = (page + PAGE_SIZE).min(end);
            let done = bytes.len();
            bytes.resize(done + to_usize(next - cursor), 0);
            self.ram
                .read(frame.ipa + (cursor - page), &mut bytes[done..]);
            cursor = next;
        }
        bytes
    }

    /// Copies user memory at `addr` into `buf` with the process's rights.
    pub fn read_user(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        match self.read_user_prefix(addr, buf) {
            (_, Some(errno)) => Err(errno),
            (_, None) => Ok(()),
        }
    }

    /// Copies `data` into user memory at `addr` with the process's rights.
    pub fn write_user(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.write_with(addr, data, Mode::User(Access::Write))
    }

    /// Makes the aligned word of user memory at `addr` `new` if it is `old`,
    /// in one step that no other thread sees half of, and returns whether it
    /// was.
    pub fn swap_user(&mut self, addr: u64, old: u32, new: u32) -> Result<bool, Errno> {
        if !addr.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        let mut swapped = false;
        self.for_each_page(
            addr,
            4,
            Mode::User(Access::Write),
            |ram, memory, offset, _| {
                let word = match memory.expect("writes populate pages") {
                    Memory::Frame(ipa) => ram.host_word(ipa + offset),
                    Memory::Host(page) => page.as_ptr().wrapping_add(to_usize(offset)).cast(),
                    Memory::File(..) => unreachable!("writes copy pages"),
                };
                // SAFETY: the word is in a page that is mapped until this
                // returns, is aligned as its address is, and programs share it
                // only through their own atomic instructions.
                let word = unsafe { AtomicU32::from_ptr(word) };
                swapped = word
                    .compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok();
            },
        )?;
        Ok(swapped)
    }

    /// Copies `data` into user memory at `addr` regardless of protection, for
    /// loading a program into read-only or executable mappings.
    pub fn write_loader(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.write_with(addr, data, Mode::Loader)
    }

    fn write_with(&mut self, addr: u64, data: &[u8], mode: Mode) -> Result<(), Errno> {
        self.for_each_page(addr, data.len(), mode, |ram, memory, offset, range| {
            match memory.expect("writes populate pages") {
                Memory::Frame(ipa) => ram.write(ipa + offset, &data[range]),
                Memory::File(..) => unreachable!("writes copy pages"),
                Memory::Host(page) => {
                    let data = &data[range];
                    // SAFETY: the page is a live shared mapping, and the
                    // copy stays inside it.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr(),
                            page.as_ptr().wrapping_add(to_usize(offset)),
                            data.len(),
                        );
                    }
                }
            }
        })
    }
}

/// How many bytes the locked ones of `vmas` cover.
fn locked_in<'a>(vmas: impl IntoIterator<Item = &'a Vma>) -> u64 {
    vmas.into_iter()
        .filter(|v| v.locked)
        .map(|v| v.end - v.start)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
    use crate::mmu::Translation;

    fn space() -> AddressSpace {
        AddressSpace::new(Arc::new(
            GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap(),
        ))
        .unwrap()
    }

    /// Whether a flush was requested, completing it as the guest would.
    fn flushed(mm: &mut AddressSpace) -> bool {
        let flush = mm.take_flush_request(0);
        let requested = flush.is_some();
        if let Some(flush) = flush {
            mm.finish_flush(flush);
        }
        requested
    }

    fn translation(mm: &AddressSpace, va: u64) -> Option<Translation> {
        mm.tables.translate(&mm.ram, va)
    }

    /// An in-memory file whose byte `i` is `i % 251` (a prime, so pages
    /// differ).
    #[derive(Debug)]
    struct Pattern(u64);

    impl FileContents for Pattern {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let available = self.0.saturating_sub(offset);
            let n = buf.len().min(to_usize(available));
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = ((offset + i as u64) % 251).to_le_bytes()[0];
            }
            Ok(n)
        }

        fn name(&self) -> &[u8] {
            b"/pattern"
        }
    }

    fn pattern(offset: u64) -> u8 {
        (offset % 251).to_le_bytes()[0]
    }

    /// Maps `pages` pages of a `len`-byte [`Pattern`] file from `offset`.
    fn map_pattern(mm: &mut AddressSpace, len: u64, offset: u64, pages: u64, prot: Prot) -> u64 {
        let file = Arc::new(Pattern(len));
        mm.map(
            Placement::Hint(0),
            pages * PAGE_SIZE,
            prot,
            VmaKind::File,
            Backing::File {
                file,
                offset,
                window: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn anonymous_memory_is_demand_paged() {
        let mut mm = space();
        let frames = mm.ram.allocated_frames();
        let addr = mm
            .map_anonymous(
                Placement::Hint(0),
                3 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        assert_eq!(
            mm.ram.allocated_frames(),
            frames,
            "mapping allocates nothing"
        );
        assert_eq!(translation(&mm, addr), None);

        assert_eq!(
            mm.handle_fault(addr + 0x10, Access::Write),
            Ok(FaultOutcome::Resolved)
        );
        let t = translation(&mm, addr).expect("populated");
        assert_eq!(
            t.perm,
            PagePerm::User {
                write: true,
                exec: false
            }
        );
        assert!(
            !flushed(&mut mm),
            "a new non-executable page needs no flush"
        );
    }

    #[test]
    fn faults_outside_or_against_vmas_are_segv() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::R, VmaKind::Anonymous)
            .unwrap();
        assert_eq!(
            mm.handle_fault(addr, Access::Write),
            Ok(FaultOutcome::Segv(SegvCode::AccErr))
        );
        assert_eq!(
            mm.handle_fault(addr, Access::Exec),
            Ok(FaultOutcome::Segv(SegvCode::AccErr))
        );
        assert_eq!(
            mm.handle_fault(addr + PAGE_SIZE, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::MapErr))
        );
        assert_eq!(
            mm.handle_fault(0, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::MapErr))
        );
    }

    #[test]
    fn low_4gib_addresses_are_mappable() {
        // The reason this runtime exists: ART needs its heap below 4 GiB.
        let mut mm = space();
        let addr = mm.map_anonymous(
            Placement::Fixed(0x7000_0000),
            PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        );
        assert_eq!(addr, Ok(0x7000_0000));
        mm.write_user(0x7000_0000, b"art").unwrap();
        let mut back = [0; 3];
        mm.read_user(0x7000_0000, &mut back).unwrap();
        assert_eq!(&back, b"art");
    }

    #[test]
    fn fixed_mappings_validate_and_replace() {
        let mut mm = space();
        assert_eq!(
            mm.map_anonymous(
                Placement::Fixed(0x1001),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.map_anonymous(
                Placement::Fixed(0x1000),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous
            ),
            Err(Errno::EPERM),
            "below mmap_min_addr"
        );
        assert_eq!(
            mm.map_anonymous(
                Placement::Fixed(USER_VA_END),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous
            ),
            Err(Errno::ENOMEM)
        );

        let addr = 0x2000_0000;
        mm.map_anonymous(
            Placement::Fixed(addr),
            PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        )
        .unwrap();
        mm.write_user(addr, b"old").unwrap();
        assert_eq!(
            mm.map_anonymous(
                Placement::FixedNoReplace(addr),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous
            ),
            Err(Errno::EEXIST)
        );
        mm.map_anonymous(
            Placement::Fixed(addr),
            PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        )
        .unwrap();
        let mut back = [0xff; 3];
        mm.read_user(addr, &mut back).unwrap();
        assert_eq!(back, [0; 3], "MAP_FIXED replaced the old contents");
        assert!(flushed(&mut mm), "replacing a populated page needs a flush");
    }

    #[test]
    fn hints_are_honoured_when_free() {
        let mut mm = space();
        let a = mm
            .map_anonymous(
                Placement::Hint(0x3000_0000),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        assert_eq!(a, 0x3000_0000);
        let b = mm
            .map_anonymous(
                Placement::Hint(0x3000_0000),
                PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        assert_ne!(b, a, "an occupied hint falls back to the top-down search");
        assert!(b < MMAP_TOP);
        let c = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        assert!(c < b, "top-down allocation");
    }

    #[test]
    fn unmap_frees_frames_and_requests_flush() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(
                Placement::Hint(0),
                2 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        mm.write_user(addr, &[1; 2 * to_usize(PAGE_SIZE)]).unwrap();
        let frames = mm.ram.allocated_frames();
        mm.unmap(addr, 2 * PAGE_SIZE).unwrap();
        // Another vCPU may still translate to the frames until the flush.
        assert_eq!(mm.ram.allocated_frames(), frames, "not reusable yet");
        assert!(flushed(&mut mm));
        assert_eq!(mm.ram.allocated_frames(), frames - 2);
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::MapErr))
        );
        assert_eq!(mm.unmap(addr + 1, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(mm.unmap(addr, 0), Err(Errno::EINVAL));
        assert_eq!(
            mm.unmap(addr, PAGE_SIZE),
            Ok(()),
            "unmapping a hole succeeds"
        );
    }

    #[test]
    fn protect_none_preserves_contents() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        mm.write_user(addr, b"keep").unwrap();
        mm.protect(addr, PAGE_SIZE, Prot::NONE).unwrap();
        assert!(flushed(&mut mm));
        let mut back = [0; 4];
        assert_eq!(mm.read_user(addr, &mut back), Err(Errno::EFAULT));
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::AccErr))
        );
        mm.protect(addr, PAGE_SIZE, Prot::RW).unwrap();
        mm.read_user(addr, &mut back).unwrap();
        assert_eq!(&back, b"keep");
    }

    #[test]
    fn protect_errors() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        assert_eq!(mm.protect(addr + 1, PAGE_SIZE, Prot::R), Err(Errno::EINVAL));
        assert_eq!(
            mm.protect(addr, 2 * PAGE_SIZE, Prot::R),
            Err(Errno::ENOMEM),
            "partly unmapped"
        );
        assert_eq!(mm.protect(addr, 0, Prot::R), Ok(()));
    }

    #[test]
    fn making_a_page_executable_requests_flush() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        mm.write_user(addr, &[0; 4]).unwrap();
        flushed(&mut mm);
        mm.protect(addr, PAGE_SIZE, Prot::RX).unwrap();
        assert!(
            flushed(&mut mm),
            "new code must not be served from a stale I-cache"
        );
    }

    #[test]
    fn spurious_faults_request_flush() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::R, VmaKind::Anonymous)
            .unwrap();
        mm.handle_fault(addr, Access::Read).unwrap();
        mm.protect(addr, PAGE_SIZE, Prot::RW).unwrap();
        assert!(!flushed(&mut mm), "upgrades need no immediate flush");
        // A stale read-only TLB entry may still fault the write.
        assert_eq!(
            mm.handle_fault(addr, Access::Write),
            Ok(FaultOutcome::Resolved)
        );
        assert!(flushed(&mut mm));
    }

    #[test]
    fn brk_grows_and_shrinks() {
        let mut mm = space();
        let start = 0x40_0000;
        mm.init_brk(start);
        assert_eq!(mm.brk(0), start, "brk(0) queries");
        assert_eq!(mm.brk(start + 10), start + 10);
        mm.write_user(start, b"heap").unwrap();
        assert_eq!(mm.brk(start + 3 * PAGE_SIZE), start + 3 * PAGE_SIZE);
        mm.write_user(start + 2 * PAGE_SIZE, b"more").unwrap();
        assert_eq!(mm.brk(start + 1), start + 1);
        assert_eq!(
            mm.handle_fault(start + 2 * PAGE_SIZE, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::MapErr))
        );
        let mut back = [0; 4];
        mm.read_user(start, &mut back).unwrap();
        assert_eq!(&back, b"heap", "shrinking keeps the first page");
        assert_eq!(mm.brk(start - 1), start + 1, "cannot go below the start");
    }

    #[test]
    fn brk_refuses_to_grow_into_mappings() {
        let mut mm = space();
        let start = 0x40_0000;
        mm.init_brk(start);
        mm.map_anonymous(
            Placement::Fixed(start + 4 * PAGE_SIZE),
            PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        )
        .unwrap();
        assert_eq!(mm.brk(start + 8 * PAGE_SIZE), start);
        assert_eq!(mm.brk(start + 4 * PAGE_SIZE), start + 4 * PAGE_SIZE);
    }

    #[test]
    fn user_copies_span_pages_and_check_rights() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(
                Placement::Hint(0),
                3 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        let data: Vec<u8> = (0..2 * to_usize(PAGE_SIZE) + 100)
            .map(|i| i.to_le_bytes()[0])
            .collect();
        mm.write_user(addr + 50, &data).unwrap();
        let mut back = vec![0; data.len()];
        mm.read_user(addr + 50, &mut back).unwrap();
        assert_eq!(back, data);

        // Reading untouched memory gives zeros without allocating.
        let other = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::R, VmaKind::Anonymous)
            .unwrap();
        let frames = mm.ram.allocated_frames();
        let mut zeros = [0xff; 8];
        mm.read_user(other, &mut zeros).unwrap();
        assert_eq!(zeros, [0; 8]);
        assert_eq!(mm.ram.allocated_frames(), frames);

        assert_eq!(mm.write_user(other, b"x"), Err(Errno::EFAULT), "read-only");
        assert_eq!(mm.write_user(0x10, b"x"), Err(Errno::EFAULT), "unmapped");
        assert_eq!(
            mm.read_user(u64::MAX - 1, &mut zeros),
            Err(Errno::EFAULT),
            "overflow"
        );
        mm.write_loader(other, b"x")
            .expect("the loader may write read-only mappings");
    }

    #[test]
    fn reserved_region_is_protected() {
        let mut mm = space();
        mm.map_reserved(KERNEL_BASE, KERNEL_SIZE / 2, KERNEL_SIZE / 2)
            .unwrap();
        assert_eq!(
            translation(&mm, KERNEL_BASE),
            Some(Translation {
                ipa: KERNEL_BASE,
                perm: PagePerm::KernelCode
            }),
            "identity mapped"
        );
        assert_eq!(
            translation(&mm, KERNEL_BASE + KERNEL_SIZE - 1)
                .unwrap()
                .perm,
            PagePerm::KernelData
        );
        let fixed = mm.map_anonymous(
            Placement::Fixed(KERNEL_BASE),
            PAGE_SIZE,
            Prot::RW,
            VmaKind::Anonymous,
        );
        assert_eq!(fixed, Err(Errno::ENOMEM));
        assert_eq!(mm.unmap(KERNEL_BASE, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(
            mm.protect(KERNEL_BASE, PAGE_SIZE, Prot::RW),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            mm.handle_fault(KERNEL_BASE, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::AccErr))
        );
        let mut byte = [0];
        assert_eq!(mm.read_user(KERNEL_BASE, &mut byte), Err(Errno::EFAULT));
        assert_eq!(mm.write_loader(KERNEL_BASE, b"x"), Err(Errno::EFAULT));
    }

    fn anon(mm: &mut AddressSpace, placement: Placement, pages: u64) -> u64 {
        mm.map_anonymous(placement, pages * PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap()
    }

    fn read_byte(mm: &mut AddressSpace, addr: u64) -> u8 {
        let mut b = [0u8];
        mm.read_user(addr, &mut b).unwrap();
        b[0]
    }

    #[test]
    fn remap_grows_in_place_when_free() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Fixed(0x1000_0000), 2);
        mm.write_user(addr, b"kept").unwrap();
        mm.unmap(addr + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(
            mm.remap(addr, PAGE_SIZE, 3 * PAGE_SIZE, Remap::InPlace, false),
            Ok(addr)
        );
        assert_eq!(read_byte(&mut mm, addr), b'k');
        mm.write_user(addr + 2 * PAGE_SIZE, b"x").unwrap();
        assert!(mm.vmas.is_fully_mapped(addr, addr + 3 * PAGE_SIZE));
    }

    #[test]
    fn remap_moves_pages_without_copying() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 2);
        // Something right after it, so it cannot grow in place.
        anon(&mut mm, Placement::Fixed(addr + 2 * PAGE_SIZE), 1);
        mm.write_user(addr, b"first").unwrap();
        mm.write_user(addr + PAGE_SIZE, b"second").unwrap();
        let frame = translation(&mm, addr).unwrap().ipa;
        let frames = mm.ram.allocated_frames();
        flushed(&mut mm);

        assert_eq!(
            mm.remap(addr, 2 * PAGE_SIZE, 4 * PAGE_SIZE, Remap::InPlace, false),
            Err(Errno::ENOMEM)
        );
        let new = mm
            .remap(addr, 2 * PAGE_SIZE, 4 * PAGE_SIZE, Remap::MayMove, false)
            .unwrap();
        assert_ne!(new, addr);
        assert!(flushed(&mut mm), "old translations must go");
        assert_eq!(translation(&mm, new).unwrap().ipa, frame, "the same frame");
        assert!(
            mm.ram.allocated_frames() <= frames + 3,
            "only page tables are new"
        );
        let mut buf = [0u8; 6];
        mm.read_user(new + PAGE_SIZE, &mut buf).unwrap();
        assert_eq!(&buf, b"second");
        assert_eq!(
            read_byte(&mut mm, new + 3 * PAGE_SIZE),
            0,
            "the new part is zero"
        );
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Segv(SegvCode::MapErr)),
            "the old range is gone"
        );
    }

    #[test]
    fn remap_shrinks_and_moves_to_fixed_addresses() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 3);
        mm.write_user(addr, &[7; 3 * to_usize(PAGE_SIZE)]).unwrap();
        let frames = mm.ram.allocated_frames();
        assert_eq!(
            mm.remap(addr, 3 * PAGE_SIZE, PAGE_SIZE + 1, Remap::InPlace, false),
            Ok(addr)
        );
        assert!(flushed(&mut mm));
        assert_eq!(
            mm.ram.allocated_frames(),
            frames - 1,
            "the tail page is freed"
        );
        assert!(!mm.vmas.is_fully_mapped(addr, addr + 3 * PAGE_SIZE));

        // Fixed, onto an existing mapping that it replaces, and shrinking.
        let target = anon(&mut mm, Placement::Hint(0), 1);
        mm.write_user(target, b"old").unwrap();
        assert_eq!(
            mm.remap(addr, 2 * PAGE_SIZE, PAGE_SIZE, Remap::Fixed(target), false),
            Ok(target)
        );
        assert_eq!(read_byte(&mut mm, target), 7);
        assert!(mm.vmas.find(addr).is_none());
        assert!(mm.vmas.find(addr + PAGE_SIZE).is_none());
    }

    #[test]
    fn remap_part_of_a_file_mapping_keeps_the_offset() {
        let mut mm = space();
        let addr = map_pattern(&mut mm, 8 * PAGE_SIZE, 0, 4, Prot::R);
        let new = mm
            .remap(
                addr + 2 * PAGE_SIZE,
                PAGE_SIZE,
                2 * PAGE_SIZE,
                Remap::MayMove,
                false,
            )
            .unwrap();
        assert_eq!(read_byte(&mut mm, new + 1), pattern(2 * PAGE_SIZE + 1));
        assert_eq!(
            read_byte(&mut mm, new + PAGE_SIZE),
            pattern(3 * PAGE_SIZE),
            "it grows into the file"
        );
        assert_eq!(
            read_byte(&mut mm, addr + 3 * PAGE_SIZE + 1),
            pattern(3 * PAGE_SIZE + 1),
            "the rest stays"
        );
    }

    #[test]
    fn remap_errors() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 2);
        let len = 2 * PAGE_SIZE;
        assert_eq!(
            mm.remap(addr + 1, len, len, Remap::MayMove, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.remap(addr, 0, len, Remap::MayMove, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.remap(addr, len, 0, Remap::MayMove, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.remap(addr, 3 * PAGE_SIZE, len, Remap::MayMove, false),
            Err(Errno::EFAULT),
            "past the VMA"
        );
        assert_eq!(
            mm.remap(addr - PAGE_SIZE, PAGE_SIZE, len, Remap::MayMove, false),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            mm.remap(addr, len, len, Remap::Fixed(addr + PAGE_SIZE), false),
            Err(Errno::EINVAL),
            "overlap"
        );
        assert_eq!(
            mm.remap(addr, len, len, Remap::Fixed(addr + 1), false),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.remap(addr, len, len, Remap::Fixed(0), false),
            Err(Errno::EINVAL),
            "below mmap_min_addr"
        );
        assert_eq!(
            mm.remap(addr, len, len, Remap::InPlace, false),
            Ok(addr),
            "same size is a no-op"
        );
    }

    #[test]
    fn address_spaces_share_ram_and_return_their_frames() {
        let ram = Arc::new(GuestRam::new(RAM_IPA_BASE, 64 * PAGE_SIZE).unwrap());
        let mut spaces = [
            AddressSpace::new(Arc::clone(&ram)).unwrap(),
            AddressSpace::new(Arc::clone(&ram)).unwrap(),
        ];
        let empty = ram.allocated_frames();
        let mut used = Vec::new();
        for (byte, mm) in (1u8..).zip(spaces.iter_mut()) {
            let before = ram.allocated_frames();
            let addr = mm
                .map_anonymous(
                    Placement::Fixed(0x10_0000),
                    4 * PAGE_SIZE,
                    Prot::RW,
                    VmaKind::Anonymous,
                )
                .unwrap();
            // Same address, own memory.
            mm.write_user(addr, &[byte; 4 * to_usize(PAGE_SIZE)])
                .unwrap();
            used.push(ram.allocated_frames() - before);
        }
        for (want, mm) in (1u8..).zip(spaces.iter_mut()) {
            let mut byte = [0];
            mm.read_user(0x10_0000 + 3 * PAGE_SIZE, &mut byte).unwrap();
            assert_eq!(byte, [want]);
        }
        let [first, mut second] = spaces;
        drop(first);
        assert_eq!(
            ram.allocated_frames(),
            empty - 1 + used[1],
            "only the first's frames went, root and all"
        );
        let mut byte = [0];
        second.read_user(0x10_0000, &mut byte).unwrap();
        assert_eq!(byte, [2], "the second's memory is untouched");
        drop(second);
        assert_eq!(ram.allocated_frames(), empty - 2, "both roots went too");
        assert_eq!(Arc::strong_count(&ram), 1);
    }

    #[test]
    fn frames_awaiting_a_flush_are_freed_with_the_address_space() {
        let ram = Arc::new(GuestRam::new(RAM_IPA_BASE, 64 * PAGE_SIZE).unwrap());
        let mut mm = AddressSpace::new(Arc::clone(&ram)).unwrap();
        let addr = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        mm.write_user(addr, &[1]).unwrap();
        mm.unmap(addr, PAGE_SIZE).unwrap();
        // The frame waits for the guest to flush its TLBs.
        assert!(ram.allocated_frames() > 1);
        drop(mm);
        assert_eq!(ram.allocated_frames(), 0);
    }

    #[test]
    fn failed_moves_change_nothing() {
        let mut mm = AddressSpace::new(Arc::new(
            GuestRam::new(RAM_IPA_BASE, 32 * PAGE_SIZE).unwrap(),
        ))
        .unwrap();
        let addr = anon(&mut mm, Placement::Fixed(0x1000_0000), 2);
        mm.write_user(addr, b"one").unwrap();
        mm.write_user(addr + PAGE_SIZE, b"two").unwrap();
        // Use up every frame, then free exactly two.
        let filler = anon(&mut mm, Placement::Fixed(0x2000_0000), 64);
        let mut pages = 0;
        while mm.write_user(filler + pages * PAGE_SIZE, &[1]).is_ok() {
            pages += 1;
        }
        mm.unmap(filler, 2 * PAGE_SIZE).unwrap();
        // The target straddles a 1 GiB (L1) boundary: its first page needs
        // two new tables (taking the free frames) and its second two more,
        // so the move fails after moving one page.
        let far = (1 << 30) * 3 - PAGE_SIZE;
        assert_eq!(
            mm.remap(addr, 2 * PAGE_SIZE, 2 * PAGE_SIZE, Remap::Fixed(far), false),
            Err(Errno::ENOMEM)
        );
        assert!(translation(&mm, far).is_none(), "the moved page came back");
        let mut buf = [0u8; 3];
        mm.read_user(addr, &mut buf).unwrap();
        assert_eq!(&buf, b"one");
        mm.read_user(addr + PAGE_SIZE, &mut buf).unwrap();
        assert_eq!(&buf, b"two");
        assert!(mm.vmas.find(far).is_none());
    }

    #[test]
    fn file_mappings_read_the_file_lazily() {
        let mut mm = space();
        let frames = mm.ram.allocated_frames();
        // A file of 2.5 pages, mapped from its second page.
        let addr = map_pattern(
            &mut mm,
            2 * PAGE_SIZE + PAGE_SIZE / 2,
            PAGE_SIZE,
            2,
            Prot::R,
        );
        assert_eq!(mm.ram.allocated_frames(), frames, "nothing read yet");

        assert_eq!(
            mm.handle_fault(addr + 8, Access::Read),
            Ok(FaultOutcome::Resolved)
        );
        let mut page = vec![0u8; to_usize(PAGE_SIZE)];
        mm.read_user(addr, &mut page).unwrap();
        assert!(
            page.iter()
                .enumerate()
                .all(|(i, &b)| b == pattern(PAGE_SIZE + i as u64))
        );
        let after_first = mm.ram.allocated_frames(); // data page plus page tables

        // The last page is half file, half zeros; copies fault it in too.
        mm.read_user(addr + PAGE_SIZE, &mut page).unwrap();
        let half = to_usize(PAGE_SIZE / 2);
        assert!(
            page[..half]
                .iter()
                .enumerate()
                .all(|(i, &b)| b == pattern(2 * PAGE_SIZE + i as u64))
        );
        assert!(page[half..].iter().all(|&b| b == 0));
        assert_eq!(mm.ram.allocated_frames(), after_first + 1);
    }

    #[test]
    fn pages_past_the_end_of_the_file_are_sigbus() {
        let mut mm = space();
        let addr = map_pattern(&mut mm, PAGE_SIZE, 0, 3, Prot::RW);
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Resolved)
        );
        assert_eq!(
            mm.handle_fault(addr + PAGE_SIZE, Access::Write),
            Ok(FaultOutcome::Bus)
        );
        assert_eq!(
            mm.read_user(addr + 2 * PAGE_SIZE, &mut [0]),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.write_user(addr + PAGE_SIZE, &[1]), Err(Errno::EFAULT));
    }

    #[test]
    fn file_mappings_are_private_copies() {
        let mut mm = space();
        let addr = map_pattern(&mut mm, PAGE_SIZE, 0, 1, Prot::RW);
        mm.write_user(addr + 1, &[0xaa]).unwrap();
        let mut bytes = [0u8; 3];
        mm.read_user(addr, &mut bytes).unwrap();
        assert_eq!(bytes, [pattern(0), 0xaa, pattern(2)]);
    }

    #[test]
    fn discarded_pages_refill_from_their_backing() {
        let mut mm = space();
        let anon = mm
            .map_anonymous(
                Placement::Hint(0),
                2 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        mm.write_user(anon, &[7]).unwrap();
        mm.write_user(anon + PAGE_SIZE, &[8]).unwrap();
        let file = map_pattern(&mut mm, PAGE_SIZE, 0, 1, Prot::RW);
        mm.write_user(file + 1, &[0xaa]).unwrap();
        let frames = mm.ram.allocated_frames();
        flushed(&mut mm);

        mm.discard(anon, 1).unwrap();
        assert!(flushed(&mut mm));
        assert_eq!(mm.ram.allocated_frames(), frames - 1, "the frame is freed");
        let mut byte = [0xff];
        mm.read_user(anon, &mut byte).unwrap();
        assert_eq!(byte, [0], "anonymous memory reads as zeros");
        mm.read_user(anon + PAGE_SIZE, &mut byte).unwrap();
        assert_eq!(byte, [8], "the rest of the range is untouched");

        mm.discard(file, PAGE_SIZE).unwrap();
        mm.read_user(file + 1, &mut byte).unwrap();
        assert_eq!(byte, [pattern(1)], "a private file copy rereads the file");

        // Discarding pages never touched is fine and changes nothing.
        let frames = mm.ram.allocated_frames();
        mm.discard(anon, 2 * PAGE_SIZE).unwrap();
        assert_eq!(mm.discard(anon, 0), Ok(()));
        assert!(flushed(&mut mm));
        assert!(mm.ram.allocated_frames() < frames);
    }

    #[test]
    fn discard_and_advice_errors() {
        let mut mm = space();
        let addr = mm
            .map_anonymous(
                Placement::Hint(0),
                2 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        mm.write_user(addr, &[1]).unwrap();
        mm.unmap(addr + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(mm.advice_range(addr + 1, 1), Err(Errno::EINVAL));
        assert_eq!(mm.advice_range(addr, u64::MAX), Err(Errno::EINVAL));
        assert_eq!(mm.advice_range(addr, 2 * PAGE_SIZE), Err(Errno::ENOMEM));
        assert_eq!(mm.advice_range(KERNEL_BASE, PAGE_SIZE), Err(Errno::ENOMEM));
        assert_eq!(mm.advice_range(addr, 0), Ok(addr));
        assert_eq!(mm.advice_range(addr, PAGE_SIZE), Ok(addr + PAGE_SIZE));
        // The mapped part is discarded even though the call fails.
        assert_eq!(mm.discard(addr, 2 * PAGE_SIZE), Err(Errno::ENOMEM));
        let mut byte = [0xff];
        mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [0]);
        assert_eq!(mm.discard(addr + 1, PAGE_SIZE), Err(Errno::EINVAL));
    }

    #[test]
    fn split_file_mappings_keep_their_offsets() {
        let mut mm = space();
        let addr = map_pattern(&mut mm, 8 * PAGE_SIZE, 2 * PAGE_SIZE, 4, Prot::R);
        // Unmap page 1 and reprotect page 3: four pieces, each with its own
        // file offset.
        mm.unmap(addr + PAGE_SIZE, PAGE_SIZE).unwrap();
        mm.protect(addr + 3 * PAGE_SIZE, PAGE_SIZE, Prot::RW)
            .unwrap();
        for page in [0, 2, 3] {
            let mut byte = [0u8];
            mm.read_user(addr + page * PAGE_SIZE + 7, &mut byte)
                .unwrap();
            assert_eq!(byte[0], pattern((2 + page) * PAGE_SIZE + 7), "page {page}");
        }
        assert_eq!(mm.read_user(addr + PAGE_SIZE, &mut [0]), Err(Errno::EFAULT));
    }

    #[test]
    fn check_user_validates_without_touching() {
        let mut mm = space();
        let frames = mm.ram.allocated_frames();
        let rw = mm
            .map_anonymous(
                Placement::Hint(0),
                2 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        let ro = mm
            .map_anonymous(
                Placement::Fixed(rw + 2 * PAGE_SIZE),
                PAGE_SIZE,
                Prot::R,
                VmaKind::Anonymous,
            )
            .unwrap();
        assert_eq!(mm.check_user(rw, 2 * PAGE_SIZE, Access::Write), Ok(()));
        assert_eq!(
            mm.check_user(rw, 3 * PAGE_SIZE, Access::Read),
            Ok(()),
            "spans two VMAs"
        );
        assert_eq!(
            mm.check_user(rw, 2 * PAGE_SIZE + 1, Access::Write),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            mm.check_user(ro + PAGE_SIZE, 1, Access::Read),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.check_user(u64::MAX, 2, Access::Read), Err(Errno::EFAULT));
        assert_eq!(mm.check_user(rw, 0, Access::Write), Ok(()));
        assert_eq!(mm.ram.allocated_frames(), frames);
    }

    fn handled(features: u64) -> Arc<Userfaultfd> {
        let uffd = Userfaultfd::new();
        uffd.handshake(crate::userfaultfd::API, features).unwrap();
        uffd
    }

    fn page_at(mm: &mut AddressSpace, addr: u64) -> Vec<u8> {
        let mut page = vec![0; to_usize(PAGE_SIZE)];
        mm.read_user(addr, &mut page).unwrap();
        page
    }

    #[test]
    fn missing_pages_are_left_to_the_userfaultfd() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 4);
        mm.write_user(addr, &[7; 16]).unwrap();
        let uffd = handled(0);
        mm.register_userfaultfd(&uffd, addr, addr + 4 * PAGE_SIZE)
            .unwrap();
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Resolved),
            "present"
        );
        assert_eq!(
            mm.handle_fault(addr + PAGE_SIZE + 8, Access::Write),
            Ok(FaultOutcome::Userfault(Arc::clone(&uffd)))
        );
        // System calls cannot wait for it.
        assert_eq!(
            mm.read_user(addr + PAGE_SIZE, &mut [0; 1]),
            Err(Errno::EFAULT)
        );
        assert_eq!(mm.write_user(addr + PAGE_SIZE, &[1]), Err(Errno::EFAULT));
        assert_eq!(read_byte(&mut mm, addr), 7);

        // Page 1 copied from page 0, page 3 zeroed; then 2 fills and 3 stops.
        let frames = mm.ram.allocated_frames();
        let copy = Fill::Copy(addr);
        assert_eq!(
            mm.fill_missing(addr + PAGE_SIZE, PAGE_SIZE, copy),
            Ok(PAGE_SIZE)
        );
        assert_eq!(
            mm.handle_fault(addr + PAGE_SIZE, Access::Write),
            Ok(FaultOutcome::Resolved)
        );
        assert_eq!(page_at(&mut mm, addr + PAGE_SIZE), page_at(&mut mm, addr));
        let zeros = Fill::Zeros;
        assert_eq!(
            mm.fill_missing(addr + 3 * PAGE_SIZE, PAGE_SIZE, zeros),
            Ok(PAGE_SIZE)
        );
        let len = 2 * PAGE_SIZE;
        assert_eq!(
            mm.fill_missing(addr + 2 * PAGE_SIZE, len, zeros),
            Ok(PAGE_SIZE),
            "partial"
        );
        assert_eq!(mm.fill_missing(addr, PAGE_SIZE, zeros), Err(Errno::EEXIST));
        assert_eq!(mm.ram.allocated_frames(), frames + 3);
        assert_eq!(
            page_at(&mut mm, addr + 2 * PAGE_SIZE),
            vec![0; to_usize(PAGE_SIZE)]
        );

        // Discarded pages are missing again.
        mm.discard(addr + PAGE_SIZE, PAGE_SIZE).unwrap();
        assert!(matches!(
            mm.handle_fault(addr + PAGE_SIZE, Access::Read),
            Ok(FaultOutcome::Userfault(_))
        ));
        // The source must be readable, and is copied before the
        // destination is checked.
        let missing = Fill::Copy(addr + PAGE_SIZE);
        assert_eq!(
            mm.fill_missing(addr, PAGE_SIZE, missing),
            Err(Errno::EFAULT)
        );
        let unmapped = Fill::Copy(addr + 64 * PAGE_SIZE);
        assert_eq!(
            mm.fill_missing(addr + PAGE_SIZE, PAGE_SIZE, unmapped),
            Err(Errno::EFAULT)
        );
        // The destination lies in one registered VMA.
        let other = anon(&mut mm, Placement::Hint(0), 1);
        assert_eq!(mm.fill_missing(other, PAGE_SIZE, zeros), Err(Errno::ENOENT));
        let past = addr + 3 * PAGE_SIZE;
        assert_eq!(
            mm.fill_missing(past, 2 * PAGE_SIZE, zeros),
            Err(Errno::ENOENT)
        );

        // Unregistered, or with the context closed, faults fill as before.
        mm.unregister_userfaultfd(&uffd, addr, addr + 2 * PAGE_SIZE)
            .unwrap();
        assert_eq!(
            mm.handle_fault(addr + PAGE_SIZE, Access::Read),
            Ok(FaultOutcome::Resolved)
        );
        mm.discard(addr + 3 * PAGE_SIZE, PAGE_SIZE).unwrap();
        drop(uffd);
        let last = addr + 3 * PAGE_SIZE;
        assert_eq!(
            mm.handle_fault(last, Access::Read),
            Ok(FaultOutcome::Resolved)
        );
        assert_eq!(mm.vmas().count(), 2, "the stale registration merges away");
    }

    #[test]
    fn sigbus_contexts_make_faults_sigbus() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 1);
        let uffd = handled(crate::userfaultfd::feature::SIGBUS);
        mm.register_userfaultfd(&uffd, addr, addr + PAGE_SIZE)
            .unwrap();
        assert_eq!(
            mm.handle_fault(addr, Access::Exec),
            Ok(FaultOutcome::Segv(SegvCode::AccErr))
        );
        assert_eq!(mm.handle_fault(addr, Access::Read), Ok(FaultOutcome::Bus));
        assert_eq!(mm.fill_missing(addr, PAGE_SIZE, Fill::Zeros), Ok(PAGE_SIZE));
        assert_eq!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Resolved)
        );
    }

    #[test]
    fn registration_follows_linux_rules() {
        let mut mm = space();
        let (uffd, other) = (handled(0), handled(0));
        let low = anon(&mut mm, Placement::Hint(0x4000_0000), 4);
        let high = anon(&mut mm, Placement::Hint(low + 6 * PAGE_SIZE), 2);
        let top = high + 2 * PAGE_SIZE;
        assert_eq!(
            mm.register_userfaultfd(&uffd, top + 0x100_0000, top + 0x100_1000),
            Err(Errno::ENOMEM),
            "nothing at or above"
        );
        let hole = low + 4 * PAGE_SIZE;
        assert_eq!(
            mm.register_userfaultfd(&uffd, hole, hole + PAGE_SIZE),
            Err(Errno::EINVAL),
            "only a hole"
        );
        // A middle part splits its VMA; holes in the range are skipped.
        mm.register_userfaultfd(&uffd, low + PAGE_SIZE, high + PAGE_SIZE)
            .unwrap();
        let registered: Vec<(u64, u64, bool)> = mm
            .vmas()
            .map(|v| (v.start, v.end, v.uffd.is(&uffd)))
            .collect();
        assert_eq!(
            registered,
            [
                (low, low + PAGE_SIZE, false),
                (low + PAGE_SIZE, low + 4 * PAGE_SIZE, true),
                (high, high + PAGE_SIZE, true),
                (high + PAGE_SIZE, top, false),
            ]
        );
        assert_eq!(
            mm.register_userfaultfd(&other, low, low + 2 * PAGE_SIZE),
            Err(Errno::EBUSY)
        );
        assert_eq!(
            mm.register_userfaultfd(&uffd, low, low + 2 * PAGE_SIZE),
            Ok(()),
            "again, and more"
        );
        // Only anonymous memory.
        let file = map_pattern(&mut mm, PAGE_SIZE, 0, 1, Prot::RW);
        assert_eq!(
            mm.register_userfaultfd(&uffd, file, file + PAGE_SIZE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mm.unregister_userfaultfd(&uffd, file, file + PAGE_SIZE),
            Err(Errno::EINVAL)
        );
        // Unregistering wakes the threads waiting in the range.
        let waiter = Arc::new(crate::wait::Waiter::new());
        uffd.add_fault(&waiter, low + 2 * PAGE_SIZE, false, 1);
        mm.unregister_userfaultfd(&other, low, top).unwrap();
        assert!(mm.vmas().any(|v| v.uffd.is(&uffd)), "only its own");
        mm.unregister_userfaultfd(&uffd, low, top).unwrap();
        assert!(waiter.ended().is_some());
        assert_eq!(mm.vmas().filter(|v| v.end <= top).count(), 2, "merged back");
    }

    #[test]
    fn remap_can_leave_the_old_range_mapped() {
        let mut mm = space();
        let addr = anon(&mut mm, Placement::Hint(0), 2);
        mm.write_user(addr, &[5; 2]).unwrap();
        mm.write_user(addr + PAGE_SIZE, &[6]).unwrap();
        let uffd = handled(0);
        mm.register_userfaultfd(&uffd, addr, addr + 2 * PAGE_SIZE)
            .unwrap();
        let frames = mm.ram.allocated_frames();
        let len = 2 * PAGE_SIZE;
        let new = mm.remap(addr, len, len, Remap::MayMove, true).unwrap();
        assert_ne!(new, addr);
        assert_eq!(mm.ram.allocated_frames(), frames, "moved, not copied");
        assert_eq!(
            (
                read_byte(&mut mm, new + 1),
                read_byte(&mut mm, new + PAGE_SIZE)
            ),
            (5, 6)
        );
        // The old range keeps its registration and lost its pages; the new
        // one is registered with nothing.
        assert!(matches!(
            mm.handle_fault(addr, Access::Read),
            Ok(FaultOutcome::Userfault(_))
        ));
        assert!(mm.vmas.find(new).unwrap().uffd.context().is_none());
        // Into a fixed place, over what was there; unregistered memory
        // reads zeros afterwards.
        let target = anon(&mut mm, Placement::Hint(0), 2);
        mm.write_user(target, &[9]).unwrap();
        let fixed = Remap::Fixed(target);
        assert_eq!(mm.remap(new, len, len, fixed, true), Ok(target));
        assert_eq!(read_byte(&mut mm, target + PAGE_SIZE), 6);
        assert_eq!(read_byte(&mut mm, new + PAGE_SIZE), 0);
    }

    /// Work on a huge, mostly untouched range costs what is mapped in it,
    /// not its size: per page, each call here would visit 2^25 pages.
    #[test]
    fn sparse_ranges_cost_what_they_hold() {
        const BIG: u64 = 128 << 30;
        let mut mm = space();
        let at = mm
            .map_anonymous(Placement::Hint(0), BIG, Prot::RW, VmaKind::Anonymous)
            .unwrap();
        let touched = [at + 5 * PAGE_SIZE, at + BIG / 2, at + BIG - PAGE_SIZE];
        for (&page, i) in touched.iter().zip(0u8..) {
            mm.write_user(page, &[i + 1]).unwrap();
        }
        mm.protect(at, BIG, Prot::R).unwrap();
        assert_eq!(read_byte(&mut mm, touched[1]), 2);
        assert_eq!(
            mm.tables.translate(&mm.ram, touched[2]).unwrap().perm,
            page_perm(Prot::R)
        );
        mm.protect(at, BIG, Prot::RW).unwrap();

        let moved = mm.remap(at, BIG, BIG, Remap::MayMove, true).unwrap();
        for (&page, i) in touched.iter().zip(0u8..) {
            assert_eq!(read_byte(&mut mm, moved + (page - at)), i + 1);
        }
        let frames = mm.ram.allocated_frames();
        mm.discard(moved, BIG).unwrap();
        assert!(flushed(&mut mm));
        assert_eq!(mm.ram.allocated_frames(), frames - 3, "the three pages");
        assert_eq!(read_byte(&mut mm, moved + BIG / 2), 0);
    }

    /// A move that runs out of frames for page tables partway puts back the
    /// pages it moved, whenever it runs out.
    #[test]
    fn a_failed_move_puts_every_page_back() {
        const TABLE: u64 = 2 << 20;
        let mut rolled_back = 0;
        for free in 0..8 {
            let mut mm = space();
            let old = 0x40_0000_0000;
            mm.map_anonymous(
                Placement::Fixed(old),
                2 * TABLE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
            let pages = [old + PAGE_SIZE, old + TABLE + 3 * PAGE_SIZE];
            for (&page, i) in pages.iter().zip(0u8..) {
                mm.write_user(page, &[i + 7]).unwrap();
            }
            // Leave `free` frames: each new table at the target needs one.
            let mut taken = Vec::new();
            while let Ok(frame) = mm.ram.alloc_frame() {
                taken.push(frame);
            }
            for frame in taken.drain(..free) {
                mm.ram.free_frame(frame);
            }
            let target = Remap::Fixed(0x60_0000_0000);
            match mm.remap(old, 2 * TABLE, 2 * TABLE, target, false) {
                Ok(new) => {
                    for (&page, i) in pages.iter().zip(0u8..) {
                        assert_eq!(read_byte(&mut mm, new + (page - old)), i + 7);
                    }
                }
                Err(errno) => {
                    assert_eq!(errno, Errno::ENOMEM);
                    for (&page, i) in pages.iter().zip(0u8..) {
                        let at = mm.tables.translate(&mm.ram, page).map(|t| t.ipa);
                        assert!(at.is_some(), "{free} free: page {i} is back");
                        assert_eq!(read_byte(&mut mm, page), i + 7);
                    }
                    let moved = mm.tables.next_present(&mm.ram, 0x60_0000_0000, u64::MAX);
                    rolled_back += usize::from(moved.is_none());
                }
            }
        }
        assert!(rolled_back > 0, "some move failed partway");
    }

    /// Files mapped private.
    mod private {
        use super::*;
        use crate::fs::OpenFile;
        use crate::fs::testing::TempDir;
        use crate::layout::WINDOW_IPA_BASE;
        use crate::shared::testing::{Recorder, Refuser};

        /// An address space with windows, the record of what they map, and
        /// a file of `len` bytes, those of page `n` being `n + 1`.
        fn setup(len: u64) -> (AddressSpace, Recorder, Arc<OpenFile>, TempDir) {
            let mut mm = space();
            let recorder = Recorder::default();
            mm.set_window_space(WindowSpace::new(Box::new(recorder.clone())));
            let dir = TempDir::new();
            let byte = |at| u8::try_from(at / PAGE_SIZE + 1).unwrap();
            let contents: Vec<u8> = (0..len).map(byte).collect();
            std::fs::write(dir.path().join("f"), contents).unwrap();
            let file = Arc::new(OpenFile::from_host_path(b"/f", &dir.path().join("f")).unwrap());
            (mm, recorder, file, dir)
        }

        fn map(mm: &mut AddressSpace, file: &Arc<OpenFile>, len: u64, offset: u64) -> u64 {
            let file = Arc::clone(file);
            mm.map_file(Placement::Hint(0), len, Prot::RW, file, offset)
                .unwrap()
        }

        fn mapped(recorder: &Recorder) -> Vec<(u64, u64, bool)> {
            recorder.0.lock().unwrap().clone()
        }

        fn fault(mm: &mut AddressSpace, addr: u64, access: Access) {
            assert_eq!(mm.handle_fault(addr, access), Ok(FaultOutcome::Resolved));
        }

        fn byte(mm: &mut AddressSpace, addr: u64) -> Result<u8, Errno> {
            let mut byte = [0u8];
            mm.read_user(addr, &mut byte).map(|()| byte[0])
        }

        const READ_ONLY: PagePerm = PagePerm::User {
            write: false,
            exec: false,
        };

        #[test]
        fn pages_are_the_files_until_written() {
            let (mut mm, recorder, file, _dir) = setup(3 * PAGE_SIZE);
            // The page tables for the range are there after the first.
            let at = map(&mut mm, &file, 3 * PAGE_SIZE, 0);
            assert_eq!(
                mapped(&recorder),
                [(WINDOW_IPA_BASE, HOST_PAGE_SIZE, false)]
            );
            fault(&mut mm, at + PAGE_SIZE, Access::Read);
            for page in 0..3 {
                let page = page * PAGE_SIZE;
                let there = translation(&mm, at + page).expect("mapped with the one read");
                assert_eq!((there.ipa, there.perm), (WINDOW_IPA_BASE + page, READ_ONLY));
            }
            assert_eq!(mm.resident_bytes(), 3 * PAGE_SIZE);
            assert_eq!(mm.resident_set().file, 3 * PAGE_SIZE);
            assert!(!flushed(&mut mm));

            let frames = mm.ram.allocated_frames();
            fault(&mut mm, at + PAGE_SIZE, Access::Write);
            assert!(flushed(&mut mm), "the old page may be in a TLB");
            assert_eq!(mm.ram.allocated_frames(), frames + 1);
            let copy = translation(&mm, at + PAGE_SIZE).unwrap();
            assert!(mm.ram.contains(copy.ipa));
            assert_eq!(copy.perm, page_perm(Prot::RW));
            assert_eq!(byte(&mut mm, at + PAGE_SIZE + 9), Ok(2));
            // The runtime's writes copy too, and none is in the file.
            mm.write_user(at + 2 * PAGE_SIZE + 1, &[9]).unwrap();
            mm.write_user(at + PAGE_SIZE, &[8]).unwrap();
            assert_eq!(byte(&mut mm, at + 2 * PAGE_SIZE), Ok(3));
            assert_eq!(byte(&mut mm, at + 2 * PAGE_SIZE + 1), Ok(9));
            assert_eq!(mm.ram.allocated_frames(), frames + 2);
            let mut back = [0u8; 2];
            file.pread(&mut back, 2 * PAGE_SIZE).unwrap();
            assert_eq!(back, [3, 3]);
            assert_eq!(mm.resident_bytes(), 3 * PAGE_SIZE);
            // Dropped, they are the file's again.
            mm.discard(at, 3 * PAGE_SIZE).unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(mm.ram.allocated_frames(), frames);
            assert_eq!(byte(&mut mm, at + 2 * PAGE_SIZE + 1), Ok(3));
        }

        #[test]
        fn a_page_first_written_is_only_copied() {
            let (mut mm, _, file, _dir) = setup(2 * PAGE_SIZE);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Write);
            assert!(mm.ram.contains(translation(&mm, at).unwrap().ipa));
            assert_eq!(translation(&mm, at + PAGE_SIZE), None);
            assert!(!flushed(&mut mm));
            // One read next to it leaves it.
            fault(&mut mm, at + PAGE_SIZE, Access::Read);
            assert!(mm.ram.contains(translation(&mm, at).unwrap().ipa));
            assert_eq!(mm.resident_bytes(), 2 * PAGE_SIZE);
        }

        #[test]
        fn only_what_is_near_is_mapped_with_a_page() {
            let (mut mm, _, file, _dir) = setup(64 * PAGE_SIZE + 1);
            let near = FAULT_AROUND / PAGE_SIZE;
            let at = map(&mut mm, &file, 70 * PAGE_SIZE, 0);
            let there = |mm: &AddressSpace| -> Vec<u64> {
                let pages = 0..70;
                pages
                    .filter(|page| translation(mm, at + page * PAGE_SIZE).is_some())
                    .collect()
            };
            // Of the aligned part of memory it is in.
            let into = near - (at / PAGE_SIZE) % near;
            fault(&mut mm, at + into * PAGE_SIZE, Access::Read);
            assert_eq!(there(&mm), (into..into + near).collect::<Vec<_>>());
            fault(&mut mm, at, Access::Read);
            assert_eq!(there(&mm), (0..into + near).collect::<Vec<_>>());
            // And only what the file has.
            fault(&mut mm, at + 64 * PAGE_SIZE, Access::Read);
            assert_eq!(there(&mm).last(), Some(&64));
            assert_eq!(byte(&mut mm, at + 64 * PAGE_SIZE), Ok(65));
            assert_eq!(byte(&mut mm, at + 64 * PAGE_SIZE + 1), Ok(0));
            let past = at + 65 * PAGE_SIZE;
            assert_eq!(mm.handle_fault(past, Access::Read), Ok(FaultOutcome::Bus));
            assert_eq!(mm.handle_fault(past, Access::Write), Ok(FaultOutcome::Bus));
            assert_eq!(byte(&mut mm, past), Err(Errno::EFAULT));
        }

        #[test]
        fn a_page_that_starts_where_the_file_ends_is_not_mapped() {
            let (mut mm, _, file, _dir) = setup(3 * PAGE_SIZE);
            // The window has it, as it is of whole host pages.
            let at = map(&mut mm, &file, 4 * PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Read);
            assert_eq!(translation(&mm, at + 3 * PAGE_SIZE), None);
            assert_eq!(mm.resident_bytes(), 3 * PAGE_SIZE);
        }

        #[test]
        fn protection_changes_keep_the_file_from_writes() {
            let (mut mm, _, file, _dir) = setup(PAGE_SIZE);
            let at = map(&mut mm, &file, PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Read);
            for prot in [Prot::RX, Prot::RW] {
                mm.protect(at, PAGE_SIZE, prot).unwrap();
                let there = translation(&mm, at).unwrap();
                assert_eq!(there.ipa, WINDOW_IPA_BASE);
                let exec = prot.exec;
                assert_eq!(there.perm, PagePerm::User { write: false, exec });
            }
            mm.protect(at, PAGE_SIZE, Prot::RX).unwrap();
            // As a debugger does.
            mm.write_loader(at, &[5]).unwrap();
            assert_eq!(byte(&mut mm, at), Ok(5));
            let there = translation(&mm, at).unwrap();
            assert!(mm.ram.contains(there.ipa));
            assert_eq!(there.perm, page_perm(Prot::RX));
        }

        #[test]
        fn a_child_has_the_files_pages_and_copies_its_own() {
            let (mut mm, recorder, file, _dir) = setup(2 * PAGE_SIZE);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Read);
            mm.write_user(at + PAGE_SIZE, &[7]).unwrap();
            flushed(&mut mm);
            let mut child = mm.fork().unwrap();
            drop(file);
            drop(mm);
            assert_eq!(mapped(&recorder).len(), 1, "the child reads through it");
            assert_eq!(byte(&mut child, at), Ok(1));
            assert_eq!(byte(&mut child, at + PAGE_SIZE), Ok(7));
            child.write_user(at, &[6]).unwrap();
            assert_eq!(byte(&mut child, at), Ok(6));
            assert_eq!(child.resident_bytes(), 2 * PAGE_SIZE);
            drop(child);
            assert_eq!(mapped(&recorder), []);
        }

        #[test]
        fn a_window_stays_until_the_flush() {
            let (mut mm, recorder, file, _dir) = setup(4 * PAGE_SIZE);
            let at = map(&mut mm, &file, 4 * PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Read);
            mm.unmap(at, 2 * PAGE_SIZE).unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(mapped(&recorder).len(), 1, "the rest is still mapped");
            mm.unmap(at + 2 * PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
            let flush = mm.take_flush_request(0).expect("a flush");
            assert_eq!(mapped(&recorder).len(), 1);
            mm.finish_flush(flush);
            assert_eq!(mapped(&recorder), []);
        }

        #[test]
        fn a_file_cut_short_takes_its_pages_away() {
            let (mut mm, _, file, dir) = setup(3 * PAGE_SIZE);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, PAGE_SIZE);
            mm.write_user(at + PAGE_SIZE, &[7]).unwrap();
            assert_eq!(byte(&mut mm, at), Ok(2));
            let cut = std::fs::OpenOptions::new()
                .write(true)
                .open(dir.path().join("f"));
            cut.unwrap().set_len(PAGE_SIZE).unwrap();
            // Another program did: what this one wrote is still its own.
            assert_eq!(byte(&mut mm, at), Err(Errno::EFAULT));
            assert_eq!(byte(&mut mm, at + PAGE_SIZE), Ok(7));
            assert_eq!(mm.write_user(at, &[4]), Err(Errno::EFAULT));
            assert_eq!(mm.handle_fault(at, Access::Write), Ok(FaultOutcome::Bus));
            mm.truncate_shared(SharedFile::identity(&*file), PAGE_SIZE);
            assert_eq!(translation(&mm, at), None);
            assert_eq!(mm.handle_fault(at, Access::Read), Ok(FaultOutcome::Bus));
        }

        #[test]
        fn a_file_without_a_window_is_copied() {
            let (mut mm, _, file, _dir) = setup(PAGE_SIZE);
            mm.set_window_space(WindowSpace::new(Box::new(Refuser)));
            let at = map(&mut mm, &file, PAGE_SIZE, 0);
            fault(&mut mm, at, Access::Read);
            assert!(mm.ram.contains(translation(&mm, at).unwrap().ipa));
            assert_eq!(byte(&mut mm, at), Ok(1));
        }
    }

    mod shared {
        use super::*;
        use crate::fs::OpenFile;
        use crate::layout::WINDOW_IPA_BASE;
        use crate::shared::testing::Recorder;

        /// An address space with windows, the record of what they map, and
        /// a memfd of `pages` pages.
        fn setup(pages: u64) -> (AddressSpace, Recorder, Arc<OpenFile>) {
            let mut mm = space();
            let recorder = Recorder::default();
            mm.set_window_space(WindowSpace::new(Box::new(recorder.clone())));
            let file = Arc::new(OpenFile::memfd(b"test", 0o600, 0).unwrap());
            file.truncate(pages * PAGE_SIZE).unwrap();
            (mm, recorder, file)
        }

        fn map(mm: &mut AddressSpace, file: &Arc<OpenFile>, len: u64, offset: u64) -> u64 {
            mm.map_shared(
                Placement::Hint(0),
                len,
                Prot::RW,
                file.clone(),
                offset,
                true,
            )
            .unwrap()
        }

        fn mapped(recorder: &Recorder) -> Vec<(u64, u64, bool)> {
            recorder.0.lock().unwrap().clone()
        }

        fn ipa(mm: &AddressSpace, addr: u64) -> Option<u64> {
            mm.tables.translate(&mm.ram, addr).map(|t| t.ipa)
        }

        #[test]
        fn pages_are_the_files_own() {
            let (mut mm, recorder, file) = setup(3);
            file.pwrite(b"abc", PAGE_SIZE).unwrap();
            let frames = mm.ram.allocated_frames();
            let at = map(&mut mm, &file, 3 * PAGE_SIZE, 0);
            // Three pages fit in one host page.
            assert_eq!(mapped(&recorder), [(WINDOW_IPA_BASE, HOST_PAGE_SIZE, true)]);

            assert_eq!(
                mm.handle_fault(at + PAGE_SIZE, Access::Read),
                Ok(FaultOutcome::Resolved)
            );
            assert_eq!(ipa(&mm, at + PAGE_SIZE), Some(WINDOW_IPA_BASE + PAGE_SIZE));
            let mut got = [0u8; 3];
            mm.read_user(at + PAGE_SIZE, &mut got).unwrap();
            assert_eq!(&got, b"abc");
            mm.write_user(at + 2 * PAGE_SIZE + 5, b"xyz").unwrap();
            let mut back = [0u8; 3];
            file.pread(&mut back, 2 * PAGE_SIZE + 5).unwrap();
            assert_eq!(&back, b"xyz", "a write through the mapping is in the file");
            assert!(
                mm.ram.allocated_frames() - frames <= 3,
                "no frames for the pages, only for tables"
            );
        }

        #[test]
        fn windows_start_at_host_pages() {
            let (mut mm, recorder, file) = setup(8);
            let at = map(&mut mm, &file, PAGE_SIZE, 5 * PAGE_SIZE);
            assert_eq!(
                mapped(&recorder),
                [(WINDOW_IPA_BASE, HOST_PAGE_SIZE, true)],
                "file offsets 16K..32K"
            );
            mm.handle_fault(at, Access::Write).unwrap();
            assert_eq!(ipa(&mm, at), Some(WINDOW_IPA_BASE + PAGE_SIZE));
            // A range across a host page boundary takes two.
            map(&mut mm, &file, 2 * PAGE_SIZE, 3 * PAGE_SIZE);
            assert_eq!(
                mapped(&recorder)[1],
                (WINDOW_IPA_BASE + HOST_PAGE_SIZE, 2 * HOST_PAGE_SIZE, true)
            );
        }

        #[test]
        fn pages_past_the_end_of_the_file_raise_sigbus() {
            let (mut mm, _, file) = setup(1);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            assert_eq!(
                mm.handle_fault(at, Access::Read),
                Ok(FaultOutcome::Resolved)
            );
            assert_eq!(
                mm.handle_fault(at + PAGE_SIZE, Access::Read),
                Ok(FaultOutcome::Bus)
            );
            let mut byte = [0u8];
            assert_eq!(mm.read_user(at + PAGE_SIZE, &mut byte), Err(Errno::EFAULT));
            // Grown, the file has the page.
            file.truncate(2 * PAGE_SIZE).unwrap();
            assert_eq!(
                mm.handle_fault(at + PAGE_SIZE, Access::Read),
                Ok(FaultOutcome::Resolved)
            );
        }

        #[test]
        fn truncation_takes_pages_away() {
            let (mut mm, _, file) = setup(3);
            let at = map(&mut mm, &file, 3 * PAGE_SIZE, 0);
            let other = map(&mut mm, &file, PAGE_SIZE, 2 * PAGE_SIZE);
            for page in [at, at + PAGE_SIZE, at + 2 * PAGE_SIZE, other] {
                mm.handle_fault(page, Access::Read).unwrap();
            }
            assert!(!flushed(&mut mm));
            file.truncate(PAGE_SIZE + 1).unwrap();
            mm.truncate_shared(file.identity(), PAGE_SIZE + 1);
            assert!(ipa(&mm, at + PAGE_SIZE).is_some(), "partly in the file");
            assert_eq!(ipa(&mm, at + 2 * PAGE_SIZE), None);
            assert_eq!(ipa(&mm, other), None, "every mapping of the file");
            assert!(flushed(&mut mm));
            assert_eq!(mm.handle_fault(other, Access::Read), Ok(FaultOutcome::Bus));
            // Another file's mappings stay.
            let (_, _, unrelated) = setup(1);
            mm.truncate_shared(unrelated.identity(), 0);
            assert!(ipa(&mm, at).is_some());
        }

        #[test]
        fn what_another_program_cut_is_not_reached_for() {
            let (mut mm, _, file) = setup(3);
            // From the second page on.
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, PAGE_SIZE);
            mm.write_user(at, &[7; 2 * 4096]).unwrap();
            let page = ipa(&mm, at + PAGE_SIZE).unwrap();
            assert!(mm.is_of_a_file(page));
            assert!(!mm.is_of_a_file(RAM_IPA_BASE));
            // It does not say so to this address space.
            file.truncate(PAGE_SIZE + 1).unwrap();
            let mut byte = [0u8];
            assert_eq!(mm.read_user(at, &mut byte), Ok(()));
            assert_eq!(byte, [7]);
            let cut = at + PAGE_SIZE;
            assert_eq!(mm.read_user(cut, &mut byte), Err(Errno::EFAULT));
            assert_eq!(mm.write_user(cut, &byte), Err(Errno::EFAULT));
            file.truncate(3 * PAGE_SIZE).unwrap();
            assert_eq!(mm.read_user(cut, &mut byte), Ok(()));
            assert_eq!(byte, [0]);
            mm.close_windows();
            assert!(!mm.is_of_a_file(page));
        }

        #[test]
        fn windows_close_after_the_flush() {
            let (mut mm, recorder, file) = setup(4);
            let at = map(&mut mm, &file, 4 * PAGE_SIZE, 0);
            mm.handle_fault(at, Access::Read).unwrap();
            // Half unmapped, the window is still in use.
            mm.unmap(at, 2 * PAGE_SIZE).unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(mapped(&recorder).len(), 1);
            mm.unmap(at + 2 * PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
            let flush = mm.take_flush_request(0).expect("a flush");
            assert_eq!(mapped(&recorder).len(), 1, "until the guest flushes");
            mm.finish_flush(flush);
            assert_eq!(mapped(&recorder), []);
            // Its addresses are free again.
            map(&mut mm, &file, PAGE_SIZE, 0);
            assert_eq!(mapped(&recorder)[0].0, WINDOW_IPA_BASE);
        }

        #[test]
        fn unmapping_closes_only_the_windows_it_empties() {
            let (mut mm, recorder, file) = setup(1);
            let starts = |recorder| -> Vec<u64> { mapped(recorder).iter().map(|m| m.0).collect() };
            let [a, b, c] = [(); 3].map(|()| map(&mut mm, &file, 2 * PAGE_SIZE, 0));
            let all = starts(&recorder);
            assert_eq!(all.len(), 3);
            mm.unmap(b, 2 * PAGE_SIZE).unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(starts(&recorder), [all[0], all[2]]);
            assert_eq!(mm.open_windows.len(), 2);
            // One call that ends two, and leaves nothing behind.
            let (from, to) = (a.min(c), a.max(c) + 2 * PAGE_SIZE);
            mm.unmap(from, to - from).unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(starts(&recorder), []);
            assert!(mm.open_windows.is_empty());
            // With none to close there is nothing for the guest to flush.
            mm.unmap(from, to - from).unwrap();
            assert!(!flushed(&mut mm));
        }

        #[test]
        fn dropping_the_address_space_closes_its_windows() {
            let (mut mm, recorder, file) = setup(1);
            let at = map(&mut mm, &file, PAGE_SIZE, 0);
            map(&mut mm, &file, PAGE_SIZE, 0);
            mm.unmap(at, PAGE_SIZE).unwrap();
            drop(mm);
            assert_eq!(mapped(&recorder), []);
        }

        #[test]
        fn a_window_another_holder_uses_stays_open() {
            let (mut mm, recorder, file) = setup(1);
            let at = map(&mut mm, &file, PAGE_SIZE, 0);
            // Another address space holds the window too, as a forked
            // child would.
            let other = Arc::clone(&mm.open_windows[0]);
            mm.unmap(at, PAGE_SIZE).unwrap();
            assert!(flushed(&mut mm), "this address space lets go of it");
            assert!(mm.open_windows.is_empty());
            assert_eq!(mapped(&recorder).len(), 1, "still in use elsewhere");
            drop(other);
            assert_eq!(mapped(&recorder), []);
        }

        #[test]
        fn address_spaces_of_one_vm_get_separate_windows() {
            let (mut mm, recorder, file) = setup(1);
            let mut second = space();
            second.set_window_space(Arc::clone(mm.windows.as_ref().unwrap()));
            map(&mut mm, &file, PAGE_SIZE, 0);
            map(&mut second, &file, PAGE_SIZE, 0);
            let starts: Vec<u64> = mapped(&recorder).iter().map(|m| m.0).collect();
            assert_eq!(starts, [WINDOW_IPA_BASE, WINDOW_IPA_BASE + HOST_PAGE_SIZE]);
            drop(second);
            assert_eq!(mapped(&recorder).len(), 1, "only the second's went");
            // Shutting down, for the VM's end, takes the rest out.
            mm.close_windows();
            assert_eq!(mapped(&recorder), []);
        }

        #[test]
        fn resident_pages_are_counted_by_what_they_map() {
            let (mut mm, _recorder, file) = setup(2);
            let start = mm.resident_set();
            assert_eq!(start, ResidentSet::default());
            let private = anon(&mut mm, Placement::Hint(0), 3);
            assert_eq!(mm.resident_bytes(), 0, "nothing touched");
            assert_eq!(mm.mapped_bytes(), 3 * PAGE_SIZE);
            mm.write_user(private, &[1; to_usize(2 * PAGE_SIZE)])
                .unwrap();
            let shared = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            mm.write_user(shared, &[1]).unwrap();
            let set = ResidentSet {
                anonymous: 2 * PAGE_SIZE,
                file: 0,
                shared_memory: PAGE_SIZE,
            };
            assert_eq!(mm.resident_set(), set);
            assert_eq!(set.total(), 3 * PAGE_SIZE);
            // A child has them too, and its peak starts there.
            let child = mm.fork().unwrap();
            assert_eq!(child.resident_set(), set);
            assert_eq!(child.peak_resident_bytes(), 3 * PAGE_SIZE);
            // Moving a page adds none; dropping one leaves the peak.
            let moved = mm
                .remap(private, PAGE_SIZE, PAGE_SIZE, Remap::MayMove, true)
                .unwrap();
            assert_eq!(mm.resident_set(), set);
            mm.unmap(moved, PAGE_SIZE).unwrap();
            mm.discard(shared, PAGE_SIZE).unwrap();
            assert_eq!(mm.resident_set().total(), PAGE_SIZE);
            assert_eq!(mm.peak_resident_bytes(), 3 * PAGE_SIZE);
            // Coming back below the peak does not move it.
            mm.write_user(shared, &[1]).unwrap();
            assert_eq!(mm.peak_resident_bytes(), 3 * PAGE_SIZE);
            // A new program starts from nothing.
            let fresh = mm.empty_for_exec().unwrap();
            assert_eq!(
                (fresh.resident_bytes(), fresh.peak_resident_bytes()),
                (0, 0)
            );
        }

        #[test]
        fn a_moved_window_keeps_its_lock_and_what_it_leaves_loses_it() {
            let (mut mm, _recorder, file) = setup(2);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            mm.set_locked(at, 2 * PAGE_SIZE, true).unwrap();
            let moved = mm
                .remap(at, PAGE_SIZE, PAGE_SIZE, Remap::MayMove, true)
                .unwrap();
            assert_eq!(mm.locked_bytes(moved, PAGE_SIZE), Ok(PAGE_SIZE));
            assert_eq!(mm.locked_bytes(at, PAGE_SIZE), Ok(0));
            assert_eq!(mm.locked_bytes(at + PAGE_SIZE, PAGE_SIZE), Ok(PAGE_SIZE));
        }

        #[test]
        fn read_only_windows_stay_read_only() {
            let (mut mm, recorder, file) = setup(1);
            let at = mm
                .map_shared(Placement::Hint(0), PAGE_SIZE, Prot::R, file, 0, false)
                .unwrap();
            assert_eq!(
                mapped(&recorder),
                [(WINDOW_IPA_BASE, HOST_PAGE_SIZE, false)]
            );
            assert_eq!(mm.protect(at, PAGE_SIZE, Prot::RW), Err(Errno::EACCES));
            assert_eq!(mm.protect(at, PAGE_SIZE, Prot::RX), Ok(()));
            assert_eq!(mm.write_loader(at, b"x"), Err(Errno::EFAULT));
            // Code another view wrote may be there: the I-cache must not
            // serve what it held before.
            assert!(!flushed(&mut mm));
            mm.handle_fault(at, Access::Exec).unwrap();
            assert!(flushed(&mut mm));
        }

        #[test]
        fn without_a_mapper_nothing_maps_shared() {
            let mut mm = space();
            let file = Arc::new(OpenFile::memfd(b"x", 0o600, 0).unwrap());
            let result = mm.map_shared(Placement::Hint(0), PAGE_SIZE, Prot::RW, file, 0, true);
            assert_eq!(result, Err(Errno::ENODEV));
        }

        #[test]
        fn a_failed_map_closes_its_window() {
            let (mut mm, recorder, file) = setup(1);
            let taken = map(&mut mm, &file, PAGE_SIZE, 0);
            let result = mm.map_shared(
                Placement::FixedNoReplace(taken),
                PAGE_SIZE,
                Prot::RW,
                file,
                0,
                true,
            );
            assert_eq!(result, Err(Errno::EEXIST));
            assert_eq!(mapped(&recorder).len(), 1);
        }

        #[test]
        fn remapping_keeps_the_pages() {
            let (mut mm, recorder, file) = setup(4);
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            mm.write_user(at + PAGE_SIZE, b"kept").unwrap();
            // Grown and moved, it sees the file still.
            let moved = mm
                .remap(at, 2 * PAGE_SIZE, 4 * PAGE_SIZE, Remap::MayMove, false)
                .unwrap();
            let mut got = [0u8; 4];
            mm.read_user(moved + PAGE_SIZE, &mut got).unwrap();
            assert_eq!(&got, b"kept");
            mm.write_user(moved + 3 * PAGE_SIZE, b"new").unwrap();
            assert!(flushed(&mut mm));
            assert_eq!(mapped(&recorder).len(), 1, "the old window closed");
            // A zero old length maps the same pages again.
            let again = mm
                .remap(moved + PAGE_SIZE, 0, PAGE_SIZE, Remap::MayMove, false)
                .unwrap();
            mm.read_user(again, &mut got).unwrap();
            assert_eq!(&got, b"kept");
            assert_eq!(mm.vmas().filter(|v| v.kind == VmaKind::File).count(), 2);
            assert_eq!(
                mm.remap(again, 0, PAGE_SIZE, Remap::InPlace, false),
                Err(Errno::ENOMEM)
            );
            // Private memory cannot be duplicated that way.
            let anon = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            assert_eq!(
                mm.remap(anon, 0, PAGE_SIZE, Remap::MayMove, false),
                Err(Errno::EINVAL)
            );
        }

        #[test]
        fn writable_mappings_are_known() {
            let (mut mm, _, file) = setup(2);
            assert!(!file.is_writably_mapped());
            mm.map_shared(
                Placement::Hint(0),
                PAGE_SIZE,
                Prot::R,
                file.clone(),
                0,
                false,
            )
            .unwrap();
            assert!(
                !file.is_writably_mapped(),
                "through a read-only description"
            );
            let at = map(&mut mm, &file, 2 * PAGE_SIZE, 0);
            assert!(file.is_writably_mapped());
            // Splitting the mapping and unmapping half keeps it tracked.
            mm.unmap(at, PAGE_SIZE).unwrap();
            assert!(file.is_writably_mapped());
            // Forking shares the writable mapping until both address spaces drop it.
            let mut child = mm.fork().unwrap();
            drop(mm);
            assert!(file.is_writably_mapped());
            child.unmap(at + PAGE_SIZE, PAGE_SIZE).unwrap();
            assert!(!file.is_writably_mapped());
        }

        #[test]
        fn a_child_shares_its_parents_shared_mappings() {
            let (mut parent, recorder, file) = setup(1);
            let at = map(&mut parent, &file, PAGE_SIZE, 0);
            parent.write_user(at, b"before").unwrap();
            let mut child = parent.fork().unwrap();
            assert!(!flushed(&mut parent), "shared pages keep their rights");
            assert_eq!(ipa(&child, at), ipa(&parent, at), "the file's own page");
            child.write_user(at, b"after").unwrap();
            let mut seen = [0; 5];
            parent.read_user(at, &mut seen).unwrap();
            assert_eq!(&seen, b"after", "one page, seen by both");
            drop(parent);
            assert_eq!(
                mapped(&recorder).len(),
                1,
                "the child still uses the window"
            );
            child.unmap(at, PAGE_SIZE).unwrap();
            assert!(flushed(&mut child));
            assert_eq!(mapped(&recorder), []);
        }
    }

    #[test]
    fn locks_follow_what_they_lock() {
        let mut mm = space();
        let at = anon(&mut mm, Placement::Hint(0), 4);
        mm.set_locked(at, 2 * PAGE_SIZE, true).unwrap();
        assert_eq!(
            mm.locked_bytes(at + PAGE_SIZE, 3 * PAGE_SIZE),
            Ok(PAGE_SIZE)
        );
        assert_eq!(mm.vmas().count(), 2, "locked pages are apart");
        // A child inherits none.
        assert_eq!(mm.fork().unwrap().total_locked(), 0);
        assert_eq!(mm.total_locked(), 2 * PAGE_SIZE);
        // Moved, they stay locked; what MREMAP_DONTUNMAP leaves does not.
        let moved = mm
            .remap(at, PAGE_SIZE, PAGE_SIZE, Remap::MayMove, true)
            .unwrap();
        assert_eq!(mm.locked_bytes(at, PAGE_SIZE), Ok(0));
        assert_eq!(mm.locked_bytes(moved, PAGE_SIZE), Ok(PAGE_SIZE));
        mm.set_locked(at, 4 * PAGE_SIZE, false).unwrap();
        assert_eq!(mm.total_locked(), PAGE_SIZE);
        mm.unmap(moved, PAGE_SIZE).unwrap();
        assert_eq!(mm.total_locked(), 0);
    }

    mod fork {
        use super::*;

        /// An address space with `pages` pages of anonymous memory present,
        /// page `i` holding `i + 1`, and the address of the first.
        fn populated(pages: u64) -> (AddressSpace, u64) {
            let mut mm = space();
            let at = anon(&mut mm, Placement::Hint(0), pages);
            for (page, byte) in (0..pages).zip(1u8..) {
                mm.write_user(at + page * PAGE_SIZE, &[byte]).unwrap();
            }
            let _ = flushed(&mut mm);
            (mm, at)
        }

        fn writable(mm: &AddressSpace, va: u64) -> bool {
            matches!(
                translation(mm, va).unwrap().perm,
                PagePerm::User { write: true, .. }
            )
        }

        fn frame(mm: &AddressSpace, va: u64) -> u64 {
            translation(mm, va).unwrap().ipa
        }

        #[test]
        fn private_frames_are_shared_read_only() {
            let (mut parent, at) = populated(2);
            let frames = parent.ram.allocated_frames();
            let mut child = parent.fork().unwrap();
            assert!(flushed(&mut parent), "the parent's entries lost write");
            for va in [at, at + PAGE_SIZE] {
                assert_eq!(frame(&child, va), frame(&parent, va));
                assert_eq!(parent.ram.frame_refs(frame(&parent, va)), 2);
                assert!(!writable(&parent, va) && !writable(&child, va));
            }
            // Only the child's tables are new.
            let tables = parent.ram.allocated_frames() - frames;
            assert!((1..=4).contains(&tables), "{tables} tables");
            assert_eq!(read_byte(&mut child, at + PAGE_SIZE), 2);
            assert_eq!(child.brk, parent.brk);
        }

        #[test]
        fn a_write_copies_a_shared_frame() {
            let (mut parent, at) = populated(1);
            let mut child = parent.fork().unwrap();
            let _ = flushed(&mut parent);
            let old = frame(&parent, at);
            assert_eq!(
                parent.handle_fault(at, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            let copy = frame(&parent, at);
            assert_ne!(copy, old);
            assert!(writable(&parent, at));
            parent.write_user(at, &[7]).unwrap();
            assert_eq!(read_byte(&mut child, at), 1, "the child keeps its own");
            assert_eq!(read_byte(&mut parent, at), 7);
            // The parent holds the old frame until its threads flush.
            assert_eq!(parent.ram.frame_refs(old), 2);
            assert!(flushed(&mut parent));
            assert_eq!(parent.ram.frame_refs(old), 1);
            // Now the child's alone: its write keeps the frame.
            assert_eq!(
                child.handle_fault(at, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            assert_eq!(frame(&child, at), old);
            assert!(writable(&child, at));
            assert!(flushed(&mut child), "its TLBs may hold the read-only entry");
        }

        #[test]
        fn reads_and_executes_share_without_copying() {
            let (mut parent, at) = populated(1);
            let child = parent.fork().unwrap();
            let shared = frame(&child, at);
            assert_eq!(
                parent.handle_fault(at, Access::Read),
                Ok(FaultOutcome::Resolved)
            );
            assert_eq!(frame(&parent, at), shared);
            assert!(!writable(&parent, at));
        }

        #[test]
        fn the_runtimes_writes_copy_too() {
            let (mut parent, at) = populated(1);
            let mut child = parent.fork().unwrap();
            child.write_user(at, &[5]).unwrap();
            assert_eq!(read_byte(&mut parent, at), 1);
            assert_eq!(read_byte(&mut child, at), 5);
            assert_ne!(frame(&child, at), frame(&parent, at));
            assert!(flushed(&mut child));
            // Reading copies nothing.
            let mut buf = [0];
            parent.read_user(at, &mut buf).unwrap();
            assert!(!writable(&parent, at));
        }

        #[test]
        fn mprotect_never_makes_a_shared_frame_writable() {
            let (mut parent, at) = populated(1);
            let mut child = parent.fork().unwrap();
            for prot in [
                Prot::R,
                Prot::RW,
                Prot::NONE,
                Prot {
                    read: true,
                    write: true,
                    exec: true,
                },
            ] {
                parent.protect(at, PAGE_SIZE, prot).unwrap();
            }
            assert_eq!(
                translation(&parent, at).unwrap().perm,
                PagePerm::User {
                    write: false,
                    exec: true
                }
            );
            parent.write_user(at, &[9]).unwrap();
            assert_eq!(read_byte(&mut child, at), 1);
            // Once the parent has its own frame, mprotect may grant write.
            let _ = flushed(&mut parent);
            parent.protect(at, PAGE_SIZE, Prot::R).unwrap();
            parent.protect(at, PAGE_SIZE, Prot::RW).unwrap();
            assert!(writable(&parent, at));
        }

        #[test]
        fn read_only_pages_need_no_flush() {
            let mut parent = space();
            let at = map_pattern(&mut parent, 4 * PAGE_SIZE, 2 * PAGE_SIZE, 2, Prot::R);
            parent.handle_fault(at, Access::Read).unwrap();
            let _ = flushed(&mut parent);
            let mut child = parent.fork().unwrap();
            assert!(!flushed(&mut parent), "nothing lost write");
            assert_eq!(read_byte(&mut child, at), pattern(2 * PAGE_SIZE));
        }

        #[test]
        fn the_runtimes_pages_are_the_same_everywhere() {
            let mut parent = space();
            parent
                .map_reserved(KERNEL_BASE, KERNEL_SIZE / 2, KERNEL_SIZE / 2)
                .unwrap();
            let child = parent.fork().unwrap();
            for va in [KERNEL_BASE, KERNEL_BASE + KERNEL_SIZE - PAGE_SIZE] {
                assert_eq!(translation(&child, va), translation(&parent, va));
            }
            assert_eq!(
                child.vmas().map(|v| (v.start, v.kind)).collect::<Vec<_>>(),
                [(KERNEL_BASE, VmaKind::Reserved)]
            );
        }

        #[test]
        fn fork_advice_leaves_out_or_wipes_ranges() {
            let (mut parent, at) = populated(3);
            parent
                .advise_fork(at, PAGE_SIZE, ForkChange::DontFork)
                .unwrap();
            parent
                .advise_fork(at + PAGE_SIZE, PAGE_SIZE, ForkChange::WipeOnFork)
                .unwrap();
            let mut child = parent.fork().unwrap();
            let ranges = |mm: &AddressSpace| -> Vec<(u64, u64)> {
                mm.vmas().map(|v| (v.start, v.end)).collect()
            };
            assert_eq!(
                ranges(&child),
                [
                    (at + PAGE_SIZE, at + 2 * PAGE_SIZE),
                    (at + 2 * PAGE_SIZE, at + 3 * PAGE_SIZE)
                ]
            );
            assert_eq!(read_byte(&mut child, at + PAGE_SIZE), 0, "wiped");
            assert_eq!(read_byte(&mut child, at + 2 * PAGE_SIZE), 3);
            assert_eq!(
                child.handle_fault(at, Access::Read),
                Ok(FaultOutcome::Segv(SegvCode::MapErr))
            );
            // The parent keeps its pages, writable where they weren't shared.
            assert_eq!(read_byte(&mut parent, at + PAGE_SIZE), 2);
            assert!(writable(&parent, at) && writable(&parent, at + PAGE_SIZE));
            assert!(!writable(&parent, at + 2 * PAGE_SIZE));
            // Undone, the advice goes and the VMAs merge again.
            parent
                .advise_fork(at, PAGE_SIZE, ForkChange::DoFork)
                .unwrap();
            parent
                .advise_fork(at + PAGE_SIZE, PAGE_SIZE, ForkChange::KeepOnFork)
                .unwrap();
            assert_eq!(ranges(&parent), [(at, at + 3 * PAGE_SIZE)]);
        }

        #[test]
        fn fork_advice_follows_linux_rules() {
            let (mut mm, at) = populated(1);
            let file = map_pattern(&mut mm, 0, 0, 1, Prot::R);
            assert_eq!(
                mm.advise_fork(file, PAGE_SIZE, ForkChange::WipeOnFork),
                Err(Errno::EINVAL),
                "only anonymous memory is wiped"
            );
            mm.advise_fork(file, PAGE_SIZE, ForkChange::DontFork)
                .unwrap();
            assert_eq!(
                mm.advise_fork(at, 2 * PAGE_SIZE, ForkChange::DontFork),
                Err(Errno::ENOMEM),
                "past the mapping"
            );
            assert!(
                mm.vmas().find(|v| v.start == at).unwrap().fork.dont_copy,
                "but what is mapped took it"
            );
            assert_eq!(
                mm.advise_fork(at + 1, PAGE_SIZE, ForkChange::DontFork),
                Err(Errno::EINVAL)
            );
        }

        #[test]
        fn fork_advice_takes_only_the_mapped_part_of_its_range() {
            let (mut mm, at) = populated(2);
            let beyond = anon(&mut mm, Placement::Fixed(at + 16 * PAGE_SIZE), 1);
            // From the second page, past the mapping's end into the hole.
            assert_eq!(
                mm.advise_fork(at + PAGE_SIZE, 2 * PAGE_SIZE, ForkChange::DontFork),
                Err(Errno::ENOMEM)
            );
            let advised: Vec<(u64, bool)> =
                mm.vmas().map(|v| (v.start, v.fork.dont_copy)).collect();
            assert_eq!(
                advised,
                [(at, false), (at + PAGE_SIZE, true), (beyond, false)]
            );
        }

        #[test]
        fn a_child_has_no_userfaultfd() {
            let (mut parent, at) = populated(1);
            let uffd = handled(0);
            parent
                .register_userfaultfd(&uffd, at, at + PAGE_SIZE)
                .unwrap();
            parent.discard(at, PAGE_SIZE).unwrap();
            let mut child = parent.fork().unwrap();
            assert!(child.vmas().all(|v| v.uffd.context().is_none()));
            assert_eq!(
                child.handle_fault(at, Access::Read),
                Ok(FaultOutcome::Resolved),
                "its missing pages are its own to fill"
            );
        }

        #[test]
        fn a_child_returns_its_frames() {
            let (mut parent, at) = populated(8);
            let frames = parent.ram.allocated_frames();
            let child = parent.fork().unwrap();
            drop(child);
            assert_eq!(parent.ram.allocated_frames(), frames);
            assert_eq!(parent.ram.frame_refs(frame(&parent, at)), 1);
            // The parent's write keeps its frame, now its alone.
            parent.handle_fault(at, Access::Write).unwrap();
            assert_eq!(parent.ram.allocated_frames(), frames);
        }

        #[test]
        fn a_fork_out_of_memory_changes_nothing_else() {
            let ram = Arc::new(GuestRam::new(RAM_IPA_BASE, 64 * PAGE_SIZE).unwrap());
            let mut parent = AddressSpace::new(Arc::clone(&ram)).unwrap();
            // Pages far apart need tables of their own in the child.
            let mut pages = Vec::new();
            for slot in 0..3u64 {
                let at = parent
                    .map_anonymous(
                        Placement::Fixed(0x10_0000_0000 + slot * 0x10_0000_0000),
                        PAGE_SIZE,
                        Prot::RW,
                        VmaKind::Anonymous,
                    )
                    .unwrap();
                parent.write_user(at, &[1]).unwrap();
                pages.push(at);
            }
            let _ = flushed(&mut parent);
            let free = 64 - ram.allocated_frames();
            // Room for the child's root and some of its tables, not all.
            let hog: Vec<u64> = (0..free - 4).map(|_| ram.alloc_frame().unwrap()).collect();
            let before = ram.allocated_frames();
            assert_eq!(parent.fork().err(), Some(OutOfMemory));
            assert_eq!(ram.allocated_frames(), before, "the child gave all back");
            assert!(flushed(&mut parent), "some entries lost write");
            for &at in &pages {
                assert_eq!(ram.frame_refs(frame(&parent, at)), 1);
                parent.write_user(at, &[2]).unwrap();
            }
            for frame in hog {
                ram.free_frame(frame);
            }
        }

        #[test]
        fn flush_extend_and_return_preserve_retired_frames_and_windows() {
            use crate::fs::OpenFile;
            use crate::shared::testing::Recorder;

            let ram = Arc::new(GuestRam::new(RAM_IPA_BASE, 64 * PAGE_SIZE).unwrap());
            let mut mm = AddressSpace::new(Arc::clone(&ram)).unwrap();
            let recorder = Recorder::default();
            mm.set_window_space(WindowSpace::new(Box::new(recorder.clone())));

            let a = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            let b = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            mm.write_user(a, &[1]).unwrap();
            mm.write_user(b, &[2]).unwrap();
            let allocated = ram.allocated_frames();

            let file_a = Arc::new(OpenFile::memfd(b"a", 0o600, 0).unwrap());
            file_a.truncate(PAGE_SIZE).unwrap();
            let file_b = Arc::new(OpenFile::memfd(b"b", 0o600, 0).unwrap());
            file_b.truncate(PAGE_SIZE).unwrap();
            let shared_a = mm
                .map_shared(Placement::Hint(0), PAGE_SIZE, Prot::RW, file_a, 0, true)
                .unwrap();
            let shared_b = mm
                .map_shared(Placement::Hint(0), PAGE_SIZE, Prot::RW, file_b, 0, true)
                .unwrap();

            mm.unmap(a, PAGE_SIZE).unwrap();
            mm.unmap(shared_a, PAGE_SIZE).unwrap();
            let mut first = mm.take_flush_request(0).expect("first flush");
            mm.unmap(b, PAGE_SIZE).unwrap();
            mm.unmap(shared_b, PAGE_SIZE).unwrap();
            let second = mm.take_flush_request(0).expect("second flush");

            first.extend(second);
            mm.return_flush(first);
            let combined = mm.take_flush_request(0).expect("returned flush");
            assert_eq!(combined.frames.len(), 2);
            assert_eq!(combined.windows.len(), 2);
            assert_eq!(ram.allocated_frames(), allocated);
            assert_eq!(recorder.0.lock().unwrap().len(), 2);
            mm.finish_flush(combined);
            assert_eq!(ram.allocated_frames(), allocated - 2);
            assert_eq!(recorder.0.lock().unwrap().len(), 0);
        }

        #[test]
        fn a_cpu_takes_an_address_space_on_by_its_asid_and_tables() {
            let asids = Asids::default();
            let mut mm = space();
            let root = mm.translation_table_base();
            assert_eq!(root >> 48, 0);
            let switch = mm.take_on(&asids, 0);
            assert_eq!(switch.ttbr0, 1 << 48 | root);
            assert!(!switch.flush_all);

            let mut child = mm.fork().unwrap();
            let childs_root = child.translation_table_base();
            assert_eq!(childs_root >> 48, 0);
            assert_eq!(child.take_on(&asids, 0).ttbr0, 2 << 48 | childs_root);
            assert_eq!(mm.take_on(&asids, 0), switch, "it keeps its own");

            while !space().take_on(&asids, 0).flush_all {}
            assert!(mm.take_on(&asids, 1).flush_all);
        }

        #[test]
        fn tlb_only_and_icache_flushes_are_distinguished() {
            use crate::fs::OpenFile;
            use crate::shared::testing::Recorder;

            let mut mm = space();
            let recorder = Recorder::default();
            mm.set_window_space(WindowSpace::new(Box::new(recorder)));

            // Populating a non-executable page needs no flush.
            let rw = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            assert_eq!(
                mm.handle_fault(rw, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            assert!(mm.take_flush_request(0).is_none());

            // Populating an executable page needs an I-cache flush.
            let rx = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RX, VmaKind::Anonymous)
                .unwrap();
            assert_eq!(
                mm.handle_fault(rx, Access::Exec),
                Ok(FaultOutcome::Resolved)
            );
            let flush = mm.take_flush_request(0).expect("exec populate");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);

            // Populating an executable shared page also needs an I-cache flush; RW does not.
            let memfd = Arc::new(OpenFile::memfd(b"code", 0o600, 0).unwrap());
            memfd.truncate(PAGE_SIZE).unwrap();
            let file: Arc<dyn SharedFile> = memfd;
            let shared_rw = mm
                .map_shared(
                    Placement::Hint(0),
                    PAGE_SIZE,
                    Prot::RW,
                    Arc::clone(&file),
                    0,
                    true,
                )
                .unwrap();
            assert_eq!(
                mm.handle_fault(shared_rw, Access::Read),
                Ok(FaultOutcome::Resolved)
            );
            assert!(mm.take_flush_request(0).is_none());
            let shared_rx = mm
                .map_shared(Placement::Hint(0), PAGE_SIZE, Prot::RX, file, 0, false)
                .unwrap();
            assert_eq!(
                mm.handle_fault(shared_rx, Access::Exec),
                Ok(FaultOutcome::Resolved)
            );
            let flush = mm.take_flush_request(0).expect("shared exec populate");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);

            let prot_rwx = Prot {
                read: true,
                write: true,
                exec: true,
            };

            // mprotect gaining PROT_EXEC needs an I-cache flush.
            mm.protect(rw, PAGE_SIZE, prot_rwx).unwrap();
            let flush = mm.take_flush_request(0).expect("gain exec");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);

            // mprotect downgrading RWX -> RX is TLB-only (already executable).
            mm.protect(rw, PAGE_SIZE, Prot::RX).unwrap();
            let flush = mm.take_flush_request(0).expect("drop write");
            assert!(!flush.needs_icache());
            mm.finish_flush(flush);

            // A subsequent TLB-only op does not downgrade a pending I-cache flush.
            mm.protect(rw, PAGE_SIZE, Prot::RW).unwrap();
            let flush = mm.take_flush_request(0).expect("drop exec");
            assert!(!flush.needs_icache());
            mm.finish_flush(flush);
            mm.protect(rw, PAGE_SIZE, Prot::RX).unwrap();
            mm.unmap(rx, PAGE_SIZE).unwrap();
            let flush = mm.take_flush_request(0).expect("icache + unmap");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);

            // Fork CoW downgrade is TLB-only; CoW copy on an RWX page needs I-cache,
            // while CoW copy on an RW page is TLB-only.
            let rwx = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, prot_rwx, VmaKind::Anonymous)
                .unwrap();
            let rw2 = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            assert_eq!(
                mm.handle_fault(rwx, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            let flush = mm.take_flush_request(0).expect("rwx populate");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);
            assert_eq!(
                mm.handle_fault(rw2, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            let _child = mm.fork().unwrap();
            let flush = mm.take_flush_request(0).expect("fork downgrade");
            assert!(!flush.needs_icache());
            mm.finish_flush(flush);

            assert_eq!(
                mm.handle_fault(rw2, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            let flush = mm.take_flush_request(0).expect("rw cow");
            assert!(!flush.needs_icache());
            mm.finish_flush(flush);

            assert_eq!(
                mm.handle_fault(rwx, Access::Write),
                Ok(FaultOutcome::Resolved)
            );
            let flush = mm.take_flush_request(0).expect("rwx cow");
            assert!(flush.needs_icache());
            mm.finish_flush(flush);
        }

        #[test]
        fn flush_extend_and_return_preserve_icache_requirement() {
            let mut mm = space();
            let a = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            let b = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RX, VmaKind::Anonymous)
                .unwrap();
            mm.write_user(a, &[1]).unwrap();
            mm.unmap(a, PAGE_SIZE).unwrap();
            let mut tlb_only = mm.take_flush_request(0).expect("tlb");
            assert!(!tlb_only.needs_icache());

            assert_eq!(mm.handle_fault(b, Access::Exec), Ok(FaultOutcome::Resolved));
            let icache = mm.take_flush_request(0).expect("icache");
            assert!(icache.needs_icache());

            // Combining TLB-only with I-cache upgrades to I-cache, and returning preserves it.
            tlb_only.extend(icache);
            assert!(tlb_only.needs_icache());
            mm.return_flush(tlb_only);
            let returned_icache = mm.take_flush_request(0).expect("returned icache");
            assert!(returned_icache.needs_icache());
            mm.finish_flush(returned_icache);

            // Returning a TLB-only flush keeps needs_icache false.
            mm.request_tlb_flush();
            let tlb_only = mm.take_flush_request(0).expect("tlb");
            mm.return_flush(tlb_only);
            let returned_tlb = mm.take_flush_request(0).expect("returned tlb");
            assert!(!returned_tlb.needs_icache());
        }

        #[test]
        fn a_thread_flushes_for_itself_until_anothers_flush_is_performed() {
            let mut mm = space();
            assert!(!mm.needs_flush(0));
            assert_eq!(mm.take_flush_request(0), None, "nothing changed yet");
            mm.request_tlb_flush();
            assert!(mm.needs_flush(0));
            assert!(mm.needs_flush(1));
            let first = mm.take_flush_request(0).expect("requested");
            // Another thread cannot tell whether it ran yet. The one that
            // took it runs on only after it.
            assert!(!mm.needs_flush(first.number()));
            assert!(mm.needs_flush(0));
            assert_eq!(mm.take_flush_request(first.number()), None);
            let other = mm.take_flush_request(0).expect("not performed yet");
            assert_eq!(other.number(), first.number(), "they cover the same");
            assert!(!other.needs_icache());
            // Either having run is enough for every thread.
            mm.finish_flush(other);
            assert!(!mm.needs_flush(0));
            assert_eq!(mm.take_flush_request(0), None);
            // A later one is news to a thread that took the first.
            mm.request_icache_flush();
            let second = mm.take_flush_request(0).expect("requested");
            assert!(second.number() > first.number());
            assert!(mm.needs_flush(first.number()));
            assert!(!mm.needs_flush(second.number()));
            let other = mm.take_flush_request(first.number()).expect("a later one");
            assert!(other.needs_icache(), "as the one it stands in for");
            // So does one for a new change, which covers those before it.
            mm.request_tlb_flush();
            let third = mm.take_flush_request(0).expect("requested");
            assert!(third.needs_icache());
            // The first finishing late changes nothing.
            mm.finish_flush(first);
            assert!(mm.take_flush_request(second.number()).is_some());
            let mut combined = second;
            combined.extend(other);
            let number = third.number();
            combined.extend(third);
            assert_eq!(combined.number(), number);
            mm.finish_flush(combined);
            assert_eq!(mm.take_flush_request(0), None);
            mm.request_tlb_flush();
            let last = mm.take_flush_request(0).expect("requested");
            assert!(!last.needs_icache(), "the I-cache was flushed");
        }

        #[test]
        fn empty_for_exec_keeps_reserved_and_a_tlb_flush_is_tlb_only() {
            let mut mm = space();
            mm.map_reserved(0x0000_0000_2000_0000, PAGE_SIZE, PAGE_SIZE)
                .unwrap();
            let user = mm
                .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RW, VmaKind::Anonymous)
                .unwrap();
            mm.write_user(user, &[7]).unwrap();

            let mut fresh = mm.empty_for_exec().unwrap();
            let vmas: Vec<_> = fresh.vmas().collect();
            assert_eq!(vmas.len(), 1);
            assert_eq!(vmas[0].kind, VmaKind::Reserved);
            assert_eq!(vmas[0].start, 0x0000_0000_2000_0000);
            assert_eq!(vmas[0].end, 0x0000_0000_2000_0000 + 2 * PAGE_SIZE);
            assert!(fresh.take_flush_request(0).is_none());

            fresh.request_tlb_flush();
            let flush = fresh.take_flush_request(0).expect("tlb flush");
            assert!(!flush.needs_icache());
            fresh.finish_flush(flush);
        }
    }
}
