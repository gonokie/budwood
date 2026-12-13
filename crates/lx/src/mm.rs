//! A process address space: the VMA map, the page tables that implement it,
//! and the guest RAM behind them.
//!
//! Memory is demand paged. Mapping only records a VMA; the first access
//! faults, and [`AddressSpace::handle_fault`] gives the page a frame: zeroed
//! for anonymous memory, or filled from the file for a file mapping (a
//! private copy, so later writes stay in the process).
//!
//! The guest caches translations in its TLBs and instructions in its I-cache,
//! and only the guest can invalidate them. Whenever a change could leave
//! either stale (a translation removed or weakened, or a frame newly mapped
//! executable), the address space records it, and the caller must have the
//! guest invalidate both before it resumes (see
//! [`AddressSpace::take_flush_request`]).
//!
//! With several vCPUs, another one may still hold a stale translation to a
//! frame that was just unmapped until the broadcast invalidation runs, so
//! unmapped frames are not reused until then: they travel in the [`Flush`]
//! and return to the allocator through [`AddressSpace::finish_flush`].

use std::sync::Arc;

use crate::errno::Errno;
use crate::layout::{
    MMAP_MIN_ADDR, MMAP_TOP, PAGE_SIZE, USER_VA_END, align_down, align_up, is_page_aligned,
    to_usize,
};
use crate::mem::{GuestRam, OutOfMemory};
use crate::mmu::{MapError, PagePerm, PageTables};
use crate::userfaultfd::{Registration, Userfaultfd};
use crate::vma::{Access, Backing, NameError, Prot, Vma, VmaKind, VmaSet};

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
        && !matches!(vma.kind, VmaKind::Reserved | VmaKind::SigPage)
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

/// A process address space.
#[derive(Debug)]
pub struct AddressSpace {
    ram: GuestRam,
    tables: PageTables,
    vmas: VmaSet,
    brk_start: u64,
    brk: u64,
    needs_flush: bool,
    /// Frames unmapped since the last flush request, not yet reusable.
    retired: Vec<u64>,
}

/// A TLB and I-cache invalidation the guest must perform before it resumes,
/// with the frames that become free once it has.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the frames return to the allocator only through finish_flush"]
pub struct Flush {
    frames: Vec<u64>,
}

impl AddressSpace {
    /// Creates an empty address space whose memory comes from `ram`.
    pub fn new(mut ram: GuestRam) -> Result<Self, OutOfMemory> {
        let tables = PageTables::new(&mut ram)?;
        Ok(Self {
            ram,
            tables,
            vmas: VmaSet::new(),
            brk_start: 0,
            brk: 0,
            needs_flush: false,
            retired: Vec::new(),
        })
    }

    /// The guest RAM backing this address space.
    pub fn ram(&self) -> &GuestRam {
        &self.ram
    }

    /// The value for `TTBR0_EL1`.
    pub fn translation_table_base(&self) -> u64 {
        self.tables.root()
    }

    /// The mapped ranges, in address order.
    pub fn vmas(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.iter()
    }

    /// Returns the invalidation the guest must perform before it resumes,
    /// if any, and clears the request. Once the guest has performed it (the
    /// vCPU that ran the flush exits again), pass it to
    /// [`AddressSpace::finish_flush`].
    pub fn take_flush_request(&mut self) -> Option<Flush> {
        debug_assert!(self.needs_flush || self.retired.is_empty());
        core::mem::take(&mut self.needs_flush).then(|| Flush {
            frames: core::mem::take(&mut self.retired),
        })
    }

    /// Frees the frames of a flush the guest has performed.
    pub fn finish_flush(&mut self, flush: Flush) {
        for frame in flush.frames {
            self.ram.free_frame(frame);
        }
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
            })
            .map_err(|_| MapError::AlreadyMapped)?;
        for page in (base..end).step_by(to_usize(PAGE_SIZE)) {
            let perm = if page < base + code_len {
                PagePerm::KernelCode
            } else {
                PagePerm::KernelData
            };
            self.tables.map(&mut self.ram, page, page, perm)?;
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
            .iter()
            .any(|v| v.kind == VmaKind::Reserved && v.start < end && start < v.end)
    }

    /// Unmaps every page in `start..end` and drops the VMAs.
    fn release(&mut self, start: u64, end: u64) {
        let pieces: Vec<(u64, u64)> = self
            .vmas
            .iter()
            .filter(|v| v.start < end && start < v.end)
            .map(|v| (v.start.max(start), v.end.min(end)))
            .collect();
        for (from, to) in pieces {
            self.drop_pages(from, to);
        }
        self.vmas.remove(start, end);
    }

    /// Unmaps and frees the pages present in `start..end`, keeping the VMAs:
    /// the next touch faults them in afresh.
    fn drop_pages(&mut self, start: u64, end: u64) {
        for page in (start..end).step_by(to_usize(PAGE_SIZE)) {
            if let Some(old) = self.tables.unmap(&mut self.ram, page) {
                self.retired.push(old.ipa);
                self.needs_flush = true;
            }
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

    /// Drops the pages of `addr..addr + len`, as `MADV_DONTNEED` does for
    /// private mappings: anonymous memory reads as zeros afterwards and file
    /// mappings reread the file. Like Linux, it discards what is mapped even
    /// when part of the range is not, and then reports `ENOMEM`.
    pub fn discard(&mut self, addr: u64, len: u64) -> Result<(), Errno> {
        let end = match self.advice_range(addr, len) {
            Ok(end) => end,
            Err(Errno::ENOMEM) => addr + align_up(len, PAGE_SIZE).expect("checked"),
            Err(error) => return Err(error),
        };
        let pieces: Vec<(u64, u64)> = self
            .vmas
            .iter()
            .filter(|v| v.kind != VmaKind::Reserved && v.start < end && addr < v.end)
            .map(|v| (v.start.max(addr), v.end.min(end)))
            .collect();
        for (from, to) in pieces {
            self.drop_pages(from, to);
        }
        self.advice_range(addr, len).map(|_| ())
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
    /// stays mapped, empty. A moved mapping is registered with no
    /// userfaultfd.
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
        // A zero `old_len` duplicates shared mappings, which do not exist here.
        if old_len == 0 || new_len == 0 {
            return Err(Errno::EINVAL);
        }
        let old_end = user_range(old, old_len).ok_or(Errno::EFAULT)?;
        let vma = self
            .vmas
            .find(old)
            .filter(|v| old_end <= v.end && v.kind != VmaKind::Reserved)
            .ok_or(Errno::EFAULT)?
            .clone();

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
            self.release(new, new_end);
            if new_len < old_len {
                self.release(old + new_len, old_end);
            }
            return self.move_pages(&vma, old, old_len.min(new_len), new, new_len, keep_old);
        }
        if keep_old {
            let new = self.find_free(new_len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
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
        self.move_pages(&vma, old, old_len, new, new_len, false)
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
        for offset in (0..len).step_by(to_usize(PAGE_SIZE)) {
            if self.move_page(old + offset, new + offset).is_err() {
                // Out of frames for page tables: put back what moved. The
                // old tables still exist, so this needs no memory.
                for back in (0..offset).step_by(to_usize(PAGE_SIZE)) {
                    self.move_page(new + back, old + back)
                        .expect("the old page tables are still there");
                }
                return Err(Errno::ENOMEM);
            }
        }
        if !keep_old {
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
        self.tables.map(&mut self.ram, to, page.ipa, page.perm)?;
        self.tables.unmap(&mut self.ram, from);
        self.needs_flush = true;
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
        let changed = self
            .vmas
            .protect(addr, end, prot)
            .map_err(|_| Errno::ENOMEM)?;
        let new = page_perm(prot);
        for vma in changed {
            for page in (vma.start..vma.end).step_by(to_usize(PAGE_SIZE)) {
                if let Some(old) = self.tables.protect(&mut self.ram, page, new) {
                    self.needs_flush |=
                        old.perm.is_downgraded_by(new) || (prot.exec && !vma.prot.exec);
                }
            }
        }
        Ok(())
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
        if self.tables.translate(&self.ram, page).is_some() {
            // The page tables already allow the access, so a stale TLB entry
            // from before a permission upgrade caused the fault.
            self.needs_flush = true;
        } else if let Some(uffd) = vma.uffd.context() {
            return Ok(if uffd.raises_sigbus() {
                FaultOutcome::Bus
            } else {
                FaultOutcome::Userfault(uffd)
            });
        } else {
            match self.populate(page, &vma) {
                Ok(_) => {}
                Err(PopulateError::OutOfMemory) => return Err(OutOfMemory),
                Err(PopulateError::Bus) => return Ok(FaultOutcome::Bus),
            }
        }
        Ok(FaultOutcome::Resolved)
    }

    /// Gives `page` of `vma` a frame holding its initial contents.
    fn populate(&mut self, page: u64, vma: &Vma) -> Result<u64, PopulateError> {
        let mut contents = [0u8; to_usize(PAGE_SIZE)];
        let filled = match &vma.backing {
            Backing::Anonymous => 0,
            Backing::File { file, offset } => {
                let at = offset + (page - vma.start);
                match file.read_at(at, &mut contents) {
                    Ok(0) | Err(_) => return Err(PopulateError::Bus),
                    Ok(n) => n,
                }
            }
        };
        Ok(self.install(page, vma, &contents[..filled])?)
    }

    /// Maps a new frame at `page` of `vma`, holding `contents` and then
    /// zeros.
    fn install(&mut self, page: u64, vma: &Vma, contents: &[u8]) -> Result<u64, OutOfMemory> {
        let frame = self.ram.alloc_frame()?;
        self.ram.write(frame, contents);
        match self
            .tables
            .map(&mut self.ram, page, frame, page_perm(vma.prot))
        {
            Ok(()) => {}
            Err(MapError::OutOfMemory) => {
                self.ram.free_frame(frame);
                return Err(OutOfMemory);
            }
            Err(MapError::AlreadyMapped) => unreachable!("populating a mapped page"),
        }
        // The frame may have held other code; the I-cache must not serve it.
        self.needs_flush |= vma.prot.exec;
        Ok(frame)
    }

    /// Resolves the frame behind the page at `page` for a copy, populating it
    /// when the copy writes or the page comes from a file. `Ok(None)` means
    /// the page is untouched anonymous memory, which reads as zeros.
    fn frame_for_copy(&mut self, page: u64, mode: Mode) -> Result<Option<u64>, Errno> {
        let vma = self.vmas.find(page).cloned().ok_or(Errno::EFAULT)?;
        let writes = match mode {
            Mode::User(access) => {
                if vma.kind == VmaKind::Reserved || !vma.prot.allows(access) {
                    return Err(Errno::EFAULT);
                }
                access == Access::Write
            }
            Mode::Loader => {
                if vma.kind == VmaKind::Reserved {
                    return Err(Errno::EFAULT);
                }
                true
            }
        };
        match self.tables.translate(&self.ram, page) {
            Some(t) => Ok(Some(t.ipa)),
            // A system call cannot wait for the page, nor take the signal.
            None if vma.uffd.context().is_some() => Err(Errno::EFAULT),
            None if writes || matches!(vma.backing, Backing::File { .. }) => {
                match self.populate(page, &vma) {
                    Ok(frame) => Ok(Some(frame)),
                    Err(PopulateError::OutOfMemory) => Err(Errno::ENOMEM),
                    Err(PopulateError::Bus) => Err(Errno::EFAULT),
                }
            }
            None => Ok(None),
        }
    }

    /// Splits `addr..addr + len` at page boundaries, calling `f` with each
    /// page's frame (if any), the offset into the page, and the range of the
    /// overall copy it covers.
    fn for_each_page(
        &mut self,
        addr: u64,
        len: usize,
        mode: Mode,
        mut f: impl FnMut(&mut GuestRam, Option<u64>, u64, core::ops::Range<usize>),
    ) -> Result<(), Errno> {
        let end = addr
            .checked_add(len as u64)
            .filter(|&e| e <= USER_VA_END)
            .ok_or(Errno::EFAULT)?;
        let mut cursor = addr;
        while cursor < end {
            let page = align_down(cursor, PAGE_SIZE);
            let chunk_end = (page + PAGE_SIZE).min(end);
            let frame = self.frame_for_copy(page, mode)?;
            let done = to_usize(cursor - addr);
            let range = done..done + to_usize(chunk_end - cursor);
            f(&mut self.ram, frame, cursor - page, range);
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

    /// Copies user memory at `addr` into `buf` with the process's rights.
    pub fn read_user(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.for_each_page(
            addr,
            buf.len(),
            Mode::User(Access::Read),
            |ram, frame, offset, range| match frame {
                Some(ipa) => ram.read(ipa + offset, &mut buf[range]),
                None => buf[range].fill(0),
            },
        )
    }

    /// Copies `data` into user memory at `addr` with the process's rights.
    pub fn write_user(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.write_with(addr, data, Mode::User(Access::Write))
    }

    /// Copies `data` into user memory at `addr` regardless of protection, for
    /// loading a program into read-only or executable mappings.
    pub fn write_loader(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.write_with(addr, data, Mode::Loader)
    }

    fn write_with(&mut self, addr: u64, data: &[u8], mode: Mode) -> Result<(), Errno> {
        self.for_each_page(addr, data.len(), mode, |ram, frame, offset, range| {
            ram.write(frame.expect("writes populate pages") + offset, &data[range]);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::{KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
    use crate::mmu::Translation;

    fn space() -> AddressSpace {
        AddressSpace::new(GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap()).unwrap()
    }

    /// Whether a flush was requested, completing it as the guest would.
    fn flushed(mm: &mut AddressSpace) -> bool {
        let flush = mm.take_flush_request();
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

    impl crate::vma::FileContents for Pattern {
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
            Backing::File { file, offset },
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
    fn failed_moves_change_nothing() {
        let mut mm =
            AddressSpace::new(GuestRam::new(RAM_IPA_BASE, 32 * PAGE_SIZE).unwrap()).unwrap();
        let addr = anon(&mut mm, Placement::Fixed(0x1000_0000), 2);
        mm.write_user(addr, b"one").unwrap();
        mm.write_user(addr + PAGE_SIZE, b"two").unwrap();
        // Use up every frame, then free exactly three.
        let filler = anon(&mut mm, Placement::Fixed(0x2000_0000), 64);
        let mut pages = 0;
        while mm.write_user(filler + pages * PAGE_SIZE, &[1]).is_ok() {
            pages += 1;
        }
        mm.unmap(filler, 3 * PAGE_SIZE).unwrap();
        // The target straddles a 512 GiB boundary: its first page needs
        // three new tables (taking the free frames) and its second three
        // more, so the move fails after moving one page.
        let far = 0x80_0000_0000 * 3 - PAGE_SIZE;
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
}
