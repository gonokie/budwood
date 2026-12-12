//! A process address space: the VMA map, the page tables that implement it,
//! and the guest RAM behind them.
//!
//! Anonymous memory is demand paged. Mapping it only records a VMA; the first
//! access faults, and [`AddressSpace::handle_fault`] gives the page a zeroed
//! frame.
//!
//! The guest caches translations in its TLBs and instructions in its I-cache,
//! and only the guest can invalidate them. Whenever a change could leave
//! either stale (a translation removed or weakened, or a frame newly mapped
//! executable), the address space records it, and the caller must have the
//! guest invalidate both before it resumes (see
//! [`AddressSpace::take_flush_request`]).

use crate::errno::Errno;
use crate::layout::{
    MMAP_MIN_ADDR, MMAP_TOP, PAGE_SIZE, USER_VA_END, align_down, align_up, is_page_aligned,
    to_usize,
};
use crate::mem::{GuestRam, OutOfMemory};
use crate::mmu::{MapError, PagePerm, PageTables};
use crate::vma::{Access, Prot, Vma, VmaKind, VmaSet};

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

/// The result of a page fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOutcome {
    /// The page is now accessible; the faulting instruction can be retried.
    Resolved,
    /// The access is not allowed; the process gets `SIGSEGV`.
    Segv(SegvCode),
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

    /// Returns whether the guest must invalidate its TLBs and I-cache before
    /// resuming, and clears the request.
    pub fn take_flush_request(&mut self) -> bool {
        core::mem::take(&mut self.needs_flush)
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
            })
            .expect("range checked free");
        Ok(start)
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
            for page in (from..to).step_by(to_usize(PAGE_SIZE)) {
                if let Some(old) = self.tables.unmap(&mut self.ram, page) {
                    self.ram.free_frame(old.ipa);
                    self.needs_flush = true;
                }
            }
        }
        self.vmas.remove(start, end);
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
        let Some(vma) = self.vmas.find(addr).copied() else {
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
        } else {
            self.populate(page, vma.prot)?;
        }
        Ok(FaultOutcome::Resolved)
    }

    /// Gives the page at `page` a zeroed frame with `prot`'s permissions.
    fn populate(&mut self, page: u64, prot: Prot) -> Result<u64, OutOfMemory> {
        let frame = self.ram.alloc_frame()?;
        match self.tables.map(&mut self.ram, page, frame, page_perm(prot)) {
            Ok(()) => {}
            Err(MapError::OutOfMemory) => {
                self.ram.free_frame(frame);
                return Err(OutOfMemory);
            }
            Err(MapError::AlreadyMapped) => unreachable!("populating a mapped page"),
        }
        // The frame may have held other code; the I-cache must not serve it.
        self.needs_flush |= prot.exec;
        Ok(frame)
    }

    /// Resolves the frame behind the page at `page` for a copy, populating it
    /// when the copy writes. `Ok(None)` means the page is untouched anonymous
    /// memory, which reads as zeros.
    fn frame_for_copy(&mut self, page: u64, mode: Mode) -> Result<Option<u64>, Errno> {
        let vma = self.vmas.find(page).copied().ok_or(Errno::EFAULT)?;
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
            None if writes => self
                .populate(page, vma.prot)
                .map(Some)
                .map_err(|_| Errno::ENOMEM),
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

    fn translation(mm: &AddressSpace, va: u64) -> Option<Translation> {
        mm.tables.translate(&mm.ram, va)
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
            !mm.take_flush_request(),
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
        assert!(
            mm.take_flush_request(),
            "replacing a populated page needs a flush"
        );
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
        assert_eq!(mm.ram.allocated_frames(), frames - 2);
        assert!(mm.take_flush_request());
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
        assert!(mm.take_flush_request());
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
        mm.take_flush_request();
        mm.protect(addr, PAGE_SIZE, Prot::RX).unwrap();
        assert!(
            mm.take_flush_request(),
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
        assert!(!mm.take_flush_request(), "upgrades need no immediate flush");
        // A stale read-only TLB entry may still fault the write.
        assert_eq!(
            mm.handle_fault(addr, Access::Write),
            Ok(FaultOutcome::Resolved)
        );
        assert!(mm.take_flush_request());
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
}
