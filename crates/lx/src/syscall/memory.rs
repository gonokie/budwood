//! `mmap`, `mprotect`, `mremap`, `mlock`, `madvise` and `membarrier`. (`brk` and `munmap` map directly onto the
//! address space.)

use std::sync::Arc;

use super::{SysError, SysResult};
use crate::creds::cap;
use crate::errno::Errno;
use crate::fs::{Object, OpenFile, fd_arg};
use crate::layout::{PAGE_SIZE, align_down, align_up};
use crate::mm::{Placement, Remap};
use crate::process::Process;
use crate::vma::{Backing, ForkChange, Prot, VmaKind};

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;

const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_SHARED_VALIDATE: u64 = 0x03;
const MAP_TYPE: u64 = 0x0f;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_STACK: u64 = 0x2_0000;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
/// Flags whose effect this runtime provides. `MAP_NORESERVE` and `MAP_STACK`
/// change nothing for anonymous memory, and `MAP_POPULATE` only pre-faults,
/// which demand paging makes unobservable.
const SUPPORTED_MAP_FLAGS: u64 = MAP_TYPE
    | MAP_FIXED
    | MAP_ANONYMOUS
    | MAP_NORESERVE
    | MAP_POPULATE
    | MAP_STACK
    | MAP_FIXED_NOREPLACE;

const MADV_NORMAL: u64 = 0;
const MADV_RANDOM: u64 = 1;
const MADV_SEQUENTIAL: u64 = 2;
const MADV_WILLNEED: u64 = 3;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_REMOVE: u64 = 9;
const MADV_DONTFORK: u64 = 10;
const MADV_DOFORK: u64 = 11;
const MADV_MERGEABLE: u64 = 12;
const MADV_UNMERGEABLE: u64 = 13;
const MADV_HUGEPAGE: u64 = 14;
const MADV_NOHUGEPAGE: u64 = 15;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MADV_WIPEONFORK: u64 = 18;
const MADV_KEEPONFORK: u64 = 19;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const MADV_DONTNEED_LOCKED: u64 = 24;
const MADV_COLLAPSE: u64 = 25;
/// The first and last of `MADV_HWPOISON`, `MADV_SOFT_OFFLINE`,
/// `MADV_GUARD_INSTALL` and `MADV_GUARD_REMOVE`.
const MADV_HWPOISON: u64 = 100;
const MADV_GUARD_REMOVE: u64 = 103;

const MEMBARRIER_CMD_QUERY: u64 = 0;
const MEMBARRIER_CMD_GLOBAL: u64 = 1;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: u64 = 1 << 3;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: u64 = 1 << 4;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 5;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 6;
/// The commands supported by this runtime.
const MEMBARRIER_SUPPORTED: u64 = MEMBARRIER_CMD_GLOBAL
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;

/// How much memory `mincore` answers for at a time: 4096 pages.
const PART: u64 = 16 << 20;

const PROT_GROWSDOWN: u64 = 0x0100_0000;
const PROT_GROWSUP: u64 = 0x0200_0000;

/// The start and length of the pages `addr..addr + len` touches.
fn touched_pages(addr: u64, len: u64) -> Result<(u64, u64), Errno> {
    let start = align_down(addr, PAGE_SIZE);
    let len = len
        .checked_add(addr - start)
        .and_then(|len| align_up(len, PAGE_SIZE))
        .ok_or(Errno::EINVAL)?;
    Ok((start, len))
}

fn parse_prot(bits: u64) -> Result<Prot, SysError> {
    if bits & (PROT_GROWSDOWN | PROT_GROWSUP) != 0 {
        return Err(SysError::Unsupported("PROT_GROWSDOWN/PROT_GROWSUP".into()));
    }
    Prot::from_linux(bits).ok_or(SysError::Errno(Errno::EINVAL))
}

impl Process {
    pub(super) fn sys_mmap(
        &mut self,
        addr: u64,
        len: u64,
        prot: u64,
        flags: u64,
        fd: u64,
        offset: u64,
    ) -> SysResult {
        let prot = parse_prot(prot)?;
        let shared = match flags & MAP_TYPE {
            MAP_PRIVATE => false,
            MAP_SHARED | MAP_SHARED_VALIDATE => true,
            _ => return Err(Errno::EINVAL.into()),
        };
        let unknown = flags & !SUPPORTED_MAP_FLAGS;
        if unknown != 0 {
            return Err(SysError::Unsupported(format!("mmap flags {unknown:#x}")));
        }
        if !offset.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL.into());
        }
        let placement = if flags & MAP_FIXED_NOREPLACE != 0 {
            Placement::FixedNoReplace(addr)
        } else if flags & MAP_FIXED != 0 {
            Placement::Fixed(addr)
        } else {
            Placement::Hint(addr)
        };
        if flags & MAP_ANONYMOUS != 0 {
            if !shared {
                return Ok(self
                    .mm
                    .map_anonymous(placement, len, prot, VmaKind::Anonymous)?);
            }
            // Zeros in a file of their own, as Linux backs them too.
            let size = align_up(len, PAGE_SIZE)
                .filter(|&size| size > 0)
                .ok_or(Errno::EINVAL)?;
            let file = Arc::new(OpenFile::shared_anonymous(size)?);
            return Ok(self.mm.map_shared(placement, len, prot, file, 0, true)?);
        }

        let description = Arc::clone(self.fds.get(fd_arg(fd)?)?);
        if !description.is_readable() {
            return Err(Errno::EACCES.into());
        }
        if let Some(Object::Binder(binder)) = description.object_ref() {
            return self.map_binder(binder, placement, len, prot);
        }
        // Pipes and eventfds cannot be mapped.
        let file = Arc::clone(description.host_or(Errno::ENODEV)?);
        if file.is_directory() {
            return Err(Errno::ENODEV.into());
        }
        if shared {
            if prot.write && !file.is_writable() {
                return Err(Errno::EACCES.into());
            }
            if prot.write && !file.may_write_shared() {
                // Sealed against writes.
                return Err(Errno::EPERM.into());
            }
            let writable = file.may_write_shared();
            return Ok(self
                .mm
                .map_shared(placement, len, prot, file, offset, writable)?);
        }
        let backing = Backing::File { file, offset };
        Ok(self.mm.map(placement, len, prot, VmaKind::File, backing)?)
    }

    pub(super) fn sys_madvise(&mut self, addr: u64, len: u64, advice: u64) -> SysResult {
        match advice {
            // Hints about access patterns, paging and core dumps:
            // nothing here acts on them, but Linux still checks the range.
            MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_HUGEPAGE
            | MADV_NOHUGEPAGE | MADV_DONTDUMP | MADV_DODUMP | MADV_COLD | MADV_PAGEOUT => {
                self.mm.advice_range(addr, len)?;
            }
            MADV_DONTFORK => self.mm.advise_fork(addr, len, ForkChange::DontFork)?,
            MADV_DOFORK => self.mm.advise_fork(addr, len, ForkChange::DoFork)?,
            MADV_WIPEONFORK => self.mm.advise_fork(addr, len, ForkChange::WipeOnFork)?,
            MADV_KEEPONFORK => self.mm.advise_fork(addr, len, ForkChange::KeepOnFork)?,
            // `MADV_FREE` lets the kernel drop private anonymous pages
            // whenever it likes; dropping them now is allowed, while file
            // and shared mappings fail with EINVAL.
            // Locked pages stay, unless the advice names them.
            MADV_DONTNEED | MADV_FREE if self.mm.locked_bytes(addr, len)? > 0 => {
                return Err(Errno::EINVAL.into());
            }
            MADV_DONTNEED | MADV_DONTNEED_LOCKED => self.mm.discard(addr, len)?,
            MADV_FREE => self.mm.discard_anonymous(addr, len)?,
            MADV_REMOVE => self.mm.remove(addr, len)?,
            // Android GKI kernels are built without CONFIG_KSM, so Linux
            // validates the range and returns EINVAL.
            MADV_MERGEABLE | MADV_UNMERGEABLE => {
                self.mm.advice_range(addr, len)?;
                return Err(Errno::EINVAL.into());
            }
            // Pass the rest of Linux's on as missing rather than silently
            // ignore them.
            MADV_POPULATE_READ
            | MADV_POPULATE_WRITE
            | MADV_COLLAPSE
            | MADV_HWPOISON..=MADV_GUARD_REMOVE => {
                return Err(SysError::Unsupported(format!("madvise advice {advice}")));
            }
            // BoringSSL gives advice there is none of, to see it refused.
            _ => return Err(Errno::EINVAL.into()),
        }
        Ok(0)
    }

    /// `mlock(addr, len)`, for the pages the range touches. As on Linux,
    /// locked memory counts against `RLIMIT_MEMLOCK` and `MADV_DONTNEED`
    /// refuses it. Its pages are still macOS's to page out, but macOS
    /// encrypts its swap, so a secret a program locks in memory reaches no
    /// disk in the clear.
    pub(super) fn sys_mlock(&mut self, addr: u64, len: u64) -> SysResult {
        let limit = self.limits.locked_memory();
        let unlimited = self.credentials().capable(cap::IPC_LOCK);
        if limit == 0 && !unlimited {
            return Err(Errno::EPERM.into());
        }
        let (start, len) = touched_pages(addr, len)?;
        // What is locked already counts once.
        let others = self.mm.total_locked() - self.mm.locked_bytes(start, len)?;
        if others.saturating_add(len) > limit && !unlimited {
            return Err(Errno::ENOMEM.into());
        }
        self.mm.set_locked(start, len, true)?;
        Ok(0)
    }

    /// `mincore(addr, len, vec)`: a byte for each page, 1 if it is in memory.
    pub(super) fn sys_mincore(&mut self, addr: u64, len: u64, vec: u64) -> SysResult {
        if !addr.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL.into());
        }
        let (mut page, mut out) = (addr, vec);
        let mut left = align_up(len, PAGE_SIZE).ok_or(Errno::ENOMEM)?;
        // As Linux, in parts, which stay written if a later page is missing.
        while left > 0 {
            let part = self.mm.in_memory(page, left.min(PART))?;
            self.mm.write_user(out, &part)?;
            let told = part.len() as u64;
            page += told * PAGE_SIZE;
            left -= told * PAGE_SIZE;
            out += told;
        }
        Ok(0)
    }

    /// `munlock(addr, len)`, for the pages the range touches.
    pub(super) fn sys_munlock(&mut self, addr: u64, len: u64) -> SysResult {
        let (start, len) = touched_pages(addr, len)?;
        self.mm.set_locked(start, len, false)?;
        Ok(0)
    }

    pub(super) fn sys_membarrier(
        &mut self,
        cmd: u64,
        flags: u64,
    ) -> Result<super::SyscallResult, SysError> {
        if flags != 0 {
            return Err(Errno::EINVAL.into());
        }
        match cmd {
            MEMBARRIER_CMD_QUERY => Ok(super::SyscallResult::Return(MEMBARRIER_SUPPORTED)),
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED => {
                self.membarrier_registered |= MEMBARRIER_CMD_PRIVATE_EXPEDITED;
                Ok(super::SyscallResult::Return(0))
            }
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE => {
                self.membarrier_registered |= MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE;
                Ok(super::SyscallResult::Return(0))
            }
            MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE => {
                if self.membarrier_registered & cmd == 0 {
                    return Err(Errno::EPERM.into());
                }
                Ok(if self.thread_count() <= 1 {
                    super::SyscallResult::Return(0)
                } else {
                    super::SyscallResult::Membarrier
                })
            }
            MEMBARRIER_CMD_GLOBAL => Ok(if self.thread_count() <= 1 {
                super::SyscallResult::Return(0)
            } else {
                super::SyscallResult::Membarrier
            }),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    pub(super) fn sys_mprotect(&mut self, addr: u64, len: u64, prot: u64) -> SysResult {
        let prot = parse_prot(prot)?;
        self.mm.protect(addr, len, prot)?;
        Ok(0)
    }

    pub(super) fn sys_mremap(
        &mut self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new: u64,
    ) -> SysResult {
        if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
            || flags & (MREMAP_FIXED | MREMAP_DONTUNMAP) != 0 && flags & MREMAP_MAYMOVE == 0
        {
            return Err(Errno::EINVAL.into());
        }
        // The old range stays, so the sizes must match.
        let keep_old = flags & MREMAP_DONTUNMAP != 0;
        if keep_old && old_len != new_len {
            return Err(Errno::EINVAL.into());
        }
        let how = if flags & MREMAP_FIXED != 0 {
            Remap::Fixed(new)
        } else if flags & MREMAP_MAYMOVE != 0 {
            Remap::MayMove
        } else {
            Remap::InPlace
        };
        Ok(self.mm.remap(old, old_len, new_len, how, keep_old)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, process_with_file, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    const R: u64 = 0x1;
    const RW: u64 = 0x3;
    const ANON_PRIVATE: u64 = MAP_PRIVATE | MAP_ANONYMOUS;

    fn mapped(result: Result<SyscallResult, SyscallError>) -> u64 {
        match result {
            Ok(SyscallResult::Return(addr)) if addr.cast_signed() > 0 => addr,
            other => panic!("mmap failed: {other:?}"),
        }
    }

    #[test]
    fn madvise_refuses_advice_there_is_none_of() {
        let (mut p, _) = process();
        let addr = mapped(p.syscall(nr::MMAP, [0, PAGE_SIZE, RW, ANON_PRIVATE, u64::MAX, 0]));
        let mut madvise = |advice| p.syscall(nr::MADVISE, [addr, PAGE_SIZE, advice, 0, 0, 0]);
        for advice in [5, 7, 12, 13, 26, 99, 104, u64::from(u32::MAX)] {
            assert_eq!(madvise(advice), err(Errno::EINVAL), "{advice}");
        }
        // What Linux has and lx lacks is reported as missing.
        for advice in [22, 23, 25, 100, 101, 102, 103] {
            assert_eq!(
                madvise(advice),
                Err(SyscallError::Unsupported(format!(
                    "madvise advice {advice}"
                )))
            );
        }
    }

    #[test]
    fn mincore_tells_which_pages_are_in_memory() {
        let (mut p, _) = process();
        let page = PAGE_SIZE;
        let part = PART / page;
        let pages = part + 2;
        let addr = mapped(p.syscall(
            nr::MMAP,
            [0, (pages + 1) * page, RW, ANON_PRIVATE, u64::MAX, 0],
        ));
        let vec = mapped(p.syscall(nr::MMAP, [0, 2 * page, RW, ANON_PRIVATE, u64::MAX, 0]));
        assert_eq!(
            p.syscall(nr::MUNMAP, [addr + pages * page, page, 0, 0, 0, 0]),
            ret(0)
        );
        for used in [1, part - 1, part + 1] {
            p.mm.write_user(addr + used * page, &[7]).unwrap();
        }
        let mincore =
            |p: &mut Process, at, len, vec| p.syscall(nr::MINCORE, [at, len, vec, 0, 0, 0]);
        let told = |p: &mut Process, at: u64, len: usize| {
            let mut told = vec![0; len];
            p.mm.read_user(vec + at, &mut told).unwrap();
            told
        };
        // One byte into a page asks of all of it, and nothing after it.
        p.mm.write_user(vec, &[9; 4]).unwrap();
        assert_eq!(mincore(&mut p, addr, page + 1, vec), ret(0));
        assert_eq!(told(&mut p, 0, 4), [0, 1, 9, 9]);
        assert_eq!(mincore(&mut p, addr + page, page, vec), ret(0));
        assert_eq!(told(&mut p, 0, 4), [1, 1, 9, 9]);
        // More than one part, and what is told before a hole.
        assert_eq!(mincore(&mut p, addr, pages * page, vec), ret(0));
        assert_eq!(told(&mut p, part - 1, 3), [1, 0, 1]);
        p.mm.write_user(vec, &[9; 4]).unwrap();
        assert_eq!(
            mincore(&mut p, addr, (pages + 1) * page, vec),
            err(Errno::ENOMEM)
        );
        assert_eq!(told(&mut p, 0, 4), [0, 1, 0, 0]);

        assert_eq!(mincore(&mut p, addr, 0, vec), ret(0));
        assert_eq!(mincore(&mut p, addr + 1, page, vec), err(Errno::EINVAL));
        assert_eq!(mincore(&mut p, addr, u64::MAX, vec), err(Errno::ENOMEM));
        assert_eq!(mincore(&mut p, 1 << 60, page, vec), err(Errno::ENOMEM));
        assert_eq!(mincore(&mut p, addr, page, 0x10), err(Errno::EFAULT));

        // A file's page is there before it is used.
        let (mut p, _, fd, _dir) = process_with_file(&[1; 10]);
        let file = mapped(p.syscall(nr::MMAP, [0, page, 1, 2, fd, 0]));
        let vec = mapped(p.syscall(nr::MMAP, [0, page, RW, ANON_PRIVATE, u64::MAX, 0]));
        assert_eq!(mincore(&mut p, file, page, vec), ret(0));
        let mut told = [0];
        p.mm.read_user(vec, &mut told).unwrap();
        assert_eq!(told, [1]);
    }

    #[test]
    fn mlock_counts_against_its_limit() {
        let (mut p, _) = process();
        let page = PAGE_SIZE;
        let addr = mapped(p.syscall(nr::MMAP, [0, 32 * page, RW, ANON_PRIVATE, u64::MAX, 0]));
        p.mm.write_user(addr, &[7]).unwrap();
        let mlock = |p: &mut Process, at, len| p.syscall(nr::MLOCK, [at, len, 0, 0, 0, 0]);
        // Two bytes across a boundary lock both pages, once each.
        assert_eq!(mlock(&mut p, addr + page - 1, 2), ret(0));
        assert_eq!(mlock(&mut p, addr, 2 * page), ret(0));
        assert_eq!(p.mm.total_locked(), 2 * page);
        // Locked pages are dropped only by the advice that names them.
        for advice in [MADV_DONTNEED, MADV_FREE] {
            assert_eq!(
                p.syscall(nr::MADVISE, [addr, 3 * page, advice, 0, 0, 0]),
                err(Errno::EINVAL)
            );
        }
        let mut byte = [0];
        p.mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [7]);
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, page, MADV_DONTNEED_LOCKED, 0, 0, 0]),
            ret(0)
        );
        p.mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [0]);
        // The limit is 64 KiB: 16 pages, however they are asked for.
        assert_eq!(
            mlock(&mut p, addr + 2 * page, 15 * page),
            err(Errno::ENOMEM)
        );
        assert_eq!(p.mm.total_locked(), 2 * page);
        assert_eq!(mlock(&mut p, addr, 16 * page), ret(0));
        assert_eq!(p.syscall(nr::MUNLOCK, [addr + 1, page, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.mm.total_locked(), 14 * page);
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, page, MADV_DONTNEED, 0, 0, 0]),
            ret(0)
        );
        // A range that is partly unmapped locks what is there.
        p.mm.unmap(addr + 31 * page, page).unwrap();
        assert_eq!(
            mlock(&mut p, addr + 30 * page, 2 * page),
            err(Errno::ENOMEM)
        );
        assert_eq!(p.mm.total_locked(), 15 * page);
        assert_eq!(mlock(&mut p, addr, u64::MAX), err(Errno::EINVAL));
        // With no allowance it takes a capability, which no limit holds.
        p.set_limit(8, 0, 0).unwrap();
        assert_eq!(mlock(&mut p, addr, page), err(Errno::EPERM));
        p.set_credentials(crate::creds::Credentials::new(0, 0));
        assert_eq!(mlock(&mut p, addr, 31 * page), ret(0));
        assert_eq!(p.mm.total_locked(), 31 * page);
    }

    #[test]
    fn madvise() {
        let (mut p, _) = process();
        let addr = mapped(p.syscall(nr::MMAP, [0, 2 * PAGE_SIZE, RW, ANON_PRIVATE, u64::MAX, 0]));
        assert_eq!(
            p.syscall(nr::MUNMAP, [addr + PAGE_SIZE, PAGE_SIZE, 0, 0, 0, 0]),
            ret(0)
        );
        p.mm.write_user(addr, &[9]).unwrap();
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, PAGE_SIZE, MADV_WILLNEED, 0, 0, 0]),
            ret(0)
        );
        let mut byte = [0];
        p.mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [9], "a hint changes nothing");
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, 1, MADV_DONTNEED, 0, 0, 0]),
            ret(0)
        );
        p.mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [0], "MADV_DONTNEED zero-fills anonymous memory");
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, 0, MADV_NORMAL, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr + 1, 0, MADV_NORMAL, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr + 1, 1, MADV_COLD, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, 2 * PAGE_SIZE, MADV_RANDOM, 0, 0, 0]),
            err(Errno::ENOMEM),
            "past the mapping"
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, PAGE_SIZE, 12, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, 2 * PAGE_SIZE, 12, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, PAGE_SIZE, 22, 0, 0, 0]),
            Err(SyscallError::Unsupported("madvise advice 22".into()))
        );
        for (advice, dont_copy, wipe) in [
            (MADV_DONTFORK, true, false),
            (MADV_WIPEONFORK, true, true),
            (MADV_DOFORK, false, true),
            (MADV_KEEPONFORK, false, false),
        ] {
            assert_eq!(
                p.syscall(nr::MADVISE, [addr, PAGE_SIZE, advice, 0, 0, 0]),
                ret(0)
            );
            let fork = p.mm.vmas().find(|v| v.start == addr).unwrap().fork;
            assert_eq!((fork.dont_copy, fork.wipe), (dont_copy, wipe), "{advice}");
        }
        // MADV_FREE works on private anonymous memory.
        p.mm.write_user(addr, &[7]).unwrap();
        assert_eq!(
            p.syscall(nr::MADVISE, [addr, PAGE_SIZE, MADV_FREE, 0, 0, 0]),
            ret(0)
        );
        p.mm.read_user(addr, &mut byte).unwrap();
        assert_eq!(byte, [0]);

        // MADV_FREE refuses private file-backed mappings, while zero-length
        // MADV_WIPEONFORK inside one succeeds as a no-op.
        let (mut p, _, fd, _dir) = process_with_file(b"file-content");
        let file = mapped(p.syscall(nr::MMAP, [0, 2 * PAGE_SIZE, RW, MAP_PRIVATE, fd, 0]));
        p.mm.write_user(file, b"X").unwrap();
        assert_eq!(
            p.syscall(nr::MADVISE, [file, PAGE_SIZE, MADV_FREE, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        p.mm.read_user(file, &mut byte).unwrap();
        assert_eq!(byte, *b"X", "MADV_FREE left the private file page alone");
        assert_eq!(
            p.syscall(nr::MADVISE, [file + PAGE_SIZE, 0, MADV_WIPEONFORK, 0, 0, 0]),
            ret(0)
        );
        // No-op mremap on a prefix must not permanently split the VMA.
        assert_eq!(
            p.syscall(nr::MREMAP, [file, PAGE_SIZE, PAGE_SIZE, 0, 0, 0]),
            ret(file)
        );
        assert_eq!(
            p.syscall(nr::MREMAP, [file, 2 * PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, 0]),
            ret(file)
        );
    }

    #[test]
    fn membarrier() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::MEMBARRIER, [MEMBARRIER_CMD_QUERY, 0, 0, 0, 0, 0]),
            ret(MEMBARRIER_SUPPORTED)
        );
        // Expedited commands require prior registration.
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, 0, 0, 0]
            ),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, 0, 0, 0]
            ),
            err(Errno::EPERM)
        );
        // Registering PRIVATE_EXPEDITED does not satisfy SYNC_CORE.
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0, 0, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0, 0, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, 0, 0, 0]
            ),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [
                    MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE,
                    0,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            ret(0)
        );
        assert_eq!(
            p.syscall(
                nr::MEMBARRIER,
                [MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0, 0, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::MEMBARRIER, [MEMBARRIER_CMD_GLOBAL, 0, 0, 0, 0, 0]),
            ret(0)
        );

        // With a second thread alive, barriers ask the runtime to synchronize peers.
        p.add_thread(0);
        for cmd in [
            MEMBARRIER_CMD_GLOBAL,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE,
        ] {
            assert_eq!(
                p.syscall(nr::MEMBARRIER, [cmd, 0, 0, 0, 0, 0]),
                Ok(SyscallResult::Membarrier),
                "{cmd:#x}"
            );
        }

        assert_eq!(
            p.syscall(nr::MEMBARRIER, [MEMBARRIER_CMD_GLOBAL, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MEMBARRIER, [3, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL),
            "two commands"
        );
        assert_eq!(
            p.syscall(nr::MEMBARRIER, [1 << 7, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL),
            "rseq"
        );
    }

    #[test]
    fn file_mappings() {
        let contents: Vec<u8> = (0..3 * 4096u32)
            .map(|i| (i % 253).to_le_bytes()[0])
            .collect();
        let (mut p, _, fd, _dir) = process_with_file(&contents);
        // Private, from the second page; writes stay in the process.
        let private = mapped(p.syscall(nr::MMAP, [0, 8192, RW, MAP_PRIVATE, fd, 4096]));
        let mut got = [0u8; 4];
        p.mm.read_user(private + 4096 + 10, &mut got).unwrap();
        assert_eq!(got, contents[8192 + 10..8192 + 14]);
        p.mm.write_user(private, b"XY").unwrap();
        // Read-only shared mappings are allowed and see the file.
        let shared = mapped(p.syscall(nr::MMAP, [0, 4096, R, MAP_SHARED, fd, 4096]));
        p.mm.read_user(shared, &mut got).unwrap();
        assert_eq!(got, contents[4096..4100], "unaffected by the private write");
        // The mapping outlives the descriptor.
        assert_eq!(p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        let late = p.mm.read_user(shared + 100, &mut got);
        assert_eq!(late, Ok(()));
    }

    #[test]
    fn file_mapping_errors() {
        let (mut p, _, fd, _dir) = process_with_file(b"data");
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, R, MAP_PRIVATE, 77, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, R, MAP_PRIVATE, fd, 100]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED, fd, 0]),
            err(Errno::EACCES),
            "writable shared mapping of a read-only descriptor"
        );
        // Nor can a read-only one become writable.
        let shared = mapped(p.syscall(nr::MMAP, [0, 4096, R, MAP_SHARED, fd, 0]));
        assert_eq!(
            p.syscall(nr::MPROTECT, [shared, 4096, RW, 0, 0, 0]),
            err(Errno::EACCES)
        );
        assert_eq!(
            p.syscall(nr::MPROTECT, [shared, 4096, R | 4, 0, 0, 0]),
            ret(0)
        );
        // A write-only descriptor cannot be mapped.
        let path =
            p.mm.map_anonymous(Placement::Hint(0), 4096, Prot::RW, VmaKind::Anonymous)
                .unwrap();
        p.mm.write_user(path, b"/data\0").unwrap();
        let wronly = 1;
        let Ok(SyscallResult::Return(wfd)) = p.syscall(
            nr::OPENAT,
            [(-100i64).cast_unsigned(), path, wronly, 0, 0, 0],
        ) else {
            panic!("open failed");
        };
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, R, MAP_PRIVATE, wfd, 0]),
            err(Errno::EACCES)
        );
    }

    #[test]
    fn anonymous_mapping_round_trip() {
        let (mut p, _) = process();
        let Ok(SyscallResult::Return(addr)) =
            p.syscall(nr::MMAP, [0, 8192, RW, ANON_PRIVATE, u64::MAX, 0])
        else {
            panic!("mmap failed");
        };
        p.mm.write_user(addr, b"hello").unwrap();
        assert_eq!(p.syscall(nr::MPROTECT, [addr, 8192, 0x1, 0, 0, 0]), ret(0));
        assert_eq!(p.mm.write_user(addr, b"x"), Err(Errno::EFAULT));
        assert_eq!(p.syscall(nr::MUNMAP, [addr, 8192, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.mm.read_user(addr, &mut [0]), Err(Errno::EFAULT));
    }

    #[test]
    fn fixed_variants() {
        let (mut p, _) = process();
        let at = 0x7000_0000;
        assert_eq!(
            p.syscall(nr::MMAP, [at, 4096, RW, ANON_PRIVATE | MAP_FIXED, 0, 0]),
            ret(at)
        );
        assert_eq!(
            p.syscall(
                nr::MMAP,
                [at, 4096, RW, ANON_PRIVATE | MAP_FIXED_NOREPLACE, 0, 0]
            ),
            err(Errno::EEXIST)
        );
        assert_eq!(
            p.syscall(nr::MMAP, [at, 4096, RW, ANON_PRIVATE | MAP_FIXED, 0, 0]),
            ret(at)
        );
    }

    #[test]
    fn invalid_arguments() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::MMAP, [0, 0, RW, ANON_PRIVATE, 0, 0]),
            err(Errno::EINVAL),
            "zero length"
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, 0x8, ANON_PRIVATE, 0, 0]),
            err(Errno::EINVAL),
            "bad prot"
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_ANONYMOUS, 0, 0]),
            err(Errno::EINVAL),
            "no type"
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, ANON_PRIVATE, 0, 1]),
            err(Errno::EINVAL),
            "offset"
        );
        assert_eq!(
            p.syscall(nr::MPROTECT, [0x7000_0001, 4096, 0x1, 0, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn mremap_moves_and_validates() {
        let (mut p, _) = process();
        let addr = mapped(p.syscall(nr::MMAP, [0, 4096, RW, ANON_PRIVATE, u64::MAX, 0]));
        p.mm.write_user(addr, b"moved").unwrap();
        let fixed = mapped(p.syscall(nr::MMAP, [0, 8192, R, ANON_PRIVATE, u64::MAX, 0]));
        assert_eq!(
            p.syscall(
                nr::MREMAP,
                [addr, 4096, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, fixed, 0]
            ),
            ret(fixed)
        );
        let mut buf = [0u8; 5];
        p.mm.read_user(fixed, &mut buf).unwrap();
        assert_eq!(&buf, b"moved", "the contents and protection travel");
        p.mm.write_user(fixed + 4096, b"x").unwrap();
        assert_eq!(
            p.syscall(nr::MREMAP, [fixed, 8192, 4096, 0, 0, 0]),
            ret(fixed),
            "shrink"
        );

        assert_eq!(
            p.syscall(nr::MREMAP, [fixed, 4096, 4096, 8, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MREMAP, [fixed, 4096, 4096, MREMAP_FIXED, addr, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::MREMAP, [addr, 4096, 4096, MREMAP_MAYMOVE, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::MREMAP, [fixed, 4096, 4096, MREMAP_DONTUNMAP, 0, 0]),
            err(Errno::EINVAL),
            "MREMAP_DONTUNMAP moves"
        );
    }

    #[test]
    fn files_and_shared_memory_are_resident_apart() {
        let (mut p, scratch, fd, _dir) = process_with_file(&[1; 3 * 4096]);
        let before = p.mm.resident_set();
        let map = |p: &mut Process, pages, flags, fd| {
            let len = pages * PAGE_SIZE;
            let at = mapped(p.syscall(nr::MMAP, [0, len, R, flags, fd, 0]));
            let mut byte = [0];
            for page in 0..pages {
                p.mm.read_user(at + page * PAGE_SIZE, &mut byte).unwrap();
            }
        };
        // A file's pages are its own, mapped either way.
        map(&mut p, 1, MAP_PRIVATE, fd);
        map(&mut p, 2, MAP_SHARED, fd);
        let mut expected = before;
        expected.file += 3 * PAGE_SIZE;
        assert_eq!(p.mm.resident_set(), expected);
        // Shared memory is shared memory, a memfd's or with no name at all.
        map(&mut p, 3, MAP_SHARED | MAP_ANONYMOUS, u64::MAX);
        expected.shared_memory += 3 * PAGE_SIZE;
        assert_eq!(p.mm.resident_set(), expected);
        p.mm.write_user(scratch, b"m\0").unwrap();
        let SyscallResult::Return(memfd) = p
            .syscall(nr::MEMFD_CREATE, [scratch, 0, 0, 0, 0, 0])
            .unwrap()
        else {
            panic!("memfd_create returns");
        };
        assert_eq!(p.syscall(nr::FTRUNCATE, [memfd, 4096, 0, 0, 0, 0]), ret(0));
        map(&mut p, 1, MAP_SHARED, memfd);
        let set = p.mm.resident_set();
        assert_eq!(set.shared_memory, expected.shared_memory + PAGE_SIZE);
        assert_eq!(set.file, expected.file);
        assert_eq!(set.total(), set.anonymous + set.file + set.shared_memory);
        assert_eq!(set.total(), p.mm.resident_bytes());
    }

    #[test]
    fn missing_features_are_reported() {
        let (mut p, _) = process();
        let unsupported = |what: &str| Err(SyscallError::Unsupported(what.into()));
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, ANON_PRIVATE | 0x100, 0, 0]),
            unsupported("mmap flags 0x100")
        );
        assert_eq!(
            p.syscall(
                nr::MPROTECT,
                [0x7000_0000, 4096, PROT_GROWSDOWN | 1, 0, 0, 0]
            ),
            unsupported("PROT_GROWSDOWN/PROT_GROWSUP")
        );
    }

    /// A new memfd of `len` bytes, created through the system calls.
    fn memfd(p: &mut Process, scratch: u64, flags: u64, len: u64) -> u64 {
        p.mm.write_user(scratch, b"shared\0").unwrap();
        let fd = mapped(p.syscall(nr::MEMFD_CREATE, [scratch, flags, 0, 0, 0, 0]));
        assert_eq!(p.syscall(nr::FTRUNCATE, [fd, len, 0, 0, 0, 0]), ret(0));
        fd
    }

    fn maps(p: &Process) -> String {
        String::from_utf8(p.generated_file(b"/proc/self/maps").unwrap()).unwrap()
    }

    #[test]
    fn two_views_of_a_memfd_share_their_pages() {
        let (mut p, scratch) = process();
        let fd = memfd(&mut p, scratch, 0, 8192);
        let rw = mapped(p.syscall(nr::MMAP, [0, 8192, RW, MAP_SHARED, fd, 0]));
        let rx = mapped(p.syscall(nr::MMAP, [0, 8192, R | 4, MAP_SHARED, fd, 0]));
        p.mm.write_user(rw + 4096, b"code").unwrap();
        let mut got = [0u8; 4];
        p.mm.read_user(rx + 4096, &mut got).unwrap();
        assert_eq!(&got, b"code", "seen through the other view");
        // And by the file's own calls, both ways.
        assert_eq!(p.syscall(nr::PREAD64, [fd, scratch, 4, 4096, 0, 0]), ret(4));
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(&got, b"code");
        p.mm.write_user(scratch, b"data").unwrap();
        assert_eq!(p.syscall(nr::PWRITE64, [fd, scratch, 4, 10, 0, 0]), ret(4));
        p.mm.read_user(rx + 10, &mut got).unwrap();
        assert_eq!(&got, b"data");
        // A private mapping takes a copy.
        let private = mapped(p.syscall(nr::MMAP, [0, 4096, RW, MAP_PRIVATE, fd, 0]));
        p.mm.write_user(private + 10, b"mine").unwrap();
        p.mm.read_user(rx + 10, &mut got).unwrap();
        assert_eq!(&got, b"data");

        let maps = maps(&p);
        let line = |at: u64| {
            maps.lines()
                .find(|line| line.starts_with(&format!("{at:08x}-")))
                .unwrap()
                .to_owned()
        };
        assert!(line(rw).contains(" rw-s 00000000 "), "{maps}");
        assert!(line(rx).ends_with(" /memfd:shared (deleted)"), "{maps}");
        assert!(line(private).contains(" rw-p "), "{maps}");
    }

    #[test]
    fn shared_anonymous_memory() {
        let (mut p, _) = process();
        let flags = MAP_SHARED | MAP_ANONYMOUS;
        let at = mapped(p.syscall(nr::MMAP, [0, 3 * 4096, RW, flags, u64::MAX, 0]));
        let mut got = [1u8; 4];
        p.mm.read_user(at + 2 * 4096, &mut got).unwrap();
        assert_eq!(got, [0; 4], "zeros");
        p.mm.write_user(at, b"anon").unwrap();
        p.mm.read_user(at, &mut got).unwrap();
        assert_eq!(&got, b"anon");
        // Duplicated by mremap, the copy shares the pages.
        let again = mapped(p.syscall(nr::MREMAP, [at, 0, 4096, MREMAP_MAYMOVE, 0, 0]));
        p.mm.write_user(again, b"both").unwrap();
        p.mm.read_user(at, &mut got).unwrap();
        assert_eq!(&got, b"both");
        assert!(maps(&p).contains(" rw-s 00000000 00:00 0 "));
        assert!(maps(&p).contains(" /dev/zero (deleted)"));
        assert_eq!(
            p.syscall(nr::MMAP, [0, 0, RW, flags, u64::MAX, 0]),
            err(Errno::EINVAL)
        );
        // The last page is in the "file", the one after is not mapped.
        assert_eq!(p.syscall(nr::MUNMAP, [at, 3 * 4096, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.mm.read_user(at, &mut got), Err(Errno::EFAULT));
    }

    #[test]
    fn seals_govern_shared_mappings() {
        const ALLOW_SEALING: u64 = 2;
        const F_ADD_SEALS: u64 = 1033;
        const SEAL_WRITE: u64 = 8;
        const SEAL_FUTURE_WRITE: u64 = 0x10;
        let (mut p, scratch) = process();
        let fd = memfd(&mut p, scratch, ALLOW_SEALING, 4096);
        let rw = mapped(p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED, fd, 0]));
        assert_eq!(
            p.syscall(nr::FCNTL, [fd, F_ADD_SEALS, SEAL_WRITE, 0, 0, 0]),
            err(Errno::EBUSY),
            "a writable mapping exists"
        );
        // FUTURE_WRITE leaves the existing mapping writable.
        assert_eq!(
            p.syscall(nr::FCNTL, [fd, F_ADD_SEALS, SEAL_FUTURE_WRITE, 0, 0, 0]),
            ret(0)
        );
        p.mm.write_user(rw, b"still").unwrap();
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED, fd, 0]),
            err(Errno::EPERM)
        );
        let ro = mapped(p.syscall(nr::MMAP, [0, 4096, R, MAP_SHARED, fd, 0]));
        assert_eq!(
            p.syscall(nr::MPROTECT, [ro, 4096, RW, 0, 0, 0]),
            err(Errno::EACCES)
        );
        let private = mapped(p.syscall(nr::MMAP, [0, 4096, RW, MAP_PRIVATE, fd, 0]));
        p.mm.write_user(private, b"copy").unwrap();
        assert_eq!(p.syscall(nr::MUNMAP, [rw, 4096, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::FCNTL, [fd, F_ADD_SEALS, SEAL_WRITE, 0, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn shrinking_a_mapped_file() {
        let (mut p, scratch) = process();
        let fd = memfd(&mut p, scratch, 0, 2 * 4096);
        let at = mapped(p.syscall(nr::MMAP, [0, 2 * 4096, RW, MAP_SHARED, fd, 0]));
        p.mm.write_user(at + 4096, b"gone").unwrap();
        assert_eq!(p.syscall(nr::FTRUNCATE, [fd, 4096, 0, 0, 0, 0]), ret(0));
        let mut got = [0u8; 4];
        assert_eq!(p.mm.read_user(at + 4096, &mut got), Err(Errno::EFAULT));
        assert_eq!(p.syscall(nr::FTRUNCATE, [fd, 2 * 4096, 0, 0, 0, 0]), ret(0));
        p.mm.read_user(at + 4096, &mut got).unwrap();
        assert_eq!(got, [0; 4], "grown again, with zeros");
    }

    #[test]
    fn writable_shared_mappings_of_files() {
        let (mut p, scratch, _, dir) = process_with_file(b"0123456789");
        p.mm.write_user(scratch, b"/data\0").unwrap();
        let fd = mapped(p.syscall(nr::OPENAT, [(-100i64).cast_unsigned(), scratch, 2, 0, 0, 0]));
        let at = mapped(p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED, fd, 0]));
        p.mm.write_user(at + 2, b"ab").unwrap();
        // The host sees it now, as another process would.
        let contents = std::fs::read(dir.path().join("data")).unwrap();
        assert_eq!(&contents, b"01ab456789");
    }
}
