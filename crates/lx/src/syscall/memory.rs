//! `mmap`, `mprotect`, `mremap`, `madvise` and `membarrier`. (`brk` and `munmap` map directly onto the
//! address space.)

use std::sync::Arc;

use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::fs::fd_arg;
use crate::layout::PAGE_SIZE;
use crate::mm::{Placement, Remap};
use crate::process::Process;
use crate::vma::{Backing, Prot, VmaKind};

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
const MADV_DONTFORK: u64 = 10;
const MADV_DOFORK: u64 = 11;
const MADV_HUGEPAGE: u64 = 14;
const MADV_NOHUGEPAGE: u64 = 15;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MADV_WIPEONFORK: u64 = 18;
const MADV_KEEPONFORK: u64 = 19;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_DONTNEED_LOCKED: u64 = 24;

const MEMBARRIER_CMD_QUERY: u64 = 0;
const MEMBARRIER_CMD_GLOBAL: u64 = 1;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED: u64 = 1 << 3;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED: u64 = 1 << 4;
const MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 5;
const MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE: u64 = 1 << 6;
/// The commands answered: with one thread, every barrier is already
/// complete when the call is made.
const MEMBARRIER_SUPPORTED: u64 = MEMBARRIER_CMD_GLOBAL
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED
    | MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE
    | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;

const PROT_GROWSDOWN: u64 = 0x0100_0000;
const PROT_GROWSUP: u64 = 0x0200_0000;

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
            if shared {
                return Err(SysError::Unsupported("shared anonymous mappings".into()));
            }
            return Ok(self
                .mm
                .map_anonymous(placement, len, prot, VmaKind::Anonymous)?);
        }

        let description = self.fds.get(fd_arg(fd)?)?;
        if !description.is_readable() {
            return Err(Errno::EACCES.into());
        }
        // Pipes and eventfds cannot be mapped.
        let file = Arc::clone(description.host_or(Errno::ENODEV)?);
        if file.is_directory() {
            return Err(Errno::ENODEV.into());
        }
        // A read-only shared mapping is indistinguishable from a private
        // copy unless someone writes the file, which library and resource
        // mappings never do.
        if shared && prot.write {
            return Err(SysError::Unsupported(
                "writable shared file mappings".into(),
            ));
        }
        let backing = Backing::File { file, offset };
        Ok(self.mm.map(placement, len, prot, VmaKind::File, backing)?)
    }

    pub(super) fn sys_madvise(&mut self, addr: u64, len: u64, advice: u64) -> SysResult {
        match advice {
            // Hints about access patterns, paging, forking and core dumps:
            // nothing here acts on them, but Linux still checks the range.
            MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED | MADV_DONTFORK
            | MADV_DOFORK | MADV_HUGEPAGE | MADV_NOHUGEPAGE | MADV_DONTDUMP | MADV_DODUMP
            | MADV_WIPEONFORK | MADV_KEEPONFORK | MADV_COLD | MADV_PAGEOUT => {
                self.mm.advice_range(addr, len)?;
            }
            // `MADV_FREE` lets the kernel drop the pages whenever it likes;
            // dropping them now is one of the allowed outcomes.
            MADV_DONTNEED | MADV_DONTNEED_LOCKED | MADV_FREE => self.mm.discard(addr, len)?,
            // Pass the rest (such as `MADV_REMOVE`, `MADV_MERGEABLE`, guard
            // pages) on as missing rather than silently ignore them.
            _ => return Err(SysError::Unsupported(format!("madvise advice {advice}"))),
        }
        Ok(0)
    }

    pub(super) fn sys_membarrier(&mut self, cmd: u64, flags: u64) -> SysResult {
        if flags != 0 {
            return Err(Errno::EINVAL.into());
        }
        match cmd {
            MEMBARRIER_CMD_QUERY => Ok(MEMBARRIER_SUPPORTED),
            _ if cmd.count_ones() == 1 && cmd & MEMBARRIER_SUPPORTED != 0 => Ok(0),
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
            p.syscall(nr::MADVISE, [addr, PAGE_SIZE, 9, 0, 0, 0]),
            Err(SyscallError::Unsupported("madvise advice 9".into()))
        );
    }

    #[test]
    fn membarrier() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::MEMBARRIER, [MEMBARRIER_CMD_QUERY, 0, 0, 0, 0, 0]),
            ret(MEMBARRIER_SUPPORTED)
        );
        for cmd in [
            MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED,
            MEMBARRIER_CMD_PRIVATE_EXPEDITED,
            MEMBARRIER_CMD_GLOBAL,
        ] {
            assert_eq!(
                p.syscall(nr::MEMBARRIER, [cmd, 0, 0, 0, 0, 0]),
                ret(0),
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
            Err(SyscallError::Unsupported(
                "writable shared file mappings".into()
            ))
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
    fn missing_features_are_reported() {
        let (mut p, _) = process();
        let unsupported = |what: &str| Err(SyscallError::Unsupported(what.into()));
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED | MAP_ANONYMOUS, 0, 0]),
            unsupported("shared anonymous mappings")
        );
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
}
