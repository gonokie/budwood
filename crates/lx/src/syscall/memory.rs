//! `mmap` and `mprotect`. (`brk` and `munmap` map directly onto the address
//! space.)

use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::layout::PAGE_SIZE;
use crate::mm::Placement;
use crate::process::Process;
use crate::vma::{Prot, VmaKind};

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
        _fd: u64,
        offset: u64,
    ) -> SysResult {
        let prot = parse_prot(prot)?;
        match flags & MAP_TYPE {
            MAP_PRIVATE => {}
            MAP_SHARED | MAP_SHARED_VALIDATE => {
                return Err(SysError::Unsupported("shared mappings".into()));
            }
            _ => return Err(Errno::EINVAL.into()),
        }
        if flags & MAP_ANONYMOUS == 0 {
            return Err(SysError::Unsupported("file-backed mappings".into()));
        }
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
        Ok(self
            .mm
            .map_anonymous(placement, len, prot, VmaKind::Anonymous)?)
    }

    pub(super) fn sys_mprotect(&mut self, addr: u64, len: u64, prot: u64) -> SysResult {
        let prot = parse_prot(prot)?;
        self.mm.protect(addr, len, prot)?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::process;
    use crate::syscall::{SyscallError, SyscallResult};

    const RW: u64 = 0x3;
    const ANON_PRIVATE: u64 = MAP_PRIVATE | MAP_ANONYMOUS;

    fn ret(value: u64) -> Result<SyscallResult, SyscallError> {
        Ok(SyscallResult::Return(value))
    }

    fn err(errno: Errno) -> Result<SyscallResult, SyscallError> {
        ret(errno.as_syscall_return())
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
    fn missing_features_are_reported() {
        let (mut p, _) = process();
        let unsupported = |what: &str| Err(SyscallError::Unsupported(what.into()));
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_PRIVATE, 3, 0]),
            unsupported("file-backed mappings")
        );
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, RW, MAP_SHARED | MAP_ANONYMOUS, 0, 0]),
            unsupported("shared mappings")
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
