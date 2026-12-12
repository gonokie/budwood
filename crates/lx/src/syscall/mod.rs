//! System call dispatch.
//!
//! Only calls that the test suite exercises are implemented. Anything else is
//! reported to the caller as [`SyscallError::Unimplemented`], and a feature of
//! an implemented call that this runtime lacks (such as file-backed `mmap`)
//! as [`SyscallError::Unsupported`], rather than failing quietly. The runtime
//! decides whether to stop (strict mode) or return `ENOSYS`.

mod info;
mod io;
mod memory;
pub mod table;

use core::fmt;

use crate::errno::Errno;
use crate::process::Process;
use table::nr;

/// What a system call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallResult {
    /// Resume the guest with this value in `x0`.
    Return(u64),
    /// The process exited with this status.
    Exit(u8),
}

/// A system call the runtime cannot perform faithfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallError {
    /// The call is not implemented at all.
    Unimplemented,
    /// The call is implemented, but not with these arguments.
    Unsupported(String),
}

impl fmt::Display for SyscallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unimplemented => write!(f, "not implemented"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

/// A handler's failure: an error for the guest, or a gap in the runtime.
#[derive(Debug)]
enum SysError {
    Errno(Errno),
    Unsupported(String),
}

impl From<Errno> for SysError {
    fn from(errno: Errno) -> Self {
        Self::Errno(errno)
    }
}

type SysResult = Result<u64, SysError>;

/// The display name of a system call number.
pub fn name(number: u64) -> Option<&'static str> {
    table::NAMES
        .binary_search_by_key(&number, |&(n, _)| n)
        .ok()
        .map(|i| table::NAMES[i].1)
}

impl Process {
    /// Performs system call `number` with `args` (`x0`-`x5`).
    pub fn syscall(&mut self, number: u64, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
        let [a0, a1, a2, a3, a4, a5] = args;
        let result = match number {
            nr::WRITE => self.sys_write(a0, a1, a2),
            nr::WRITEV => self.sys_writev(a0, a1, a2),
            nr::EXIT | nr::EXIT_GROUP => return Ok(SyscallResult::Exit(a0.to_le_bytes()[0])),
            nr::GETPID | nr::GETTID => Ok(self.pid().into()),
            nr::GETPPID => Ok(self.ppid().into()),
            nr::UNAME => self.sys_uname(a0),
            nr::CLOCK_GETTIME => self.sys_clock_gettime(a0, a1),
            nr::GETRANDOM => self.sys_getrandom(a0, a1, a2),
            nr::BRK => Ok(self.mm.brk(a0)),
            nr::MMAP => self.sys_mmap(a0, a1, a2, a3, a4, a5),
            nr::MUNMAP => self.mm.unmap(a0, a1).map(|()| 0).map_err(SysError::from),
            nr::MPROTECT => self.sys_mprotect(a0, a1, a2),
            _ => return Err(SyscallError::Unimplemented),
        };
        match result {
            Ok(value) => Ok(SyscallResult::Return(value)),
            Err(SysError::Errno(errno)) => Ok(SyscallResult::Return(errno.as_syscall_return())),
            Err(SysError::Unsupported(what)) => Err(SyscallError::Unsupported(what)),
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use crate::layout::{PAGE_SIZE, RAM_IPA_BASE};
    use crate::mem::GuestRam;
    use crate::mm::{AddressSpace, Placement};
    use crate::process::Process;
    use crate::vma::{Prot, VmaKind};

    /// A process with 4 MiB of RAM and one read-write scratch page, whose
    /// address is returned.
    pub(crate) fn process() -> (Process, u64) {
        let ram = GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap();
        let mut mm = AddressSpace::new(ram).unwrap();
        let scratch = mm
            .map_anonymous(
                Placement::Hint(0),
                16 * PAGE_SIZE,
                Prot::RW,
                VmaKind::Anonymous,
            )
            .unwrap();
        (Process::new(mm, 4242, 1), scratch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_table_is_sorted_unique_and_complete() {
        assert!(
            table::NAMES.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted and unique"
        );
        assert_eq!(name(64), Some("write"));
        assert_eq!(name(222), Some("mmap"));
        assert_eq!(name(435), Some("clone3"));
        assert_eq!(name(244), None, "arch-specific hole on arm64");
        assert_eq!(name(100_000), None);
        assert_eq!(nr::MMAP, 222);
    }

    #[test]
    fn unknown_calls_are_reported_not_failed() {
        let (mut p, _) = testing::process();
        assert_eq!(
            p.syscall(nr::CLONE3, [0; 6]),
            Err(SyscallError::Unimplemented)
        );
        assert_eq!(p.syscall(9999, [0; 6]), Err(SyscallError::Unimplemented));
    }

    #[test]
    fn exit_keeps_the_low_byte() {
        let (mut p, _) = testing::process();
        assert_eq!(
            p.syscall(nr::EXIT_GROUP, [42, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(42))
        );
        assert_eq!(
            p.syscall(nr::EXIT, [0x1ff, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(0xff))
        );
    }

    #[test]
    fn identity_calls() {
        let (mut p, _) = testing::process();
        assert_eq!(
            p.syscall(nr::GETPID, [0; 6]),
            Ok(SyscallResult::Return(4242))
        );
        assert_eq!(
            p.syscall(nr::GETTID, [0; 6]),
            Ok(SyscallResult::Return(4242))
        );
        assert_eq!(p.syscall(nr::GETPPID, [0; 6]), Ok(SyscallResult::Return(1)));
    }
}
