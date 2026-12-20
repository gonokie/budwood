//! `fcntl`'s record locks: `F_GETLK`, `F_SETLK` and `F_SETLKW`, and the
//! open-file-description `F_OFD_GETLK`, `F_OFD_SETLK` and `F_OFD_SETLKW`.
//!
//! The locks are the kernel's (see [`crate::fs::record_lock`]). A process
//! loses its own on a file when it closes any descriptor of it, and all of
//! them when it exits. Objects that are not host files cannot be shared
//! with another process, so locking them always succeeds, as `flock` on
//! them does. A wait that would deadlock is not noticed: it waits.

use std::cmp::Ordering;
use std::sync::Arc;

use super::SyscallResult;
use super::io::SyscallOutcome;
use super::thread::{Block, Resume};
use crate::errno::Errno;
use crate::fs::FileId;
use crate::fs::record_lock::{Held, Kind, Owner, TO_END};
use crate::fs::{Description, OpenFlags, fd_arg};
use crate::process::Process;
use crate::shared::SharedFile;
use crate::wait::{WaitEnd, Waiter};

pub(super) const F_GETLK: u64 = 5;
pub(super) const F_SETLK: u64 = 6;
pub(super) const F_SETLKW: u64 = 7;
pub(super) const F_OFD_GETLK: u64 = 36;
pub(super) const F_OFD_SETLK: u64 = 37;
pub(super) const F_OFD_SETLKW: u64 = 38;

/// `l_type` values.
const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;
/// `l_whence` values.
const SEEK_SET: i16 = 0;
const SEEK_CUR: i16 = 1;
const SEEK_END: i16 = 2;
/// The size of `struct flock`: `l_type` and `l_whence` (16 bits each),
/// padding, `l_start` and `l_len` (64), `l_pid` (32) and padding.
const FLOCK_SIZE: usize = 32;

/// Whether `cmd` is a record-lock command.
pub(super) fn is_lock_command(cmd: u64) -> bool {
    matches!(
        cmd,
        F_GETLK | F_SETLK | F_SETLKW | F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW
    )
}

/// A `struct flock` as the guest wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flock {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    pid: i32,
}

impl Flock {
    fn parse(raw: &[u8; FLOCK_SIZE]) -> Self {
        let i16_at = |at: usize| i16::from_le_bytes([raw[at], raw[at + 1]]);
        let i64_at = |at: usize| i64::from_le_bytes(raw[at..at + 8].try_into().expect("8 bytes"));
        Self {
            kind: i16_at(0),
            whence: i16_at(2),
            start: i64_at(8),
            len: i64_at(16),
            pid: i32::from_le_bytes(raw[24..28].try_into().expect("4 bytes")),
        }
    }

    fn bytes(self) -> [u8; FLOCK_SIZE] {
        let mut raw = [0u8; FLOCK_SIZE];
        raw[0..2].copy_from_slice(&self.kind.to_le_bytes());
        raw[2..4].copy_from_slice(&self.whence.to_le_bytes());
        raw[8..16].copy_from_slice(&self.start.to_le_bytes());
        raw[16..24].copy_from_slice(&self.len.to_le_bytes());
        raw[24..28].copy_from_slice(&self.pid.to_le_bytes());
        raw
    }

    /// The lock `F_GETLK` reports for `held`.
    fn of(held: &Held) -> Self {
        let start = i64::try_from(held.start).unwrap_or(i64::MAX);
        let len = if held.end == TO_END {
            0
        } else {
            i64::try_from(held.end - held.start).unwrap_or(0)
        };
        Self {
            kind: match held.kind {
                Kind::Read => F_RDLCK,
                Kind::Write => F_WRLCK,
            },
            whence: SEEK_SET,
            start,
            len,
            pid: held.owner.pid(),
        }
    }
}

/// The bytes `start..end` a lock from `start` of `len` bytes covers, as
/// Linux reads them: none (0) runs to the end of the file, however it
/// grows; a negative `len` covers the bytes before `start`.
fn range(start: i64, len: i64) -> Result<(u64, u64), Errno> {
    // The last byte, as Linux keeps it: at most the largest offset.
    let (start, last) = match len.cmp(&0) {
        Ordering::Equal => {
            return u64::try_from(start)
                .map(|s| (s, TO_END))
                .map_err(|_| Errno::EINVAL);
        }
        Ordering::Greater => (start, start.checked_add(len - 1).ok_or(Errno::EOVERFLOW)?),
        Ordering::Less => (start.checked_add(len).ok_or(Errno::EINVAL)?, start - 1),
    };
    let start = u64::try_from(start).map_err(|_| Errno::EINVAL)?;
    let last = u64::try_from(last).map_err(|_| Errno::EINVAL)?;
    Ok((start, last + 1))
}

/// What a lock call asks: one lock, or an unlock (`None`), of `start..end`
/// of `file` for `owner`.
#[derive(Debug, Clone)]
struct Request {
    file: FileId,
    owner: Owner,
    kind: Option<Kind>,
    start: u64,
    end: u64,
}

impl Process {
    /// `fcntl(fd, cmd, lock)` for the record-lock commands.
    pub(super) fn sys_fcntl_lock(&mut self, fd: u64, cmd: u64, arg: u64) -> SyscallOutcome {
        let file = Arc::clone(self.fds.get(fd_arg(fd)?)?);
        let mut raw = [0u8; FLOCK_SIZE];
        self.mm.read_user(arg, &mut raw)?;
        let flock = Flock::parse(&raw);
        let ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        if ofd && flock.pid != 0 {
            return Err(Errno::EINVAL.into());
        }
        let kind = match flock.kind {
            F_RDLCK => Some(Kind::Read),
            F_WRLCK => Some(Kind::Write),
            F_UNLCK if !matches!(cmd, F_GETLK | F_OFD_GETLK) => None,
            _ => return Err(Errno::EINVAL.into()),
        };
        let Some(request) = self.lock_request(&file, &flock, kind, ofd)? else {
            // Nothing shares the object: no lock conflicts.
            if let F_GETLK | F_OFD_GETLK = cmd {
                let free = Flock {
                    kind: F_UNLCK,
                    ..flock
                };
                self.mm.write_user(arg, &free.bytes())?;
            }
            return Ok(SyscallResult::Return(0));
        };
        match cmd {
            F_GETLK | F_OFD_GETLK => {
                let kind = request.kind.expect("not an unlock");
                let conflict = self.kernel().record_locks().conflict(
                    request.file,
                    &request.owner,
                    kind,
                    request.start,
                    request.end,
                );
                let answer = conflict.map_or(
                    Flock {
                        kind: F_UNLCK,
                        ..flock
                    },
                    |held| Flock::of(&held),
                );
                self.mm.write_user(arg, &answer.bytes())?;
                Ok(SyscallResult::Return(0))
            }
            _ => Ok(self.try_lock(request, matches!(cmd, F_SETLKW | F_OFD_SETLKW))),
        }
    }

    /// What `flock` asks of `file`, or `None` if it is no host file.
    fn lock_request(
        &self,
        file: &Arc<Description>,
        flock: &Flock,
        kind: Option<Kind>,
        ofd: bool,
    ) -> Result<Option<Request>, Errno> {
        let flags = OpenFlags(file.status_flags());
        let access = flags.access();
        if flags.has(OpenFlags::PATH)
            || kind == Some(Kind::Read) && access == OpenFlags::WRONLY
            || kind == Some(Kind::Write) && access == OpenFlags::RDONLY
        {
            return Err(Errno::EBADF);
        }
        let Some(host) = file.host() else {
            return Ok(None);
        };
        let base = match flock.whence {
            SEEK_SET => 0,
            SEEK_CUR => host.seek(0, 1)?,
            SEEK_END => host.size()?,
            _ => return Err(Errno::EINVAL),
        };
        let base = i64::try_from(base).map_err(|_| Errno::EOVERFLOW)?;
        let start = base.checked_add(flock.start).ok_or(Errno::EOVERFLOW)?;
        let (start, end) = range(start, flock.len)?;
        let owner = if ofd {
            Owner::description(file)
        } else {
            Owner::Process(self.ids().pid)
        };
        Ok(Some(Request {
            file: host.identity(),
            owner,
            kind,
            start,
            end,
        }))
    }

    /// Takes the lock `request` asks for; `EAGAIN` if another's conflicts,
    /// or with `wait`, once none does. A signal ends the wait
    /// (`ERESTARTSYS`, so `SA_RESTART` restarts it).
    fn try_lock(&mut self, request: Request, wait: bool) -> SyscallResult {
        let waiter = Arc::new(Waiter::new());
        {
            let mut locks = self.kernel().record_locks();
            let Request {
                file,
                ref owner,
                kind,
                start,
                end,
            } = request;
            match locks.set(file, owner, kind, start, end) {
                Ok(()) => return SyscallResult::Return(0),
                Err(_) if !wait => return SyscallResult::Return(Errno::EAGAIN.as_syscall_return()),
                // Woken by the next change, which may let it in.
                Err(_) => locks.wait(&waiter),
            }
        }
        if self.has_deliverable_signal() {
            return SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return());
        }
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| {
            Ok(match end {
                WaitEnd::Interrupted => {
                    SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
                }
                WaitEnd::Woken | WaitEnd::TimedOut => p.try_lock(request, true),
            })
        });
        SyscallResult::Block(Block::for_retry(waiter, None, resume))
    }

    /// Drops this process's record locks on `file`, as closing a
    /// descriptor of it does.
    pub(crate) fn drop_record_locks(&self, file: &Description) {
        let pid = self.ids().pid;
        let Some(host) = file.host() else {
            return;
        };
        let mut locks = self.kernel().record_locks();
        if locks.any_of(pid) {
            locks.release(host.identity(), pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_read_as_linux_reads_them() {
        assert_eq!(range(0, 0), Ok((0, TO_END)), "to the end");
        assert_eq!(range(10, 5), Ok((10, 15)));
        assert_eq!(range(10, -5), Ok((5, 10)), "the bytes before");
        assert_eq!(range(10, -10), Ok((0, 10)));
        assert_eq!(range(10, -11), Err(Errno::EINVAL));
        assert_eq!(range(-1, 0), Err(Errno::EINVAL));
        assert_eq!(range(-1, 5), Err(Errno::EINVAL));
        assert_eq!(
            range(i64::MAX, 1),
            Ok((i64::MAX as u64, i64::MAX as u64 + 1))
        );
        assert_eq!(range(i64::MAX, 2), Err(Errno::EOVERFLOW));
        assert_eq!(range(i64::MIN + 1, -2), Err(Errno::EINVAL));
    }

    #[test]
    fn struct_flock_round_trips() {
        let flock = Flock {
            kind: F_WRLCK,
            whence: SEEK_END,
            start: -7,
            len: 1 << 40,
            pid: 1234,
        };
        let raw = flock.bytes();
        assert_eq!(raw[0..4], [1, 0, 2, 0]);
        assert_eq!(raw[24..28], 1234i32.to_le_bytes());
        assert_eq!(Flock::parse(&raw), flock);
    }

    #[test]
    fn a_conflict_is_reported_as_held() {
        let held = |kind, start, end, owner| Held {
            owner,
            kind,
            start,
            end,
        };
        let report = Flock::of(&held(Kind::Read, 4, 9, Owner::Process(7)));
        assert_eq!(
            report,
            Flock {
                kind: F_RDLCK,
                whence: SEEK_SET,
                start: 4,
                len: 5,
                pid: 7
            }
        );
        let report = Flock::of(&held(
            Kind::Write,
            4,
            TO_END,
            Owner::Description(std::sync::Weak::new()),
        ));
        assert_eq!(
            report,
            Flock {
                kind: F_WRLCK,
                whence: SEEK_SET,
                start: 4,
                len: 0,
                pid: -1
            }
        );
    }
}

#[cfg(test)]
mod calls {
    use super::*;
    use crate::errno::Errno;
    use crate::fs::testing::TempDir;
    use crate::kernel::Kernel;
    use crate::process::{Identity, Process};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret};
    use crate::syscall::{SyscallError, SyscallResult};
    use crate::wait::WaitEnd;

    const CWD: u64 = (-100i64).cast_unsigned();
    const RDONLY: u64 = 0;
    const WRONLY: u64 = 1;
    const RDWR: u64 = 2;

    /// A guest process, with strings and a `struct flock` placed from
    /// `scratch`.
    struct Guest {
        p: Process,
        scratch: u64,
    }

    impl Guest {
        fn open(&mut self, path: &str, flags: u64) -> u64 {
            let at = self.scratch + 64;
            self.p
                .mm
                .write_user(at, &[path.as_bytes(), b"\0"].concat())
                .unwrap();
            match self.p.syscall(nr::OPENAT, [CWD, at, flags, 0, 0, 0]) {
                Ok(SyscallResult::Return(fd)) => fd,
                other => panic!("{other:?}"),
            }
        }

        fn fcntl(&mut self, fd: u64, cmd: u64, lock: Flock) -> Result<SyscallResult, SyscallError> {
            self.p.mm.write_user(self.scratch, &lock.bytes()).unwrap();
            self.p.syscall(nr::FCNTL, [fd, cmd, self.scratch, 0, 0, 0])
        }

        /// What `F_GETLK` (or `cmd`) answers for a `kind` lock of `start`,
        /// `len`.
        fn get(&mut self, fd: u64, cmd: u64, kind: i16, start: i64, len: i64) -> Flock {
            assert_eq!(self.fcntl(fd, cmd, lock(kind, start, len)), ret(0));
            let mut raw = [0u8; FLOCK_SIZE];
            self.p.mm.read_user(self.scratch, &mut raw).unwrap();
            Flock::parse(&raw)
        }
    }

    fn lock(kind: i16, start: i64, len: i64) -> Flock {
        Flock {
            kind,
            whence: SEEK_SET,
            start,
            len,
            pid: 0,
        }
    }

    /// Two processes of one kernel, 4242 and 4243, in a root holding the
    /// 100-byte file `/db`, each with it open read-write as descriptor 3.
    fn two() -> (Guest, Guest, TempDir) {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("db"), [0u8; 100]).unwrap();
        let kernel = Kernel::new();
        let guest = |pid| {
            let (p, scratch) = process_of(&kernel, Identity { pid, ..IDS }, dir.path());
            let mut g = Guest { p, scratch };
            assert_eq!(g.open("/db", RDWR), 3);
            g
        };
        (guest(4242), guest(4243), dir)
    }

    #[test]
    fn processes_conflict_and_report_each_others_locks() {
        let (mut a, mut b, _dir) = two();
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 10)), ret(0));
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_RDLCK, 9, 1)), err(Errno::EAGAIN));
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_RDLCK, 10, 0)), ret(0), "past it");
        let held = b.get(3, F_GETLK, F_RDLCK, 0, 0);
        assert_eq!(
            held,
            Flock {
                kind: F_WRLCK,
                whence: SEEK_SET,
                start: 0,
                len: 10,
                pid: 4242
            }
        );
        let free = a.get(3, F_GETLK, F_WRLCK, 0, 10);
        assert_eq!(free, lock(F_UNLCK, 0, 10), "its own");
        let read = a.get(3, F_GETLK, F_WRLCK, 10, 1);
        assert_eq!(
            (read.kind, read.start, read.len, read.pid),
            (F_RDLCK, 10, 0, 4243)
        );
        // Unlocked, and the reader may write.
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_UNLCK, 0, 0)), ret(0));
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)), ret(0));
        assert_eq!(
            a.fcntl(3, F_SETLK, lock(F_RDLCK, 50, 1)),
            err(Errno::EAGAIN)
        );
    }

    #[test]
    fn a_waiting_lock_is_taken_when_the_other_goes() {
        let (mut a, mut b, _dir) = two();
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 1)), ret(0));
        let Ok(SyscallResult::Block(block)) = b.fcntl(3, F_SETLKW, lock(F_WRLCK, 0, 1)) else {
            panic!("no wait");
        };
        assert_eq!(block.waiter().ended(), None);
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_RDLCK, 5, 1)), ret(0));
        assert_eq!(
            block.waiter().ended(),
            Some(WaitEnd::Woken),
            "any change looks again"
        );
        let again = b.p.finish_block(&block, WaitEnd::Woken);
        let SyscallResult::Block(block) = again else {
            panic!("{again:?}");
        };
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_UNLCK, 0, 1)), ret(0));
        assert_eq!(
            b.p.finish_block(&block, WaitEnd::Woken),
            SyscallResult::Return(0)
        );
        assert_eq!(
            a.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 1)),
            err(Errno::EAGAIN),
            "b's now"
        );
        let Ok(SyscallResult::Block(block)) = a.fcntl(3, F_SETLKW, lock(F_WRLCK, 0, 1)) else {
            panic!("no wait");
        };
        let interrupted = a.p.finish_block(&block, WaitEnd::Interrupted);
        assert_eq!(
            interrupted,
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
    }

    #[test]
    fn closing_any_descriptor_drops_the_processs_locks() {
        let (mut a, mut b, _dir) = two();
        let other = a.open("/db", RDWR);
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)), ret(0));
        assert_eq!(a.p.syscall(nr::CLOSE, [other, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)),
            ret(0),
            "dropped by the close"
        );
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_UNLCK, 0, 0)), ret(0));

        // Replaced by dup3.
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)), ret(0));
        let elsewhere = a.open("/", RDONLY | 0o200_000);
        assert_eq!(a.p.syscall(nr::DUP3, [elsewhere, 3, 0, 0, 0, 0]), ret(3));
        assert_eq!(
            b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)),
            ret(0),
            "dropped by dup3"
        );
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_UNLCK, 0, 0)), ret(0));

        // And all of them at exit.
        let db = a.open("/db", RDWR);
        assert_eq!(a.fcntl(db, F_SETLK, lock(F_RDLCK, 0, 0)), ret(0));
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)), err(Errno::EAGAIN));
        a.p.close_files();
        assert_eq!(
            b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)),
            ret(0),
            "dropped at exit"
        );
    }

    #[test]
    fn open_file_description_locks_belong_to_the_open() {
        let (mut a, mut b, _dir) = two();
        let second = a.open("/db", RDWR);
        assert_eq!(a.fcntl(3, F_OFD_SETLK, lock(F_WRLCK, 0, 10)), ret(0));
        assert_eq!(
            a.fcntl(second, F_OFD_SETLK, lock(F_WRLCK, 5, 1)),
            err(Errno::EAGAIN),
            "another open"
        );
        assert_eq!(
            a.fcntl(second, F_SETLK, lock(F_WRLCK, 5, 1)),
            err(Errno::EAGAIN),
            "the process"
        );
        let held = b.get(3, F_GETLK, F_RDLCK, 0, 0);
        assert_eq!((held.kind, held.len, held.pid), (F_WRLCK, 10, -1));
        let held = b.get(3, F_OFD_GETLK, F_RDLCK, 0, 0);
        assert_eq!(held.pid, -1);
        let with_pid = Flock {
            pid: 1,
            ..lock(F_WRLCK, 0, 0)
        };
        assert_eq!(a.fcntl(3, F_OFD_SETLK, with_pid), err(Errno::EINVAL));
        // A dup shares the open, and its lock; the open's last close drops it.
        let dup = a.p.syscall(nr::DUP, [3, 0, 0, 0, 0, 0]).unwrap();
        let SyscallResult::Return(dup) = dup else {
            panic!()
        };
        assert_eq!(a.fcntl(dup, F_OFD_SETLK, lock(F_WRLCK, 0, 1)), ret(0));
        assert_eq!(a.p.syscall(nr::CLOSE, [3, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            b.fcntl(3, F_SETLK, lock(F_RDLCK, 0, 1)),
            err(Errno::EAGAIN),
            "the dup keeps it"
        );
        assert_eq!(a.p.syscall(nr::CLOSE, [dup, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(b.fcntl(3, F_SETLK, lock(F_WRLCK, 0, 0)), ret(0));
    }

    #[test]
    fn ranges_start_where_whence_says() {
        let (mut a, mut b, _dir) = two();
        let end = Flock {
            whence: SEEK_END,
            ..lock(F_WRLCK, -10, 0)
        };
        assert_eq!(a.fcntl(3, F_SETLK, end), ret(0));
        let held = b.get(3, F_GETLK, F_RDLCK, 0, 0);
        assert_eq!((held.start, held.len), (90, 0));
        assert_eq!(a.fcntl(3, F_SETLK, lock(F_UNLCK, 0, 0)), ret(0));
        assert_eq!(a.p.syscall(nr::LSEEK, [3, 50, 0, 0, 0, 0]), ret(50));
        let here = Flock {
            whence: SEEK_CUR,
            ..lock(F_WRLCK, 0, 2)
        };
        assert_eq!(a.fcntl(3, F_SETLK, here), ret(0));
        let held = b.get(3, F_GETLK, F_RDLCK, 0, 0);
        assert_eq!((held.start, held.len), (50, 2));
        let before = Flock {
            whence: SEEK_CUR,
            ..lock(F_WRLCK, 0, -60)
        };
        assert_eq!(a.fcntl(3, F_SETLK, before), err(Errno::EINVAL));
    }

    #[test]
    fn bad_requests_are_refused() {
        let (mut a, _b, _dir) = two();
        assert_eq!(a.fcntl(3, F_SETLK, lock(5, 0, 0)), err(Errno::EINVAL));
        assert_eq!(a.fcntl(3, F_GETLK, lock(F_UNLCK, 0, 0)), err(Errno::EINVAL));
        assert_eq!(
            a.fcntl(
                3,
                F_SETLK,
                Flock {
                    whence: 3,
                    ..lock(F_WRLCK, 0, 0)
                }
            ),
            err(Errno::EINVAL)
        );
        assert_eq!(
            a.fcntl(3, F_SETLK, lock(F_WRLCK, -1, 0)),
            err(Errno::EINVAL)
        );
        let read_only = a.open("/db", RDONLY);
        assert_eq!(
            a.fcntl(read_only, F_SETLK, lock(F_WRLCK, 0, 0)),
            err(Errno::EBADF)
        );
        assert_eq!(a.fcntl(read_only, F_SETLK, lock(F_RDLCK, 0, 0)), ret(0));
        let write_only = a.open("/db", WRONLY);
        assert_eq!(
            a.fcntl(write_only, F_SETLK, lock(F_RDLCK, 0, 0)),
            err(Errno::EBADF)
        );
        assert_eq!(
            a.fcntl(write_only, F_SETLK, lock(F_UNLCK, 0, 0)),
            ret(0),
            "unlocks need neither"
        );
        let path = a.open("/db", 0o10_000_000);
        assert_eq!(
            a.fcntl(path, F_SETLK, lock(F_UNLCK, 0, 0)),
            err(Errno::EBADF)
        );
        assert_eq!(a.fcntl(99, F_SETLK, lock(F_WRLCK, 0, 0)), err(Errno::EBADF));
        assert_eq!(
            a.p.syscall(nr::FCNTL, [3, F_SETLK, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn objects_that_are_not_host_files_always_lock() {
        let (mut a, _b, _dir) = two();
        let fds = a.scratch + 128;
        assert_eq!(a.p.syscall(nr::PIPE2, [fds, 0, 0, 0, 0, 0]), ret(0));
        let mut raw = [0u8; 4];
        a.p.mm.read_user(fds + 4, &mut raw).unwrap();
        let write_end = u64::from(u32::from_le_bytes(raw));
        assert_eq!(a.fcntl(write_end, F_SETLK, lock(F_WRLCK, 0, 0)), ret(0));
        let free = a.get(write_end, F_GETLK, F_WRLCK, 3, 4);
        assert_eq!(free, lock(F_UNLCK, 3, 4));
    }
}
