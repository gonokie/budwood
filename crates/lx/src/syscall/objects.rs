//! Calls that make and use the runtime's own file objects: `pipe2`,
//! `eventfd2` and the timerfd calls. (Epoll instances are with the other
//! waits, in `poll`.)

use std::sync::Arc;

use super::SysResult;
use crate::clock::host_clock;
use crate::creds::cap;
use crate::errno::Errno;
use crate::fs::{Description, EventFd, Object, OpenFlags, TimerFd, TimerSetting, fd_arg, pipe};
use crate::process::Process;

/// `EFD_SEMAPHORE`.
const EFD_SEMAPHORE: u64 = 1;
/// `timerfd_settime` flags.
const TFD_TIMER_ABSTIME: u64 = 1;
const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
/// The Linux clocks a timerfd may use.
const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;

/// Splits `flags` into close-on-exec and the status flags the description
/// keeps, after checking that it holds nothing but `allowed`.
pub(super) fn creation_flags(flags: u64, allowed: u64) -> Result<(bool, u32), Errno> {
    if flags & !allowed != 0 {
        return Err(Errno::EINVAL);
    }
    let flags = u32::try_from(flags).expect("checked against 32-bit flags");
    Ok((flags & OpenFlags::CLOEXEC != 0, flags))
}

impl Process {
    /// `pipe2(pipefd, flags)`.
    pub(super) fn sys_pipe2(&mut self, pipefd: u64, flags: u64) -> SysResult {
        if flags & u64::from(OpenFlags::DIRECT) != 0 {
            return Err(super::SysError::Unsupported("packet-mode pipes".into()));
        }
        let allowed = OpenFlags::CLOEXEC | OpenFlags::NONBLOCK;
        let (cloexec, status) = creation_flags(flags, allowed.into())?;
        let (read, write) = pipe();
        let read = self
            .fds
            .insert(Arc::new(Description::pipe(read, status)), cloexec)?;
        let write = match self
            .fds
            .insert(Arc::new(Description::pipe(write, status)), cloexec)
        {
            Ok(fd) => fd,
            Err(errno) => {
                self.fds.close(read).expect("just opened");
                return Err(errno.into());
            }
        };
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&u32::try_from(read).expect("below MAX_FDS").to_le_bytes());
        out[4..].copy_from_slice(&u32::try_from(write).expect("below MAX_FDS").to_le_bytes());
        if let Err(errno) = self.mm.write_user(pipefd, &out) {
            // As Linux does, the descriptors are not left open.
            self.fds.close(read).expect("just opened");
            self.fds.close(write).expect("just opened");
            return Err(errno.into());
        }
        Ok(0)
    }

    /// `eventfd2(initval, flags)`.
    pub(super) fn sys_eventfd2(&mut self, initial: u64, flags: u64) -> SysResult {
        let allowed = u64::from(OpenFlags::CLOEXEC | OpenFlags::NONBLOCK) | EFD_SEMAPHORE;
        let (cloexec, status) = creation_flags(flags, allowed)?;
        // The initial value is a C `unsigned int`.
        let initial = (initial & 0xffff_ffff) as u32;
        let eventfd = EventFd::new(initial, flags & EFD_SEMAPHORE != 0);
        let fd = self
            .fds
            .insert(Arc::new(Description::eventfd(eventfd, status)), cloexec)?;
        Ok(fd as u64)
    }

    /// The host clock of a timer on Linux's `clock`.
    pub(super) fn timer_clock(&self, clock: u64) -> Result<libc::clockid_t, Errno> {
        Ok(match clock & 0xffff_ffff {
            linux @ (CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME) => {
                host_clock(linux).expect("a clock budwood has")
            }
            // Alarm timers wake a sleeping device. Nothing here wakes a Mac:
            // one due while it sleeps expires once it is awake.
            alarm @ (CLOCK_REALTIME_ALARM | CLOCK_BOOTTIME_ALARM) => {
                if !self.credentials().capable(cap::WAKE_ALARM) {
                    return Err(Errno::EPERM);
                }
                let same = if alarm == CLOCK_REALTIME_ALARM {
                    CLOCK_REALTIME
                } else {
                    CLOCK_BOOTTIME
                };
                host_clock(same).expect("a clock budwood has")
            }
            _ => return Err(Errno::EINVAL),
        })
    }

    /// `timerfd_create(clockid, flags)`.
    pub(super) fn sys_timerfd_create(&mut self, clock: u64, flags: u64) -> SysResult {
        let clock = self.timer_clock(clock)?;
        let allowed = OpenFlags::CLOEXEC | OpenFlags::NONBLOCK;
        let (cloexec, status) = creation_flags(flags, allowed.into())?;
        let timer = Description::timer(TimerFd::new(clock), status);
        Ok(self.fds.insert(Arc::new(timer), cloexec)? as u64)
    }

    /// The timerfd behind `fd`.
    fn timer(&self, fd: u64) -> Result<Arc<Description>, Errno> {
        let file = Arc::clone(self.fds.get(fd_arg(fd)?)?);
        match file.object_ref() {
            Some(Object::Timer(_)) => Ok(file),
            _ => Err(Errno::EINVAL),
        }
    }

    /// `timerfd_settime(fd, flags, new, old)`.
    pub(super) fn sys_timerfd_settime(
        &mut self,
        fd: u64,
        flags: u64,
        new: u64,
        old: u64,
    ) -> SysResult {
        let interval = self.read_timespec(new)?;
        let value = self.read_timespec(new + 16)?;
        // The clock is never set here, so cancelling when it is never
        // happens.
        if flags & !(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let file = self.timer(fd)?;
        let Some(Object::Timer(timer)) = file.object_ref() else {
            unreachable!("checked by Process::timer");
        };
        let previous = timer.set(value, interval, flags & TFD_TIMER_ABSTIME != 0);
        if old != 0 {
            self.write_itimerspec(old, previous)?;
        }
        Ok(0)
    }

    /// `timerfd_gettime(fd, curr)`.
    pub(super) fn sys_timerfd_gettime(&mut self, fd: u64, current: u64) -> SysResult {
        let file = self.timer(fd)?;
        let Some(Object::Timer(timer)) = file.object_ref() else {
            unreachable!("checked by Process::timer");
        };
        self.write_itimerspec(current, timer.get())?;
        Ok(0)
    }

    /// Writes a `struct itimerspec`: the interval, then the value.
    pub(super) fn write_itimerspec(
        &mut self,
        addr: u64,
        setting: TimerSetting,
    ) -> Result<(), Errno> {
        self.write_timespec(addr, setting.interval)?;
        self.write_timespec(addr + 16, setting.value)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::errno::Errno;
    use crate::fs::OpenFlags;
    use crate::layout::to_usize;
    use crate::process::Process;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    const NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
    const CLOEXEC: u64 = OpenFlags::CLOEXEC as u64;
    const F_GETFD: u64 = 1;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const AT_FDCWD: u64 = (-100i64).cast_unsigned();

    fn pipe(p: &mut Process, scratch: u64, flags: u64) -> (u64, u64) {
        assert_eq!(p.syscall(nr::PIPE2, [scratch, flags, 0, 0, 0, 0]), ret(0));
        let mut fds = [0u8; 8];
        p.mm.read_user(scratch, &mut fds).unwrap();
        let read = u32::from_le_bytes(fds[..4].try_into().unwrap());
        let write = u32::from_le_bytes(fds[4..].try_into().unwrap());
        (read.into(), write.into())
    }

    fn write(
        p: &mut Process,
        fd: u64,
        buf: u64,
        data: &[u8],
    ) -> Result<SyscallResult, SyscallError> {
        p.mm.write_user(buf, data).unwrap();
        p.syscall(nr::WRITE, [fd, buf, data.len() as u64, 0, 0, 0])
    }

    #[test]
    fn an_exiting_process_closes_every_descriptor() {
        let (mut p, scratch) = process();
        let (read, _write) = pipe(&mut p, scratch, NONBLOCK);
        let reader = Arc::clone(p.fds.get(to_usize(read)).unwrap());
        assert_eq!(reader.read(&mut [0; 1]), Err(Errno::EAGAIN), "a writer");
        p.close_files();
        assert_eq!(reader.read(&mut [0; 1]), Ok(0), "end of file");
        assert_eq!(p.fds.get(to_usize(read)).map(|_| ()), Err(Errno::EBADF));
    }

    #[test]
    fn pipes_carry_bytes_between_their_ends() {
        let (mut p, scratch) = process();
        let (r, w) = pipe(&mut p, scratch, 0);
        assert_eq!((r, w), (3, 4), "the lowest free descriptors");
        assert_eq!(write(&mut p, w, scratch + 64, b"ping"), ret(4));
        assert_eq!(p.syscall(nr::READ, [r, scratch + 128, 16, 0, 0, 0]), ret(4));
        let mut got = [0u8; 4];
        p.mm.read_user(scratch + 128, &mut got).unwrap();
        assert_eq!(&got, b"ping");
        // Each end only goes one way.
        assert_eq!(
            p.syscall(nr::READ, [w, scratch, 1, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(write(&mut p, r, scratch, b"x"), err(Errno::EBADF));
        assert_eq!(p.syscall(nr::LSEEK, [r, 0, 0, 0, 0, 0]), err(Errno::ESPIPE));
        assert_eq!(
            p.syscall(nr::PREAD64, [r, scratch, 1, 0, 0, 0]),
            err(Errno::ESPIPE)
        );
        assert_eq!(p.syscall(nr::FCNTL, [r, F_GETFL, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::FCNTL, [w, F_GETFL, 0, 0, 0, 0]), ret(1));
    }

    #[test]
    fn pipe2_checks_flags_and_its_buffer() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::PIPE2, [scratch, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PIPE2, [0x10, 0, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // The failed call left no descriptors behind.
        let (r, w) = pipe(&mut p, scratch, CLOEXEC | NONBLOCK);
        assert_eq!((r, w), (3, 4));
        assert_eq!(p.syscall(nr::FCNTL, [r, F_GETFD, 0, 0, 0, 0]), ret(1));
        assert_eq!(
            p.syscall(nr::FCNTL, [w, F_GETFL, 0, 0, 0, 0]),
            ret(1 | NONBLOCK)
        );
    }

    #[test]
    fn empty_and_closed_pipes() {
        let (mut p, scratch) = process();
        let (r, w) = pipe(&mut p, scratch, NONBLOCK);
        assert_eq!(
            p.syscall(nr::READ, [r, scratch, 1, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert_eq!(p.syscall(nr::CLOSE, [w, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::READ, [r, scratch, 1, 0, 0, 0]),
            ret(0),
            "end of file"
        );
        // Writing with no reader raises SIGPIPE, which kills by default.
        let (r, w) = pipe(&mut p, scratch, 0);
        assert_eq!(p.syscall(nr::CLOSE, [r, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            write(&mut p, w, scratch, b"x"),
            Ok(SyscallResult::Killed(crate::signal::Signal::SIGPIPE))
        );
    }

    #[test]
    fn a_broken_pipe_fails_with_epipe_when_sigpipe_is_ignored() {
        let (mut p, scratch) = process();
        // rt_sigaction(SIGPIPE, {SIG_IGN}).
        p.mm.write_user(scratch, &[1, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        p.mm.write_user(scratch + 8, &[0; 24]).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [13, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        let (r, w) = pipe(&mut p, scratch + 64, 0);
        assert_eq!(p.syscall(nr::CLOSE, [r, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(write(&mut p, w, scratch, b"x"), err(Errno::EPIPE));
    }

    #[test]
    fn blocking_reads_wait_for_a_writer() {
        let (mut p, scratch) = process();
        let (r, w) = pipe(&mut p, scratch, 0);
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::READ, [r, scratch, 8, 0, 0, 0]) else {
            panic!("an empty pipe blocks");
        };
        // Another thread writes: the read wakes and gets the bytes.
        assert_eq!(write(&mut p, w, scratch + 64, b"hi"), ret(2));
        assert_eq!(block.waiter().ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Woken),
            SyscallResult::Return(2)
        );
        // A signal cuts a blocked read short.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::READ, [r, scratch, 8, 0, 0, 0]) else {
            panic!("blocks again");
        };
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
    }

    #[test]
    fn large_blocking_writes_wait_for_room_and_keep_their_progress() {
        let (mut p, scratch) = process();
        let (r, w) = pipe(&mut p, scratch, 0);
        let buf =
            p.mm.map_anonymous(
                crate::mm::Placement::Hint(0),
                128 * 1024,
                crate::vma::Prot::RW,
                crate::vma::VmaKind::Anonymous,
            )
            .unwrap();
        let len = 80 * 1024u64;
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::WRITE, [w, buf, len, 0, 0, 0]) else {
            panic!("80 KiB does not fit");
        };
        // Drain 32 KiB: the writer wakes and finishes.
        assert_eq!(
            p.syscall(nr::READ, [r, buf, 32 * 1024, 0, 0, 0]),
            ret(32 * 1024)
        );
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Woken),
            SyscallResult::Return(len)
        );
        // Interrupted after a partial write, a write reports what it wrote.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::WRITE, [w, buf, len, 0, 0, 0]) else {
            panic!("full again");
        };
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Interrupted),
            SyscallResult::Return(16 * 1024),
            "the room left after the first write"
        );
        // A fault part way ends a write at once with what it wrote.
        assert_eq!(
            p.syscall(nr::READ, [r, buf, 64 * 1024, 0, 0, 0]),
            ret(64 * 1024)
        );
        let edge = scratch + 16 * 4096 - 8 * 1024;
        assert_eq!(p.syscall(nr::WRITE, [w, edge, len, 0, 0, 0]), ret(8 * 1024));
    }

    #[test]
    fn a_short_buffer_leaves_the_rest_in_the_pipe() {
        let (mut p, scratch) = process();
        let (r, w) = pipe(&mut p, scratch, 0);
        assert_eq!(write(&mut p, w, scratch, b"0123456789"), ret(10));
        // Two writable bytes before the end of the scratch mapping.
        let tail = scratch + 16 * 4096 - 2;
        assert_eq!(p.syscall(nr::READ, [r, tail, 10, 0, 0, 0]), ret(2));
        assert_eq!(p.syscall(nr::READ, [r, scratch, 10, 0, 0, 0]), ret(8));
        let mut got = [0u8; 8];
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(&got, b"23456789");
        // A small write with a bad second buffer writes the first, like
        // Linux, rather than nothing.
        let mut iov = Vec::new();
        for (base, len) in [(scratch, 3u64), (0x10, 3)] {
            iov.extend_from_slice(&base.to_le_bytes());
            iov.extend_from_slice(&len.to_le_bytes());
        }
        p.mm.write_user(scratch + 64, &iov).unwrap();
        assert_eq!(p.syscall(nr::WRITEV, [w, scratch + 64, 2, 0, 0, 0]), ret(3));
    }

    #[test]
    fn small_writes_are_atomic() {
        let (mut p, scratch) = process();
        let (_r, w) = pipe(&mut p, scratch, NONBLOCK);
        let fill = 64 * 1024 - 100;
        assert_eq!(p.syscall(nr::WRITE, [w, scratch, fill, 0, 0, 0]), ret(fill));
        // 200 bytes do not fit in the 100 left: nothing is written.
        assert_eq!(
            p.syscall(nr::WRITE, [w, scratch, 200, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        // A non-blocking large write takes what fits.
        assert_eq!(p.syscall(nr::WRITE, [w, scratch, 8192, 0, 0, 0]), ret(100));
    }

    #[test]
    fn eventfds_count_and_wake() {
        let (mut p, scratch) = process();
        let fd = p.syscall(nr::EVENTFD2, [3, 0, 0, 0, 0, 0]);
        assert_eq!(fd, ret(3));
        assert_eq!(write(&mut p, 3, scratch, &4u64.to_le_bytes()), ret(8));
        assert_eq!(p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]), ret(8));
        let mut got = [0u8; 8];
        p.mm.read_user(scratch, &mut got).unwrap();
        assert_eq!(u64::from_le_bytes(got), 7);
        // Now zero: a blocking read waits for a write.
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]) else {
            panic!("an empty eventfd blocks");
        };
        assert_eq!(write(&mut p, 3, scratch + 64, &1u64.to_le_bytes()), ret(8));
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Woken),
            SyscallResult::Return(8)
        );
        assert_eq!(
            p.syscall(nr::READ, [3, scratch, 4, 0, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn eventfd2_flags() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::EVENTFD2, [0, 2, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let semaphore = 1;
        assert_eq!(
            p.syscall(
                nr::EVENTFD2,
                [2, semaphore | NONBLOCK | CLOEXEC, 0, 0, 0, 0]
            ),
            ret(3)
        );
        assert_eq!(p.syscall(nr::FCNTL, [3, F_GETFD, 0, 0, 0, 0]), ret(1));
        assert_eq!(
            p.syscall(nr::FCNTL, [3, F_GETFL, 0, 0, 0, 0]),
            ret(2 | NONBLOCK)
        );
        for _ in 0..2 {
            assert_eq!(p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]), ret(8));
        }
        assert_eq!(
            p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        // Clearing O_NONBLOCK makes reads wait.
        assert_eq!(p.syscall(nr::FCNTL, [3, F_SETFL, 0, 0, 0, 0]), ret(0));
        assert!(matches!(
            p.syscall(nr::READ, [3, scratch, 8, 0, 0, 0]),
            Ok(SyscallResult::Block(_))
        ));
        p.unblock();
    }

    #[test]
    fn objects_have_linux_names_and_types() {
        let (mut p, scratch) = process();
        let (r, _w) = pipe(&mut p, scratch, 0);
        assert_eq!(p.syscall(nr::EVENTFD2, [0, 0, 0, 0, 0, 0]), ret(5));
        let link = |p: &mut Process, fd: u64| {
            p.mm.write_user(scratch, format!("/proc/self/fd/{fd}\0").as_bytes())
                .unwrap();
            let Ok(SyscallResult::Return(n)) =
                p.syscall(nr::READLINKAT, [AT_FDCWD, scratch, scratch + 64, 64, 0, 0])
            else {
                panic!("readlink");
            };
            let mut name = vec![0u8; usize::try_from(n).unwrap()];
            p.mm.read_user(scratch + 64, &mut name).unwrap();
            String::from_utf8(name).unwrap()
        };
        assert!(link(&mut p, r).starts_with("pipe:["), "{}", link(&mut p, r));
        assert_eq!(link(&mut p, 5), "anon_inode:[eventfd]");
        assert_eq!(p.syscall(nr::FSTAT, [r, scratch, 0, 0, 0, 0]), ret(0));
        let mut mode = [0u8; 4];
        p.mm.read_user(scratch + 16, &mut mode).unwrap();
        assert_eq!(u32::from_le_bytes(mode) & 0o170_000, 0o010_000, "S_IFIFO");
        let mut uid = [0u8; 4];
        p.mm.read_user(scratch + 24, &mut uid).unwrap();
        // SAFETY: getuid cannot fail.
        let host_uid = unsafe { libc::getuid() };
        assert_eq!(
            u32::from_le_bytes(uid),
            host_uid,
            "owned by the runtime's user"
        );
        // Neither can be mapped or used as a directory.
        assert_eq!(
            p.syscall(nr::MMAP, [0, 4096, 1, 2, r, 0]),
            err(Errno::ENODEV)
        );
        assert_eq!(
            p.syscall(nr::FCHDIR, [5, 0, 0, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
    }

    #[test]
    fn alarm_timers_are_for_those_who_may_wake_the_system() {
        use crate::clock::{host_clock, now};
        use crate::creds::{Credentials, cap};
        let (mut p, scratch) = process();
        let user = |caps: u64| Credentials::service(1000, 1000, &[], Some(caps));
        let others = !(1 << cap::WAKE_ALARM);
        p.set_credentials(user(others));
        for clock in [8, 9] {
            let refused = p.syscall(nr::TIMERFD_CREATE, [clock, 0, 0, 0, 0, 0]);
            assert_eq!(refused, err(Errno::EPERM));
        }
        p.set_credentials(user(1 << cap::WAKE_ALARM));
        // Each counts on the clock it is named for: one set for 100 seconds
        // from now on that clock has as long left.
        for (alarm, clock) in [(8, 0), (9, 7)] {
            let made = p.syscall(nr::TIMERFD_CREATE, [alarm, NONBLOCK, 0, 0, 0, 0]);
            let Ok(SyscallResult::Return(fd)) = made else {
                panic!("{made:?}");
            };
            let at = now(host_clock(clock).unwrap()).as_secs() + 100;
            let spec: Vec<u8> = [0, 0, at, 0]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect();
            p.mm.write_user(scratch, &spec).unwrap();
            // Absolute, and to be cancelled if the clock is set.
            let set = p.syscall(nr::TIMERFD_SETTIME, [fd, 3, scratch, 0, 0, 0]);
            assert_eq!(set, ret(0));
            assert_eq!(
                p.syscall(nr::TIMERFD_GETTIME, [fd, scratch, 0, 0, 0, 0]),
                ret(0)
            );
            let mut left = [0; 8];
            p.mm.read_user(scratch + 16, &mut left).unwrap();
            let left = u64::from_le_bytes(left);
            assert!((98..=100).contains(&left), "{alarm}: {left}");
        }
    }
}
