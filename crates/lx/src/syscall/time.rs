//! Clocks, deadlines and sleeping: `nanosleep` and `clock_nanosleep`, and
//! the deadlines futex waits and `rt_sigtimedwait` share with them.
//!
//! Every Linux clock reads a host clock ([`host_clock`]), and deadlines on a
//! clock are measured on that same host clock, so a program that reads
//! `CLOCK_MONOTONIC` and sleeps until a time on it wakes when that clock
//! says. A sleep is a [`Block`] with nothing to wake it: it ends at its
//! deadline, or early (`EINTR`) when a signal handler is due to run.

use std::time::{Duration, Instant};

use super::thread::Block;
use super::{SysError, SyscallResult};
use crate::errno::Errno;
use crate::process::Process;
use crate::wait::{WaitEnd, Waiter};

const NSEC_PER_SEC: u64 = 1_000_000_000;
/// `clock_nanosleep` flag: the time is absolute, not relative.
const TIMER_ABSTIME: u64 = 1;

/// The host clock that implements a Linux clock ID.
///
/// Linux's `CLOCK_MONOTONIC` and `CLOCK_MONOTONIC_RAW` stop during suspend, as
/// macOS's `CLOCK_UPTIME_RAW` does; `CLOCK_BOOTTIME` keeps counting, as
/// macOS's `CLOCK_MONOTONIC` does. The coarse clocks use the precise ones.
pub(super) fn host_clock(linux: u64) -> Option<libc::clockid_t> {
    Some(match linux {
        0 | 5 => libc::CLOCK_REALTIME,       // REALTIME, REALTIME_COARSE
        1 | 4 | 6 => libc::CLOCK_UPTIME_RAW, // MONOTONIC, MONOTONIC_RAW, MONOTONIC_COARSE
        2 => libc::CLOCK_PROCESS_CPUTIME_ID, // PROCESS_CPUTIME_ID
        3 => libc::CLOCK_THREAD_CPUTIME_ID,  // THREAD_CPUTIME_ID
        7 => libc::CLOCK_MONOTONIC,          // BOOTTIME
        _ => return None,
    })
}

/// The time on a host clock.
pub(super) fn now(clock: libc::clockid_t) -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer, and `host_clock` only names
    // clocks macOS has.
    let status = unsafe { libc::clock_gettime(clock, &mut ts) };
    debug_assert_eq!(status, 0, "clock {clock} exists");
    Duration::new(
        u64::try_from(ts.tv_sec).unwrap_or(0),
        u32::try_from(ts.tv_nsec).unwrap_or(0),
    )
}

/// When a wait ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Deadline {
    /// After this long.
    After(Duration),
    /// When this host clock reads `time`.
    At {
        clock: libc::clockid_t,
        time: Duration,
    },
}

impl Deadline {
    /// The deadline as an instant on the host's monotonic clock, or `None`
    /// if it is too far away to represent and so never comes.
    pub(super) fn instant(self) -> Option<Instant> {
        Instant::now().checked_add(self.remaining())
    }

    /// How long from now until the deadline.
    fn remaining(self) -> Duration {
        match self {
            Self::After(duration) => duration,
            Self::At { clock, time } => time.saturating_sub(now(clock)),
        }
    }
}

impl Process {
    /// Reads a `struct timespec`, which must be valid and not negative.
    pub(super) fn read_timespec(&mut self, addr: u64) -> Result<Duration, Errno> {
        let mut ts = [0u8; 16];
        self.mm.read_user(addr, &mut ts)?;
        let sec = i64::from_le_bytes(ts[..8].try_into().expect("8 bytes"));
        let nsec = i64::from_le_bytes(ts[8..].try_into().expect("8 bytes"));
        let sec = u64::try_from(sec).map_err(|_| Errno::EINVAL)?;
        let nsec = u64::try_from(nsec)
            .ok()
            .filter(|&n| n < NSEC_PER_SEC)
            .ok_or(Errno::EINVAL)?;
        Ok(Duration::from_secs(sec) + Duration::from_nanos(nsec))
    }

    fn write_timespec(&mut self, addr: u64, duration: Duration) -> Result<(), Errno> {
        let sec = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&sec.to_le_bytes());
        ts[8..].copy_from_slice(&i64::from(duration.subsec_nanos()).to_le_bytes());
        self.mm.write_user(addr, &ts)
    }

    /// `nanosleep(req, rem)`: sleeps on `CLOCK_MONOTONIC` for `req`.
    pub(super) fn sys_nanosleep(&mut self, req: u64, rem: u64) -> Result<SyscallResult, SysError> {
        let duration = self.read_timespec(req)?;
        self.sleep(Deadline::After(duration), rem)
    }

    /// `clock_nanosleep(clock, flags, req, rem)`.
    pub(super) fn sys_clock_nanosleep(
        &mut self,
        clock: u64,
        flags: u64,
        req: u64,
        rem: u64,
    ) -> Result<SyscallResult, SysError> {
        let host = match clock {
            // Linux has no sleeping on the raw or coarse clocks.
            4..=6 => return Err(Errno::EOPNOTSUPP.into()),
            // A thread cannot sleep until its own CPU time advances.
            3 => return Err(Errno::EINVAL.into()),
            2 => return Err(SysError::Unsupported("sleeping on CPU time".into())),
            _ => host_clock(clock).ok_or(Errno::EINVAL)?,
        };
        let time = self.read_timespec(req)?;
        if flags & TIMER_ABSTIME != 0 {
            // Nothing is left to report for an absolute sleep.
            self.sleep(Deadline::At { clock: host, time }, 0)
        } else {
            self.sleep(Deadline::After(time), rem)
        }
    }

    /// Sleeps until `deadline`. If a signal handler cuts it short, the call
    /// fails with `EINTR` and, unless `rem` is null, stores the time left
    /// there.
    fn sleep(&mut self, deadline: Deadline, rem: u64) -> Result<SyscallResult, SysError> {
        let remaining = deadline.remaining();
        if remaining.is_zero() {
            return Ok(SyscallResult::Return(0));
        }
        if self.has_deliverable_signal() {
            return Ok(self.sleep_interrupted(rem, remaining));
        }
        let waiter = std::sync::Arc::new(Waiter::new());
        self.block_on(&waiter);
        Ok(SyscallResult::Block(Block::for_sleep(
            waiter,
            deadline.instant(),
            rem,
            remaining,
        )))
    }

    /// Ends a sleep that blocked: `remaining` is what was left when it
    /// started, for a deadline too far away to have an instant.
    pub(super) fn finish_sleep(
        &mut self,
        rem: u64,
        until: Option<Instant>,
        remaining: Duration,
        end: WaitEnd,
    ) -> SyscallResult {
        match end {
            // Nothing wakes a sleep, so it ran its course.
            WaitEnd::TimedOut | WaitEnd::Woken => SyscallResult::Return(0),
            WaitEnd::Interrupted => {
                let left =
                    until.map_or(remaining, |at| at.saturating_duration_since(Instant::now()));
                self.sleep_interrupted(rem, left)
            }
        }
    }

    fn sleep_interrupted(&mut self, rem: u64, left: Duration) -> SyscallResult {
        if rem != 0 && self.write_timespec(rem, left).is_err() {
            return SyscallResult::Return(Errno::EFAULT.as_syscall_return());
        }
        SyscallResult::Return(Errno::EINTR.as_syscall_return())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, ret, run_blocking};

    fn write_ts(p: &mut Process, at: u64, sec: i64, nsec: i64) {
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&sec.to_le_bytes());
        ts[8..].copy_from_slice(&nsec.to_le_bytes());
        p.mm.write_user(at, &ts).unwrap();
    }

    fn read_ts(p: &mut Process, at: u64) -> Duration {
        p.read_timespec(at).unwrap()
    }

    #[test]
    fn relative_sleeps_last_as_long_as_asked() {
        let (mut p, scratch) = process();
        write_ts(&mut p, scratch, 0, 20_000_000);
        let start = Instant::now();
        assert_eq!(
            run_blocking(&mut p, nr::NANOSLEEP, [scratch, 0, 0, 0, 0, 0]),
            ret(0)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        let start = Instant::now();
        assert_eq!(
            run_blocking(&mut p, nr::CLOCK_NANOSLEEP, [1, 0, scratch, 0, 0, 0]),
            ret(0)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        // A zero sleep returns at once.
        write_ts(&mut p, scratch, 0, 0);
        assert_eq!(p.syscall(nr::NANOSLEEP, [scratch, 0, 0, 0, 0, 0]), ret(0));
    }

    #[test]
    fn absolute_sleeps_end_at_a_time_on_their_clock() {
        let (mut p, scratch) = process();
        let abs = TIMER_ABSTIME;
        // In the past: at once.
        write_ts(&mut p, scratch, 1, 0);
        assert_eq!(
            p.syscall(nr::CLOCK_NANOSLEEP, [1, abs, scratch, 0, 0, 0]),
            ret(0)
        );
        // 20 ms ahead on CLOCK_REALTIME and CLOCK_BOOTTIME.
        for (linux, host) in [(0, libc::CLOCK_REALTIME), (7, libc::CLOCK_MONOTONIC)] {
            let at = now(host) + Duration::from_millis(20);
            write_ts(
                &mut p,
                scratch,
                at.as_secs().cast_signed(),
                at.subsec_nanos().into(),
            );
            let start = Instant::now();
            assert_eq!(
                run_blocking(&mut p, nr::CLOCK_NANOSLEEP, [linux, abs, scratch, 0, 0, 0]),
                ret(0)
            );
            assert!(
                start.elapsed() >= Duration::from_millis(10),
                "clock {linux}"
            );
            assert!(now(host) >= at, "clock {linux}");
        }
    }

    #[test]
    fn arguments_are_checked() {
        let (mut p, scratch) = process();
        write_ts(&mut p, scratch, 0, 1_000);
        for (clock, errno) in [
            (3, Errno::EINVAL),
            (4, Errno::EOPNOTSUPP),
            (99, Errno::EINVAL),
        ] {
            assert_eq!(
                p.syscall(nr::CLOCK_NANOSLEEP, [clock, 0, scratch, 0, 0, 0]),
                err(errno),
                "clock {clock}"
            );
        }
        assert_eq!(
            p.syscall(nr::CLOCK_NANOSLEEP, [2, 0, scratch, 0, 0, 0]),
            Err(SyscallError::Unsupported("sleeping on CPU time".into()))
        );
        for (sec, nsec) in [(0, 1_000_000_000), (0, -1), (-1, 0)] {
            write_ts(&mut p, scratch, sec, nsec);
            assert_eq!(
                p.syscall(nr::NANOSLEEP, [scratch, 0, 0, 0, 0, 0]),
                err(Errno::EINVAL)
            );
        }
        assert_eq!(
            p.syscall(nr::NANOSLEEP, [8, 0, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn signals_cut_sleeps_short_and_report_the_rest() {
        let (mut p, scratch) = process();
        let (req, rem) = (scratch, scratch + 16);
        write_ts(&mut p, req, 10, 0);
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::NANOSLEEP, [req, rem, 0, 0, 0, 0])
        else {
            panic!("expected to sleep");
        };
        p.interrupt_all();
        let end = block.waiter().wait(block.deadline());
        assert_eq!(p.finish_block(&block, end), err(Errno::EINTR).unwrap());
        let left = read_ts(&mut p, rem);
        assert!(
            left > Duration::from_secs(9) && left <= Duration::from_secs(10),
            "{left:?}"
        );

        // Absolute sleeps leave `rem` alone.
        write_ts(&mut p, rem, 0, 0);
        let at = now(libc::CLOCK_UPTIME_RAW) + Duration::from_secs(10);
        write_ts(
            &mut p,
            req,
            at.as_secs().cast_signed(),
            at.subsec_nanos().into(),
        );
        let Ok(SyscallResult::Block(block)) =
            p.syscall(nr::CLOCK_NANOSLEEP, [1, TIMER_ABSTIME, req, rem, 0, 0])
        else {
            panic!("expected to sleep");
        };
        p.interrupt_all();
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            err(Errno::EINTR).unwrap()
        );
        assert_eq!(read_ts(&mut p, rem), Duration::ZERO);
    }

    #[test]
    fn a_handler_already_due_stops_a_sleep_before_it_starts() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        let act = crate::syscall::SigAction {
            handler: 0x40_1000,
            flags: 0,
            restorer: 0,
            mask: 0,
        };
        p.mm.write_user(scratch, &act.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [10, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::KILL, [pid, 10, 0, 0, 0, 0]), ret(0));
        let (req, rem) = (scratch + 64, scratch + 80);
        write_ts(&mut p, req, 10, 0);
        assert_eq!(
            p.syscall(nr::NANOSLEEP, [req, rem, 0, 0, 0, 0]),
            err(Errno::EINTR)
        );
        assert_eq!(read_ts(&mut p, rem), Duration::from_secs(10));
        // Futex waits too.
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch + 96, 0x80, 0, 0, 0, 0]),
            err(Errno::EINTR)
        );
    }
}
