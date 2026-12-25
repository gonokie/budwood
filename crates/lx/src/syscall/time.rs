//! Sleeping: `nanosleep` and `clock_nanosleep`, on the clocks and deadlines
//! of [`crate::clock`], and reading and writing `struct timespec`.
//!
//! A sleep is a [`Block`] with nothing to wake it: it ends at its deadline,
//! or early when a signal is due. Cut short, an absolute sleep runs again
//! unless a handler ran (`ERESTARTNOHAND`); a relative one reports the time
//! left and goes on through `restart_syscall` (`ERESTART_RESTARTBLOCK`),
//! failing with `EINTR` if a handler ran.

use std::time::{Duration, Instant};

use super::thread::{Block, RestartBlock};
use super::{SysError, SysResult, SyscallResult};
use crate::clock::{Deadline, host_clock};
use crate::errno::Errno;
use crate::fs::TimerSetting;
use crate::process::Process;
use crate::wait::{WaitEnd, Waiter};

const NSEC_PER_SEC: u64 = 1_000_000_000;
const USEC_PER_SEC: u64 = 1_000_000;
/// `setitimer`'s timers: of time as it passes, and of the CPU time the
/// process takes without and with the kernel's part.
const ITIMER_REAL: u64 = 0;
const ITIMER_VIRTUAL: u64 = 1;
const ITIMER_PROF: u64 = 2;
/// `clock_nanosleep` flag: the time is absolute, not relative.
const TIMER_ABSTIME: u64 = 1;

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

    pub(super) fn write_timespec(&mut self, addr: u64, duration: Duration) -> Result<(), Errno> {
        let sec = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        let mut ts = [0u8; 16];
        ts[..8].copy_from_slice(&sec.to_le_bytes());
        ts[8..].copy_from_slice(&i64::from(duration.subsec_nanos()).to_le_bytes());
        self.mm.write_user(addr, &ts)
    }

    /// `setitimer(which, new, old)`.
    pub(super) fn sys_setitimer(&mut self, which: u64, new: u64, old: u64) -> SysResult {
        // Linux takes no setting at all for one that stops the timer.
        let setting = if new == 0 {
            TimerSetting::default()
        } else {
            TimerSetting {
                interval: self.read_timeval(new)?,
                value: self.read_timeval(new + 16)?,
            }
        };
        let previous = match which {
            ITIMER_REAL => self.kernel().alarms().set(self.ids().pid, setting),
            // Never started, they have nothing to stop.
            ITIMER_VIRTUAL | ITIMER_PROF if setting.value.is_zero() => TimerSetting::default(),
            ITIMER_VIRTUAL | ITIMER_PROF => {
                return Err(SysError::Unsupported(format!(
                    "setitimer on CPU time (timer {which})"
                )));
            }
            _ => return Err(Errno::EINVAL.into()),
        };
        if old != 0 {
            self.write_itimerval(old, previous)?;
        }
        Ok(0)
    }

    /// `getitimer(which, current)`.
    pub(super) fn sys_getitimer(&mut self, which: u64, current: u64) -> SysResult {
        let setting = match which {
            ITIMER_REAL => self.kernel().alarms().get(self.ids().pid),
            ITIMER_VIRTUAL | ITIMER_PROF => TimerSetting::default(),
            _ => return Err(Errno::EINVAL.into()),
        };
        self.write_itimerval(current, setting)?;
        Ok(0)
    }

    /// Reads a `struct timeval` that says how long.
    fn read_timeval(&mut self, addr: u64) -> Result<Duration, Errno> {
        let mut words = [0; 16];
        self.mm.read_user(addr, &mut words)?;
        let (sec, usec) = words.split_at(8);
        let [sec, usec] = [sec, usec].map(|w| u64::from_le_bytes(w.try_into().expect("8 bytes")));
        if sec.cast_signed() < 0 || usec >= USEC_PER_SEC {
            return Err(Errno::EINVAL);
        }
        Ok(Duration::from_secs(sec) + Duration::from_micros(usec))
    }

    /// Writes a `struct itimerval`: the interval, then the time left, which
    /// is never 0 for a timer that is running.
    fn write_itimerval(&mut self, addr: u64, setting: TimerSetting) -> Result<(), Errno> {
        let mut out = [0; 32];
        for (field, time) in out
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip([setting.interval, setting.value])
        {
            let shortest = Duration::from_micros(u64::from(!time.is_zero()));
            let time = time.max(shortest);
            field[..8].copy_from_slice(&time.as_secs().to_le_bytes());
            field[8..].copy_from_slice(&u64::from(time.subsec_micros()).to_le_bytes());
        }
        self.mm.write_user(addr, &out)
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

    /// Sleeps until `deadline`. Cut short by a signal, a relative sleep
    /// stores the time left at `rem` unless it is null.
    fn sleep(&mut self, deadline: Deadline, rem: u64) -> Result<SyscallResult, SysError> {
        let absolute = matches!(deadline, Deadline::At { .. });
        Ok(self.sleep_until(deadline.instant(), deadline.remaining(), rem, absolute))
    }

    /// Sleeps until `until`, or for `remaining` if that is too far away to
    /// have an instant.
    pub(super) fn sleep_until(
        &mut self,
        until: Option<Instant>,
        remaining: Duration,
        rem: u64,
        absolute: bool,
    ) -> SyscallResult {
        if remaining.is_zero() {
            return SyscallResult::Return(0);
        }
        if self.has_deliverable_signal() {
            return self.sleep_interrupted(until, rem, remaining, absolute);
        }
        let waiter = std::sync::Arc::new(Waiter::new());
        self.block_on(&waiter);
        SyscallResult::Block(Block::for_sleep(waiter, until, rem, remaining, absolute))
    }

    /// `restart_syscall` for a relative sleep: on until `until`.
    pub(super) fn restart_sleep(&mut self, until: Option<Instant>, rem: u64) -> SyscallResult {
        let remaining = until.map_or(Duration::MAX, |at| {
            at.saturating_duration_since(Instant::now())
        });
        self.sleep_until(until, remaining, rem, false)
    }

    /// Ends a sleep that blocked: `remaining` is what was left when it
    /// started, for a deadline too far away to have an instant.
    pub(super) fn finish_sleep(
        &mut self,
        rem: u64,
        until: Option<Instant>,
        remaining: Duration,
        absolute: bool,
        end: WaitEnd,
    ) -> SyscallResult {
        match end {
            // Nothing wakes a sleep, so it ran its course.
            WaitEnd::TimedOut | WaitEnd::Woken => SyscallResult::Return(0),
            WaitEnd::Interrupted => self.sleep_interrupted(until, rem, remaining, absolute),
        }
    }

    /// A sleep a signal cut short, with `remaining` left when it started.
    fn sleep_interrupted(
        &mut self,
        until: Option<Instant>,
        rem: u64,
        remaining: Duration,
        absolute: bool,
    ) -> SyscallResult {
        if absolute {
            return SyscallResult::Return(Errno::ERESTARTNOHAND.as_syscall_return());
        }
        let left = until.map_or(remaining, |at| at.saturating_duration_since(Instant::now()));
        if rem != 0 && self.write_timespec(rem, left).is_err() {
            return SyscallResult::Return(Errno::EFAULT.as_syscall_return());
        }
        self.thread_mut().restart = Some(RestartBlock::Sleep { until, rem });
        SyscallResult::Return(Errno::ERESTART_RESTARTBLOCK.as_syscall_return())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::now;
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
        for (linux, host) in [(0, libc::CLOCK_REALTIME), (7, crate::clock::CLOCK_BOOTTIME)] {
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
        assert_eq!(
            p.finish_block(&block, end),
            err(Errno::ERESTART_RESTARTBLOCK).unwrap()
        );
        let left = read_ts(&mut p, rem);
        assert!(
            left > Duration::from_secs(9) && left <= Duration::from_secs(10),
            "{left:?}"
        );

        assert!(p.thread().restart.is_some(), "for restart_syscall");

        // Absolute sleeps leave `rem` alone, and run again as they were.
        p.thread_mut().restart = None;
        write_ts(&mut p, rem, 0, 0);
        let at = now(crate::clock::CLOCK_MONOTONIC) + Duration::from_secs(10);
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
            err(Errno::ERESTARTNOHAND).unwrap(),
            "the same call again"
        );
        assert_eq!(read_ts(&mut p, rem), Duration::ZERO);
        assert_eq!(p.thread().restart, None);
    }

    #[test]
    fn restart_syscall_sleeps_out_the_rest() {
        let (mut p, scratch) = process();
        let (req, rem) = (scratch, scratch + 16);
        write_ts(&mut p, req, 10, 0);
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::NANOSLEEP, [req, rem, 0, 0, 0, 0])
        else {
            panic!("expected to sleep");
        };
        let until = block.deadline();
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            err(Errno::ERESTART_RESTARTBLOCK).unwrap()
        );
        // The restart keeps the deadline rather than sleeping 10s again.
        let Ok(SyscallResult::Block(again)) = p.syscall(nr::RESTART_SYSCALL, [0; 6]) else {
            panic!("sleeps the rest");
        };
        assert_eq!(again.deadline(), until);
        assert_eq!(p.thread().restart, None, "taken");
        // Cut short again, it restarts again, still reporting the rest.
        write_ts(&mut p, rem, 0, 0);
        assert_eq!(
            p.finish_block(&again, WaitEnd::Interrupted),
            err(Errno::ERESTART_RESTARTBLOCK).unwrap()
        );
        assert!(read_ts(&mut p, rem) > Duration::from_secs(9));
        // Once its time is up, it is done.
        p.thread_mut().restart = Some(RestartBlock::Sleep {
            until: Some(Instant::now()),
            rem,
        });
        assert_eq!(p.syscall(nr::RESTART_SYSCALL, [0; 6]), ret(0));
        // With nothing to restart, as after a handler returned, EINTR.
        assert_eq!(p.syscall(nr::RESTART_SYSCALL, [0; 6]), err(Errno::EINTR));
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
            err(Errno::ERESTART_RESTARTBLOCK)
        );
        let left = read_ts(&mut p, rem);
        assert!(
            left > Duration::from_secs(9) && left <= Duration::from_secs(10),
            "{left:?}"
        );
        // Futex waits too.
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch + 96, 0x80, 0, 0, 0, 0]),
            err(Errno::ERESTARTSYS)
        );
    }

    #[test]
    fn interval_timers_are_set_and_read() {
        let (mut p, scratch) = process();
        let old = scratch + 64;
        let set = |p: &mut Process, which, words: [u64; 4], old| {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            p.mm.write_user(scratch, &bytes).unwrap();
            p.syscall(nr::SETITIMER, [which, scratch, old, 0, 0, 0])
        };
        let read = |p: &mut Process| {
            let mut bytes = [0; 32];
            p.mm.read_user(old, &mut bytes).unwrap();
            let words = bytes.as_chunks::<8>().0;
            [0, 1, 2, 3].map(|i: usize| u64::from_le_bytes(words[i]))
        };
        assert_eq!(set(&mut p, 0, [7, 8, 100, 999_999], old), ret(0));
        assert_eq!(read(&mut p), [0; 4]);
        assert_eq!(p.syscall(nr::GETITIMER, [0, old, 0, 0, 0, 0]), ret(0));
        let [sec, usec, left, _] = read(&mut p);
        assert_eq!((sec, usec), (7, 8));
        assert!(left == 100 || left == 99);
        for bad in [
            [0, 0, 0, 1_000_000],
            [0, 0, u64::MAX, 0],
            [1 << 63, 0, 1, 0],
        ] {
            assert_eq!(set(&mut p, 0, bad, 0), err(Errno::EINVAL));
        }
        // How it was is not asked for, and then it is.
        assert_eq!(set(&mut p, 0, [7, 8, 100, 0], 0), ret(0));
        p.mm.write_user(old, &[0; 32]).unwrap();
        // No setting stops it, as 0 does.
        assert_eq!(p.syscall(nr::SETITIMER, [0, 0, old, 0, 0, 0]), ret(0));
        assert_eq!(read(&mut p)[0], 7);
        assert_eq!(p.syscall(nr::GETITIMER, [0, old, 0, 0, 0, 0]), ret(0));
        assert_eq!(read(&mut p), [0; 4]);
        // Those of CPU time can only be stopped.
        for which in [1, 2] {
            assert_eq!(set(&mut p, which, [1, 0, 0, 0], old), ret(0));
            assert_eq!(p.syscall(nr::GETITIMER, [which, old, 0, 0, 0, 0]), ret(0));
            assert_eq!(read(&mut p), [0; 4]);
            assert!(matches!(
                set(&mut p, which, [0, 0, 1, 0], 0),
                Err(SyscallError::Unsupported(_))
            ));
        }
        assert_eq!(set(&mut p, 3, [0; 4], 0), err(Errno::EINVAL));
        let args = [3, old, 0, 0, 0, 0];
        assert_eq!(p.syscall(nr::GETITIMER, args), err(Errno::EINVAL));
    }

    #[test]
    fn a_timer_about_to_go_off_has_time_left() {
        let (mut p, scratch) = process();
        let setting = TimerSetting {
            value: Duration::from_nanos(1),
            interval: Duration::ZERO,
        };
        p.write_itimerval(scratch, setting).unwrap();
        let mut bytes = [0; 32];
        p.mm.read_user(scratch, &mut bytes).unwrap();
        assert_eq!(bytes[24], 1);
        assert_eq!(bytes.iter().map(|&b| u32::from(b)).sum::<u32>(), 1);
    }
}
