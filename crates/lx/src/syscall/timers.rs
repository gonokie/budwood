//! Timers that a process makes (`timer_create(2)`), which send it a signal.
//! They run in [`crate::alarm`].
//!
//! Bionic's `SIGEV_THREAD` is a thread of its own that waits for the signal,
//! which `SIGEV_THREAD_ID` sends to it alone.

use super::{SysError, SysResult};
use crate::alarm::Event;
use crate::errno::Errno;
use crate::fs::TimerSetting;
use crate::process::Process;
use crate::signal::Signal;

/// `sigev_notify`: a signal, nothing, what C libraries make a thread for (a
/// signal to Linux), and a signal for one thread.
const SIGEV_SIGNAL: u32 = 0;
const SIGEV_NONE: u32 = 1;
const SIGEV_THREAD: u32 = 2;
const SIGEV_THREAD_ID: u32 = 4;
/// `timer_settime` flag: the time is one on the clock, not from now.
const TIMER_ABSTIME: u64 = 1;

impl Process {
    /// `timer_create(clock, sevp, timerid)`.
    pub(super) fn sys_timer_create(&mut self, clock: u64, sevp: u64, id: u64) -> SysResult {
        let host = match (clock & 0xffff_ffff) as u32 {
            // Those of CPU time, a process's or a thread's.
            cpu if cpu == 2 || cpu == 3 || cpu.cast_signed() < 0 => {
                return Err(SysError::Unsupported(format!(
                    "a timer on CPU time (clock {})",
                    cpu.cast_signed()
                )));
            }
            // Linux has no timers on the raw or coarse clocks.
            4..=6 => return Err(Errno::EOPNOTSUPP.into()),
            _ => self.timer_clock(clock)?,
        };
        let event = if sevp == 0 {
            Some(Event {
                signal: Signal::SIGALRM,
                thread: None,
                value: None,
            })
        } else {
            self.read_sigevent(sevp)?
        };
        let pid = self.ids().pid;
        let made = self.kernel().alarms().make(pid, host, event)?;
        if let Err(errno) = self.mm.write_user(id, &made.to_le_bytes()) {
            self.kernel().alarms().delete((pid, made));
            return Err(errno.into());
        }
        Ok(0)
    }

    /// Reads a `struct sigevent`: what a timer sends, or `None` for nothing.
    fn read_sigevent(&mut self, addr: u64) -> Result<Option<Event>, Errno> {
        let mut bytes = [0; 64];
        self.mm.read_user(addr, &mut bytes)?;
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        let (number, notify, tid) = (word(8), word(12), word(16));
        let thread = match notify {
            SIGEV_NONE => return Ok(None),
            SIGEV_SIGNAL | SIGEV_THREAD => None,
            SIGEV_THREAD_ID if self.has_thread(tid) => Some(tid),
            _ => return Err(Errno::EINVAL),
        };
        Ok(Some(Event {
            signal: Signal::from_number(number.into()).ok_or(Errno::EINVAL)?,
            thread,
            value: Some(u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))),
        }))
    }

    /// What names the process's timer `id`, a C `int`, in the kernel.
    fn made(&self, id: u64) -> (u32, i32) {
        (self.ids().pid, ((id & 0xffff_ffff) as u32).cast_signed())
    }

    /// `timer_settime(timerid, flags, new, old)`.
    pub(super) fn sys_timer_settime(
        &mut self,
        id: u64,
        flags: u64,
        new: u64,
        old: u64,
    ) -> SysResult {
        if new == 0 {
            return Err(Errno::EINVAL.into());
        }
        let setting = TimerSetting {
            interval: self.read_timespec(new)?,
            value: self.read_timespec(new + 16)?,
        };
        let absolute = flags & TIMER_ABSTIME != 0;
        let timer = self.made(id);
        let previous = self.kernel().alarms().set_made(timer, setting, absolute);
        let previous = previous.ok_or(Errno::EINVAL)?;
        if old != 0 {
            self.write_itimerspec(old, previous)?;
        }
        Ok(0)
    }

    /// `timer_gettime(timerid, current)`.
    pub(super) fn sys_timer_gettime(&mut self, id: u64, current: u64) -> SysResult {
        let setting = self.kernel().alarms().get_made(self.made(id));
        self.write_itimerspec(current, setting.ok_or(Errno::EINVAL)?)?;
        Ok(0)
    }

    /// `timer_getoverrun(timerid)`.
    pub(super) fn sys_timer_getoverrun(&mut self, id: u64) -> SysResult {
        let overrun = self.kernel().alarms().overrun(self.made(id));
        Ok(u64::from(overrun.ok_or(Errno::EINVAL)?.cast_unsigned()))
    }

    /// `timer_delete(timerid)`.
    pub(super) fn sys_timer_delete(&mut self, id: u64) -> SysResult {
        let timer = self.made(id);
        if self.kernel().alarms().delete(timer) {
            self.forget_timers(Some(timer.1));
            Ok(0)
        } else {
            Err(Errno::EINVAL.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::syscall::pending::{SI_TIMER, SigInfo};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, ret};
    use crate::syscall::{ExternalSignal, SignalOutcome, SyscallError};

    const SIGUSR1: u64 = 10;
    const SIGRTMIN: u64 = 32;

    /// Writes a `struct sigevent` at `at`.
    fn event(p: &mut Process, at: u64, signal: u64, notify: u32, tid: u32) {
        let mut bytes = [0; 64];
        bytes[..8].copy_from_slice(&0xfeed_u64.to_le_bytes());
        bytes[8..12].copy_from_slice(&u32::try_from(signal).unwrap().to_le_bytes());
        bytes[12..16].copy_from_slice(&notify.to_le_bytes());
        bytes[16..20].copy_from_slice(&tid.to_le_bytes());
        p.mm.write_user(at, &bytes).unwrap();
    }

    /// Writes a `struct itimerspec` at `at`, and reads it.
    fn spec(p: &mut Process, at: u64, interval: Duration, value: Duration) {
        p.write_itimerspec(at, TimerSetting { value, interval })
            .unwrap();
    }

    fn read(p: &mut Process, at: u64) -> (Duration, Duration) {
        (
            p.read_timespec(at).unwrap(),
            p.read_timespec(at + 16).unwrap(),
        )
    }

    fn words(p: &mut Process, at: u64) -> [i32; 8] {
        let mut bytes = [0; 32];
        p.mm.read_user(at, &mut bytes).unwrap();
        let words = bytes.as_chunks::<4>().0;
        std::array::from_fn(|i| i32::from_le_bytes(words[i]))
    }

    /// Blocks `signal`.
    fn block(p: &mut Process, at: u64, signal: u64) {
        p.mm.write_user(at, &(1u64 << (signal - 1)).to_le_bytes())
            .unwrap();
        assert_eq!(p.syscall(nr::RT_SIGPROCMASK, [0, at, 0, 8, 0, 0]), ret(0));
    }

    /// Waits for the next timer to go off, and delivers its signal.
    fn go_off(p: &mut Process) -> SignalOutcome {
        let due = p.kernel().alarms().next_due().unwrap();
        assert_eq!(due.pid, IDS.pid);
        ExternalSignal::alarm(&due).deliver(p)
    }

    #[test]
    fn a_timer_sends_a_thread_its_signal_and_counts_the_rest() {
        let (mut p, at) = process();
        let (id, new, info) = (at + 64, at + 128, at + 256);
        block(&mut p, at + 512, SIGRTMIN);
        event(&mut p, at, SIGRTMIN, SIGEV_THREAD_ID, IDS.pid);
        assert_eq!(p.syscall(nr::TIMER_CREATE, [1, at, id, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::TIMER_CREATE, [1, at, id, 0, 0, 0]), ret(0));
        assert_eq!(words(&mut p, id)[0], 1);
        let ms = Duration::from_millis;
        spec(&mut p, new, ms(1), ms(1));
        let set = [1, 0, new, new + 32, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        assert_eq!(read(&mut p, new + 32), (Duration::ZERO, Duration::ZERO));
        let overrun = |p: &mut Process| p.syscall(nr::TIMER_GETOVERRUN, [1, 0, 0, 0, 0, 0]);
        // Twice, before the thread takes it.
        for _ in 0..2 {
            assert_eq!(go_off(&mut p), SignalOutcome::Delivered);
        }
        assert_eq!(overrun(&mut p), ret(0), "none taken yet");
        let wait = [at + 512, info, 0, 8, 0, 0];
        assert_eq!(p.syscall(nr::RT_SIGTIMEDWAIT, wait), ret(SIGRTMIN));
        let [signal, _, code, _, timer, more, value, _] = words(&mut p, info);
        assert_eq!((signal, code, timer, value), (32, -2, 1, 0xfeed));
        assert!(more >= 1);
        assert_eq!(overrun(&mut p), ret(more.cast_unsigned().into()));
        // Set again, it starts from nothing, and says how it was.
        spec(&mut p, new, Duration::ZERO, Duration::from_secs(60));
        assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        let (interval, value) = read(&mut p, new + 32);
        assert!(interval == ms(1) && !value.is_zero() && value <= ms(1));
        assert_eq!(overrun(&mut p), ret(0));
        let get = [1, new + 64, 0, 0, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_GETTIME, get), ret(0));
        let (_, value) = read(&mut p, new + 64);
        assert!(value > Duration::from_secs(50) && value <= Duration::from_secs(60));
        // An absolute time that is past.
        spec(&mut p, new, Duration::ZERO, ms(1));
        let set = [1, TIMER_ABSTIME, new, 0, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        assert_eq!(go_off(&mut p), SignalOutcome::Delivered);
        for expected in [ret(0), err(Errno::EINVAL)] {
            let deleted = p.syscall(nr::TIMER_DELETE, [1, 0, 0, 0, 0, 0]);
            assert_eq!(deleted, expected);
            assert_eq!(p.syscall(nr::TIMER_GETTIME, get), err(Errno::EINVAL));
        }
    }

    #[test]
    fn a_timer_without_an_event_sends_sigalrm() {
        let (mut p, at) = process();
        let new = at + 128;
        assert_eq!(p.syscall(nr::TIMER_CREATE, [0, 0, at, 0, 0, 0]), ret(0));
        spec(&mut p, new, Duration::ZERO, Duration::from_nanos(1));
        let set = [0, 0, new, 0, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        assert_eq!(go_off(&mut p), SignalOutcome::Killed(Signal::SIGALRM));
        block(&mut p, at + 512, 14);
        assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        assert_eq!(go_off(&mut p), SignalOutcome::Delivered);
        let wait = [at + 512, at + 256, 0, 8, 0, 0];
        assert_eq!(p.syscall(nr::RT_SIGTIMEDWAIT, wait), ret(14));
        let info = words(&mut p, at + 256);
        assert_eq!((info[2], info[5], info[6]), (SI_TIMER, 0, 0), "its number");
        // For a thread that ended, there is nobody to tell.
        let info = SigInfo::timer(
            0,
            &Event {
                signal: Signal::SIGALRM,
                thread: Some(999),
                value: None,
            },
            0,
        );
        let told = p.receive_timer(0, Some(999), info);
        assert_eq!(told, SignalOutcome::Delivered);
        let wait = [at + 512, 0, new, 8, 0, 0];
        spec(&mut p, new, Duration::ZERO, Duration::ZERO);
        assert_eq!(p.syscall(nr::RT_SIGTIMEDWAIT, wait), err(Errno::EAGAIN));
    }

    #[test]
    fn nothing_comes_of_a_timer_that_was_deleted() {
        let (mut p, at) = process();
        let (new, mask) = (at + 128, at + 512);
        block(&mut p, mask, 14);
        spec(&mut p, new, Duration::ZERO, Duration::from_nanos(1));
        let start = |p: &mut Process, timer| {
            assert_eq!(p.syscall(nr::TIMER_CREATE, [0, 0, at, 0, 0, 0]), ret(0));
            assert_eq!(words(p, at)[0], timer);
            let set = [u64::try_from(timer).unwrap(), 0, new, 0, 0, 0];
            assert_eq!(p.syscall(nr::TIMER_SETTIME, set), ret(0));
        };
        // Each has its signal, though they are of a kind.
        for timer in 0..3 {
            start(&mut p, timer);
            assert_eq!(go_off(&mut p), SignalOutcome::Delivered);
        }
        let waiting = |p: &Process| {
            let of_timers = p.signals.pending.0.iter().filter_map(SigInfo::of_timer);
            of_timers.map(|(id, _)| id).collect::<Vec<_>>()
        };
        assert_eq!(waiting(&p), [0, 1, 2]);
        let delete = [1, 0, 0, 0, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_DELETE, delete), ret(0));
        assert_eq!(waiting(&p), [0, 2]);
        // On its way when its timer goes.
        start(&mut p, 3);
        let due = p.kernel().alarms().next_due().unwrap();
        let delete = [3, 0, 0, 0, 0, 0];
        assert_eq!(p.syscall(nr::TIMER_DELETE, delete), ret(0));
        let late = ExternalSignal::alarm(&due).deliver(&mut p);
        assert_eq!(late, SignalOutcome::Delivered);
        assert_eq!(waiting(&p), [0, 2]);
        // One that was sent stays when all of the timers' go.
        let kill = [IDS.pid.into(), SIGUSR1, 0, 0, 0, 0];
        block(&mut p, mask, SIGUSR1);
        assert_eq!(p.syscall(nr::KILL, kill), ret(0));
        p.forget_timers(None);
        assert_eq!(waiting(&p), [0; 0]);
        assert_eq!(p.signals.pending.0.len(), 1);
    }

    #[test]
    fn what_a_timer_is_made_with_is_checked() {
        let (mut p, at) = process();
        let id = at + 64;
        let mut make =
            |clock: u64, sevp, id| p.syscall(nr::TIMER_CREATE, [clock, sevp, id, 0, 0, 0]);
        for cpu in [2, 3, 0xffff_fffa] {
            assert!(matches!(
                make(cpu, 0, id),
                Err(SyscallError::Unsupported(_))
            ));
        }
        for clock in 4..=6 {
            assert_eq!(make(clock, 0, id), err(Errno::EOPNOTSUPP));
        }
        assert_eq!(make(99, 0, id), err(Errno::EINVAL));
        assert_eq!(make(1, 8, id), err(Errno::EFAULT));
        assert_eq!(make(1, 0, 8), err(Errno::EFAULT));
        assert_eq!(make(7, 0, id), ret(0));
        assert_eq!(words(&mut p, id)[0], 1, "after the failed one");
        let gone = p.syscall(nr::TIMER_DELETE, [0, 0, 0, 0, 0, 0]);
        assert_eq!(gone, err(Errno::EINVAL));
        for (signal, notify, tid, expected) in [
            (SIGUSR1, SIGEV_SIGNAL, 0, ret(0)),
            (SIGUSR1, SIGEV_THREAD, 0, ret(0)),
            (99, SIGEV_NONE, 0, ret(0)),
            (99, SIGEV_SIGNAL, 0, err(Errno::EINVAL)),
            (0, SIGEV_SIGNAL, 0, err(Errno::EINVAL)),
            (SIGUSR1, SIGEV_THREAD_ID, 999, err(Errno::EINVAL)),
            (SIGUSR1, 3, 0, err(Errno::EINVAL)),
        ] {
            event(&mut p, at, signal, notify, tid);
            let made = p.syscall(nr::TIMER_CREATE, [1, at, id, 0, 0, 0]);
            assert_eq!(made, expected, "{signal} {notify} {tid}");
        }
        let new = at + 128;
        spec(&mut p, new, Duration::ZERO, Duration::from_secs(9));
        for (timer, at) in [(0, 0), (77, new)] {
            let set = p.syscall(nr::TIMER_SETTIME, [timer, 0, at, 0, 0, 0]);
            assert_eq!(set, err(Errno::EINVAL));
        }
        for call in [nr::TIMER_GETOVERRUN, nr::TIMER_DELETE] {
            assert_eq!(p.syscall(call, [77, 0, 0, 0, 0, 0]), err(Errno::EINVAL));
        }
    }
}
