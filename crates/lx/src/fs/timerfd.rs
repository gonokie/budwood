//! `timerfd` objects (`timerfd_create(2)`): a timer whose expirations are
//! read as a count.
//!
//! Nothing runs when a timer expires: expirations are worked out from the
//! clock whenever the timer is looked at, and a thread waiting for one
//! sleeps until [`TimerFd::next_instant`].

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::clock::{Deadline, now};
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

#[derive(Debug, Default)]
struct State {
    /// The next expiration, as a time on the clock, if armed.
    next: Option<Duration>,
    /// The period, or zero for a one-shot timer.
    interval: Duration,
    /// Expirations not yet read.
    ticks: u64,
    queue: WaitQueue,
}

impl State {
    /// Counts the expirations up to `now`.
    fn update(&mut self, now: Duration) {
        let Some(next) = self.next.filter(|&next| next <= now) else {
            return;
        };
        if self.interval.is_zero() {
            self.ticks = self.ticks.saturating_add(1);
            self.next = None;
            return;
        }
        let late = (now - next).as_nanos() / self.interval.as_nanos();
        let expired = u64::try_from(late).unwrap_or(u64::MAX).saturating_add(1);
        self.ticks = self.ticks.saturating_add(expired);
        // Past what a `Duration` holds, it never expires again.
        self.next = u64::try_from(self.interval.as_nanos() * u128::from(expired))
            .ok()
            .and_then(|step| next.checked_add(Duration::from_nanos(step)));
    }
}

/// A timer's setting: when it next expires, relative to now, and its period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimerSetting {
    /// Time to the next expiration; zero when disarmed.
    pub value: Duration,
    /// The period; zero for a one-shot timer.
    pub interval: Duration,
}

/// A timerfd.
#[derive(Debug)]
pub struct TimerFd {
    /// The host clock it runs on.
    clock: libc::clockid_t,
    state: Mutex<State>,
}

impl TimerFd {
    /// A disarmed timer on host clock `clock`.
    pub fn new(clock: libc::clockid_t) -> Self {
        Self {
            clock,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.update(now(self.clock));
        state
    }

    fn setting(&self, state: &State) -> TimerSetting {
        TimerSetting {
            value: state
                .next
                .map_or(Duration::ZERO, |next| next.saturating_sub(now(self.clock))),
            interval: state.interval,
        }
    }

    /// The current setting.
    pub fn get(&self) -> TimerSetting {
        self.setting(&self.lock())
    }

    /// Arms the timer to expire at `value` (a time on its clock if
    /// `absolute`, else from now) and every `interval` after, or disarms it
    /// if `value` is zero. Unread expirations are dropped. Returns the old
    /// setting.
    pub fn set(&self, value: Duration, interval: Duration, absolute: bool) -> TimerSetting {
        let mut state = self.lock();
        let old = self.setting(&state);
        state.ticks = 0;
        state.interval = interval;
        state.next = if value.is_zero() {
            None
        } else if absolute {
            Some(value)
        } else {
            // Too far away to represent: it never expires.
            now(self.clock).checked_add(value)
        };
        state.update(now(self.clock));
        // Waiters sleep until the old expiration: they look again.
        state.queue.notify(u32::MAX);
        old
    }

    /// Reads the expirations since the last read into `buf` (at least 8
    /// bytes), or `EAGAIN` if there were none.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let Some(out) = buf.first_chunk_mut::<8>() else {
            return Err(Errno::EINVAL);
        };
        let mut state = self.lock();
        if state.ticks == 0 {
            return Err(Errno::EAGAIN);
        }
        *out = std::mem::take(&mut state.ticks).to_le_bytes();
        Ok(8)
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        if self.lock().ticks > 0 { events::IN } else { 0 }
    }

    /// Wakes `waiter` when the timer is changed, or at once if it has
    /// already expired: the caller looked before queueing it. Expirations
    /// wake no one: a waiter also sleeps no later than
    /// [`TimerFd::next_instant`].
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = self.lock();
        state.queue.add(waiter, wanted);
        let ready = if state.ticks > 0 { events::IN } else { 0 };
        if ready & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when the timer is changed from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().queue.add(waiter, wanted);
    }

    /// When the timer next expires, if armed.
    pub fn next_instant(&self) -> Option<Instant> {
        let next = self.lock().next?;
        Deadline::At {
            clock: self.clock,
            time: next,
        }
        .instant()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    const MS: Duration = Duration::from_millis(1);

    fn read(timer: &TimerFd) -> Result<u64, Errno> {
        let mut buf = [0; 8];
        timer.read(&mut buf).map(|_| u64::from_le_bytes(buf))
    }

    #[test]
    fn one_shot_timers_expire_once() {
        let timer = TimerFd::new(crate::clock::CLOCK_MONOTONIC);
        assert_eq!(read(&timer), Err(Errno::EAGAIN), "disarmed");
        assert_eq!(timer.next_instant(), None);
        let old = timer.set(20 * MS, Duration::ZERO, false);
        assert_eq!(old, TimerSetting::default());
        let setting = timer.get();
        assert!(
            setting.value > 10 * MS && setting.value <= 20 * MS,
            "{setting:?}"
        );
        assert_eq!(timer.poll(), 0);
        let at = timer.next_instant().unwrap();
        std::thread::sleep(at.saturating_duration_since(Instant::now()));
        assert_eq!(timer.poll(), events::IN);
        assert_eq!(read(&timer), Ok(1));
        assert_eq!(timer.get(), TimerSetting::default(), "spent");
        assert_eq!(read(&timer), Err(Errno::EAGAIN));
    }

    #[test]
    fn periodic_timers_count_every_expiration() {
        let timer = TimerFd::new(crate::clock::CLOCK_MONOTONIC);
        timer.set(MS, 5 * MS, false);
        std::thread::sleep(23 * MS);
        // At 1, 6, 11, 16 and 21 ms, at least.
        let ticks = read(&timer).unwrap();
        assert!(ticks >= 5, "{ticks}");
        assert_eq!(timer.get().interval, 5 * MS);
        assert!(timer.get().value <= 5 * MS);
    }

    #[test]
    fn absolute_times_are_on_the_timers_clock() {
        let timer = TimerFd::new(libc::CLOCK_REALTIME);
        let past = now(libc::CLOCK_REALTIME) - Duration::from_secs(1);
        timer.set(past, Duration::ZERO, true);
        assert_eq!(read(&timer), Ok(1), "already due");
        let soon = now(libc::CLOCK_REALTIME) + Duration::from_secs(60);
        timer.set(soon, Duration::ZERO, true);
        let value = timer.get().value;
        assert!(value > Duration::from_secs(59), "{value:?}");
    }

    #[test]
    fn setting_drops_unread_expirations_and_wakes_waiters() {
        let timer = TimerFd::new(crate::clock::CLOCK_MONOTONIC);
        timer.set(MS, MS, false);
        std::thread::sleep(3 * MS);
        let waiter = Arc::new(Waiter::new());
        timer.wait(&waiter, events::IN);
        let old = timer.set(Duration::ZERO, Duration::ZERO, false);
        assert_eq!(old.interval, MS);
        assert_eq!(read(&timer), Err(Errno::EAGAIN));
        assert!(waiter.ended().is_some());
        assert_eq!(timer.read(&mut [0; 7]), Err(Errno::EINVAL));
    }

    #[test]
    fn a_waiter_queued_after_an_expiry_is_woken_at_once() {
        let timer = TimerFd::new(crate::clock::CLOCK_MONOTONIC);
        timer.set(MS, Duration::ZERO, false);
        let waiter = Arc::new(Waiter::new());
        timer.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None, "not expired yet");
        std::thread::sleep(2 * MS);
        timer.wait(&waiter, events::OUT);
        assert_eq!(waiter.ended(), None, "only reads wait for expiry");
        timer.watch(&waiter, events::IN);
        assert_eq!(waiter.ended(), None, "watching sees changes only");
        timer.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "already expired");
    }
}
