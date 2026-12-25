//! Processes' real-time interval timers (`setitimer(2)`'s `ITIMER_REAL`,
//! which `alarm(3)` uses too), each of which sends its process `SIGALRM`.
//!
//! One thread of the runtime sleeps until the next goes off
//! ([`Alarms::next_due`]) and sends the signal. As on Linux, a program that
//! the process runs keeps its timer, and a forked child has none.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::fs::TimerSetting;

/// The shortest period a timer goes off with. A process sees signals of a
/// kind that come faster than it takes them as one, so all that shorter ones
/// would do is keep the Mac busy.
const SHORTEST: Duration = Duration::from_micros(100);
/// What stands for longer times than the Mac's clock can be asked for:
/// 100 years.
const LONGEST: Duration = Duration::from_secs(3_155_760_000);

#[derive(Debug, Clone, Copy)]
struct Alarm {
    at: Instant,
    /// The period, or zero to go off once.
    interval: Duration,
}

impl Alarm {
    fn setting(self, now: Instant) -> TimerSetting {
        TimerSetting {
            // One about to go off is still running.
            value: (self.at - now.min(self.at)).max(Duration::from_nanos(1)),
            interval: self.interval,
        }
    }

    /// When it goes off after `now`, in step with when it first did.
    fn after(self, now: Instant) -> Option<Self> {
        if self.interval.is_zero() {
            return None;
        }
        let step = self.interval.clamp(SHORTEST, LONGEST);
        let into = now.duration_since(self.at).as_nanos() % step.as_nanos();
        let into = Duration::from_nanos(u64::try_from(into).expect("below 100 years"));
        Some(Self {
            at: now + (step - into),
            ..self
        })
    }
}

#[derive(Debug, Default)]
struct State {
    /// The timers that are running, by process.
    running: BTreeMap<u32, Alarm>,
    closed: bool,
}

/// Every process's timer.
#[derive(Debug, Default)]
pub struct Alarms {
    state: Mutex<State>,
    changed: Condvar,
}

impl Alarms {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts process `pid`'s timer as `setting` says, or stops it if the
    /// time is zero. Gives how it was set.
    pub(crate) fn set(&self, pid: u32, setting: TimerSetting) -> TimerSetting {
        let now = Instant::now();
        let mut state = self.lock();
        let previous = if setting.value.is_zero() {
            state.running.remove(&pid)
        } else {
            let alarm = Alarm {
                at: now + setting.value.min(LONGEST),
                interval: setting.interval,
            };
            state.running.insert(pid, alarm)
        };
        drop(state);
        self.changed.notify_all();
        previous.map_or_else(TimerSetting::default, |alarm| alarm.setting(now))
    }

    /// How process `pid`'s timer is set.
    pub(crate) fn get(&self, pid: u32) -> TimerSetting {
        let now = Instant::now();
        let alarm = self.lock().running.get(&pid).copied();
        alarm.map_or_else(TimerSetting::default, |alarm| alarm.setting(now))
    }

    /// Stops the timer of process `pid`, which ended.
    pub(crate) fn remove(&self, pid: u32) {
        self.lock().running.remove(&pid);
    }

    /// Sleeps until a timer goes off, and gives whose; `None` once closed.
    pub fn next_due(&self) -> Option<u32> {
        let mut state = self.lock();
        while !state.closed {
            let next = state.running.iter().min_by_key(|(_, alarm)| alarm.at);
            let Some((&pid, &alarm)) = next else {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let now = Instant::now();
            if alarm.at <= now {
                match alarm.after(now) {
                    Some(again) => state.running.insert(pid, again),
                    None => state.running.remove(&pid),
                };
                return Some(pid);
            }
            state = self
                .changed
                .wait_timeout(state, alarm.at - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        None
    }

    /// Ends [`Alarms::next_due`], as no process is left.
    pub fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(value: Duration, interval: Duration) -> TimerSetting {
        TimerSetting { value, interval }
    }

    #[test]
    fn timers_go_off_in_turn_once_or_again() {
        let alarms = Alarms::default();
        let ms = Duration::from_millis;
        assert_eq!(alarms.get(1), TimerSetting::default());
        let start = Instant::now();
        alarms.set(1, setting(ms(40), Duration::ZERO));
        alarms.set(2, setting(ms(10), ms(20)));
        assert_eq!(alarms.next_due(), Some(2));
        assert!(start.elapsed() >= ms(10));
        // Next in step: 30 ms after the start, before the other.
        assert_eq!(alarms.get(2).interval, ms(20));
        assert!(alarms.get(2).value <= ms(20));
        assert_eq!(alarms.next_due(), Some(2));
        assert!(start.elapsed() >= ms(30));
        alarms.remove(2);
        assert_eq!(alarms.get(2), TimerSetting::default());
        assert_eq!(alarms.next_due(), Some(1));
        assert!(start.elapsed() >= ms(40));
        assert_eq!(alarms.get(1), TimerSetting::default(), "it went off once");
    }

    #[test]
    fn setting_a_timer_gives_how_it_was_set() {
        let alarms = Alarms::default();
        let (hour, minute) = (Duration::from_secs(3600), Duration::from_secs(60));
        assert_eq!(
            alarms.set(1, setting(hour, minute)),
            TimerSetting::default()
        );
        let was = alarms.set(1, setting(Duration::MAX, Duration::ZERO));
        assert_eq!(was.interval, minute);
        assert!(was.value <= hour && was.value > hour - minute);
        // Stopped, whatever period comes with it.
        let was = alarms.set(1, setting(Duration::ZERO, minute));
        assert!(was.value > hour);
        assert_eq!(alarms.get(1), TimerSetting::default());
    }

    #[test]
    fn a_late_timer_keeps_its_step() {
        let start = Instant::now();
        let alarm = |interval| Alarm {
            at: start,
            interval,
        };
        let us = Duration::from_micros;
        let next = |interval, late| {
            let again = alarm(interval).after(start + late).expect("again");
            assert_eq!(again.interval, interval);
            again.at - start
        };
        assert_eq!(next(us(1000), us(0)), us(1000));
        assert_eq!(next(us(1000), us(2300)), us(3000));
        // Never more often than is of use.
        assert_eq!(next(us(1), us(30)), SHORTEST);
        assert_eq!(next(Duration::MAX, us(0)), LONGEST);
        assert!(alarm(Duration::ZERO).after(start).is_none());
        // Due already, it still runs.
        assert_eq!(
            alarm(us(5)).setting(start + us(9)).value,
            Duration::from_nanos(1)
        );
    }

    #[test]
    fn a_sleeper_hears_of_new_timers_and_the_end() {
        let alarms = Alarms::default();
        std::thread::scope(|scope| {
            let sleeper = scope.spawn(|| (alarms.next_due(), alarms.next_due()));
            std::thread::sleep(Duration::from_millis(20));
            alarms.set(7, setting(Duration::from_millis(1), Duration::ZERO));
            std::thread::sleep(Duration::from_millis(20));
            alarms.close();
            assert_eq!(sleeper.join().unwrap(), (Some(7), None));
        });
    }
}
