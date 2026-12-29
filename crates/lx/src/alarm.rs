//! Processes' timers that send signals: the real-time interval timer that
//! each has (`setitimer(2)`'s `ITIMER_REAL`, which `alarm(3)` uses too), and
//! those they make (`timer_create(2)`).
//!
//! One thread of the runtime sleeps until the next goes off
//! ([`Alarms::next_due`]) and sends its signal. As on Linux, a program that
//! the process runs keeps the first and not the others, and a forked child
//! has none.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::clock::Deadline;
use crate::errno::Errno;
use crate::fs::TimerSetting;
use crate::process::Tid;
use crate::signal::Signal;

/// The shortest time between two signals of a timer. A process sees signals of
/// a kind that come faster than it takes them as one, so all that more would do
/// is keep the Mac busy. What a timer with a shorter period goes off besides is
/// counted.
const SHORTEST: Duration = Duration::from_micros(100);
/// What stands for longer times than the Mac's clock can be asked for:
/// 100 years.
const LONGEST: Duration = Duration::from_secs(3_155_760_000);

#[derive(Debug, Clone, Copy)]
struct Alarm {
    at: Instant,
    /// The period, or zero to go off once.
    interval: Duration,
    /// When to say that it went off: `at`, or later if it does so too often.
    told: Instant,
    /// How often it went off before `at` with nobody told: its first time was
    /// past when it was set.
    before: i32,
}

impl Alarm {
    /// One that goes off at `at`, and then every `interval`, if that is not
    /// zero.
    fn new(at: Instant, interval: Duration) -> Self {
        Self {
            at,
            interval,
            told: at,
            before: 0,
        }
    }

    /// One that should have gone off first `late` before `now`.
    fn late(now: Instant, late: Duration, interval: Duration) -> Self {
        let past = late.as_nanos();
        let before = past.checked_div(interval.as_nanos()).unwrap_or(0);
        let into = past.checked_rem(interval.as_nanos()).unwrap_or(0);
        let into = u64::try_from(into).map_or(Duration::ZERO, Duration::from_nanos);
        // The Mac's clock may not go back that far.
        let at = now.checked_sub(into).unwrap_or(now);
        Self {
            told: now,
            before: count(before),
            ..Self::new(at, interval)
        }
    }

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
        let step = self.interval.min(LONGEST);
        let into = now.duration_since(self.at).as_nanos() % step.as_nanos();
        let into = Duration::from_nanos(u64::try_from(into).expect("below 100 years"));
        let at = now + (step - into);
        let told = if step < SHORTEST { now + SHORTEST } else { at };
        Some(Self {
            told,
            ..Self::new(at, self.interval)
        })
    }

    /// How often it should have gone off by `now` after it first did.
    fn missed(self, now: Instant) -> i32 {
        let late = now.saturating_duration_since(self.at).as_nanos();
        let missed = late.checked_div(self.interval.as_nanos()).unwrap_or(0);
        self.before.saturating_add(count(missed))
    }
}

/// `times` as far as a process can be told (`DELAYTIMER_MAX`).
fn count(times: u128) -> i32 {
    i32::try_from(times).unwrap_or(i32::MAX)
}

/// Whose timer: a process's, and which of those it made, if it is one.
type Key = (u32, Option<i32>);

/// The signal a timer sends that a process made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Event {
    pub signal: Signal,
    /// The thread to send it to, or none for the process.
    pub thread: Option<Tid>,
    /// `sigev_value`, or none for the timer's number.
    pub value: Option<u64>,
}

/// A timer that a process made.
#[derive(Debug, Clone, Copy)]
struct Made {
    /// The host clock it runs on.
    clock: libc::clockid_t,
    /// None if it only counts down.
    event: Option<Event>,
    /// How often it went off while the signal last taken waited.
    overrun: i32,
}

/// A timer that went off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Due {
    pub(crate) pid: u32,
    /// Its number and signal, if the process made it.
    pub(crate) made: Option<(i32, Event)>,
    /// How often it should have gone off besides, had it not been late.
    pub(crate) missed: i32,
}

#[derive(Debug, Default)]
struct State {
    /// The timers that are running.
    running: BTreeMap<Key, Alarm>,
    /// Those that processes made, by process and number.
    made: BTreeMap<(u32, i32), Made>,
    /// The number of the next that a process makes, if it made any. One is not
    /// used again soon, so that what is still on its way from a timer that was
    /// deleted is not taken for another's.
    next: BTreeMap<u32, i32>,
    closed: bool,
}

impl State {
    /// Has timer `key` go off as `alarm` says, or not at all. Gives how it
    /// was set.
    fn start(&mut self, key: Key, alarm: Option<Alarm>, now: Instant) -> TimerSetting {
        let previous = match alarm {
            Some(alarm) => self.running.insert(key, alarm),
            None => self.running.remove(&key),
        };
        previous.map_or_else(TimerSetting::default, |alarm| alarm.setting(now))
    }

    fn get(&self, key: Key) -> TimerSetting {
        let alarm = self.running.get(&key);
        alarm.map_or_else(TimerSetting::default, |alarm| alarm.setting(Instant::now()))
    }
}

/// Every process's timers.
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
        let alarm = (!setting.value.is_zero())
            .then(|| Alarm::new(now + setting.value.min(LONGEST), setting.interval));
        let previous = self.lock().start((pid, None), alarm, now);
        self.changed.notify_all();
        previous
    }

    /// How process `pid`'s timer is set.
    pub(crate) fn get(&self, pid: u32) -> TimerSetting {
        self.lock().get((pid, None))
    }

    /// Makes a timer of process `pid`, on host clock `clock`, that sends
    /// `event`, if any, and gives its number.
    pub(crate) fn make(
        &self,
        pid: u32,
        clock: libc::clockid_t,
        event: Option<Event>,
    ) -> Result<i32, Errno> {
        let mut state = self.lock();
        let next = state.next.get(&pid).copied().unwrap_or(0);
        let mut free = (next..=i32::MAX).chain(0..next);
        let id = free.find(|&id| !state.made.contains_key(&(pid, id)));
        let id = id.ok_or(Errno::EAGAIN)?;
        state.next.insert(pid, id.checked_add(1).unwrap_or(0));
        let made = Made {
            clock,
            event,
            overrun: 0,
        };
        state.made.insert((pid, id), made);
        Ok(id)
    }

    /// Starts timer `id` of process `pid` as `setting` says, whose time is
    /// one on the timer's clock if it is `absolute`, or stops it if that is
    /// zero. Gives how it was set, or `None` if there is no such timer.
    pub(crate) fn set_made(
        &self,
        (pid, id): (u32, i32),
        setting: TimerSetting,
        absolute: bool,
    ) -> Option<TimerSetting> {
        let mut state = self.lock();
        let made = state.made.get_mut(&(pid, id))?;
        made.overrun = 0;
        let time = setting.value;
        let deadline = if absolute {
            let clock = made.clock;
            Deadline::At { clock, time }
        } else {
            Deadline::After(time)
        };
        let now = Instant::now();
        let alarm = (!time.is_zero()).then(|| match deadline.remaining() {
            Duration::ZERO => Alarm::late(now, deadline.past(), setting.interval),
            left => Alarm::new(now + left.min(LONGEST), setting.interval),
        });
        let previous = state.start((pid, Some(id)), alarm, now);
        drop(state);
        self.changed.notify_all();
        Some(previous)
    }

    /// How timer `id` of process `pid` is set, if there is one.
    pub(crate) fn get_made(&self, (pid, id): (u32, i32)) -> Option<TimerSetting> {
        let state = self.lock();
        let _made = state.made.get(&(pid, id))?;
        Some(state.get((pid, Some(id))))
    }

    /// How often timer `id` of process `pid` went off while the signal last
    /// taken waited, if there is such a timer.
    pub(crate) fn overrun(&self, timer: (u32, i32)) -> Option<i32> {
        self.lock().made.get(&timer).map(|made| made.overrun)
    }

    /// The process took a signal of `timer`, which had gone off `overrun`
    /// times more while it waited.
    pub(crate) fn taken(&self, timer: (u32, i32), overrun: i32) {
        if let Some(made) = self.lock().made.get_mut(&timer) {
            made.overrun = overrun;
        }
    }

    /// Whether process `pid` had timer `id`, which it has no more.
    pub(crate) fn delete(&self, (pid, id): (u32, i32)) -> bool {
        let mut state = self.lock();
        state.running.remove(&(pid, Some(id)));
        state.made.remove(&(pid, id)).is_some()
    }

    /// Deletes the timers that process `pid` made, as it runs a program.
    pub(crate) fn delete_all(&self, pid: u32) {
        let mut state = self.lock();
        state.made.retain(|&(of, _), _| of != pid);
        state
            .running
            .retain(|&(of, id), _| of != pid || id.is_none());
    }

    /// Stops the timers of process `pid`, which ended.
    pub(crate) fn remove(&self, pid: u32) {
        self.delete_all(pid);
        let mut state = self.lock();
        state.running.remove(&(pid, None));
        state.next.remove(&pid);
    }

    /// Sleeps until a timer goes off that sends a signal, and gives which;
    /// `None` once closed.
    pub fn next_due(&self) -> Option<Due> {
        let mut state = self.lock();
        while !state.closed {
            let next = state.running.iter().min_by_key(|(_, alarm)| alarm.told);
            let Some((&key, &alarm)) = next else {
                state = self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let now = Instant::now();
            if alarm.told <= now {
                state.start(key, alarm.after(now), now);
                let (pid, id) = key;
                let made = match id {
                    None => None,
                    Some(id) => match state.made.get(&(pid, id)).and_then(|made| made.event) {
                        None => continue,
                        Some(event) => Some((id, event)),
                    },
                };
                let missed = alarm.missed(now);
                return Some(Due { pid, made, missed });
            }
            state = self
                .changed
                .wait_timeout(state, alarm.told - now)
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

    /// Whose timer goes off next.
    fn next(alarms: &Alarms) -> Option<u32> {
        alarms.next_due().map(|due| due.pid)
    }

    #[test]
    fn timers_go_off_in_turn_once_or_again() {
        let alarms = Alarms::default();
        let ms = Duration::from_millis;
        assert_eq!(alarms.get(1), TimerSetting::default());
        // Far enough apart for a Mac that is busy.
        let start = Instant::now();
        alarms.set(1, setting(ms(400), Duration::ZERO));
        alarms.set(2, setting(ms(100), ms(200)));
        assert_eq!(next(&alarms), Some(2));
        assert!(start.elapsed() >= ms(100));
        // Next in step: 300 ms after the start, before the other.
        assert_eq!(alarms.get(2).interval, ms(200));
        assert!(alarms.get(2).value <= ms(200));
        assert_eq!(next(&alarms), Some(2));
        assert!(start.elapsed() >= ms(300));
        alarms.remove(2);
        assert_eq!(alarms.get(2), TimerSetting::default());
        assert_eq!(next(&alarms), Some(1));
        assert!(start.elapsed() >= ms(400));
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
        let alarm = |interval| Alarm::new(start, interval);
        let us = Duration::from_micros;
        let next = |interval, late| {
            let again = alarm(interval).after(start + late).expect("again");
            assert_eq!(again.interval, interval);
            (again.at - start, again.told - start)
        };
        assert_eq!(next(us(1000), us(0)), (us(1000), us(1000)));
        assert_eq!(next(us(1000), us(2300)), (us(3000), us(3000)));
        assert_eq!(next(SHORTEST, us(1)), (SHORTEST, SHORTEST));
        // Told no more often than is of use.
        assert_eq!(next(us(20), us(30)), (us(40), us(30) + SHORTEST));
        assert_eq!(next(Duration::MAX, us(0)), (LONGEST, LONGEST));
        assert!(alarm(Duration::ZERO).after(start).is_none());
        // Due already, it still runs.
        assert_eq!(
            alarm(us(5)).setting(start + us(9)).value,
            Duration::from_nanos(1)
        );
    }

    #[test]
    fn processes_make_timers_of_their_own() {
        let alarms = Alarms::default();
        let ms = Duration::from_millis;
        let clock = crate::clock::CLOCK_MONOTONIC;
        let event = Event {
            signal: Signal::SIGALRM,
            thread: Some(9),
            value: Some(5),
        };
        assert_eq!(alarms.make(1, clock, None), Ok(0));
        assert_eq!(alarms.make(1, clock, Some(event)), Ok(1));
        assert_eq!(alarms.make(2, clock, Some(event)), Ok(0), "each its own");
        let once = |value| setting(value, Duration::ZERO);
        // One that sends nothing runs out all the same, and one whose time
        // is past goes off at once.
        assert!(alarms.set_made((1, 0), once(ms(1)), false).is_some());
        let past = setting(ms(1), Duration::MAX);
        assert_eq!(
            alarms.set_made((1, 1), past, true),
            Some(TimerSetting::default())
        );
        let due = Due {
            pid: 1,
            made: Some((1, event)),
            missed: 0,
        };
        assert_eq!(alarms.next_due(), Some(due));
        assert_eq!(alarms.get_made((1, 1)).unwrap().interval, past.interval);
        std::thread::sleep(ms(2));
        assert!(alarms.set_made((2, 0), once(ms(1)), false).is_some());
        assert_eq!(next(&alarms), Some(2));
        assert_eq!(alarms.get_made((1, 0)), Some(TimerSetting::default()));
        // A program that a process runs keeps the timer it did not make.
        alarms.set(1, once(ms(1000)));
        alarms.delete_all(1);
        assert_eq!(alarms.get_made((1, 1)), None);
        assert!(alarms.get(1).value > Duration::ZERO);
        assert!(alarms.get_made((2, 0)).is_some(), "another's");
        assert_eq!(alarms.lock().running.len(), 1);
        assert!(alarms.delete((2, 0)));
        assert!(!alarms.delete((2, 0)));
        // Its number is not the next one's.
        assert_eq!(alarms.make(2, clock, None), Ok(1));
        assert_eq!(alarms.make(1, clock, None), Ok(2));
        // Unless all were had, and it is free.
        alarms.lock().next.insert(2, i32::MAX);
        assert_eq!(alarms.make(2, clock, None), Ok(i32::MAX));
        assert_eq!(alarms.make(2, clock, None), Ok(0));
        assert_eq!(alarms.make(2, clock, None), Ok(2));
        assert_eq!(alarms.set_made((2, 5), once(ms(1)), false), None);
        alarms.remove(1);
        assert!(alarms.lock().running.is_empty());
        assert_eq!(alarms.make(1, clock, None), Ok(0), "another process");
    }

    #[test]
    fn a_late_timer_counts_what_it_missed() {
        let start = Instant::now();
        let us = Duration::from_micros;
        let missed = |interval, late| Alarm::new(start, interval).missed(start + late);
        assert_eq!(missed(us(0), us(50)), 0);
        assert_eq!(missed(us(10), us(9)), 0);
        assert_eq!(missed(us(10), us(35)), 3);
        assert_eq!(missed(Duration::from_nanos(1), us(5_000_000)), i32::MAX);
        // Each time is counted once, though it is not told of each.
        let fast = Alarm::new(start, us(10));
        let again = fast.after(start + us(5)).unwrap();
        assert_eq!(fast.missed(start + us(5)), 0);
        assert_eq!(again.missed(again.told), 9, "at 10 to 100 of 105");
        // As are those before it was set.
        let late = Alarm::late(start, us(35), us(10));
        assert_eq!((start - late.at, late.told), (us(5), start));
        assert_eq!(late.missed(start), 3);
        assert_eq!(late.missed(start + us(5)), 4);
        assert_eq!(late.after(start).unwrap().missed(start + us(5)), 0);
        assert_eq!(Alarm::late(start, us(35), us(0)).missed(start), 0);
        let long_ago = Alarm::late(start, LONGEST, Duration::from_nanos(1));
        assert_eq!(long_ago.missed(start + us(1)), i32::MAX);
        let alarms = Alarms::default();
        let clock = crate::clock::CLOCK_MONOTONIC;
        assert_eq!(alarms.make(1, clock, None), Ok(0));
        assert_eq!(alarms.overrun((1, 0)), Some(0));
        alarms.taken((1, 0), 4);
        alarms.taken((1, 1), 5);
        assert_eq!(alarms.overrun((1, 0)), Some(4));
        assert_eq!(alarms.overrun((1, 1)), None);
    }

    #[test]
    fn a_sleeper_hears_of_new_timers_and_the_end() {
        let alarms = Alarms::default();
        std::thread::scope(|scope| {
            let sleeper = scope.spawn(|| (next(&alarms), next(&alarms)));
            std::thread::sleep(Duration::from_millis(20));
            alarms.set(7, setting(Duration::from_millis(1), Duration::ZERO));
            std::thread::sleep(Duration::from_millis(20));
            alarms.close();
            assert_eq!(sleeper.join().unwrap(), (Some(7), None));
        });
    }
}
