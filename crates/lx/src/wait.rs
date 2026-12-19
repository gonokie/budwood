//! Blocking: what a guest thread waits on while its system call sleeps.
//!
//! A call that must sleep (a futex wait, say) registers a [`Waiter`] while
//! the process lock is held, so that whatever will wake it (a futex wake on
//! another thread) cannot be missed, and then hands the waiter to the
//! runtime, which sleeps on it with the lock released.
//!
//! A waiter ends exactly once, in one of three ways: woken, timed out, or
//! interrupted (the process is exiting). Whichever happens first wins; the
//! others see that it has ended and do nothing, so a wake never counts a
//! waiter that already timed out.

use core::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// How a wait ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitEnd {
    /// Another thread woke it.
    Woken,
    /// The deadline passed first.
    TimedOut,
    /// The wait was cut short, as when the process exits.
    Interrupted,
}

type EndCallback = Box<dyn FnOnce(WaitEnd) + Send>;

#[derive(Default)]
struct WaitState {
    end: Option<WaitEnd>,
    on_end: Option<EndCallback>,
}

/// One blocked thread's wait.
#[derive(Default)]
pub struct Waiter {
    state: Mutex<WaitState>,
    changed: Condvar,
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiter")
            .field("end", &self.lock().end)
            .finish()
    }
}

impl Waiter {
    /// A waiter that has not ended.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, WaitState> {
        // The state is plain data, valid even if a holder panicked.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the wait with `how` unless it has already ended. Returns whether
    /// this call ended it.
    fn finish(&self, how: WaitEnd) -> bool {
        let callback = {
            let mut state = self.lock();
            if state.end.is_some() {
                return false;
            }
            state.end = Some(how);
            self.changed.notify_all();
            state.on_end.take()
        };
        if let Some(callback) = callback {
            callback(how);
        }
        true
    }

    /// Wakes the waiter. Returns whether it was still waiting.
    pub fn wake(&self) -> bool {
        self.finish(WaitEnd::Woken)
    }

    /// Ends the waiter because its deadline passed. Returns whether it was
    /// still waiting.
    pub fn timeout(&self) -> bool {
        self.finish(WaitEnd::TimedOut)
    }

    /// Interrupts the waiter, unless it has already ended.
    pub fn interrupt(&self) {
        self.finish(WaitEnd::Interrupted);
    }

    /// How the wait ended, if it has.
    pub fn ended(&self) -> Option<WaitEnd> {
        self.lock().end
    }

    /// Runs `callback` once with how the wait ended: immediately on the
    /// calling thread if it has already ended, or when it ends otherwise. The
    /// internal lock is released before `callback` runs.
    pub fn on_end(&self, callback: impl FnOnce(WaitEnd) + Send + 'static) {
        let ended = {
            let mut state = self.lock();
            if let Some(how) = state.end {
                Some(how)
            } else {
                state.on_end = Some(Box::new(callback));
                return;
            }
        };
        if let Some(how) = ended {
            callback(how);
        }
    }

    /// Sleeps until the wait ends or `deadline` passes, whichever is first,
    /// and returns how it ended. Spurious wakeups are absorbed.
    pub fn wait(&self, deadline: Option<Instant>) -> WaitEnd {
        let mut state = self.lock();
        loop {
            if let Some(how) = state.end {
                return how;
            }
            state = match deadline {
                None => self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        drop(state);
                        self.timeout();
                        return self.ended().expect("ended");
                    }
                    self.changed
                        .wait_timeout(state, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}

/// Readiness events, as `poll` and `epoll` number them.
pub mod events {
    /// Data to read.
    pub const IN: u32 = 0x001;
    /// Urgent data to read.
    pub const PRI: u32 = 0x002;
    /// Room to write.
    pub const OUT: u32 = 0x004;
    /// An error (for a pipe's write end: no readers left).
    pub const ERR: u32 = 0x008;
    /// Hang-up (for a pipe's read end: no writers left).
    pub const HUP: u32 = 0x010;
    /// The descriptor is not open (`poll` only).
    pub const NVAL: u32 = 0x020;
    /// Normal data to read: reported with `IN`.
    pub const RDNORM: u32 = 0x040;
    /// Room to write normal data: reported with `OUT`.
    pub const WRNORM: u32 = 0x100;
    /// The peer stopped writing (a socket's `shutdown`).
    pub const RDHUP: u32 = 0x2000;

    /// What a wait for `wanted` watches: errors and hang-ups too, which
    /// are always reported, as on Linux.
    pub const fn watched(wanted: u32) -> u32 {
        wanted | ERR | HUP
    }
}

/// The threads waiting for something to happen to one object (a pipe, an
/// eventfd), each for some [`events`]. The object notifies it on every
/// change; a waiter whose events occurred is woken.
#[derive(Debug, Default)]
pub struct WaitQueue(Vec<(Arc<Waiter>, u32)>);

impl WaitQueue {
    /// Adds `waiter` for `events`. Waiters that have ended (timed out, or
    /// woken by another object) are dropped, so the queue holds only live
    /// ones.
    pub fn add(&mut self, waiter: &Arc<Waiter>, events: u32) {
        self.0.retain(|(w, _)| w.ended().is_none());
        self.0.push((Arc::clone(waiter), events));
    }

    /// Wakes the waiters for any of `events`, and forgets them.
    pub fn notify(&mut self, events: u32) {
        self.0.retain(|(waiter, wanted)| {
            if wanted & events == 0 {
                return waiter.ended().is_none();
            }
            waiter.wake();
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn the_first_ending_wins() {
        let waiter = Waiter::new();
        assert_eq!(waiter.ended(), None);
        assert!(waiter.wake());
        assert!(!waiter.wake(), "already woken");
        waiter.interrupt();
        assert_eq!(waiter.wait(None), WaitEnd::Woken);

        let waiter = Waiter::new();
        waiter.interrupt();
        assert!(
            !waiter.wake(),
            "an interrupted waiter is not counted as woken"
        );
        assert_eq!(waiter.wait(None), WaitEnd::Interrupted);
    }

    #[test]
    fn deadlines() {
        let waiter = Waiter::new();
        let start = Instant::now();
        let end = waiter.wait(Some(start + Duration::from_millis(20)));
        assert_eq!(end, WaitEnd::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert!(!waiter.wake(), "a timed-out waiter is not counted as woken");

        let past = Waiter::new();
        assert_eq!(past.wait(Some(start)), WaitEnd::TimedOut);
    }

    #[test]
    fn another_thread_wakes_a_sleeper() {
        let waiter = Arc::new(Waiter::new());
        let sleeper = {
            let waiter = Arc::clone(&waiter);
            std::thread::spawn(move || waiter.wait(None))
        };
        // Whether the wake comes before or after the sleep starts, it is
        // not lost.
        std::thread::sleep(Duration::from_millis(5));
        assert!(waiter.wake());
        assert_eq!(sleeper.join().unwrap(), WaitEnd::Woken);
    }

    #[test]
    fn timeout_and_on_end_callbacks() {
        let seen = Arc::new(Mutex::new(None));
        let waiter = Arc::new(Waiter::new());
        {
            let seen = Arc::clone(&seen);
            let w = Arc::clone(&waiter);
            waiter.on_end(move |how| {
                // Calling `ended()` inside the callback verifies the lock was released.
                assert_eq!(w.ended(), Some(how));
                *seen.lock().unwrap() = Some(how);
            });
        }
        assert_eq!(*seen.lock().unwrap(), None);
        assert!(waiter.timeout());
        assert!(!waiter.timeout());
        assert_eq!(*seen.lock().unwrap(), Some(WaitEnd::TimedOut));
        assert!(format!("{waiter:?}").contains("TimedOut"));

        // Registering `on_end` after the wait already ended invokes it immediately.
        let immediate = Arc::new(Mutex::new(None));
        let already = Waiter::new();
        assert!(already.wake());
        {
            let immediate = Arc::clone(&immediate);
            already.on_end(move |how| *immediate.lock().unwrap() = Some(how));
        }
        assert_eq!(*immediate.lock().unwrap(), Some(WaitEnd::Woken));
    }
}
