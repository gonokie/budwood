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

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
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

/// One blocked thread's wait.
#[derive(Debug, Default)]
pub struct Waiter {
    end: Mutex<Option<WaitEnd>>,
    changed: Condvar,
}

impl Waiter {
    /// A waiter that has not ended.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Option<WaitEnd>> {
        // The state is a plain value, valid even if a holder panicked.
        self.end.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the wait with `how` unless it has already ended. Returns whether
    /// this call ended it.
    fn finish(&self, how: WaitEnd) -> bool {
        let mut end = self.lock();
        if end.is_some() {
            return false;
        }
        *end = Some(how);
        self.changed.notify_all();
        true
    }

    /// Wakes the waiter. Returns whether it was still waiting.
    pub fn wake(&self) -> bool {
        self.finish(WaitEnd::Woken)
    }

    /// Interrupts the waiter, unless it has already ended.
    pub fn interrupt(&self) {
        self.finish(WaitEnd::Interrupted);
    }

    /// How the wait ended, if it has.
    pub fn ended(&self) -> Option<WaitEnd> {
        *self.lock()
    }

    /// Sleeps until the wait ends or `deadline` passes, whichever is first,
    /// and returns how it ended. Spurious wakeups are absorbed.
    pub fn wait(&self, deadline: Option<Instant>) -> WaitEnd {
        let mut end = self.lock();
        loop {
            if let Some(how) = *end {
                return how;
            }
            end = match deadline {
                None => self
                    .changed
                    .wait(end)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        *end = Some(WaitEnd::TimedOut);
                        return WaitEnd::TimedOut;
                    }
                    self.changed
                        .wait_timeout(end, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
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
}
