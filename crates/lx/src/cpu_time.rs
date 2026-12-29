//! The CPU time that threads and processes have used.
//!
//! A guest thread runs on whichever host thread is free, for some time, and
//! then another does there. So each host thread's own CPU time is counted in
//! laps, each for the guest thread that ran in it. What was counted only grows,
//! so no program sees its time go back.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::clock;

thread_local! {
    /// How much of this host thread's CPU time was counted, in nanoseconds.
    static COUNTED: Cell<u64> = const { Cell::new(0) };
}

/// What a guest thread has used, and its process with it, in nanoseconds.
#[derive(Debug, Default)]
pub struct CpuTime {
    thread: AtomicU64,
    process: Arc<AtomicU64>,
}

impl CpuTime {
    /// That of a new thread of the same process.
    pub(crate) fn sibling(&self) -> Arc<Self> {
        Arc::new(Self {
            thread: AtomicU64::new(0),
            process: Arc::clone(&self.process),
        })
    }

    /// Counts the time this host thread used since it last did, or since it
    /// started, for this guest thread, which ran on it meanwhile.
    pub fn count(&self) {
        let now = clock::now(libc::CLOCK_THREAD_CPUTIME_ID).as_nanos();
        let now = u64::try_from(now).unwrap_or(u64::MAX);
        let lap = now.saturating_sub(COUNTED.replace(now));
        self.thread.fetch_add(lap, Ordering::Relaxed);
        self.process.fetch_add(lap, Ordering::Relaxed);
    }

    /// What the thread used, as far as it was counted.
    pub(crate) fn thread(&self) -> Duration {
        Duration::from_nanos(self.thread.load(Ordering::Relaxed))
    }

    /// What all threads of its process did, also those that ended.
    pub(crate) fn process(&self) -> Duration {
        Duration::from_nanos(self.process.load(Ordering::Relaxed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Uses at least `time` of this host thread's.
    fn spin(time: Duration) {
        let used = || clock::now(libc::CLOCK_THREAD_CPUTIME_ID);
        let end = used() + time;
        while used() < end {}
    }

    #[test]
    fn each_thread_is_counted_what_ran_for_it() {
        const LAP: Duration = Duration::from_millis(5);
        // A host thread of its own, whose time starts at 0.
        let counts = || {
            let first = CpuTime::default();
            let second = first.sibling();
            spin(LAP);
            first.count();
            let had = first.thread();
            assert!(had >= LAP);
            assert_eq!(second.thread(), Duration::ZERO);
            spin(2 * LAP);
            second.count();
            assert_eq!(first.thread(), had, "not what ran for the other");
            assert!(second.thread() >= 2 * LAP);
            let all = first.thread() + second.thread();
            assert_eq!((first.process(), second.process()), (all, all));
            assert!(all <= clock::now(libc::CLOCK_THREAD_CPUTIME_ID), "once");
            // It goes on elsewhere.
            let before = first.thread();
            let more = std::thread::scope(|scope| {
                let ran = scope.spawn(|| {
                    spin(LAP);
                    first.count();
                });
                ran.join().unwrap();
                first.thread() - before
            });
            assert!(more >= LAP);
            assert_eq!(second.process(), all + more);
        };
        std::thread::spawn(counts).join().unwrap();
    }
}
