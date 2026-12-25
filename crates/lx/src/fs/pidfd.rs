//! What a pidfd (`pidfd_open(2)`) refers to: a process, whose end makes it
//! readable.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::wait::{WaitQueue, Waiter, events};

/// The readiness of one whose process has ended.
const READABLE: u32 = events::IN + events::RDNORM;

#[derive(Debug, Default)]
struct State {
    ended: bool,
    queue: WaitQueue,
}

/// The end of a process, which the kernel tells of.
#[derive(Debug)]
pub struct Ending {
    pid: u32,
    state: Mutex<State>,
}

impl Ending {
    /// That of process `pid`, which is running.
    pub(crate) fn of(pid: u32) -> Self {
        Self {
            pid,
            state: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Which process it is. Another may have the ID once this one has ended.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// The process ended.
    pub(crate) fn ended(&self) {
        let mut state = self.lock();
        state.ended = true;
        state.queue.notify(READABLE);
    }

    /// Its readiness, as `poll` reports it.
    pub(crate) fn poll(&self) -> u32 {
        if self.lock().ended { READABLE } else { 0 }
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has: the process may have ended since the caller looked.
    pub(crate) fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch(waiter, wanted);
        if self.poll() & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub(crate) fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().queue.add(waiter, wanted);
    }
}
