//! `eventfd` objects: a 64-bit counter that writes add to and reads take,
//! as `eventfd(2)` describes. Android's `Looper` wakes its thread with one.
//!
//! Like pipes, operations report `EAGAIN` instead of blocking; the system
//! call layer decides whether to wait.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// The largest value the counter holds.
const MAX: u64 = u64::MAX - 1;

#[derive(Debug, Default)]
struct State {
    counter: u64,
    queue: WaitQueue,
}

/// An eventfd.
#[derive(Debug)]
pub struct EventFd {
    state: Mutex<State>,
    /// `EFD_SEMAPHORE`: reads take 1 instead of the whole count.
    semaphore: bool,
}

impl EventFd {
    /// An eventfd whose counter starts at `initial`.
    pub fn new(initial: u32, semaphore: bool) -> Self {
        Self {
            state: Mutex::new(State {
                counter: initial.into(),
                queue: WaitQueue::default(),
            }),
            semaphore,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the counter into `buf` (at least 8 bytes): its value, which is
    /// reset to 0, or 1, taken from it, in semaphore mode. `EAGAIN` at 0.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let Some(out) = buf.first_chunk_mut::<8>() else {
            return Err(Errno::EINVAL);
        };
        let mut state = self.lock();
        if state.counter == 0 {
            return Err(Errno::EAGAIN);
        }
        let value = if self.semaphore { 1 } else { state.counter };
        state.counter -= value;
        *out = value.to_le_bytes();
        state.queue.notify(events::OUT);
        Ok(8)
    }

    /// Adds the 8-byte value in `data` to the counter: `EAGAIN` if the sum
    /// would pass the maximum, `EINVAL` for the one value never allowed.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        let Some(bytes) = data.first_chunk::<8>() else {
            return Err(Errno::EINVAL);
        };
        let value = u64::from_le_bytes(*bytes);
        if value == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let mut state = self.lock();
        if value > MAX - state.counter {
            return Err(Errno::EAGAIN);
        }
        state.counter += value;
        if value != 0 {
            state.queue.notify(events::IN);
        }
        Ok(8)
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        readiness(self.lock().counter)
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has: the caller looked before queueing it, and another
    /// process may have changed the counter in between, notifying no one.
    /// (A writer of a value too big for the room left is woken while the
    /// counter is below the maximum, and tries again until it fits.)
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = self.lock();
        state.queue.add(waiter, wanted);
        if readiness(state.counter) & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().queue.add(waiter, wanted);
    }
}

/// The readiness of an eventfd whose counter is `counter`.
fn readiness(counter: u64) -> u32 {
    let readable = if counter > 0 { events::IN } else { 0 };
    let writable = if counter < MAX { events::OUT } else { 0 };
    readable | writable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    fn read(efd: &EventFd) -> Result<u64, Errno> {
        let mut buf = [0; 8];
        efd.read(&mut buf).map(|_| u64::from_le_bytes(buf))
    }

    #[test]
    fn writes_add_and_reads_take_everything() {
        let efd = EventFd::new(2, false);
        assert_eq!(efd.write(&3u64.to_le_bytes()), Ok(8));
        assert_eq!(read(&efd), Ok(5));
        assert_eq!(read(&efd), Err(Errno::EAGAIN));
        assert_eq!(efd.poll(), events::OUT);
    }

    #[test]
    fn semaphores_take_one_at_a_time() {
        let efd = EventFd::new(2, true);
        assert_eq!(read(&efd), Ok(1));
        assert_eq!(read(&efd), Ok(1));
        assert_eq!(read(&efd), Err(Errno::EAGAIN));
    }

    #[test]
    fn limits_and_sizes() {
        let efd = EventFd::new(0, false);
        assert_eq!(efd.write(&u64::MAX.to_le_bytes()), Err(Errno::EINVAL));
        assert_eq!(efd.write(&MAX.to_le_bytes()), Ok(8));
        assert_eq!(efd.poll(), events::IN, "full");
        assert_eq!(efd.write(&1u64.to_le_bytes()), Err(Errno::EAGAIN));
        assert_eq!(efd.write(&[1; 7]), Err(Errno::EINVAL));
        assert_eq!(efd.read(&mut [0; 7]), Err(Errno::EINVAL));
        // Longer buffers are fine: 8 bytes move.
        assert_eq!(efd.read(&mut [0; 16]), Ok(8));
    }

    #[test]
    fn writes_wake_readers() {
        let efd = EventFd::new(0, false);
        let waiter = Arc::new(Waiter::new());
        efd.wait(&waiter, events::IN);
        efd.write(&0u64.to_le_bytes()).unwrap();
        assert_eq!(waiter.ended(), None, "adding 0 changes nothing");
        efd.write(&1u64.to_le_bytes()).unwrap();
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn a_waiter_queued_after_a_change_is_woken_at_once() {
        let efd = EventFd::new(0, false);
        let reader = Arc::new(Waiter::new());
        efd.wait(&reader, events::IN);
        assert_eq!(reader.ended(), None, "nothing to read");
        let reader = Arc::new(Waiter::new());
        efd.write(&1u64.to_le_bytes()).unwrap();
        efd.watch(&reader, events::IN);
        assert_eq!(reader.ended(), None, "watching sees changes only");
        efd.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));

        let writer = Arc::new(Waiter::new());
        efd.write(&(MAX - 1).to_le_bytes()).unwrap();
        efd.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), None, "full");
        read(&efd).unwrap();
        let writer = Arc::new(Waiter::new());
        efd.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken), "room came first");
    }
}
