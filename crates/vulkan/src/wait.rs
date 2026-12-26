//! Waiting for the GPU without the process: others of its threads go on.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::memory::{Host, Record, succeeded};

/// `VkStructureType`.
const FENCE_CREATE_INFO: u32 = 8;

/// How many waits of a process's go on.
#[derive(Debug, Default)]
pub(crate) struct Waits {
    count: Mutex<usize>,
    fewer: Condvar,
}

impl Waits {
    fn count(&self) -> MutexGuard<'_, usize> {
        // Every change leaves it whole.
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more, until what this gives is dropped.
    pub(crate) fn start(waits: &Arc<Self>) -> Going {
        *waits.count() += 1;
        Going(Arc::clone(waits))
    }

    /// Returns once there are none. Each ends when the GPU is done, and
    /// needs nothing of the process's.
    pub(crate) fn end(&self) {
        let waiting = |count: &mut usize| *count > 0;
        drop(self.fewer.wait_while(self.count(), waiting));
    }
}

/// One that goes on.
#[derive(Debug)]
pub(crate) struct Going(Arc<Waits>);

impl Drop for Going {
    fn drop(&mut self) {
        *self.0.count() -= 1;
        self.0.fewer.notify_all();
    }
}

/// A wait for the GPU, which a call ends with. It needs neither the driver
/// nor the program, and until it is dropped its device stays.
#[derive(Debug)]
pub struct Wait {
    host: Host,
    device: u64,
    fence: u64,
    /// Dropped after all else is done.
    _going: Going,
}

impl Wait {
    /// A wait for the `count` semaphores at `semaphores`, and for all that
    /// `queue`, of the host's `device`, was given to do.
    pub(crate) fn new(
        host: Host,
        device: u64,
        queue: u64,
        (semaphores, count): (u64, u32),
        waits: &Arc<Waits>,
    ) -> Option<Self> {
        let info = Record::default()
            .int(FENCE_CREATE_INFO)
            .long(0)
            .long(0)
            .block();
        let made = Record::default().long(0).block();
        let whole = [device, info.address(), 0, made.address()];
        // SAFETY: the device is a live one, and the structure is whole.
        if !succeeded(unsafe { host.call("vkCreateFence", &whole) }) {
            return None;
        }
        let fence = made.number(0, true);
        if !host.submit(queue, (semaphores, count), 0, fence) {
            // SAFETY: both are live, and nothing uses the fence after.
            unsafe { host.call("vkDestroyFence", &[device, fence, 0]) };
            return None;
        }
        Some(Self {
            host,
            device,
            fence,
            _going: Waits::start(waits),
        })
    }

    /// Waits. Whether the GPU did it all.
    pub fn run(&self) -> bool {
        let fences = Record::default().long(self.fence).block();
        // All of them, for as long as it takes.
        let whole = [self.device, 1, fences.address(), 1, u64::MAX];
        // SAFETY: the device and its fence are live until this is dropped.
        succeeded(unsafe { self.host.call("vkWaitForFences", &whole) })
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        // The GPU must be done with the fence, even if nobody waited.
        self.run();
        let whole = [self.device, self.fence, 0];
        // SAFETY: both are live, and nothing uses the fence after.
        unsafe { self.host.call("vkDestroyFence", &whole) };
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_end_comes_after_the_last() {
        let waits = Arc::new(Waits::default());
        waits.end();
        *waits.count() = 2;
        let (says, hears) = std::sync::mpsc::channel();
        let ending = Arc::clone(&waits);
        let thread = std::thread::spawn(move || {
            ending.end();
            says.send(()).unwrap();
        });
        for left in [1, 0] {
            let early = hears.recv_timeout(Duration::from_millis(30));
            assert!(early.is_err(), "{left} more to go");
            *waits.count() = left;
            waits.fewer.notify_all();
        }
        hears.recv_timeout(Duration::from_secs(20)).unwrap();
        thread.join().unwrap();
    }
}
