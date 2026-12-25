//! Android's fast message queues (`libfmq`), with the runtime at one end.
//!
//! A HAL and its client pass what is too frequent for Binder through a ring
//! in a file both map: one writes, the other reads, and each moves only a
//! counter of its own. A queue may have a word besides, a futex, on which
//! one side waits for the other. Binder carries only the file and where in
//! it each part is, once.
//!
//! The runtime makes the queues, so their layout is its own to choose: the
//! read counter, the write counter, the ring, then the word. The counters
//! count bytes and never go back. The program at the other end can write
//! anything to any of it, so nothing read from it is trusted: a counter
//! only ever picks a place in the ring.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::{Description, OpenFile};
use crate::kernel::{Kernel, SharedFutex};
use crate::layout::HOST_PAGE_SIZE;
use crate::shared::{HostMapping, SharedFile as _};

/// Where the read counter is in the file.
const READ_AT: u64 = 0;
/// Where the write counter is.
const WRITE_AT: u64 = 8;
/// Where the ring is.
const RING_AT: u64 = 16;
/// The size of a counter, and what each part is aligned to.
const WORD: u64 = 8;
/// The size of the word waited on.
const EVENT_SIZE: u64 = 4;

/// `FMQ_NOT_FULL`: what the reader sets in the word once it has read.
const NOT_FULL: u32 = 1;
/// `FMQ_NOT_EMPTY`: what the writer sets once it has written.
const NOT_EMPTY: u32 = 2;

/// Where one part of a queue is in its file: a `GrantorDescriptor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    /// Its offset.
    pub offset: u64,
    /// Its length in bytes.
    pub len: u64,
}

/// A queue, as the runtime has it.
#[derive(Debug)]
pub struct MessageQueue {
    file: Arc<Description>,
    map: HostMapping,
    /// Which file it is, as a shared futex names it.
    identity: (u64, u64),
    /// The ring's size in bytes.
    capacity: u64,
    /// Whether it has a word to wait on.
    waits: bool,
}

impl MessageQueue {
    /// An empty queue of `capacity` bytes, with a word to wait on if it
    /// `waits`. What it holds must fit it whole: `capacity` is a multiple of
    /// each message's size.
    ///
    /// # Errors
    ///
    /// The memory cannot be made or mapped, or `capacity` is 0.
    pub fn new(name: &[u8], capacity: u64, waits: bool) -> Result<Self, Errno> {
        if capacity == 0 {
            return Err(Errno::EINVAL);
        }
        let end = event_at(capacity) + EVENT_SIZE;
        let len = end.next_multiple_of(HOST_PAGE_SIZE);
        let file = OpenFile::memory_object(name, len)?;
        let map = file.map_host(0, len, true)?;
        let identity = file.identity();
        Ok(Self {
            file: Arc::new(file.into()),
            map,
            identity,
            capacity,
            waits,
        })
    }

    /// The file it is in, for the program at the other end.
    pub fn file(&self) -> Arc<Description> {
        Arc::clone(&self.file)
    }

    /// Where its parts are in the file, in the order a descriptor gives
    /// them.
    pub fn parts(&self) -> Vec<Part> {
        let part = |offset, len| Part { offset, len };
        let mut parts = vec![
            part(READ_AT, WORD),
            part(WRITE_AT, WORD),
            part(RING_AT, self.capacity),
        ];
        if self.waits {
            parts.push(part(event_at(self.capacity), EVENT_SIZE));
        }
        parts
    }

    /// The address of the byte at `offset`, which is in the file.
    fn at(&self, offset: u64) -> NonNull<u8> {
        let offset = usize::try_from(offset).expect("in the mapping");
        assert!(offset < self.map.len(), "in the mapping");
        // SAFETY: the offset is inside the mapping, which `self` owns.
        unsafe { self.map.base().add(offset) }
    }

    fn counter(&self, offset: u64) -> &AtomicU64 {
        // SAFETY: both counters are in the mapping and aligned, as the
        // mapping's base is to a page, and everyone uses them atomically.
        unsafe { self.at(offset).cast().as_ref() }
    }

    fn event(&self) -> &AtomicU32 {
        // SAFETY: as for the counters; `event_at` aligns it.
        unsafe { self.at(event_at(self.capacity)).cast().as_ref() }
    }

    /// How many bytes there are to read: none if the counters make no
    /// sense, as only a program that breaks the queue leaves them.
    pub fn readable(&self) -> u64 {
        let read = self.counter(READ_AT).load(Ordering::Acquire);
        let written = self.counter(WRITE_AT).load(Ordering::Acquire);
        let held = written.wrapping_sub(read);
        if held > self.capacity { 0 } else { held }
    }

    /// The two pieces of the ring that `len` bytes at count `from` fill:
    /// where each starts in the file, and how long it is.
    fn pieces(&self, from: u64, len: u64) -> [(u64, u64); 2] {
        let start = from % self.capacity;
        let first = len.min(self.capacity - start);
        [(RING_AT + start, first), (RING_AT, len - first)]
    }

    /// Fills `message` from the queue, or does nothing and returns false if
    /// it does not hold that much.
    pub fn read(&self, message: &mut [u8]) -> bool {
        let len = message.len() as u64;
        if self.readable() < len {
            return false;
        }
        let from = self.counter(READ_AT).load(Ordering::Relaxed);
        let mut rest = message;
        for (offset, len) in self.pieces(from, len) {
            let (piece, after) = rest.split_at_mut(usize::try_from(len).expect("in memory"));
            // SAFETY: the piece is inside the ring (`pieces`), and `piece`
            // is as long. The other side does not write there until the
            // counter moves; one that does gives bytes of no meaning.
            unsafe {
                let ring = self.at(offset);
                ring.copy_to_nonoverlapping(NonNull::from(&mut *piece).cast(), piece.len());
            }
            rest = after;
        }
        self.skip(from, len);
        true
    }

    /// Passes over up to `len` bytes, and returns how many there were.
    pub fn discard(&self, len: u64) -> u64 {
        let len = len.min(self.readable());
        self.skip(self.counter(READ_AT).load(Ordering::Relaxed), len);
        len
    }

    fn skip(&self, from: u64, len: u64) {
        let read = from.wrapping_add(len);
        self.counter(READ_AT).store(read, Ordering::Release);
    }

    /// Puts `message` in the queue, or does nothing and returns false if it
    /// has no room.
    pub fn write(&self, message: &[u8]) -> bool {
        let len = message.len() as u64;
        if self.capacity - self.readable() < len {
            return false;
        }
        let from = self.counter(WRITE_AT).load(Ordering::Relaxed);
        let mut rest = message;
        for (offset, len) in self.pieces(from, len) {
            let (piece, after) = rest.split_at(usize::try_from(len).expect("in memory"));
            // SAFETY: as in `read`.
            unsafe {
                let ring = self.at(offset);
                ring.copy_from_nonoverlapping(NonNull::from(piece).cast(), piece.len());
            }
            rest = after;
        }
        let written = from.wrapping_add(len);
        self.counter(WRITE_AT).store(written, Ordering::Release);
        true
    }

    /// The word, as programs' futex calls and the runtime's name it.
    fn futex(&self) -> SharedFutex {
        SharedFutex {
            file: self.identity,
            offset: event_at(self.capacity),
        }
    }

    /// Sets `bit` in the word, and wakes who waits for it if it was not set.
    fn signal(&self, kernel: &Kernel, bit: u32) {
        if self.waits && self.event().fetch_or(bit, Ordering::AcqRel) & bit == 0 {
            kernel.wake_shared_futex(self.futex());
        }
    }

    /// Whether a thread that saw `seen` in the word should wait: nothing was
    /// written since, and it has not `ended`.
    fn is_quiet(&self, seen: u32, ended: bool) -> bool {
        !ended && self.event().load(Ordering::Acquire) == seen
    }

    /// Reads as [`Self::read`] does, waiting until there is enough: false
    /// only once `ended` says to stop, which [`Self::stop`] has it asked.
    pub fn read_waiting(
        &self,
        kernel: &Kernel,
        message: &mut [u8],
        ended: impl Fn() -> bool,
    ) -> bool {
        loop {
            if ended() {
                return false;
            }
            if self.read(message) {
                self.signal(kernel, NOT_FULL);
                return true;
            }
            let seen = self.event().fetch_and(!NOT_EMPTY, Ordering::AcqRel);
            if seen & NOT_EMPTY == 0 {
                kernel.wait_shared_futex(self.futex(), || self.is_quiet(seen, ended()));
            }
        }
    }

    /// Writes as [`Self::write`] does, and tells the program that reads.
    pub fn write_waking(&self, kernel: &Kernel, message: &[u8]) -> bool {
        let written = self.write(message);
        if written {
            self.signal(kernel, NOT_EMPTY);
        }
        written
    }

    /// Has a [`Self::read_waiting`] ask at once whether to stop.
    pub fn stop(&self, kernel: &Kernel) {
        kernel.wake_shared_futex(self.futex());
    }
}

/// Where the word is, after a ring of `capacity` bytes.
fn event_at(capacity: u64) -> u64 {
    (RING_AT + capacity).next_multiple_of(WORD)
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicBool;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::{Duration, Instant};

    use super::*;

    fn queue(capacity: u64) -> MessageQueue {
        MessageQueue::new(b"test", capacity, true).unwrap()
    }

    #[test]
    fn its_parts_are_where_libfmq_puts_them() {
        let part = |offset, len| Part { offset, len };
        let command = queue(12);
        assert_eq!(
            command.parts(),
            [part(0, 8), part(8, 8), part(16, 12), part(32, 4)]
        );
        let data = MessageQueue::new(b"data", 4096, false).unwrap();
        assert_eq!(data.parts(), [part(0, 8), part(8, 8), part(16, 4096)]);
        let file = data.file();
        assert!(file.host().unwrap().is_memory_object());
        let none = MessageQueue::new(b"none", 0, false);
        assert_eq!(none.unwrap_err(), Errno::EINVAL);
    }

    #[test]
    fn what_is_written_is_read_in_order_around_the_ring() {
        let queue = queue(8);
        let mut read = [0; 5];
        for turn in 0..20u8 {
            let message = [turn, 1, 2, 3, 4 + turn];
            assert!(queue.write(&message));
            assert_eq!(queue.readable(), 5);
            assert!(!queue.write(&message), "there is room for 3 more");
            assert!(queue.read(&mut read));
            assert_eq!(read, message);
            assert!(!queue.read(&mut read), "it is empty");
        }
        assert!(queue.write(&[7; 8]), "all of it can be used");
        assert_eq!(queue.discard(3), 3);
        assert_eq!(queue.discard(100), 5);
        assert_eq!(queue.readable(), 0);
    }

    #[test]
    fn counters_that_make_no_sense_leave_nothing_to_read() {
        let queue = queue(8);
        for (read, written) in [(0, 9), (1, 0), (u64::MAX, 100)] {
            queue.counter(READ_AT).store(read, Ordering::Relaxed);
            queue.counter(WRITE_AT).store(written, Ordering::Relaxed);
            assert_eq!(queue.readable(), 0);
            assert!(!queue.read(&mut [0; 4]));
            assert_eq!(queue.discard(4), 0);
        }
        // Past the end of what they can count, they still do.
        queue.counter(READ_AT).store(u64::MAX, Ordering::Relaxed);
        queue.counter(WRITE_AT).store(u64::MAX, Ordering::Relaxed);
        assert!(queue.write(&[1, 2, 3]));
        assert_eq!(queue.readable(), 3);
    }

    /// Waits for `done`, for a few seconds at most.
    fn until(done: impl Fn() -> bool) {
        let limit = Instant::now() + LIMIT;
        while !done() {
            assert!(Instant::now() < limit, "it takes too long");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);

    /// A thread that reads 4 bytes from `queue`, waiting for them until
    /// `ended`, and where what it read, if it did, arrives. Nothing waits for
    /// the thread, so a test can fail while it is stuck.
    fn reader(
        kernel: &Arc<Kernel>,
        queue: &Arc<MessageQueue>,
        ended: &Arc<AtomicBool>,
    ) -> Receiver<Option<[u8; 4]>> {
        let (give, take) = channel();
        let (kernel, queue, ended) = (Arc::clone(kernel), Arc::clone(queue), Arc::clone(ended));
        std::thread::spawn(move || {
            let mut read = [0; 4];
            let all = queue.read_waiting(&kernel, &mut read, || ended.load(Ordering::Relaxed));
            let _ = give.send(all.then_some(read));
        });
        take
    }

    #[test]
    fn a_read_waits_for_a_write_and_each_tells_the_other() {
        let (kernel, queue) = (Kernel::new(), Arc::new(queue(4)));
        let word = || queue.event().load(Ordering::Relaxed);
        // Written to and read from before, and empty now.
        queue.event().store(NOT_EMPTY + NOT_FULL, Ordering::Relaxed);
        let read = reader(&kernel, &queue, &Arc::default());
        until(|| !kernel.shared_futexes().is_empty());
        assert_eq!(word(), NOT_FULL);
        assert!(queue.write_waking(&kernel, &[1, 2, 3, 4]));
        assert_eq!(read.recv_timeout(LIMIT), Ok(Some([1, 2, 3, 4])));
        assert_eq!(word(), NOT_EMPTY + NOT_FULL);
        assert!(kernel.shared_futexes().is_empty());
        // The reader says so where it had not.
        queue.event().store(0, Ordering::Relaxed);
        assert!(queue.write(&[0; 4]));
        let read = reader(&kernel, &queue, &Arc::default());
        assert_eq!(read.recv_timeout(LIMIT), Ok(Some([0; 4])));
        assert_eq!(word(), NOT_FULL);
        // Full, it takes nothing and tells no one.
        queue.event().store(0, Ordering::Relaxed);
        assert!(queue.write(&[0; 4]));
        assert!(!queue.write_waking(&kernel, &[0; 4]));
        assert_eq!(word(), 0);
    }

    #[test]
    fn a_read_that_waits_can_be_stopped() {
        let (kernel, queue) = (Kernel::new(), Arc::new(queue(4)));
        let ended = Arc::new(AtomicBool::new(false));
        let read = reader(&kernel, &queue, &ended);
        until(|| !kernel.shared_futexes().is_empty());
        // Woken for nothing, it waits on.
        queue.stop(&kernel);
        until(|| !kernel.shared_futexes().is_empty());
        ended.store(true, Ordering::Relaxed);
        queue.stop(&kernel);
        assert_eq!(read.recv_timeout(LIMIT), Ok(None));
    }

    #[test]
    fn a_wait_begins_only_if_nothing_happened() {
        let queue = queue(4);
        assert!(queue.is_quiet(0, false));
        assert!(!queue.is_quiet(0, true));
        assert!(!queue.is_quiet(NOT_EMPTY, false));
        assert!(!queue.is_quiet(NOT_EMPTY, true));
    }

    #[test]
    fn a_message_past_the_end_goes_on_at_the_start() {
        let queue = queue(8);
        assert_eq!(queue.pieces(0, 8), [(RING_AT, 8), (RING_AT, 0)]);
        assert_eq!(queue.pieces(13, 5), [(RING_AT + 5, 3), (RING_AT, 2)]);
        assert_eq!(queue.pieces(13, 2), [(RING_AT + 5, 2), (RING_AT, 0)]);
    }

    #[test]
    fn a_queue_with_no_word_wakes_no_one() {
        let kernel = Kernel::new();
        let queue = MessageQueue::new(b"data", 4, false).unwrap();
        assert!(queue.write_waking(&kernel, &[0; 4]));
        assert_eq!(queue.event().load(Ordering::Relaxed), 0);
    }
}
