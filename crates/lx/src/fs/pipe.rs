//! Pipes, implemented in the runtime rather than on host pipes: a host
//! `read` would block the runtime thread while it holds the process lock,
//! which the writer (another guest thread) needs.
//!
//! The semantics are Linux's (`pipe(7)`): a 64 KiB buffer, unless asked for another; reading an empty
//! pipe with no writers left returns end of file; writing with no readers
//! left fails with `EPIPE` (the caller also raises `SIGPIPE`); a write of
//! at most [`PIPE_BUF`] bytes goes in whole or not at all.
//!
//! Operations never block here: they report `EAGAIN` when they would, and
//! the system call layer either returns that (`O_NONBLOCK`) or waits for
//! the pipe's [`WaitQueue`] and tries again.
//!
//! A named pipe (`fifo(7)`) is one of these too, for as long as it is open
//! anywhere: see [`Fifo`].

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use super::file::{OpenFile, OpenFlags};
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// Writes up to this size are atomic.
pub const PIPE_BUF: usize = 4096;
/// The buffer size a pipe starts with, Linux's default of 16 pages.
pub(crate) const CAPACITY: usize = 16 * 4096;
/// The largest a program without `CAP_SYS_RESOURCE` may ask for, Linux's
/// default for `/proc/sys/fs/pipe-max-size`.
pub(crate) const MAX_CAPACITY: usize = 1 << 20;

#[derive(Debug, Default)]
struct State {
    buffer: VecDeque<u8>,
    /// How many bytes the buffer may hold.
    capacity: usize,
    readers: usize,
    writers: usize,
    /// How often it was opened for reading, and for writing, by name.
    read_opens: u64,
    write_opens: u64,
    queue: WaitQueue,
    /// Those that opened one end and wait for somebody to open the other.
    openers: WaitQueue,
}

impl State {
    /// How many more bytes fit.
    fn room(&self) -> usize {
        // `splice` may have put more in.
        self.capacity.saturating_sub(self.buffer.len())
    }
}

/// A pipe's shared state.
#[derive(Debug)]
struct Pipe {
    state: Mutex<State>,
    /// The inode number `fstat` and `/proc/self/fd` show.
    ino: u64,
}

impl Pipe {
    /// An empty one, with this many readers and writers each.
    fn new(ends: usize) -> Arc<Self> {
        static NEXT_INO: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            state: Mutex::new(State {
                capacity: CAPACITY,
                readers: ends,
                writers: ends,
                ..State::default()
            }),
            ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One end of a pipe. Dropping the last description of an end closes it.
#[derive(Debug)]
pub struct PipeEnd {
    pipe: Arc<Pipe>,
    read: bool,
    write: bool,
    /// The file that names it, if one does.
    file: Option<Arc<OpenFile>>,
    /// The opens for writing there had been when this was opened without
    /// waiting for a writer: that none is left is not told before one came.
    unmet: Option<u64>,
}

/// A named pipe, which exists while it is open: what is in it goes when the
/// last end does.
#[derive(Debug, Default)]
pub(crate) struct Fifo(Weak<Pipe>);

/// An end of a named pipe that waits for somebody to open the other.
#[derive(Debug)]
pub(crate) struct Opening {
    end: PipeEnd,
    /// The opens of the other end there had been.
    met: u64,
}

impl Opening {
    /// The end, once the other was opened, if only for a moment. Until then
    /// the next open wakes `waiter`.
    pub(crate) fn finish(self, waiter: &Arc<Waiter>) -> Result<PipeEnd, Self> {
        let mut state = self.end.pipe.lock();
        let opens = if self.end.write {
            state.read_opens
        } else {
            state.write_opens
        };
        if opens == self.met {
            state.openers.add(waiter, u32::MAX);
            drop(state);
            return Err(self);
        }
        drop(state);
        Ok(self.end)
    }
}

impl Fifo {
    /// Whether it is open.
    pub(crate) fn is_open(&self) -> bool {
        self.0.strong_count() > 0
    }

    /// Opens `file`, which names it, as `flags` say: the end, or one that
    /// has to wait for the other. `ENXIO` for one to write to that nobody
    /// reads, if it is not to wait.
    pub(crate) fn open(
        &mut self,
        file: Arc<OpenFile>,
        flags: OpenFlags,
    ) -> Result<Result<PipeEnd, Opening>, Errno> {
        let (read, write) = match flags.access() {
            OpenFlags::RDONLY => (true, false),
            OpenFlags::WRONLY => (false, true),
            OpenFlags::RDWR => (true, true),
            _ => return Err(Errno::EINVAL),
        };
        let waits = !flags.has(OpenFlags::NONBLOCK);
        let pipe = self.0.upgrade().unwrap_or_else(|| Pipe::new(0));
        let mut state = pipe.lock();
        if write && !read && !waits && state.readers == 0 {
            return Err(Errno::ENXIO);
        }
        state.readers += usize::from(read);
        state.writers += usize::from(write);
        state.read_opens += u64::from(read);
        state.write_opens += u64::from(write);
        state.openers.notify(u32::MAX);
        let alone = if write {
            state.readers == 0
        } else {
            state.writers == 0
        };
        let met = if write {
            state.read_opens
        } else {
            state.write_opens
        };
        drop(state);
        self.0 = Arc::downgrade(&pipe);
        let end = PipeEnd {
            pipe,
            read,
            write,
            file: Some(file),
            unmet: (alone && !waits).then_some(met),
        };
        Ok(if alone && waits {
            Err(Opening { end, met })
        } else {
            Ok(end)
        })
    }
}

/// Makes a pipe, returning its read and write ends.
pub fn pipe() -> (PipeEnd, PipeEnd) {
    let pipe = Pipe::new(1);
    let end = |write: bool| PipeEnd {
        pipe: Arc::clone(&pipe),
        read: !write,
        write,
        file: None,
        unmet: None,
    };
    (end(false), end(true))
}

impl PipeEnd {
    /// Whether this is the write end.
    pub fn is_write_end(&self) -> bool {
        self.write
    }

    /// The file that names the pipe, if one does.
    pub fn file(&self) -> Option<&Arc<OpenFile>> {
        self.file.as_ref()
    }

    /// The pipe's inode number.
    pub fn ino(&self) -> u64 {
        self.pipe.ino
    }

    /// How many bytes are waiting to be read, seen from either end.
    pub fn available(&self) -> usize {
        self.pipe.lock().buffer.len()
    }

    /// How many bytes the pipe holds (`F_GETPIPE_SZ`).
    pub fn capacity(&self) -> usize {
        self.pipe.lock().capacity
    }

    /// Has the pipe hold `capacity` bytes, or fails with `EBUSY` if more are
    /// in it already.
    pub(crate) fn set_capacity(&self, capacity: usize) -> Result<(), Errno> {
        let mut state = self.pipe.lock();
        if state.buffer.len() > capacity {
            return Err(Errno::EBUSY);
        }
        state.capacity = capacity;
        state.queue.notify(events::OUT);
        Ok(())
    }

    /// Reads into `buf`: some bytes, 0 at end of file, or `EAGAIN` if the
    /// pipe is empty but has writers.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.read {
            return Err(Errno::EBADF);
        }
        let mut state = self.pipe.lock();
        if state.buffer.is_empty() {
            return if state.writers == 0 {
                Ok(0)
            } else {
                Err(Errno::EAGAIN)
            };
        }
        let n = buf.len().min(state.buffer.len());
        for (slot, byte) in buf.iter_mut().zip(state.buffer.drain(..n)) {
            *slot = byte;
        }
        state.queue.notify(events::OUT);
        Ok(n)
    }

    /// Writes from `data`: as much as fits, or nothing (`EAGAIN`) if the
    /// pipe is full or, for an `atomic` write, has less room than `data`.
    /// `EPIPE` if no reader is left.
    pub fn write(&self, data: &[u8], atomic: bool) -> Result<usize, Errno> {
        if !self.write {
            return Err(Errno::EBADF);
        }
        let mut state = self.pipe.lock();
        if state.readers == 0 {
            return Err(Errno::EPIPE);
        }
        let room = state.room();
        if room == 0 || (atomic && room < data.len()) {
            return Err(Errno::EAGAIN);
        }
        let n = data.len().min(room);
        state.buffer.extend(&data[..n]);
        state.queue.notify(events::IN);
        Ok(n)
    }

    /// How many more bytes fit, or `EPIPE` if no reader is left.
    pub(crate) fn room(&self) -> Result<usize, Errno> {
        let state = self.pipe.lock();
        if state.readers == 0 {
            return Err(Errno::EPIPE);
        }
        Ok(state.room())
    }

    /// Whether the two are ends of one pipe.
    pub(crate) fn same_pipe(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pipe, &other.pipe)
    }

    /// Puts in all of `data`, for which there was room when it was read from
    /// elsewhere: it is nowhere else now.
    pub(crate) fn put(&self, data: &[u8]) {
        let mut state = self.pipe.lock();
        state.buffer.extend(data);
        state.queue.notify(events::IN);
    }

    /// Puts `data`, just read, back to be read next.
    pub(crate) fn put_back(&self, data: &[u8]) {
        let mut state = self.pipe.lock();
        for &byte in data.iter().rev() {
            state.buffer.push_front(byte);
        }
        state.queue.notify(events::IN);
    }

    /// The end's readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        self.readiness(&self.pipe.lock(), 1)
    }

    /// The end's readiness, counting it writable with `room` bytes free.
    fn readiness(&self, state: &State, room: usize) -> u32 {
        let mut ready = 0;
        if self.write {
            ready |= match state.readers {
                0 => events::OUT | events::WRNORM | events::ERR,
                _ if state.room() >= room => events::OUT | events::WRNORM,
                _ => 0,
            };
        }
        if self.read {
            if !state.buffer.is_empty() {
                ready |= events::IN | events::RDNORM;
            }
            if state.writers == 0 && self.unmet != Some(state.write_opens) {
                ready |= events::HUP;
            }
        }
        ready
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has: the caller looked before queueing it, and a peer in
    /// another process may have changed the pipe in between, notifying no
    /// one.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.wait_for_room(waiter, wanted, 1);
    }

    /// Like [`PipeEnd::wait`], counting the write end ready only when at least
    /// `room` bytes are free (for atomic writes up to `PIPE_BUF`).
    pub fn wait_for_room(&self, waiter: &Arc<Waiter>, wanted: u32, room: usize) {
        let (state, watched) = self.watch_locked(waiter, wanted);
        if self.readiness(&state, room) & watched != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        drop(self.watch_locked(waiter, wanted));
    }

    /// Queues `waiter`, and returns the pipe, still locked, and what it
    /// watches.
    fn watch_locked(&self, waiter: &Arc<Waiter>, wanted: u32) -> (MutexGuard<'_, State>, u32) {
        let watched = events::watched(wanted);
        let mut state = self.pipe.lock();
        state.queue.add(waiter, watched);
        (state, watched)
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.pipe.lock();
        if self.write {
            state.writers -= 1;
            if state.writers == 0 {
                // Readers see end of file.
                state.queue.notify(events::IN | events::HUP);
            }
        }
        if self.read {
            state.readers -= 1;
            if state.readers == 0 {
                state.queue.notify(events::OUT | events::ERR);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    #[test]
    fn bytes_flow_in_order_until_the_writer_closes() {
        let (r, w) = pipe();
        assert_eq!(r.read(&mut [0; 4]), Err(Errno::EAGAIN), "empty");
        assert_eq!(w.write(b"hello", true), Ok(5));
        assert_eq!(w.write(b" world", true), Ok(6));
        let mut buf = [0; 8];
        assert_eq!(r.read(&mut buf), Ok(8));
        assert_eq!(&buf, b"hello wo");
        assert_eq!(r.read(&mut buf), Ok(3));
        assert_eq!(&buf[..3], b"rld");
        drop(w);
        assert_eq!(r.read(&mut buf), Ok(0), "end of file");
        assert_eq!(r.poll(), events::HUP);
    }

    #[test]
    fn a_full_pipe_takes_what_fits_and_atomic_writes_go_in_whole() {
        let (r, w) = pipe();
        let big = vec![7u8; CAPACITY + 100];
        assert_eq!(w.write(&big, false), Ok(CAPACITY));
        assert_eq!(w.poll(), 0, "full");
        assert_eq!(w.write(b"x", false), Err(Errno::EAGAIN));
        let mut buf = vec![0; 100];
        assert_eq!(r.read(&mut buf), Ok(100));
        // 100 bytes free: a 200-byte atomic write must wait; a non-atomic one
        // takes 100.
        assert_eq!(w.write(&[1; 200], true), Err(Errno::EAGAIN));
        assert_eq!(w.write(&[1; 200], false), Ok(100));
    }

    #[test]
    fn writing_without_readers_is_a_broken_pipe() {
        let (r, w) = pipe();
        drop(r);
        assert_eq!(w.write(b"x", true), Err(Errno::EPIPE));
        assert_eq!(w.poll(), events::OUT | events::WRNORM | events::ERR);
        assert_eq!(w.read(&mut [0]), Err(Errno::EBADF), "wrong end");
    }

    #[test]
    fn waiters_wake_for_what_they_wait_for() {
        let (r, w) = pipe();
        let (reader, writer) = (Arc::new(Waiter::new()), Arc::new(Waiter::new()));
        r.wait(&reader, events::IN);
        w.write(&[1; CAPACITY - 1], false).unwrap();
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
        w.watch(&writer, events::OUT);
        w.write(b"x", true).unwrap();
        assert_eq!(writer.ended(), None, "writing does not make room");
        r.read(&mut [0]).unwrap();
        assert_eq!(writer.ended(), Some(WaitEnd::Woken));
        // Closing the write end wakes a reader with end of file.
        let reader = Arc::new(Waiter::new());
        r.wait(&reader, events::IN);
        drop(w);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn a_waiter_queued_after_a_change_is_woken_at_once() {
        // The change came from another process between the caller's try
        // and its wait, and notified no one.
        let (r, w) = pipe();
        w.write(b"x", true).unwrap();
        let reader = Arc::new(Waiter::new());
        r.watch(&reader, events::IN);
        assert_eq!(reader.ended(), None, "watching sees changes only");
        r.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken), "data came first");

        // `wait` matches `poll`: a single free byte is writable for poll and
        // non-atomic writes, while `wait_for_room` checks the exact atomic size.
        w.write(&[1; CAPACITY], false).unwrap();
        let full = Arc::new(Waiter::new());
        w.wait(&full, events::OUT);
        assert_eq!(full.ended(), None, "full pipe");
        r.read(&mut [0; 1]).unwrap();
        assert_eq!(full.ended(), Some(WaitEnd::Woken));
        let poll_writer = Arc::new(Waiter::new());
        w.wait(&poll_writer, events::OUT);
        assert_eq!(poll_writer.ended(), Some(WaitEnd::Woken), "1 byte free");

        r.read(&mut [0; PIPE_BUF - 2]).unwrap();
        let writer = Arc::new(Waiter::new());
        w.wait_for_room(&writer, events::OUT, PIPE_BUF);
        assert_eq!(writer.ended(), None, "less than PIPE_BUF free");
        r.read(&mut [0; 1]).unwrap();
        assert_eq!(writer.ended(), Some(WaitEnd::Woken));
        let writer = Arc::new(Waiter::new());
        w.wait_for_room(&writer, events::OUT, PIPE_BUF);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken), "PIPE_BUF free");

        // A peer gone first is reported too.
        drop(r);
        let writer = Arc::new(Waiter::new());
        w.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken), "no reader left");
        let (r, w) = pipe();
        drop(w);
        let reader = Arc::new(Waiter::new());
        r.wait(&reader, events::IN);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken), "no writer left");
    }

    #[test]
    fn a_closed_peer_wakes_whatever_was_asked_for() {
        // Errors and hang-ups are always watched, as on Linux.
        for (wanted, close_reader) in [
            (0, false),
            (events::HUP, false),
            (0, true),
            (events::ERR, true),
            (events::OUT, true),
        ] {
            let (r, w) = pipe();
            let waiter = Arc::new(Waiter::new());
            if close_reader {
                w.write(&[1; CAPACITY], false).unwrap();
                w.watch(&waiter, wanted);
                drop(r);
            } else {
                r.watch(&waiter, wanted);
                drop(w);
            }
            assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "{wanted:#x}");
        }
        // A full pipe with no reader left is ready for its writer.
        let (r, w) = pipe();
        w.write(&[1; CAPACITY], false).unwrap();
        drop(r);
        let writer = Arc::new(Waiter::new());
        w.wait(&writer, events::OUT);
        assert_eq!(writer.ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn a_named_pipe_hangs_up_only_after_a_writer() {
        let dir = crate::fs::testing::TempDir::new();
        let host = dir.path().join("fifo");
        let name = std::ffi::CString::new(host.to_str().unwrap()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let resolved = crate::fs::Resolved {
            guest: b"/fifo".to_vec(),
            host,
            kept: None,
        };
        let mut fifo = Fifo::default();
        let mut open = |access| {
            let flags = OpenFlags(access | OpenFlags::NONBLOCK);
            let file = OpenFile::named_pipe(&resolved, flags).unwrap();
            fifo.open(Arc::new(file), flags).unwrap().unwrap()
        };
        let read = open(OpenFlags::RDONLY);
        assert_eq!(read.poll(), 0, "no writer came yet");
        assert_eq!(read.read(&mut [0; 4]), Ok(0));
        let write = open(OpenFlags::WRONLY);
        assert_eq!(read.read(&mut [0; 4]), Err(Errno::EAGAIN));
        assert_eq!(write.write(b"left", true), Ok(4));
        drop(write);
        assert_eq!(read.poll(), events::IN | events::RDNORM | events::HUP);
        assert_eq!(read.read(&mut [0; 9]), Ok(4));
        assert_eq!(read.poll(), events::HUP);
        // Another reader has seen none.
        assert_eq!(open(OpenFlags::RDONLY).poll(), 0);
        // For both, it is ready for both.
        drop(read);
        let both = open(OpenFlags::RDWR);
        assert_eq!(both.poll(), events::OUT | events::WRNORM);
        assert_eq!(both.write(b"x", true), Ok(1));
        assert_eq!(
            both.poll(),
            events::IN | events::RDNORM | events::OUT | events::WRNORM
        );
        // Only the last end to go of its kind is news to the others.
        let [reader, writer] = [OpenFlags::RDONLY, OpenFlags::WRONLY].map(&mut open);
        let waits = |end: &PipeEnd, wanted| {
            let waiter = Arc::new(Waiter::new());
            end.wait(&waiter, wanted);
            waiter
        };
        assert_eq!(both.read(&mut [0; 9]), Ok(1));
        let (hears, sees) = (waits(&both, events::HUP), waits(&both, events::ERR));
        drop((reader, writer));
        assert_eq!((hears.ended(), sees.ended()), (None, None));
        // What is in it goes with the last end.
        drop(both);
        assert!(!fifo.is_open());
    }
}
