//! Pipes, implemented in the runtime rather than on host pipes: a host
//! `read` would block the runtime thread while it holds the process lock,
//! which the writer (another guest thread) needs.
//!
//! The semantics are Linux's (`pipe(7)`): a 64 KiB buffer; reading an empty
//! pipe with no writers left returns end of file; writing with no readers
//! left fails with `EPIPE` (the caller also raises `SIGPIPE`); a write of
//! at most [`PIPE_BUF`] bytes goes in whole or not at all.
//!
//! Operations never block here: they report `EAGAIN` when they would, and
//! the system call layer either returns that (`O_NONBLOCK`) or waits for
//! the pipe's [`WaitQueue`] and tries again.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// Writes up to this size are atomic.
pub const PIPE_BUF: usize = 4096;
/// The buffer size, Linux's default of 16 pages.
const CAPACITY: usize = 16 * 4096;

#[derive(Debug, Default)]
struct State {
    buffer: VecDeque<u8>,
    readers: usize,
    writers: usize,
    queue: WaitQueue,
}

/// A pipe's shared state.
#[derive(Debug)]
struct Pipe {
    state: Mutex<State>,
    /// The inode number `fstat` and `/proc/self/fd` show.
    ino: u64,
}

impl Pipe {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One end of a pipe. Dropping the last description of an end closes it.
#[derive(Debug)]
pub struct PipeEnd {
    pipe: Arc<Pipe>,
    write: bool,
}

/// Makes a pipe, returning its read and write ends.
pub fn pipe() -> (PipeEnd, PipeEnd) {
    static NEXT_INO: AtomicU64 = AtomicU64::new(1);
    let pipe = Arc::new(Pipe {
        state: Mutex::new(State {
            readers: 1,
            writers: 1,
            ..State::default()
        }),
        ino: NEXT_INO.fetch_add(1, Ordering::Relaxed),
    });
    let read = PipeEnd {
        pipe: Arc::clone(&pipe),
        write: false,
    };
    (read, PipeEnd { pipe, write: true })
}

impl PipeEnd {
    /// Whether this is the write end.
    pub fn is_write_end(&self) -> bool {
        self.write
    }

    /// The pipe's inode number.
    pub fn ino(&self) -> u64 {
        self.pipe.ino
    }

    /// Reads into `buf`: some bytes, 0 at end of file, or `EAGAIN` if the
    /// pipe is empty but has writers.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.write {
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
        let room = CAPACITY - state.buffer.len();
        if room == 0 || (atomic && room < data.len()) {
            return Err(Errno::EAGAIN);
        }
        let n = data.len().min(room);
        state.buffer.extend(&data[..n]);
        state.queue.notify(events::IN);
        Ok(n)
    }

    /// The end's readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        let state = self.pipe.lock();
        if self.write {
            match state.readers {
                0 => events::OUT | events::WRNORM | events::ERR,
                _ if state.buffer.len() < CAPACITY => events::OUT | events::WRNORM,
                _ => 0,
            }
        } else {
            let data = if state.buffer.is_empty() {
                0
            } else {
                events::IN | events::RDNORM
            };
            let hangup = if state.writers == 0 { events::HUP } else { 0 };
            data | hangup
        }
    }

    /// Wakes `waiter` when any of `wanted` may have happened.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        // A closed peer is always reported, as Linux does.
        self.pipe
            .lock()
            .queue
            .add(waiter, wanted | events::ERR | events::HUP);
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        let mut state = self.pipe.lock();
        if self.write {
            state.writers -= 1;
            // Readers see end of file.
            state.queue.notify(events::IN | events::HUP);
        } else {
            state.readers -= 1;
            state.queue.notify(events::OUT | events::ERR);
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
        w.wait(&writer, events::OUT);
        w.write(b"x", true).unwrap();
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
        assert_eq!(writer.ended(), None, "writing does not make room");
        r.read(&mut [0]).unwrap();
        assert_eq!(writer.ended(), Some(WaitEnd::Woken));
        // Closing the write end wakes a reader with end of file.
        let reader = Arc::new(Waiter::new());
        r.wait(&reader, events::IN);
        drop(w);
        assert_eq!(reader.ended(), Some(WaitEnd::Woken));
    }
}
