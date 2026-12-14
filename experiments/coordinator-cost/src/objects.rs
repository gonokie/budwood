//! The kernel objects the coordinator holds, the requests that reach them,
//! and their wire format. The same code serves calls made in-process and
//! calls that crossed from a worker, so the difference between the two is
//! the transport alone.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Op {
    /// Nothing: the bare round trip.
    Null = 0,
    /// Appends the data to pipe `object`; answers the bytes written.
    PipeWrite = 1,
    /// Takes up to `want` bytes from pipe `object`, waiting for at least
    /// one; answers the bytes read.
    PipeRead = 2,
    /// Waits while futex `object` still has the value `value`.
    FutexWait = 3,
    /// Bumps futex `object`'s value and wakes its waiters.
    FutexWake = 4,
    /// Binder's `BINDER_WRITE_READ` in one call: writes the data to pipe
    /// `object`, then reads up to `want` bytes from pipe `value`.
    WriteRead = 5,
    /// Ends the serving thread.
    Quit = 6,
}

impl Op {
    const ALL: [Self; 7] = [
        Self::Null,
        Self::PipeWrite,
        Self::PipeRead,
        Self::FutexWait,
        Self::FutexWake,
        Self::WriteRead,
        Self::Quit,
    ];

    fn from_u32(n: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|op| *op as u32 == n)
    }
}

/// A request, as it crosses between processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) op: Op,
    pub(crate) object: u32,
    /// The length of the data that follows, for a write.
    pub(crate) len: u32,
    /// The most to read, for a read.
    pub(crate) want: u32,
    pub(crate) value: u64,
}

impl Request {
    pub(crate) const SIZE: usize = 24;

    /// A request with no data and nothing to read.
    pub(crate) const fn new(op: Op, object: u32, value: u64) -> Self {
        Self {
            op,
            object,
            len: 0,
            want: 0,
            value,
        }
    }

    /// The request, with `len` bytes of data to write.
    pub(crate) const fn writing(self, len: u32) -> Self {
        Self { len, ..self }
    }

    /// The request, reading at most `want` bytes.
    pub(crate) const fn reading(self, want: u32) -> Self {
        Self { want, ..self }
    }

    pub(crate) fn encode(&self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[0..4].copy_from_slice(&(self.op as u32).to_le_bytes());
        bytes[4..8].copy_from_slice(&self.object.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.len.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.want.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.value.to_le_bytes());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8; Self::SIZE]) -> Option<Self> {
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let mut value = [0; 8];
        value.copy_from_slice(&bytes[16..24]);
        Some(Self {
            op: Op::from_u32(word(0))?,
            object: word(4),
            len: word(8),
            want: word(12),
            value: u64::from_le_bytes(value),
        })
    }

    /// How many bytes of data follow the request on the wire.
    pub(crate) fn data_len(&self) -> usize {
        match self.op {
            Op::PipeWrite | Op::WriteRead => self.len as usize,
            _ => 0,
        }
    }
}

/// One object: a pipe's bytes or a futex's value, with its own lock and
/// wait queue, so that callers on different objects do not contend.
#[derive(Debug, Default)]
struct Object {
    state: Mutex<ObjectState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct ObjectState {
    bytes: VecDeque<u8>,
    value: u64,
}

impl Object {
    fn lock(&self) -> MutexGuard<'_, ObjectState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, guard: MutexGuard<'a, ObjectState>) -> MutexGuard<'a, ObjectState> {
        self.changed
            .wait(guard)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The shared objects, by ID. The table's lock is held only to find one.
#[derive(Debug, Default)]
pub(crate) struct Objects {
    table: RwLock<HashMap<u32, Arc<Object>>>,
}

impl Objects {
    fn object(&self, id: u32) -> Arc<Object> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(object) = table.get(&id) {
            return Arc::clone(object);
        }
        drop(table);
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(table.entry(id).or_default())
    }

    /// Carries out `request`, with `data` its data; puts any data read in
    /// `out` and answers the result.
    pub(crate) fn handle(&self, request: Request, data: &[u8], out: &mut Vec<u8>) -> i64 {
        out.clear();
        match request.op {
            Op::Null | Op::Quit => 0,
            Op::PipeWrite => self.write(request.object, data),
            Op::PipeRead => self.read(request.object, request.want as usize, out),
            Op::FutexWait => {
                let futex = self.object(request.object);
                let mut state = futex.lock();
                while state.value == request.value {
                    state = futex.wait(state);
                }
                0
            }
            Op::FutexWake => {
                let futex = self.object(request.object);
                futex.lock().value += 1;
                futex.changed.notify_all();
                0
            }
            Op::WriteRead => {
                let from = u32::try_from(request.value).unwrap_or(u32::MAX);
                self.write(request.object, data);
                self.read(from, request.want as usize, out)
            }
        }
    }

    fn write(&self, pipe: u32, data: &[u8]) -> i64 {
        let pipe = self.object(pipe);
        pipe.lock().bytes.extend(data);
        pipe.changed.notify_all();
        i64::try_from(data.len()).unwrap_or(i64::MAX)
    }

    fn read(&self, pipe: u32, most: usize, out: &mut Vec<u8>) -> i64 {
        if most == 0 {
            return 0;
        }
        let pipe = self.object(pipe);
        let mut state = pipe.lock();
        while state.bytes.is_empty() {
            state = pipe.wait(state);
        }
        let n = most.min(state.bytes.len());
        out.extend(state.bytes.drain(..n));
        i64::try_from(n).unwrap_or(i64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn requests_cross_the_wire() {
        for op in Op::ALL {
            let request = Request::new(op, 7, u64::MAX - 1).writing(4096).reading(512);
            assert_eq!(Request::decode(&request.encode()), Some(request));
        }
        let mut bad = Request::new(Op::Null, 0, 0).encode();
        bad[0] = 99;
        assert_eq!(Request::decode(&bad), None);
    }

    #[test]
    fn data_follows_writes_only() {
        assert_eq!(Request::new(Op::PipeWrite, 1, 0).writing(9).data_len(), 9);
        assert_eq!(
            Request::new(Op::WriteRead, 1, 2)
                .writing(9)
                .reading(4)
                .data_len(),
            9
        );
        assert_eq!(Request::new(Op::PipeRead, 1, 0).reading(9).data_len(), 0);
        assert_eq!(Request::new(Op::FutexWait, 1, 9).data_len(), 0);
    }

    #[test]
    fn a_pipe_keeps_order_and_waits() {
        let objects = Arc::new(Objects::default());
        let mut out = Vec::new();
        assert_eq!(
            objects.handle(
                Request::new(Op::PipeWrite, 1, 0).writing(3),
                b"abc",
                &mut out
            ),
            3
        );
        assert_eq!(
            objects.handle(Request::new(Op::PipeRead, 1, 0).reading(2), &[], &mut out),
            2
        );
        assert_eq!(out, b"ab");
        assert_eq!(
            objects.handle(Request::new(Op::PipeRead, 1, 0).reading(9), &[], &mut out),
            1
        );
        assert_eq!(out, b"c");
        assert_eq!(
            objects.handle(Request::new(Op::PipeRead, 1, 0), &[], &mut out),
            0
        );

        // An empty pipe's reader waits for the writer.
        let reader = {
            let objects = Arc::clone(&objects);
            thread::spawn(move || {
                let mut out = Vec::new();
                objects.handle(Request::new(Op::PipeRead, 1, 0).reading(9), &[], &mut out);
                out
            })
        };
        thread::sleep(Duration::from_millis(20));
        assert!(!reader.is_finished());
        objects.handle(
            Request::new(Op::PipeWrite, 1, 0).writing(2),
            b"de",
            &mut out,
        );
        assert_eq!(reader.join().unwrap(), b"de");
    }

    #[test]
    fn write_read_writes_one_pipe_and_reads_another() {
        let objects = Objects::default();
        let mut out = Vec::new();
        objects.handle(
            Request::new(Op::PipeWrite, 2, 0).writing(5),
            b"reply",
            &mut out,
        );
        let request = Request::new(Op::WriteRead, 1, 2).writing(4).reading(4);
        assert_eq!(objects.handle(request, b"call", &mut out), 4);
        assert_eq!(out, b"repl");
        assert_eq!(
            objects.handle(Request::new(Op::PipeRead, 1, 0).reading(9), &[], &mut out),
            4
        );
        assert_eq!(out, b"call");
    }

    #[test]
    fn a_futex_waits_until_woken() {
        let objects = Arc::new(Objects::default());
        let mut out = Vec::new();
        // The value is not the expected one: no wait.
        assert_eq!(
            objects.handle(Request::new(Op::FutexWait, 3, 1), &[], &mut out),
            0
        );
        let waiter = {
            let objects = Arc::clone(&objects);
            thread::spawn(move || {
                objects.handle(Request::new(Op::FutexWait, 3, 0), &[], &mut Vec::new())
            })
        };
        thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished());
        objects.handle(Request::new(Op::FutexWake, 3, 0), &[], &mut out);
        assert_eq!(waiter.join().unwrap(), 0);
        // Now 1 is the value: waiting for it to change from 0 returns.
        assert_eq!(
            objects.handle(Request::new(Op::FutexWait, 3, 0), &[], &mut out),
            0
        );
    }

    #[test]
    fn null_and_quit_do_nothing() {
        let objects = Objects::default();
        let mut out = vec![1];
        assert_eq!(
            objects.handle(Request::new(Op::Null, 0, 0), &[], &mut out),
            0
        );
        assert!(out.is_empty());
        assert_eq!(
            objects.handle(Request::new(Op::Quit, 0, 0), &[], &mut out),
            0
        );
    }
}
