//! How a request reaches the objects: a direct call in-process, a Unix
//! socket, or a slot of shared memory with a wake-up.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use vm_memory::memory::Mapping;

use crate::objects::{Objects, Op, Request};

/// The client end of a transport.
pub(crate) trait Transport {
    /// Sends `request` with `data` and waits for the answer: the result,
    /// and in `out` any data read.
    fn call(&mut self, request: Request, data: &[u8], out: &mut Vec<u8>) -> io::Result<i64>;
}

/// A direct call, as within one process.
#[derive(Debug)]
pub(crate) struct Local(pub(crate) Arc<Objects>);

impl Transport for Local {
    fn call(&mut self, request: Request, data: &[u8], out: &mut Vec<u8>) -> io::Result<i64> {
        Ok(self.0.handle(request, data, out))
    }
}

/// An answer's header on a socket: the result, then the data's length.
const ANSWER_SIZE: usize = 16;

/// A Unix stream socket to the coordinator.
#[derive(Debug)]
pub(crate) struct Socket {
    stream: UnixStream,
    buffer: Vec<u8>,
}

impl Socket {
    pub(crate) fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }
}

impl Transport for Socket {
    fn call(&mut self, request: Request, data: &[u8], out: &mut Vec<u8>) -> io::Result<i64> {
        // The request and its data in one write.
        self.buffer.clear();
        self.buffer.extend_from_slice(&request.encode());
        self.buffer.extend_from_slice(data);
        self.stream.write_all(&self.buffer)?;
        let mut answer = [0; ANSWER_SIZE];
        self.stream.read_exact(&mut answer)?;
        let (result, len) = decode_answer(&answer);
        out.resize(len, 0);
        self.stream.read_exact(out)?;
        Ok(result)
    }
}

fn decode_answer(answer: &[u8; ANSWER_SIZE]) -> (i64, usize) {
    let mut result = [0; 8];
    let mut len = [0; 8];
    result.copy_from_slice(&answer[..8]);
    len.copy_from_slice(&answer[8..]);
    let len = usize::try_from(u64::from_le_bytes(len)).unwrap_or(0);
    (i64::from_le_bytes(result), len)
}

/// Serves the requests that arrive on `stream` until it closes or a
/// `Quit` arrives.
pub(crate) fn serve_socket(mut stream: UnixStream, objects: &Objects) -> io::Result<()> {
    let mut header = [0; Request::SIZE];
    let mut data = Vec::new();
    let mut out = Vec::new();
    let mut answer = Vec::new();
    loop {
        match stream.read_exact(&mut header) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            other => other?,
        }
        let request = Request::decode(&header).ok_or(io::ErrorKind::InvalidData)?;
        data.resize(request.data_len(), 0);
        stream.read_exact(&mut data)?;
        let result = objects.handle(request, &data, &mut out);
        answer.clear();
        answer.extend_from_slice(&result.to_le_bytes());
        answer.extend_from_slice(&(out.len() as u64).to_le_bytes());
        answer.extend_from_slice(&out);
        stream.write_all(&answer)?;
        if request.op == Op::Quit {
            return Ok(());
        }
    }
}

/// The size of each slot of shared memory: one client's request and
/// answer, with room for 64 KiB of data.
pub(crate) const SLOT_SIZE: usize = 0x14000;
const STATE: usize = 0;
const CLIENT_SLEEPS: usize = 64;
const SERVER_SLEEPS: usize = 128;
const REQUEST: usize = 192;
const RESULT: usize = 224;
const OUT_LEN: usize = 232;
const DATA: usize = 256;
/// The most data a slot carries either way.
pub(crate) const SLOT_DATA: usize = SLOT_SIZE - DATA;

/// What a slot holds: a request, or an answer (or nothing, 0, at first).
const ASKED: u64 = 1;
const ANSWERED: u64 = 2;

/// One client's slot in a shared memory object, as either side maps it.
#[derive(Debug)]
pub(crate) struct Slot {
    memory: Mapping,
    /// How long to spin before sleeping when waiting.
    spin: Duration,
}

impl Slot {
    /// Slot `index` of the shared memory object `fd`.
    pub(crate) fn map(fd: i32, index: usize, spin: Duration) -> io::Result<Self> {
        let memory = Mapping::shared(fd, index * SLOT_SIZE, SLOT_SIZE)?;
        Ok(Self { memory, spin })
    }

    fn word(&self, at: usize) -> &AtomicU64 {
        self.memory.word(at)
    }

    /// Waits until the slot's state is `want`; `sleeps` is this side's
    /// flag, which tells the other side to wake it.
    fn wait_for(&self, want: u64, sleeps: usize) {
        let state = self.word(STATE);
        let start = Instant::now();
        loop {
            if state.load(Ordering::Acquire) == want {
                return;
            }
            if start.elapsed() < self.spin {
                std::hint::spin_loop();
                continue;
            }
            // Raise the flag, then look again: the other side either sees
            // the flag after its store, or this side sees the store.
            let flag = self.word(sleeps);
            flag.store(1, Ordering::SeqCst);
            let now = state.load(Ordering::SeqCst);
            if now != want {
                wait_on_address(state, now);
            }
            flag.store(0, Ordering::Relaxed);
        }
    }

    /// Sets the slot's state, and wakes the other side if it sleeps on its
    /// flag `sleeps`.
    fn set(&self, value: u64, sleeps: usize) {
        let state = self.word(STATE);
        state.store(value, Ordering::SeqCst);
        if self.word(sleeps).load(Ordering::SeqCst) != 0 {
            wake_address(state);
        }
    }
}

impl Transport for Slot {
    fn call(&mut self, request: Request, data: &[u8], out: &mut Vec<u8>) -> io::Result<i64> {
        if data.len() > SLOT_DATA {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.memory.write(REQUEST, &request.encode());
        self.memory.write(DATA, data);
        self.set(ASKED, SERVER_SLEEPS);
        self.wait_for(ANSWERED, CLIENT_SLEEPS);
        let result = self.word(RESULT).load(Ordering::Relaxed).cast_signed();
        let len = usize::try_from(self.word(OUT_LEN).load(Ordering::Relaxed)).unwrap_or(0);
        out.resize(len.min(SLOT_DATA), 0);
        self.memory.read(DATA, out);
        Ok(result)
    }
}

/// Serves the requests that arrive in `slot` until a `Quit` arrives.
pub(crate) fn serve_slot(slot: &Slot, objects: &Objects) -> io::Result<()> {
    let mut header = [0; Request::SIZE];
    let mut data = Vec::new();
    let mut out = Vec::new();
    loop {
        slot.wait_for(ASKED, SERVER_SLEEPS);
        slot.memory.read(REQUEST, &mut header);
        let request = Request::decode(&header).ok_or(io::ErrorKind::InvalidData)?;
        data.resize(request.data_len().min(SLOT_DATA), 0);
        slot.memory.read(DATA, &mut data);
        let result = objects.handle(request, &data, &mut out);
        out.truncate(SLOT_DATA);
        slot.memory.write(DATA, &out);
        slot.word(RESULT)
            .store(result.cast_unsigned(), Ordering::Relaxed);
        slot.word(OUT_LEN)
            .store(out.len() as u64, Ordering::Relaxed);
        slot.set(ANSWERED, CLIENT_SLEEPS);
        if request.op == Op::Quit {
            return Ok(());
        }
    }
}

unsafe extern "C" {
    fn os_sync_wait_on_address(
        address: *mut libc::c_void,
        value: u64,
        size: usize,
        flags: u32,
    ) -> i32;
    fn os_sync_wake_by_address_any(address: *mut libc::c_void, size: usize, flags: u32) -> i32;
}

/// `OS_SYNC_WAIT_ON_ADDRESS_SHARED` and `OS_SYNC_WAKE_BY_ADDRESS_SHARED`:
/// the address is in memory other processes map too.
const SHARED: u32 = 1;

/// Sleeps while `word` holds `value`, or until woken; may return early.
fn wait_on_address(word: &AtomicU64, value: u64) {
    // SAFETY: the address is a live, aligned 8-byte word; the call only
    // compares it and sleeps.
    unsafe { os_sync_wait_on_address(word.as_ptr().cast(), value, 8, SHARED) };
}

/// Wakes one sleeper on `word`, if there is one.
fn wake_address(word: &AtomicU64) {
    // SAFETY: as for `wait_on_address`.
    unsafe { os_sync_wake_by_address_any(word.as_ptr().cast(), 8, SHARED) };
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::thread;

    use vm_memory::memory::shared_object;

    use super::*;

    /// Calls through `client` while `serve` serves `objects` on a thread.
    fn exercise(mut client: impl Transport, serve: impl FnOnce(Arc<Objects>) + Send + 'static) {
        let objects = Arc::new(Objects::default());
        let server = {
            let objects = Arc::clone(&objects);
            thread::spawn(move || serve(objects))
        };
        let mut out = Vec::new();
        let null = Request::new(Op::Null, 0, 0);
        assert_eq!(client.call(null, &[], &mut out).unwrap(), 0);
        let big = vec![7; 64 << 10];
        let (len, n) = (64 << 10, 64 << 10);
        let write = Request::new(Op::PipeWrite, 1, 0).writing(len);
        assert_eq!(client.call(write, &big, &mut out).unwrap(), n);
        let read = Request::new(Op::PipeRead, 1, 0).reading(len);
        assert_eq!(client.call(read, &[], &mut out).unwrap(), n);
        assert_eq!(out, big);
        client
            .call(Request::new(Op::Quit, 0, 0), &[], &mut out)
            .unwrap();
        server.join().unwrap();
    }

    #[test]
    fn calls_over_a_socket() {
        let (client, server) = UnixStream::pair().unwrap();
        exercise(Socket::new(client), move |objects| {
            serve_socket(server, &objects).unwrap();
        });
    }

    #[test]
    fn a_socket_server_ends_when_the_client_goes() {
        let (client, server) = UnixStream::pair().unwrap();
        drop(client);
        serve_socket(server, &Objects::default()).unwrap();
    }

    #[test]
    fn calls_through_a_slot_sleeping() {
        let fd = shared_object(2 * SLOT_SIZE).unwrap();
        let client = Slot::map(fd.as_raw_fd(), 1, Duration::ZERO).unwrap();
        let server = Slot::map(fd.as_raw_fd(), 1, Duration::ZERO).unwrap();
        exercise(client, move |objects| {
            serve_slot(&server, &objects).unwrap();
        });
    }

    #[test]
    fn calls_through_a_slot_spinning() {
        let fd = shared_object(SLOT_SIZE).unwrap();
        let client = Slot::map(fd.as_raw_fd(), 0, Duration::from_millis(1)).unwrap();
        let server = Slot::map(fd.as_raw_fd(), 0, Duration::from_millis(1)).unwrap();
        exercise(client, move |objects| {
            serve_slot(&server, &objects).unwrap();
        });
    }

    #[test]
    fn a_slot_refuses_too_much_data() {
        let fd = shared_object(SLOT_SIZE).unwrap();
        let mut slot = Slot::map(fd.as_raw_fd(), 0, Duration::ZERO).unwrap();
        let data = vec![0; SLOT_DATA + 1];
        let request = Request::new(Op::PipeWrite, 1, 0).writing(u32::try_from(data.len()).unwrap());
        let err = slot.call(request, &data, &mut Vec::new()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_local_call_is_direct() {
        let objects = Arc::new(Objects::default());
        let mut local = Local(Arc::clone(&objects));
        let request = Request::new(Op::PipeWrite, 1, 0).writing(2);
        assert_eq!(local.call(request, b"hi", &mut Vec::new()).unwrap(), 2);
        let mut out = Vec::new();
        objects.handle(Request::new(Op::PipeRead, 1, 0).reading(9), &[], &mut out);
        assert_eq!(out, b"hi");
    }
}
