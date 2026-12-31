//! The buffers programs send compressed frames in: each program has a pool of
//! its own, `android.hardware.media.bufferpool2`, and names the buffer by its
//! number. Who gets one asks the pool for its file the first time, and writes
//! what becomes of the buffer into a queue they share.

use std::collections::BTreeMap;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, Callbacks, HostService, Objects, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader, Then};
use lx::fs::{Description, OpenFile};
use lx::shared::SharedFile as _;

use super::wire::{Status, inside, native_handle};

const VERSION: Version = Version {
    number: 2,
    hash: "c12818c51418fbfc76f1b81eba6678d75cf526c1",
};
const MANAGER: &str = "android.hardware.media.bufferpool2.IClientManager";
const ACCESSOR: &str = "android.hardware.media.bufferpool2.IAccessor";
const CONNECTION: &str = "android.hardware.media.bufferpool2.IConnection";
const OBSERVER: &str = "android.hardware.media.bufferpool2.IObserver";

/// The calls: `IClientManager.registerSender`, `IAccessor.connect`,
/// `IConnection.fetch` and `IObserver.onMessage`.
const REGISTER_SENDER: u32 = 1;
const CONNECT: u32 = 1;
const FETCH: u32 = 1;
const ON_MESSAGE: u32 = 1;

/// `BufferStatus`es: what becomes of a buffer.
const NOT_USED: i32 = 0;
const TRANSFER_FROM: i32 = 3;
const TRANSFER_OK: i32 = 7;
const TRANSFER_ERROR: i32 = 8;
const INVALIDATION_ACK: i32 = 9;

/// How long a program may take to give a buffer.
const GIVES: Duration = Duration::from_secs(2);
/// The most that is read of a buffer.
const LARGEST: u64 = 64 << 20;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The queue a pool reads what becomes of its buffers from: a ring of
/// [`Status`]es, with counters of the bytes read and written before it.
///
/// It is written as a file. The pool has it mapped, and its program could make
/// it shorter at any time, which would end budwood if it had it mapped too.
#[derive(Debug)]
struct Ring {
    file: Arc<OpenFile>,
    /// Where the counters and the ring are, and how large it is.
    read: u64,
    write: u64,
    data: u64,
    size: u64,
}

/// The size of a [`Status`] in the ring.
const MESSAGE: u64 = 40;

impl Ring {
    /// Reads an `MQDescriptor`.
    fn take(r: &mut Reader<'_>, objects: &Objects) -> Option<Self> {
        let taken = inside(r, |r| {
            let count = r.i32().filter(|count| (3..=4).contains(count))?;
            let mut parts = Vec::new();
            for _ in 0..count {
                let part = inside(r, |r| {
                    let file = r.i32()?;
                    let offset = u64::try_from(r.i32()?).ok()?;
                    Some((file, offset, u64::try_from(r.i64()?).ok()?))
                })??;
                parts.push(part);
            }
            let (files, _) = inside(r, native_handle)??;
            Some((parts, *files.first()?, r.i32()?))
        });
        let (parts, file, message) = taken??;
        let in_one_file = parts.iter().all(|&(file, ..)| file == 0);
        if !in_one_file || u64::try_from(message) != Ok(MESSAGE) {
            return None;
        }
        let file = objects.file(file)?.host()?;
        Self::new(file, [parts[0].1, parts[1].1, parts[2].1], parts[2].2)
    }

    fn new(file: &Arc<OpenFile>, [read, write, data]: [u64; 3], size: u64) -> Option<Self> {
        let whole = size > 0
            && size.is_multiple_of(MESSAGE)
            && [read, write, data].iter().all(|at| at.is_multiple_of(8));
        if !whole || file.size().ok()? < data.checked_add(size)? {
            return None;
        }
        Some(Self {
            file: Arc::clone(file),
            read,
            write,
            data,
            size,
        })
    }

    fn counter(&self, at: u64) -> Option<u64> {
        let mut bytes = [0; 8];
        let read = self.file.pread(&mut bytes, at).ok()?;
        (read == bytes.len()).then(|| u64::from_le_bytes(bytes))
    }

    /// Writes `status`, unless the ring is full: then its pool reads no more.
    fn put(&mut self, status: &Status) -> Option<()> {
        let written = self.counter(self.write)?;
        let used = written.wrapping_sub(self.counter(self.read)?);
        if self.size.checked_sub(used)? < MESSAGE || !written.is_multiple_of(MESSAGE) {
            return None;
        }
        let mut bytes = Vec::new();
        bytes.extend(status.transaction.to_le_bytes());
        bytes.extend(status.buffer.to_le_bytes());
        bytes.extend(status.status.to_le_bytes());
        for number in [status.connection, status.target, status.time] {
            bytes.extend(number.to_le_bytes());
        }
        let at = self.data + written % self.size;
        self.file.pwrite(&bytes, at).ok()?;
        // Only once it is counted does the pool read it.
        let written = written.wrapping_add(MESSAGE).to_le_bytes();
        self.file.pwrite(&written, self.write).ok()?;
        Some(())
    }
}

/// A connection to a program's pool.
#[derive(Debug)]
struct Link {
    id: i64,
    /// The program, and the handles to its pool and to this connection.
    pid: u32,
    pool: u32,
    connection: u32,
    ring: Mutex<Ring>,
    /// The buffers whose files it gave.
    buffers: Mutex<BTreeMap<i32, Arc<OpenFile>>>,
}

impl Link {
    fn tell(&self, status: Status, now: i32) {
        // A pool that takes none has none that wait for this.
        let _ = lock(&self.ring).put(&Status {
            status: now,
            connection: self.id,
            time: now_ms(),
            ..status
        });
    }

    /// Buffer `status` tells of, if it was fetched or can be. Waits for that.
    fn buffer(&self, callbacks: &Callbacks, status: Status) -> Option<Arc<OpenFile>> {
        if let Some(found) = lock(&self.buffers).get(&status.buffer) {
            return Some(Arc::clone(found));
        }
        let mut call = Parcel::new();
        call.interface_token(CONNECTION)
            .i32(1)
            .i32(1)
            .parcelable(|p| {
                p.i64(status.transaction).i32(status.buffer);
            });
        let (gives, given) = channel();
        let on_reply = move |reply: Option<(&[u8], &Objects)>| {
            let file = reply.and_then(|(data, objects)| fetched(data, objects));
            // Who asked may have stopped waiting.
            let _ = gives.send(file);
            Parcel::new()
        };
        callbacks.ask(self.connection, FETCH, call, Box::new(on_reply));
        let file = given.recv_timeout(GIVES).ok()??;
        let file = file.host()?;
        lock(&self.buffers).insert(status.buffer, Arc::clone(file));
        Some(Arc::clone(file))
    }
}

/// The file in the reply to a `fetch` of one buffer.
fn fetched(data: &[u8], objects: &Objects) -> Option<Arc<Description>> {
    let mut r = Reader::new(data);
    // No exception, one result, and it is there and is a buffer.
    if [r.i32()?, r.i32()?, r.i32()?, r.i32()?] != [0, 1, 1, 0] {
        return None;
    }
    let files = inside(&mut r, |r| {
        r.i32()?;
        Some(inside(r, native_handle)??.0)
    });
    objects.file(*files??.first()?).cloned()
}

fn now_ms() -> i64 {
    let now = lx::clock::now(lx::clock::CLOCK_MONOTONIC);
    i64::try_from(now.as_millis()).unwrap_or(i64::MAX)
}

/// `size` bytes from `offset` of `file`, if it has them.
pub(super) fn read(file: &OpenFile, offset: usize, size: usize) -> Option<Vec<u8>> {
    // Not before it is known to have them is there room made.
    let end = offset.checked_add(size)? as u64;
    if end > LARGEST || end > file.size().ok()? {
        return None;
    }
    let mut bytes = vec![0; size];
    (file.pread(&mut bytes, offset as u64) == Ok(size)).then_some(bytes)
}

/// `IClientManager`: the pools whose buffers are taken.
#[derive(Debug, Default)]
pub(super) struct Pools {
    links: Mutex<Vec<Arc<Link>>>,
    this: Weak<Self>,
}

impl Pools {
    pub(super) fn new() -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            links: Mutex::default(),
            this: Weak::clone(this),
        })
    }

    /// Copies `size` bytes from `offset` of the buffer that `status` sends, and
    /// tells its pool that it is taken and done with.
    pub(super) fn take(
        &self,
        callbacks: &Callbacks,
        status: Status,
        (offset, size): (usize, usize),
    ) -> Option<Vec<u8>> {
        let links = lock(&self.links);
        let link = links.iter().find(|link| link.id == status.connection);
        let link = Arc::clone(link?);
        drop(links);
        link.tell(status, TRANSFER_FROM);
        let bytes = link
            .buffer(callbacks, status)
            .and_then(|file| read(&file, offset, size));
        if bytes.is_some() {
            link.tell(status, TRANSFER_OK);
            link.tell(status, NOT_USED);
        } else {
            link.tell(status, TRANSFER_ERROR);
        }
        bytes
    }

    /// Lets go of the pools of programs that ended.
    pub(super) fn tidy(&self, callbacks: &Callbacks) {
        let all: Vec<_> = lock(&self.links).clone();
        for link in all {
            if !callbacks.is_there(link.pid) {
                lock(&self.links).retain(|other| !Arc::ptr_eq(other, &link));
                callbacks.send(Vec::new(), &[link.pool, link.connection]);
            }
        }
    }

    /// `registerSender`: connects to the pool at `pool`.
    fn register(&self, pool: u32, sender: Sender) -> Result<Parcel, i32> {
        if let Some(link) = lock(&self.links).iter().find(|link| link.pool == pool) {
            return registration(link.id, false);
        }
        let pools = self.this.upgrade().ok_or(BAD_VALUE)?;
        let observer = Arc::new(Observer(Weak::clone(&self.this)));
        let mut call = Parcel::new();
        call.interface_token(ACCESSOR).service(observer);
        let then: Then = Arc::new(move |reply| {
            let link = reply.and_then(|(data, objects)| connected(data, objects, pool, sender.pid));
            let Some(link) = link else {
                return Parcel::service_specific(1, "the pool of buffers does not answer");
            };
            let (id, connection) = (link.id, link.connection);
            lock(&pools.links).push(Arc::new(link));
            let mut reply = registration(id, true)?;
            reply.keep(pool).keep(connection);
            Ok(reply)
        });
        Ok(Parcel::ask_first(pool, CONNECT, call, then))
    }
}

fn registration(id: i64, new: bool) -> Result<Parcel, i32> {
    Parcel::ok(|reply| {
        reply.i32(1).parcelable(|p| {
            p.i64(id).bool(new);
        });
    })
}

/// The connection in the reply to `connect`.
fn connected(data: &[u8], objects: &Objects, pool: u32, pid: u32) -> Option<Link> {
    /// A binder's object, with its stability.
    const BINDER: usize = 28;
    let mut r = Reader::new(data);
    if r.i32()? != 0 {
        return None;
    }
    inside(&mut r, |r| {
        let connection = objects.binder(r.at())?;
        r.skip(BINDER)?;
        let id = r.i64()?;
        // The last message about buffers that are no more.
        r.i32()?;
        Some(Link {
            id,
            pid,
            pool,
            connection,
            ring: Mutex::new(Ring::take(r, objects)?),
            buffers: Mutex::default(),
        })
    })?
}

impl HostService for Pools {
    fn descriptor(&self) -> &str {
        MANAGER
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }

    fn call_with_binders(
        &self,
        code: u32,
        _data: &[u8],
        binders: &[u32],
        sender: Sender,
    ) -> Result<Parcel, i32> {
        match code {
            REGISTER_SENDER => self.register(*binders.first().ok_or(BAD_VALUE)?, sender),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `IObserver`: hears that buffers of a pool are no more.
#[derive(Debug)]
struct Observer(Weak<Pools>);

impl HostService for Observer {
    fn descriptor(&self) -> &str {
        OBSERVER
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        if code != ON_MESSAGE {
            return Err(UNKNOWN_TRANSACTION);
        }
        let mut r = Reader::new(data);
        r.interface_token();
        let (id, message) = (r.i64().ok_or(BAD_VALUE)?, r.i32().ok_or(BAD_VALUE)?);
        if let Some(pools) = self.0.upgrade()
            && let Some(link) = lock(&pools.links).iter().find(|link| link.id == id)
        {
            // Which ones is in another queue: those still there are fetched
            // again.
            lock(&link.buffers).clear();
            let about = Status {
                buffer: message,
                ..Status::default()
            };
            link.tell(about, INVALIDATION_ACK);
        }
        Ok(Parcel::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ring_takes_messages_until_it_is_full() {
        let file = Arc::new(OpenFile::memory_object(b"ring", 16 + 3 * 40).unwrap());
        let ring = |at, size| Ring::new(&file, at, size);
        assert!(ring([0, 8, 16], 4 * 40).is_none(), "too short");
        assert!(ring([0, 4, 16], 3 * 40).is_none(), "not aligned");
        assert!(ring([0, 8, 16], 41).is_none(), "not whole");
        let mut ring = ring([0, 8, 16], 3 * 40).unwrap();
        let status = |buffer| Status {
            transaction: 1 << 40,
            buffer,
            status: 7,
            connection: 2,
            target: 3,
            time: 4,
        };
        let put: Vec<_> = (0..4).map(|buffer| ring.put(&status(buffer))).collect();
        assert_eq!(put, [Some(()), Some(()), Some(()), None]);
        let bytes = read(&file, 0, 16 + 3 * 40).unwrap();
        assert_eq!(bytes[8..16], (3_u64 * 40).to_le_bytes());
        let buffers = |bytes: &[u8]| [24, 64, 104].map(|at| bytes[at]);
        assert_eq!(buffers(&bytes), [0, 1, 2]);
        let mut first = Vec::new();
        first.extend((1_i64 << 40).to_le_bytes());
        first.extend([0_i32, 7].iter().flat_map(|n| n.to_le_bytes()));
        first.extend([2_i64, 3, 4].iter().flat_map(|n| n.to_le_bytes()));
        assert_eq!(bytes[16..56], first);
        // Once one was read there is room for one, where it was.
        file.pwrite(&40_u64.to_le_bytes(), 0).unwrap();
        assert_eq!([5, 6].map(|n| ring.put(&status(n))), [Some(()), None]);
        let bytes = read(&file, 0, 16 + 3 * 40).unwrap();
        assert_eq!(buffers(&bytes), [5, 1, 2]);
        assert_eq!(read(&file, usize::MAX, 1), None);
        assert_eq!(read(&file, 0, 1 << 20), None);
    }
}
