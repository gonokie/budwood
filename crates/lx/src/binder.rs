//! Binder (`/dev/binder`): Android's calls between processes.
//!
//! Each Binder device is a [`Context`] in the kernel, shared by every
//! process. Opening the device makes a [`Binder`]: Linux's `binder_proc`,
//! one per open description, which the process's threads use through
//! `ioctl` and whose receive buffer the process maps with `mmap`.
//!
//! The receive buffer is shared host memory. The guest maps it read-only
//! (even with `MAP_PRIVATE`, as libbinder does), so that the runtime can
//! write what is sent to the process straight into it and receiving never
//! copies through the guest. Like Linux's, the mapping is not inherited by
//! a forked child, only the process that opened the device may make it,
//! and only once. Unlike Linux's, it does not keep the device open: the
//! Binder process goes when its last descriptor closes, even if its buffer
//! is still mapped. libbinder keeps the device open as long as the process
//! lives, so only a program that closes it while mapped could tell.
//!
//! # Transactions
//!
//! A call is a transaction from a caller's thread to a node, answered by a
//! reply from the thread that received it. As on Linux:
//!
//! - A call's data is copied into a buffer allocated in the receiver's
//!   receive buffer, which the receiver frees with `BC_FREE_BUFFER`. A
//!   reply's goes into the caller's.
//! - A call goes to the receiving process, for whichever of its looper
//!   threads is free, unless the calling thread is itself serving a call
//!   from a thread of that process: then it goes to that thread, which is
//!   waiting for its own call's reply (a nested call).
//! - Each thread has a stack of the calls it made and the calls it is
//!   serving; a reply answers the call on top.
//! - A one-way call (`TF_ONE_WAY`) has no reply, and a node has at most
//!   one being served at a time: the next is queued until the buffer of
//!   the one before is freed.
//! - The caller hears `BR_TRANSACTION_COMPLETE` once its call is sent (for
//!   a call that waits for a reply, along with the reply), and
//!   `BR_FAILED_REPLY` or `BR_DEAD_REPLY` if it could not be, or if the
//!   receiver went before replying.
//!
//! Only handle 0, the context manager, can be called for now: Binder
//! objects, which give other handles, are not translated yet (#137).
//!
//! All of a device's state is under its one lock, as under Linux's
//! original global Binder lock: a call touches the caller and the callee
//! at once, and one lock keeps that simple. It is taken after the calling
//! process's lock, like every kernel lock.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;
use crate::fs::OpenFile;
use crate::process::Tid;
use crate::wait::{WaitQueue, Waiter, events};

/// The Binder protocol version (`BINDER_CURRENT_PROTOCOL_VERSION` for
/// 64-bit processes).
pub const PROTOCOL_VERSION: i32 = 8;

/// The devices there are, by guest path.
pub const DEVICES: [&[u8]; 1] = [b"/dev/binder"];

/// The most of its receive buffer a process can use, however much of it
/// it maps, as on Linux.
pub const BUFFER_MAX: u64 = 4 << 20;

/// `TF_ONE_WAY`: a call with no reply.
pub const TF_ONE_WAY: u32 = 0x01;

/// `BR_OK`: no error.
pub const BR_OK: u32 = 0x7201;
/// `BR_TRANSACTION`: a call to serve, with its `binder_transaction_data`.
pub const BR_TRANSACTION: u32 = 0x8040_7202;
/// `BR_REPLY`: the reply to the thread's call.
pub const BR_REPLY: u32 = 0x8040_7203;
/// `BR_DEAD_REPLY`: the receiver is gone.
pub const BR_DEAD_REPLY: u32 = 0x7205;
/// `BR_TRANSACTION_COMPLETE`: the thread's transaction was sent.
pub const BR_TRANSACTION_COMPLETE: u32 = 0x7206;
/// `BR_NOOP`, which starts every read.
pub const BR_NOOP: u32 = 0x720c;
/// `BR_SPAWN_LOOPER`: the process should start another looper thread.
pub const BR_SPAWN_LOOPER: u32 = 0x720d;
/// `BR_FAILED_REPLY`: the transaction could not be sent.
pub const BR_FAILED_REPLY: u32 = 0x7211;

/// Room a read needs for one more return: the largest, a transaction.
const RETURN_ROOM: u64 = 4 + TransactionData::SIZE as u64;

/// `struct binder_transaction_data`, as sent and as received.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransactionData {
    /// Sent, the handle called (in the low 32 bits); received, the node's
    /// address in the receiver.
    pub target: u64,
    /// The node's cookie, received.
    pub cookie: u64,
    /// What is asked for.
    pub code: u32,
    /// `TF_*` flags.
    pub flags: u32,
    /// The calling process, received (0 for a one-way call or a reply).
    pub sender_pid: u32,
    /// The sender's effective user ID, received.
    pub sender_euid: u32,
    /// The size of the data.
    pub data_size: u64,
    /// The size of the offsets of Binder objects in it.
    pub offsets_size: u64,
    /// The data's address.
    pub buffer: u64,
    /// The offsets' address.
    pub offsets: u64,
}

impl TransactionData {
    /// Its size in memory.
    pub const SIZE: usize = 64;

    /// Decodes it from guest memory.
    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        let u32_at =
            |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("in range"));
        let u64_at =
            |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("in range"));
        Self {
            target: u64_at(0),
            cookie: u64_at(8),
            code: u32_at(16),
            flags: u32_at(20),
            sender_pid: u32_at(24),
            sender_euid: u32_at(28),
            data_size: u64_at(32),
            offsets_size: u64_at(40),
            buffer: u64_at(48),
            offsets: u64_at(56),
        }
    }

    /// Encodes it for guest memory.
    pub fn to_bytes(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[0..8].copy_from_slice(&self.target.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.cookie.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.code.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.flags.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.sender_pid.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.sender_euid.to_le_bytes());
        bytes[32..40].copy_from_slice(&self.data_size.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.offsets_size.to_le_bytes());
        bytes[48..56].copy_from_slice(&self.buffer.to_le_bytes());
        bytes[56..64].copy_from_slice(&self.offsets.to_le_bytes());
        bytes
    }
}

/// The thread sending a transaction, and who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sender {
    /// The sending thread.
    pub tid: Tid,
    /// Its process.
    pub pid: u32,
    /// Its effective user ID.
    pub euid: u32,
}

/// `struct binder_extended_error`: why a thread's last transaction failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtendedError {
    /// The transaction's ID.
    pub id: u32,
    /// The return it got (`BR_OK` if none).
    pub command: u32,
    /// The error, negated.
    pub param: i32,
}

impl Default for ExtendedError {
    fn default() -> Self {
        Self {
            id: 0,
            command: BR_OK,
            param: 0,
        }
    }
}

/// A looper command: a thread joins or leaves the process's pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Looper {
    /// `BC_REGISTER_LOOPER`: a thread the driver asked for.
    Register,
    /// `BC_ENTER_LOOPER`: a thread the process made itself.
    Enter,
    /// `BC_EXIT_LOOPER`.
    Exit,
}

/// What a read returns: the bytes for the read buffer, after what was
/// read already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The returns.
    pub bytes: Vec<u8>,
    /// Whether the first word of the read buffer becomes `BR_SPAWN_LOOPER`,
    /// as Linux asks for another looper thread.
    pub spawn_looper: bool,
}

/// A Binder device: what its processes share.
#[derive(Debug)]
pub struct Context {
    /// The device's guest path.
    path: &'static [u8],
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The Binder process that is the context manager (handle 0), if any.
    manager: Option<u64>,
    /// The effective user ID of the first context manager: only that user
    /// may become one again, as on Linux.
    manager_uid: Option<u32>,
    /// The last ID given to a Binder process or a transaction.
    last_id: u64,
    procs: BTreeMap<u64, Proc>,
    /// The transactions not yet received, and the calls not yet replied
    /// to, by ID.
    transactions: BTreeMap<u64, Transaction>,
}

/// A Binder process's state.
#[derive(Debug, Default)]
struct Proc {
    buffer: Option<Buffer>,
    /// Calls for any of its looper threads.
    todo: VecDeque<u64>,
    threads: BTreeMap<Tid, Thread>,
    /// Waiters for its readiness, as `poll` reports it.
    pollers: WaitQueue,
    /// How many looper threads it may be asked to start.
    max_threads: u32,
    /// How many it was asked to start and has not yet.
    requested_threads: u32,
    /// How many it started when asked.
    requested_threads_started: u32,
    /// Its node, if it is the context manager: Binder objects, which give a
    /// process others, come with #137.
    node: Node,
}

#[derive(Debug, Default)]
struct Node {
    /// Its address and cookie in its process, given back with every call.
    ptr: u64,
    cookie: u64,
    /// Whether a one-way call to it is being served.
    has_async: bool,
    /// The one-way calls waiting for that one to be done.
    async_todo: VecDeque<u64>,
}

/// A thread's state.
#[derive(Debug)]
struct Thread {
    todo: VecDeque<Item>,
    /// The top of its transaction stack: the call it made last, or the one
    /// it serves.
    stack: Option<u64>,
    /// `BC_REGISTER_LOOPER` or `BC_ENTER_LOOPER` came.
    registered: bool,
    entered: bool,
    /// A new thread's first read returns at once, as on Linux.
    need_return: bool,
    /// Its read's waiter while it waits, and whether it waits for calls to
    /// the process.
    waiter: Option<(Arc<Waiter>, bool)>,
    error: ExtendedError,
}

impl Thread {
    fn new() -> Self {
        Self {
            todo: VecDeque::new(),
            stack: None,
            registered: false,
            entered: false,
            need_return: true,
            waiter: None,
            error: ExtendedError::default(),
        }
    }

    fn is_looper(&self) -> bool {
        self.registered || self.entered
    }

    /// Whether its read takes calls to the process: it is a looper with
    /// nothing of its own to do.
    fn for_proc(&self) -> bool {
        self.stack.is_none() && self.todo.is_empty() && self.is_looper()
    }

    /// Whether it is asleep in a read that takes calls to the process.
    fn waits_for_proc(&self) -> bool {
        self.waiter
            .as_ref()
            .is_some_and(|(waiter, for_proc)| *for_proc && waiter.ended().is_none())
    }

    fn fail(&mut self, command: u32, errno: Errno) {
        self.todo.push_back(Item::now(Work::Return(command)));
        self.error = ExtendedError {
            id: 0,
            command,
            param: -errno.get(),
        };
    }
}

/// Something for a thread to read.
#[derive(Debug, Clone, Copy)]
struct Item {
    work: Work,
    /// Read only along with something else: a call's
    /// `BR_TRANSACTION_COMPLETE` waits for its reply, as on Linux.
    deferred: bool,
}

impl Item {
    fn now(work: Work) -> Self {
        Self {
            work,
            deferred: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Work {
    /// A transaction to receive.
    Transaction(u64),
    /// A return with nothing after it.
    Return(u32),
}

#[derive(Debug)]
struct Transaction {
    /// The calling thread, by Binder process and thread, for a call that
    /// waits for a reply and whose caller has not gone.
    from: Option<(u64, Tid)>,
    /// The caller's stack below this call.
    from_parent: Option<u64>,
    to_proc: u64,
    /// The thread serving it, or chosen to (a nested call's).
    to_thread: Option<Tid>,
    /// The server's stack below this call.
    to_parent: Option<u64>,
    reply: bool,
    /// What the receiver reads.
    data: TransactionData,
}

/// A process's receive buffer.
#[derive(Debug)]
struct Buffer {
    file: Arc<OpenFile>,
    /// Its guest address.
    guest: u64,
    size: u64,
    /// Its allocations, by offset.
    used: BTreeMap<u64, Allocation>,
    /// Room left for one-way calls: half the buffer, as on Linux, so that
    /// a flood of them leaves room for calls that wait.
    free_async: u64,
}

#[derive(Debug, Clone, Copy)]
struct Allocation {
    size: u64,
    /// For a one-way call: freeing it lets the node's next one through.
    oneway: bool,
    /// Received, so that the process may free it.
    delivered: bool,
}

impl Buffer {
    fn new(file: Arc<OpenFile>, guest: u64, size: u64) -> Self {
        Self {
            file,
            guest,
            size,
            used: BTreeMap::new(),
            free_async: size / 2,
        }
    }

    /// Allocates `len` bytes (at least 8, rounded up to 8): the first gap
    /// that fits, as an offset. `ENOSPC` if there is none, or if a one-way
    /// call would take more than its share.
    fn alloc(&mut self, len: u64, oneway: bool) -> Result<u64, Errno> {
        let size = len
            .max(8)
            .checked_next_multiple_of(8)
            .ok_or(Errno::ENOSPC)?;
        if oneway && size > self.free_async {
            return Err(Errno::ENOSPC);
        }
        let mut start = 0;
        for (&offset, allocation) in &self.used {
            if offset - start >= size {
                break;
            }
            start = offset + allocation.size;
        }
        if self.size.checked_sub(start).is_none_or(|room| room < size) {
            return Err(Errno::ENOSPC);
        }
        if oneway {
            self.free_async -= size;
        }
        self.used.insert(
            start,
            Allocation {
                size,
                oneway,
                delivered: false,
            },
        );
        Ok(start)
    }

    /// Frees the delivered allocation at guest address `addr`, if there is
    /// one, and returns it.
    fn free(&mut self, addr: u64) -> Option<Allocation> {
        let offset = addr.checked_sub(self.guest)?;
        if !self.used.get(&offset)?.delivered {
            return None;
        }
        self.unalloc(offset)
    }

    fn unalloc(&mut self, offset: u64) -> Option<Allocation> {
        let allocation = self.used.remove(&offset)?;
        if allocation.oneway {
            self.free_async += allocation.size;
        }
        Some(allocation)
    }

    /// Allocates room for `data` and copies it there: its offset.
    fn put(&mut self, data: &[u8], oneway: bool) -> Result<u64, Errno> {
        let offset = self.alloc(data.len() as u64, oneway)?;
        if let Err(errno) = self.write(offset, data) {
            self.unalloc(offset);
            return Err(errno);
        }
        Ok(offset)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), Errno> {
        // Room was allocated: only a host out of space writes less.
        if self.file.pwrite(data, offset)? == data.len() {
            Ok(())
        } else {
            Err(Errno::ENOSPC)
        }
    }
}

/// Why a transaction could not be sent: the return for it, and the error.
type Failure = (u32, Errno);

impl State {
    fn new_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    fn proc(&mut self, id: u64) -> &mut Proc {
        self.procs.get_mut(&id).expect("an open Binder process")
    }

    /// Thread `tid` of process `id`, new if it has not used the device.
    fn thread(&mut self, id: u64, tid: Tid) -> &mut Thread {
        self.proc(id).threads.entry(tid).or_insert_with(Thread::new)
    }

    /// The top of a thread's transaction stack. One that failed since (its
    /// caller's thread went in the middle of a nested call) takes the rest
    /// with it.
    fn stack(&mut self, id: u64, tid: Tid) -> Option<u64> {
        let top = self.thread(id, tid).stack?;
        if self.transactions.contains_key(&top) {
            return Some(top);
        }
        self.thread(id, tid).stack = None;
        None
    }

    fn live_thread(&mut self, (id, tid): (u64, Tid)) -> Option<&mut Thread> {
        self.procs.get_mut(&id)?.threads.get_mut(&tid)
    }

    /// Wakes thread `tid` of process `id`, and the process's pollers.
    fn wake_thread(&mut self, id: u64, tid: Tid) {
        let proc = self.proc(id);
        if let Some((waiter, _)) = proc.threads.get_mut(&tid).and_then(|t| t.waiter.take()) {
            waiter.wake();
        }
        proc.pollers.notify(events::IN);
    }

    /// Gives thread `tid` of process `id` `item`, and wakes it.
    fn give_thread(&mut self, id: u64, tid: Tid, item: Item) {
        if let Some(thread) = self.proc(id).threads.get_mut(&tid) {
            thread.todo.push_back(item);
        }
        self.wake_thread(id, tid);
    }

    /// Gives process `id` call `txn`, and wakes one of its looper threads
    /// that waits for one.
    fn give_proc(&mut self, id: u64, txn: u64) {
        let proc = self.proc(id);
        proc.todo.push_back(txn);
        if let Some(thread) = proc.threads.values_mut().find(|t| t.waits_for_proc())
            && let Some((waiter, _)) = thread.waiter.take()
        {
            waiter.wake();
        }
        proc.pollers.notify(events::IN);
    }

    /// Process `me`'s thread sends a call.
    fn call(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        data: Result<Vec<u8>, Errno>,
    ) -> Result<(), Failure> {
        let oneway = tr.flags & TF_ONE_WAY != 0;
        // Only the context manager has a handle until Binder objects come.
        if tr.target & u64::from(u32::MAX) != 0 {
            return Err((BR_FAILED_REPLY, Errno::EINVAL));
        }
        let target = self.manager.ok_or((BR_DEAD_REPLY, Errno::EINVAL))?;
        if target == me {
            return Err((BR_FAILED_REPLY, Errno::EINVAL));
        }
        let to_thread = if oneway {
            None
        } else {
            self.nested_target(me, sender.tid, target)?
        };
        let data = data.map_err(|errno| (BR_FAILED_REPLY, errno))?;
        let proc = self.proc(target);
        let node = (proc.node.ptr, proc.node.cookie);
        let buffer = proc.buffer.as_mut().ok_or((BR_DEAD_REPLY, Errno::ESRCH))?;
        let offset = buffer
            .put(&data, oneway)
            .map_err(|errno| (BR_FAILED_REPLY, errno))?;
        let at = buffer.guest + offset;
        let from_parent = self.thread(me, sender.tid).stack;
        let id = self.new_id();
        self.transactions.insert(
            id,
            Transaction {
                from: (!oneway).then_some((me, sender.tid)),
                from_parent: if oneway { None } else { from_parent },
                to_proc: target,
                to_thread,
                to_parent: None,
                reply: false,
                data: TransactionData {
                    target: node.0,
                    cookie: node.1,
                    code: tr.code,
                    flags: tr.flags,
                    sender_pid: if oneway { 0 } else { sender.pid },
                    sender_euid: sender.euid,
                    data_size: data.len() as u64,
                    offsets_size: 0,
                    buffer: at,
                    offsets: at + (data.len() as u64).next_multiple_of(8),
                },
            },
        );
        let thread = self.thread(me, sender.tid);
        if oneway {
            thread
                .todo
                .push_back(Item::now(Work::Return(BR_TRANSACTION_COMPLETE)));
            let node = &mut self.proc(target).node;
            if node.has_async {
                node.async_todo.push_back(id);
            } else {
                node.has_async = true;
                self.give_proc(target, id);
            }
            return Ok(());
        }
        thread.stack = Some(id);
        thread.todo.push_back(Item {
            work: Work::Return(BR_TRANSACTION_COMPLETE),
            deferred: true,
        });
        match to_thread {
            Some(tid) => self.give_thread(target, tid, Item::now(Work::Transaction(id))),
            None => self.give_proc(target, id),
        }
        Ok(())
    }

    /// The thread of process `target` a call from thread `tid` of process
    /// `me` goes to: if the caller serves a call that came, directly or
    /// down a chain of calls, from a thread of `target`, that thread, which
    /// waits for the reply to its own call; otherwise any. `EPROTO` if the
    /// caller is waiting for a reply itself, as it cannot be.
    fn nested_target(&mut self, me: u64, tid: Tid, target: u64) -> Result<Option<Tid>, Failure> {
        let Some(top) = self.stack(me, tid) else {
            return Ok(None);
        };
        let serving = self
            .transactions
            .get(&top)
            .is_some_and(|t| t.to_proc == me && t.to_thread == Some(tid));
        if !serving {
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        }
        let mut at = Some(top);
        while let Some(txn) = at.and_then(|id| self.transactions.get(&id)) {
            if let Some((proc, from)) = txn.from
                && proc == target
            {
                let live = self.live_thread((proc, from)).is_some();
                return Ok(live.then_some(from));
            }
            at = txn.from_parent;
        }
        Ok(None)
    }

    /// Process `me`'s thread replies to the call it serves.
    fn reply(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        data: Result<Vec<u8>, Errno>,
    ) -> Result<(), Failure> {
        let Some(id) = self.stack(me, sender.tid) else {
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        };
        let call = &self.transactions[&id];
        if call.to_proc != me || call.to_thread != Some(sender.tid) {
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        }
        let (to_parent, from, from_parent) = (call.to_parent, call.from, call.from_parent);
        self.thread(me, sender.tid).stack = to_parent;
        // The replier's transaction is complete whatever becomes of the
        // reply, as on Linux.
        self.thread(me, sender.tid)
            .todo
            .push_back(Item::now(Work::Return(BR_TRANSACTION_COMPLETE)));
        let Some((caller, caller_tid)) = from.filter(|&from| self.live_thread(from).is_some())
        else {
            self.fail_caller(Some(id), BR_DEAD_REPLY, Errno::ESRCH);
            return Ok(());
        };
        if self.thread(caller, caller_tid).stack != Some(id) {
            self.transactions.remove(&id);
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        }
        let put = match (data, self.proc(caller).buffer.as_mut()) {
            (_, None) => Err((BR_DEAD_REPLY, Errno::ESRCH)),
            (Err(errno), _) => Err((BR_FAILED_REPLY, errno)),
            (Ok(data), Some(buffer)) => buffer
                .put(&data, false)
                .map(|offset| (buffer.guest + offset, data.len() as u64))
                .map_err(|errno| (BR_FAILED_REPLY, errno)),
        };
        let (at, len) = match put {
            Ok(put) => put,
            Err((command, errno)) => {
                self.fail_caller(Some(id), command, errno);
                return Ok(());
            }
        };
        self.transactions.remove(&id);
        self.thread(caller, caller_tid).stack = from_parent;
        let reply = self.new_id();
        self.transactions.insert(
            reply,
            Transaction {
                from: None,
                from_parent: None,
                to_proc: caller,
                to_thread: Some(caller_tid),
                to_parent: None,
                reply: true,
                data: TransactionData {
                    target: 0,
                    cookie: 0,
                    code: tr.code,
                    flags: tr.flags,
                    sender_pid: 0,
                    sender_euid: sender.euid,
                    data_size: len,
                    offsets_size: 0,
                    buffer: at,
                    offsets: at + len.next_multiple_of(8),
                },
            },
        );
        self.give_thread(caller, caller_tid, Item::now(Work::Transaction(reply)));
        Ok(())
    }

    /// Tells the caller of call `id` that it failed with `command`, and
    /// forgets the call. A caller that has gone is skipped for the call
    /// it was serving in turn, as on Linux.
    fn fail_caller(&mut self, mut id: Option<u64>, command: u32, errno: Errno) {
        while let Some(txn) = id.and_then(|id| self.transactions.remove(&id)) {
            if let Some((caller, tid)) = txn.from
                && let Some(thread) = self.live_thread((caller, tid))
            {
                if thread.stack == id {
                    thread.stack = txn.from_parent;
                }
                thread.fail(command, errno);
                self.wake_thread(caller, tid);
                return;
            }
            id = txn.from_parent;
        }
    }

    /// The thread's state goes, and the calls it serves fail.
    fn release_thread(&mut self, me: u64, tid: Tid) {
        let Some(thread) = self.proc(me).threads.remove(&tid) else {
            return;
        };
        let mut serving = Vec::new();
        let mut at = thread.stack;
        while let Some(id) = at {
            let Some(txn) = self.transactions.get_mut(&id) else {
                break;
            };
            if txn.to_proc == me && txn.to_thread == Some(tid) {
                at = txn.to_parent;
                txn.to_thread = None;
                serving.push(id);
            } else {
                txn.from = None;
                at = txn.from_parent;
            }
        }
        for id in serving {
            self.fail_caller(Some(id), BR_DEAD_REPLY, Errno::ESRCH);
        }
        for item in thread.todo {
            if let Work::Transaction(id) = item.work {
                self.drop_unread(id);
            }
        }
    }

    /// A transaction that will not be received: a call that waits for a
    /// reply fails, and anything else, having no caller waiting, is
    /// forgotten.
    fn drop_unread(&mut self, id: u64) {
        self.fail_caller(Some(id), BR_DEAD_REPLY, Errno::ESRCH);
    }

    /// Process `me` goes.
    fn release(&mut self, me: u64) {
        if self.manager == Some(me) {
            self.manager = None;
        }
        let tids: Vec<Tid> = self.proc(me).threads.keys().copied().collect();
        for tid in tids {
            self.release_thread(me, tid);
        }
        let proc = self.procs.remove(&me).expect("an open Binder process");
        for id in proc.todo.into_iter().chain(proc.node.async_todo) {
            self.drop_unread(id);
        }
        // Its calls elsewhere stay, for their receivers to reply to: its
        // threads are gone, and a reply finds no caller (IDs are not
        // reused).
        self.transactions.retain(|_, txn| txn.to_proc != me);
    }

    /// The next return for thread `tid` of process `me`, if any, written
    /// to `out`; whether there was one.
    fn read_one(&mut self, me: u64, tid: Tid, for_proc: bool, out: &mut Vec<u8>) -> Option<bool> {
        let proc = self.proc(me);
        let thread = proc.threads.get_mut(&tid).expect("a reading thread");
        let work = match thread.todo.pop_front() {
            Some(item) => item.work,
            None if for_proc => Work::Transaction(proc.todo.pop_front()?),
            None => return None,
        };
        let id = match work {
            Work::Return(command) => {
                out.extend_from_slice(&command.to_le_bytes());
                return Some(false);
            }
            Work::Transaction(id) => id,
        };
        // One that failed meanwhile is gone.
        let Some(txn) = self.transactions.get_mut(&id) else {
            return Some(false);
        };
        let command = if txn.reply { BR_REPLY } else { BR_TRANSACTION };
        out.extend_from_slice(&command.to_le_bytes());
        out.extend_from_slice(&txn.data.to_bytes());
        let (buffer, waits) = (txn.data.buffer, !txn.reply && txn.from.is_some());
        let proc = self.procs.get_mut(&me).expect("an open Binder process");
        if let Some(buffer_state) = proc.buffer.as_mut()
            && let Some(allocation) = buffer_state.used.get_mut(&(buffer - buffer_state.guest))
        {
            allocation.delivered = true;
        }
        let thread = proc.threads.get_mut(&tid).expect("a reading thread");
        if waits {
            let txn = self.transactions.get_mut(&id).expect("just read");
            txn.to_thread = Some(tid);
            txn.to_parent = thread.stack;
            thread.stack = Some(id);
        } else {
            self.transactions.remove(&id);
        }
        Some(true)
    }

    /// Reads for thread `tid` of process `me`: see [`Binder::read`].
    fn read(
        &mut self,
        me: u64,
        tid: Tid,
        room: u64,
        first: bool,
        waiter: Option<&Arc<Waiter>>,
    ) -> Option<Read> {
        let thread = self.thread(me, tid);
        thread.waiter = None;
        let for_proc = thread.for_proc();
        let need_return = thread.need_return;
        let own_work = thread.todo.iter().any(|item| !item.deferred);
        let proc_work = for_proc && !self.proc(me).todo.is_empty();
        let mut out = Vec::new();
        if first {
            out.extend_from_slice(&BR_NOOP.to_le_bytes());
        }
        let has_work = need_return || own_work || proc_work;
        let mut ran_dry = false;
        if has_work {
            while room.saturating_sub(out.len() as u64) >= RETURN_ROOM {
                match self.read_one(me, tid, for_proc, &mut out) {
                    Some(true) => break,
                    Some(false) => {}
                    None => {
                        ran_dry = true;
                        break;
                    }
                }
            }
        }
        // Nothing, or nothing after all (another thread took the call):
        // wait, as Linux does unless the thread is new.
        if !has_work || (ran_dry && first && out.len() == 4 && !need_return) {
            let thread = self.thread(me, tid);
            if let Some(waiter) = waiter {
                thread.waiter = Some((Arc::clone(waiter), thread.for_proc()));
            }
            return None;
        }
        let proc = self.proc(me);
        let thread = proc.threads.get_mut(&tid).expect("a reading thread");
        thread.need_return = false;
        let is_looper = thread.is_looper();
        let spawn_looper = proc.requested_threads == 0
            && !proc.threads.values().any(Thread::waits_for_proc)
            && proc.requested_threads_started < proc.max_threads
            && is_looper;
        if spawn_looper {
            proc.requested_threads += 1;
        }
        Some(Read {
            bytes: out,
            spawn_looper,
        })
    }

    /// Readiness of process `me`, as `poll` reports it.
    fn poll(&mut self, me: u64) -> u32 {
        let proc = self.proc(me);
        let own = proc
            .threads
            .values()
            .any(|t| t.todo.iter().any(|item| !item.deferred));
        if own || !proc.todo.is_empty() {
            events::IN
        } else {
            0
        }
    }
}

impl Context {
    /// The device at guest path `path`, one of [`DEVICES`].
    pub fn new(path: &'static [u8]) -> Arc<Self> {
        Arc::new(Self {
            path,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An open Binder device: Linux's `binder_proc`.
#[derive(Debug)]
pub struct Binder {
    context: Arc<Context>,
    /// Its ID in the context.
    id: u64,
    /// The process that opened it, which alone may map its buffer.
    pid: u32,
}

impl Binder {
    /// Opens `context` for process `pid`.
    pub fn open(context: &Arc<Context>, pid: u32) -> Self {
        let mut state = context.lock();
        let id = state.new_id();
        state.procs.insert(id, Proc::default());
        Self {
            context: Arc::clone(context),
            id,
            pid,
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.context.lock()
    }

    /// The device's guest path.
    pub fn path(&self) -> &'static [u8] {
        self.context.path
    }

    /// Makes it the context manager, for a process with effective user ID
    /// `euid`, its node at `ptr` with `cookie`: `EBUSY` if there is one
    /// already, `EPERM` if an earlier one belonged to another user.
    pub fn become_manager(&self, euid: u32, ptr: u64, cookie: u64) -> Result<(), Errno> {
        let mut state = self.lock();
        if state.manager.is_some() {
            return Err(Errno::EBUSY);
        }
        if state.manager_uid.is_some_and(|uid| uid != euid) {
            return Err(Errno::EPERM);
        }
        state.manager = Some(self.id);
        state.manager_uid = Some(euid);
        let node = &mut state.proc(self.id).node;
        node.ptr = ptr;
        node.cookie = cookie;
        Ok(())
    }

    /// Whether process `pid` may map the receive buffer now: `EINVAL` for
    /// another process than the one that opened it, `EBUSY` once mapped.
    pub fn check_map(&self, pid: u32) -> Result<(), Errno> {
        if pid != self.pid {
            return Err(Errno::EINVAL);
        }
        if self.lock().proc(self.id).buffer.is_some() {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// Records that the receive buffer is `file`, mapped at guest address
    /// `guest` for `len` bytes (of which the process can use at most
    /// [`BUFFER_MAX`]). Unmapping it later does not make room for another,
    /// as on Linux.
    pub fn set_mapped(&self, file: Arc<OpenFile>, guest: u64, len: u64) {
        let buffer = Buffer::new(file, guest, len.min(BUFFER_MAX));
        self.lock().proc(self.id).buffer = Some(buffer);
    }

    /// `BINDER_SET_MAX_THREADS`: how many looper threads the process may
    /// be asked to start.
    pub fn set_max_threads(&self, max: u32) {
        self.lock().proc(self.id).max_threads = max;
    }

    /// Thread `tid` finishes an `ioctl`: one that has used the device
    /// before waits in its next read.
    pub fn seen(&self, tid: Tid) {
        self.lock().thread(self.id, tid).need_return = false;
    }

    /// A looper command from thread `tid`.
    pub fn looper(&self, tid: Tid, command: Looper) {
        let mut state = self.lock();
        let proc = state.proc(self.id);
        let thread = proc.threads.entry(tid).or_insert_with(Thread::new);
        match command {
            Looper::Register => {
                // A thread the process made itself cannot also be one it
                // was asked for, nor one it was not asked for.
                if !thread.entered && proc.requested_threads > 0 {
                    proc.requested_threads -= 1;
                    proc.requested_threads_started += 1;
                }
                thread.registered = true;
            }
            Looper::Enter => thread.entered = true,
            // A thread that leaves the pool still serves what it is given,
            // as on Linux.
            Looper::Exit => {}
        }
    }

    /// `BC_TRANSACTION`, or `BC_REPLY` if `reply`, from `sender`: `tr` with
    /// its `data`, or the error reading it. Errors go to the sender as
    /// returns, as on Linux.
    pub fn transact(
        &self,
        sender: Sender,
        tr: &TransactionData,
        reply: bool,
        data: Result<Vec<u8>, Errno>,
    ) {
        let mut state = self.lock();
        let sent = if reply {
            state.reply(self.id, sender, tr, data)
        } else {
            state.call(self.id, sender, tr, data)
        };
        if let Err((command, errno)) = sent {
            state.thread(self.id, sender.tid).fail(command, errno);
        }
    }

    /// `BC_FREE_BUFFER`: thread `tid` frees the buffer it received at guest
    /// address `addr`. Anything else is ignored, as on Linux.
    pub fn free_buffer(&self, tid: Tid, addr: u64) {
        let mut state = self.lock();
        state.thread(self.id, tid);
        let proc = state.proc(self.id);
        let Some(allocation) = proc.buffer.as_mut().and_then(|b| b.free(addr)) else {
            return;
        };
        if allocation.oneway {
            let next = proc.node.async_todo.pop_front();
            proc.node.has_async = next.is_some();
            if let Some(next) = next {
                state.give_proc(self.id, next);
            }
        }
    }

    /// Reads for thread `tid`, with `room` bytes left in its read buffer,
    /// `first` if nothing was read into it yet: what it has to read, or
    /// `None` if nothing, and then `waiter`, if given, is woken when there
    /// is something.
    pub fn read(
        &self,
        tid: Tid,
        room: u64,
        first: bool,
        waiter: Option<&Arc<Waiter>>,
    ) -> Option<Read> {
        self.lock().read(self.id, tid, room, first, waiter)
    }

    /// `BINDER_THREAD_EXIT`: thread `tid`'s state goes, and the calls it
    /// serves fail.
    pub fn thread_exit(&self, tid: Tid) {
        self.lock().release_thread(self.id, tid);
    }

    /// `BINDER_GET_EXTENDED_ERROR`: why thread `tid`'s last transaction
    /// failed, which is then forgotten.
    pub fn take_extended_error(&self, tid: Tid) -> ExtendedError {
        std::mem::take(&mut self.lock().thread(self.id, tid).error)
    }

    /// Its readiness, as `poll` reports it: readable when there is a call
    /// for the process or something for one of its threads (Linux asks
    /// about the polling thread alone, which a description does not know).
    pub fn poll(&self) -> u32 {
        self.lock().poll(self.id)
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = self.lock();
        state.proc(self.id).pollers.add(waiter, wanted);
        if state.poll(self.id) & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().proc(self.id).pollers.add(waiter, wanted);
    }
}

impl Drop for Binder {
    /// The last descriptor closed: the calls it serves or has yet to fail,
    /// and a context manager stops being one.
    fn drop(&mut self) {
        self.lock().release(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: u64 = 64 << 10;
    const EUID: u32 = 1000;

    /// A process with the device open and its buffer mapped.
    struct Side {
        binder: Binder,
        file: Arc<OpenFile>,
        base: u64,
    }

    impl Side {
        fn new(context: &Arc<Context>, pid: u32) -> Self {
            let binder = Binder::open(context, pid);
            let file = Arc::new(OpenFile::shared_anonymous(SIZE).unwrap());
            let base = u64::from(pid) << 24;
            binder.set_mapped(Arc::clone(&file), base, SIZE);
            Self { binder, file, base }
        }

        /// Its thread `tid`, a looper that has used the device.
        fn looper(&self, tid: Tid) {
            self.binder.looper(tid, Looper::Enter);
            self.binder.seen(tid);
        }

        fn send(&self, tid: Tid, tr: &TransactionData, reply: bool, data: &[u8]) {
            let sender = Sender {
                tid,
                pid: self.binder.pid,
                euid: EUID,
            };
            self.binder.transact(sender, tr, reply, Ok(data.to_vec()));
        }

        /// What thread `tid` reads, after the `BR_NOOP` that starts it.
        fn read(&self, tid: Tid) -> Option<Vec<Ret>> {
            let read = self.binder.read(tid, 1024, true, None)?;
            let mut returns = decode(&read.bytes);
            assert_eq!(returns.remove(0), Ret::Plain(BR_NOOP));
            Some(returns)
        }

        /// The data of a transaction it received.
        fn data(&self, tr: &TransactionData) -> Vec<u8> {
            let mut data = vec![0; to_len(tr.data_size)];
            self.file.pread(&mut data, tr.buffer - self.base).unwrap();
            data
        }
    }

    fn to_len(size: u64) -> usize {
        usize::try_from(size).unwrap()
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Ret {
        Plain(u32),
        Transaction(u32, TransactionData),
    }

    fn decode(mut bytes: &[u8]) -> Vec<Ret> {
        let mut returns = Vec::new();
        while let Some((command, rest)) = bytes.split_first_chunk::<4>() {
            let command = u32::from_le_bytes(*command);
            if command == BR_TRANSACTION || command == BR_REPLY {
                let (tr, rest) = rest.split_first_chunk().unwrap();
                returns.push(Ret::Transaction(command, TransactionData::from_bytes(tr)));
                bytes = rest;
            } else {
                returns.push(Ret::Plain(command));
                bytes = rest;
            }
        }
        returns
    }

    fn call(code: u32, flags: u32) -> TransactionData {
        TransactionData {
            code,
            flags,
            ..TransactionData::default()
        }
    }

    /// The one transaction in `returns`, after the plain returns `before`.
    fn received(returns: Option<Vec<Ret>>, before: &[u32]) -> TransactionData {
        let mut returns = returns.expect("something to read");
        let Some(Ret::Transaction(_, tr)) = returns.pop() else {
            panic!("a transaction last: {returns:?}");
        };
        let plain: Vec<Ret> = before.iter().map(|&c| Ret::Plain(c)).collect();
        assert_eq!(returns, plain);
        tr
    }

    fn manager_and_client() -> (Arc<Context>, Side, Side) {
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0xabc0, 0xdef0).unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        (context, manager, client)
    }

    #[test]
    fn transaction_data_round_trips() {
        let tr = TransactionData {
            target: 1,
            cookie: 2,
            code: 3,
            flags: 4,
            sender_pid: 5,
            sender_euid: 6,
            data_size: 7,
            offsets_size: 8,
            buffer: 9,
            offsets: 10,
        };
        let bytes = tr.to_bytes();
        assert_eq!(bytes[16..20], 3u32.to_le_bytes());
        assert_eq!(bytes[56..64], 10u64.to_le_bytes());
        assert_eq!(TransactionData::from_bytes(&bytes), tr);
    }

    #[test]
    fn one_context_manager_at_a_time_and_only_its_user() {
        let context = Context::new(DEVICES[0]);
        let first = Binder::open(&context, 10);
        let second = Binder::open(&context, 11);
        assert_eq!(first.path(), b"/dev/binder");
        assert_eq!(first.become_manager(1000, 0, 0), Ok(()));
        assert_eq!(first.become_manager(1000, 0, 0), Err(Errno::EBUSY), "twice");
        assert_eq!(second.become_manager(1000, 0, 0), Err(Errno::EBUSY));
        // Another process's closing leaves the manager be.
        drop(Binder::open(&context, 12));
        assert_eq!(second.become_manager(1000, 0, 0), Err(Errno::EBUSY));
        drop(first);
        assert_eq!(
            second.become_manager(0, 0, 0),
            Err(Errno::EPERM),
            "another user"
        );
        assert_eq!(
            second.become_manager(1000, 0, 0),
            Ok(()),
            "the manager closed"
        );
    }

    #[test]
    fn only_the_opener_maps_the_buffer_and_only_once() {
        let context = Context::new(DEVICES[0]);
        let binder = Binder::open(&context, 10);
        assert_eq!(binder.check_map(11), Err(Errno::EINVAL));
        assert_eq!(binder.check_map(10), Ok(()));
        let file = Arc::new(OpenFile::shared_anonymous(SIZE).unwrap());
        binder.set_mapped(file, 0x1000, SIZE);
        assert_eq!(binder.check_map(10), Err(Errno::EBUSY));
    }

    #[test]
    fn a_new_threads_first_read_returns_at_once() {
        let context = Context::new(DEVICES[0]);
        let binder = Binder::open(&context, 10);
        let read = binder.read(10, 256, true, None).unwrap();
        assert_eq!(read.bytes, BR_NOOP.to_le_bytes());
        assert!(!read.spawn_looper);
        assert_eq!(binder.read(10, 256, true, None), None, "then waits");
        // As after any other ioctl.
        binder.seen(11);
        assert_eq!(binder.read(11, 256, true, None), None);
    }

    #[test]
    fn a_call_and_its_reply() {
        let (_context, manager, client) = manager_and_client();
        assert_eq!(manager.read(10), None, "nothing to serve");
        client.send(20, &call(7, 0), false, b"hello");
        // The caller hears that its call went only with the reply.
        assert_eq!(client.read(20), None);

        let tr = received(manager.read(10), &[]);
        assert_eq!((tr.target, tr.cookie, tr.code), (0xabc0, 0xdef0, 7));
        assert_eq!((tr.sender_pid, tr.sender_euid), (20, EUID));
        assert_eq!((tr.data_size, tr.offsets_size), (5, 0));
        assert_eq!(tr.buffer, manager.base);
        assert_eq!(tr.offsets, manager.base + 8);
        assert_eq!(manager.data(&tr), b"hello");

        let caller = Arc::new(Waiter::new());
        assert_eq!(client.binder.read(20, 1024, true, Some(&caller)), None);
        manager.send(10, &call(0, 0), true, b"world!");
        assert_eq!(caller.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        let reply = received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!((reply.target, reply.cookie, reply.sender_pid), (0, 0, 0));
        assert_eq!(reply.sender_euid, EUID);
        assert_eq!(reply.buffer, client.base);
        assert_eq!(reply.offsets, client.base + 8);
        assert_eq!(client.data(&reply), b"world!");

        // Buffers are taken first-fit, and a freed one is used again.
        client.send(20, &call(8, 0), false, b"again");
        let again = received(manager.read(10), &[]);
        assert_eq!(again.buffer, manager.base + 8, "the first still in use");
        manager.binder.free_buffer(10, tr.buffer);
        manager.binder.free_buffer(10, tr.buffer);
        manager.send(10, &call(0, 0), true, b"");
        let reply = received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(reply.data_size, 0);
        assert_eq!(
            reply.buffer,
            client.base + 8,
            "the first reply still in use"
        );
        client.send(20, &call(9, 0), false, b"third");
        // Calls to the process are read only by a thread with nothing of
        // its own when it starts reading, as on Linux.
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        assert_eq!(received(manager.read(10), &[]).buffer, manager.base);
    }

    #[test]
    fn one_way_calls_to_a_node_are_served_one_at_a_time() {
        let (_context, manager, client) = manager_and_client();
        for code in [1, 2] {
            client.send(20, &call(code, TF_ONE_WAY), false, b"x");
            assert_eq!(
                client.read(20),
                Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
            );
        }
        let first = received(manager.read(10), &[]);
        assert_eq!(
            (first.code, first.flags, first.sender_pid),
            (1, TF_ONE_WAY, 0)
        );
        assert_eq!(manager.read(10), None, "the second waits");
        // A reply to a one-way call is to nothing.
        manager.send(10, &call(0, 0), true, b"");
        assert_eq!(manager.read(10), Some(vec![Ret::Plain(BR_FAILED_REPLY)]));
        manager.binder.free_buffer(10, first.buffer);
        let second = received(manager.read(10), &[]);
        assert_eq!(second.code, 2);
        manager.binder.free_buffer(10, second.buffer);
        client.send(20, &call(3, TF_ONE_WAY), false, b"x");
        assert_eq!(received(manager.read(10), &[]).code, 3, "none waiting");
    }

    #[test]
    fn one_way_calls_take_at_most_half_the_buffer() {
        let (_context, manager, client) = manager_and_client();
        let half = vec![0; to_len(SIZE / 2)];
        client.send(20, &call(1, TF_ONE_WAY), false, &half);
        assert_eq!(
            client.read(20),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        client.send(20, &call(2, TF_ONE_WAY), false, b"x");
        assert_eq!(client.read(20), Some(vec![Ret::Plain(BR_FAILED_REPLY)]));
        let error = client.binder.take_extended_error(20);
        assert_eq!((error.command, error.param), (BR_FAILED_REPLY, -28));
        assert_eq!(
            client.binder.take_extended_error(20),
            ExtendedError::default()
        );
        // A call that waits may have the rest.
        client.send(20, &call(3, 0), false, &half);
        assert_eq!(client.read(20), None, "sent");
        let first = received(manager.read(10), &[]);
        manager.binder.free_buffer(10, first.buffer);
        client.send(21, &call(4, TF_ONE_WAY), false, b"x");
        assert_eq!(
            client.read(21),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
    }

    #[test]
    fn calls_that_cannot_be_sent() {
        let context = Context::new(DEVICES[0]);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        let fails = |command: u32, errno: Errno| {
            assert_eq!(client.read(20), Some(vec![Ret::Plain(command)]));
            let error = client.binder.take_extended_error(20);
            assert_eq!((error.command, error.param), (command, -errno.get()));
        };
        client.send(20, &call(1, 0), false, b"");
        fails(BR_DEAD_REPLY, Errno::EINVAL);

        let manager = Binder::open(&context, 10);
        manager.become_manager(EUID, 0, 0).unwrap();
        client.send(20, &call(1, 0), false, b"");
        fails(BR_DEAD_REPLY, Errno::ESRCH);
        drop(manager);

        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0, 0).unwrap();
        let mut other = call(1, 0);
        other.target = 1;
        client.send(20, &other, false, b"");
        fails(BR_FAILED_REPLY, Errno::EINVAL);
        manager.send(10, &call(1, 0), false, b"");
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_FAILED_REPLY)]),
            "itself"
        );
        client.send(20, &call(1, 0), false, &vec![0; to_len(SIZE) + 1]);
        fails(BR_FAILED_REPLY, Errno::ENOSPC);
        let sender = Sender {
            tid: 20,
            pid: 20,
            euid: EUID,
        };
        client
            .binder
            .transact(sender, &call(1, 0), false, Err(Errno::EFAULT));
        fails(BR_FAILED_REPLY, Errno::EFAULT);
        client.send(20, &call(1, 0), true, b"");
        fails(BR_FAILED_REPLY, Errno::EPROTO);
        // A thread waiting for its reply cannot call again.
        client.send(20, &call(1, 0), false, b"");
        client.send(20, &call(2, 0), false, b"");
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_FAILED_REPLY)
            ])
        );
        assert_eq!(
            client.binder.take_extended_error(20).param,
            -Errno::EPROTO.get()
        );
    }

    #[test]
    fn a_nested_call_goes_to_the_thread_that_waits() {
        let (context, manager, client) = manager_and_client();
        client.looper(20);
        client.looper(21);
        client.send(20, &call(1, 0), false, b"");
        let first = received(manager.read(10), &[]);
        // As if the client had sent the manager a handle to itself (#137).
        let to_client = |context: &Arc<Context>| context.lock().manager = Some(client.binder.id);
        to_client(&context);
        let waiter = Arc::new(Waiter::new());
        assert_eq!(client.binder.read(21, 1024, true, Some(&waiter)), None);
        manager.send(10, &call(2, 0), false, b"back");
        assert_eq!(waiter.ended(), None, "not for any thread");
        assert_eq!(client.read(21), None);
        let nested = received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!((nested.code, nested.sender_pid), (2, 10));
        assert_eq!(client.data(&nested), b"back");
        // The client's thread answers the nested call, then the manager
        // the first.
        client.send(20, &call(0, 0), true, b"");
        assert_eq!(
            client.read(20),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        assert_eq!(
            received(manager.read(10), &[BR_TRANSACTION_COMPLETE]).code,
            0
        );
        manager.send(10, &call(0, 0), true, b"done");
        let reply = received(client.read(20), &[]);
        assert_eq!(client.data(&reply), b"done");
        assert_eq!(first.code, 1);
        // Once nothing is nested, a call goes to any thread.
        client.send(20, &call(3, 0), false, b"");
        manager.send(10, &call(4, 0), false, b"");
        assert_eq!(received(client.read(21), &[]).code, 4);
    }

    #[test]
    fn a_nested_call_follows_the_chain_back() {
        // The client calls the manager, whose thread calls a third process,
        // whose thread calls the client: that goes to the client's thread
        // that waits.
        let (context, manager, client) = manager_and_client();
        let third = Side::new(&context, 30);
        third.looper(30);
        client.looper(21);
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(10), &[]);
        context.lock().manager = Some(third.binder.id);
        manager.send(10, &call(2, 0), false, b"");
        received(third.read(30), &[]);
        context.lock().manager = Some(client.binder.id);
        third.send(30, &call(3, 0), false, b"");
        assert_eq!(client.read(21), None);
        let nested = received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(nested.code, 3);
    }

    #[test]
    fn calls_fail_when_the_receiver_goes() {
        let (context, manager, client) = manager_and_client();
        // Before it reads the call.
        client.send(20, &call(1, 0), false, b"");
        drop(manager);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_DEAD_REPLY)
            ])
        );

        // While a thread serves it.
        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0, 0).unwrap();
        manager.looper(10);
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(10), &[]);
        manager.binder.thread_exit(10);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_DEAD_REPLY)
            ])
        );

        // A nested call not yet read.
        manager.looper(11);
        client.looper(20);
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(11), &[]);
        context.lock().manager = Some(client.binder.id);
        manager.send(11, &call(2, 0), false, b"");
        client.binder.thread_exit(20);
        assert_eq!(
            manager.read(11),
            Some(vec![
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_DEAD_REPLY)
            ])
        );
        // The first call's caller is gone: its reply goes nowhere.
        manager.send(11, &call(0, 0), true, b"");
        assert_eq!(
            manager.read(11),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
    }

    #[test]
    fn a_reply_to_a_caller_that_went() {
        let (_context, manager, client) = manager_and_client();
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(10), &[]);
        drop(client);
        manager.send(10, &call(0, 0), true, b"");
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        assert!(manager.binder.lock().transactions.is_empty());
    }

    #[test]
    fn a_reply_that_does_not_fit_fails_the_caller() {
        let (_context, manager, client) = manager_and_client();
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(10), &[]);
        manager.send(10, &call(0, 0), true, &vec![0; to_len(SIZE) + 1]);
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_FAILED_REPLY)
            ])
        );
        assert_eq!(
            client.binder.take_extended_error(20).param,
            -Errno::ENOSPC.get()
        );
        // Its stack is empty again: it may call.
        client.send(20, &call(2, 0), false, b"");
        assert_eq!(received(manager.read(10), &[]).code, 2);
    }

    #[test]
    fn work_wakes_a_looper_that_waits_for_it_and_pollers() {
        let (_context, manager, client) = manager_and_client();
        manager.binder.seen(11);
        let (looper, other, poller, watcher) = (
            Arc::new(Waiter::new()),
            Arc::new(Waiter::new()),
            Arc::new(Waiter::new()),
            Arc::new(Waiter::new()),
        );
        assert_eq!(manager.binder.read(11, 256, true, Some(&other)), None);
        assert_eq!(manager.binder.read(10, 256, true, Some(&looper)), None);
        assert_eq!(manager.binder.poll(), 0);
        manager.binder.wait(&poller, events::IN);
        manager.binder.watch(&watcher, events::IN);
        assert_eq!(poller.ended(), None);
        client.send(20, &call(1, 0), false, b"");
        assert_eq!(looper.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(other.ended(), None, "not a looper");
        assert_eq!(poller.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(watcher.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(manager.binder.poll(), events::IN);
        let ready = Arc::new(Waiter::new());
        manager.binder.wait(&ready, events::IN);
        assert_eq!(ready.ended(), Some(crate::wait::WaitEnd::Woken), "already");
        let later = Arc::new(Waiter::new());
        manager.binder.watch(&later, events::IN);
        assert_eq!(later.ended(), None);
        received(manager.read(10), &[]);
        assert_eq!(manager.binder.poll(), 0);
        // A deferred return is not readiness.
        assert_eq!(client.binder.poll(), 0);
        manager.send(10, &call(0, 0), true, b"");
        assert_eq!(client.binder.poll(), events::IN);
    }

    #[test]
    fn calls_to_a_process_are_for_its_loopers_alone() {
        let (_context, manager, client) = manager_and_client();
        // A thread outside the pool, and a looper whose wait ended, sleep
        // before the looper that will be woken.
        manager.binder.seen(8);
        let (outside, ended, looper) = (
            Arc::new(Waiter::new()),
            Arc::new(Waiter::new()),
            Arc::new(Waiter::new()),
        );
        assert_eq!(manager.binder.read(8, 256, true, Some(&outside)), None);
        manager.looper(9);
        assert_eq!(manager.binder.read(9, 256, true, Some(&ended)), None);
        ended.interrupt();
        assert_eq!(manager.binder.read(10, 256, true, Some(&looper)), None);
        client.send(20, &call(1, 0), false, b"");
        assert_eq!(outside.ended(), None);
        assert_eq!(looper.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(manager.read(8), None, "not a looper");
        assert_eq!(manager.binder.read(8, 256, false, None), None);
        assert_eq!(received(manager.read(9), &[]).code, 1);
    }

    #[test]
    fn a_thread_cannot_reply_to_or_call_past_its_own_call() {
        // The manager's thread 20 makes a nested call to the client's
        // thread 20: its own call, not one it serves, is on top.
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0, 0).unwrap();
        manager.looper(20);
        let client = Side::new(&context, 20);
        client.looper(20);
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(20), &[]);
        context.lock().manager = Some(client.binder.id);
        manager.send(20, &call(2, 0), false, b"");
        received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        manager.send(20, &call(0, 0), true, b"");
        manager.send(20, &call(3, 0), false, b"");
        assert_eq!(
            manager
                .binder
                .read(20, 1024, true, None)
                .map(|r| decode(&r.bytes)),
            Some(vec![
                Ret::Plain(BR_NOOP),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Plain(BR_FAILED_REPLY),
                Ret::Plain(BR_FAILED_REPLY),
            ])
        );
        // Its thread goes: the client's call it served fails, and the
        // nested call it made is answered to no one.
        manager.binder.thread_exit(20);
        assert_eq!(client.read(20), Some(vec![Ret::Plain(BR_DEAD_REPLY)]));
        client.send(20, &call(0, 0), true, b"");
        assert_eq!(
            client.read(20),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        // What is left of the client's stack went with its call: it may
        // call again.
        context.lock().manager = Some(manager.binder.id);
        manager.looper(21);
        client.send(20, &call(4, 0), false, b"");
        assert_eq!(received(manager.read(21), &[]).code, 4);
    }

    #[test]
    fn a_read_fills_what_room_there_is() {
        let (_context, manager, client) = manager_and_client();
        client.send(20, &call(1, TF_ONE_WAY), false, b"");
        client.send(21, &call(1, TF_ONE_WAY), false, b"");
        // Each return needs room for a transaction.
        let read = client
            .binder
            .read(20, 4 + RETURN_ROOM - 1, true, None)
            .unwrap();
        assert_eq!(read.bytes, BR_NOOP.to_le_bytes());
        let read = client.binder.read(20, RETURN_ROOM, false, None).unwrap();
        assert_eq!(read.bytes, BR_TRANSACTION_COMPLETE.to_le_bytes());
        // Not first: nothing to read returns nothing.
        client.binder.seen(20);
        assert_eq!(client.binder.read(20, 1024, false, None), None);
        received(manager.read(10), &[]);
    }

    #[test]
    fn threads_are_asked_for_up_to_the_maximum() {
        let (_context, manager, client) = manager_and_client();
        let spawns = |tid| {
            manager
                .binder
                .read(tid, 256, true, None)
                .map(|r| r.spawn_looper)
        };
        manager.binder.set_max_threads(1);
        client.send(20, &call(1, TF_ONE_WAY), false, b"");
        assert_eq!(spawns(10), Some(true), "no thread waits");
        client.send(20, &call(1, TF_ONE_WAY), false, b"");
        let first = manager.binder.lock().proc(manager.binder.id).todo.len();
        assert_eq!(first, 0, "queued for the node");
        manager.binder.looper(11, Looper::Register);
        manager.binder.seen(11);
        // Asked for and started: no more.
        manager.binder.free_buffer(10, manager.base);
        assert_eq!(spawns(11), Some(false));
        // A thread not asked for that registers counts for nothing.
        manager.binder.looper(12, Looper::Register);
        manager.binder.set_max_threads(2);
        manager.binder.free_buffer(11, manager.base + 8);
        client.send(20, &call(1, TF_ONE_WAY), false, b"");
        assert_eq!(spawns(12), Some(true));
        // Not for a thread outside the pool.
        manager.binder.set_max_threads(3);
        manager.binder.looper(13, Looper::Exit);
        client.send(20, &call(1, TF_ONE_WAY), false, b"");
        assert_eq!(spawns(13), Some(false));
    }

    #[test]
    fn buffers_are_first_fit() {
        let file = Arc::new(OpenFile::shared_anonymous(64).unwrap());
        let mut buffer = Buffer::new(file, 0x1000, 64);
        assert_eq!(buffer.alloc(0, false), Ok(0), "at least eight bytes");
        assert_eq!(buffer.alloc(9, false), Ok(8), "rounded up");
        assert_eq!(buffer.alloc(40, false), Ok(24));
        assert_eq!(buffer.alloc(1, false), Err(Errno::ENOSPC));
        assert!(buffer.free(0x1008).is_none(), "not received");
        for allocation in buffer.used.values_mut() {
            allocation.delivered = true;
        }
        assert_eq!(buffer.free(0x1008).map(|a| a.size), Some(16));
        assert_eq!(buffer.free(0x1008).map(|a| a.size), None, "twice");
        assert_eq!(buffer.free(0x0fff).map(|a| a.size), None);
        assert_eq!(buffer.alloc(16, true), Ok(8));
        assert_eq!(buffer.free_async, 16);
        assert_eq!(buffer.alloc(u64::MAX, false), Err(Errno::ENOSPC));
        assert_eq!(
            buffer.alloc(17, true),
            Err(Errno::ENOSPC),
            "half for one-way calls"
        );
        buffer.used.get_mut(&8).unwrap().delivered = true;
        assert!(buffer.free(0x1008).is_some_and(|a| a.oneway));
        assert_eq!(buffer.free_async, 32);
    }
}
