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
//! A call is a transaction from a caller's thread to a node (see
//! [`objects`] for nodes and the handles that reach them), answered by a
//! reply from the thread that received it. As on Linux:
//!
//! - A call's data is copied into a buffer allocated in the receiver's
//!   receive buffer, which the receiver frees with `BC_FREE_BUFFER`. A
//!   reply's goes into the caller's.
//! - The Binder objects in it are translated for the receiver, and hold
//!   references until the buffer is freed. File descriptors in it are
//!   installed in the receiver when it reads the transaction.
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
//! All of a device's state is under its one lock, as under Linux's
//! original global Binder lock: a call touches the caller and the callee
//! at once, and one lock keeps that simple. It is taken after the calling
//! process's lock, like every kernel lock. Files that transactions carried
//! are dropped only once it is released, as one may be a Binder device.

mod buffer;
pub mod death;
pub mod freeze;
pub mod host;
pub mod objects;
pub mod parcel;

use std::collections::{BTreeMap, VecDeque};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use buffer::Buffer;
use objects::{Node, Ref, RefChange};

use crate::errno::Errno;
use crate::fs::{Description, OpenFile};
use crate::process::Tid;
use crate::wait::{WaitQueue, Waiter, events};

/// The Binder protocol version (`BINDER_CURRENT_PROTOCOL_VERSION` for
/// 64-bit processes).
pub const PROTOCOL_VERSION: i32 = 8;

/// The devices there are, by guest path.
pub const DEVICES: [&[u8]; 2] = [b"/dev/binder", b"/dev/hwbinder"];

/// The most of its receive buffer a process can use, however much of it
/// it maps, as on Linux.
pub const BUFFER_MAX: u64 = 4 << 20;

/// The security context a node that asks for it (as servicemanager's
/// does) is given for every caller: every process's, as the runtime shows
/// SELinux (see [`crate::selinux`]).
pub const SECURITY_CONTEXT: &[u8] = crate::selinux::CONTEXT;

/// `TF_ONE_WAY`: a call with no reply.
pub const TF_ONE_WAY: u32 = 0x01;
/// `TF_ACCEPT_FDS`: the reply may carry file descriptors.
pub const TF_ACCEPT_FDS: u32 = 0x10;

/// `BR_OK`: no error.
pub const BR_OK: u32 = 0x7201;
/// `BR_TRANSACTION`: a call to serve, with its `binder_transaction_data`.
pub const BR_TRANSACTION: u32 = 0x8040_7202;
/// `BR_TRANSACTION_SEC_CTX`: a call to serve, with the caller's security
/// context after its `binder_transaction_data`.
pub const BR_TRANSACTION_SEC_CTX: u32 = 0x8048_7202;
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

/// Room a read needs for one more return: the largest, a transaction with
/// a security context.
const RETURN_ROOM: u64 = 4 + TransactionData::SIZE as u64 + 8;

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

/// What a transaction sends: its data, the offsets of the Binder objects
/// in it, and the sender's files, by descriptor, for the descriptors in it.
pub struct Payload<'a> {
    /// The data.
    pub data: Vec<u8>,
    /// The objects' offsets in it.
    pub offsets: Vec<u64>,
    /// The contents of the buffers its buffer objects point to, in their
    /// order (see [`objects::buffers`]).
    pub buffers: Vec<Vec<u8>>,
    /// The sender's open file with a descriptor.
    pub files: &'a dyn Fn(u32) -> Option<Arc<Description>>,
}

impl std::fmt::Debug for Payload<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Payload")
            .field("data", &self.data)
            .field("offsets", &self.offsets)
            .finish_non_exhaustive()
    }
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
#[derive(Debug)]
pub struct Read {
    /// The returns.
    pub bytes: Vec<u8>,
    /// Whether the first word of the read buffer becomes `BR_SPAWN_LOOPER`,
    /// as Linux asks for another looper thread.
    pub spawn_looper: bool,
    /// Files the transaction read carried, to install in the reader: each
    /// with the guest address in the receive buffer of its descriptor,
    /// which [`Binder::put_fd`] writes.
    pub files: Vec<(u64, Arc<Description>)>,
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
    /// The context manager's node (handle 0), if any.
    manager: Option<u64>,
    /// The effective user ID of the first context manager: only that user
    /// may become one again, as on Linux.
    manager_uid: Option<u32>,
    /// The last ID given to a Binder process, node or transaction.
    last_id: u64,
    procs: BTreeMap<u64, Proc>,
    nodes: BTreeMap<u64, Node>,
    /// The transactions not yet received, and the calls not yet replied
    /// to, by ID.
    transactions: BTreeMap<u64, Transaction>,
    /// Files no transaction will deliver, dropped once the lock is
    /// released.
    graveyard: Vec<Arc<Description>>,
    /// The runtime's services that no program refers to any more, let go of
    /// then too.
    retired: Vec<Arc<dyn host::HostService>>,
    /// Death notifications, by ID.
    deaths: BTreeMap<u64, death::Death>,
    /// The runtime's own Binder process, once it serves something.
    host: Option<u64>,
    /// The services it answers, by node.
    hosted: BTreeMap<u64, host::Hosted>,
    /// The nodes of those that a parcel carried for the first time, which may
    /// have reached nobody.
    lent: Vec<u64>,
    /// Its calls that wait for a reply.
    asked: host::Asked,
    /// Who hears which calls that programs make to each other.
    ears: Vec<host::Listens>,
}

/// A Binder process's state.
#[derive(Debug, Default)]
struct Proc {
    /// The process that opened the device; the runtime's own has none.
    pid: Option<u32>,
    freezing: freeze::Freezing,
    buffer: Option<Buffer>,
    /// Calls for any of its looper threads, and news of its nodes.
    todo: VecDeque<Work>,
    threads: BTreeMap<Tid, Thread>,
    /// Its nodes, by address.
    nodes: BTreeMap<u64, u64>,
    /// Its references, by handle, and their handles, by node.
    refs: BTreeMap<u32, Ref>,
    descs: BTreeMap<u64, u32>,
    /// Waiters for its readiness, as `poll` reports it.
    pollers: WaitQueue,
    /// How many looper threads it may be asked to start.
    max_threads: u32,
    /// How many it was asked to start and has not yet.
    requested_threads: u32,
    /// How many it started when asked.
    requested_threads_started: u32,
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
    /// News of a node's references for its process.
    Node(u64),
    /// News of a death notification.
    Death(u64),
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
    /// Whether it was read: its buffer is then the receiver's, which may
    /// have freed it, for another transaction to have now.
    received: bool,
    /// What the receiver reads.
    data: TransactionData,
    /// The guest address of the caller's security context, if it carries
    /// one.
    security_ctx: Option<u64>,
    /// Files to install in the receiver, by guest address of their
    /// descriptors.
    files: Vec<(u64, Arc<Description>)>,
}

/// A transaction copied into its receiver's buffer.
struct Copied {
    data: TransactionData,
    security_ctx: Option<u64>,
    files: Vec<(u64, Arc<Description>)>,
}

/// Why a transaction could not be sent: the return for it, and the error.
type Failure = (u32, Errno);

/// Outcome of reading one queued return item for a thread.
enum ReadOne {
    /// A transaction (or death notification) ended this read batch.
    Done,
    /// A non-transaction return was written; more returns may follow.
    More,
    /// No queued work remained.
    Empty,
    /// The next transaction carries more files than the receiver can install.
    TooManyFiles,
}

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

    /// Gives process `id` `work` for any of its looper threads, and wakes
    /// one that waits for it.
    fn give_proc(&mut self, id: u64, work: Work) {
        let proc = self.proc(id);
        proc.todo.push_back(work);
        if let Some(thread) = proc.threads.values_mut().find(|t| t.waits_for_proc())
            && let Some((waiter, _)) = thread.waiter.take()
        {
            waiter.wake();
        }
        proc.pollers.notify(events::IN);
    }

    /// Forgets transaction `id`. If it was not received, its buffer is
    /// freed with the references its objects held, and its files are
    /// dropped once the lock is released.
    fn forget(&mut self, id: u64) -> Option<Transaction> {
        let mut txn = self.transactions.remove(&id)?;
        self.graveyard
            .extend(txn.files.drain(..).map(|(_, file)| file));
        if !txn.received
            && let Some(buffer) = self
                .procs
                .get_mut(&txn.to_proc)
                .and_then(|p| p.buffer.as_mut())
            && let Some(offset) = txn.data.buffer.checked_sub(buffer.guest)
            && let Some(allocation) = buffer.unalloc(offset)
        {
            self.release_holds(txn.to_proc, allocation.holds);
        }
        Some(txn)
    }

    /// Copies a transaction from thread `sender` of process `me` into the
    /// buffer of process `target`: its data, with its objects translated,
    /// then their offsets, then the security context if `security`.
    #[expect(clippy::too_many_arguments, reason = "what a transaction is")]
    fn copy_in(
        &mut self,
        (me, tid): (u64, Tid),
        target: u64,
        tr: &TransactionData,
        payload: Payload<'_>,
        accept_fds: bool,
        security: bool,
        node: Option<u64>,
    ) -> Result<Copied, Failure> {
        let oneway = tr.flags & TF_ONE_WAY != 0;
        let Payload {
            mut data,
            offsets,
            buffers,
            files,
        } = payload;
        let found =
            objects::objects(&data, &offsets).map_err(|_| (BR_FAILED_REPLY, Errno::EINVAL))?;
        // The data, then the offsets, then each buffer, each from a
        // multiple of 8, then the security context.
        let data_size = data.len() as u64;
        let offsets_size = 8 * offsets.len() as u64;
        let mut end = data_size.next_multiple_of(8) + offsets_size;
        let mut placed = Vec::with_capacity(buffers.len());
        for contents in &buffers {
            placed.push(end);
            end += (contents.len() as u64).next_multiple_of(8);
        }
        let context_at = end;
        if security {
            end += SECURITY_CONTEXT.len() as u64;
        }
        let Some(buffer) = self.procs.get_mut(&target).and_then(|p| p.buffer.as_mut()) else {
            return Err((BR_DEAD_REPLY, Errno::ESRCH));
        };
        let offset = buffer
            .alloc(end, oneway)
            .map_err(|errno| (BR_FAILED_REPLY, errno))?;
        let at = buffer.guest + offset;
        let mut scatter = objects::Scatter {
            buffers,
            offsets: placed,
            at,
        };
        let translated = self.translate(
            (me, tid),
            target,
            &mut data,
            &found,
            &mut scatter,
            files,
            accept_fds,
        );
        let buffer = self
            .procs
            .get_mut(&target)
            .and_then(|p| p.buffer.as_mut())
            .expect("allocated in");
        let translated = match translated {
            Ok(translated) => translated,
            Err(failure) => {
                buffer.unalloc(offset);
                return Err(failure);
            }
        };
        let mut bytes = data;
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        bytes.extend(offsets.iter().flat_map(|offset| offset.to_le_bytes()));
        for contents in scatter.buffers {
            bytes.extend_from_slice(&contents);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
        }
        if security {
            bytes.extend_from_slice(SECURITY_CONTEXT);
        }
        if let Err(errno) = buffer.write(offset, &bytes) {
            buffer.unalloc(offset);
            self.release_holds(target, translated.holds);
            return Err((BR_FAILED_REPLY, errno));
        }
        let allocation = buffer.used.get_mut(&offset).expect("just allocated");
        allocation.node = node;
        // A call keeps the node it goes to until its buffer is freed: the
        // caller may let go of it at once, as after a one-way call.
        if let Some(node) = node {
            let hold = objects::Hold::Node { node, strong: true };
            allocation.holds.push(hold);
            self.nodes.get_mut(&node).expect("called").local_strong += 1;
        }
        allocation.holds.extend(translated.holds);
        let at = buffer.guest + offset;
        Ok(Copied {
            data: TransactionData {
                target: 0,
                cookie: 0,
                code: tr.code,
                flags: tr.flags,
                sender_pid: 0,
                sender_euid: 0,
                data_size,
                offsets_size,
                buffer: at,
                offsets: at + data_size.next_multiple_of(8),
            },
            security_ctx: security.then_some(at + context_at),
            files: translated
                .files
                .into_iter()
                .map(|(offset, file)| (at + offset, file))
                .collect(),
        })
    }

    /// Process `me`'s thread sends a call.
    fn call(
        &mut self,
        me: u64,
        sender: Sender,
        tr: &TransactionData,
        payload: Result<Payload<'_>, Errno>,
    ) -> Result<(), Failure> {
        let oneway = tr.flags & TF_ONE_WAY != 0;
        #[expect(clippy::cast_possible_truncation, reason = "a handle is 32 bits")]
        let handle = tr.target as u32;
        let node_id = if handle == 0 {
            self.manager.ok_or((BR_DEAD_REPLY, Errno::EINVAL))?
        } else {
            self.ref_node(me, handle)
                .ok_or((BR_FAILED_REPLY, Errno::EINVAL))?
        };
        if let Some(service) = self.hosted(node_id) {
            let payload = payload.map_err(|errno| (BR_FAILED_REPLY, errno))?;
            return self.answer_hosted(me, sender, tr, payload, service.as_ref());
        }
        let node = &self.nodes[&node_id];
        let target = node.owner.ok_or((BR_DEAD_REPLY, Errno::EINVAL))?;
        let (ptr, cookie, accept_fds, security) =
            (node.ptr, node.cookie, node.accept_fds, node.security_ctx);
        if target == me {
            return Err((BR_FAILED_REPLY, Errno::EINVAL));
        }
        if !self.proc(target).freezing.admit(oneway) {
            return Err((freeze::BR_FROZEN_REPLY, Errno::EINVAL));
        }
        let to_thread = if oneway {
            None
        } else {
            self.nested_target(me, sender.tid, target)?
        };
        let payload = payload.map_err(|errno| (BR_FAILED_REPLY, errno))?;
        let heard = self
            .ear(tr.code, &payload.data)
            .map(|ear| (ear, (payload.data.clone(), payload.offsets.clone())));
        let copied = self.copy_in(
            (me, sender.tid),
            target,
            tr,
            payload,
            accept_fds,
            security,
            Some(node_id),
        )?;
        if let Some((ear, parcel)) = heard {
            self.tell(ear.as_ref(), (me, sender), tr.code, parcel);
        }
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
                received: false,
                data: TransactionData {
                    target: ptr,
                    cookie,
                    sender_pid: if oneway { 0 } else { sender.pid },
                    sender_euid: sender.euid,
                    ..copied.data
                },
                security_ctx: copied.security_ctx,
                files: copied.files,
            },
        );
        let held_up = self.proc(target).freezing.holds_up();
        let thread = self.thread(me, sender.tid);
        if oneway {
            let done = if held_up {
                freeze::BR_TRANSACTION_PENDING_FROZEN
            } else {
                BR_TRANSACTION_COMPLETE
            };
            thread.todo.push_back(Item::now(Work::Return(done)));
            let node = self.nodes.get_mut(&node_id).expect("a live node");
            if node.has_async {
                node.async_todo.push_back(id);
            } else {
                node.has_async = true;
                self.give_proc(target, Work::Transaction(id));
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
            None => self.give_proc(target, Work::Transaction(id)),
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
        payload: Result<Payload<'_>, Errno>,
    ) -> Result<(), Failure> {
        let Some(id) = self.stack(me, sender.tid) else {
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        };
        let call = &self.transactions[&id];
        if call.to_proc != me || call.to_thread != Some(sender.tid) {
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        }
        let (to_parent, from, from_parent) = (call.to_parent, call.from, call.from_parent);
        let accept_fds = call.data.flags & TF_ACCEPT_FDS != 0;
        self.thread(me, sender.tid).stack = to_parent;
        // The replier's transaction is complete whatever becomes of the
        // reply, as on Linux.
        let todo = &mut self.thread(me, sender.tid).todo;
        todo.push_back(Item::now(Work::Return(BR_TRANSACTION_COMPLETE)));
        let complete_at = todo.len() - 1;
        let Some((caller, caller_tid)) = from.filter(|&from| self.live_thread(from).is_some())
        else {
            self.fail_caller(Some(id), BR_DEAD_REPLY, Errno::ESRCH);
            return Ok(());
        };
        if self.thread(caller, caller_tid).stack != Some(id) {
            self.forget(id);
            return Err((BR_FAILED_REPLY, Errno::EPROTO));
        }
        // As on Linux, the completion comes after what sending the reply
        // gave the replier to read: news of the nodes it sent, which it
        // must take up while its reply still holds them.
        let complete = |state: &mut Self| {
            let todo = &mut state.thread(me, sender.tid).todo;
            if let Some(complete) = todo.remove(complete_at) {
                todo.push_back(complete);
            }
        };
        if self.is_host(caller) {
            self.forget(id);
            self.take_reply((me, sender.tid), caller_tid, tr, payload, complete);
            return Ok(());
        }
        let copied = payload
            .map_err(|errno| (BR_FAILED_REPLY, errno))
            .and_then(|payload| {
                let replier = (me, sender.tid);
                self.copy_in(replier, caller, tr, payload, accept_fds, false, None)
            });
        let copied = match copied {
            Ok(copied) => copied,
            Err((command, errno)) => {
                self.fail_caller(Some(id), command, errno);
                return Ok(());
            }
        };
        complete(self);
        self.forget(id);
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
                received: false,
                data: TransactionData {
                    sender_euid: sender.euid,
                    ..copied.data
                },
                security_ctx: None,
                files: copied.files,
            },
        );
        self.give_thread(caller, caller_tid, Item::now(Work::Transaction(reply)));
        Ok(())
    }

    /// Tells the caller of call `id` that it failed with `command`, and
    /// forgets the call. A caller that has gone is skipped for the call
    /// it was serving in turn, as on Linux.
    fn fail_caller(&mut self, mut id: Option<u64>, command: u32, errno: Errno) {
        while let Some(txn) = id.and_then(|id| self.forget(id)) {
            if let Some((caller, tid)) = txn.from
                && self.is_host(caller)
            {
                self.host_reply_failed(tid);
                return;
            }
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
        if self
            .manager
            .is_some_and(|node| self.nodes[&node].owner == Some(me))
        {
            self.manager = None;
        }
        let tids: Vec<Tid> = self.proc(me).threads.keys().copied().collect();
        for tid in tids {
            self.release_thread(me, tid);
        }
        let todo = std::mem::take(&mut self.proc(me).todo);
        for work in todo {
            if let Work::Transaction(id) = work {
                self.drop_unread(id);
            }
        }
        self.release_objects(me);
        // Its calls elsewhere stay, for their receivers to reply to: its
        // threads are gone, and a reply finds no caller (IDs are not
        // reused).
        let to_it: Vec<u64> = self
            .transactions
            .iter()
            .filter(|(_, txn)| txn.to_proc == me)
            .map(|(&id, _)| id)
            .collect();
        for id in to_it {
            self.forget(id);
        }
        self.procs.remove(&me);
    }

    /// The next return for thread `tid` of process `me`, if any, written
    /// to `out`, and the files it carries to `files`.
    fn read_one(
        &mut self,
        me: u64,
        tid: Tid,
        for_proc: bool,
        free_fds: usize,
        out: &mut Vec<u8>,
        files: &mut Vec<(u64, Arc<Description>)>,
    ) -> ReadOne {
        let proc = self.proc(me);
        let thread = proc.threads.get_mut(&tid).expect("a reading thread");
        let (from_thread, work) = match thread.todo.front() {
            Some(item) => (true, item.work),
            None if for_proc => match proc.todo.front() {
                Some(&work) => (false, work),
                None => return ReadOne::Empty,
            },
            None => return ReadOne::Empty,
        };
        if let Work::Transaction(id) = work
            && let Some(txn) = self.transactions.get(&id)
            && txn.files.len() > free_fds
        {
            return ReadOne::TooManyFiles;
        }
        let proc = self.proc(me);
        if from_thread {
            proc.threads
                .get_mut(&tid)
                .expect("a reading thread")
                .todo
                .pop_front();
        } else {
            proc.todo.pop_front();
        }
        let id = match work {
            Work::Return(command) => {
                out.extend_from_slice(&command.to_le_bytes());
                return ReadOne::More;
            }
            Work::Node(node) => {
                self.read_node(node, out);
                return ReadOne::More;
            }
            Work::Death(death) => {
                return if self.read_death(death, out) {
                    ReadOne::Done
                } else {
                    ReadOne::More
                };
            }
            Work::Transaction(id) => id,
        };
        // One that failed meanwhile is gone.
        let Some(txn) = self.transactions.get_mut(&id) else {
            return ReadOne::More;
        };
        let command = match (txn.reply, txn.security_ctx) {
            (true, _) => BR_REPLY,
            (false, None) => BR_TRANSACTION,
            (false, Some(_)) => BR_TRANSACTION_SEC_CTX,
        };
        out.extend_from_slice(&command.to_le_bytes());
        out.extend_from_slice(&txn.data.to_bytes());
        if let Some(context) = txn.security_ctx {
            out.extend_from_slice(&context.to_le_bytes());
        }
        files.append(&mut txn.files);
        txn.received = true;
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
        ReadOne::Done
    }

    /// Reads for thread `tid` of process `me`: see [`Binder::read_for`].
    fn read(
        &mut self,
        me: u64,
        tid: Tid,
        room: u64,
        first: bool,
        free_fds: usize,
        waiter: Option<&Arc<Waiter>>,
    ) -> Result<Option<Read>, Errno> {
        if first && room < 4 {
            return Err(Errno::EINVAL);
        }
        let thread = self.thread(me, tid);
        thread.waiter = None;
        let for_proc = thread.for_proc();
        let need_return = thread.need_return;
        let own_work = thread.todo.iter().any(|item| !item.deferred);
        let proc_work = for_proc && !self.proc(me).todo.is_empty();
        let mut out = Vec::new();
        let mut files = Vec::new();
        if first {
            out.extend_from_slice(&BR_NOOP.to_le_bytes());
        }
        let has_work = need_return || own_work || proc_work;
        let mut ran_dry = false;
        let mut too_many_files = false;
        if has_work {
            while room.saturating_sub(out.len() as u64) >= RETURN_ROOM {
                match self.read_one(me, tid, for_proc, free_fds, &mut out, &mut files) {
                    ReadOne::Done => break,
                    ReadOne::More => {}
                    ReadOne::Empty => {
                        ran_dry = true;
                        break;
                    }
                    ReadOne::TooManyFiles => {
                        too_many_files = true;
                        break;
                    }
                }
            }
        }
        let prefix = if first { 4 } else { 0 };
        if too_many_files && out.len() == prefix {
            return Err(Errno::EMFILE);
        }
        // Nothing, or nothing after all (another thread took the call):
        // wait, as Linux does unless the thread is new.
        if !has_work || (ran_dry && first && out.len() == 4 && !need_return) {
            let thread = self.thread(me, tid);
            if let Some(waiter) = waiter {
                thread.waiter = Some((Arc::clone(waiter), thread.for_proc()));
            }
            return Ok(None);
        }
        let proc = self.proc(me);
        let thread = proc.threads.get_mut(&tid).expect("a reading thread");
        thread.need_return = false;
        let is_looper = thread.is_looper();
        let spawn_looper = first
            && proc.requested_threads == 0
            && !proc.threads.values().any(Thread::waits_for_proc)
            && proc.requested_threads_started < proc.max_threads
            && is_looper;
        if spawn_looper {
            proc.requested_threads += 1;
        }
        Ok(Some(Read {
            bytes: out,
            spawn_looper,
            files,
        }))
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

/// The device state, locked; files it no longer needs are dropped after
/// the lock is released.
struct Locked<'a>(Option<MutexGuard<'a, State>>);

impl Deref for Locked<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        self.0.as_ref().expect("locked until dropped")
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        self.0.as_mut().expect("locked until dropped")
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        let dead = self.0.as_mut().map(|state| {
            (
                std::mem::take(&mut state.graveyard),
                std::mem::take(&mut state.retired),
            )
        });
        self.0 = None;
        drop(dead);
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

    /// Answers `service` as `name`, registered with the context manager
    /// (see [`host`]).
    pub fn serve(self: &Arc<Self>, name: &str, service: Arc<dyn host::HostService>) {
        service.served(host::Callbacks::new(self));
        self.lock().serve(name, service);
    }

    /// Has `ear` hear the calls with `codes` of `interface` that programs make
    /// to each other, and gives it a way to call what it keeps.
    pub fn overhear(
        self: &Arc<Self>,
        interface: &'static str,
        codes: &'static [u32],
        ear: Arc<dyn host::Ear>,
    ) -> host::Callbacks {
        self.lock().overhear(interface, codes, ear);
        host::Callbacks::new(self)
    }

    /// The names of the services the runtime answers on it.
    pub fn served(&self) -> Vec<String> {
        self.lock()
            .hosted_names()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    fn lock(&self) -> Locked<'_> {
        // Every update leaves the state consistent.
        Locked(Some(
            self.state.lock().unwrap_or_else(PoisonError::into_inner),
        ))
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
        let proc = Proc {
            pid: Some(pid),
            ..Proc::default()
        };
        state.procs.insert(id, proc);
        Self {
            context: Arc::clone(context),
            id,
            pid,
        }
    }

    fn lock(&self) -> Locked<'_> {
        self.context.lock()
    }

    /// The device's guest path.
    pub fn path(&self) -> &'static [u8] {
        self.context.path
    }

    /// Makes it the context manager, for a process with effective user ID
    /// `euid`, its node at `ptr` with `cookie` and `flat_binder_object`
    /// `flags`: `EBUSY` if there is one already, `EPERM` if an earlier one
    /// belonged to another user.
    pub fn become_manager(
        &self,
        euid: u32,
        ptr: u64,
        cookie: u64,
        flags: u32,
    ) -> Result<(), Errno> {
        let mut state = self.lock();
        if state.manager.is_some() {
            return Err(Errno::EBUSY);
        }
        if state.manager_uid.is_some_and(|uid| uid != euid) {
            return Err(Errno::EPERM);
        }
        let node = state.new_node(self.id, ptr, cookie, flags);
        state.hold_forever(node);
        state.manager = Some(node);
        state.manager_uid = Some(euid);
        state.register_all();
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
    /// its `payload`, or the error reading it. Errors go to the sender as
    /// returns, as on Linux; objects the runtime does not translate yet
    /// change nothing and are reported.
    pub fn transact(
        &self,
        sender: Sender,
        tr: &TransactionData,
        reply: bool,
        payload: Result<Payload<'_>, Errno>,
    ) {
        let mut state = self.lock();
        let sent = if reply {
            state.reply(self.id, sender, tr, payload)
        } else {
            state.call(self.id, sender, tr, payload)
        };
        if let Err((command, errno)) = sent {
            state.thread(self.id, sender.tid).fail(command, errno);
        }
    }

    /// `BC_FREE_BUFFER`: thread `tid` frees the buffer it received at guest
    /// address `addr`, and the references its objects held. Anything else
    /// is ignored, as on Linux.
    pub fn free_buffer(&self, tid: Tid, addr: u64) {
        let mut state = self.lock();
        state.thread(self.id, tid);
        let proc = state.proc(self.id);
        let Some(allocation) = proc.buffer.as_mut().and_then(|b| b.free(addr)) else {
            return;
        };
        state.release_holds(self.id, allocation.holds);
        if allocation.oneway
            && let Some(node) = allocation.node.and_then(|id| state.nodes.get_mut(&id))
        {
            let next = node.async_todo.pop_front();
            node.has_async = next.is_some();
            if let Some(next) = next {
                state.give_proc(self.id, Work::Transaction(next));
            }
        }
    }

    /// `BC_INCREFS`, `BC_ACQUIRE`, `BC_RELEASE` or `BC_DECREFS` on handle
    /// `desc`.
    pub fn update_ref(&self, desc: u32, change: RefChange) {
        self.lock().update_ref(self.id, desc, change);
    }

    /// `BC_INCREFS_DONE`, or `BC_ACQUIRE_DONE` if `strong`, for the node at
    /// `ptr` with `cookie`.
    pub fn node_done(&self, ptr: u64, cookie: u64, strong: bool) {
        self.lock().node_done(self.id, ptr, cookie, strong);
    }

    /// `BINDER_GET_NODE_INFO_FOR_REF`, for the context manager only
    /// (`EPERM` otherwise): the strong and weak counts of the node behind
    /// handle `desc` (`EINVAL` if there is none).
    pub fn node_info(&self, desc: u32) -> Result<(u32, u32), Errno> {
        let state = self.lock();
        let manager = state.manager.and_then(|node| state.nodes[&node].owner);
        if manager != Some(self.id) {
            return Err(Errno::EPERM);
        }
        let node = state.ref_node(self.id, desc).ok_or(Errno::EINVAL)?;
        Ok(state.node_counts(node))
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
        self.read_for(tid, room, first, usize::MAX, waiter)
            .ok()
            .flatten()
    }

    /// Reads for thread `tid`, ensuring a delivered transaction needs at most
    /// `free_fds` descriptor slots (`EMFILE` without consuming the transaction
    /// if more are required) and `room >= 4` when `first` (`EINVAL` otherwise).
    pub fn read_for(
        &self,
        tid: Tid,
        room: u64,
        first: bool,
        free_fds: usize,
        waiter: Option<&Arc<Waiter>>,
    ) -> Result<Option<Read>, Errno> {
        self.lock()
            .read(self.id, tid, room, first, free_fds, waiter)
    }

    /// Writes descriptor `fd` at guest address `addr` of the receive
    /// buffer: a file a transaction carried, installed in the reader.
    pub fn put_fd(&self, addr: u64, fd: u32) -> Result<(), Errno> {
        let mut state = self.lock();
        let buffer = state.proc(self.id).buffer.as_ref().ok_or(Errno::EFAULT)?;
        let offset = addr.checked_sub(buffer.guest).ok_or(Errno::EFAULT)?;
        buffer.write(offset, &fd.to_le_bytes())
    }

    /// `BC_REQUEST_DEATH_NOTIFICATION` from thread `tid`: to hear, with
    /// `cookie`, when the process of the node behind handle `desc` goes.
    pub fn request_death(&self, tid: Tid, desc: u32, cookie: u64) {
        self.lock().request_death(self.id, tid, desc, cookie);
    }

    /// `BC_CLEAR_DEATH_NOTIFICATION` from thread `tid`, for handle `desc`
    /// and `cookie`.
    pub fn clear_death(&self, tid: Tid, desc: u32, cookie: u64) {
        self.lock().clear_death(self.id, tid, desc, cookie);
    }

    /// `BC_DEAD_BINDER_DONE` from thread `tid`: the death told with
    /// `cookie` is answered.
    pub fn dead_binder_done(&self, tid: Tid, cookie: u64) {
        self.lock().dead_binder_done(self.id, tid, cookie);
    }

    /// A descriptor of it was closed: every thread's read returns, now if
    /// it waits and else the next one, as on Linux. A program that is done
    /// with the device closes it for its looper threads to find that out.
    pub fn flush(&self) {
        let mut state = self.lock();
        for thread in state.proc(self.id).threads.values_mut() {
            thread.need_return = true;
            if let Some((waiter, _)) = &thread.waiter {
                waiter.wake();
            }
        }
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
    /// its nodes die, its references go, and a context manager stops being
    /// one.
    fn drop(&mut self) {
        self.lock().release(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::death::{BR_CLEAR_DEATH_NOTIFICATION_DONE, BR_DEAD_BINDER};
    use super::freeze::{
        BR_FROZEN_REPLY, BR_TRANSACTION_PENDING_FROZEN, Freeze, Frozen, frozen_info,
    };
    use super::objects::{
        BINDER_TYPE_BINDER, BINDER_TYPE_FD, BINDER_TYPE_HANDLE, BINDER_TYPE_WEAK_BINDER,
        BINDER_TYPE_WEAK_HANDLE, BR_ACQUIRE, BR_DECREFS, BR_INCREFS, BR_RELEASE,
        FLAT_BINDER_FLAG_ACCEPTS_FDS, FLAT_BINDER_FLAG_TXN_SECURITY_CTX,
    };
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
            let payload = Payload {
                data: data.to_vec(),
                offsets: Vec::new(),
                buffers: Vec::new(),
                files: &|_| None,
            };
            self.binder.transact(sender, tr, reply, Ok(payload));
        }

        /// Sends `objects`, each a `flat_binder_object`, as the data of a
        /// transaction, with `files` for its descriptors.
        fn send_objects(
            &self,
            tid: Tid,
            tr: &TransactionData,
            reply: bool,
            objects: &[[u64; 3]],
            files: &dyn Fn(u32) -> Option<Arc<Description>>,
        ) {
            let mut data = Vec::new();
            for &[kind_and_flags, binder, cookie] in objects {
                data.extend_from_slice(&kind_and_flags.to_le_bytes());
                data.extend_from_slice(&binder.to_le_bytes());
                data.extend_from_slice(&cookie.to_le_bytes());
            }
            let sender = Sender {
                tid,
                pid: self.binder.pid,
                euid: EUID,
            };
            let payload = Payload {
                data,
                offsets: (0..objects.len() as u64).map(|i| 24 * i).collect(),
                buffers: Vec::new(),
                files,
            };
            self.binder.transact(sender, tr, reply, Ok(payload));
        }

        /// The object at index `index` of a transaction it received: its
        /// type and flags, binder or handle, and cookie.
        fn object(&self, tr: &TransactionData, index: u64) -> [u64; 3] {
            let mut offset = [0; 8];
            self.file
                .pread(&mut offset, tr.offsets + 8 * index - self.base)
                .unwrap();
            let at = tr.buffer + u64::from_le_bytes(offset) - self.base;
            let mut object = [0; 24];
            self.file.pread(&mut object, at).unwrap();
            [0, 8, 16].map(|i| u64::from_le_bytes(object[i..i + 8].try_into().unwrap()))
        }

        /// What thread `tid` reads, after the `BR_NOOP` that starts it.
        fn read(&self, tid: Tid) -> Option<Vec<Ret>> {
            let read = self.binder.read(tid, 1024, true, None)?;
            let mut returns = decode(&read.bytes);
            assert_eq!(returns.remove(0), Ret::Plain(BR_NOOP));
            Some(returns)
        }

        /// Sends from thread `tid` the call `tr` with `data`, its objects at
        /// `offsets`, and `buffers` for its buffer objects.
        fn send_scattered(
            &self,
            tid: Tid,
            tr: &TransactionData,
            (data, offsets): (Vec<u8>, Vec<u64>),
            buffers: Vec<Vec<u8>>,
            files: &dyn Fn(u32) -> Option<Arc<Description>>,
        ) {
            let sender = Sender {
                tid,
                pid: self.binder.pid,
                euid: EUID,
            };
            let payload = Payload {
                data,
                offsets,
                buffers,
                files,
            };
            self.binder.transact(sender, tr, false, Ok(payload));
        }

        /// `len` bytes of the buffer it received, from guest address `at`.
        fn bytes(&self, at: u64, len: usize) -> Vec<u8> {
            let mut bytes = vec![0; len];
            self.file.pread(&mut bytes, at - self.base).unwrap();
            bytes
        }

        /// The data of a transaction it received.
        fn data(&self, tr: &TransactionData) -> Vec<u8> {
            let mut data = vec![0; to_len(tr.data_size)];
            self.file.pread(&mut data, tr.buffer - self.base).unwrap();
            data
        }
    }

    /// Points handle 0 at a node of `side`, as if it were the context
    /// manager: a stand-in for a handle to it.
    fn point_handle_0_at(context: &Arc<Context>, side: &Side) {
        let mut state = context.lock();
        let ptr = 0x7700 + side.binder.id;
        let node = match state.proc(side.binder.id).nodes.get(&ptr) {
            Some(&node) => node,
            None => {
                let node = state.new_node(side.binder.id, ptr, 0, 0);
                state.hold_forever(node);
                node
            }
        };
        state.manager = Some(node);
    }

    fn to_len(size: u64) -> usize {
        usize::try_from(size).unwrap()
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Ret {
        Plain(u32),
        Transaction(u32, TransactionData),
        /// `BR_TRANSACTION_SEC_CTX`, with the context's address.
        Secure(TransactionData, u64),
        /// News of a node: the return, its address and cookie.
        Node(u32, u64, u64),
        /// News of a death notification: the return and its cookie.
        Death(u32, u64),
    }

    fn decode(mut bytes: &[u8]) -> Vec<Ret> {
        let mut returns = Vec::new();
        while let Some((command, rest)) = bytes.split_first_chunk::<4>() {
            let command = u32::from_le_bytes(*command);
            if command == BR_TRANSACTION || command == BR_REPLY {
                let (tr, rest) = rest.split_first_chunk().unwrap();
                returns.push(Ret::Transaction(command, TransactionData::from_bytes(tr)));
                bytes = rest;
            } else if command == BR_TRANSACTION_SEC_CTX {
                let (tr, rest) = rest.split_first_chunk().unwrap();
                let (context, rest) = rest.split_first_chunk().unwrap();
                let tr = TransactionData::from_bytes(tr);
                returns.push(Ret::Secure(tr, u64::from_le_bytes(*context)));
                bytes = rest;
            } else if command == BR_DEAD_BINDER || command == BR_CLEAR_DEATH_NOTIFICATION_DONE {
                let (cookie, rest) = rest.split_first_chunk().unwrap();
                returns.push(Ret::Death(command, u64::from_le_bytes(*cookie)));
                bytes = rest;
            } else if [BR_INCREFS, BR_ACQUIRE, BR_RELEASE, BR_DECREFS].contains(&command) {
                let (ptr, rest) = rest.split_first_chunk().unwrap();
                let (cookie, rest) = rest.split_first_chunk().unwrap();
                let (ptr, cookie) = (u64::from_le_bytes(*ptr), u64::from_le_bytes(*cookie));
                returns.push(Ret::Node(command, ptr, cookie));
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
        manager
            .binder
            .become_manager(EUID, 0xabc0, 0xdef0, 0)
            .unwrap();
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
        assert_eq!(first.become_manager(1000, 0, 0, 0), Ok(()));
        assert_eq!(
            first.become_manager(1000, 0, 0, 0),
            Err(Errno::EBUSY),
            "twice"
        );
        assert_eq!(second.become_manager(1000, 0, 0, 0), Err(Errno::EBUSY));
        // Another process's closing leaves the manager be.
        drop(Binder::open(&context, 12));
        assert_eq!(second.become_manager(1000, 0, 0, 0), Err(Errno::EBUSY));
        drop(first);
        assert_eq!(
            second.become_manager(0, 0, 0, 0),
            Err(Errno::EPERM),
            "another user"
        );
        assert_eq!(
            second.become_manager(1000, 0, 0, 0),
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
        assert!(binder.read(10, 256, true, None).is_none(), "then waits");
        // As after any other ioctl.
        binder.seen(11);
        assert!(binder.read(11, 256, true, None).is_none());
    }

    #[test]
    fn closing_a_descriptor_ends_each_threads_read_once() {
        let context = Context::new(DEVICES[0]);
        let binder = Binder::open(&context, 10);
        binder.seen(10);
        binder.seen(11);
        let waiter = Arc::new(Waiter::new());
        assert!(binder.read(10, 256, true, Some(&waiter)).is_none());
        assert_eq!(waiter.ended(), None);
        binder.flush();
        assert_eq!(waiter.ended(), Some(crate::wait::WaitEnd::Woken));
        for tid in [10, 11] {
            let read = binder.read(tid, 256, true, None).unwrap();
            assert_eq!(read.bytes, BR_NOOP.to_le_bytes());
            assert!(binder.read(tid, 256, true, None).is_none(), "then waits");
        }
    }

    /// What freezing `pid` gives, waiting up to `limit` milliseconds.
    fn freeze(context: &Arc<Context>, pid: u32, limit: u64) -> Result<u64, Errno> {
        let limit = std::time::Duration::from_millis(limit);
        let freeze = Freeze::start(vec![Arc::clone(context)], pid, limit)?;
        let result = crate::vendor::Later::run(&freeze);
        Errno::from_syscall_return(result).map_or(Ok(result), Err)
    }

    #[test]
    fn a_frozen_process_refuses_calls_and_keeps_one_way_ones() {
        let (context, manager, client) = manager_and_client();
        let devices = [Arc::clone(&context)];
        let info = |pid| frozen_info(&devices, pid);
        let told = |sync, oneway| Ok(Frozen { sync, oneway });
        assert_eq!(info(10), told(0, 0));
        assert_eq!(info(99), Err(Errno::EINVAL));
        assert_eq!(freeze(&context, 99, 0), Err(Errno::EINVAL));
        assert_eq!(Freeze::undo(&devices, 99), Err(Errno::EINVAL));

        assert_eq!(freeze(&context, 10, 0), Ok(0));
        assert_eq!(info(10), told(0, 0));
        client.send(20, &call(7, 0), false, b"hello");
        assert_eq!(client.read(20), Some(vec![Ret::Plain(BR_FROZEN_REPLY)]));
        assert_eq!(
            client.binder.take_extended_error(20).command,
            BR_FROZEN_REPLY
        );
        assert_eq!(info(10), told(1, 0));
        client.send(20, &call(8, TF_ONE_WAY), false, b"later");
        let pending = Ret::Plain(BR_TRANSACTION_PENDING_FROZEN);
        assert_eq!(client.read(20), Some(vec![pending]));
        assert_eq!(info(10), told(3, 1), "a call waits to be read");
        assert_eq!(info(20), told(0, 0), "the other is not frozen");

        // Once thawed, it gets what was kept, and new calls.
        assert_eq!(Freeze::undo(&devices, 10), Ok(()));
        assert_eq!(info(10), told(2, 0));
        assert_eq!(received(manager.read(10), &[]).code, 8);
        assert_eq!(info(10), told(0, 0));
        client.send(20, &call(9, 0), false, b"");
        assert_eq!(client.read(20), None);
        assert_eq!(info(10), told(2, 0), "none was refused since");
        assert_eq!(received(manager.read(10), &[]).code, 9);
        client.send(21, &call(8, TF_ONE_WAY), false, b"");
        client.binder.seen(21);
        let done = Ret::Plain(BR_TRANSACTION_COMPLETE);
        assert_eq!(client.read(21), Some(vec![done]));
    }

    #[test]
    fn freezing_waits_for_the_calls_under_way() {
        let (context, manager, client) = manager_and_client();
        client.send(20, &call(7, 0), false, b"hello");
        received(manager.read(10), &[]);
        // Neither the one that serves it nor the one that waits can be.
        for pid in [10, 20] {
            let start = std::time::Instant::now();
            assert_eq!(freeze(&context, pid, 20), Err(Errno::EAGAIN));
            assert!(start.elapsed().as_millis() >= 20);
            assert_eq!(freeze(&context, pid, 0), Err(Errno::EAGAIN));
        }
        // It was not left frozen.
        client.send(21, &call(8, TF_ONE_WAY), false, b"");
        client.binder.seen(21);
        let done = Ret::Plain(BR_TRANSACTION_COMPLETE);
        assert_eq!(client.read(21), Some(vec![done]));
        manager.send(10, &call(0, 0), true, b"");
        received(client.read(20), &[BR_TRANSACTION_COMPLETE]);
        let done = Ret::Plain(BR_TRANSACTION_COMPLETE);
        assert_eq!(manager.read(10), Some(vec![done]));
        assert_eq!(freeze(&context, 20, 0), Ok(0));

        // One that ends in time lets it be frozen.
        let waiting = Arc::clone(&context);
        let freezing = std::thread::spawn(move || freeze(&waiting, 10, 1000));
        while !context.lock().of_pid(10).any(|p| p.freezing.holds_up()) {
            std::thread::yield_now();
        }
        assert_eq!(received(manager.read(10), &[]).code, 8);
        assert_eq!(freezing.join().unwrap(), Ok(0));
        let devices = [Arc::clone(&context)];
        assert!(context.lock().of_pid(10).any(|p| p.freezing.holds_up()));
        assert_eq!(Freeze::undo(&devices, 10), Ok(()));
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
        assert!(client.binder.read(20, 1024, true, Some(&caller)).is_none());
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

    /// Servers free a call's buffer before they reply, and another call can
    /// come between the two.
    #[test]
    fn a_reply_leaves_the_calls_that_took_its_calls_place() {
        let (context, manager, client) = manager_and_client();
        client.send(20, &call(1, 0), false, b"first");
        let first = received(manager.read(10), &[]);
        manager.binder.free_buffer(10, first.buffer);
        let others = [30, 40].map(|pid| Side::new(&context, pid));
        others[0].send(30, &call(2, 0), false, b"second");
        manager.send(10, &call(0, 0), true, b"");
        others[1].send(40, &call(3, 0), false, b"third");
        let sent = Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)]);
        assert_eq!(manager.read(10), sent);
        let second = received(manager.read(10), &[]);
        assert_eq!(second.buffer, first.buffer, "where the first was");
        assert_eq!(manager.data(&second), b"second");
        manager.binder.free_buffer(10, second.buffer);
        manager.send(10, &call(0, 0), true, b"");
        assert_eq!(manager.read(10), sent);
        let third = received(manager.read(10), &[]);
        assert_eq!(manager.data(&third), b"third");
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
        manager.become_manager(EUID, 0, 0, 0).unwrap();
        client.send(20, &call(1, 0), false, b"");
        fails(BR_DEAD_REPLY, Errno::ESRCH);
        drop(manager);

        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0, 0, 0).unwrap();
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
        point_handle_0_at(&context, &client);
        let waiter = Arc::new(Waiter::new());
        assert!(client.binder.read(21, 1024, true, Some(&waiter)).is_none());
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
        point_handle_0_at(&context, &third);
        manager.send(10, &call(2, 0), false, b"");
        received(third.read(30), &[]);
        point_handle_0_at(&context, &client);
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
        manager.binder.become_manager(EUID, 0, 0, 0).unwrap();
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
        point_handle_0_at(&context, &client);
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
        assert!(manager.binder.read(11, 256, true, Some(&other)).is_none());
        assert!(manager.binder.read(10, 256, true, Some(&looper)).is_none());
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
        assert!(manager.binder.read(8, 256, true, Some(&outside)).is_none());
        manager.looper(9);
        assert!(manager.binder.read(9, 256, true, Some(&ended)).is_none());
        ended.interrupt();
        assert!(manager.binder.read(10, 256, true, Some(&looper)).is_none());
        client.send(20, &call(1, 0), false, b"");
        assert_eq!(outside.ended(), None);
        assert_eq!(looper.ended(), Some(crate::wait::WaitEnd::Woken));
        assert_eq!(manager.read(8), None, "not a looper");
        assert!(manager.binder.read(8, 256, false, None).is_none());
        assert_eq!(received(manager.read(9), &[]).code, 1);
    }

    #[test]
    fn a_thread_cannot_reply_to_or_call_past_its_own_call() {
        // The manager's thread 20 makes a nested call to the client's
        // thread 20: its own call, not one it serves, is on top.
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        manager.binder.become_manager(EUID, 0, 0, 0).unwrap();
        manager.looper(20);
        let client = Side::new(&context, 20);
        client.looper(20);
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(20), &[]);
        point_handle_0_at(&context, &client);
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
        point_handle_0_at(&context, &manager);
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
        assert!(client.binder.read(20, 1024, false, None).is_none());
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

    fn kind(kind: u32, flags: u32) -> u64 {
        u64::from(kind) | u64::from(flags) << 32
    }

    fn no_files(_: u32) -> Option<Arc<Description>> {
        None
    }

    #[test]
    fn a_binder_sent_is_a_handle_and_comes_back_as_itself() {
        let (_context, manager, client) = manager_and_client();
        client.looper(20);
        let me = [kind(BINDER_TYPE_BINDER, 0x7f), 0xc0de, 0xc00c];
        client.send_objects(20, &call(1, 0), false, &[me], &no_files);
        let tr = received(manager.read(10), &[]);
        assert_eq!((tr.data_size, tr.offsets_size), (24, 8));
        let [handle_kind, handle, cookie] = manager.object(&tr, 0);
        assert_eq!(handle_kind, kind(BINDER_TYPE_HANDLE, 0x7f), "flags kept");
        assert_eq!((handle, cookie), (1, 0), "the first handle after 0");
        assert_eq!(manager.binder.node_info(1), Ok((1, 0)));

        // Back to its own process, it is the object again.
        let back = [kind(BINDER_TYPE_HANDLE, 0), 1, 0];
        manager.send_objects(10, &call(0, 0), true, &[back], &no_files);
        let returns = client.read(20).unwrap();
        let Some(Ret::Transaction(BR_REPLY, reply)) = returns.last() else {
            panic!("{returns:?}");
        };
        assert_eq!(
            returns[..3],
            [
                Ret::Node(BR_INCREFS, 0xc0de, 0xc00c),
                Ret::Node(BR_ACQUIRE, 0xc0de, 0xc00c),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
            ]
        );
        assert_eq!(
            client.object(reply, 0),
            [kind(BINDER_TYPE_BINDER, 0), 0xc0de, 0xc00c]
        );
        // The manager's reference, what the client was told, and the
        // reply's object.
        assert_eq!(manager.binder.node_info(1), Ok((3, 1)));
        client.binder.node_done(0xc0de, 0xc00c, true);
        client.binder.node_done(0xc0de, 0xc00c, false);
        client.binder.node_done(0xc0de, 0xc00c, false);
        assert_eq!(manager.binder.node_info(1), Ok((2, 0)), "answered once");
        client.binder.free_buffer(20, reply.buffer);
        assert_eq!(manager.binder.node_info(1), Ok((1, 0)));

        // The manager's buffer goes, and with it its reference: the client
        // hears its object has none.
        manager.binder.free_buffer(10, tr.buffer);
        assert_eq!(manager.binder.node_info(1), Err(Errno::EINVAL));
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Node(BR_RELEASE, 0xc0de, 0xc00c),
                Ret::Node(BR_DECREFS, 0xc0de, 0xc00c),
            ])
        );
        assert!(client.binder.lock().proc(client.binder.id).nodes.is_empty());
        // Sent again, it is a new node with a new handle.
        client.send_objects(20, &call(2, TF_ONE_WAY), false, &[me], &no_files);
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        let tr = received(manager.read(10), &[]);
        assert_eq!(manager.object(&tr, 0)[1], 1, "the handle is free again");
    }

    #[test]
    fn a_replier_hears_of_the_nodes_it_sent_before_its_reply_is_complete() {
        let (_context, manager, client) = manager_and_client();
        client.send(20, &call(1, 0), false, b"");
        received(manager.read(10), &[]);
        let binder = [kind(BINDER_TYPE_BINDER, 0), 0x6000, 0x6008];
        manager.send_objects(10, &call(0, 0), true, &[binder], &no_files);
        assert_eq!(
            manager.read(10),
            Some(vec![
                Ret::Node(BR_INCREFS, 0x6000, 0x6008),
                Ret::Node(BR_ACQUIRE, 0x6000, 0x6008),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
            ])
        );
    }

    #[test]
    fn handles_reach_the_node_from_any_process() {
        let (context, manager, client) = manager_and_client();
        client.looper(20);
        let third = Side::new(&context, 30);
        third.binder.seen(30);
        // The client gives the manager its object, and keeps it alive.
        let me = [kind(BINDER_TYPE_BINDER, 0), 0xc0de, 0];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[me], &no_files);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Node(BR_INCREFS, 0xc0de, 0),
                Ret::Node(BR_ACQUIRE, 0xc0de, 0),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
            ])
        );
        let given = received(manager.read(10), &[]);
        manager.binder.update_ref(1, RefChange::IncStrong);
        manager.binder.free_buffer(10, given.buffer);
        // The third asks the manager for it, and gets its own handle.
        third.binder.update_ref(0, RefChange::IncWeak);
        third.binder.update_ref(0, RefChange::IncStrong);
        third.send(30, &call(2, 0), false, b"");
        received(manager.read(10), &[]);
        let handle = [kind(BINDER_TYPE_HANDLE, 0), 1, 0];
        manager.send_objects(10, &call(0, 0), true, &[handle], &no_files);
        let reply = received(third.read(30), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(third.object(&reply, 0), [kind(BINDER_TYPE_HANDLE, 0), 1, 0]);
        let manager_node = context.lock().manager;
        let third_node = third.binder.lock().ref_node(third.binder.id, 0);
        assert_eq!(third_node, manager_node);
        // Its handle calls the client.
        let mut through = call(3, TF_ONE_WAY);
        through.target = 1;
        third.send(30, &through, false, b"hi");
        let tr = received(client.read(20), &[]);
        assert_eq!((tr.target, tr.code), (0xc0de, 3));
        assert_eq!(client.data(&tr), b"hi");
        client.binder.free_buffer(20, tr.buffer);
        // A weak handle sent on stays weak, and a handle 0 reference goes
        // when released.
        third.binder.update_ref(0, RefChange::DecStrong);
        third.binder.update_ref(0, RefChange::DecWeak);
        third.binder.update_ref(0, RefChange::DecWeak);
        assert_eq!(third.binder.lock().ref_node(third.binder.id, 0), None);
        let weak = [kind(BINDER_TYPE_WEAK_HANDLE, 0), 1, 0];
        let mut back = call(4, TF_ONE_WAY);
        back.target = 1;
        manager.send_objects(10, &back, false, &[weak], &no_files);
        let tr = received(client.read(20), &[]);
        assert_eq!(
            client.object(&tr, 0),
            [kind(BINDER_TYPE_WEAK_BINDER, 0), 0xc0de, 0]
        );
        // The weak object back with its owner holds it weakly and the call
        // strongly, besides what the client was told and has not answered.
        assert_eq!(manager.binder.node_info(1), Ok((4, 2)));
        client.binder.free_buffer(20, tr.buffer);
        assert_eq!(manager.binder.node_info(1), Ok((3, 1)));
    }

    #[test]
    fn objects_that_cannot_be_sent_hold_nothing() {
        let (_context, manager, client) = manager_and_client();
        let fails = |side: &Side, tid: Tid, errno: Errno| {
            let returns = side.read(tid).unwrap();
            assert_eq!(returns.last(), Some(&Ret::Plain(BR_FAILED_REPLY)));
            assert_eq!(side.binder.take_extended_error(tid).param, -errno.get());
        };
        let me = [kind(BINDER_TYPE_BINDER, 0), 0xc0de, 1];
        let bad = [kind(BINDER_TYPE_HANDLE, 0), 9, 0];
        client.send_objects(20, &call(1, 0), false, &[me, bad], &no_files);
        fails(&client, 20, Errno::EINVAL);
        let mut state = client.binder.lock();
        assert!(
            state.proc(client.binder.id).nodes.is_empty(),
            "the node went"
        );
        assert!(state.proc(manager.binder.id).refs.is_empty());
        drop(state);
        // A node's cookie is its own.
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[me], &no_files);
        let mut other = me;
        other[2] = 2;
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[other], &no_files);
        fails(&client, 20, Errno::EINVAL);
        // Descriptors only to a node that accepts them, and only open ones.
        let fd = [kind(BINDER_TYPE_FD, 0), 3, 0];
        client.send_objects(20, &call(1, 0), false, &[fd], &no_files);
        fails(&client, 20, Errno::EPERM);
        // A reply carries them only if the call said it may.
        let one_way = received(manager.read(10), &[]);
        manager.binder.free_buffer(10, one_way.buffer);
        client.send(20, &call(1, 0), false, b"");
        let tr = received(manager.read(10), &[]);
        manager.binder.free_buffer(10, tr.buffer);
        // Opened first: opening a device takes the lock that sending holds.
        let file = Arc::new(Description::binder(
            Binder::open(&manager.binder.context, 1),
            0,
        ));
        let files = |_| Some(Arc::clone(&file));
        manager.send_objects(10, &call(0, 0), true, &[fd], &files);
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
        let returns = client.read(20).unwrap();
        assert_eq!(returns.last(), Some(&Ret::Plain(BR_FAILED_REPLY)));
        assert_eq!(
            client.binder.take_extended_error(20).param,
            -Errno::EPERM.get()
        );
        // Bad objects.
        let unknown = [kind(0x1234, 0), 0, 0];
        client.send_objects(20, &call(1, 0), false, &[unknown], &no_files);
        fails(&client, 20, Errno::EINVAL);
    }

    /// A `binder_buffer_object` for a buffer of `len` bytes, with `parent`
    /// and the offset in its buffer if it has one.
    fn buffer_object(len: u64, parent: Option<(u64, u64)>) -> Vec<u8> {
        let flags = if parent.is_some() {
            objects::BINDER_BUFFER_FLAG_HAS_PARENT
        } else {
            0
        };
        let (index, offset) = parent.unwrap_or((0, 0));
        let mut object = Vec::with_capacity(40);
        object.extend_from_slice(&objects::BINDER_TYPE_PTR.to_le_bytes());
        object.extend_from_slice(&flags.to_le_bytes());
        // The sender's address, which the receiver never sees.
        for word in [0x5000, len, index, offset] {
            object.extend_from_slice(&u64::to_le_bytes(word));
        }
        object
    }

    /// A `binder_fd_array_object` for `count` descriptors at `offset` in
    /// the buffer of object `parent`.
    fn fd_array(count: u64, parent: u64, offset: u64) -> Vec<u8> {
        let mut object = objects::BINDER_TYPE_FDA.to_le_bytes().to_vec();
        object.extend_from_slice(&[0; 4]);
        for word in [count, parent, offset] {
            object.extend_from_slice(&u64::to_le_bytes(word));
        }
        object
    }

    /// Data of `objects` one after the other, and their offsets.
    fn laid_out(objects: &[Vec<u8>]) -> (Vec<u8>, Vec<u64>) {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for object in objects {
            offsets.push(data.len() as u64);
            data.extend_from_slice(object);
        }
        (data, offsets)
    }

    /// A manager that takes files, and a client.
    fn manager_taking_files_and_client() -> (Arc<Context>, Side, Side) {
        let context = Context::new(DEVICES[1]);
        let manager = Side::new(&context, 10);
        manager
            .binder
            .become_manager(EUID, 0x1, 0x2, FLAT_BINDER_FLAG_ACCEPTS_FDS)
            .unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        (context, manager, client)
    }

    #[test]
    fn buffers_follow_the_offsets_and_are_fixed_up_in_their_parents() {
        let (context, manager, client) = manager_taking_files_and_client();
        let file = Arc::new(Description::binder(Binder::open(&context, 20), 0));
        let files = |fd: u32| (fd == 7).then(|| Arc::clone(&file));
        // A parent of 24 bytes: an address to fix at 8, a descriptor at 16.
        let mut parent = vec![0xaa; 24];
        parent[16..20].copy_from_slice(&7u32.to_le_bytes());
        let objects = [
            buffer_object(24, None),
            buffer_object(5, Some((0, 8))),
            fd_array(1, 0, 16),
        ];
        let buffers = vec![parent, b"hello".to_vec()];
        // A one-way call first, unfreed, so that the buffers' allocation is
        // not at the start of the receiver's buffer.
        client.send(20, &call(9, TF_ONE_WAY), false, b"first");
        received(manager.read(10), &[]);
        client.send_scattered(20, &call(1, 0), laid_out(&objects), buffers, &files);
        let read = manager.binder.read(10, 1024, true, None).unwrap();
        let tr = match &decode(&read.bytes)[..] {
            [Ret::Plain(BR_NOOP), Ret::Transaction(BR_TRANSACTION, tr)] => *tr,
            other => panic!("{other:?}"),
        };
        assert_ne!(tr.buffer, manager.base, "after the first call's");
        assert_eq!((tr.data_size, tr.offsets_size), (112, 24));
        // The data, the offsets, then each buffer from a multiple of 8.
        let (parent_at, child_at) = (tr.buffer + 136, tr.buffer + 160);
        let data = manager.data(&tr);
        assert_eq!(
            objects::buffers(
                &data,
                &[
                    (0, objects::BINDER_TYPE_PTR),
                    (40, objects::BINDER_TYPE_PTR)
                ]
            ),
            [(parent_at, 24), (child_at, 5)]
        );
        let parent = manager.bytes(parent_at, 24);
        assert_eq!(parent[..8], [0xaa; 8], "as sent");
        assert_eq!(parent[8..16], child_at.to_le_bytes(), "the child's address");
        assert_eq!(manager.bytes(child_at, 5), b"hello");
        // The descriptor is the reader's to write.
        assert_eq!(read.files.len(), 1);
        assert_eq!(read.files[0].0, parent_at + 16);
        assert!(Arc::ptr_eq(&read.files[0].1, &file));
    }

    #[test]
    fn buffer_fixups_are_checked_as_linux_checks_them() {
        let (context, manager, client) = manager_taking_files_and_client();
        let file = Arc::new(Description::binder(Binder::open(&context, 20), 0));
        let files = |fd: u32| (fd == 7).then(|| Arc::clone(&file));
        let send = |objects: &[Vec<u8>], buffers: &[&[u8]]| {
            let buffers = buffers.iter().map(|b| b.to_vec()).collect();
            client.send_scattered(20, &call(1, 0), laid_out(objects), buffers, &files);
            client.binder.take_extended_error(20).param
        };
        let fd = 7u32.to_le_bytes();
        let fds = [fd, fd].concat();
        let einval = -Errno::EINVAL.get();
        // What is wrong, the objects, and their buffers.
        type Case<'a> = (&'a str, Vec<Vec<u8>>, Vec<&'a [u8]>);
        let cases: [Case<'_>; 10] = [
            (
                "its own parent",
                vec![buffer_object(8, Some((0, 0)))],
                vec![&[0; 8]],
            ),
            (
                "a parent after it",
                vec![buffer_object(8, Some((1, 0))), buffer_object(8, None)],
                vec![&[0; 8], &[0; 8]],
            ),
            (
                "a parent past the address",
                vec![buffer_object(8, None), buffer_object(8, Some((0, 1)))],
                vec![&[0; 8], &[0; 8]],
            ),
            (
                "a parent fixed up out of order",
                vec![
                    buffer_object(16, None),
                    buffer_object(8, Some((0, 8))),
                    buffer_object(8, Some((0, 0))),
                ],
                vec![&[0; 16], &[0; 8], &[0; 8]],
            ),
            (
                // The last one's parent field names the first, but it has
                // no parent.
                "a parent not the last fixed up or its ancestor",
                vec![
                    buffer_object(16, None),
                    buffer_object(8, None),
                    buffer_object(8, Some((0, 8))),
                ],
                vec![&[0; 16], &[0; 8], &[0; 8]],
            ),
            (
                "an array with no buffer before",
                vec![fd_array(0, 0, 0)],
                vec![],
            ),
            (
                "an array in an unaligned place",
                vec![buffer_object(8, None), fd_array(1, 0, 2)],
                vec![&[0; 8]],
            ),
            (
                "an array past its parent",
                vec![buffer_object(4, None), fd_array(2, 0, 0)],
                vec![&fd],
            ),
            (
                "an array of a parent that is one",
                vec![buffer_object(8, None), fd_array(1, 0, 0), fd_array(1, 1, 0)],
                vec![&fds],
            ),
            (
                "an array of a huge count",
                vec![buffer_object(8, None), fd_array(u64::MAX, 0, 0)],
                vec![&fds],
            ),
        ];
        for (what, objects, buffers) in cases {
            assert_eq!(send(&objects, &buffers), einval, "{what}");
        }
        // A descriptor that is not open.
        let closed = 8u32.to_le_bytes();
        assert_eq!(
            send(&[buffer_object(4, None), fd_array(1, 0, 0)], &[&closed]),
            -Errno::EBADF.get()
        );
        // In order: two children of one parent, then its descriptors.
        let ok = [
            buffer_object(24, None),
            buffer_object(8, Some((0, 0))),
            buffer_object(8, Some((0, 8))),
            fd_array(2, 0, 16),
        ];
        let parent = [&[0; 16][..], &fds].concat();
        assert_eq!(send(&ok, &[&parent, &[1; 8], &[2; 8]]), 0, "sent");
        // What failed took no room in the receiver's buffer.
        let state = context.lock();
        let buffer = state.procs[&manager.binder.id].buffer.as_ref().unwrap();
        assert_eq!(buffer.used.len(), 1, "the one sent");
        drop(state);
        // Without taking files, an array is refused.
        let (_context, _plain, client) = manager_and_client();
        let files = |_: u32| None;
        let buffers = vec![fds.clone()];
        client.send_scattered(
            20,
            &call(1, 0),
            laid_out(&[buffer_object(8, None), fd_array(2, 0, 0)]),
            buffers,
            &files,
        );
        assert_eq!(
            client.binder.take_extended_error(20).param,
            -Errno::EPERM.get()
        );
    }

    #[test]
    fn files_go_to_the_reader_and_are_dropped_unread() {
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        let flags = FLAT_BINDER_FLAG_ACCEPTS_FDS;
        manager
            .binder
            .become_manager(EUID, 0x1, 0x2, flags)
            .unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        // The file sent is a Binder device: dropping it takes the lock.
        let file = Arc::new(Description::binder(Binder::open(&context, 20), 0));
        let files = |fd: u32| (fd == 7).then(|| Arc::clone(&file));
        let fd = [kind(BINDER_TYPE_FD, 0), 7, 0];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[fd], &files);
        client.send_objects(20, &call(2, TF_ONE_WAY), false, &[fd, fd], &files);
        let bad = [kind(BINDER_TYPE_FD, 0), 8, 0];
        client.send_objects(20, &call(3, TF_ONE_WAY), false, &[bad], &files);
        assert_eq!(
            client.binder.take_extended_error(20).param,
            -Errno::EBADF.get()
        );
        let read = manager.binder.read(10, 1024, true, None).unwrap();
        let tr = match &decode(&read.bytes)[..] {
            [Ret::Plain(BR_NOOP), Ret::Transaction(BR_TRANSACTION, tr)] => *tr,
            other => panic!("{other:?}"),
        };
        assert_eq!(read.files.len(), 1);
        assert_eq!(read.files[0].0, tr.buffer + 8);
        assert!(Arc::ptr_eq(&read.files[0].1, &file));
        manager.binder.put_fd(tr.buffer + 8, 42).unwrap();
        assert_eq!(manager.object(&tr, 0), [kind(BINDER_TYPE_FD, 0), 42, 0]);
        assert_eq!(manager.binder.put_fd(1, 42), Err(Errno::EFAULT));
        assert_eq!(
            Arc::strong_count(&file),
            4,
            "with the reader, and the second call's two"
        );
        drop(read);
        // The manager goes before the second call is read: its files go too.
        drop(manager);
        assert_eq!(Arc::strong_count(&file), 1);
    }

    #[test]
    fn a_node_that_asks_has_the_callers_security_context() {
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        let flags = FLAT_BINDER_FLAG_TXN_SECURITY_CTX;
        manager
            .binder
            .become_manager(EUID, 0x1, 0x2, flags)
            .unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        client.send(20, &call(1, 0), false, b"abc");
        // It needs room for the transaction and the context's address.
        let short = manager.binder.read(10, 4 + 4 + 64 + 8 - 1, true, None);
        assert_eq!(decode(&short.unwrap().bytes), [Ret::Plain(BR_NOOP)]);
        let read = manager.read(10).unwrap();
        let [Ret::Secure(tr, at)] = &read[..] else {
            panic!("{read:?}");
        };
        assert_eq!((tr.target, tr.cookie, tr.data_size), (0x1, 0x2, 3));
        assert_eq!(*at, tr.offsets, "after the data, with no offsets");
        let mut context_string = vec![0; SECURITY_CONTEXT.len()];
        manager
            .file
            .pread(&mut context_string, at - manager.base)
            .unwrap();
        assert_eq!(context_string, SECURITY_CONTEXT);
        // The allocation holds the data, padded, and the context after it.
        let state = context.lock();
        let buffer = state.procs[&manager.binder.id].buffer.as_ref().unwrap();
        let size = (8 + SECURITY_CONTEXT.len() as u64).next_multiple_of(8);
        assert_eq!(buffer.used[&(tr.buffer - buffer.guest)].size, size);
        drop(state);
        // Not in the reply.
        manager.send(10, &call(0, 0), true, b"");
        let returns = client.read(20).unwrap();
        assert!(matches!(returns[1], Ret::Transaction(BR_REPLY, _)));
    }

    #[test]
    fn node_info_is_for_the_context_manager() {
        let (_context, manager, client) = manager_and_client();
        client.binder.update_ref(0, RefChange::IncStrong);
        assert_eq!(client.binder.node_info(0), Err(Errno::EPERM));
        assert_eq!(manager.binder.node_info(0), Err(Errno::EINVAL));
        // A reference it does not have changes nothing.
        client.binder.update_ref(5, RefChange::IncStrong);
        let refs: Vec<u32> = (client.binder.lock().proc(client.binder.id).refs.keys())
            .copied()
            .collect();
        assert_eq!(refs, [0], "no reference to the manager as handle 5");
        client.binder.update_ref(5, RefChange::DecStrong);
        client.binder.update_ref(0, RefChange::DecWeak);
        manager.binder.update_ref(0, RefChange::IncStrong);
        assert!(
            manager
                .binder
                .lock()
                .proc(manager.binder.id)
                .refs
                .is_empty(),
            "not its own"
        );
        // A node done twice, or not its own, is ignored.
        manager.binder.node_done(0xabc0, 0xdef0, true);
        manager.binder.node_done(0x1, 0xdef0, true);
        manager.binder.node_done(0xabc0, 0x1, true);
    }

    #[test]
    fn a_node_whose_process_went_is_dead() {
        let (context, manager, client) = manager_and_client();
        let me = [kind(BINDER_TYPE_WEAK_BINDER, 0), 0xc0de, 0];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[me], &no_files);
        let tr = received(manager.read(10), &[]);
        assert_eq!(
            manager.object(&tr, 0),
            [kind(BINDER_TYPE_WEAK_HANDLE, 0), 1, 0]
        );
        let node = manager
            .binder
            .lock()
            .ref_node(manager.binder.id, 1)
            .unwrap();
        drop(client);
        let mut through = call(2, 0);
        through.target = 1;
        manager.send(10, &through, false, b"");
        assert_eq!(manager.read(10), Some(vec![Ret::Plain(BR_DEAD_REPLY)]));
        assert!(
            context.lock().nodes.contains_key(&node),
            "while referred to"
        );
        manager.binder.free_buffer(10, tr.buffer);
        assert!(!context.lock().nodes.contains_key(&node));
    }

    #[test]
    fn a_payload_shows_its_data_and_offsets() {
        let payload = Payload {
            data: vec![1],
            offsets: vec![8],
            buffers: Vec::new(),
            files: &no_files,
        };
        assert_eq!(
            format!("{payload:?}"),
            "Payload { data: [1], offsets: [8], .. }"
        );
    }

    #[test]
    fn references_change_one_count_at_a_time() {
        let (context, manager, client) = manager_and_client();
        client.looper(20);
        let a = [kind(BINDER_TYPE_WEAK_BINDER, 0), 0xa, 1];
        let flags = FLAT_BINDER_FLAG_ACCEPTS_FDS;
        let b = [kind(BINDER_TYPE_BINDER, flags), 0xb, 2];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[a, b], &no_files);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Node(BR_INCREFS, 0xa, 1),
                Ret::Node(BR_INCREFS, 0xb, 2),
                Ret::Node(BR_ACQUIRE, 0xb, 2),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
            ])
        );
        let given = received(manager.read(10), &[]);
        assert_eq!(
            manager.object(&given, 0),
            [kind(BINDER_TYPE_WEAK_HANDLE, 0), 1, 0]
        );
        assert_eq!(
            manager.object(&given, 1),
            [kind(BINDER_TYPE_HANDLE, flags), 2, 0]
        );
        assert_eq!(manager.binder.node_info(1), Ok((0, 1)));
        assert_eq!(manager.binder.node_info(2), Ok((2, 1)));
        // Each answer takes its own count, whichever comes first.
        client.binder.node_done(0xb, 2, false);
        assert_eq!(manager.binder.node_info(2), Ok((2, 0)));
        client.binder.node_done(0xb, 2, true);
        assert_eq!(manager.binder.node_info(2), Ok((1, 0)));
        client.binder.node_done(0xa, 1, false);
        assert_eq!(manager.binder.node_info(1), Ok((0, 0)));

        // The node takes descriptors, as its flags said.
        let file = Arc::new(Description::binder(Binder::open(&context, 1), 0));
        let files = |_| Some(Arc::clone(&file));
        let mut to_b = call(2, TF_ONE_WAY);
        to_b.target = 2;
        let fd = [kind(BINDER_TYPE_FD, 0), 3, 0];
        manager.send_objects(10, &to_b, false, &[fd], &files);
        let read = client.binder.read(20, 1024, true, None).unwrap();
        assert_eq!(read.files.len(), 1);
        let at = read.bytes.len() - 64;
        let taken = TransactionData::from_bytes(read.bytes[at..].try_into().unwrap());
        client.binder.free_buffer(20, taken.buffer);

        // A strong count on the weak one is news of that alone.
        manager.binder.update_ref(1, RefChange::IncStrong);
        assert_eq!(client.read(20), Some(vec![Ret::Node(BR_ACQUIRE, 0xa, 1)]));
        client.binder.node_done(0xa, 1, true);
        manager.binder.update_ref(1, RefChange::IncWeak);
        // The buffer freed, its references go: the strong one to b was
        // the last, and a keeps the manager's own.
        manager.binder.free_buffer(10, given.buffer);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Node(BR_RELEASE, 0xb, 2),
                Ret::Node(BR_DECREFS, 0xb, 2),
            ])
        );
        manager.binder.update_ref(1, RefChange::DecStrong);
        assert_eq!(client.read(20), Some(vec![Ret::Node(BR_RELEASE, 0xa, 1)]));
        manager.binder.update_ref(1, RefChange::DecWeak);
        assert_eq!(client.read(20), Some(vec![Ret::Node(BR_DECREFS, 0xa, 1)]));
        assert!(client.binder.lock().proc(client.binder.id).nodes.is_empty());
    }

    #[test]
    fn a_call_keeps_its_object_until_its_buffer_is_freed() {
        let (_context, manager, client) = manager_and_client();
        client.looper(20);
        let object = [kind(BINDER_TYPE_BINDER, 0), 0xa, 1];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[object], &no_files);
        client.read(20).unwrap();
        client.binder.node_done(0xa, 1, false);
        client.binder.node_done(0xa, 1, true);
        let given = received(manager.read(10), &[]);
        // Called back once, and let go of before the call is read.
        let mut back = call(2, TF_ONE_WAY);
        back.target = 1;
        manager.send(10, &back, false, b"news");
        manager.binder.free_buffer(10, given.buffer);
        assert_eq!(manager.binder.node_info(1), Err(Errno::EINVAL));
        // The client has the call, and is told to let go only after it.
        let tr = received(client.read(20), &[]);
        assert_eq!((tr.target, tr.code), (0xa, 2));
        assert_eq!(client.read(20), None);
        client.binder.free_buffer(20, tr.buffer);
        assert_eq!(
            client.read(20),
            Some(vec![
                Ret::Node(BR_RELEASE, 0xa, 1),
                Ret::Node(BR_DECREFS, 0xa, 1),
            ])
        );
        assert!(client.binder.lock().proc(client.binder.id).nodes.is_empty());
    }

    #[test]
    fn handles_are_the_smallest_free_and_go_with_their_process() {
        let (_context, manager, client) = manager_and_client();
        manager.binder.seen(10);
        let objects = |ptr: u64, strong: bool| {
            let kind_of = if strong {
                BINDER_TYPE_BINDER
            } else {
                BINDER_TYPE_WEAK_BINDER
            };
            [kind(kind_of, 0), ptr, 0]
        };
        // The handles the manager gets, and the buffer it got them in.
        let send = |sent: &[[u64; 3]]| {
            client.send_objects(20, &call(1, TF_ONE_WAY), false, sent, &no_files);
            let tr = received(manager.read(10), &[]);
            let handles: Vec<u64> = (0..sent.len() as u64)
                .map(|i| manager.object(&tr, i)[1])
                .collect();
            (handles, tr.buffer)
        };
        let (c, d, e, f) = (0xc, 0xd, 0xe, 0xf);
        // Handle 1 goes with its buffer, and is the next given; 2 and 3
        // stay, held by the manager.
        let (handles, buffer) = send(&[objects(c, true), objects(d, true), objects(f, false)]);
        assert_eq!(handles, [1, 2, 3]);
        manager.binder.update_ref(2, RefChange::IncStrong);
        manager.binder.update_ref(3, RefChange::IncWeak);
        manager.binder.free_buffer(10, buffer);
        let (handles, buffer) = send(&[objects(e, true)]);
        assert_eq!(handles, [1]);
        manager.binder.update_ref(1, RefChange::IncStrong);
        manager.binder.free_buffer(10, buffer);
        let (handles, buffer) = send(&[objects(c, true)]);
        assert_eq!(handles, [4]);
        manager.binder.update_ref(4, RefChange::IncStrong);
        manager.binder.free_buffer(10, buffer);
        // The client answers what it was told of its nodes.
        client.looper(20);
        for ret in client.read(20).unwrap() {
            match ret {
                Ret::Node(BR_INCREFS, ptr, cookie) => client.binder.node_done(ptr, cookie, false),
                Ret::Node(BR_ACQUIRE, ptr, cookie) => client.binder.node_done(ptr, cookie, true),
                other => assert_eq!(other, Ret::Plain(BR_TRANSACTION_COMPLETE)),
            }
        }
        // The manager goes, and its references with it.
        drop(manager);
        let mut told = client.read(20).unwrap();
        told.sort_by_key(|ret| format!("{ret:?}"));
        let mut expected = vec![];
        for ptr in [c, d, e] {
            expected.push(Ret::Node(BR_RELEASE, ptr, 0));
            expected.push(Ret::Node(BR_DECREFS, ptr, 0));
        }
        expected.push(Ret::Node(BR_DECREFS, f, 0));
        expected.sort_by_key(|ret| format!("{ret:?}"));
        assert_eq!(told, expected);
        assert!(client.binder.lock().proc(client.binder.id).nodes.is_empty());
    }

    #[test]
    fn the_managers_own_node_holds_itself() {
        let (_context, manager, client) = manager_and_client();
        manager.binder.seen(10);
        // Only handle 0 reaches it without a reference.
        client.binder.update_ref(5, RefChange::IncStrong);
        assert!(client.binder.lock().proc(client.binder.id).refs.is_empty());
        for change in [
            RefChange::IncWeak,
            RefChange::IncStrong,
            RefChange::DecStrong,
            RefChange::DecWeak,
        ] {
            client.binder.update_ref(0, change);
        }
        assert!(client.binder.lock().proc(client.binder.id).refs.is_empty());
        assert!(
            manager.binder.read(10, 1024, true, None).is_none(),
            "no news"
        );
    }

    #[test]
    fn a_node_lives_while_its_process_has_yet_to_answer() {
        let (_context, manager, client) = manager_and_client();
        client.looper(20);
        let g = [kind(BINDER_TYPE_WEAK_BINDER, 0), 0x9, 0];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[g], &no_files);
        let told = vec![
            Ret::Node(BR_INCREFS, 0x9, 0),
            Ret::Plain(BR_TRANSACTION_COMPLETE),
        ];
        assert_eq!(client.read(20), Some(told));
        // Its weak reference goes before the client answers: the node
        // stays until it does.
        let tr = received(manager.read(10), &[]);
        manager.binder.free_buffer(10, tr.buffer);
        assert!(client.binder.read(20, 1024, true, None).is_none());
        client.binder.node_done(0x9, 0, false);
        assert_eq!(client.read(20), Some(vec![Ret::Node(BR_DECREFS, 0x9, 0)]));
        assert!(client.binder.lock().proc(client.binder.id).nodes.is_empty());
    }

    /// The manager with weak handles 1 and 2 to nodes 0xa and 0xb of the
    /// client.
    fn manager_with_handles() -> (Arc<Context>, Side, Side) {
        let (context, manager, client) = manager_and_client();
        manager.binder.seen(10);
        let a = [kind(BINDER_TYPE_BINDER, 0), 0xa, 0];
        let b = [kind(BINDER_TYPE_BINDER, 0), 0xb, 0];
        client.send_objects(20, &call(1, TF_ONE_WAY), false, &[a, b], &no_files);
        let tr = received(manager.read(10), &[]);
        manager.binder.update_ref(1, RefChange::IncWeak);
        manager.binder.update_ref(2, RefChange::IncWeak);
        manager.binder.free_buffer(10, tr.buffer);
        (context, manager, client)
    }

    #[test]
    fn a_death_is_told_once_answered_and_then_cleared() {
        let (context, manager, client) = manager_with_handles();
        manager.binder.request_death(10, 9, 0xd9);
        manager.binder.request_death(10, 1, 0xd1);
        manager.binder.request_death(10, 1, 0xd0);
        manager.binder.request_death(10, 2, 0xd2);
        assert!(manager.binder.read(10, 1024, true, None).is_none(), "alive");
        drop(client);
        // Each death ends the read it is told in.
        let first = manager.read(10).unwrap();
        assert_eq!(
            first,
            [Ret::Death(BR_DEAD_BINDER, 0xd1)],
            "the first cookie"
        );
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Death(BR_DEAD_BINDER, 0xd2)])
        );
        assert!(manager.binder.read(10, 1024, true, None).is_none());
        let mut to_dead = call(2, 0);
        to_dead.target = 1;
        manager.send(10, &to_dead, false, b"");
        assert_eq!(manager.read(10), Some(vec![Ret::Plain(BR_DEAD_REPLY)]));

        // Cleared before it is answered, it is done once answered.
        manager.binder.clear_death(10, 1, 0xd0);
        manager.binder.clear_death(10, 1, 0xd1);
        manager.binder.dead_binder_done(10, 0xd9);
        assert!(manager.binder.read(10, 1024, true, None).is_none());
        manager.binder.dead_binder_done(10, 0xd1);
        let done = vec![Ret::Death(BR_CLEAR_DEATH_NOTIFICATION_DONE, 0xd1)];
        assert_eq!(manager.read(10), Some(done));
        // Answered, then cleared: done at once.
        manager.binder.dead_binder_done(10, 0xd2);
        manager.binder.dead_binder_done(10, 0xd2);
        assert!(manager.binder.read(10, 1024, true, None).is_none());
        manager.binder.clear_death(10, 2, 0xd2);
        let done = vec![Ret::Death(BR_CLEAR_DEATH_NOTIFICATION_DONE, 0xd2)];
        assert_eq!(manager.read(10), Some(done));
        assert!(context.lock().deaths.is_empty());
        // The dead nodes go with the last references to them.
        manager.binder.update_ref(1, RefChange::DecWeak);
        manager.binder.update_ref(2, RefChange::DecWeak);
        assert_eq!(context.lock().nodes.len(), 1, "the manager's own");
    }

    #[test]
    fn clearing_and_asking_after_a_death_are_answered_at_once() {
        let (context, manager, client) = manager_with_handles();
        manager.looper(11);
        // A looper's clearing is told to it alone.
        manager.binder.request_death(10, 1, 0xd1);
        manager.binder.clear_death(10, 1, 0xd1);
        assert!(manager.binder.read(11, 1024, true, None).is_none());
        let done = vec![Ret::Death(BR_CLEAR_DEATH_NOTIFICATION_DONE, 0xd1)];
        assert_eq!(manager.read(10), Some(done.clone()));
        // Another thread's, to any looper.
        manager.binder.request_death(12, 1, 0xd1);
        manager.binder.clear_death(12, 1, 0xd1);
        assert_eq!(manager.read(11), Some(done));
        manager.binder.clear_death(12, 1, 0xd1);
        assert!(manager.binder.read(11, 1024, true, None).is_none(), "once");
        drop(client);
        assert!(
            manager.binder.read(11, 1024, true, None).is_none(),
            "none asked"
        );
        // Asked after it died, it is told at once.
        manager.binder.request_death(10, 2, 0xd2);
        assert!(manager.binder.read(11, 1024, true, None).is_none());
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Death(BR_DEAD_BINDER, 0xd2)])
        );
        manager.binder.request_death(12, 1, 0xd1);
        assert_eq!(
            manager.read(11),
            Some(vec![Ret::Death(BR_DEAD_BINDER, 0xd1)])
        );
        // A process that goes takes its notifications with it.
        drop(manager);
        assert!(context.lock().deaths.is_empty());
        assert!(context.lock().nodes.is_empty());
    }

    #[test]
    fn a_notification_goes_with_its_reference() {
        let (context, manager, client) = manager_with_handles();
        manager.binder.request_death(10, 1, 0xd1);
        manager.binder.request_death(10, 2, 0xd2);
        // Told, unread, then the reference goes: so does the news.
        manager.binder.update_ref(1, RefChange::DecWeak);
        assert_eq!(context.lock().deaths.len(), 1);
        drop(client);
        manager.binder.update_ref(2, RefChange::DecWeak);
        assert!(manager.binder.read(10, 1024, true, None).is_none());
        assert!(context.lock().deaths.is_empty());
    }

    /// A service the runtime answers in tests: it echoes the code and data
    /// back, and fails code 99.
    #[derive(Debug)]
    struct Echo;

    impl host::HostService for Echo {
        fn descriptor(&self) -> &str {
            "test.IEcho"
        }

        fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<parcel::Parcel, i32> {
            if code == 99 {
                return Err(-38);
            }
            let mut reply = parcel::Parcel::new();
            reply.i32(code.cast_signed()).i32(sender.euid.cast_signed());
            for word in data.chunks(4) {
                let mut padded = [0; 4];
                padded[..word.len()].copy_from_slice(word);
                reply.i32(i32::from_le_bytes(padded));
            }
            Ok(reply)
        }
    }

    /// A context manager that has read the runtime's registration of
    /// `Echo` as `echo`: the manager, and its handle to the service.
    fn manager_with_echo(serve_first: bool) -> (Arc<Context>, Side, u64) {
        let context = Context::new(DEVICES[0]);
        if serve_first {
            context.serve("echo", Arc::new(Echo));
        }
        let manager = Side::new(&context, 10);
        manager
            .binder
            .become_manager(EUID, 0xabc0, 0xdef0, 0)
            .unwrap();
        manager.looper(10);
        if !serve_first {
            context.serve("echo", Arc::new(Echo));
        }
        let tr = received(manager.read(10), &[]);
        assert_eq!((tr.code, tr.flags), (host::ADD_SERVICE, TF_ONE_WAY));
        assert_eq!(host::DUMP_FLAG_PRIORITY_DEFAULT, 1 << 3);
        assert_eq!(
            (tr.target, tr.cookie),
            (0xabc0, 0xdef0),
            "to the manager's node"
        );
        let data = manager.data(&tr);
        let mut expected = parcel::Parcel::new();
        expected
            .interface_token(host::SERVICE_MANAGER)
            .string(Some("echo"))
            .binder(0, 0)
            .bool(false)
            .i32(host::DUMP_FLAG_PRIORITY_DEFAULT);
        let (expected, offsets) = expected.into_parts();
        assert_eq!(data.len(), expected.len());
        let at = usize::try_from(offsets[0]).unwrap();
        assert_eq!(data[..at], expected[..at], "the interface and name");
        assert_eq!(
            data[at + 24..],
            expected[at + 24..],
            "stability and the rest"
        );
        assert_eq!(tr.offsets_size, 8);
        let [kind_and_flags, handle, _] = manager.object(&tr, 0);
        assert_eq!(kind_and_flags, u64::from(BINDER_TYPE_HANDLE));
        // As servicemanager does: it keeps the service, and frees the
        // buffer, so that the next one-way call comes.
        let desc = u32::try_from(handle).unwrap();
        manager.binder.update_ref(desc, RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        (context, manager, handle)
    }

    #[test]
    fn the_runtimes_services_register_with_the_manager() {
        for serve_first in [true, false] {
            let (_context, _manager, handle) = manager_with_echo(serve_first);
            assert_eq!(handle, 1);
        }
    }

    #[test]
    fn a_reply_carries_files_to_callers_that_take_them() {
        /// Hands out one end of a socket pair.
        #[derive(Debug)]
        struct Ends(Arc<Description>);
        impl host::HostService for Ends {
            fn descriptor(&self) -> &str {
                "test.IEnds"
            }
            fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
                let mut reply = parcel::Parcel::new();
                reply.no_exception().file(Arc::clone(&self.0));
                Ok(reply)
            }
        }
        let (end, _) =
            crate::fs::UnixSocket::pair(crate::fs::SocketType::SeqPacket, Default::default());
        let end = Arc::new(Description::socket(end, 0));
        let (context, manager, _) = manager_with_echo(true);
        context.serve("ends", Arc::new(Ends(Arc::clone(&end))));
        let tr = received(manager.read(10), &[]);
        let [_, ends, _] = manager.object(&tr, 0);
        manager
            .binder
            .update_ref(u32::try_from(ends).unwrap(), RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        let to = TransactionData {
            target: ends,
            ..call(1, TF_ACCEPT_FDS)
        };
        manager.send(10, &to, false, &[]);
        let read = manager.binder.read(10, 1024, true, None).unwrap();
        let tr = match &decode(&read.bytes)[..] {
            [
                Ret::Plain(BR_NOOP),
                Ret::Plain(BR_TRANSACTION_COMPLETE),
                Ret::Transaction(BR_REPLY, tr),
            ] => *tr,
            other => panic!("{other:?}"),
        };
        assert_eq!((tr.data_size, tr.offsets_size), (4 + 24, 8));
        assert_eq!(read.files.len(), 1);
        assert_eq!(read.files[0].0, tr.buffer + 4 + 8, "the descriptor's place");
        assert!(Arc::ptr_eq(&read.files[0].1, &end));
        manager.binder.put_fd(tr.buffer + 4 + 8, 42).unwrap();
        // Owned by the receiver, as `writeDupFileDescriptor` sends it.
        assert_eq!(manager.object(&tr, 0), [kind(BINDER_TYPE_FD, 0), 42, 1]);
        manager.binder.free_buffer(10, tr.buffer);
        // A caller that takes no files gets none: the call fails, as one
        // the driver refuses does.
        manager.send(
            10,
            &TransactionData {
                target: ends,
                ..call(1, 0)
            },
            false,
            &[],
        );
        assert_eq!(manager.read(10), Some(vec![Ret::Plain(BR_FAILED_REPLY)]));
        assert!(manager.read(10).is_none(), "nothing more");
    }

    #[test]
    fn a_service_takes_files_and_calls_back_later() {
        /// Keeps what it was sent, and how it can call back.
        #[derive(Debug, Default)]
        struct Later {
            sent: Mutex<host::Objects>,
            callbacks: Mutex<host::Callbacks>,
        }
        impl host::HostService for Later {
            fn descriptor(&self) -> &str {
                "test.ILater"
            }
            fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
                unreachable!("it takes objects");
            }
            fn call_with_objects(
                &self,
                _: u32,
                _: &[u8],
                objects: &host::Objects,
                _: Sender,
            ) -> Result<parcel::Parcel, i32> {
                *self.sent.lock().unwrap() = objects.clone();
                let mut reply = parcel::Parcel::new();
                for &(_, handle) in &objects.binders {
                    reply.keep(handle);
                }
                Ok(reply)
            }
            fn served(&self, callbacks: host::Callbacks) {
                *self.callbacks.lock().unwrap() = callbacks;
            }
        }
        let (context, manager, _) = manager_with_echo(true);
        let later = Arc::new(Later::default());
        // Before it is served it has nobody to call.
        later.callbacks.lock().unwrap().send(Vec::new(), &[1]);
        context.serve("later", later.clone());
        let tr = received(manager.read(10), &[]);
        let [_, service, _] = manager.object(&tr, 0);
        manager
            .binder
            .update_ref(u32::try_from(service).unwrap(), RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        let (end, _) =
            crate::fs::UnixSocket::pair(crate::fs::SocketType::SeqPacket, Default::default());
        let end = Arc::new(Description::socket(end, 0));
        let to = TransactionData {
            target: service,
            ..call(1, TF_ONE_WAY)
        };
        let objects = [
            [kind(BINDER_TYPE_FD, 0), 5, 0],
            [kind(BINDER_TYPE_BINDER, 0), 0x77, 0x88],
            // The service itself, as the manager has it.
            [kind(BINDER_TYPE_HANDLE, 0), service, 0],
        ];
        manager.send_objects(10, &to, false, &objects, &|fd| {
            (fd == 5).then(|| Arc::clone(&end))
        });
        while manager.read(10).is_some() {}
        let sent = later.sent.lock().unwrap().clone();
        assert!(Arc::ptr_eq(sent.file(0).unwrap(), &end));
        assert!(sent.file(24).is_none() && sent.binder(0).is_none());
        let own: Arc<dyn host::HostService> = later.clone();
        assert!(Arc::ptr_eq(sent.service(48).unwrap(), &own));
        assert!(sent.service(24).is_none() && sent.binder(48).is_none());
        let handle = sent.binder(24).expect("the binder");
        drop(sent);
        *later.sent.lock().unwrap() = host::Objects::default();
        assert_eq!(Arc::strong_count(&end), 1, "nothing else holds the file");
        // It calls when it wants to, and lets go.
        let node = |state: &State| {
            let node = state.ref_node(state.host.unwrap(), handle)?;
            Some(state.node_counts(node))
        };
        assert!(node(&context.lock()).is_some(), "kept");
        let callbacks = later.callbacks.lock().unwrap().clone();
        let mut news = parcel::Parcel::new();
        news.i32(9);
        callbacks.send(vec![(handle, 7, news)], &[handle]);
        let mut told = Vec::new();
        while let Some(returns) = manager.read(10) {
            for ret in returns {
                if let Ret::Transaction(BR_TRANSACTION, tr) = ret {
                    assert_eq!((tr.target, tr.cookie, tr.code), (0x77, 0x88, 7));
                    assert_eq!(tr.flags & TF_ONE_WAY, TF_ONE_WAY);
                    told.push(manager.data(&tr));
                    manager.binder.free_buffer(10, tr.buffer);
                }
            }
        }
        assert_eq!(told, [9i32.to_le_bytes()]);
        assert!(node(&context.lock()).is_none(), "let go");
    }

    /// A reply to a call of the runtime's: its data, and its binders.
    type Reply = (Vec<u8>, Vec<(usize, u32)>);
    /// What the runtime was told of its calls: the code of each, and the
    /// reply if one came.
    type Told = Arc<Mutex<Vec<(u32, Option<Reply>)>>>;

    /// Has the runtime call `handle` with `code`. It keeps the binders of the
    /// reply, and sends each code 9.
    fn ask(context: &Arc<Context>, told: &Told, handle: u32, code: u32) {
        let mut data = parcel::Parcel::new();
        data.i32(code.cast_signed());
        let told = Arc::clone(told);
        let on_reply = move |reply: Option<(&[u8], &host::Objects)>| {
            let mut then = parcel::Parcel::new();
            for &(_, handle) in reply.iter().flat_map(|(_, objects)| &objects.binders) {
                then.keep(handle)
                    .then_call(handle, 9, parcel::Parcel::new());
            }
            let reply = reply.map(|(data, objects)| (data.to_vec(), objects.binders.clone()));
            told.lock().unwrap().push((code, reply));
            then
        };
        host::Callbacks::new(context).ask(handle, code, data, Box::new(on_reply));
    }

    /// The call that `side`'s thread `tid` reads next.
    fn next_call(side: &Side, tid: Tid) -> TransactionData {
        while let Some(returns) = side.read(tid) {
            for ret in returns {
                if let Ret::Transaction(BR_TRANSACTION, tr) = ret {
                    return tr;
                }
            }
        }
        panic!("no call");
    }

    /// Checks that the runtime waits for no reply.
    fn nothing_is_asked(context: &Arc<Context>) {
        let state = context.lock();
        assert_eq!(state.transactions.len(), 0, "{:?}", state.transactions);
        let host = &state.procs[&state.host.unwrap()];
        assert!(host.threads.keys().all(|&tid| tid == 0));
        assert_eq!(format!("{:?}", state.asked), "{}");
    }

    #[test]
    fn the_runtime_makes_calls_and_takes_their_replies() {
        let (context, manager, _) = manager_with_echo(true);
        let told = Told::default();
        manager.looper(11);
        ask(&context, &told, 0, 7);
        ask(&context, &told, 0, 8);
        let first = next_call(&manager, 10);
        let second = next_call(&manager, 11);
        assert_eq!((first.code, second.code), (7, 8));
        let sender = (first.sender_pid, first.sender_euid);
        assert_eq!((first.flags, sender), (0, (0, 0)));
        assert_eq!(manager.data(&first), 7i32.to_le_bytes());
        assert_eq!(*told.lock().unwrap(), [], "it does not wait");
        assert_eq!(format!("{:?}", context.lock().asked), "{1, 2}");
        // The second is answered first, and with a binder.
        let binder = [[kind(BINDER_TYPE_BINDER, 0), 0x77, 0x88]];
        manager.send_objects(11, &call(0, 0), true, &binder, &no_files);
        let answered = std::mem::take(&mut *told.lock().unwrap());
        let (code, reply) = &answered[0];
        let (data, binders) = reply.as_ref().expect("a reply");
        assert_eq!((answered.len(), *code, data.len()), (1, 8, 24));
        let handle = binders[0].1;
        assert_eq!(binders[..], [(0, handle)]);
        // The replier is told of the binder it sent before its reply is
        // complete, and is then called at it.
        let mut returns = manager.read(11).unwrap();
        returns.extend(std::iter::from_fn(|| manager.read(11)).flatten());
        let place = |wanted: fn(&Ret) -> bool| returns.iter().position(wanted);
        let node = place(|ret| matches!(ret, Ret::Node(BR_ACQUIRE, 0x77, 0x88)));
        let complete = place(|ret| *ret == Ret::Plain(BR_TRANSACTION_COMPLETE));
        assert!(node.is_some() && node < complete, "{returns:?}");
        let then = returns.iter().find_map(|ret| match ret {
            Ret::Transaction(BR_TRANSACTION, tr) => Some((tr.target, tr.code, tr.flags)),
            _ => None,
        });
        assert_eq!(then, Some((0x77, 9, TF_ONE_WAY)));
        {
            let state = context.lock();
            assert!(state.ref_node(state.host.unwrap(), handle).is_some());
        }

        manager.send(10, &call(0, 0), true, b"done");
        let answered = std::mem::take(&mut *told.lock().unwrap());
        assert_eq!(answered, [(7, Some((b"done".to_vec(), Vec::new())))]);
        assert_eq!(format!("{:?}", context.lock().asked), "{}");
    }

    #[test]
    fn a_binder_in_a_reply_goes_unless_it_is_kept() {
        let (context, manager, _) = manager_with_echo(true);
        let told = Arc::new(Mutex::new(0));
        let handle = Arc::clone(&told);
        let on_reply = move |reply: Option<(&[u8], &host::Objects)>| {
            *handle.lock().unwrap() = reply.unwrap().1.binder(0).unwrap();
            parcel::Parcel::new()
        };
        let callbacks = host::Callbacks::new(&context);
        callbacks.ask(0, 1, parcel::Parcel::new(), Box::new(on_reply));
        next_call(&manager, 10);
        let binder = [[kind(BINDER_TYPE_BINDER, 0), 0x77, 0x88]];
        manager.send_objects(10, &call(0, 0), true, &binder, &no_files);
        let state = context.lock();
        let handle = *told.lock().unwrap();
        assert_ne!(handle, 0);
        assert!(state.ref_node(state.host.unwrap(), handle).is_none());
    }

    /// A service that asks the binder it is given before it answers. Its answer
    /// to code 8 has a file.
    #[derive(Debug)]
    struct AsksFirst;

    impl host::HostService for AsksFirst {
        fn descriptor(&self) -> &str {
            "test.IAsksFirst"
        }
        fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
            unreachable!("it takes binders");
        }
        fn call_with_binders(
            &self,
            code: u32,
            _: &[u8],
            binders: &[u32],
            _: Sender,
        ) -> Result<parcel::Parcel, i32> {
            let asked = binders[0];
            let mut ask = parcel::Parcel::new();
            ask.i32(5);
            let then = move |reply: Option<(&[u8], &host::Objects)>| {
                let (data, _) = reply.ok_or(-1)?;
                let mut answer = parcel::Parcel::new();
                answer.i32(i32::from(data[0]) + code.cast_signed());
                if code == 8 {
                    let file = OpenFile::memory_object(b"late", 1).unwrap();
                    answer.file(Arc::new(file.into()));
                }
                answer
                    .keep(asked)
                    .then_call(asked, 9, parcel::Parcel::new());
                Ok(answer)
            };
            let ask = parcel::Parcel::ask_first(asked, 6, ask, Arc::new(then));
            assert!(format!("{ask:?}").contains("code: 6"));
            Ok(ask)
        }
    }

    /// Has the manager's thread 10 call an [`AsksFirst`] with `code` and a
    /// binder of its own, and gives what its thread 11 is asked.
    fn asked_first(code: u32, flags: u32) -> (Arc<Context>, Side, TransactionData) {
        let (context, manager, _) = manager_with_echo(true);
        manager.looper(11);
        context.serve("first", Arc::new(AsksFirst));
        let tr = received(manager.read(10), &[]);
        let [_, service, _] = manager.object(&tr, 0);
        let service32 = u32::try_from(service).unwrap();
        manager.binder.update_ref(service32, RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        let to = TransactionData {
            target: service,
            ..call(code, flags)
        };
        let binder = [[kind(BINDER_TYPE_BINDER, 0), 0x77, 0x88]];
        manager.send_objects(10, &to, false, &binder, &no_files);
        let asked = if flags & TF_ONE_WAY == 0 {
            next_call(&manager, 11)
        } else {
            TransactionData::default()
        };
        (context, manager, asked)
    }

    #[test]
    fn a_service_asks_before_it_answers() {
        let (context, manager, asked) = asked_first(3, 0);
        assert_eq!((asked.target, asked.code, asked.flags), (0x77, 6, 0));
        assert_eq!(manager.data(&asked), 5i32.to_le_bytes());
        let reads = || {
            let returns = std::iter::from_fn(|| manager.read(10)).flatten();
            let calls = returns.filter_map(|ret| match ret {
                Ret::Transaction(_, tr) => Some((tr.code, tr.flags, manager.data(&tr))),
                _ => None,
            });
            calls.collect::<Vec<_>>()
        };
        assert_eq!(reads(), [], "the caller waits");
        manager.send(11, &call(0, 0), true, &[40]);
        // The answer, and then the call it asks for.
        let answer = (0, 0, 43i32.to_le_bytes().to_vec());
        assert_eq!(reads(), [answer, (9, TF_ONE_WAY, Vec::new())]);
        assert_eq!(format!("{:?}", context.lock().asked), "{}");
    }

    #[test]
    fn a_late_answer_carries_files_to_callers_that_take_them() {
        for (flags, wanted) in [(TF_ACCEPT_FDS, [true, false]), (0, [false, true])] {
            let (_, manager, _) = asked_first(8, flags);
            manager.send(11, &call(0, 0), true, &[40]);
            let returns: Vec<_> = std::iter::from_fn(|| manager.read(10)).flatten().collect();
            let replied = |ret: &Ret| matches!(ret, Ret::Transaction(BR_REPLY, _));
            let failed = |ret: &Ret| matches!(ret, Ret::Plain(BR_FAILED_REPLY));
            let told = [returns.iter().any(replied), returns.iter().any(failed)];
            assert_eq!(told, wanted, "{returns:?}");
        }
    }

    #[test]
    fn a_service_answers_when_what_it_asked_fails() {
        let (context, manager, _) = asked_first(3, 0);
        let status = TransactionData {
            flags: host::TF_STATUS_CODE,
            ..call(0, 0)
        };
        manager.send(11, &status, true, &(-5i32).to_le_bytes());
        let returns = std::iter::from_fn(|| manager.read(10)).flatten();
        let reply = returns.into_iter().find_map(|ret| match ret {
            Ret::Transaction(BR_REPLY, tr) => Some((tr.flags, manager.data(&tr))),
            _ => None,
        });
        assert_eq!(
            reply,
            Some((host::TF_STATUS_CODE, (-1i32).to_le_bytes().to_vec()))
        );
        nothing_is_asked(&context);
    }

    #[test]
    fn a_caller_that_ended_gets_no_late_answer() {
        let (context, manager, _) = asked_first(3, 0);
        manager.binder.thread_exit(10);
        manager.send(11, &call(0, 0), true, &[40]);
        let state = context.lock();
        assert_eq!(format!("{:?}", state.asked), "{}");
        let replies = state.transactions.values().filter(|tr| tr.reply);
        assert_eq!(replies.count(), 0);
    }

    #[test]
    fn a_one_way_call_has_nothing_asked_first() {
        let (context, manager, _) = asked_first(3, TF_ONE_WAY);
        while let Some(returns) = manager.read(10) {
            let called = |ret: &Ret| matches!(ret, Ret::Transaction(..));
            assert!(!returns.iter().any(called), "{returns:?}");
        }
        nothing_is_asked(&context);
    }

    #[test]
    fn the_runtime_hears_of_calls_that_fail() {
        let (context, manager, _) = manager_with_echo(true);
        let told = Told::default();
        let failed = |code| {
            assert_eq!(std::mem::take(&mut *told.lock().unwrap()), [(code, None)]);
            nothing_is_asked(&context);
        };
        // No such handle.
        ask(&context, &told, 99, 1);
        failed(1);
        // Only a status, as from a node that does not know the call.
        ask(&context, &told, 0, 2);
        next_call(&manager, 10);
        let status = call(0, host::TF_STATUS_CODE);
        manager.send(10, &status, true, &(-74i32).to_le_bytes());
        failed(2);
        // A reply that cannot be read.
        ask(&context, &told, 0, 3);
        next_call(&manager, 10);
        let handle = [[kind(BINDER_TYPE_HANDLE, 0), 99, 0]];
        manager.send_objects(10, &call(0, 0), true, &handle, &no_files);
        failed(3);
        // The thread that serves it goes, or the process before any does.
        manager.looper(11);
        ask(&context, &told, 0, 4);
        next_call(&manager, 11);
        manager.binder.thread_exit(11);
        failed(4);
        ask(&context, &told, 0, 5);
        assert_eq!(*told.lock().unwrap(), []);
        drop(manager);
        failed(5);
        // Nobody to call.
        ask(&context, &told, 0, 6);
        failed(6);
        // Before the runtime serves anything it cannot call.
        ask(&Context::new(DEVICES[0]), &told, 0, 7);
        assert_eq!(*told.lock().unwrap(), []);
    }

    #[test]
    fn an_ear_hears_calls_between_programs_and_keeps_their_binders() {
        /// Keeps the first binder of each call it hears, and lets go of the one
        /// before.
        #[derive(Debug, Default)]
        struct Listens(Mutex<Vec<(u32, u32, Option<u32>)>>);
        impl host::Ear for Listens {
            fn hear(
                &self,
                code: u32,
                data: &[u8],
                objects: &host::Objects,
                sender: Sender,
            ) -> host::Heard {
                let mut call = parcel::Reader::new(data);
                assert_eq!(call.interface_token().as_deref(), Some("test.IHeard"));
                let mut heard = self.0.lock().unwrap();
                let before = heard.last().and_then(|&(_, _, handle)| handle);
                let handle = objects.binders.first().map(|&(_, handle)| handle);
                heard.push((code, sender.pid, handle));
                host::Heard {
                    keeps: handle.into_iter().collect(),
                    done: before.into_iter().collect(),
                }
            }
        }
        let (context, manager, client) = manager_and_client();
        let ear = Arc::new(Listens::default());
        let callbacks =
            context.overhear("test.IHeard", &[7], Arc::clone(&ear) as Arc<dyn host::Ear>);
        let say = |interface: &str, code: u32, binder: Option<u64>| {
            let mut data = parcel::Parcel::new();
            data.interface_token(interface);
            if let Some(binder) = binder {
                data.binder(binder, 0);
            }
            let bytes = data.data().to_vec();
            let tr = call(code, TF_ONE_WAY);
            client.send_scattered(20, &tr, data.into_parts(), Vec::new(), &|_| None);
            // It goes on as it is, but for what a binder is there.
            let tr = next_call(&manager, 10);
            assert_eq!(tr.code, code);
            assert_eq!(manager.data(&tr).len(), bytes.len());
            manager.binder.free_buffer(10, tr.buffer);
        };
        let node = |handle| {
            let state = context.lock();
            state.ref_node(state.host.unwrap(), handle)
        };
        say("test.IHeard", 8, Some(0x51));
        say("test.IOther", 7, Some(0x52));
        assert_eq!(*ear.0.lock().unwrap(), []);
        let pid = client.binder.pid;
        say("test.IHeard", 7, Some(0x53));
        let first = ear.0.lock().unwrap()[0];
        let handle = first.2.expect("a handle");
        assert_eq!(first, (7, pid, Some(handle)));
        assert!(node(handle).is_some(), "kept");
        // It is called by that, though nobody else has it.
        client.looper(21);
        callbacks.send(vec![(handle, 9, parcel::Parcel::new())], &[]);
        let tr = next_call(&client, 21);
        assert_eq!((tr.target, tr.code), (0x53, 9));
        client.binder.free_buffer(21, tr.buffer);
        say("test.IHeard", 7, None);
        assert_eq!(ear.0.lock().unwrap()[1], (7, pid, None));
        assert!(node(handle).is_none(), "let go");
    }

    #[test]
    fn a_service_keeps_and_calls_back_the_binders_it_is_sent() {
        /// Calls back what it is sent (1), and calls it again later (2).
        #[derive(Debug, Default)]
        struct Callbacks(Mutex<Option<u32>>);
        impl host::HostService for Callbacks {
            fn descriptor(&self) -> &str {
                "test.ICallbacks"
            }
            fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<parcel::Parcel, i32> {
                self.call_with_binders(code, data, &[], sender)
            }
            fn call_with_binders(
                &self,
                code: u32,
                _: &[u8],
                binders: &[u32],
                _: Sender,
            ) -> Result<parcel::Parcel, i32> {
                let mut reply = parcel::Parcel::new();
                let mut kept = self.0.lock().unwrap();
                if code == 1 {
                    reply.keep(binders[0]);
                    *kept = Some(binders[0]);
                }
                let mut news = parcel::Parcel::new();
                news.i32(i32::try_from(code).unwrap() * 10);
                reply.then_call(kept.expect("a callback"), 7, news);
                Ok(reply)
            }
        }
        let (context, manager, _) = manager_with_echo(true);
        context.serve("callbacks", Arc::new(Callbacks::default()));
        let tr = received(manager.read(10), &[]);
        let [_, service, _] = manager.object(&tr, 0);
        manager
            .binder
            .update_ref(u32::try_from(service).unwrap(), RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        // The manager sends its own binder, 0x77, as its callback.
        let callback = [kind(BINDER_TYPE_BINDER, 0), 0x77, 0x88];
        let to = |code| TransactionData {
            target: service,
            ..call(code, 0)
        };
        manager.send_objects(10, &to(1), false, &[callback], &|_| None);
        let mut news = Vec::new();
        for _ in 0..4 {
            let Some(returns) = manager.read(10) else {
                break;
            };
            for ret in returns {
                match ret {
                    Ret::Transaction(BR_REPLY, tr) => manager.binder.free_buffer(10, tr.buffer),
                    Ret::Transaction(BR_TRANSACTION, tr) => {
                        assert_eq!((tr.target, tr.cookie, tr.code), (0x77, 0x88, 7));
                        assert_eq!(tr.flags & TF_ONE_WAY, TF_ONE_WAY);
                        news.push(manager.data(&tr));
                        manager.binder.free_buffer(10, tr.buffer);
                    }
                    _ => {}
                }
            }
        }
        assert_eq!(
            news,
            [10i32.to_le_bytes()],
            "called back once the reply went"
        );
        // Later, with every buffer freed, the kept handle still reaches it.
        manager.send(10, &to(2), false, &[]);
        let mut later = Vec::new();
        for _ in 0..4 {
            let Some(returns) = manager.read(10) else {
                break;
            };
            for ret in returns {
                if let Ret::Transaction(BR_TRANSACTION, tr) = ret {
                    later.push(manager.data(&tr));
                }
            }
        }
        assert_eq!(later, [20i32.to_le_bytes()]);
        let host_refs = |context: &Context| {
            let state = context.lock();
            state.procs[&state.host.unwrap()].refs.len()
        };
        assert_eq!(host_refs(&context), 1, "the kept callback");
        // A binder sent to a service that keeps none is let go once the
        // call is answered.
        let (context, manager, echo) = manager_with_echo(true);
        let echo_to = TransactionData {
            target: echo,
            ..call(1, 0)
        };
        let other = [kind(BINDER_TYPE_BINDER, 0), 0x99, 0];
        manager.send_objects(10, &echo_to, false, &[other], &|_| None);
        assert_eq!(host_refs(&context), 0);
    }

    #[test]
    fn every_registration_comes_before_the_first_client() {
        let context = Context::new(DEVICES[0]);
        context.serve("one", Arc::new(Echo));
        context.serve("two", Arc::new(Echo));
        let manager = Side::new(&context, 10);
        manager
            .binder
            .become_manager(EUID, 0xabc0, 0xdef0, 0)
            .unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);
        client.send(20, &call(6, 0), false, &[]);
        // Read without freeing a buffer between them.
        let mut codes = Vec::new();
        for _ in 0..3 {
            codes.push(received(manager.read(10), &[]).code);
        }
        assert_eq!(codes, [host::ADD_SERVICE, host::ADD_SERVICE, 6]);
    }

    #[test]
    fn the_runtime_answers_calls_to_its_services() {
        let (_context, manager, handle) = manager_with_echo(true);
        let to = |code, flags| TransactionData {
            target: handle,
            ..call(code, flags)
        };
        manager.send(10, &to(7, 0), false, b"hi!!");
        let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(tr.flags, 0);
        assert_eq!(
            manager.data(&tr),
            [&7u32.to_le_bytes()[..], &EUID.to_le_bytes(), b"hi!!"].concat()
        );
        // The calls every node answers.
        manager.send(10, &to(host::PING_TRANSACTION, 0), false, &[]);
        let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(tr.data_size, 0);
        manager.send(10, &to(host::INTERFACE_TRANSACTION, 0), false, &[]);
        let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
        let mut descriptor = parcel::Parcel::new();
        descriptor.string(Some("test.IEcho"));
        assert_eq!(manager.data(&tr), descriptor.into_data());
        // Failures are status codes.
        for (code, status) in [
            (99, -38),
            (0x5f44_4d50, host::UNKNOWN_TRANSACTION),
            (0, -74),
        ] {
            manager.send(10, &to(code, 0), false, &[]);
            let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
            assert_eq!(tr.flags, host::TF_STATUS_CODE, "{code:#x}");
            assert_eq!(manager.data(&tr), status.to_le_bytes(), "{code:#x}");
        }
        // A one-way call is done when sent.
        manager.send(10, &to(7, TF_ONE_WAY), false, b"x");
        assert_eq!(
            manager.read(10),
            Some(vec![Ret::Plain(BR_TRANSACTION_COMPLETE)])
        );
    }

    #[test]
    fn each_service_is_its_own_node() {
        let (context, manager, echo) = manager_with_echo(true);
        #[derive(Debug)]
        struct Other;
        impl host::HostService for Other {
            fn descriptor(&self) -> &str {
                "test.IOther"
            }
            fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
                let mut reply = parcel::Parcel::new();
                reply.i32(0x0b);
                Ok(reply)
            }
        }
        context.serve("other", Arc::new(Other));
        assert_eq!(context.served(), ["echo", "other"]);
        let tr = received(manager.read(10), &[]);
        let [_, other, _] = manager.object(&tr, 0);
        assert_ne!(other, echo);
        manager.send(
            10,
            &TransactionData {
                target: other,
                ..call(1, 0)
            },
            false,
            &[],
        );
        let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(manager.data(&tr), 0x0bi32.to_le_bytes());
    }

    #[test]
    fn a_reply_carries_the_runtimes_services() {
        /// Hands out the one lock it has.
        #[derive(Debug)]
        struct Locks(Arc<dyn host::HostService>);
        impl host::HostService for Locks {
            fn descriptor(&self) -> &str {
                "test.ILocks"
            }
            fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
                let mut reply = parcel::Parcel::new();
                reply.no_exception().service(Arc::clone(&self.0));
                Ok(reply)
            }
        }
        let (context, manager, echo) = manager_with_echo(true);
        context.serve("locks", Arc::new(Locks(Arc::new(Echo))));
        let tr = received(manager.read(10), &[]);
        let [_, locks, _] = manager.object(&tr, 0);
        let desc = u32::try_from(locks).unwrap();
        manager.binder.update_ref(desc, RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        let mut handles = Vec::new();
        for _ in 0..2 {
            manager.send(
                10,
                &TransactionData {
                    target: locks,
                    ..call(1, 0)
                },
                false,
                &[],
            );
            let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
            assert_eq!((tr.data_size, tr.offsets_size), (4 + 24 + 4, 8));
            assert_eq!(manager.data(&tr)[..4], [0; 4], "no exception");
            let [kind_and_flags, lock, _] = manager.object(&tr, 0);
            assert_eq!(kind_and_flags, u64::from(BINDER_TYPE_HANDLE));
            assert_eq!(
                manager.data(&tr)[28..],
                12i32.to_le_bytes(),
                "system stability"
            );
            handles.push(lock);
        }
        assert_eq!(handles[0], handles[1], "one node for the one lock");
        assert_ne!(handles[0], echo, "not the registered echo: another");
        assert_ne!(handles[0], locks);
        assert_eq!(context.served(), ["echo", "locks"], "it is not registered");
        // The lock answers as the service it is.
        manager.send(
            10,
            &TransactionData {
                target: handles[0],
                ..call(5, 0)
            },
            false,
            &[],
        );
        let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
        assert_eq!(manager.data(&tr)[..4], 5i32.to_le_bytes());
        let state = context.lock();
        let host = &state.procs[&state.host.unwrap()];
        assert!(
            host.threads.values().all(|t| t.todo.is_empty()),
            "nothing left for no one"
        );
    }

    #[test]
    fn a_service_no_program_refers_to_is_let_go() {
        #[derive(Debug, Default)]
        struct Makes(Mutex<Vec<std::sync::Weak<Echo>>>);
        impl host::HostService for Makes {
            fn descriptor(&self) -> &str {
                "test.IMakes"
            }
            fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<parcel::Parcel, i32> {
                let made = Arc::new(Echo);
                self.0.lock().unwrap().push(Arc::downgrade(&made));
                let mut reply = parcel::Parcel::new();
                reply.service(made);
                Ok(reply)
            }
        }
        let (context, manager, _) = manager_with_echo(true);
        let makes = Arc::new(Makes::default());
        context.serve("makes", Arc::clone(&makes) as _);
        let tr = received(manager.read(10), &[]);
        let [_, target, _] = manager.object(&tr, 0);
        let desc = u32::try_from(target).unwrap();
        manager.binder.update_ref(desc, RefChange::IncStrong);
        manager.binder.free_buffer(10, tr.buffer);
        let is_there = |n: usize| makes.0.lock().unwrap()[n].strong_count() > 0;
        let nodes = || {
            let state = context.lock();
            assert!(state.retired.is_empty());
            (state.nodes.len(), state.hosted.len())
        };
        let before = nodes();
        for (n, change) in [RefChange::IncStrong, RefChange::IncWeak]
            .into_iter()
            .enumerate()
        {
            let to = TransactionData {
                target,
                ..call(1, 0)
            };
            manager.send(10, &to, false, &[]);
            let tr = received(manager.read(10), &[BR_TRANSACTION_COMPLETE]);
            let [_, made, _] = manager.object(&tr, 0);
            let made = u32::try_from(made).unwrap();
            manager.binder.update_ref(made, change);
            manager.binder.free_buffer(10, tr.buffer);
            assert!(is_there(n), "the program has it");
            assert_eq!(nodes(), (before.0 + 1, before.1 + 1));
            let drops = match change {
                RefChange::IncStrong => RefChange::DecStrong,
                _ => RefChange::DecWeak,
            };
            manager.binder.update_ref(made, drops);
            assert!(!is_there(n), "nobody has it");
            assert_eq!(nodes(), before);
        }
        // One that reaches nobody goes when the next is sent.
        let callbacks = host::Callbacks::new(&context);
        for _ in 0..2 {
            let made = Arc::new(Echo);
            makes.0.lock().unwrap().push(Arc::downgrade(&made));
            let mut parcel = parcel::Parcel::new();
            parcel.service(made);
            callbacks.send(vec![(99, 1, parcel)], &[]);
        }
        assert_eq!((is_there(2), is_there(3)), (false, true));
        // The named ones stay.
        assert_eq!(context.served(), ["echo", "makes"]);
        assert!(callbacks.is_there(10));
        assert!(!callbacks.is_there(999));
        assert!(!host::Callbacks::default().is_there(999));
    }

    #[test]
    fn a_new_manager_is_registered_with_too() {
        let (context, manager, _) = manager_with_echo(true);
        drop(manager);
        let next = Side::new(&context, 30);
        next.binder.become_manager(EUID, 0xabc0, 0xdef0, 0).unwrap();
        next.looper(30);
        let tr = received(next.read(30), &[]);
        assert_eq!(tr.code, host::ADD_SERVICE);
        // A manager with no buffer yet is not registered with.
        let context = Context::new(DEVICES[0]);
        context.serve("echo", Arc::new(Echo));
        let bare = Binder::open(&context, 40);
        bare.become_manager(EUID, 0xabc0, 0xdef0, 0).unwrap();
        bare.looper(40, Looper::Enter);
        assert!(context.lock().transactions.is_empty());
    }

    #[test]
    fn read_for_checks_fd_room_small_buffers_and_non_first_spawn_looper() {
        let context = Context::new(DEVICES[0]);
        let manager = Side::new(&context, 10);
        manager
            .binder
            .become_manager(EUID, 0x1, 0x2, FLAT_BINDER_FLAG_ACCEPTS_FDS)
            .unwrap();
        manager.looper(10);
        let client = Side::new(&context, 20);
        client.binder.seen(20);

        // `first == true` with fewer than 4 bytes of room is EINVAL; 4 bytes is valid;
        // `first == false` with 0 room does not return EINVAL.
        assert_eq!(
            manager
                .binder
                .read_for(10, 2, true, usize::MAX, None)
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            manager
                .binder
                .read_for(10, 3, true, usize::MAX, None)
                .unwrap_err(),
            Errno::EINVAL
        );
        assert!(
            manager
                .binder
                .read_for(10, 4, true, usize::MAX, None)
                .unwrap()
                .is_none()
        );
        assert!(
            manager
                .binder
                .read_for(10, 0, false, usize::MAX, None)
                .unwrap()
                .is_none()
        );

        // Send a transaction carrying 2 file descriptors.
        let (r, _w) = crate::fs::pipe();
        let carried = Arc::new(Description::pipe(r, 0));
        let files = |fd: u32| (fd == 3 || fd == 4).then(|| Arc::clone(&carried));
        let fd_objs = [
            [kind(BINDER_TYPE_FD, 0), 3, 0],
            [kind(BINDER_TYPE_FD, 0), 4, 0],
        ];
        client.send_objects(20, &call(7, TF_ONE_WAY), false, &fd_objs, &files);

        // With only 1 free fd slot, EMFILE is returned without consuming the transaction.
        assert_eq!(
            manager.binder.read_for(10, 256, true, 1, None).unwrap_err(),
            Errno::EMFILE
        );
        // When a non-transaction return precedes the transaction, return it first
        // and leave the transaction queued for the next read.
        manager.send(10, &call(1, TF_ONE_WAY), false, b"");
        let first_batch = manager
            .binder
            .read_for(10, 256, true, 1, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            decode(&first_batch.bytes),
            [Ret::Plain(BR_NOOP), Ret::Plain(BR_FAILED_REPLY)]
        );
        assert!(first_batch.files.is_empty());
        // Still EMFILE for the queued 2-fd transaction with only 1 free slot.
        assert_eq!(
            manager
                .binder
                .read_for(10, 256, false, 1, None)
                .unwrap_err(),
            Errno::EMFILE
        );
        // With `first == false` and 2 free slots, exact boundary succeeds and
        // `spawn_looper` does NOT fire (and does not increment `requested_threads`).
        manager.binder.set_max_threads(1);
        let second_batch = manager
            .binder
            .read_for(10, 256, false, 2, None)
            .unwrap()
            .unwrap();
        assert!(!second_batch.spawn_looper);
        assert_eq!(second_batch.files.len(), 2);
        // Next `first == true` read with work still emits `spawn_looper` because the
        // `!first` read above did not consume the spawn request.
        client.send(20, &call(8, 0), false, b"");
        let third_batch = manager
            .binder
            .read_for(10, 256, true, 0, None)
            .unwrap()
            .unwrap();
        assert!(third_batch.spawn_looper);
    }
}
