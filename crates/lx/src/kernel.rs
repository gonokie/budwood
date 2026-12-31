//! What Linux shares between processes: the process table, the names Unix
//! sockets are bound to, the Binder devices, and the services and files the
//! runtime provides to every process.
//!
//! The kernel knows nothing of how its processes run. A process is
//! registered here and found by its ID, whichever VM or host process its
//! threads run in; kernel objects such as pipes and sockets belong to no
//! process, and processes that share one hold the same object (see
//! `docs/design/0001-multiple-processes.md`).
//!
//! Each process has its own lock, as before. A system call holds its
//! process's lock, and may then take one of the kernel's, never the other
//! way round: the kernel's locks are taken last and held briefly.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, Weak};

use crate::alarm::Alarms;
use crate::asid::Asids;
use crate::binder;
use crate::bpf;
use crate::cgroup::Cgroups;
use crate::creds::Credentials;
use crate::errno::Errno;
use crate::fs::inotify::{IN_CREATE, IN_DELETE};
use crate::fs::record_lock::RecordLocks;
use crate::fs::{DatagramService, Ending, Name, Namespace, OpenFile, StreamService};
use crate::fs::{Fifo, FileId, Inotify, OpenFlags, Opening, PipeEnd};
use crate::network::Network;
use crate::process::{Process, Tid};
use crate::procfs::Zombie;
use crate::shared::SharedFile;
use crate::signal::Signal;
use crate::syscall::{FutexQueue, SigInfo, SignalOutcome};
use crate::vendor::Vendor;
use crate::wait::Waiter;

/// `si_code` for a child that exited normally (`CLD_EXITED`).
pub const CLD_EXITED: i32 = 1;
/// `si_code` for a child killed by a signal (`CLD_KILLED`).
pub const CLD_KILLED: i32 = 2;
/// `si_code` for a traced thread that stopped (`CLD_TRAPPED`).
pub const CLD_TRAPPED: i32 = 4;
/// The signal a traced thread stops with.
const SIGTRAP: i32 = 5;
/// `si_code` for a child stopped by a signal (`CLD_STOPPED`).
pub const CLD_STOPPED: i32 = 5;
/// `si_code` for a stopped child continued by `SIGCONT` (`CLD_CONTINUED`).
pub const CLD_CONTINUED: i32 = 6;

/// How a guest process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// Exited with status code (low 8 bits).
    Exited(u8),
    /// Terminated by a signal.
    Signaled(Signal),
}

/// A child state change reported by `wait4` or `waitid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitStatus {
    /// Exited with status code (low 8 bits).
    Exited(u8),
    /// Terminated by a signal.
    Signaled(Signal),
    /// Stopped by a job-control signal.
    Stopped(Signal),
    /// Continued by `SIGCONT`.
    Continued,
    /// A thread the caller traces stopped for this `PTRACE_EVENT_*`.
    Traced(u8),
}

impl From<ExitStatus> for WaitStatus {
    fn from(status: ExitStatus) -> Self {
        match status {
            ExitStatus::Exited(code) => Self::Exited(code),
            ExitStatus::Signaled(signal) => Self::Signaled(signal),
        }
    }
}

impl WaitStatus {
    /// Encodes the status as Linux's `wait4` `wstatus` word.
    pub fn wait_status(self) -> i32 {
        match self {
            Self::Exited(code) => i32::from(code) << 8,
            Self::Signaled(signal) => i32::from(signal.number()),
            Self::Stopped(signal) => (i32::from(signal.number()) << 8) + 0x7f,
            Self::Continued => 0xffff,
            Self::Traced(event) => (i32::from(event) << 16) + (SIGTRAP << 8) + 0x7f,
        }
    }

    /// Returns `(si_code, si_status)` for `SIGCHLD` and `waitid`.
    pub fn siginfo_code_and_status(self) -> (i32, i32) {
        match self {
            Self::Exited(code) => (CLD_EXITED, i32::from(code)),
            Self::Signaled(signal) => (CLD_KILLED, i32::from(signal.number())),
            Self::Stopped(signal) => (CLD_STOPPED, i32::from(signal.number())),
            Self::Continued => (CLD_CONTINUED, i32::from(Signal::SIGCONT.number())),
            Self::Traced(event) => (CLD_TRAPPED, (i32::from(event) << 8) + SIGTRAP),
        }
    }
}

/// Which child state changes `wait4` or `waitid` looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitEvents {
    /// Report exited or killed children (`WEXITED`; always true for `wait4`).
    pub exited: bool,
    /// Report stopped children (`WUNTRACED` / `WSTOPPED`).
    pub stopped: bool,
    /// Report continued children (`WCONTINUED`).
    pub continued: bool,
    /// Report traced threads that stopped (`WSTOPPED`; always true for
    /// `wait4`).
    pub traced: bool,
}

impl WaitEvents {
    /// Exited children only (default `wait4` with `options = 0`).
    pub const EXITED: Self = Self {
        exited: true,
        stopped: false,
        continued: false,
        traced: true,
    };
}

/// Which children `wait4` or `waitid` matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitTarget {
    /// Any child of the calling process.
    Any,
    /// A specific child process ID.
    Pid(u32),
    /// Any child in this process group.
    Pgid(u32),
}

/// A child state change returned by `wait4` or `waitid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapedChild {
    /// Child process ID.
    pub pid: u32,
    /// Child real user ID.
    pub uid: u32,
    /// The reported state change.
    pub status: WaitStatus,
}

/// An unconsumed stop or continue transition on a live child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobEvent {
    Stopped(Signal),
    Continued,
}

/// A signal notification produced for a parent when a child exits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitNotice {
    /// Parent process ID to receive `signal`.
    pub parent_pid: u32,
    /// Signal to deliver (usually `SIGCHLD`).
    pub signal: Signal,
    pub(crate) info: SigInfo,
}

impl ExitNotice {
    /// Delivers this exit notification to `parent` (caller must not hold the
    /// exiting child's lock).
    pub fn deliver(&self, parent: &mut Process) -> SignalOutcome {
        parent.receive_signal(self.info.clone())
    }
}

/// What came of telling a parent of its child ([`Kernel::tell_parent`]).
#[derive(Debug)]
pub struct ParentTold {
    /// The parent.
    pub pid: u32,
    /// What the signal did to it.
    pub outcome: SignalOutcome,
    /// Its threads to kick, so that they see the signal.
    pub kicks: Vec<Tid>,
}

/// System-wide PID/TID allocator (Linux shares one ID space across processes
/// and threads).
#[derive(Debug)]
struct IdAllocator {
    next: u32,
    /// The IDs in use, each with the process it is of.
    in_use: HashMap<u32, u32>,
}

impl Default for IdAllocator {
    fn default() -> Self {
        Self {
            next: 1,
            in_use: HashMap::new(),
        }
    }
}

impl IdAllocator {
    fn reserve(&mut self, id: u32) {
        self.in_use.insert(id, id);
        if id >= self.next {
            self.next = id.wrapping_add(1);
        }
    }

    /// An ID for a thread of process `owner`, or for a new process.
    fn alloc(&mut self, owner: Option<u32>) -> u32 {
        while self.next == 0 || self.in_use.contains_key(&self.next) {
            self.next = self.next.wrapping_add(1);
        }
        let id = self.next;
        self.next = id.wrapping_add(1);
        self.in_use.insert(id, owner.unwrap_or(id));
        id
    }

    fn release(&mut self, id: u32) {
        self.in_use.remove(&id);
    }
}

/// Process-tree metadata kept in the kernel so parent/child relationships,
/// process groups, zombies, and `wait4` waiters do not require cross-process
/// locking.
#[derive(Debug)]
struct ProcessNode {
    ppid: u32,
    pgid: u32,
    sid: u32,
    /// Its credentials, as they last were.
    creds: Credentials,
    /// The main thread's name.
    name: [u8; 16],
    exit_signal: Option<Signal>,
    auto_reap: bool,
    no_cldstop: bool,
    did_exec: bool,
    stopped: Option<Signal>,
    job_event: Option<JobEvent>,
    exited: Option<ExitStatus>,
    waiters: Vec<Arc<Waiter>>,
    /// What its pidfds watch.
    ending: Arc<Ending>,
}

#[derive(Debug, Default)]
struct ProcessTree {
    init_pid: Option<u32>,
    nodes: BTreeMap<u32, ProcessNode>,
    /// The traced threads.
    traced: BTreeMap<Tid, Traced>,
}

/// What a tracer's `wait4` needs of a thread it traces.
#[derive(Debug)]
struct Traced {
    /// The tracer's process.
    tracer: u32,
    /// The event it stopped for, until the tracer was told.
    event: Option<u8>,
}

impl ProcessTree {
    /// Thread `tid` is no longer traced, as it may have ended: its tracer has
    /// nothing to wait for.
    fn untrace(&mut self, tid: Tid) {
        if let Some(traced) = self.traced.remove(&tid) {
            self.wake_waiters(traced.tracer);
        }
    }

    fn wake_waiters(&self, pid: u32) {
        if let Some(node) = self.nodes.get(&pid) {
            for waiter in &node.waiters {
                waiter.wake();
            }
        }
    }
}

/// What every process of one guest system shares.
#[derive(Debug, Default)]
pub struct Kernel {
    /// The live processes by ID. Whoever runs a process owns it; the table
    /// does not keep it alive.
    processes: Mutex<BTreeMap<u32, Weak<Mutex<Process>>>>,
    /// Process hierarchy, process groups, zombies, and `wait4`/`waitid` waiters.
    tree: Mutex<ProcessTree>,
    /// System-wide PID and TID allocator.
    ids: Mutex<IdAllocator>,
    /// The ASIDs of every address space in the VM.
    pub(crate) asids: Asids,
    /// The names Unix sockets are bound to, and the sockets in messages.
    names: Mutex<Namespace>,
    /// Read-only files the runtime provides, by canonical guest path.
    provided: RwLock<BTreeMap<Vec<u8>, Arc<[u8]>>>,
    /// What answers the calls of the vendor's libraries, if there are any.
    vendor: OnceLock<Arc<dyn Vendor>>,
    /// The Mac's network, if programs may use it.
    network: OnceLock<Network>,
    /// The group that sees every process, if others do not.
    sees_processes: OnceLock<u32>,
    /// Files the runtime provides and changes, by canonical guest path: the
    /// host file each open opens, and its identity for shared futexes.
    live: RwLock<BTreeMap<Vec<u8>, LiveFile>>,
    /// The Binder devices opened so far, by guest path.
    binder: Mutex<BTreeMap<&'static [u8], Arc<binder::Context>>>,
    /// The input devices.
    inputs: Mutex<Vec<Arc<crate::input::Device>>>,
    /// The waiters on futexes in shared mappings, by file and offset, with
    /// their bitsets. Taken after a process's lock.
    shared_futexes: Mutex<BTreeMap<SharedFutex, FutexQueue>>,
    /// Every file's `fcntl` record locks. Taken after a process's lock.
    record_locks: Mutex<RecordLocks>,
    /// The named pipes that are open, by the file that names each. Taken
    /// after a process's lock, and before a pipe's.
    fifos: Mutex<BTreeMap<FileId, Fifo>>,
    /// The inotify instances, to tell of changes. Taken after a process's
    /// lock, and before an instance's.
    inotify: Mutex<Vec<Weak<Inotify>>>,
    /// The last cookie that joined the two halves of a move.
    move_cookie: std::sync::atomic::AtomicU32,
    /// The BPF objects pinned in a bpffs, by the identity of the host file
    /// that names each.
    bpf_pins: Mutex<BTreeMap<FileId, bpf::Object>>,
    /// The control groups, and which each process is in.
    cgroups: Arc<Cgroups>,
    /// The processes' timers that send signals.
    alarms: Alarms,
}

/// A file the runtime provides and changes: the host file each open opens,
/// and its identity for shared futexes.
#[derive(Debug, Clone)]
struct LiveFile {
    host: PathBuf,
    identity: (u64, u64),
}

/// A futex in a shared mapping, which every process mapping the file
/// shares, as Linux keys one: the file's device and inode, and the offset
/// of the word in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedFutex {
    /// The file's device and inode.
    pub file: (u64, u64),
    /// The word's offset in the file.
    pub offset: u64,
}

/// [`Kernel::add`] was given a process whose ID a live process has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidInUse(pub u32);

impl Kernel {
    /// A kernel with no processes.
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Registers `process`, which must have been made for this kernel, and
    /// returns it ready to run.
    ///
    /// # Panics
    ///
    /// Panics if `process` belongs to another kernel.
    pub fn add(self: &Arc<Self>, process: Process) -> Result<Arc<Mutex<Process>>, PidInUse> {
        assert!(
            Arc::ptr_eq(process.kernel(), self),
            "the process was made for another kernel"
        );
        let ids = process.ids();
        let pid = ids.pid;
        let pgid = process.pgid();
        let sid = process.sid();
        let name = process.leader().name;
        let creds = process.credentials().clone();
        let exit_signal = process.exit_signal();
        let auto_reap = process.auto_reap();
        let no_cldstop = process.no_cldstop();
        let mut processes = lock(&self.processes);
        if processes.get(&pid).is_some_and(|p| p.strong_count() > 0) {
            return Err(PidInUse(pid));
        }
        let process = Arc::new(Mutex::new(process));
        processes.insert(pid, Arc::downgrade(&process));
        drop(processes);
        lock(&self.ids).reserve(pid);
        let mut tree = lock(&self.tree);
        if tree.init_pid.is_none() {
            tree.init_pid = Some(pid);
        }
        tree.nodes.insert(
            pid,
            ProcessNode {
                ppid: ids.ppid,
                pgid,
                sid,
                creds,
                name,
                exit_signal,
                auto_reap,
                no_cldstop,
                did_exec: false,
                stopped: None,
                job_event: None,
                exited: None,
                waiters: Vec::new(),
                ending: Arc::new(Ending::of(pid)),
            },
        );
        drop(tree);
        self.cgroups.enter(pid, ids.ppid);
        Ok(process)
    }

    /// The live process with ID `pid`.
    pub fn process(&self, pid: u32) -> Option<Arc<Mutex<Process>>> {
        let mut processes = lock(&self.processes);
        let process = processes.get(&pid)?.upgrade();
        if process.is_none() {
            processes.remove(&pid);
        }
        process
    }

    /// Has `record` record what became of process `pid`
    /// ([`Kernel::record_exit`], [`Kernel::record_stop`] or
    /// [`Kernel::record_continue`]), and sends its parent the signal that
    /// tells of it. The parent sees both at once, as on Linux: its system
    /// calls need its lock, which is held meanwhile, so it cannot collect a
    /// child before it has the signal, nor have the signal and find no child.
    /// Must not be called with any process lock held.
    pub fn tell_parent(
        &self,
        pid: u32,
        record: impl FnOnce(&Self) -> Option<ExitNotice>,
    ) -> Option<ParentTold> {
        let ppid = lock(&self.tree).nodes.get(&pid).map(|node| node.ppid);
        let parent = ppid.and_then(|ppid| self.process(ppid));
        let held = parent.as_ref().map(|parent| lock(parent));
        let notice = record(self)?;
        let tell = |mut parent: MutexGuard<'_, Process>| ParentTold {
            pid: notice.parent_pid,
            outcome: notice.deliver(&mut parent),
            kicks: parent.take_kicks(),
        };
        match held {
            Some(parent) if ppid == Some(notice.parent_pid) => Some(tell(parent)),
            // Its parent ended just now, and it has another.
            held => {
                drop(held);
                let parent = self.process(notice.parent_pid)?;
                Some(tell(lock(&parent)))
            }
        }
    }

    /// The initial (root) process ID registered in this kernel.
    pub fn init_pid(&self) -> Option<u32> {
        lock(&self.tree).init_pid
    }

    /// Marks `id` as allocated in the system-wide PID/TID namespace.
    pub(crate) fn reserve_id(&self, id: u32) {
        lock(&self.ids).reserve(id);
    }

    /// Allocates a fresh system-wide PID or TID, as for a process started
    /// from outside every other.
    pub fn alloc_id(&self) -> u32 {
        lock(&self.ids).alloc(None)
    }

    /// Allocates a fresh system-wide TID for a thread of process `pid`.
    pub(crate) fn alloc_thread_id(&self, pid: u32) -> u32 {
        lock(&self.ids).alloc(Some(pid))
    }

    /// The process that thread `tid` is of. A process's ID is its first
    /// thread's.
    pub(crate) fn process_of_thread(&self, tid: u32) -> Option<u32> {
        lock(&self.ids).in_use.get(&tid).copied()
    }

    /// The threads of process `pid`, in ID order.
    pub(crate) fn threads_of(&self, pid: u32) -> Vec<u32> {
        let ids = lock(&self.ids);
        let own = ids.in_use.iter().filter(|&(_, &owner)| owner == pid);
        let mut tids: Vec<u32> = own.map(|(&tid, _)| tid).collect();
        tids.sort_unstable();
        tids
    }

    /// Releases a PID or TID back to the system-wide namespace.
    pub(crate) fn release_id(&self, id: u32) {
        self.untrace(id);
        lock(&self.ids).release(id);
    }

    /// Records that process `tracer` traces thread `tid`.
    pub(crate) fn trace(&self, tid: Tid, tracer: u32) {
        let event = None;
        lock(&self.tree)
            .traced
            .insert(tid, Traced { tracer, event });
    }

    /// Records that thread `tid` is no longer traced.
    pub(crate) fn untrace(&self, tid: Tid) {
        lock(&self.tree).untrace(tid);
    }

    /// Records that traced thread `tid` stopped for `event`, or goes on.
    pub(crate) fn trace_event(&self, tid: Tid, event: Option<u8>) {
        let mut tree = lock(&self.tree);
        if let Some(traced) = tree.traced.get_mut(&tid) {
            traced.event = event;
            let tracer = traced.tracer;
            if event.is_some() {
                tree.wake_waiters(tracer);
            }
        }
    }

    /// The threads process `pid` traces.
    pub(crate) fn traced_by(&self, pid: u32) -> Vec<Tid> {
        let tree = lock(&self.tree);
        let own = tree.traced.iter().filter(|(_, t)| t.tracer == pid);
        own.map(|(&tid, _)| tid).collect()
    }

    /// The process that traces thread `tid`, or 0.
    pub(crate) fn tracer_of(&self, tid: Tid) -> u32 {
        let tree = lock(&self.tree);
        tree.traced.get(&tid).map_or(0, |traced| traced.tracer)
    }

    /// Overrides the next ID to try, for unit tests of wrap-around and
    /// collision skipping.
    #[cfg(test)]
    pub(crate) fn set_next_id_for_test(&self, next: u32) {
        lock(&self.ids).next = next;
    }

    /// Called when a `Process` is dropped without going through
    /// [`Kernel::record_exit`] (for instance in unit tests): removes its live
    /// tree node and releases its PID. Zombies stay until reaped.
    pub(crate) fn drop_unexited(&self, pid: u32) {
        let release = {
            let mut tree = lock(&self.tree);
            tree.untrace(pid);
            match tree.nodes.get(&pid) {
                Some(node) if node.exited.is_some() => false,
                Some(node) => {
                    node.ending.ended();
                    tree.nodes.remove(&pid);
                    true
                }
                None => true,
            }
        };
        if release {
            self.alarms.remove(pid);
            self.cgroups.leave(pid);
            lock(&self.processes).remove(&pid);
            lock(&self.ids).release(pid);
        }
    }

    /// Records that process `pid` exited with `status`: reparents any children
    /// to `init_pid`, keeps a zombie unless the parent auto-reaps, wakes the
    /// parent's `wait4`/`waitid` waiters, and returns an [`ExitNotice`] if the
    /// parent should receive an exit signal (such as `SIGCHLD`).
    pub fn record_exit(&self, pid: u32, status: ExitStatus) -> Option<ExitNotice> {
        lock(&self.processes).remove(&pid);
        self.alarms.remove(pid);
        self.cgroups.leave(pid);
        let mut released_id = None;
        let notice = {
            let mut tree = lock(&self.tree);
            tree.untrace(pid);
            let init_pid = tree.init_pid;
            // Reparent surviving children (alive or zombie) to init.
            let mut reparented_zombie = false;
            if Some(pid) != init_pid
                && let Some(init) = init_pid
            {
                for node in tree.nodes.values_mut() {
                    if node.ppid == pid {
                        node.ppid = init;
                        if node.exited.is_some() {
                            reparented_zombie = true;
                        }
                    }
                }
                if reparented_zombie {
                    tree.wake_waiters(init);
                }
            }

            let Some(node) = tree.nodes.get_mut(&pid) else {
                drop(tree);
                lock(&self.ids).release(pid);
                return None;
            };
            node.exited = Some(status);
            node.stopped = None;
            node.job_event = None;
            node.waiters.clear();
            node.ending.ended();
            let ppid = node.ppid;
            let uid = node.creds.uid.real;
            let exit_signal = node.exit_signal;

            let parent_alive = tree
                .nodes
                .get(&ppid)
                .is_some_and(|parent| parent.exited.is_none());
            if !parent_alive {
                tree.nodes.remove(&pid);
                released_id = Some(pid);
                None
            } else {
                let auto_reap = tree.nodes[&ppid].auto_reap && exit_signal == Some(Signal::SIGCHLD);
                if auto_reap {
                    tree.nodes.remove(&pid);
                    released_id = Some(pid);
                }
                tree.wake_waiters(ppid);
                exit_signal.map(|signal| {
                    let (code, si_status) = WaitStatus::from(status).siginfo_code_and_status();
                    ExitNotice {
                        parent_pid: ppid,
                        signal,
                        info: SigInfo::child(signal, pid, uid, code, si_status),
                    }
                })
            }
        };
        if let Some(id) = released_id {
            lock(&self.ids).release(id);
        }
        notice
    }

    /// Records that `pid` stopped on job-control signal `signal`, waking its
    /// parent's `wait4`/`waitid` waiters and returning a `SIGCHLD` notice
    /// unless the parent set `SA_NOCLDSTOP`.
    pub fn record_stop(&self, pid: u32, signal: Signal) -> Option<ExitNotice> {
        self.record_job_transition(pid, JobEvent::Stopped(signal))
    }

    /// Records that a stopped process `pid` continued on `SIGCONT`, waking its
    /// parent's `wait4`/`waitid` waiters and returning a `SIGCHLD` notice
    /// unless the parent set `SA_NOCLDSTOP`.
    pub fn record_continue(&self, pid: u32) -> Option<ExitNotice> {
        self.record_job_transition(pid, JobEvent::Continued)
    }

    fn record_job_transition(&self, pid: u32, event: JobEvent) -> Option<ExitNotice> {
        let mut tree = lock(&self.tree);
        let node = tree.nodes.get_mut(&pid)?;
        if node.exited.is_some() {
            return None;
        }
        let status = match event {
            JobEvent::Stopped(signal) => {
                if node.stopped.is_some() {
                    return None;
                }
                node.stopped = Some(signal);
                WaitStatus::Stopped(signal)
            }
            JobEvent::Continued => {
                node.stopped.take()?;
                WaitStatus::Continued
            }
        };
        node.job_event = Some(event);
        let (ppid, uid) = (node.ppid, node.creds.uid.real);
        let parent = tree.nodes.get(&ppid)?;
        if parent.exited.is_some() {
            return None;
        }
        let notify = !parent.no_cldstop;
        tree.wake_waiters(ppid);
        notify.then(|| {
            let (code, si_status) = status.siginfo_code_and_status();
            ExitNotice {
                parent_pid: ppid,
                signal: Signal::SIGCHLD,
                info: SigInfo::child(Signal::SIGCHLD, pid, uid, code, si_status),
            }
        })
    }

    /// Updates `SIGCHLD` flags for `pid` (`auto_reap` from `SIG_IGN` or
    /// `SA_NOCLDWAIT`, and `no_cldstop` from `SA_NOCLDSTOP`). Enabling
    /// `auto_reap` immediately reaps any existing zombie children of `pid`.
    pub(crate) fn set_sigchld_flags(&self, pid: u32, auto_reap: bool, no_cldstop: bool) {
        let mut reaped = Vec::new();
        {
            let mut tree = lock(&self.tree);
            if let Some(node) = tree.nodes.get_mut(&pid) {
                node.auto_reap = auto_reap;
                node.no_cldstop = no_cldstop;
            }
            if auto_reap {
                tree.nodes.retain(|&child_pid, node| {
                    if node.ppid == pid && node.exited.is_some() {
                        reaped.push(child_pid);
                        false
                    } else {
                        true
                    }
                });
                if !reaped.is_empty() {
                    tree.wake_waiters(pid);
                }
            }
        }
        for id in reaped {
            lock(&self.ids).release(id);
        }
    }

    /// Records that `pid` performed `execve` (preventing its parent from
    /// changing its process group afterwards).
    pub(crate) fn mark_exec(&self, pid: u32) {
        if let Some(node) = lock(&self.tree).nodes.get_mut(&pid) {
            node.did_exec = true;
        }
    }

    /// Searches for a child of `parent_pid` matching `target` with a state
    /// change selected by `events`.
    ///
    /// Returns `Err(ECHILD)` if no matching child exists, `Ok(None)` if
    /// matching children exist but none has a matching event yet, or
    /// `Ok(Some(child))` for a matching exit, stop, or continue event
    /// (consuming the zombie or job event when `consume` is `true`).
    pub(crate) fn reap_child(
        &self,
        parent_pid: u32,
        target: WaitTarget,
        events: WaitEvents,
        consume: bool,
    ) -> Result<Option<ReapedChild>, Errno> {
        let mut found_match = false;
        let mut ready = None;
        let mut release_pid = None;
        {
            let mut tree = lock(&self.tree);
            // Traced threads count as children, whoever's they are.
            for (&tid, traced) in &mut tree.traced {
                let matches = match target {
                    WaitTarget::Any => true,
                    WaitTarget::Pid(want) => tid == want,
                    WaitTarget::Pgid(_) => false,
                };
                if traced.tracer != parent_pid || !matches {
                    continue;
                }
                found_match = true;
                if let Some(event) = traced.event.filter(|_| events.traced) {
                    if consume {
                        traced.event = None;
                    }
                    return Ok(Some(ReapedChild {
                        pid: tid,
                        uid: 0,
                        status: WaitStatus::Traced(event),
                    }));
                }
            }
            for (&child_pid, node) in &tree.nodes {
                if node.ppid != parent_pid {
                    continue;
                }
                let matches = match target {
                    WaitTarget::Any => true,
                    WaitTarget::Pid(want) => child_pid == want,
                    WaitTarget::Pgid(want) => node.pgid == want,
                };
                if !matches {
                    continue;
                }
                found_match = true;
                let status = if events.exited
                    && let Some(exited) = node.exited
                {
                    Some(WaitStatus::from(exited))
                } else {
                    match node.job_event {
                        Some(JobEvent::Stopped(sig)) if events.stopped => {
                            Some(WaitStatus::Stopped(sig))
                        }
                        Some(JobEvent::Continued) if events.continued => {
                            Some(WaitStatus::Continued)
                        }
                        _ => None,
                    }
                };
                if let Some(status) = status {
                    ready = Some(ReapedChild {
                        pid: child_pid,
                        uid: node.creds.uid.real,
                        status,
                    });
                    break;
                }
            }
            if consume && let Some(child) = ready {
                match child.status {
                    WaitStatus::Exited(_) | WaitStatus::Signaled(_) => {
                        tree.nodes.remove(&child.pid);
                        release_pid = Some(child.pid);
                    }
                    WaitStatus::Traced(_) => unreachable!("returned above"),
                    WaitStatus::Stopped(_) | WaitStatus::Continued => {
                        if let Some(node) = tree.nodes.get_mut(&child.pid) {
                            node.job_event = None;
                        }
                    }
                }
            }
        }
        if let Some(pid) = release_pid {
            lock(&self.ids).release(pid);
        }
        if ready.is_some() {
            Ok(ready)
        } else if found_match {
            Ok(None)
        } else {
            Err(Errno::ECHILD)
        }
    }

    /// Registers a `wait4`/`waitid` waiter on `parent_pid`.
    pub(crate) fn add_wait_waiter(&self, parent_pid: u32, waiter: Arc<Waiter>) {
        if let Some(node) = lock(&self.tree).nodes.get_mut(&parent_pid) {
            node.waiters.push(waiter);
        }
    }

    /// Removes a finished `wait4`/`waitid` waiter from `parent_pid`.
    pub(crate) fn remove_wait_waiter(&self, parent_pid: u32, waiter: &Arc<Waiter>) {
        if let Some(node) = lock(&self.tree).nodes.get_mut(&parent_pid) {
            node.waiters.retain(|w| !Arc::ptr_eq(w, waiter));
        }
    }

    /// `(pgid, sid)` of `pid`, if known and alive.
    fn group_ids(&self, pid: u32) -> Option<(u32, u32)> {
        lock(&self.tree)
            .nodes
            .get(&pid)
            .filter(|n| n.exited.is_none())
            .map(|n| (n.pgid, n.sid))
    }

    /// The process group ID of `pid`, if known and alive.
    pub(crate) fn pgid(&self, pid: u32) -> Option<u32> {
        self.group_ids(pid).map(|(pgid, _)| pgid)
    }

    /// The session ID of `pid`, if known and alive.
    pub(crate) fn sid(&self, pid: u32) -> Option<u32> {
        self.group_ids(pid).map(|(_, sid)| sid)
    }

    /// Implements `setpgid(target, pgid)` on behalf of `caller`.
    pub(crate) fn setpgid(&self, caller: u32, target: u32, pgid: u32) -> Result<(), Errno> {
        let mut tree = lock(&self.tree);
        let caller_sid = tree.nodes.get(&caller).map_or(caller, |n| n.sid);
        let Some(target_node) = tree.nodes.get(&target).filter(|n| n.exited.is_none()) else {
            return Err(Errno::ESRCH);
        };
        if target != caller && target_node.ppid != caller {
            return Err(Errno::ESRCH);
        }
        if target != caller && target_node.did_exec {
            return Err(Errno::EACCES);
        }
        // Session leaders cannot change process group; target must be in
        // caller's session.
        if target_node.sid == target || target_node.sid != caller_sid {
            return Err(Errno::EPERM);
        }
        // When joining an existing process group other than `target`'s own,
        // that group must exist in the same session.
        if pgid != target {
            let group_ok = tree
                .nodes
                .values()
                .any(|n| n.exited.is_none() && n.pgid == pgid && n.sid == caller_sid);
            if !group_ok {
                return Err(Errno::EPERM);
            }
        }
        if let Some(node) = tree.nodes.get_mut(&target) {
            node.pgid = pgid;
        }
        Ok(())
    }

    /// Records the credentials process `pid` now has.
    pub(crate) fn set_credentials(&self, pid: u32, creds: &Credentials) {
        if let Some(node) = lock(&self.tree).nodes.get_mut(&pid) {
            node.creds.clone_from(creds);
        }
    }

    /// The credentials of process `pid`, running or a zombie. Needs no
    /// process's lock.
    pub(crate) fn credentials_of(&self, pid: u32) -> Option<Credentials> {
        let tree = lock(&self.tree);
        tree.nodes.get(&pid).map(|node| node.creds.clone())
    }

    /// Records the new name of `pid`'s main thread.
    pub(crate) fn set_name(&self, pid: u32, name: [u8; 16]) {
        if let Some(node) = lock(&self.tree).nodes.get_mut(&pid) {
            node.name = name;
        }
    }

    /// What tells of the end of process `pid`, running or a zombie.
    pub(crate) fn ending(&self, pid: u32) -> Option<Arc<Ending>> {
        let tree = lock(&self.tree);
        tree.nodes.get(&pid).map(|node| Arc::clone(&node.ending))
    }

    /// The timers that send processes signals.
    pub fn alarms(&self) -> &Alarms {
        &self.alarms
    }

    /// What is left of process `pid`, which is no longer listed, if it was not
    /// collected. It may not have ended quite: [`Kernel::record_exit`] takes it
    /// off the list first.
    pub(crate) fn zombie(&self, pid: u32) -> Option<Zombie> {
        let tree = lock(&self.tree);
        let node = tree.nodes.get(&pid)?;
        Some(Zombie {
            name: node.name,
            ppid: node.ppid,
            pgid: node.pgid,
            sid: node.sid,
            uid: node.creds.uid.real,
        })
    }

    /// Implements `setsid()` on behalf of `caller`, returning the new session ID.
    pub(crate) fn setsid(&self, caller: u32) -> Result<u32, Errno> {
        let mut tree = lock(&self.tree);
        let already_leader = tree
            .nodes
            .values()
            .any(|n| n.exited.is_none() && n.pgid == caller);
        if already_leader {
            return Err(Errno::EPERM);
        }
        if let Some(node) = tree.nodes.get_mut(&caller) {
            node.pgid = caller;
            node.sid = caller;
        }
        Ok(caller)
    }

    /// Live process IDs currently in process group `pgid`.
    pub(crate) fn pids_in_pgid(&self, pgid: u32) -> Vec<u32> {
        lock(&self.tree)
            .nodes
            .iter()
            .filter(|(_, n)| n.exited.is_none() && n.pgid == pgid)
            .map(|(&pid, _)| pid)
            .collect()
    }

    /// All live process IDs registered in the kernel.
    pub(crate) fn all_live_pids(&self) -> Vec<u32> {
        lock(&self.tree)
            .nodes
            .iter()
            .filter(|(_, n)| n.exited.is_none())
            .map(|(&pid, _)| pid)
            .collect()
    }

    /// Lets programs use `network`, unless they have one already. Without
    /// one there are no internet sockets.
    pub fn set_network(&self, network: Network) {
        let _ = self.network.set(network);
    }

    /// The network programs may use.
    pub(crate) fn network(&self) -> Option<&Network> {
        self.network.get()
    }

    /// Hides from each process those it may not trace, as if they did not
    /// exist, unless it is in group `except`: what `/proc` mounted with
    /// `hidepid=2,gid=<except>` does.
    pub fn hide_processes(&self, except: u32) {
        let _ = self.sees_processes.set(except);
    }

    /// The group that sees every process, if others do not.
    pub(crate) fn sees_processes(&self) -> Option<u32> {
        self.sees_processes.get().copied()
    }

    /// Has `vendor` answer the calls of the vendor's libraries, unless
    /// something does already.
    pub fn set_vendor(&self, vendor: Arc<dyn Vendor>) {
        let _ = self.vendor.set(vendor);
    }

    /// What answers the calls of the vendor's libraries.
    pub(crate) fn vendor(&self) -> Option<&Arc<dyn Vendor>> {
        self.vendor.get()
    }

    /// Makes `contents` the file at the canonical guest path `path`, in
    /// place of anything the root has there, as an init process would
    /// create one (such as Android's `/dev/__properties__`).
    pub fn provide_file(&self, path: &[u8], contents: Arc<[u8]>) {
        write(&self.provided).insert(path.to_vec(), contents);
    }

    /// Makes the host file at `host` the file at the canonical guest path
    /// `path`, as [`Kernel::provide_file`] does, but live: every open opens
    /// that file read-only, so programs mapping it shared see the runtime
    /// change it, and the runtime can wake their futexes in it with
    /// [`Kernel::wake_live_file`] (as Android's property area works).
    ///
    /// # Errors
    ///
    /// The host file cannot be opened.
    pub fn provide_live_file(&self, path: &[u8], host: PathBuf) -> Result<(), Errno> {
        let identity = OpenFile::from_host_path(path, &host)?.identity();
        write(&self.live).insert(path.to_vec(), LiveFile { host, identity });
        Ok(())
    }

    /// The host file of a file provided with [`Kernel::provide_live_file`].
    pub(crate) fn live_file(&self, path: &[u8]) -> Option<PathBuf> {
        read(&self.live).get(path).map(|live| live.host.clone())
    }

    /// Wakes every waiter on a shared futex at `offset` in the live file at
    /// `path`, and returns how many woke (0 if there is no such file).
    pub fn wake_live_file(&self, path: &[u8], offset: u64) -> u64 {
        let Some(file) = read(&self.live).get(path).map(|live| live.identity) else {
            return 0;
        };
        self.wake_shared_futex(SharedFutex { file, offset })
    }

    /// Pins `object` at the host path `host`, in a bpffs: a new, empty
    /// file with permissions `mode` that names it, for `BPF_OBJ_GET` to
    /// open. Its owner and label are the host file's, as any other's.
    ///
    /// # Errors
    ///
    /// `EEXIST` if something is there, or the host's error making the
    /// file.
    pub fn pin_bpf(&self, host: &Path, object: bpf::Object, mode: u32) -> Result<(), Errno> {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(host)
            .map_err(|e| Errno::from_io(&e))?;
        // Exactly `mode`, whatever the host's umask.
        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| Errno::from_io(&e))?;
        let st = crate::fs::host_stat(host, false)?;
        lock(&self.bpf_pins).insert(crate::fs::file_id(&st), object);
        Ok(())
    }

    /// The BPF object pinned at the host file `file`, if one is.
    pub(crate) fn pinned_bpf(&self, file: FileId) -> Option<bpf::Object> {
        lock(&self.bpf_pins).get(&file).cloned()
    }

    /// Forgets the pin at the host file `file`, which is gone.
    pub(crate) fn unpin_bpf(&self, file: FileId) {
        lock(&self.bpf_pins).remove(&file);
    }

    /// A file provided with [`Kernel::provide_file`].
    pub(crate) fn provided_file(&self, path: &[u8]) -> Option<Arc<[u8]>> {
        read(&self.provided).get(path).cloned()
    }

    /// Tells `inotify` of changes from now on.
    pub(crate) fn add_inotify(&self, inotify: &Arc<Inotify>) {
        let mut all = lock(&self.inotify);
        all.retain(|i| i.upgrade().is_some());
        all.push(Arc::downgrade(inotify));
    }

    /// Whether any inotify instance watches anything: if none does, no
    /// change need be looked into.
    pub(crate) fn inotify_watching(&self) -> bool {
        lock(&self.inotify)
            .iter()
            .filter_map(Weak::upgrade)
            .any(|i| i.watching())
    }

    /// Tells every inotify instance that `mask` happened to `name` in
    /// directory `dir`, or to `dir` itself if `name` is empty.
    pub(crate) fn notify(&self, dir: FileId, mask: u32, cookie: u32, name: &[u8]) {
        let all: Vec<Arc<Inotify>> = lock(&self.inotify)
            .iter()
            .filter_map(Weak::upgrade)
            .collect();
        for inotify in all {
            inotify.notify(dir, mask, cookie, name);
        }
    }

    /// A new cookie for a move's two events.
    pub(crate) fn move_cookie(&self) -> u32 {
        let order = std::sync::atomic::Ordering::Relaxed;
        self.move_cookie.fetch_add(1, order).wrapping_add(1)
    }

    /// The control groups.
    pub fn cgroups(&self) -> &Arc<Cgroups> {
        &self.cgroups
    }

    /// The record locks, locked.
    pub(crate) fn record_locks(&self) -> MutexGuard<'_, RecordLocks> {
        lock(&self.record_locks)
    }

    /// Opens the named pipe `file` tells of, as `flags` say.
    pub(crate) fn open_fifo(
        &self,
        file: Arc<OpenFile>,
        flags: OpenFlags,
    ) -> Result<Result<PipeEnd, Opening>, Errno> {
        let mut fifos = lock(&self.fifos);
        fifos.retain(|_, fifo| fifo.is_open());
        fifos.entry(file.identity()).or_default().open(file, flags)
    }

    /// The waiters on shared futexes, locked.
    pub(crate) fn shared_futexes(&self) -> MutexGuard<'_, BTreeMap<SharedFutex, FutexQueue>> {
        lock(&self.shared_futexes)
    }

    /// Wakes every waiter on the shared futex `futex`, as a `FUTEX_WAKE`
    /// from any process would: how the runtime tells programs that a word
    /// of a file they map changed. Returns how many it woke.
    pub fn wake_shared_futex(&self, futex: SharedFutex) -> u64 {
        let mut futexes = self.shared_futexes();
        crate::syscall::wake_futex_queue(&mut *futexes, &futex, i32::MAX, u32::MAX)
    }

    /// Waits until a wake on the shared futex `futex`, by a program or the
    /// runtime, if `unchanged` says that nothing happened yet. That is asked
    /// while no wake can come, so none is missed. Only the runtime's own
    /// threads wait so.
    pub fn wait_shared_futex(&self, futex: SharedFutex, unchanged: impl FnOnce() -> bool) {
        let waiter = Arc::new(Waiter::new());
        {
            let mut futexes = self.shared_futexes();
            if !unchanged() {
                return;
            }
            let queue = futexes.entry(futex).or_default();
            queue.push_back((Arc::clone(&waiter), u32::MAX));
        }
        waiter.wait(None);
    }

    /// Makes `service` take the datagrams sent to the socket path `path`
    /// (canonical in the guest), as Android's `logd` takes log records at
    /// `/dev/socket/logdw`.
    pub fn serve_datagrams(&self, path: &[u8], service: Arc<dyn DatagramService>) {
        self.names().serve(Name::Path(path.to_vec()), service);
    }

    /// Answers `service` on `/dev/binder` as `name`, registered with
    /// servicemanager once it runs (see [`binder::host`]).
    pub fn serve_binder(&self, name: &str, service: Arc<dyn binder::host::HostService>) {
        self.binder_device(binder::DEVICES[0])
            .expect("a Binder device")
            .serve(name, service);
    }

    /// Has `ear` hear the calls with `codes` of `interface` that programs make to
    /// each other through `/dev/binder`, and gives it a way to call what it keeps.
    pub fn overhear_binder(
        &self,
        interface: &'static str,
        codes: &'static [u32],
        ear: Arc<dyn binder::host::Ear>,
    ) -> binder::host::Callbacks {
        self.binder_device(binder::DEVICES[0])
            .expect("a Binder device")
            .overhear(interface, codes, ear)
    }

    /// Makes `service` take the connections made to the socket path `path` (canonical in the guest), as Android's init takes requests to
    /// set properties at `/dev/socket/property_service`.
    pub fn serve_streams(&self, path: &[u8], service: Arc<dyn StreamService>) {
        self.names()
            .serve_stream(Name::Path(path.to_vec()), service);
    }

    /// The names Unix sockets are bound to.
    pub(crate) fn names(&self) -> MutexGuard<'_, Namespace> {
        lock(&self.names)
    }

    /// Has input device `device` at its path.
    pub fn add_input(&self, device: Arc<crate::input::Device>) {
        lock(&self.inputs).push(device);
    }

    /// Tells the programs that watch the directory at the host path `dir` that
    /// `name` was removed there and made again, as when an input device is
    /// unplugged and plugged in: they open it anew.
    pub fn tell_replaced(&self, dir: &Path, name: &str) {
        for is_there in [false, true] {
            self.tell_entry(dir, name, is_there);
        }
    }

    /// Tells the programs that watch the directory at the host path `dir` that
    /// `name` was made there, or removed if it is no longer there.
    pub fn tell_entry(&self, dir: &Path, name: &str, is_there: bool) {
        let mask = if is_there { IN_CREATE } else { IN_DELETE };
        if let Ok(st) = crate::fs::host_stat(dir, true) {
            self.notify(crate::fs::file_id(&st), mask, 0, name.as_bytes());
        }
    }

    /// Opens the input device at the canonical guest path `path`, if there is
    /// one, as a program does.
    pub fn open_input(&self, path: &[u8]) -> Option<crate::input::Handle> {
        self.input_device(path).map(|device| device.open())
    }

    /// The input device at the canonical guest path `path`, if there is one.
    pub(crate) fn input_device(&self, path: &[u8]) -> Option<Arc<crate::input::Device>> {
        let inputs = lock(&self.inputs);
        inputs.iter().find(|device| device.path() == path).cloned()
    }

    /// The Binder device at the canonical guest path `path`, if there is
    /// one there.
    pub(crate) fn binder_device(&self, path: &[u8]) -> Option<Arc<binder::Context>> {
        let path = *binder::DEVICES.iter().find(|device| **device == path)?;
        let mut devices = lock(&self.binder);
        let context = devices
            .entry(path)
            .or_insert_with(|| binder::Context::new(path));
        Some(Arc::clone(context))
    }

    /// The Binder devices opened so far.
    pub(crate) fn binder_devices(&self) -> Vec<Arc<binder::Context>> {
        lock(&self.binder).values().cloned().collect()
    }
}

/// The kernel's locks guard plain data that a panic cannot leave half
/// changed in a way later callers would misread, so a poisoned one is used
/// as it is.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {

    /// A child of `ppid`, whose end sends `SIGKILL`: that the parent got it
    /// shows in what it did.
    fn child(kernel: &Arc<Kernel>, pid: u32, ppid: u32) -> Arc<Mutex<Process>> {
        let ids = Identity { pid, ppid, ..IDS };
        let (mut process, _) = process_of(kernel, ids, Path::new("/"));
        process.set_exit_signal(Some(Signal::SIGKILL));
        kernel.add(process).unwrap()
    }

    #[test]
    fn a_parent_sees_its_childs_end_and_signal_at_once() {
        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let init = kernel.add(init).unwrap();
        let pid = IDS.pid + 1;
        let _child = child(&kernel, pid, IDS.pid);
        let told = kernel.tell_parent(pid, |kernel| {
            assert!(init.try_lock().is_err(), "it cannot look before");
            let notice = kernel.record_exit(pid, ExitStatus::Exited(3));
            assert!(init.try_lock().is_err(), "nor between");
            // It is told as it is held, and not looked for again.
            lock(&kernel.processes).remove(&IDS.pid);
            notice
        });
        let told = told.expect("a parent");
        assert_eq!(told.pid, IDS.pid);
        assert_eq!(told.outcome, SignalOutcome::Killed(Signal::SIGKILL));
        assert!(init.try_lock().is_ok(), "and then it can");
        // What nobody is to be told of tells nobody.
        assert!(kernel.tell_parent(pid, |_| None).is_none());
        assert!(kernel.tell_parent(999, |_| None).is_none());
    }

    #[test]
    fn a_child_whose_parent_just_ended_tells_its_new_one() {
        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let init = kernel.add(init).unwrap();
        let (mid, pid) = (IDS.pid + 1, IDS.pid + 2);
        let parent = child(&kernel, mid, IDS.pid);
        let _child = child(&kernel, pid, mid);
        let told = kernel.tell_parent(pid, |kernel| {
            assert!(parent.try_lock().is_err() && init.try_lock().is_ok());
            let _ = kernel.record_exit(mid, ExitStatus::Exited(0));
            kernel.record_exit(pid, ExitStatus::Exited(3))
        });
        let told = told.expect("a parent");
        assert_eq!(told.pid, IDS.pid);
        assert_eq!(told.outcome, SignalOutcome::Killed(Signal::SIGKILL));
        assert!(parent.try_lock().is_ok() && init.try_lock().is_ok());
        // Nor is the old one told if the new one is gone as well.
        let mid = IDS.pid + 3;
        let _parent = child(&kernel, mid, IDS.pid);
        let _child = child(&kernel, mid + 1, mid);
        let told = kernel.tell_parent(mid + 1, |kernel| {
            let _ = kernel.record_exit(mid, ExitStatus::Exited(0));
            lock(&kernel.processes).remove(&IDS.pid);
            kernel.record_exit(mid + 1, ExitStatus::Exited(3))
        });
        assert!(told.is_none());
    }

    #[test]
    fn who_watches_a_directory_is_told_of_what_is_replaced() {
        let kernel = Kernel::new();
        let inotify = Inotify::new();
        kernel.add_inotify(&inotify);
        let dir = crate::fs::testing::TempDir::new();
        let st = crate::fs::host_stat(dir.path(), true).unwrap();
        let wd = inotify.add_watch(crate::fs::file_id(&st), 0x300).unwrap();
        kernel.tell_replaced(&dir.path().join("none"), "event1");
        assert_eq!(inotify.available(), 0);
        kernel.tell_replaced(dir.path(), "event1");
        let mut buf = [0; 128];
        assert_eq!(inotify.read(&mut buf), Ok(64));
        for (event, mask) in buf.chunks(32).zip([0x200_u32, 0x100]) {
            assert_eq!(event[..4], wd.to_le_bytes());
            assert_eq!(event[4..8], mask.to_le_bytes());
            assert_eq!(&event[16..23], b"event1\0");
        }
    }

    #[test]
    fn inotify_instances_are_told_while_they_live() {
        let kernel = Kernel::new();
        let (first, second) = (Inotify::new(), Inotify::new());
        kernel.add_inotify(&first);
        assert!(!kernel.inotify_watching(), "nothing watched");
        first.add_watch((1, 2), 0x100).unwrap();
        assert!(kernel.inotify_watching());
        drop(Inotify::new());
        let gone = Inotify::new();
        kernel.add_inotify(&gone);
        drop(gone);
        kernel.add_inotify(&second);
        assert_eq!(lock(&kernel.inotify).len(), 2, "the gone one forgotten");
        kernel.notify((1, 2), 0x100, 0, b"x");
        assert_eq!(first.available(), 32, "the first still told");
        assert_ne!(
            kernel.move_cookie(),
            kernel.move_cookie(),
            "each move its own"
        );
    }
    use std::path::Path;

    use super::*;
    use crate::errno::Errno;
    use crate::fs::AF_UNIX;
    use crate::process::Identity;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret, run_blocking};

    const OTHER: Identity = Identity {
        pid: IDS.pid + 1,
        ..IDS
    };

    fn two_processes(kernel: &Arc<Kernel>) -> ((Process, u64), (Process, u64)) {
        (
            process_of(kernel, IDS, Path::new("/")),
            process_of(kernel, OTHER, Path::new("/")),
        )
    }

    fn returned(result: Result<SyscallResult, crate::syscall::SyscallError>) -> u64 {
        match result {
            Ok(SyscallResult::Return(value)) => value,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn who_hears_binder_calls_can_call_on_dev_binder() {
        #[derive(Debug)]
        struct Deaf;
        impl binder::host::Ear for Deaf {
            fn hear(
                &self,
                _: u32,
                _: &[u8],
                _: &binder::host::Objects,
                _: binder::Sender,
            ) -> binder::host::Heard {
                binder::host::Heard::default()
            }
        }
        let kernel = Kernel::new();
        let callbacks = kernel.overhear_binder("test.IHeard", &[1], Arc::new(Deaf));
        let device = kernel.binder_device(binder::DEVICES[0]).unwrap();
        assert!(!callbacks.is_there(5));
        let _open = binder::Binder::open(&device, 5);
        assert!(callbacks.is_there(5));
    }

    #[test]
    fn binder_services_are_served_on_dev_binder() {
        #[derive(Debug)]
        struct Nothing;
        impl binder::host::HostService for Nothing {
            fn descriptor(&self) -> &str {
                "test.INothing"
            }
            fn call(
                &self,
                _: u32,
                _: &[u8],
                _: binder::Sender,
            ) -> Result<binder::parcel::Parcel, i32> {
                Ok(binder::parcel::Parcel::new())
            }
        }
        let kernel = Kernel::new();
        kernel.serve_binder("nothing", Arc::new(Nothing));
        let device = kernel.binder_device(b"/dev/binder").unwrap();
        assert_eq!(device.served(), ["nothing"]);
    }

    #[test]
    fn processes_share_a_pipe() {
        let kernel = Kernel::new();
        let ((mut reader, at), (mut writer, buf)) = two_processes(&kernel);
        assert_eq!(reader.syscall(nr::PIPE2, [at, 0, 0, 0, 0, 0]), ret(0));
        let mut fds = [0u8; 8];
        reader.mm.read_user(at, &mut fds).unwrap();
        let read_end = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
        let write_end = usize::try_from(u32::from_le_bytes(fds[4..].try_into().unwrap())).unwrap();

        // The write end moves to the other process, as a child inherits it.
        let file = Arc::clone(reader.fds.get(write_end).unwrap());
        assert_eq!(
            reader.syscall(nr::CLOSE, [write_end as u64, 0, 0, 0, 0, 0]),
            ret(0)
        );
        let fd = writer.fds.insert(file, false).unwrap() as u64;
        writer.mm.write_user(buf, b"across").unwrap();
        assert_eq!(writer.syscall(nr::WRITE, [fd, buf, 6, 0, 0, 0]), ret(6));
        assert_eq!(writer.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));

        assert_eq!(
            run_blocking(&mut reader, nr::READ, [read_end, at, 16, 0, 0, 0]),
            ret(6)
        );
        let mut data = [0u8; 6];
        reader.mm.read_user(at, &mut data).unwrap();
        assert_eq!(&data, b"across");
        // With the only write end closed in the other process: end of file.
        assert_eq!(
            run_blocking(&mut reader, nr::READ, [read_end, at, 16, 0, 0, 0]),
            ret(0)
        );
    }

    /// Binds a stream socket of `p` to the abstract name `name` and listens.
    fn listen_at(p: &mut Process, at: u64, name: &[u8]) {
        let fd = returned(p.syscall(nr::SOCKET, [1, 1, 0, 0, 0, 0]));
        let len = sockaddr(p, at, name);
        assert_eq!(p.syscall(nr::BIND, [fd, at, len, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::LISTEN, [fd, 1, 0, 0, 0, 0]), ret(0));
    }

    /// Connects a new stream socket of `p` to the abstract name `name`.
    fn connect_to(
        p: &mut Process,
        at: u64,
        name: &[u8],
    ) -> Result<SyscallResult, crate::syscall::SyscallError> {
        let fd = returned(p.syscall(nr::SOCKET, [1, 1, 0, 0, 0, 0]));
        let len = sockaddr(p, at, name);
        run_blocking(p, nr::CONNECT, [fd, at, len, 0, 0, 0])
    }

    fn sockaddr(p: &mut Process, at: u64, sun_path: &[u8]) -> u64 {
        let mut raw = AF_UNIX.to_le_bytes().to_vec();
        raw.extend_from_slice(sun_path);
        p.mm.write_user(at, &raw).unwrap();
        raw.len() as u64
    }

    #[test]
    fn socket_names_belong_to_the_kernel() {
        let kernel = Kernel::new();
        let ((mut server, at), (mut client, buf)) = two_processes(&kernel);
        listen_at(&mut server, at, b"\0budwood-kernel-test");
        assert_eq!(
            connect_to(&mut client, buf, b"\0budwood-kernel-test"),
            ret(0)
        );

        // A process of another kernel does not see the name.
        let (mut stranger, scratch) = process_of(&Kernel::new(), OTHER, Path::new("/"));
        assert_eq!(
            connect_to(&mut stranger, scratch, b"\0budwood-kernel-test"),
            err(Errno::ECONNREFUSED)
        );
    }

    #[test]
    fn the_process_table() {
        let kernel = Kernel::new();
        let ((first, _), (second, _)) = two_processes(&kernel);
        let first = kernel.add(first).unwrap();
        let second = kernel.add(second).unwrap();
        assert!(Arc::ptr_eq(&kernel.process(IDS.pid).unwrap(), &first));
        assert!(Arc::ptr_eq(&kernel.process(OTHER.pid).unwrap(), &second));
        assert!(kernel.process(OTHER.pid + 1).is_none());

        // A live process's ID is taken.
        let (again, _) = process_of(&kernel, IDS, Path::new("/"));
        assert_eq!(kernel.add(again).unwrap_err(), PidInUse(IDS.pid));

        // The table does not keep a process alive; once it has gone, its ID
        // is free again.
        // `add` itself finds the entry gone, before any lookup prunes it.
        drop(first);
        let (again, _) = process_of(&kernel, IDS, Path::new("/"));
        let again = kernel.add(again).unwrap();
        assert!(Arc::ptr_eq(&kernel.process(IDS.pid).unwrap(), &again));
        // A process found while gone is pruned, and one that is not stays.
        assert!(kernel.process(OTHER.pid).is_some());
        drop(second);
        assert!(kernel.process(OTHER.pid).is_none());
        assert_eq!(lock(&kernel.processes).len(), 1, "the gone entry is pruned");
    }

    #[test]
    #[should_panic(expected = "another kernel")]
    fn a_process_joins_only_its_own_kernel() {
        let (process, _) = process_of(&Kernel::new(), IDS, Path::new("/"));
        let _ = Kernel::new().add(process);
    }

    #[test]
    fn every_process_sees_what_the_runtime_provides() {
        let kernel = Kernel::new();
        kernel.provide_file(b"/etc/provided", Arc::from(&b"shared"[..]));
        let ((first, _), (second, _)) = two_processes(&kernel);
        for p in [&first, &second] {
            assert_eq!(
                p.kernel().provided_file(b"/etc/provided").as_deref(),
                Some(&b"shared"[..])
            );
            assert!(p.kernel().provided_file(b"/etc/other").is_none());
        }
    }

    #[test]
    fn exit_status_encoding_and_reparenting_to_init() {
        assert_eq!(WaitStatus::Exited(42).wait_status(), 42 << 8);
        assert_eq!(
            WaitStatus::Exited(42).siginfo_code_and_status(),
            (CLD_EXITED, 42)
        );
        assert_eq!(
            WaitStatus::Signaled(Signal::SIGKILL).wait_status(),
            i32::from(Signal::SIGKILL.number())
        );
        assert_eq!(
            WaitStatus::Signaled(Signal::SIGKILL).siginfo_code_and_status(),
            (CLD_KILLED, 9)
        );
        assert_eq!(
            WaitStatus::Stopped(Signal::SIGSTOP).wait_status(),
            (19 << 8) | 0x7f
        );
        assert_eq!(
            WaitStatus::Stopped(Signal::SIGTSTP).siginfo_code_and_status(),
            (CLD_STOPPED, 20)
        );
        assert_eq!(WaitStatus::Continued.wait_status(), 0xffff);
        assert_eq!(WaitStatus::Traced(3).wait_status(), 0x3057f);
        assert_eq!(WaitStatus::Traced(3).siginfo_code_and_status(), (4, 0x305));
        assert_eq!(
            WaitStatus::Continued.siginfo_code_and_status(),
            (CLD_CONTINUED, 18)
        );

        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let init_arc = kernel.add(init).unwrap();
        assert_eq!(kernel.init_pid(), Some(IDS.pid));

        let mid_ids = Identity {
            pid: IDS.pid + 1,
            ppid: IDS.pid,
            ..IDS
        };
        let (mid, _) = process_of(&kernel, mid_ids, Path::new("/"));
        let mid_arc = kernel.add(mid).unwrap();

        let grand_ids = Identity {
            pid: IDS.pid + 2,
            ppid: mid_ids.pid,
            ..IDS
        };
        let (grand, _) = process_of(&kernel, grand_ids, Path::new("/"));
        let grand_arc = kernel.add(grand).unwrap();

        // Grandchild exits first (zombie under mid), then mid exits -> grandchild
        // reparents to init and wakes init's waiter.
        let init_waiter = Arc::new(Waiter::new());
        kernel.add_wait_waiter(IDS.pid, Arc::clone(&init_waiter));
        let notice = kernel
            .record_exit(grand_ids.pid, ExitStatus::Exited(7))
            .expect("mid receives SIGCHLD");
        assert_eq!(notice.parent_pid, mid_ids.pid);
        assert_eq!(notice.signal, Signal::SIGCHLD);
        drop(grand_arc);

        let mid_notice = kernel
            .record_exit(mid_ids.pid, ExitStatus::Exited(0))
            .expect("init receives SIGCHLD");
        assert_eq!(mid_notice.parent_pid, IDS.pid);
        drop(mid_arc);
        assert_eq!(
            init_waiter.wait(Some(std::time::Instant::now())),
            crate::wait::WaitEnd::Woken
        );
        kernel.remove_wait_waiter(IDS.pid, &init_waiter);

        // Init can now reap both mid and the reparented grandchild.
        let reaped_mid = kernel
            .reap_child(
                IDS.pid,
                WaitTarget::Pid(mid_ids.pid),
                WaitEvents::EXITED,
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(reaped_mid.status, WaitStatus::Exited(0));
        let reaped_grand = kernel
            .reap_child(
                IDS.pid,
                WaitTarget::Pid(grand_ids.pid),
                WaitEvents::EXITED,
                true,
            )
            .unwrap()
            .unwrap();
        assert_eq!(reaped_grand.status, WaitStatus::Exited(7));
        assert_eq!(
            kernel.reap_child(IDS.pid, WaitTarget::Any, WaitEvents::EXITED, true),
            Err(Errno::ECHILD)
        );
        drop(init_arc);
    }

    #[test]
    fn a_process_that_ends_is_a_zombie_as_soon_as_it_is_not_listed() {
        let kernel = Kernel::new();
        let (process, _) = process_of(&kernel, IDS, Path::new("/"));
        let _process = kernel.add(process).unwrap();
        // As `record_exit` does first, before it records why.
        lock(&kernel.processes).remove(&IDS.pid);
        assert!(kernel.process(IDS.pid).is_none());
        assert_eq!(kernel.zombie(IDS.pid).map(|z| z.pgid), Some(IDS.pid));
        assert_eq!(kernel.zombie(IDS.pid + 1), None);
    }

    #[test]
    fn id_release_drop_unexited_and_auto_reap_existing_zombies() {
        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let _init_arc = kernel.add(init).unwrap();

        // Dropping an unexited process removes its tree node and releases its PID.
        let temp_pid = kernel.alloc_id();
        let temp_ids = Identity {
            pid: temp_pid,
            ppid: IDS.pid,
            ..IDS
        };
        let (temp, _) = process_of(&kernel, temp_ids, Path::new("/"));
        let temp_arc = kernel.add(temp).unwrap();
        assert_eq!(kernel.pgid(temp_pid), Some(temp_pid));
        drop(temp_arc);
        assert_eq!(kernel.pgid(temp_pid), None);
        kernel.set_next_id_for_test(temp_pid);
        assert_eq!(kernel.alloc_id(), temp_pid, "dropped live PID was released");
        kernel.release_id(temp_pid);

        // Two children of init (c1 exits as zombie, c2 stays alive) + one child of c2 (z2 exits).
        let c1_ids = Identity {
            pid: kernel.alloc_id(),
            ppid: IDS.pid,
            ..IDS
        };
        let c2_ids = Identity {
            pid: kernel.alloc_id(),
            ppid: IDS.pid,
            ..IDS
        };
        let z2_ids = Identity {
            pid: kernel.alloc_id(),
            ppid: c2_ids.pid,
            ..IDS
        };
        let c1 = kernel
            .add(process_of(&kernel, c1_ids, Path::new("/")).0)
            .unwrap();
        let _c2 = kernel
            .add(process_of(&kernel, c2_ids, Path::new("/")).0)
            .unwrap();
        let z2 = kernel
            .add(process_of(&kernel, z2_ids, Path::new("/")).0)
            .unwrap();

        let _ = kernel.record_exit(c1_ids.pid, ExitStatus::Exited(1));
        let _ = kernel.record_exit(z2_ids.pid, ExitStatus::Exited(2));
        // Dropping the exited Process handles must keep zombies until reaped.
        drop(c1);
        drop(z2);
        kernel.set_next_id_for_test(c1_ids.pid);
        assert_ne!(kernel.alloc_id(), c1_ids.pid, "zombie PID stays reserved");

        // Register two waiters on init, remove w1, then enable auto_reap on init:
        // c1 is reaped and released, w2 wakes, w1 stays unwoken, c2 stays alive,
        // and z2 (c2's zombie) is untouched.
        let w1 = Arc::new(Waiter::new());
        let w2 = Arc::new(Waiter::new());
        kernel.add_wait_waiter(IDS.pid, Arc::clone(&w1));
        kernel.add_wait_waiter(IDS.pid, Arc::clone(&w2));
        kernel.remove_wait_waiter(IDS.pid, &w1);
        kernel.set_sigchld_flags(IDS.pid, true, false);
        assert_eq!(w1.ended(), None, "removed waiter not woken");
        assert_eq!(w2.ended(), Some(crate::wait::WaitEnd::Woken));
        kernel.set_next_id_for_test(c1_ids.pid);
        assert_eq!(
            kernel.alloc_id(),
            c1_ids.pid,
            "auto-reaped zombie PID freed"
        );
        assert!(kernel.pgid(c2_ids.pid).is_some(), "live child untouched");
        assert!(
            kernel
                .reap_child(
                    c2_ids.pid,
                    WaitTarget::Pid(z2_ids.pid),
                    WaitEvents::EXITED,
                    true
                )
                .unwrap()
                .is_some(),
            "other parent's zombie untouched"
        );
    }

    #[test]
    fn a_first_process_can_start_as_a_shells_job() {
        let kernel = Kernel::new();
        let (mut job, _) = process_of(&kernel, IDS, Path::new("/"));
        // As if started from a shell, pid 50, which isn't in the kernel.
        job.set_session(IDS.pid, 50);
        assert_eq!((job.pgid(), job.sid()), (IDS.pid, 50), "before adding");
        let job = kernel.add(job).unwrap();
        assert_eq!(
            (kernel.pgid(IDS.pid), kernel.sid(IDS.pid)),
            (Some(IDS.pid), Some(50))
        );
        // Not a session leader, so it may take its own group again, as
        // Zygote does; but leading a group, it can't start a session.
        assert_eq!(kernel.setpgid(IDS.pid, IDS.pid, IDS.pid), Ok(()));
        assert_eq!(kernel.setsid(IDS.pid), Err(Errno::EPERM));
        assert_eq!(lock(&job).sid(), 50);
    }

    #[test]
    fn a_childs_exit_shows_its_real_uid_as_it_last_was() {
        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let _init = kernel.add(init).unwrap();
        let ids = Identity {
            pid: IDS.pid + 1,
            ppid: IDS.pid,
            ..IDS
        };
        let (child, _) = process_of(&kernel, ids, Path::new("/"));
        let child = kernel.add(child).unwrap();
        kernel.set_credentials(ids.pid, &Credentials::new(10057, 10057));
        let notice = kernel.record_exit(ids.pid, ExitStatus::Exited(0)).unwrap();
        let expected = SigInfo::child(Signal::SIGCHLD, ids.pid, 10057, 1, 0);
        assert_eq!(notice.info.bytes(), expected.bytes());
        drop(child);
    }

    #[test]
    fn setpgid_rules_and_errors() {
        let kernel = Kernel::new();
        let (init, _) = process_of(&kernel, IDS, Path::new("/"));
        let _init = kernel.add(init).unwrap();

        let spawn_in_parent_session = |ppid: u32, pgid: u32, sid: u32| {
            let pid = kernel.alloc_id();
            let (p, _) = process_of(&kernel, Identity { pid, ppid, ..IDS }, Path::new("/"));
            let arc = kernel.add(p).unwrap();
            {
                let mut tree = lock(&kernel.tree);
                let node = tree.nodes.get_mut(&pid).unwrap();
                node.pgid = pgid;
                node.sid = sid;
            }
            (pid, arc)
        };

        let (c1, _c1_arc) = spawn_in_parent_session(IDS.pid, IDS.pid, IDS.pid);
        let (c2, _c2_arc) = spawn_in_parent_session(IDS.pid, IDS.pid, IDS.pid);
        let (other_sess, _os_arc) = spawn_in_parent_session(IDS.pid, IDS.pid, IDS.pid);
        assert_eq!(kernel.setsid(other_sess), Ok(other_sess));
        let (in_other_sess, _ios_arc) = spawn_in_parent_session(IDS.pid, other_sess, other_sess);

        // Session leader cannot change its own pgid.
        assert_eq!(kernel.setpgid(IDS.pid, IDS.pid, IDS.pid), Err(Errno::EPERM));
        // Parent cannot change pgid of a child in another session (session leader or not).
        assert_eq!(
            kernel.setpgid(IDS.pid, other_sess, other_sess),
            Err(Errno::EPERM)
        );
        assert_eq!(
            kernel.setpgid(IDS.pid, in_other_sess, in_other_sess),
            Err(Errno::EPERM)
        );
        // Unrelated caller cannot change c1's pgid.
        assert_eq!(kernel.setpgid(c2, c1, c1), Err(Errno::ESRCH));
        // Joining a pgid in a different session or nonexistent pgid fails EPERM.
        assert_eq!(kernel.setpgid(c1, c1, other_sess), Err(Errno::EPERM));
        assert_eq!(kernel.setpgid(c1, c1, 999_999), Err(Errno::EPERM));
        // Parent moves c1 to its own pgid, then c2 joins c1's live pgid.
        assert_eq!(kernel.setpgid(IDS.pid, c1, c1), Ok(()));
        assert_eq!(kernel.setpgid(IDS.pid, c2, c1), Ok(()));
        // After c1 exits, c2 cannot join a dead-only pgid (create c3 to test dead group).
        let (c3, c3_arc) = spawn_in_parent_session(IDS.pid, IDS.pid, IDS.pid);
        assert_eq!(kernel.setpgid(IDS.pid, c3, c3), Ok(()));
        let _ = kernel.record_exit(c3, ExitStatus::Exited(0));
        drop(c3_arc);
        assert_eq!(kernel.setpgid(c2, c2, c3), Err(Errno::EPERM));

        // After mark_exec, parent gets EACCES on child, but child can still change itself.
        kernel.mark_exec(c2);
        assert_eq!(kernel.setpgid(IDS.pid, c2, c2), Err(Errno::EACCES));
        assert_eq!(kernel.setpgid(c2, c2, c2), Ok(()));
    }
}
