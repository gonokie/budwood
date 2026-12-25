//! Threads: `clone` for new threads, `exit`, `set_tid_address`, and the
//! calls that sleep.
//!
//! The runtime does what only it can: a new thread needs a vCPU and a host
//! thread, so `clone` records the thread and returns [`SyscallResult::Spawn`]
//! for the runtime to start it; a call that sleeps returns
//! [`SyscallResult::Block`] for the runtime to wait on with the process
//! unlocked.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::io::Io;
use super::poll::Poll;
use super::process::NewProcess;
use super::{SysError, SyscallResult};
use crate::errno::Errno;
use crate::kernel::SharedFutex;
use crate::layout::to_usize;
use crate::process::{Process, Tid};
use crate::signal::Signal;
use crate::wait::{WaitEnd, Waiter};

const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_SYSVSEM: u64 = 0x4_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
/// The namespaces besides the mount and user ones: time, cgroup, UTS,
/// IPC, PID and network.
const OTHER_NAMESPACES: u64 =
    0x80 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x2000_0000 | 0x4000_0000;
/// What only a process's lone thread may unshare.
const LONE_THREAD_ONLY: u64 = CLONE_THREAD | CLONE_SIGHAND | CLONE_VM;
/// The namespaces that take privilege to make.
const PRIVILEGED_NAMESPACES: u64 = CLONE_NEWNS | OTHER_NAMESPACES;
/// The namespaces budwood does not make.
const UNMADE_NAMESPACES: u64 = CLONE_NEWUSER | OTHER_NAMESPACES;
/// What `unshare` takes. The sharing flags ask to stop sharing: with
/// another thread, unless the process has only one.
const UNSHARE_FLAGS: u64 =
    THREAD_FLAGS | CLONE_SYSVSEM | CLONE_NEWNS | CLONE_NEWUSER | OTHER_NAMESPACES;
/// The low byte: the signal a child process sends its parent on exit,
/// which threads ignore.
const CSIGNAL: u64 = 0xff;

/// What makes a thread rather than a process.
const LEAST_THREAD_FLAGS: u64 = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
/// What it shares besides, or gets copies of: its descriptors, working
/// directory and umask. Android's crash handler makes a thread with its own.
const FILE_FLAGS: u64 = CLONE_FS | CLONE_FILES;
const THREAD_FLAGS: u64 = LEAST_THREAD_FLAGS | FILE_FLAGS;
/// Flags a new thread may also carry. `CLONE_SYSVSEM` needs nothing while
/// System V semaphores do not exist, and `CLONE_DETACHED` is ignored, as on
/// Linux.
const THREAD_EXTRAS: u64 = CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_CHILD_SETTID
    | CLONE_DETACHED;
/// Extra flags supported when creating a new process (fork).
const FORK_EXTRAS: u64 =
    CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID | CLONE_DETACHED;

/// A thread `clone` created, for the runtime to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewThread {
    /// Its ID.
    pub tid: Tid,
    /// Its stack pointer, or `None` to start on the creator's.
    pub stack: Option<u64>,
    /// Its `TPIDR_EL0`, or `None` to copy the creator's.
    pub tls: Option<u64>,
}

/// A sleep for the runtime to wait out with the process unlocked, then hand
/// back to [`Process::finish_block`].
#[derive(Debug, Clone)]
pub struct Block {
    waiter: Arc<Waiter>,
    deadline: Option<Instant>,
    on: BlockOn,
}

/// A futex wait: for a wake at `addr`, while the word there holds `val`,
/// by a wake whose bitset shares a bit with `bitset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FutexWait {
    pub(crate) addr: u64,
    /// The futex, if it is in a shared mapping and not private: then its
    /// waiters queue in the kernel, for any process to wake.
    pub(crate) shared: Option<SharedFutex>,
    pub(crate) val: u32,
    pub(crate) bitset: u32,
    /// Whether the call has a time limit, which a restart keeps.
    pub(crate) timed: bool,
}

/// How `restart_syscall` goes on with a call a signal cut short, which
/// returned `ERESTART_RESTARTBLOCK` (Linux's `restart_block`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RestartBlock {
    /// A relative sleep, until `until` (`None`: too far away to have an
    /// instant), storing the time left at `rem` if cut short again.
    Sleep { until: Option<Instant>, rem: u64 },
    /// A futex wait with a time limit, until `until`.
    Futex {
        wait: FutexWait,
        until: Option<Instant>,
    },
}

/// What a blocked call waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockOn {
    /// A futex wake.
    Futex(FutexWait),
    /// One of these signals, for `rt_sigtimedwait`, which stores its
    /// `siginfo_t` at `info`.
    Signals { set: u64, info: u64 },
    /// Nothing: a sleep, which reports the time left at `rem` (unless null)
    /// if cut short. `remaining` is what was left when it started.
    Sleep {
        rem: u64,
        remaining: Duration,
        absolute: bool,
    },
    /// A pipe, eventfd or timerfd to become ready for this read or write.
    Io(Io),
    /// A `ppoll` or epoll wait.
    Poll(Poll),
    /// A call that finishes in its own way (see [`Block::for_retry`]).
    Retry(Retry),
}

/// How a call that slept finishes: given how the sleep ended, it tries
/// again (and may sleep again) or returns.
pub(super) type Resume =
    Box<dyn FnOnce(&mut Process, WaitEnd) -> Result<SyscallResult, SysError> + Send>;

/// A [`Resume`], run once however many copies of the block there are.
#[derive(Clone)]
pub(super) struct Retry(Arc<Mutex<Option<Resume>>>);

impl fmt::Debug for Retry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Retry")
    }
}

impl PartialEq for Retry {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Retry {}

impl Block {
    /// An `rt_sigtimedwait` for one of `set`.
    pub(super) fn for_signals(
        waiter: Arc<Waiter>,
        deadline: Option<Instant>,
        set: u64,
        info: u64,
    ) -> Self {
        Self {
            waiter,
            deadline,
            on: BlockOn::Signals { set, info },
        }
    }

    /// A sleep (see [`BlockOn::Sleep`]).
    pub(super) fn for_sleep(
        waiter: Arc<Waiter>,
        deadline: Option<Instant>,
        rem: u64,
        remaining: Duration,
        absolute: bool,
    ) -> Self {
        Self {
            waiter,
            deadline,
            on: BlockOn::Sleep {
                rem,
                remaining,
                absolute,
            },
        }
    }

    /// A read or write waiting for its pipe or eventfd.
    /// It sleeps no later than `deadline`, when a timerfd expires.
    pub(super) fn for_io(waiter: Arc<Waiter>, deadline: Option<Instant>, io: Io) -> Self {
        Self {
            waiter,
            deadline,
            on: BlockOn::Io(io),
        }
    }

    /// A `ppoll` or epoll wait, which looks again at `deadline`.
    pub(super) fn for_poll(waiter: Arc<Waiter>, deadline: Option<Instant>, poll: Poll) -> Self {
        Self {
            waiter,
            deadline,
            on: BlockOn::Poll(poll),
        }
    }

    /// A call that sleeps until `deadline` at the latest and then finishes
    /// with `resume`.
    pub(super) fn for_retry(
        waiter: Arc<Waiter>,
        deadline: Option<Instant>,
        resume: Resume,
    ) -> Self {
        Self {
            waiter,
            deadline,
            on: BlockOn::Retry(Retry(Arc::new(Mutex::new(Some(resume))))),
        }
    }

    /// This block of a call that finishes in its own way, with `next` given
    /// its result once it has one, which may be another block.
    pub(super) fn then(
        self,
        next: impl FnOnce(
            &mut Process,
            Result<SyscallResult, SysError>,
        ) -> Result<SyscallResult, SysError>
        + Send
        + 'static,
    ) -> Self {
        let resume = match &self.on {
            BlockOn::Retry(Retry(resume)) => {
                let mut resume = resume.lock().unwrap_or_else(PoisonError::into_inner);
                resume.take()
            }
            _ => None,
        };
        let resume = resume.expect("a call that finishes in its own way, not finished");
        let both = move |p: &mut Process, end| {
            let result = resume(p, end);
            next(p, result)
        };
        Self::for_retry(self.waiter, self.deadline, Box::new(both))
    }

    /// What to sleep on.
    pub fn waiter(&self) -> &Waiter {
        &self.waiter
    }

    /// A shared handle to the underlying [`Waiter`].
    pub fn waiter_arc(&self) -> Arc<Waiter> {
        Arc::clone(&self.waiter)
    }

    /// When to stop sleeping, if ever.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
}

impl PartialEq for Block {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.waiter, &other.waiter)
            && self.deadline == other.deadline
            && self.on == other.on
    }
}

impl Eq for Block {}

impl Process {
    /// `clone(flags, stack, parent_tid, tls, child_tid)`, in arm64's
    /// argument order.
    pub(super) fn sys_clone(
        &mut self,
        flags: u64,
        stack: u64,
        parent_tid: u64,
        tls: u64,
        child_tid: u64,
    ) -> Result<SyscallResult, SysError> {
        // Linux's consistency checks, in its order.
        if flags & (CLONE_NEWNS | CLONE_FS) == CLONE_NEWNS | CLONE_FS
            || flags & (CLONE_NEWUSER | CLONE_FS) == CLONE_NEWUSER | CLONE_FS
            || flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0
            || flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0
            || flags & (CLONE_PIDFD | CLONE_THREAD) == CLONE_PIDFD | CLONE_THREAD
        {
            return Err(Errno::EINVAL.into());
        }
        const BORROWS: u64 = CLONE_VM + CLONE_VFORK;
        if flags & CLONE_VM == 0 || flags & (BORROWS + CLONE_THREAD) == BORROWS {
            return self.sys_fork(flags & !CLONE_VM, stack, parent_tid, tls, child_tid);
        }
        let own_files = flags & FILE_FLAGS == 0;
        if flags & LEAST_THREAD_FLAGS != LEAST_THREAD_FLAGS
            || !own_files && flags & FILE_FLAGS != FILE_FLAGS
        {
            return Err(SysError::Unsupported(format!(
                "clone with flags {flags:#x}: only fork (without CLONE_VM), vfork and threads \
                 (CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, with both or neither of CLONE_FS and \
                 CLONE_FILES) are supported"
            )));
        }
        let unknown = flags & !(THREAD_FLAGS | THREAD_EXTRAS | CSIGNAL);
        if unknown != 0 {
            return Err(SysError::Unsupported(format!(
                "clone flags {unknown:#x} for a thread"
            )));
        }
        let clear_child_tid = if flags & CLONE_CHILD_CLEARTID != 0 {
            child_tid
        } else {
            0
        };
        let tid = self.add_thread(clear_child_tid);
        if own_files {
            self.copy_files(tid);
        }
        self.thread_by_tid_mut(tid).tracee = self.follow(tid, false, 0);
        // Linux ignores failures to store the ID, as here: the thread
        // exists either way.
        let id = tid.to_le_bytes();
        if flags & CLONE_PARENT_SETTID != 0 {
            let _ = self.mm.write_user(parent_tid, &id);
        }
        if flags & CLONE_CHILD_SETTID != 0 {
            let _ = self.mm.write_user(child_tid, &id);
        }
        Ok(SyscallResult::Spawn(NewThread {
            tid,
            stack: (stack != 0).then_some(stack),
            tls: (flags & CLONE_SETTLS != 0).then_some(tls),
        }))
    }

    /// Creates a new process (`clone` without `CLONE_VM`, or `vfork`).
    fn sys_fork(
        &mut self,
        flags: u64,
        stack: u64,
        parent_tid: u64,
        tls: u64,
        child_tid: u64,
    ) -> Result<SyscallResult, SysError> {
        let mut unknown = flags & !(FORK_EXTRAS + CLONE_VFORK + CSIGNAL);
        // Bionic's crash handler makes a child so, which only ends. It gets a
        // copy of the descriptors, which differs once either changes its own.
        if flags == CLONE_FILES {
            unknown = 0;
        }
        if unknown != 0 {
            return Err(SysError::Unsupported(format!(
                "clone flags {unknown:#x} for a process"
            )));
        }
        let sig_num = flags & CSIGNAL;
        let exit_signal = if sig_num == 0 {
            None
        } else {
            Some(Signal::from_number(sig_num).ok_or(Errno::EINVAL)?)
        };
        let clear_child_tid = if flags & CLONE_CHILD_CLEARTID != 0 {
            child_tid
        } else {
            0
        };
        let mut child = self.fork_process(exit_signal, clear_child_tid)?;
        if flags & CLONE_VFORK != 0 {
            child.borrow_memory();
        }
        let pid = child.ids().pid;
        let tracee = self.follow(pid, flags & CLONE_VFORK != 0, sig_num);
        child.thread_mut().tracee = tracee;
        let id = pid.to_le_bytes();
        if flags & CLONE_PARENT_SETTID != 0 {
            let _ = self.mm.write_user(parent_tid, &id);
        }
        if flags & CLONE_CHILD_SETTID != 0 {
            let _ = child.mm.write_user(child_tid, &id);
        }
        self.forked_child = Some(Box::new(child));
        Ok(SyscallResult::Fork(NewProcess {
            pid,
            stack: (stack != 0).then_some(stack),
            tls: (flags & CLONE_SETTLS != 0).then_some(tls),
        }))
    }

    /// `exit`: ends the calling thread. The process ends with its last
    /// thread, with the main thread's status, as a parent's `wait` reports.
    pub(super) fn sys_exit(&mut self, status: u64) -> SyscallResult {
        let status = status.to_le_bytes()[0];
        if self.current_tid() == self.ids().pid {
            self.leader_status = Some(status);
        }
        let clear = self.thread().clear_child_tid;
        // The last thread stays until the process goes, as other processes
        // may still look at it.
        if self.thread_count() == 1 {
            return SyscallResult::Exit(self.leader_status.unwrap_or(status));
        }
        let tid = self.current_tid();
        self.remove_current_thread();
        self.pi_owner_died(tid);
        // What `pthread_join` waits for. Linux does it only while other
        // threads share the address space, and ignores a bad address.
        if clear != 0 && self.mm.write_user(clear, &0u32.to_le_bytes()).is_ok() {
            self.futex_wake(clear, 1, u32::MAX);
        }
        SyscallResult::ThreadExit
    }

    /// `unshare(flags)`, in Linux's order: unknown flags, then what only a
    /// single thread may stop sharing, then privilege.
    ///
    /// budwood has one view of the files, and no `mount`, so a mount
    /// namespace of one's own looks as the old one did, as on Linux until
    /// something is mounted. Threads share one working directory, root and
    /// umask, which a thread that stops sharing them (`CLONE_FS`, which
    /// `CLONE_NEWNS` implies) still shares rather than taking a copy.
    pub(super) fn sys_unshare(&mut self, flags: u64) -> Result<u64, SysError> {
        if flags & !UNSHARE_FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let threaded = self.thread_count() > 1;
        // A user namespace takes the process out of its thread group. (It
        // also unshares CLONE_FS, which changes nothing here.)
        let flags = if flags & CLONE_NEWUSER != 0 {
            flags | CLONE_THREAD
        } else {
            flags
        };
        if threaded && flags & LONE_THREAD_ONLY != 0 {
            return Err(Errno::EINVAL.into());
        }
        if threaded && flags & CLONE_FILES != 0 {
            return Err(SysError::Unsupported(
                "unshare(CLONE_FILES) with other threads: descriptors are the process's".into(),
            ));
        }
        if flags & PRIVILEGED_NAMESPACES != 0
            && !self.credentials().capable(crate::creds::cap::SYS_ADMIN)
        {
            return Err(Errno::EPERM.into());
        }
        if flags & UNMADE_NAMESPACES != 0 {
            return Err(SysError::Unsupported(format!(
                "unshare namespaces {:#x}",
                flags & UNMADE_NAMESPACES
            )));
        }
        if flags & CLONE_NEWNS != 0 {
            self.root_mut().unshare_mounts();
        }
        Ok(0)
    }

    pub(super) fn sys_set_tid_address(&mut self, addr: u64) -> u64 {
        self.thread_mut().clear_child_tid = addr;
        self.current_tid().into()
    }

    /// Waits on a futex until `deadline`, if the word still holds the value
    /// expected (`EAGAIN` if not).
    pub(super) fn futex_wait(
        &mut self,
        wait: FutexWait,
        deadline: Option<Instant>,
    ) -> Result<SyscallResult, Errno> {
        // A shared futex's word is checked under the kernel's lock on its
        // queue, as Linux checks it under the hash bucket's: a wake from
        // another process comes before the check or after the enqueue.
        let kernel = Arc::clone(self.kernel());
        let mut shared = wait.shared.map(|_| kernel.shared_futexes());
        let mut word = [0u8; 4];
        self.mm.read_user(wait.addr, &mut word)?;
        if u32::from_le_bytes(word) != wait.val {
            return Err(Errno::EAGAIN);
        }
        // Like any sleep, it does not start with a signal due.
        if self.has_deliverable_signal() {
            return Ok(self.futex_interrupted(wait, deadline));
        }
        let waiter = Arc::new(Waiter::new());
        let entry = (Arc::clone(&waiter), wait.bitset);
        match (wait.shared, shared.as_mut()) {
            (Some(key), Some(futexes)) => futexes.entry(key).or_default().push_back(entry),
            _ => self.futexes.entry(wait.addr).or_default().push_back(entry),
        }
        drop(shared);
        self.block_on(&waiter);
        Ok(SyscallResult::Block(Block {
            waiter,
            deadline,
            on: BlockOn::Futex(wait),
        }))
    }

    /// A futex wait a signal cut short: with no time limit, it runs again
    /// after a handler with `SA_RESTART`; with one, it goes on through
    /// `restart_syscall` unless a handler runs.
    fn futex_interrupted(&mut self, wait: FutexWait, until: Option<Instant>) -> SyscallResult {
        let code = if wait.timed {
            self.thread_mut().restart = Some(RestartBlock::Futex { wait, until });
            Errno::ERESTART_RESTARTBLOCK
        } else {
            Errno::ERESTARTSYS
        };
        SyscallResult::Return(code.as_syscall_return())
    }

    /// `restart_syscall`: goes on with the call a signal last cut short,
    /// or fails with `EINTR` if there is none (a handler has returned since).
    pub(super) fn sys_restart_syscall(&mut self) -> Result<SyscallResult, SysError> {
        match self.thread_mut().restart.take() {
            None => Err(Errno::EINTR.into()),
            Some(RestartBlock::Sleep { until, rem }) => Ok(self.restart_sleep(until, rem)),
            Some(RestartBlock::Futex { wait, until }) => Ok(self.futex_wait(wait, until)?),
        }
    }

    /// Wakes up to `count` waiters on the private futex at `addr` whose
    /// bitsets share a bit with `bitset`, oldest first, and returns how
    /// many woke. Like Linux, a count below 1 still wakes one.
    pub(crate) fn futex_wake(&mut self, addr: u64, count: i32, bitset: u32) -> u64 {
        wake_futex_queue(&mut self.futexes, &addr, count, bitset)
    }

    /// `FUTEX_REQUEUE`: wakes up to `wake` waiters on the futex at `from`,
    /// oldest first and whatever their bitsets, then moves up to `requeue`
    /// of the rest to the futex at `to`, keeping their order. Returns how
    /// many were woken or moved.
    pub(crate) fn futex_requeue(&mut self, from: u64, to: u64, wake: u32, requeue: u32) -> u64 {
        let Some(mut queue) = self.futexes.remove(&from) else {
            return 0;
        };
        let (mut woken, mut moved) = (0, VecDeque::new());
        while let Some((waiter, bitset)) = queue.pop_front() {
            // A waiter that timed out or was interrupted is gone already.
            if waiter.ended().is_some() {
                continue;
            }
            if woken < wake {
                if waiter.wake() {
                    woken += 1;
                }
            } else if moved.len() < to_usize(requeue.into()) {
                moved.push_back((waiter, bitset));
            } else {
                queue.push_front((waiter, bitset));
                break;
            }
        }
        let count = u64::from(woken) + moved.len() as u64;
        if !queue.is_empty() {
            self.futexes.insert(from, queue);
        }
        if !moved.is_empty() {
            self.futexes.entry(to).or_default().extend(moved);
        }
        count
    }

    /// Completes a call that blocked, once the runtime's wait on it ended,
    /// on behalf of the current thread (which must be the one that blocked).
    pub fn finish_block(&mut self, block: &Block, end: WaitEnd) -> SyscallResult {
        self.unblock();
        match &block.on {
            &BlockOn::Signals { set, info } => return self.finish_signal_wait(set, info, end),
            &BlockOn::Sleep {
                rem,
                remaining,
                absolute,
            } => {
                return self.finish_sleep(rem, block.deadline, remaining, absolute, end);
            }
            BlockOn::Io(io) => return self.finish_io(io.clone(), end),
            BlockOn::Poll(poll) => return self.finish_poll(poll.clone(), end),
            BlockOn::Retry(Retry(resume)) => {
                let resume = resume
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .expect("a block is finished once");
                return match resume(self, end) {
                    Ok(result) => result,
                    Err(SysError::Errno(errno)) => SyscallResult::Return(errno.as_syscall_return()),
                    Err(SysError::Unsupported(what)) => unreachable!("a resumed call: {what}"),
                };
            }
            BlockOn::Futex(wait) => {
                if end != WaitEnd::Woken
                    && let Some(key) = wait.shared
                {
                    let mut futexes = self.kernel().shared_futexes();
                    if let Some(queue) = futexes.get_mut(&key) {
                        queue.retain(|(waiter, _)| !Arc::ptr_eq(waiter, &block.waiter));
                        if queue.is_empty() {
                            futexes.remove(&key);
                        }
                    }
                }
            }
        }
        if end != WaitEnd::Woken {
            // Requeueing may have moved the waiter to another futex.
            self.futexes.retain(|_, queue| {
                queue.retain(|(waiter, _)| !Arc::ptr_eq(waiter, &block.waiter));
                !queue.is_empty()
            });
        }
        match end {
            WaitEnd::Woken => SyscallResult::Return(0),
            WaitEnd::TimedOut => SyscallResult::Return(Errno::ETIMEDOUT.as_syscall_return()),
            WaitEnd::Interrupted => {
                let BlockOn::Futex(wait) = block.on else {
                    unreachable!("the other blocks returned above");
                };
                self.futex_interrupted(wait, block.deadline)
            }
        }
    }
}

/// The waiters on one futex, oldest first, with their bitsets.
pub(crate) type FutexQueue = VecDeque<(Arc<Waiter>, u32)>;

/// Wakes up to `count` waiters on the futex `key` of `futexes` (a
/// process's private ones, or the kernel's shared ones) whose bitsets
/// share a bit with `bitset`, oldest first, and returns how many woke.
/// Like Linux, a count below 1 still wakes one.
pub(crate) fn wake_futex_queue<K: Ord>(
    futexes: &mut BTreeMap<K, FutexQueue>,
    key: &K,
    count: i32,
    bitset: u32,
) -> u64 {
    let Some(queue) = futexes.get_mut(key) else {
        return 0;
    };
    let mut woken = 0;
    let mut index = 0;
    while index < queue.len() {
        let (waiter, wanted) = &queue[index];
        if wanted & bitset == 0 {
            index += 1;
            continue;
        }
        // A waiter that timed out or was interrupted leaves the queue
        // without counting.
        let was_waiting = waiter.wake();
        queue.remove(index);
        if was_waiting {
            woken += 1;
            if woken >= count {
                break;
            }
        }
    }
    if queue.is_empty() {
        futexes.remove(key);
    }
    u64::try_from(woken).expect("positive")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, ret};

    /// The flags Bionic's `pthread_create` passes.
    const PTHREAD_FLAGS: u64 = 0x3d_0f00;

    fn spawn(p: &mut Process, flags: u64, args: [u64; 4]) -> NewThread {
        let [stack, ptid, tls, ctid] = args;
        match p.syscall(nr::CLONE, [flags, stack, ptid, tls, ctid, 0]) {
            Ok(SyscallResult::Spawn(thread)) => thread,
            other => panic!("expected a new thread, got {other:?}"),
        }
    }

    fn read_u32(p: &mut Process, addr: u64) -> u32 {
        let mut bytes = [0u8; 4];
        p.mm.read_user(addr, &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn unshare_takes_a_mount_namespace_as_root() {
        let (mut p, _) = process();
        let unshare = |p: &mut Process, flags: u64| p.syscall(nr::UNSHARE, [flags, 0, 0, 0, 0, 0]);
        // What a lone thread shares with no one is no change.
        for flags in [0, CLONE_FS, CLONE_FILES, CLONE_SYSVSEM, THREAD_FLAGS] {
            assert_eq!(unshare(&mut p, flags), ret(0), "{flags:#x}");
        }
        assert_eq!(unshare(&mut p, CLONE_NEWNS), err(Errno::EPERM));
        // Time, cgroup, UTS, IPC, PID and network.
        let others = [
            0x80,
            0x0200_0000,
            0x0400_0000,
            0x0800_0000,
            0x2000_0000,
            0x4000_0000,
        ];
        for flags in others {
            assert_eq!(unshare(&mut p, flags), err(Errno::EPERM), "{flags:#x}");
        }
        assert!(
            matches!(
                unshare(&mut p, CLONE_NEWUSER),
                Err(SyscallError::Unsupported(_))
            ),
            "a user namespace takes no privilege"
        );
        assert_eq!(unshare(&mut p, CLONE_SETTLS), err(Errno::EINVAL));
        assert_eq!(unshare(&mut p, CLONE_NEWNS | 1), err(Errno::EINVAL));
        p.set_ids_for_test(0);
        assert_eq!(unshare(&mut p, CLONE_NEWNS), ret(0));
        assert_eq!(unshare(&mut p, CLONE_NEWNS | CLONE_FILES), ret(0));
        for flags in others.into_iter().chain([CLONE_NEWUSER]) {
            assert!(
                matches!(unshare(&mut p, flags), Err(SyscallError::Unsupported(_))),
                "{flags:#x}"
            );
        }
        // With another thread, as Zygote has: the mount namespace still,
        // but not the address space or signal handlers.
        spawn(&mut p, PTHREAD_FLAGS, [0x7000, 0, 0, 0]);
        assert_eq!(unshare(&mut p, CLONE_NEWNS), ret(0));
        assert_eq!(unshare(&mut p, CLONE_FS | CLONE_SYSVSEM), ret(0));
        for flags in [
            CLONE_VM,
            CLONE_SIGHAND,
            CLONE_THREAD,
            CLONE_NEWUSER,
            CLONE_NEWUSER | CLONE_THREAD,
        ] {
            assert_eq!(unshare(&mut p, flags), err(Errno::EINVAL), "{flags:#x}");
        }
        assert!(matches!(
            unshare(&mut p, CLONE_FILES),
            Err(SyscallError::Unsupported(_))
        ));
    }

    #[test]
    fn pthread_create_flags_make_a_thread() {
        let (mut p, scratch) = process();
        let ptid = scratch + 0x100;
        let thread = spawn(
            &mut p,
            PTHREAD_FLAGS,
            [scratch + 0x1000, ptid, 0x7000, ptid],
        );
        assert_eq!(
            thread,
            NewThread {
                tid: IDS.pid + 1,
                stack: Some(scratch + 0x1000),
                tls: Some(0x7000),
            }
        );
        assert_eq!(read_u32(&mut p, ptid), thread.tid, "CLONE_PARENT_SETTID");
        assert_eq!(p.thread_count(), 2);

        // The new thread has its own ID and inherits the name.
        p.switch_to(thread.tid);
        assert_eq!(p.syscall(nr::GETTID, [0; 6]), ret(thread.tid.into()));
        assert_eq!(p.syscall(nr::GETPID, [0; 6]), ret(IDS.pid.into()));

        // Without CLONE_SETTLS or a stack, both come from the creator.
        let flags = THREAD_FLAGS | CLONE_CHILD_SETTID;
        let ctid = scratch + 0x200;
        let second = spawn(&mut p, flags, [0, 0, 0x9999, ctid]);
        assert_eq!(second.stack, None);
        assert_eq!(second.tls, None);
        assert_eq!(read_u32(&mut p, ctid), second.tid, "CLONE_CHILD_SETTID");
        assert_eq!(second.tid, IDS.pid + 2);
    }

    #[test]
    fn a_thread_may_have_files_of_its_own() {
        let (mut p, scratch) = process();
        let pipe = |p: &mut Process| {
            assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
            [0, 4].map(|at| u64::from(read_u32(p, scratch + at)))
        };
        let close = |p: &mut Process, fd| p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
        let umask = |p: &mut Process, mask| p.syscall(nr::UMASK, [mask, 0, 0, 0, 0, 0]);
        let main = p.current_tid();
        let [read, write] = pipe(&mut p);
        assert_eq!(umask(&mut p, 0o27), ret(0o22));
        let reader = Arc::clone(p.fds.get(to_usize(read)).unwrap());

        let own = spawn(&mut p, LEAST_THREAD_FLAGS, [0; 4]).tid;
        p.switch_to(own);
        // It starts with what its maker has.
        assert_eq!(umask(&mut p, 0o77), ret(0o27));
        assert_eq!(close(&mut p, read), ret(0));
        p.set_cwd(b"/own".to_vec());
        // One it makes to share shares its own, and one not, a copy.
        let friend = spawn(&mut p, THREAD_FLAGS, [0; 4]).tid;
        let third = spawn(&mut p, LEAST_THREAD_FLAGS, [0; 4]).tid;
        assert_eq!(close(&mut p, write), ret(0));
        p.switch_to(friend);
        assert_eq!(close(&mut p, write), err(Errno::EBADF));
        assert_eq!(umask(&mut p, 0o77), ret(0o77));
        p.switch_to(third);
        assert_eq!(p.cwd(), b"/own");
        assert_eq!(close(&mut p, read), err(Errno::EBADF));
        assert_eq!(umask(&mut p, 0), ret(0o77));

        // The main thread's are as they were.
        p.switch_to(main);
        assert_eq!(p.cwd(), b"/");
        assert_eq!(umask(&mut p, 0o27), ret(0o27));
        assert_eq!(close(&mut p, write), ret(0));
        // The last writer closes with the thread that has it.
        assert_eq!(reader.poll() & crate::wait::events::HUP, 0);
        p.switch_to(third);
        assert_eq!(p.syscall(nr::EXIT, [0; 6]), Ok(SyscallResult::ThreadExit));
        assert_ne!(reader.poll() & crate::wait::events::HUP, 0);
        p.switch_to(own);
        assert_eq!(p.syscall(nr::EXIT, [0; 6]), Ok(SyscallResult::ThreadExit));
        p.switch_to(friend);
        assert_eq!(umask(&mut p, 0o1), ret(0o77), "still in use");
        p.switch_to(main);
        assert_eq!(close(&mut p, read), ret(0));

        // A process a thread makes gets that thread's.
        p.switch_to(friend);
        let mut child = p.fork_process(None, 0).unwrap();
        assert_eq!((child.cwd(), child.umask), (&b"/own"[..], 1));
        let again = child.current_tid();
        child.switch_to(again);
        assert_eq!(child.umask, 1);
    }

    #[test]
    fn a_child_that_only_ends_may_share_descriptors() {
        let (mut p, _) = process();
        let mut fork = |flags| p.syscall(nr::CLONE, [flags, 0, 0, 0, 0, 0]);
        assert!(matches!(fork(CLONE_FILES), Ok(SyscallResult::Fork(_))));
        for flags in [CLONE_FILES | 17, CLONE_FILES | CLONE_FS] {
            let made = fork(flags);
            assert!(
                matches!(made, Err(SyscallError::Unsupported(_))),
                "{made:?}"
            );
        }
    }

    #[test]
    fn a_thread_that_never_ran_leaves_no_files_open() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
        let [read, write] = [0, 4].map(|at| u64::from(read_u32(&mut p, scratch + at)));
        let reader = Arc::clone(p.fds.get(to_usize(read)).unwrap());
        let hung_up = || reader.poll() & crate::wait::events::HUP != 0;
        let own = spawn(&mut p, LEAST_THREAD_FLAGS, [0; 4]).tid;
        assert_eq!(p.syscall(nr::CLOSE, [write, 0, 0, 0, 0, 0]), ret(0));
        assert!(!hung_up());
        p.abandon_thread(own);
        assert!(hung_up());
    }

    #[test]
    fn a_process_that_ends_closes_its_threads_own_files() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::PIPE2, [scratch, 0, 0, 0, 0, 0]), ret(0));
        let read = to_usize(u64::from(read_u32(&mut p, scratch)));
        let reader = Arc::clone(p.fds.get(read).unwrap());
        spawn(&mut p, LEAST_THREAD_FLAGS, [0; 4]);
        p.close_files();
        assert_ne!(reader.poll() & crate::wait::events::HUP, 0);
    }

    #[test]
    fn clone_validation() {
        let (mut p, _) = process();
        for flags in [
            CLONE_THREAD | CLONE_VM,
            CLONE_SIGHAND,
            CLONE_NEWNS | CLONE_FS,
            PTHREAD_FLAGS | CLONE_PIDFD,
        ] {
            assert_eq!(
                p.syscall(nr::CLONE, [flags, 0, 0, 0, 0, 0]),
                err(Errno::EINVAL),
                "{flags:#x}"
            );
        }
        // Shared-VM non-thread clones and unknown flags are reported.
        assert!(matches!(
            p.syscall(nr::CLONE, [CLONE_VM | 17, 0, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported(_))
        ));
        assert_eq!(
            p.syscall(nr::CLONE, [CLONE_NEWNS | 17, 0, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "clone flags 0x20000 for a process".into()
            ))
        );
        assert_eq!(
            p.syscall(nr::CLONE, [THREAD_FLAGS | 0x8000_0000, 0, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "clone flags 0x80000000 for a thread".into()
            ))
        );
        assert_eq!(p.thread_count(), 1, "nothing was created");
    }

    #[test]
    fn thread_ids_skip_live_threads_and_zero() {
        let (mut p, _) = process();
        p.next_tid_for_test(u32::MAX);
        assert_eq!(spawn(&mut p, THREAD_FLAGS, [0; 4]).tid, u32::MAX);
        assert_eq!(
            spawn(&mut p, THREAD_FLAGS, [0; 4]).tid,
            1,
            "0 is never a thread ID"
        );
        p.next_tid_for_test(IDS.pid);
        assert_eq!(
            spawn(&mut p, THREAD_FLAGS, [0; 4]).tid,
            IDS.pid + 1,
            "the main thread's ID is taken"
        );
    }

    #[test]
    fn exiting_threads_wake_their_joiners() {
        let (mut p, scratch) = process();
        let ctid = scratch + 0x10;
        let thread = spawn(&mut p, PTHREAD_FLAGS, [0, ctid, 0, ctid]);
        // The main thread joins: it waits on the thread's ID word.
        let joining = match p.syscall(nr::FUTEX, [ctid, 0, thread.tid.into(), 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected the join to block, got {other:?}"),
        };
        p.switch_to(thread.tid);
        assert_eq!(
            p.syscall(nr::EXIT, [5, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::ThreadExit)
        );
        assert_eq!(read_u32(&mut p, ctid), 0, "CLONE_CHILD_CLEARTID");
        assert_eq!(joining.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(joining.waiter_arc().ended(), Some(WaitEnd::Woken));
        p.switch_to(IDS.pid);
        assert_eq!(
            p.finish_block(&joining, WaitEnd::Woken),
            SyscallResult::Return(0)
        );
        assert_eq!(p.thread_count(), 1);
    }

    #[test]
    fn the_process_ends_with_its_last_thread_and_the_leaders_status() {
        let (mut p, scratch) = process();
        let thread = spawn(&mut p, THREAD_FLAGS, [0; 4]);
        assert_eq!(
            p.syscall(nr::SET_TID_ADDRESS, [scratch, 0, 0, 0, 0, 0]),
            ret(IDS.pid.into())
        );
        p.mm.write_user(scratch, &[1; 4]).unwrap();
        assert_eq!(
            p.syscall(nr::EXIT, [3, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::ThreadExit)
        );
        assert_eq!(read_u32(&mut p, scratch), 0, "set_tid_address");
        p.switch_to(thread.tid);
        assert_eq!(
            p.syscall(nr::EXIT, [9, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(3))
        );

        // exit_group ends everything at once, with its own status.
        let (mut p, _) = process();
        spawn(&mut p, THREAD_FLAGS, [0; 4]);
        assert_eq!(
            p.syscall(nr::EXIT_GROUP, [4, 0, 0, 0, 0, 0]),
            Ok(SyscallResult::Exit(4))
        );
    }

    #[test]
    fn signals_for_other_threads() {
        let (mut p, _) = process();
        let thread = spawn(&mut p, THREAD_FLAGS, [0; 4]);
        let tid = u64::from(thread.tid);
        let pid = u64::from(IDS.pid);
        assert_eq!(p.syscall(nr::TGKILL, [pid, tid, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::TKILL, [tid + 1, 0, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::TGKILL, [pid + 7, tid, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        // A fatal signal for any thread ends the process.
        assert_eq!(
            p.syscall(nr::TGKILL, [pid, tid, 15, 0, 0, 0]),
            Ok(SyscallResult::Killed(Signal::from_number(15).unwrap()))
        );
    }
}
