//! A guest process: its address space, files, identity and threads. What
//! processes share lives in their [`Kernel`].
//!
//! The runtime runs each thread on its own vCPU and host thread, and
//! serializes system calls and faults by locking the whole process: one
//! handler runs at a time, as under a big kernel lock. Before each one it
//! names the calling thread with [`Process::switch_to`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::asid::Switch;
use crate::cpu::Cpu;
use crate::cpu_time::CpuTime;
use crate::creds::Credentials;
use crate::errno::Errno;
use crate::fs::{FdTable, Follow, OpenFile, Root, access};
use crate::kernel::Kernel;
use crate::layout::PAGE_SIZE;
use crate::loader::{self, AuxInfo, Exec, LoadError, Loaded};
use crate::mm::AddressSpace;
use crate::signal::Signal;
use crate::syscall::{
    Borrower, FutexQueue, Limits, PiQueue, RestartBlock, SignalState, ThreadSignals,
};
use crate::vendor::{Answer, Caller, VendorProcess};
use crate::wait::Waiter;

/// Who a process is. The runtime reports its own host IDs, so tools such as
/// `ps` agree with the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// Process ID, which is also the main thread's ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// Real user ID, which every ID starts as.
    pub uid: u32,
    /// Real group ID, which every ID starts as.
    pub gid: u32,
}

/// What `execve` needs besides the program path.
#[derive(Debug)]
pub struct ExecArgs<'a> {
    /// `argv`.
    pub args: &'a [Vec<u8>],
    /// `envp`.
    pub env: &'a [Vec<u8>],
    /// What the CPU can do.
    pub cpu: Cpu,
    /// The bytes `AT_RANDOM` points to.
    pub random: [u8; 16],
}

/// A thread ID.
pub type Tid = u32;

/// What belongs to one thread rather than the whole process.
#[derive(Debug, Clone)]
pub(crate) struct Thread {
    /// The blocked-signal mask and alternate signal stack.
    pub(crate) signals: ThreadSignals,
    /// The thread name (`PR_SET_NAME`), NUL-padded.
    pub(crate) name: [u8; 16],
    /// `PR_SET_NO_NEW_PRIVS`: set once, never cleared, inherited by new
    /// threads. Nothing here gains privileges on exec, so it is only kept.
    pub(crate) no_new_privs: bool,
    /// What judges its system calls (`seccomp`), inherited by new threads.
    pub(crate) filters: crate::seccomp::Filters,
    /// The nice value, -20 to 19 (`setpriority`), inherited by new threads.
    pub(crate) nice: i32,
    /// Its scheduling policy (`sched_setscheduler`), inherited the same way.
    pub(crate) scheduling: Scheduling,
    /// The CPUs it asked to run on (`sched_setaffinity`), inherited by new
    /// threads. It is only kept: macOS does not let threads choose.
    pub(crate) cpus: u64,
    /// Where to store 0 and wake a futex when the thread exits
    /// (`CLONE_CHILD_CLEARTID`, `set_tid_address`).
    pub(crate) clear_child_tid: u64,
    /// How `restart_syscall` goes on with the call a signal last cut short.
    pub(crate) restart: Option<RestartBlock>,
    /// The CPU time it used. A clone shares it, as an exec's surviving thread
    /// does.
    pub(crate) cpu_time: Arc<CpuTime>,
    /// The SELinux contexts. A clone shares them, as an exec's surviving
    /// thread does; new threads and processes get a copy.
    pub(crate) security: crate::selinux::SharedAttrs,
    /// Which of the process's [`Files`] it uses.
    files: u32,
    /// Its tracing, if another process traces it.
    pub(crate) tracee: Option<Box<crate::syscall::Tracee>>,
}

/// How a thread asked to be scheduled. Of it, only whether it is of real time
/// is heeded ([`Process::is_real_time`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Scheduling {
    /// `SCHED_*`.
    pub(crate) policy: u64,
    /// 1 to 99 for `SCHED_FIFO` and `SCHED_RR`, 0 for the others.
    pub(crate) priority: u32,
    /// `SCHED_RESET_ON_FORK`: what the thread creates is an ordinary one.
    pub(crate) reset_on_fork: bool,
}

impl Scheduling {
    /// What a thread or process created by one of this and `nice` has.
    fn inherit(self, nice: i32) -> (Self, i32) {
        if !self.reset_on_fork {
            (self, nice)
        } else if self.priority > 0 {
            (Self::default(), 0)
        } else {
            let reset_on_fork = false;
            (
                Self {
                    reset_on_fork,
                    ..self
                },
                nice.max(0),
            )
        }
    }
}

/// What `CLONE_FILES` and `CLONE_FS` share between threads.
#[derive(Debug, Clone)]
struct Files {
    fds: FdTable,
    cwd: Vec<u8>,
    umask: u32,
}

/// A guest process.
#[derive(Debug)]
pub struct Process {
    /// The kernel the process belongs to.
    kernel: Arc<Kernel>,
    /// The address space.
    pub mm: AddressSpace,
    ids: Identity,
    /// The user and group IDs; `ids` has the real ones.
    creds: Credentials,
    root: Root,
    /// The current thread's, as `fds` and `umask` are.
    cwd: Vec<u8>,
    pub(crate) fds: FdTable,
    /// Which [`Files`] those are, by the number threads have in `files`.
    files: u32,
    /// The others, of threads made with ones of their own.
    other_files: BTreeMap<u32, Files>,
    /// Signal dispositions, shared by every thread.
    pub(crate) signals: SignalState,
    /// The live threads.
    threads: BTreeMap<Tid, Thread>,
    /// The thread whose call is being handled.
    current: Tid,
    /// Initial process group ID before [`Kernel::add`] (live value lives in `Kernel`).
    initial_pgid: u32,
    /// Initial session ID before [`Kernel::add`] (live value lives in `Kernel`).
    initial_sid: u32,
    /// Signal sent to parent when this process exits (`SIGCHLD` by default).
    exit_signal: Option<Signal>,
    /// What the CPU can do, preserved for subsequent `execve` calls.
    cpu: Cpu,
    /// Its use of its parent's memory, if `vfork` made it and it has not run
    /// a program.
    pub(crate) borrower: Option<Borrower>,
    /// Newly forked child awaiting handover to the runtime via `take_forked_child`.
    pub(crate) forked_child: Option<Box<Self>>,
    /// Replaced address space from `execve` awaiting safe drop by the runtime.
    retired_mm: Option<AddressSpace>,
    /// Futex waiters by address, in arrival order, with their wake bitsets.
    pub(crate) futexes: BTreeMap<u64, FutexQueue>,
    /// The threads waiting to own a futex, by its address.
    pub(crate) pi_futexes: BTreeMap<u64, PiQueue>,
    /// Every thread blocked in a call, so the runtime can interrupt them.
    blocked: BTreeMap<Tid, Arc<Waiter>>,
    /// Running threads sent a signal to act on (see `take_kicks`).
    pub(crate) kicks: Vec<Tid>,
    /// The `rt_sigreturn` trampoline handlers return to when they name no
    /// restorer, in the page `execve` maps for it.
    sigreturn_trampoline: u64,
    /// The main thread's exit status, once it has exited.
    pub(crate) leader_status: Option<u8>,
    /// The file mode creation mask.
    pub(crate) umask: u32,
    /// Resource limits.
    pub(crate) limits: Limits,
    /// What answers its calls of the vendor's, once it made one.
    vendor: Option<Box<dyn VendorProcess>>,
    /// `membarrier(2)` commands registered for this process.
    pub(crate) membarrier_registered: u64,
    /// `PR_SET_THP_DISABLE` state (`MMF_DISABLE_THP`), inherited across fork/exec.
    pub(crate) thp_disable: bool,
    /// Where the initial stack pointer was: `startstack` in
    /// `/proc/self/stat`.
    start_stack: u64,
    exe: Vec<u8>,
    /// Where the strings of `argv` start and end in its memory.
    args: (u64, u64),
    /// What the current call reads of other processes.
    pub(crate) others: crate::procfs::Others,
    pub(crate) keeper: crate::syscall::Asking,
    /// Incremented on every successful `execve` so pre-exec thread contexts
    /// (including the original leader when a non-leader calls `execve`) exit
    /// instead of resuming with freed page tables.
    exec_gen: u64,
}

impl Process {
    /// Creates a process of `kernel` whose files live under `root`, starting
    /// in the guest directory `cwd`. Descriptors 0-2 are the runtime's own
    /// standard streams (duplicated, so the guest closing one leaves the
    /// runtime's). [`Kernel::add`] then registers it.
    pub fn new(
        kernel: &Arc<Kernel>,
        mm: AddressSpace,
        ids: Identity,
        root: Root,
        cwd: &[u8],
    ) -> Result<Self, Errno> {
        let cwd = root.resolve(b"/", cwd, Follow::Yes)?;
        if !cwd.host.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mut fds = FdTable::new();
        for (fd, name) in [(0, "stdin"), (1, "stdout"), (2, "stderr")] {
            if let Some(file) = OpenFile::from_host_stdio(fd, format!("/dev/{name}").as_bytes()) {
                fds.insert_at(fd.try_into().expect("small"), Arc::new(file.into()), false)?;
            }
        }
        kernel.reserve_id(ids.pid);
        Ok(Self {
            kernel: Arc::clone(kernel),
            mm,
            ids,
            root,
            cwd: cwd.guest,
            fds,
            files: 0,
            other_files: BTreeMap::new(),
            signals: SignalState::default(),
            threads: BTreeMap::from([(
                ids.pid,
                Thread {
                    signals: ThreadSignals::default(),
                    name: [0; 16],
                    no_new_privs: false,
                    filters: Default::default(),
                    nice: 0,
                    scheduling: Scheduling::default(),
                    cpus: u64::MAX,
                    clear_child_tid: 0,
                    restart: None,
                    cpu_time: Arc::default(),
                    security: crate::selinux::SharedAttrs::default(),
                    files: 0,
                    tracee: None,
                },
            )]),
            current: ids.pid,
            creds: Credentials::new(ids.uid, ids.gid),
            initial_pgid: ids.pid,
            initial_sid: ids.pid,
            exit_signal: Some(Signal::SIGCHLD),
            cpu: Cpu::default(),
            borrower: None,
            forked_child: None,
            retired_mm: None,
            futexes: BTreeMap::new(),
            pi_futexes: BTreeMap::new(),
            blocked: BTreeMap::new(),
            kicks: Vec::new(),
            sigreturn_trampoline: 0,
            leader_status: None,
            umask: 0o022,
            limits: Limits::default(),
            vendor: None,
            membarrier_registered: 0,
            thp_disable: false,
            start_stack: 0,
            exe: Vec::new(),
            args: (0, 0),
            others: crate::procfs::Others::default(),
            keeper: crate::syscall::Asking::default(),
            exec_gen: 0,
        })
    }

    /// Monotonic counter incremented on every successful `execve`.
    pub fn exec_gen(&self) -> u64 {
        self.exec_gen
    }

    /// The kernel the process belongs to.
    pub fn kernel(&self) -> &Arc<Kernel> {
        &self.kernel
    }

    /// Whether the current thread is to run as soon as it can, before any that
    /// did not ask for it, as `SCHED_FIFO` and `SCHED_RR` have it.
    pub fn is_real_time(&self) -> bool {
        self.thread().scheduling.priority > 0
    }

    /// The CPU time of the current thread, for what runs it to count.
    pub fn cpu_time(&self) -> &Arc<CpuTime> {
        &self.thread().cpu_time
    }

    /// What the CPU can do.
    pub(crate) fn cpu(&self) -> Cpu {
        self.cpu
    }

    #[cfg(test)]
    pub(crate) fn set_cpu(&mut self, cpu: Cpu) {
        self.cpu = cpu;
    }

    /// The process's identity.
    pub fn ids(&self) -> Identity {
        self.ids
    }

    /// The user and group IDs.
    pub fn credentials(&self) -> &Credentials {
        &self.creds
    }

    /// Makes the process `credentials`' user, as one not yet started is
    /// made a service's.
    pub fn set_credentials(&mut self, credentials: Credentials) {
        self.change_credentials(|creds| *creds = credentials);
    }

    /// Changes the IDs with `change`, which leaves them as they were if it
    /// fails, and keeps the real ones where others see them.
    pub(crate) fn change_credentials<T>(
        &mut self,
        change: impl FnOnce(&mut Credentials) -> T,
    ) -> T {
        let result = change(&mut self.creds);
        (self.ids.uid, self.ids.gid) = (self.creds.uid.real, self.creds.gid.real);
        self.kernel.set_credentials(self.ids.pid, &self.creds);
        result
    }

    /// The process group ID.
    pub fn pgid(&self) -> u32 {
        self.kernel.pgid(self.ids.pid).unwrap_or(self.initial_pgid)
    }

    /// The session ID.
    pub fn sid(&self) -> u32 {
        self.kernel.sid(self.ids.pid).unwrap_or(self.initial_sid)
    }

    /// Puts a process not yet added to its kernel in process group `pgid`
    /// of session `sid`, which may be outside the kernel: the first one
    /// stands where its host process does, as a shell's job.
    pub fn set_session(&mut self, pgid: u32, sid: u32) {
        (self.initial_pgid, self.initial_sid) = (pgid, sid);
    }

    /// The signal delivered to the parent when this process exits.
    pub(crate) fn exit_signal(&self) -> Option<Signal> {
        self.exit_signal
    }

    /// Sets it, as `clone` does from its flags.
    #[cfg(test)]
    pub(crate) fn set_exit_signal(&mut self, signal: Option<Signal>) {
        self.exit_signal = signal;
    }

    /// Whether `SIGCHLD` is set to `SIG_IGN` or `SA_NOCLDWAIT`.
    pub(crate) fn auto_reap(&self) -> bool {
        self.signals.auto_reap()
    }

    /// Whether `SIGCHLD` has `SA_NOCLDSTOP`.
    pub(crate) fn no_cldstop(&self) -> bool {
        self.signals.no_cldstop()
    }

    /// Takes a newly forked child produced by `clone` (without `CLONE_VM`).
    pub fn take_forked_child(&mut self) -> Option<Self> {
        self.forked_child.take().map(|child| *child)
    }

    /// Takes the previous address space replaced by `execve`, to drop once no
    /// sibling vCPU can still reference its page tables.
    pub fn take_retired_mm(&mut self) -> Option<AddressSpace> {
        self.retired_mm.take()
    }

    /// What CPU number `cpu` does to run this process's threads. It must do
    /// it with the process still locked, and before it runs again.
    pub fn take_on(&mut self, cpu: usize) -> Switch {
        self.mm.take_on(&self.kernel.asids, cpu)
    }

    /// Makes `tid` the thread whose calls and faults are handled next.
    ///
    /// # Panics
    ///
    /// Panics if no such thread is alive: the runtime only runs live ones.
    pub fn switch_to(&mut self, tid: Tid) {
        assert!(self.threads.contains_key(&tid), "no thread {tid}");
        self.current = tid;
        self.use_files(self.thread().files);
    }

    /// Makes the [`Files`] of number `files` the ones in use.
    fn use_files(&mut self, files: u32) {
        if files == self.files {
            return;
        }
        let new = self.other_files.remove(&files);
        let new = new.expect("a thread's files are kept");
        let old = Files {
            fds: std::mem::replace(&mut self.fds, new.fds),
            cwd: std::mem::replace(&mut self.cwd, new.cwd),
            umask: std::mem::replace(&mut self.umask, new.umask),
        };
        self.other_files.insert(self.files, old);
        self.files = files;
    }

    /// Gives thread `tid`, just made, a copy of the files it shares.
    pub(crate) fn copy_files(&mut self, tid: Tid) {
        let copy = Files {
            fds: self.fds.clone(),
            cwd: self.cwd.clone(),
            umask: self.umask,
        };
        let last = self.other_files.last_key_value();
        let number = 1 + last.map_or(self.files, |(&last, _)| last.max(self.files));
        self.other_files.insert(number, copy);
        self.thread_by_tid_mut(tid).files = number;
    }

    /// Closes the files no thread has any more. The record locks stay, as
    /// they are the process's.
    fn drop_unused_files(&mut self) {
        if self.other_files.is_empty() {
            return;
        }
        let mut used = self.threads.values().map(|thread| thread.files);
        if !used.clone().any(|files| files == self.files)
            && let Some(files) = used.next()
        {
            self.use_files(files);
        }
        let threads = &self.threads;
        self.other_files
            .retain(|&number, _| threads.values().any(|thread| thread.files == number));
        // Some of them may have been sockets' last outside a queue.
        self.kernel.names().collect();
    }

    /// The thread whose call is being handled.
    pub fn current_tid(&self) -> Tid {
        self.current
    }

    /// Makes descriptors 0-2 the host's `/dev/null`, as Android's init
    /// gives its services: stdin read-only, stdout and stderr write-only.
    /// The runtime's own streams stay its own.
    pub fn null_stdio(&mut self) -> Result<(), Errno> {
        for (fd, write) in [(0, false), (1, true), (2, true)] {
            let null = std::fs::OpenOptions::new()
                .read(!write)
                .write(write)
                .open("/dev/null")
                .map_err(|e| Errno::from_io(&e))?;
            let raw = std::os::fd::AsRawFd::as_raw_fd(&null);
            let file = OpenFile::from_host_stdio(raw, b"/dev/null").ok_or(Errno::EBADF)?;
            self.fds.insert_at(fd, Arc::new(file.into()), false)?;
        }
        Ok(())
    }

    /// The number of live threads.
    pub fn thread_count(&self) -> usize {
        self.threads.len()
    }

    pub(crate) fn thread(&self) -> &Thread {
        &self.threads[&self.current]
    }

    pub(crate) fn thread_mut(&mut self) -> &mut Thread {
        self.threads
            .get_mut(&self.current)
            .expect("the current thread is alive")
    }

    /// Names the current thread. The main one's name is the process's, which
    /// the kernel shows of it once it ended.
    pub(crate) fn name_thread(&mut self, name: [u8; 16]) {
        self.thread_mut().name = name;
        if self.current == self.ids.pid {
            self.kernel.set_name(self.ids.pid, name);
        }
    }

    /// The live threads.
    pub(crate) fn threads(&self) -> impl Iterator<Item = &Thread> {
        self.threads.values()
    }

    /// Mutable access to every live thread.
    pub(crate) fn threads_mut(&mut self) -> impl Iterator<Item = &mut Thread> {
        self.threads.values_mut()
    }

    /// The live threads' IDs, in order.
    pub(crate) fn tids(&self) -> impl Iterator<Item = Tid> + '_ {
        self.threads.keys().copied()
    }

    /// The live threads with their IDs, in ID order.
    pub(crate) fn threads_with_ids(&self) -> impl Iterator<Item = (Tid, &Thread)> {
        self.threads.iter().map(|(&tid, thread)| (tid, thread))
    }

    /// A live thread.
    pub(crate) fn thread_by_tid(&self, tid: Tid) -> &Thread {
        &self.threads[&tid]
    }

    /// A live thread, to change.
    pub(crate) fn thread_by_tid_mut(&mut self, tid: Tid) -> &mut Thread {
        self.threads.get_mut(&tid).expect("a live thread")
    }

    /// The IDs of its threads.
    pub fn thread_ids(&self) -> Vec<Tid> {
        self.threads.keys().copied().collect()
    }

    /// Whether `tid` is one of this process's live threads.
    pub fn has_thread(&self, tid: Tid) -> bool {
        self.threads.contains_key(&tid)
    }

    /// The main thread, or, once it has exited, the current one: what
    /// `/proc/self` describes. Another process may ask when the current one
    /// has exited too, and gets any that lives.
    pub(crate) fn leader(&self) -> &Thread {
        [self.ids.pid, self.current]
            .iter()
            .find_map(|tid| self.threads.get(tid))
            .or_else(|| self.threads.values().next())
            .expect("a process keeps its last thread")
    }

    /// Adds a thread that starts with a copy of the current thread's
    /// signal mask and name, and returns its ID.
    pub(crate) fn add_thread(&mut self, clear_child_tid: u64) -> Tid {
        let tid = self.kernel.alloc_thread_id(self.ids.pid);
        let parent = self.thread();
        let (scheduling, nice) = parent.scheduling.inherit(parent.nice);
        let thread = Thread {
            signals: parent.signals.inherit(),
            name: parent.name,
            no_new_privs: parent.no_new_privs,
            filters: parent.filters.clone(),
            nice,
            scheduling,
            cpus: parent.cpus,
            clear_child_tid,
            restart: None,
            cpu_time: parent.cpu_time.sibling(),
            security: parent.security.inherit(),
            files: parent.files,
            tracee: None,
        };
        self.threads.insert(tid, thread);
        tid
    }

    /// Forgets a thread `clone` created that the runtime could not start,
    /// before it ran: the creator's call then fails.
    pub fn abandon_thread(&mut self, tid: Tid) {
        assert_ne!(tid, self.current, "a running thread cannot be abandoned");
        if self.threads.remove(&tid).is_some() {
            self.kernel.release_id(tid);
            self.drop_unused_files();
        }
    }

    /// Removes the current thread, which has exited.
    pub(crate) fn remove_current_thread(&mut self) {
        self.threads.remove(&self.current);
        self.blocked.remove(&self.current);
        self.kicks.retain(|&tid| tid != self.current);
        if self.current != self.ids.pid {
            self.kernel.release_id(self.current);
        }
        self.drop_unused_files();
    }

    /// Records that the current thread sleeps on `waiter`.
    pub(crate) fn block_on(&mut self, waiter: &Arc<Waiter>) {
        self.blocked.insert(self.current, Arc::clone(waiter));
    }

    /// Records that the current thread's sleep is over.
    pub(crate) fn unblock(&mut self) {
        self.blocked.remove(&self.current);
    }

    /// Whether thread `tid` sleeps in a call.
    pub(crate) fn is_blocked(&self, tid: Tid) -> bool {
        self.blocked.contains_key(&tid)
    }

    /// Interrupts thread `tid`'s sleep, if it sleeps: returns whether it did.
    pub(crate) fn interrupt(&self, tid: Tid) -> bool {
        self.blocked
            .get(&tid)
            .inspect(|waiter| waiter.interrupt())
            .is_some()
    }

    /// Where handlers without a restorer return to.
    pub(crate) fn sigreturn_trampoline(&self) -> u64 {
        self.sigreturn_trampoline
    }

    /// Closes every descriptor, as an exiting process does before its
    /// parent hears of it: nothing it held open keeps an object alive once
    /// it can be reaped. A parent that waits in `vfork` goes on.
    pub fn close_files(&mut self) {
        self.fds.close_all();
        self.other_files.clear();
        self.borrower = None;
        self.kernel().record_locks().release_all(self.ids.pid);
        // Some of them may have been sockets' last outside a queue.
        self.kernel().names().collect();
    }

    /// Interrupts every blocked thread, as when the process exits.
    pub fn interrupt_all(&mut self) {
        for waiter in self.blocked.values() {
            waiter.interrupt();
        }
    }
    /// The file system root.
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// The file system root, to change what it shares.
    pub(crate) fn root_mut(&mut self) -> &mut Root {
        &mut self.root
    }

    /// The canonical guest path of the working directory.
    pub fn cwd(&self) -> &[u8] {
        &self.cwd
    }

    pub(crate) fn set_cwd(&mut self, cwd: Vec<u8>) {
        self.cwd = cwd;
    }

    /// The canonical guest path of the running executable
    /// (`/proc/self/exe`).
    pub fn exe(&self) -> &[u8] {
        &self.exe
    }

    /// The initial stack pointer, as `/proc/self/stat` reports it.
    pub fn start_stack(&self) -> u64 {
        self.start_stack
    }

    /// Sets the next thread ID to try, for tests of ID allocation.
    #[cfg(test)]
    pub(crate) fn next_tid_for_test(&mut self, tid: Tid) {
        self.kernel.set_next_id_for_test(tid);
    }

    /// Changes the user and group IDs, for tests of root-only behavior.
    #[cfg(test)]
    pub(crate) fn set_ids_for_test(&mut self, id: u32) {
        self.ids.uid = id;
        self.ids.gid = id;
        self.creds = Credentials::new(id, id);
    }

    /// What `/proc/self/cmdline` shows: the arguments as they are in the
    /// program's memory now. Programs write names there, as Android's Zygote
    /// does each app's, which the app then takes for its process's.
    pub fn cmdline(&self) -> Vec<u8> {
        let (start, end) = self.args;
        let args = self.mm.peek(start, end - start);
        if args.last().is_none_or(|&last| last == 0) {
            return args;
        }
        // A name longer than the arguments goes on into the environment.
        let mut name = self.mm.peek(start, PAGE_SIZE);
        if let Some(nul) = name.iter().position(|&b| b == 0) {
            name.truncate(nul + 1);
        }
        name
    }

    /// Loads the program at guest path `path` (and its interpreter) into the
    /// address space, which must be empty apart from reserved regions.
    pub fn execve(&mut self, path: &[u8], exec: &ExecArgs<'_>) -> Result<Loaded, LoadError> {
        self.cpu = exec.cpu;
        let (loaded, resolved_guest) =
            load_into(&self.root, &self.cwd, &mut self.mm, &self.creds, path, exec)?;
        self.apply_exec_metadata(path, loaded, resolved_guest);
        Ok(loaded)
    }

    /// Does the vendor's call `number`, if the runtime answers them.
    pub(crate) fn vendor_call(&mut self, number: u32, args: [u64; 6]) -> Option<Answer> {
        if self.vendor.is_none() {
            self.vendor = Some(self.kernel.vendor()?.connect());
        }
        let vendor = self.vendor.as_mut()?;
        let caller = Caller {
            mm: &mut self.mm,
            fds: &self.fds,
        };
        Some(vendor.call(caller, number, args))
    }

    /// Finishes the vendor's call whose [`Rest`] gave `value`, and gives what
    /// it returns.
    ///
    /// [`Rest`]: crate::vendor::Rest
    pub fn finish_vendor_call(&mut self, value: u64) -> u64 {
        let Some(vendor) = self.vendor.as_mut() else {
            return value;
        };
        let caller = Caller {
            mm: &mut self.mm,
            fds: &self.fds,
        };
        vendor.finish(caller, value)
    }

    /// Creates a child process by copy-on-write forking this address space and
    /// duplicating descriptors, signal dispositions, and calling-thread state.
    pub(crate) fn fork_process(
        &mut self,
        exit_signal: Option<Signal>,
        clear_child_tid: u64,
    ) -> Result<Self, Errno> {
        let child_mm = self.mm.fork().map_err(|_| Errno::ENOMEM)?;
        let child_pid = self.kernel.alloc_id();
        let mut child_thread = self.thread().clone();
        child_thread.signals.pending = Default::default();
        child_thread.clear_child_tid = clear_child_tid;
        child_thread.restart = None;
        child_thread.tracee = None;
        child_thread.cpu_time = Arc::default();
        (child_thread.scheduling, child_thread.nice) =
            child_thread.scheduling.inherit(child_thread.nice);
        child_thread.security = child_thread.security.inherit();
        let ids = Identity {
            pid: child_pid,
            ppid: self.ids.pid,
            uid: self.ids.uid,
            gid: self.ids.gid,
        };
        Ok(Self {
            kernel: Arc::clone(&self.kernel),
            mm: child_mm,
            ids,
            root: self.root.clone(),
            cwd: self.cwd.clone(),
            fds: self.fds.clone(),
            files: self.files,
            other_files: BTreeMap::new(),
            signals: self.signals.fork(),
            threads: BTreeMap::from([(child_pid, child_thread)]),
            current: child_pid,
            creds: self.creds.clone(),
            initial_pgid: self.pgid(),
            initial_sid: self.sid(),
            exit_signal,
            cpu: self.cpu,
            borrower: None,
            forked_child: None,
            retired_mm: None,
            futexes: BTreeMap::new(),
            pi_futexes: BTreeMap::new(),
            blocked: BTreeMap::new(),
            kicks: Vec::new(),
            sigreturn_trampoline: self.sigreturn_trampoline,
            leader_status: None,
            umask: self.umask,
            limits: self.limits.clone(),
            vendor: None,
            membarrier_registered: self.membarrier_registered,
            thp_disable: self.thp_disable,
            start_stack: self.start_stack,
            exe: self.exe.clone(),
            args: self.args,
            others: crate::procfs::Others::default(),
            keeper: crate::syscall::Asking::default(),
            exec_gen: 0,
        })
    }

    /// Replaces the running program in place with the one at `path`, named
    /// after the last component of `named`, leaving the caller untouched if
    /// loading fails.
    pub(crate) fn exec_in_place(
        &mut self,
        path: &[u8],
        named: &[u8],
        args: &[Vec<u8>],
        env: &[Vec<u8>],
    ) -> Result<Loaded, Errno> {
        let mut fresh = self.mm.empty_for_exec().map_err(|_| Errno::ENOMEM)?;
        let mut random = [0u8; 16];
        // SAFETY: `random` is valid for 16 bytes, well within getentropy's 256-byte limit.
        let _ = unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) };
        let exec = ExecArgs {
            args,
            env,
            cpu: self.cpu,
            random,
        };
        let (loaded, resolved_guest) =
            load_into(&self.root, &self.cwd, &mut fresh, &self.creds, path, &exec)
                .map_err(|err| err.to_errno())?;

        // Commit point.
        self.retired_mm = Some(std::mem::replace(&mut self.mm, fresh));

        // Collapse to a single thread with TID == PID, keeping the caller's
        // signal mask, nice value, no_new_privs and filters.
        let mut survivor = self.thread().clone();
        survivor.signals.altstack = Default::default();
        survivor.clear_child_tid = 0;
        survivor.restart = None;
        let survivor_tracer = survivor.tracee.as_ref().map(|tracee| tracee.tracer());
        for &tid in self.threads.keys() {
            if tid != self.ids.pid {
                self.kernel.release_id(tid);
            }
        }
        if let Some(tracer) = survivor_tracer {
            self.kernel.trace(self.ids.pid, tracer);
        } else {
            self.kernel.untrace(self.ids.pid);
        }
        self.threads.clear();
        self.threads.insert(self.ids.pid, survivor);
        self.current = self.ids.pid;
        self.exec_gen = self.exec_gen.wrapping_add(1);
        self.interrupt_all();
        self.vendor = None;
        self.blocked.clear();
        self.futexes.clear();
        self.pi_futexes.clear();
        self.kicks.clear();
        self.leader_status = None;
        self.other_files.clear();
        for file in self.fds.close_cloexec() {
            self.drop_record_locks(&file);
        }
        self.borrower = None;
        self.signals.reset_for_exec();
        self.kernel.alarms().delete_all(self.ids.pid);
        self.forget_timers(None);
        self.apply_exec_metadata(named, loaded, resolved_guest);
        self.kernel.mark_exec(self.ids.pid);
        Ok(loaded)
    }

    fn apply_exec_metadata(&mut self, named: &[u8], loaded: Loaded, resolved_guest: Vec<u8>) {
        self.change_credentials(Credentials::exec);
        self.thread().security.lock().exec();
        // Linux names the thread after the last component of the path it was
        // given, even a link's: toybox run as `cat` is `cat`.
        let base = named.rsplit(|&b| b == b'/').next().unwrap_or_default();
        let len = base.len().min(15);
        let mut name = [0; 16];
        name[..len].copy_from_slice(&base[..len]);
        self.name_thread(name);
        self.exe = resolved_guest;
        self.args = loaded.args;
        self.start_stack = loaded.stack_pointer;
        self.sigreturn_trampoline = loaded.sigreturn_trampoline;
        self.membarrier_registered = 0;
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        for &tid in self.threads.keys() {
            if tid != self.ids.pid {
                self.kernel.release_id(tid);
            }
        }
        self.kernel.drop_unexited(self.ids.pid);
    }
}

/// Maximum `#!` shebang indirection depth, matching Linux's `BINPRM_MAX_RECURSION`.
const MAX_SHEBANG_DEPTH: usize = 4;

/// Parses a `#!` line (`#!interpreter [arg]`), returning `(interpreter, optional_arg)`.
fn parse_shebang(image: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    if !image.starts_with(b"#!") {
        return None;
    }
    let header = &image[2..image.len().min(256)];
    let line = header.split(|&b| b == b'\n').next().unwrap_or(header);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let trimmed = line
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .map_or(&[][..], |start| &line[start..]);
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.iter().position(|&b| b == b' ' || b == b'\t') {
        None => Some((trimmed.to_vec(), None)),
        Some(sep) => {
            let interp = trimmed[..sep].to_vec();
            let rest = &trimmed[sep..];
            let arg_start = rest.iter().position(|&b| b != b' ' && b != b'\t');
            let arg = arg_start.map(|s| {
                let s = &rest[s..];
                let end = s
                    .iter()
                    .rposition(|&b| b != b' ' && b != b'\t')
                    .map_or(0, |i| i + 1);
                s[..end].to_vec()
            });
            Some((interp, arg.filter(|a| !a.is_empty())))
        }
    }
}

/// Resolves and loads `path` (following `#!` scripts up to [`MAX_SHEBANG_DEPTH`])
/// into `mm`, returning `(loaded, canonical_guest_exe)`.
fn load_into(
    root: &Root,
    cwd: &[u8],
    mm: &mut AddressSpace,
    creds: &Credentials,
    path: &[u8],
    exec: &ExecArgs<'_>,
) -> Result<(Loaded, Vec<u8>), LoadError> {
    let mut cur_path = path.to_vec();
    let mut cur_args: Vec<Vec<u8>> = exec.args.to_vec();
    for depth in 0..=MAX_SHEBANG_DEPTH {
        // The caller was let through to the program itself already; the
        // interpreters it names are looked up here.
        let resolved = if depth == 0 {
            root.resolve(cwd, &cur_path, Follow::Yes)
        } else {
            root.resolve_for(creds, cwd, &cur_path, Follow::Yes)
        }
        .map_err(LoadError::Read)?;
        let image = read_executable(root, creds, &resolved.host).map_err(LoadError::Read)?;
        if let Some((interp, opt_arg)) = parse_shebang(&image) {
            if depth == MAX_SHEBANG_DEPTH {
                return Err(LoadError::Read(Errno::ELOOP));
            }
            let mut next_args = vec![interp.clone()];
            if let Some(arg) = opt_arg {
                next_args.push(arg);
            }
            next_args.push(cur_path);
            next_args.extend(cur_args.into_iter().skip(1));
            cur_path = interp;
            cur_args = next_args;
            continue;
        }
        let mut read_interpreter = |interpreter: &str| {
            let resolved = root.resolve_for(creds, b"/", interpreter.as_bytes(), Follow::Yes)?;
            read_executable(root, creds, &resolved.host)
        };
        let loaded = loader::load(
            mm,
            &Exec {
                image: &image,
                path: &cur_path,
                args: &cur_args,
                env: exec.env,
                aux: AuxInfo {
                    uid: creds.uid.real,
                    euid: creds.uid.effective,
                    gid: creds.gid.real,
                    egid: creds.gid.effective,
                    cpu: exec.cpu,
                },
                random: exec.random,
            },
            &mut read_interpreter,
        )?;
        return Ok((loaded, resolved.guest));
    }
    Err(LoadError::Read(Errno::ELOOP))
}

/// Reads an executable file, which must be a regular file `creds` may run.
fn read_executable(
    root: &Root,
    creds: &Credentials,
    host: &std::path::Path,
) -> Result<Vec<u8>, Errno> {
    let metadata = std::fs::metadata(host).map_err(|e| Errno::from_io(&e))?;
    if !metadata.is_file() {
        return Err(Errno::EACCES);
    }
    access::check(root.ids(), creds, host, access::EXEC)?;
    std::fs::read(host).map_err(|e| Errno::from_io(&e))
}
