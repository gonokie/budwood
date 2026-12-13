//! A guest process: its address space, files, identity and threads.
//!
//! The runtime runs each thread on its own vCPU and host thread, and
//! serializes system calls and faults by locking the whole process: one
//! handler runs at a time, as under a big kernel lock. Before each one it
//! names the calling thread with [`Process::switch_to`].

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::{DatagramService, FdTable, Follow, Name, Namespace, OpenFile, Root};
use crate::loader::{self, AuxInfo, Exec, LoadError, Loaded};
use crate::mm::AddressSpace;
use crate::syscall::{Limits, RestartBlock, SignalState, ThreadSignals};
use crate::wait::Waiter;

/// Who a process is. The runtime reports its own host IDs, so tools such as
/// `ps` agree with the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// Process ID, which is also the main thread's ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// User ID (real and effective).
    pub uid: u32,
    /// Group ID (real and effective).
    pub gid: u32,
}

/// What `execve` needs besides the program path.
#[derive(Debug)]
pub struct ExecArgs<'a> {
    /// `argv`.
    pub args: &'a [Vec<u8>],
    /// `envp`.
    pub env: &'a [Vec<u8>],
    /// `AT_HWCAP`.
    pub hwcap: u64,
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
    /// The nice value, -20 to 19 (`setpriority`), inherited by new threads.
    pub(crate) nice: i32,
    /// Where to store 0 and wake a futex when the thread exits
    /// (`CLONE_CHILD_CLEARTID`, `set_tid_address`).
    pub(crate) clear_child_tid: u64,
    /// How `restart_syscall` goes on with the call a signal last cut short.
    pub(crate) restart: Option<RestartBlock>,
}

/// A guest process.
#[derive(Debug)]
pub struct Process {
    /// The address space.
    pub mm: AddressSpace,
    ids: Identity,
    root: Root,
    cwd: Vec<u8>,
    pub(crate) fds: FdTable,
    /// Signal dispositions, shared by every thread.
    pub(crate) signals: SignalState,
    /// The live threads.
    threads: BTreeMap<Tid, Thread>,
    /// The thread whose call is being handled.
    current: Tid,
    /// The ID the next thread gets, unless it is taken.
    next_tid: Tid,
    /// Futex waiters by address, in arrival order, with their wake bitsets.
    pub(crate) futexes: HashMap<u64, VecDeque<(Arc<Waiter>, u32)>>,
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
    /// Where the initial stack pointer was: `startstack` in
    /// `/proc/self/stat`.
    start_stack: u64,
    exe: Vec<u8>,
    /// `argv`, each argument NUL-terminated, as `/proc/self/cmdline` shows.
    cmdline: Vec<u8>,
    /// Read-only files the runtime provides, by canonical guest path.
    provided: BTreeMap<Vec<u8>, Arc<[u8]>>,
    /// The names Unix sockets are bound to.
    pub(crate) unix_names: Namespace,
}

impl Process {
    /// Creates a process whose files live under `root`, starting in the
    /// guest directory `cwd`. Descriptors 0-2 are the runtime's own standard
    /// streams (duplicated, so the guest closing one leaves the runtime's).
    pub fn new(mm: AddressSpace, ids: Identity, root: Root, cwd: &[u8]) -> Result<Self, Errno> {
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
        Ok(Self {
            mm,
            ids,
            root,
            cwd: cwd.guest,
            fds,
            signals: SignalState::default(),
            threads: BTreeMap::from([(
                ids.pid,
                Thread {
                    signals: ThreadSignals::default(),
                    name: [0; 16],
                    no_new_privs: false,
                    nice: 0,
                    clear_child_tid: 0,
                    restart: None,
                },
            )]),
            current: ids.pid,
            next_tid: ids.pid.wrapping_add(1),
            futexes: HashMap::new(),
            blocked: BTreeMap::new(),
            kicks: Vec::new(),
            sigreturn_trampoline: 0,
            leader_status: None,
            umask: 0o022,
            limits: Limits::default(),
            start_stack: 0,
            exe: Vec::new(),
            cmdline: Vec::new(),
            provided: BTreeMap::new(),
            unix_names: Namespace::default(),
        })
    }

    /// The process's identity.
    pub fn ids(&self) -> Identity {
        self.ids
    }

    /// Makes `tid` the thread whose calls and faults are handled next.
    ///
    /// # Panics
    ///
    /// Panics if no such thread is alive: the runtime only runs live ones.
    pub fn switch_to(&mut self, tid: Tid) {
        assert!(self.threads.contains_key(&tid), "no thread {tid}");
        self.current = tid;
    }

    /// The thread whose call is being handled.
    pub fn current_tid(&self) -> Tid {
        self.current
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

    /// The live threads.
    pub(crate) fn threads(&self) -> impl Iterator<Item = &Thread> {
        self.threads.values()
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

    /// Whether `tid` is one of this process's live threads.
    pub(crate) fn has_thread(&self, tid: Tid) -> bool {
        self.threads.contains_key(&tid)
    }

    /// The name `/proc/self/stat` shows: the main thread's, or the current
    /// thread's once the main thread has exited.
    pub(crate) fn leader_name(&self) -> [u8; 16] {
        self.leader().name
    }

    /// The main thread, or, once it has exited, the current one: what
    /// `/proc/self` describes.
    pub(crate) fn leader(&self) -> &Thread {
        self.threads
            .get(&self.ids.pid)
            .unwrap_or_else(|| self.thread())
    }

    /// Adds a thread that starts with a copy of the current thread's
    /// signal mask and name, and returns its ID.
    pub(crate) fn add_thread(&mut self, clear_child_tid: u64) -> Tid {
        while self.next_tid == 0 || self.threads.contains_key(&self.next_tid) {
            self.next_tid = self.next_tid.wrapping_add(1);
        }
        let tid = self.next_tid;
        self.next_tid = tid.wrapping_add(1);
        let parent = self.thread();
        let thread = Thread {
            signals: parent.signals.inherit(),
            name: parent.name,
            no_new_privs: parent.no_new_privs,
            nice: parent.nice,
            clear_child_tid,
            restart: None,
        };
        self.threads.insert(tid, thread);
        tid
    }

    /// Forgets a thread `clone` created that the runtime could not start,
    /// before it ran: the creator's call then fails.
    pub fn abandon_thread(&mut self, tid: Tid) {
        assert_ne!(tid, self.current, "a running thread cannot be abandoned");
        self.threads.remove(&tid);
    }

    /// Removes the current thread, which has exited.
    pub(crate) fn remove_current_thread(&mut self) {
        self.threads.remove(&self.current);
        self.blocked.remove(&self.current);
        self.kicks.retain(|&tid| tid != self.current);
    }

    /// Records that the current thread sleeps on `waiter`.
    pub(crate) fn block_on(&mut self, waiter: &Arc<Waiter>) {
        self.blocked.insert(self.current, Arc::clone(waiter));
    }

    /// Records that the current thread's sleep is over.
    pub(crate) fn unblock(&mut self) {
        self.blocked.remove(&self.current);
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

    /// Provides a read-only file at absolute guest path `path`, in place of
    /// anything the root has there, as an init process would create one
    /// (such as Android's `/dev/__properties__`).
    pub fn provide_file(&mut self, path: &[u8], contents: Arc<[u8]>) {
        self.provided.insert(path.to_vec(), contents);
    }

    /// Makes `service` take the datagrams sent to the socket path `path`
    /// (canonical in the guest), as Android's `logd` takes log records at
    /// `/dev/socket/logdw`.
    pub fn serve_datagrams(&mut self, path: &[u8], service: Arc<dyn DatagramService>) {
        self.unix_names.serve(Name::Path(path.to_vec()), service);
    }

    /// A file provided with [`Process::provide_file`].
    pub(crate) fn provided_file(&self, path: &[u8]) -> Option<&Arc<[u8]>> {
        self.provided.get(path)
    }

    /// The initial stack pointer, as `/proc/self/stat` reports it.
    pub fn start_stack(&self) -> u64 {
        self.start_stack
    }

    /// Sets the next thread ID to try, for tests of ID allocation.
    #[cfg(test)]
    pub(crate) fn next_tid_for_test(&mut self, tid: Tid) {
        self.next_tid = tid;
    }

    /// Changes the user and group IDs, for tests of root-only behavior.
    #[cfg(test)]
    pub(crate) fn set_ids_for_test(&mut self, id: u32) {
        self.ids.uid = id;
        self.ids.gid = id;
    }

    /// `argv` as `/proc/self/cmdline` shows it.
    pub fn cmdline(&self) -> &[u8] {
        &self.cmdline
    }

    /// Loads the program at guest path `path` (and its interpreter) into the
    /// address space, which must be empty apart from reserved regions.
    pub fn execve(&mut self, path: &[u8], exec: &ExecArgs<'_>) -> Result<Loaded, LoadError> {
        let resolved = self
            .root
            .resolve(&self.cwd, path, Follow::Yes)
            .map_err(LoadError::Read)?;
        let image = read_executable(&resolved.host).map_err(LoadError::Read)?;
        let root = &self.root;
        let mut read_interpreter = |interpreter: &str| {
            let resolved = root.resolve(b"/", interpreter.as_bytes(), Follow::Yes)?;
            read_executable(&resolved.host)
        };
        let loaded = loader::load(
            &mut self.mm,
            &Exec {
                image: &image,
                path,
                args: exec.args,
                env: exec.env,
                aux: AuxInfo {
                    uid: self.ids.uid,
                    gid: self.ids.gid,
                    hwcap: exec.hwcap,
                },
                random: exec.random,
            },
            &mut read_interpreter,
        )?;
        // Linux names the thread after the file's last path component.
        let base = resolved
            .guest
            .rsplit(|&b| b == b'/')
            .next()
            .unwrap_or_default();
        let len = base.len().min(15);
        let mut name = [0; 16];
        name[..len].copy_from_slice(&base[..len]);
        self.thread_mut().name = name;
        self.exe = resolved.guest;
        self.cmdline = exec
            .args
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        self.start_stack = loaded.stack_pointer;
        self.sigreturn_trampoline = loaded.sigreturn_trampoline;
        Ok(loaded)
    }
}

/// Reads an executable file, which must be a regular file.
fn read_executable(host: &std::path::Path) -> Result<Vec<u8>, Errno> {
    let metadata = std::fs::metadata(host).map_err(|e| Errno::from_io(&e))?;
    if !metadata.is_file() {
        return Err(Errno::EACCES);
    }
    std::fs::read(host).map_err(|e| Errno::from_io(&e))
}
