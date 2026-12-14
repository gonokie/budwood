//! What Linux shares between processes: the process table, the names Unix
//! sockets are bound to, and the services and files the runtime provides
//! to every process.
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

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};

use crate::fs::{DatagramService, Name, Namespace};
use crate::process::Process;

/// What every process of one guest system shares.
#[derive(Debug, Default)]
pub struct Kernel {
    /// The live processes by ID. Whoever runs a process owns it; the table
    /// does not keep it alive.
    processes: Mutex<BTreeMap<u32, Weak<Mutex<Process>>>>,
    /// The names Unix sockets are bound to, and the sockets in messages.
    names: Mutex<Namespace>,
    /// Read-only files the runtime provides, by canonical guest path.
    provided: RwLock<BTreeMap<Vec<u8>, Arc<[u8]>>>,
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
        let pid = process.ids().pid;
        let mut processes = lock(&self.processes);
        if processes.get(&pid).is_some_and(|p| p.strong_count() > 0) {
            return Err(PidInUse(pid));
        }
        let process = Arc::new(Mutex::new(process));
        processes.insert(pid, Arc::downgrade(&process));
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

    /// Makes `contents` the file at the canonical guest path `path`, in
    /// place of anything the root has there, as an init process would
    /// create one (such as Android's `/dev/__properties__`).
    pub fn provide_file(&self, path: &[u8], contents: Arc<[u8]>) {
        write(&self.provided).insert(path.to_vec(), contents);
    }

    /// A file provided with [`Kernel::provide_file`].
    pub(crate) fn provided_file(&self, path: &[u8]) -> Option<Arc<[u8]>> {
        read(&self.provided).get(path).cloned()
    }

    /// Makes `service` take the datagrams sent to the socket path `path`
    /// (canonical in the guest), as Android's `logd` takes log records at
    /// `/dev/socket/logdw`.
    pub fn serve_datagrams(&self, path: &[u8], service: Arc<dyn DatagramService>) {
        self.names().serve(Name::Path(path.to_vec()), service);
    }

    /// The names Unix sockets are bound to.
    pub(crate) fn names(&self) -> MutexGuard<'_, Namespace> {
        lock(&self.names)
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
}
