//! A guest process: its address space, files and identity.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::errno::Errno;
use crate::fs::{FdTable, Follow, OpenFile, Root};
use crate::loader::{self, AuxInfo, Exec, LoadError, Loaded};
use crate::mm::AddressSpace;
use crate::syscall::{Limits, SignalState};

/// Who a process is. The runtime reports its own host IDs, so tools such as
/// `ps` agree with the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// Process ID (also the thread ID of its only thread).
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

/// A single-threaded guest process.
#[derive(Debug)]
pub struct Process {
    /// The address space.
    pub mm: AddressSpace,
    ids: Identity,
    root: Root,
    cwd: Vec<u8>,
    pub(crate) fds: FdTable,
    pub(crate) signals: SignalState,
    /// The thread name (`PR_SET_NAME`), NUL-padded.
    pub(crate) name: [u8; 16],
    /// The file mode creation mask.
    pub(crate) umask: u32,
    /// Resource limits.
    pub(crate) limits: Limits,
    /// The nice value, -20 to 19.
    pub(crate) nice: i32,
    /// Where the initial stack pointer was: `startstack` in
    /// `/proc/self/stat`.
    start_stack: u64,
    exe: Vec<u8>,
    /// `argv`, each argument NUL-terminated, as `/proc/self/cmdline` shows.
    cmdline: Vec<u8>,
    /// Read-only files the runtime provides, by canonical guest path.
    provided: BTreeMap<Vec<u8>, Arc<[u8]>>,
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
                fds.insert_at(fd.try_into().expect("small"), Arc::new(file), false)?;
            }
        }
        Ok(Self {
            mm,
            ids,
            root,
            cwd: cwd.guest,
            fds,
            signals: SignalState::default(),
            name: [0; 16],
            umask: 0o022,
            limits: Limits::default(),
            nice: 0,
            start_stack: 0,
            exe: Vec::new(),
            cmdline: Vec::new(),
            provided: BTreeMap::new(),
        })
    }

    /// The process's identity.
    pub fn ids(&self) -> Identity {
        self.ids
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

    /// A file provided with [`Process::provide_file`].
    pub(crate) fn provided_file(&self, path: &[u8]) -> Option<&Arc<[u8]>> {
        self.provided.get(path)
    }

    /// The initial stack pointer, as `/proc/self/stat` reports it.
    pub fn start_stack(&self) -> u64 {
        self.start_stack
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
        self.name = [0; 16];
        let len = base.len().min(15);
        self.name[..len].copy_from_slice(&base[..len]);
        self.exe = resolved.guest;
        self.cmdline = exec
            .args
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect();
        self.start_stack = loaded.stack_pointer;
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
