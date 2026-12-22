//! Control groups: a cgroup v2 hierarchy that keeps track of which process
//! is in which group, and of nothing else.
//!
//! Android puts each app's processes in a group of their own
//! (`/sys/fs/cgroup/uid_<uid>/pid_<pid>`), to find and stop them all later.
//! Threads run where macOS schedules them, so there are no controllers: a
//! group limits nothing, and `cgroup.controllers` is empty. `cgroup.freeze`
//! and `cgroup.kill` are not there, as in kernels before they were added.
//!
//! The file system is a host directory, as a tmpfs is, with a directory for
//! each group and an empty file for each of its control files. Names,
//! owners and modes are thus the host's, as any other file's; only what a
//! control file reads and writes is made here ([`ControlFile`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;
use crate::fs::{DEFAULT_POLLMASK, OpenFlags, Resolved, Tmpfs};
use crate::wait::{WaitQueue, Waiter, events};

/// What `poll` reports, besides that it is ready, for a control file that
/// changed since it was last read, as kernfs does.
const CHANGED: u32 = events::PRI | events::ERR;

/// A group's control files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Control {
    /// The controllers a group may use: none.
    Controllers,
    /// Whether any process is in the group or one below it.
    Events,
    /// The processes in the group; a write moves one there.
    Procs,
    /// The controllers the groups below may use: none.
    Subtree,
}

impl Control {
    const ALL: [Self; 4] = [Self::Controllers, Self::Events, Self::Procs, Self::Subtree];

    fn name(self) -> &'static str {
        match self {
            Self::Controllers => "cgroup.controllers",
            Self::Events => "cgroup.events",
            Self::Procs => "cgroup.procs",
            Self::Subtree => "cgroup.subtree_control",
        }
    }
}

/// A group.
#[derive(Debug, Default)]
struct Group {
    /// Tells it from a later one of the same name.
    id: u64,
    /// Whether a process is in it or below it.
    populated: bool,
    /// How often `populated` changed.
    changes: u64,
    /// Who waits for it to change.
    queue: WaitQueue,
}

/// The groups by path from the root, whose own is empty, and each live
/// process's.
#[derive(Debug)]
struct State {
    groups: BTreeMap<PathBuf, Group>,
    members: BTreeMap<u32, PathBuf>,
    next_id: u64,
}

impl State {
    /// Brings each group's `populated` up to date, waking who waits for it.
    fn settle(&mut self) {
        for (path, group) in &mut self.groups {
            let populated = self.members.values().any(|at| at.starts_with(path));
            if populated != group.populated {
                group.populated = populated;
                group.changes += 1;
                group.queue.notify(CHANGED);
            }
        }
    }
}

/// The hierarchy of one guest system.
#[derive(Debug)]
pub struct Cgroups {
    /// Its file system, once something mounts it.
    fs: Mutex<Option<Arc<Tmpfs>>>,
    /// Taken after a process's lock.
    state: Mutex<State>,
}

impl Default for Cgroups {
    fn default() -> Self {
        Self {
            fs: Mutex::default(),
            state: Mutex::new(State {
                groups: BTreeMap::from([(PathBuf::new(), Group::default())]),
                members: BTreeMap::new(),
                next_id: 1,
            }),
        }
    }
}

/// Every update leaves what these locks guard consistent.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Makes the control files `controls` in the host directory `dir`, and
/// gives their paths.
fn make_controls(dir: &Path, controls: &[Control]) -> Result<Vec<PathBuf>, Errno> {
    let make = |control: &Control| {
        let path = dir.join(control.name());
        std::fs::write(&path, b"").map_err(|e| Errno::from_io(&e))?;
        Ok(path)
    };
    controls.iter().map(make).collect()
}

impl Cgroups {
    /// The file system, the same one each time, as every mount of cgroup v2
    /// shows the one hierarchy.
    ///
    /// # Errors
    ///
    /// Its host directory cannot be made.
    pub fn file_system(&self) -> Result<Arc<Tmpfs>, Errno> {
        let mut fs = lock(&self.fs);
        if let Some(fs) = &*fs {
            return Ok(Arc::clone(fs));
        }
        let made = Tmpfs::cgroup()?;
        // The root group has no events: it is always populated.
        let controls = [Control::Controllers, Control::Procs, Control::Subtree];
        make_controls(made.host(), &controls)?;
        Ok(Arc::clone(fs.insert(made)))
    }

    /// The path from the root group of the host path `host`, if it is in
    /// the file system.
    fn within(&self, host: &Path) -> Option<PathBuf> {
        let fs = lock(&self.fs);
        let path = host.strip_prefix(fs.as_ref()?.host()).ok()?;
        Some(path.to_path_buf())
    }

    /// `EPERM` if the host path `host` is in the file system, where only
    /// directories can be made and removed.
    pub(crate) fn check_names_change(&self, host: &Path) -> Result<(), Errno> {
        match self.within(host) {
            Some(_) => Err(Errno::EPERM),
            None => Ok(()),
        }
    }

    /// Makes the new host directory `host` a group, if it is in the file
    /// system, and gives the host paths of the control files made in it.
    ///
    /// # Errors
    ///
    /// Its control files cannot be made: the directory is gone again.
    pub fn made_directory(&self, host: &Path) -> Result<Vec<PathBuf>, Errno> {
        let Some(path) = self.within(host) else {
            return Ok(Vec::new());
        };
        let controls = make_controls(host, &Control::ALL).inspect_err(|_| {
            let _ = std::fs::remove_dir_all(host);
        })?;
        let mut state = lock(&self.state);
        let id = state.next_id;
        state.next_id += 1;
        let group = Group {
            id,
            ..Group::default()
        };
        state.groups.insert(path, group);
        Ok(controls)
    }

    /// Takes away the group whose host directory is `host`, leaving the
    /// directory empty for its caller to remove. Does nothing if it is not
    /// a group's.
    ///
    /// # Errors
    ///
    /// `EBUSY` if a process is in it, or a group below it.
    pub(crate) fn remove(&self, host: &Path) -> Result<(), Errno> {
        let Some(path) = self.within(host) else {
            return Ok(());
        };
        let mut state = lock(&self.state);
        if !state.groups.contains_key(&path) {
            return Ok(());
        }
        let below = |other: &PathBuf| *other != path && other.starts_with(&path);
        if path.as_os_str().is_empty()
            || state.members.values().any(|at| *at == path)
            || state.groups.keys().any(below)
        {
            return Err(Errno::EBUSY);
        }
        for control in Control::ALL {
            std::fs::remove_file(host.join(control.name())).map_err(|e| Errno::from_io(&e))?;
        }
        if let Some(mut group) = state.groups.remove(&path) {
            group.queue.notify(CHANGED);
        }
        Ok(())
    }

    /// Opens the file at `at` for process `opener`, or gives `None` if it
    /// is a directory or outside the file system, and opens as any other.
    ///
    /// # Errors
    ///
    /// `EACCES` to make a file: there are only the control files.
    pub(crate) fn open(
        self: &Arc<Self>,
        at: &Resolved,
        flags: OpenFlags,
        opener: u32,
    ) -> Result<Option<ControlFile>, Errno> {
        let Some(path) = self.within(&at.host) else {
            return Ok(None);
        };
        if at.host.symlink_metadata().is_err() {
            return if flags.has(OpenFlags::CREAT) {
                Err(Errno::EACCES)
            } else {
                Err(Errno::ENOENT)
            };
        }
        let control = Control::ALL
            .into_iter()
            .find(|c| path.file_name().is_some_and(|name| name == c.name()));
        let Some(control) = control.filter(|_| !flags.has(OpenFlags::PATH)) else {
            return Ok(None);
        };
        if flags.has(OpenFlags::CREAT) && flags.has(OpenFlags::EXCL) {
            return Err(Errno::EEXIST);
        }
        if flags.has(OpenFlags::DIRECTORY) {
            return Err(Errno::ENOTDIR);
        }
        let group = path.parent().expect("a file's").to_path_buf();
        let state = lock(&self.state);
        let Group { id, changes, .. } = *state.groups.get(&group).ok_or(Errno::ENODEV)?;
        drop(state);
        Ok(Some(ControlFile {
            cgroups: Arc::clone(self),
            guest: at.guest.clone(),
            group,
            id,
            control,
            opener,
            reading: Mutex::new(Reading {
                contents: Vec::new(),
                offset: 0,
                seen: changes,
            }),
        }))
    }

    /// Puts the new process `pid` in the group of its parent `ppid`, or in
    /// the root group if that has none.
    pub(crate) fn enter(&self, pid: u32, ppid: u32) {
        let mut state = lock(&self.state);
        let group = state.members.get(&ppid).cloned().unwrap_or_default();
        state.members.insert(pid, group);
        state.settle();
    }

    /// Takes process `pid`, which is gone, out of its group.
    pub(crate) fn leave(&self, pid: u32) {
        let mut state = lock(&self.state);
        state.members.remove(&pid);
        state.settle();
    }

    /// `/proc/<pid>/cgroup`, or `None` if there is no live process `pid`.
    pub(crate) fn membership(&self, pid: u32) -> Option<Vec<u8>> {
        use std::os::unix::ffi::OsStrExt as _;
        let state = lock(&self.state);
        let group = state.members.get(&pid)?;
        Some([b"0::/", group.as_os_str().as_bytes(), b"\n"].concat())
    }
}

/// What a descriptor on a control file has read.
#[derive(Debug)]
struct Reading {
    contents: Vec<u8>,
    offset: usize,
    /// The group's `changes` when it was last read from the start, or
    /// opened.
    seen: u64,
}

/// An open control file.
#[derive(Debug)]
pub struct ControlFile {
    cgroups: Arc<Cgroups>,
    guest: Vec<u8>,
    group: PathBuf,
    id: u64,
    control: Control,
    /// The process that opened it, which a written 0 means.
    opener: u32,
    reading: Mutex<Reading>,
}

impl ControlFile {
    /// Its guest path.
    pub fn path(&self) -> &[u8] {
        &self.guest
    }

    /// Runs `f` on the group, or fails with `ENODEV` if it is gone.
    fn with_group<T>(
        &self,
        f: impl FnOnce(&mut Group, &BTreeMap<u32, PathBuf>) -> T,
    ) -> Result<T, Errno> {
        let mut state = lock(&self.cgroups.state);
        let State {
            groups, members, ..
        } = &mut *state;
        let group = groups.get_mut(&self.group).filter(|g| g.id == self.id);
        Ok(f(group.ok_or(Errno::ENODEV)?, members))
    }

    /// Its contents now, and the group's `changes` with them.
    fn contents(&self) -> Result<(Vec<u8>, u64), Errno> {
        self.with_group(|group, members| {
            let contents = match self.control {
                Control::Controllers | Control::Subtree => String::new(),
                Control::Events => format!("populated {}\n", u8::from(group.populated)),
                Control::Procs => members
                    .iter()
                    .filter(|(_, at)| **at == self.group)
                    .map(|(pid, _)| format!("{pid}\n"))
                    .collect(),
            };
            (contents.into_bytes(), group.changes)
        })
    }

    /// Reads from the file offset: what the file held when it was read from
    /// the start.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut reading = lock(&self.reading);
        if reading.offset == 0 {
            (reading.contents, reading.seen) = self.contents()?;
        }
        let len = copy(&reading.contents, reading.offset, buf);
        reading.offset += len;
        Ok(len)
    }

    /// Reads at `offset`, leaving the file offset alone.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let (contents, changes) = self.contents()?;
        lock(&self.reading).seen = changes;
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        Ok(copy(&contents, offset, buf))
    }

    /// Writes `data`, whole: to `cgroup.procs`, the ID of a process to move
    /// to the group.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        let text = std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?.trim();
        match self.control {
            Control::Procs => {
                let pid = match text.parse().map_err(|_| Errno::EINVAL)? {
                    0 => self.opener,
                    pid => pid,
                };
                let mut state = lock(&self.cgroups.state);
                let group = state.groups.get(&self.group);
                group.filter(|g| g.id == self.id).ok_or(Errno::ENODEV)?;
                *state.members.get_mut(&pid).ok_or(Errno::ESRCH)? = self.group.clone();
                state.settle();
            }
            // No controller has a name to turn on or off.
            Control::Subtree if text.is_empty() => {}
            _ => return Err(Errno::EINVAL),
        }
        Ok(data.len())
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        let seen = lock(&self.reading).seen;
        let changed = match self.with_group(|group, _| group.changes != seen) {
            Ok(changed) => changed && self.control == Control::Events,
            Err(_) => true,
        };
        if changed {
            DEFAULT_POLLMASK + CHANGED
        } else {
            DEFAULT_POLLMASK
        }
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.watch(waiter, wanted);
        if self.poll() & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        // A group that is gone changes no more.
        let _ = self.with_group(|group, _| group.queue.add(waiter, wanted));
    }
}

/// Copies what `contents` has from `offset` to `buf`, and says how much.
fn copy(contents: &[u8], offset: usize, buf: &mut [u8]) -> usize {
    let rest = contents.get(offset..).unwrap_or_default();
    let len = rest.len().min(buf.len());
    buf[..len].copy_from_slice(&rest[..len]);
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use crate::kernel::{ExitStatus, Kernel};
    use crate::process::{Identity, Process};
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret, run_blocking};
    use crate::syscall::{SyscallError, SyscallResult};

    const CWD: u64 = (-100i64).cast_unsigned();
    const RDWR: u64 = 2;
    const REMOVEDIR: u64 = 0x200;

    /// A root process with the hierarchy at `/cg`.
    struct Guest {
        kernel: Arc<Kernel>,
        p: Process,
        scratch: u64,
        dir: TempDir,
    }

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            std::fs::create_dir(dir.path().join("cg")).unwrap();
            let kernel = Kernel::new();
            let (mut p, scratch) = process_of(&kernel, IDS, dir.path());
            p.set_ids_for_test(0);
            kernel.cgroups().enter(IDS.pid, 1);
            let mut g = Self {
                kernel,
                p,
                scratch,
                dir,
            };
            let (at, kind) = (g.string(0, "/cg"), g.string(1, "cgroup2"));
            assert_eq!(g.p.syscall(nr::MOUNT, [0, at, kind, 0, 0, 0]), ret(0));
            g
        }

        fn string(&mut self, slot: u64, s: &str) -> u64 {
            let at = self.scratch + slot * 256;
            let bytes = [s.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(at, &bytes).unwrap();
            at
        }

        fn at(
            &mut self,
            number: u64,
            path: &str,
            rest: [u64; 2],
        ) -> Result<SyscallResult, SyscallError> {
            let path = self.string(0, path);
            self.p.syscall(number, [CWD, path, rest[0], rest[1], 0, 0])
        }

        fn mkdir(&mut self, path: &str) {
            assert_eq!(self.at(nr::MKDIRAT, path, [0o755, 0]), ret(0), "{path}");
        }

        fn open(&mut self, path: &str) -> u64 {
            match self.at(nr::OPENAT, path, [RDWR, 0]) {
                Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
                other => panic!("{path}: {other:?}"),
            }
        }

        fn write(&mut self, fd: u64, data: &str) -> Result<SyscallResult, SyscallError> {
            let at = self.string(2, data);
            let len = data.len() as u64;
            self.p.syscall(nr::WRITE, [fd, at, len, 0, 0, 0])
        }

        /// What `read` (or `pread64` at `offset`) gives.
        fn read(&mut self, fd: u64, offset: Option<u64>) -> String {
            let at = self.scratch + 1024;
            let call = match offset {
                None => self.p.syscall(nr::READ, [fd, at, 256, 0, 0, 0]),
                Some(offset) => self.p.syscall(nr::PREAD64, [fd, at, 256, offset, 0, 0]),
            };
            let Ok(SyscallResult::Return(len)) = call else {
                panic!("{call:?}")
            };
            let mut buf = vec![0; usize::try_from(len).unwrap()];
            self.p.mm.read_user(at, &mut buf).unwrap();
            String::from_utf8(buf).unwrap()
        }

        fn cat(&mut self, path: &str) -> String {
            let flags = if path.starts_with("/proc") { 0 } else { RDWR };
            let Ok(SyscallResult::Return(fd)) = self.at(nr::OPENAT, path, [flags, 0]) else {
                panic!("{path}: not opened")
            };
            let text = self.read(fd, None);
            self.p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]).unwrap();
            text
        }

        /// `poll`'s events on `fd` for `POLLPRI`, waiting up to `ms`.
        fn poll(&mut self, fd: u64, ms: u64) -> u16 {
            let (at, time) = (self.scratch + 2048, self.scratch + 2064);
            let entry = fd | (u64::from(events::PRI) << 32);
            self.p.mm.write_user(at, &entry.to_le_bytes()).unwrap();
            let nanos = (ms * 1_000_000).to_le_bytes();
            let timeout = [[0; 8], nanos].concat();
            self.p.mm.write_user(time, &timeout).unwrap();
            run_blocking(&mut self.p, nr::PPOLL, [at, 1, time, 0, 0, 0]).unwrap();
            let mut revents = [0; 2];
            self.p.mm.read_user(at + 6, &mut revents).unwrap();
            u16::from_le_bytes(revents)
        }
    }

    /// `POLLPRI` and `POLLERR`, which come together.
    const PRI_ERR: u16 = 0x0a;

    #[test]
    fn a_process_moves_and_is_listed() {
        let mut g = Guest::new();
        assert_eq!(g.cat("/proc/self/cgroup"), "0::/\n");
        assert_eq!(g.cat("/cg/cgroup.procs"), "4242\n");
        g.mkdir("/cg/uid_1");
        g.mkdir("/cg/uid_1/pid_2");
        let procs = g.open("/cg/uid_1/pid_2/cgroup.procs");
        assert_eq!(g.read(procs, None), "");
        assert_eq!(g.write(procs, "4242\n"), ret(5));
        assert_eq!(g.read(procs, None), "4242\n", "nothing was read yet");
        assert_eq!(g.read(procs, None), "", "the end");
        assert_eq!(g.read(procs, Some(2)), "42\n");
        assert_eq!(g.cat("/cg/cgroup.procs"), "");
        assert_eq!(g.cat("/cg/uid_1/cgroup.procs"), "", "only its own");
        assert_eq!(g.cat("/proc/self/cgroup"), "0::/uid_1/pid_2\n");
        assert_eq!(g.cat("/proc/4242/cgroup"), "0::/uid_1/pid_2\n");
        assert_eq!(
            g.at(nr::OPENAT, "/proc/77/cgroup", [0, 0]),
            err(Errno::ENOENT)
        );
        // 0 is whoever opened the file.
        let top = g.open("/cg/cgroup.procs");
        assert_eq!(g.write(top, "0"), ret(1));
        assert_eq!(g.cat("/proc/self/cgroup"), "0::/\n");
        assert_eq!(g.write(top, "77"), err(Errno::ESRCH));
        assert_eq!(g.write(top, "x"), err(Errno::EINVAL));
        assert_eq!(g.write(top, ""), ret(0));
    }

    #[test]
    fn children_start_in_their_parents_group_and_leave_as_they_exit() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        let procs = g.open("/cg/a/cgroup.procs");
        assert_eq!(g.write(procs, "4242"), ret(4));
        let ids = Identity {
            pid: 50,
            ppid: IDS.pid,
            ..IDS
        };
        let (child, _) = process_of(&g.kernel, ids, g.dir.path());
        let child = g.kernel.add(child).unwrap();
        assert_eq!(g.cat("/cg/a/cgroup.procs"), "50\n4242\n");
        assert_eq!(g.cat("/proc/50/cgroup"), "0::/a\n");
        g.kernel.record_exit(50, ExitStatus::Exited(0));
        assert_eq!(g.cat("/cg/a/cgroup.procs"), "4242\n");
        drop(child);

        // One dropped without exiting leaves too.
        let (other, _) = process_of(&g.kernel, ids, g.dir.path());
        drop(g.kernel.add(other).unwrap());
        assert_eq!(g.cat("/cg/a/cgroup.procs"), "4242\n");
    }

    #[test]
    fn events_tell_when_a_group_empties() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        g.mkdir("/cg/a/b");
        g.mkdir("/cg/ab");
        g.kernel.cgroups().enter(50, 1);
        let (above, below) = (
            g.open("/cg/a/cgroup.events"),
            g.open("/cg/a/b/cgroup.events"),
        );
        assert_eq!(g.read(above, Some(0)), "populated 0\n");
        assert_eq!(g.poll(above, 0), 0);
        let procs = g.open("/cg/a/b/cgroup.procs");
        assert_eq!(g.write(procs, "50"), ret(2));
        for fd in [above, below] {
            assert_eq!(g.poll(fd, 0), PRI_ERR);
            assert_eq!(g.read(fd, Some(0)), "populated 1\n");
            assert_eq!(g.poll(fd, 0), 0, "seen");
        }
        assert_eq!(g.cat("/cg/ab/cgroup.events"), "populated 0\n");
        assert_eq!(g.poll(procs, 0), 0, "only events change");
        // A wait hears of the exit.
        let cgroups = Arc::clone(g.kernel.cgroups());
        let exit = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            cgroups.leave(50);
        });
        let start = std::time::Instant::now();
        assert_eq!(g.poll(above, 999), PRI_ERR);
        assert!(start.elapsed() < std::time::Duration::from_millis(900));
        exit.join().unwrap();
        assert_eq!(g.read(above, None), "populated 0\n");
    }

    #[test]
    fn a_wait_wakes_at_once_only_for_what_changed() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        let fd = g.open("/cg/a/cgroup.events");
        let file = Arc::clone(g.p.fds.get(usize::try_from(fd).unwrap()).unwrap());
        assert_eq!(file.path(), b"/cg/a/cgroup.events");
        let mode = &file.stat(crate::fs::IdMap::Identity).unwrap()[16..20];
        assert_eq!(mode, 0o100_644u32.to_le_bytes());
        assert_eq!(file.poll(), 0x145, "ready, as any file");
        let waiter = Arc::new(Waiter::new());
        file.wait(&waiter, events::PRI);
        assert_eq!(waiter.ended(), None);
        let procs = g.open("/cg/a/cgroup.procs");
        assert_eq!(g.write(procs, "4242"), ret(4));
        assert!(waiter.ended().is_some(), "told");
        assert_eq!(file.poll(), 0x145 | 0x0a);
        // Changed before the wait began.
        let late = Arc::new(Waiter::new());
        file.wait(&late, events::PRI);
        assert!(late.ended().is_some());
        let edge = Arc::new(Waiter::new());
        file.watch(&edge, events::PRI);
        assert_eq!(edge.ended(), None, "only what comes next");
    }

    #[test]
    fn groups_in_use_stay() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        g.mkdir("/cg/a/b");
        let rmdir = |g: &mut Guest, path: &str| g.at(nr::UNLINKAT, path, [REMOVEDIR, 0]);
        let procs = g.open("/cg/a/b/cgroup.procs");
        assert_eq!(g.write(procs, "4242"), ret(4));
        assert_eq!(rmdir(&mut g, "/cg/a/b"), err(Errno::EBUSY), "a process");
        let top = g.open("/cg/cgroup.procs");
        assert_eq!(g.write(top, "4242"), ret(4));
        assert_eq!(rmdir(&mut g, "/cg/a"), err(Errno::EBUSY), "a group");
        assert_eq!(rmdir(&mut g, "/cg"), err(Errno::EBUSY));
        assert_eq!(
            rmdir(&mut g, "/cg/a/cgroup.procs"),
            err(Errno::ENOTDIR),
            "a file"
        );
        assert_eq!(rmdir(&mut g, "/cg/a/b"), ret(0));
        assert_eq!(rmdir(&mut g, "/cg/a/b"), err(Errno::ENOENT));
        // What was open is of the group that is gone, whatever comes after.
        g.mkdir("/cg/a/b");
        assert_eq!(g.write(procs, "4242"), err(Errno::ENODEV));
        assert_eq!(g.poll(procs, 0), PRI_ERR);
        assert_eq!(rmdir(&mut g, "/cg/a/b"), ret(0));
        assert_eq!(rmdir(&mut g, "/cg/a"), ret(0));
    }

    #[test]
    fn only_groups_are_made_and_removed() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        const CREAT: u64 = 0o100;
        const EXCL: u64 = 0o200;
        const DIRECTORY: u64 = 0o4_0000;
        for (path, flags, errno) in [
            ("/cg/a/new", CREAT, Errno::EACCES),
            ("/cg/a/new", 0, Errno::ENOENT),
            ("/cg/a/cgroup.procs", CREAT | EXCL, Errno::EEXIST),
            ("/cg/a/cgroup.procs", DIRECTORY, Errno::ENOTDIR),
            ("/cg/a/cgroup.freeze", 0, Errno::ENOENT),
            ("/cg/cgroup.events", 0, Errno::ENOENT),
        ] {
            assert_eq!(g.at(nr::OPENAT, path, [flags, 0o644]), err(errno), "{path}");
        }
        let link = g.string(3, "/cg/a/l");
        let file = g.string(4, "/cg/a/cgroup.procs");
        let out = g.string(5, "/out");
        assert_eq!(
            g.p.syscall(nr::SYMLINKAT, [out, CWD, link, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            g.p.syscall(nr::UNLINKAT, [CWD, file, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            g.p.syscall(nr::RENAMEAT2, [CWD, file, CWD, out, 0, 0]),
            err(Errno::EPERM)
        );
        // Creating what is there opens it.
        let there = g.at(nr::OPENAT, "/cg/a/cgroup.procs", [CREAT, 0o644]);
        assert!(matches!(there, Ok(SyscallResult::Return(fd)) if fd < 1024));
        let excl = g.at(nr::OPENAT, "/cg/a/cgroup.procs", [EXCL, 0]);
        assert!(matches!(excl, Ok(SyscallResult::Return(fd)) if fd < 1024));
        // The group itself opens as a directory; its files say nothing of
        // controllers.
        let dir = g.at(nr::OPENAT, "/cg/a", [DIRECTORY, 0]);
        assert!(matches!(dir, Ok(SyscallResult::Return(fd)) if fd < 1024));
        assert_eq!(g.cat("/cg/a/cgroup.controllers"), "");
        let control = g.open("/cg/a/cgroup.subtree_control");
        assert_eq!(g.write(control, "\n"), ret(1));
        assert_eq!(g.write(control, "+memory"), err(Errno::EINVAL));
        let events = g.open("/cg/a/cgroup.events");
        assert_eq!(g.write(events, "1"), err(Errno::EINVAL));
        // pread's own checks.
        let at = g.scratch;
        assert_eq!(
            g.p.syscall(nr::PREAD64, [events, at, 9, u64::MAX, 0, 0]),
            err(Errno::EINVAL)
        );
        let Ok(SyscallResult::Return(write_only)) = g.at(nr::OPENAT, "/cg/a/cgroup.procs", [1, 0])
        else {
            panic!("not opened")
        };
        assert_eq!(
            g.p.syscall(nr::PREAD64, [write_only, at, 9, 0, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn every_mount_shows_the_one_hierarchy() {
        let mut g = Guest::new();
        g.mkdir("/cg/a");
        std::fs::create_dir(g.dir.path().join("a b")).unwrap();
        let (at, kind) = (g.string(0, "/a b"), g.string(1, "cgroup2"));
        assert_eq!(g.p.syscall(nr::MOUNT, [0, at, kind, 0, 0, 0]), ret(0));
        assert_eq!(g.cat("/a b/a/cgroup.events"), "populated 0\n");
        let plain = Tmpfs::new(0o755).unwrap();
        g.p.root()
            .mount(b"/t", plain.host().into(), Some(Arc::clone(&plain)));
        g.p.root().mount(b"/t/x", g.dir.path().into(), None);
        let mounts = "rootfs / rootfs rw 0 0\n\
                      cgroup2 /cg cgroup2 rw 0 0\n\
                      cgroup2 /a\\040b cgroup2 rw 0 0\n\
                      tmpfs /t tmpfs rw 0 0\n\
                      rootfs /t/x rootfs rw 0 0\n";
        assert_eq!(g.cat("/proc/mounts"), mounts);
        assert_eq!(g.cat("/proc/self/mounts"), mounts);
        assert!(g.cat("/proc/cgroups").starts_with("#subsys_name\t"));
    }
}
