//! `inotify_init1`, `inotify_add_watch` and `inotify_rm_watch`, and the
//! events guests' changes raise (see [`crate::fs::inotify`]).
//!
//! Each change to the namespace is told to the instances watching: a name
//! made, removed or moved in a directory, and a file deleted or moved
//! itself. What is done to a file's contents raises nothing yet.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::sync::Arc;

use super::SysResult;
use super::objects::creation_flags;
use crate::errno::Errno;
use crate::fs::inotify::{
    IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_ISDIR, IN_MOVE_SELF,
    IN_MOVED_FROM, IN_MOVED_TO, IN_ONLYDIR,
};
use crate::fs::{
    Description, FileId, Follow, Inotify, Object, OpenFlags, fd_arg, file_id, host_stat,
};
use crate::process::Process;

/// `IN_CLOEXEC` and `IN_NONBLOCK`, which `inotify_init1` takes.
const INIT_FLAGS: u32 = OpenFlags::CLOEXEC | OpenFlags::NONBLOCK;

/// `FIONREAD`: how many bytes a read would take.
pub(super) const FIONREAD: u64 = 0x541b;

/// A host file as inotify knows it, from its `lstat`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Entry {
    id: FileId,
    is_dir: bool,
    /// Its links: a file with others left is not deleted by an unlink.
    links: u32,
}

impl Entry {
    /// The file at `host`, if there is one.
    pub(super) fn at(host: &Path) -> Option<Self> {
        let st = host_stat(host, false).ok()?;
        let (_, _, links, _, _) = crate::platform::stat_fields(&st);
        Some(Self {
            id: file_id(&st),
            is_dir: st.st_mode & libc::S_IFMT == libc::S_IFDIR,
            links,
        })
    }

    fn dir_bit(self) -> u32 {
        if self.is_dir { IN_ISDIR } else { 0 }
    }
}

impl Process {
    /// `inotify_init1(flags)`.
    pub(super) fn sys_inotify_init1(&mut self, flags: u64) -> SysResult {
        let (cloexec, status) = creation_flags(flags, INIT_FLAGS.into())?;
        let inotify = Inotify::new();
        self.kernel().add_inotify(&inotify);
        let file = Description::inotify(inotify, status);
        Ok(self.fds.insert(Arc::new(file), cloexec)? as u64)
    }

    /// The inotify instance behind `fd`.
    fn inotify(&self, fd: u64) -> Result<Arc<Inotify>, Errno> {
        match self.fds.get(fd_arg(fd)?)?.object_ref() {
            Some(Object::Inotify(inotify)) => Ok(Arc::clone(inotify)),
            _ => Err(Errno::EINVAL),
        }
    }

    /// `inotify_add_watch(fd, path, mask)`.
    pub(super) fn sys_inotify_add_watch(&mut self, fd: u64, path: u64, mask: u64) -> SysResult {
        let inotify = self.inotify(fd)?;
        let mask = (mask & 0xffff_ffff) as u32;
        let path = self.read_path(path)?;
        let follow = if mask & IN_DONT_FOLLOW != 0 {
            Follow::No
        } else {
            Follow::Yes
        };
        let resolved = self.resolve_at(super::fs::CWD, &path, follow)?;
        let entry = Entry::at(&resolved.host).ok_or(Errno::ENOENT)?;
        if mask & IN_ONLYDIR != 0 && !entry.is_dir {
            return Err(Errno::ENOTDIR.into());
        }
        let wd = inotify.add_watch(entry.id, mask)?;
        Ok(u64::from(wd.cast_unsigned()))
    }

    /// `inotify_rm_watch(fd, wd)`.
    pub(super) fn sys_inotify_rm_watch(&mut self, fd: u64, wd: u64) -> SysResult {
        let wd = ((wd & 0xffff_ffff) as u32).cast_signed();
        self.inotify(fd)?.rm_watch(wd)?;
        Ok(0)
    }

    /// `FIONREAD` on an inotify instance.
    pub(super) fn inotify_fionread(&mut self, inotify: &Inotify, arg: u64) -> SysResult {
        let available = i32::try_from(inotify.available()).unwrap_or(i32::MAX);
        self.mm.write_user(arg, &available.to_le_bytes())?;
        Ok(0)
    }

    /// Whether an open with `O_CREAT` of `host` would make it, and an
    /// inotify instance may want to hear of it.
    pub(super) fn would_create(&self, host: &Path) -> bool {
        self.kernel().inotify_watching() && host_stat(host, false).is_err()
    }

    /// The file at `host`, if any inotify instance may want to hear of it:
    /// what a change to it is told with, looked at before the change.
    pub(super) fn watched_entry(&self, host: &Path) -> Option<Entry> {
        if self.kernel().inotify_watching() {
            Entry::at(host)
        } else {
            None
        }
    }

    /// Tells the instances watching `host`'s directory that `mask` happened
    /// to the name, `entry` (looked at before or after the change).
    fn notify_name(&self, host: &Path, entry: Entry, mask: u32, cookie: u32) {
        let (Some(dir), Some(name)) = (host.parent(), host.file_name()) else {
            return;
        };
        if let Ok(st) = host_stat(dir, true) {
            let mask = mask | entry.dir_bit();
            self.kernel()
                .notify(file_id(&st), mask, cookie, name.as_bytes());
        }
    }

    /// Tells of the file `entry` now at `host`, just made.
    pub(super) fn notify_created(&self, host: &Path) {
        if let Some(entry) = self.watched_entry(host) {
            self.notify_name(host, entry, IN_CREATE, 0);
        }
    }

    /// Tells of `entry`, which was at `host`, unlinked or removed.
    pub(super) fn notify_removed(&self, host: &Path, entry: Entry) {
        self.notify_name(host, entry, IN_DELETE, 0);
        self.notify_unlinked(entry);
    }

    /// Tells `entry`'s own watches it lost a name: deleted with its last,
    /// its link count changed otherwise.
    fn notify_unlinked(&self, entry: Entry) {
        let mask = if entry.is_dir || entry.links <= 1 {
            IN_DELETE_SELF
        } else {
            IN_ATTRIB
        };
        self.kernel().notify(entry.id, mask, 0, b"");
    }

    /// Tells of `moved`, renamed from `from` to `to`, where it replaced
    /// `replaced` if anything, or, `exchanged`, swapped with it.
    pub(super) fn notify_moved(
        &self,
        from: &Path,
        to: &Path,
        moved: Entry,
        replaced: Option<Entry>,
        exchanged: bool,
    ) {
        let kernel = self.kernel();
        let cookie = kernel.move_cookie();
        self.notify_name(from, moved, IN_MOVED_FROM, cookie);
        self.notify_name(to, moved, IN_MOVED_TO, cookie);
        kernel.notify(moved.id, IN_MOVE_SELF, 0, b"");
        match replaced {
            Some(other) if exchanged => {
                let cookie = kernel.move_cookie();
                self.notify_name(to, other, IN_MOVED_FROM, cookie);
                self.notify_name(from, other, IN_MOVED_TO, cookie);
                kernel.notify(other.id, IN_MOVE_SELF, 0, b"");
            }
            Some(other) => self.notify_unlinked(other),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::errno::Errno;
    use crate::fs::inotify::{
        IN_ATTRIB, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_IGNORED, IN_ISDIR,
        IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_ONLYDIR,
    };
    use crate::fs::testing::TempDir;
    use crate::process::Process;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret};

    const CWD: u64 = (-100i64).cast_unsigned();
    /// `IN_NONBLOCK` and `IN_CLOEXEC`.
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_CLOEXEC: u64 = 0o2_000_000;

    /// A process in a root holding the directory `/d` with the file
    /// `/d/f` and the link `/link` to `/d`, with paths placed from
    /// `scratch` and a nonblocking inotify instance at descriptor 3.
    struct Guest {
        p: Process,
        scratch: u64,
        next: u64,
        _dir: TempDir,
    }

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            std::fs::create_dir(dir.path().join("d")).unwrap();
            std::fs::write(dir.path().join("d/f"), b"").unwrap();
            std::os::unix::fs::symlink("/d", dir.path().join("link")).unwrap();
            let (mut p, scratch) = process_in(dir.path());
            assert_eq!(
                p.syscall(nr::INOTIFY_INIT1, [IN_NONBLOCK | IN_CLOEXEC, 0, 0, 0, 0, 0]),
                ret(3)
            );
            Self {
                p,
                scratch,
                next: 4096,
                _dir: dir,
            }
        }

        fn string(&mut self, s: &str) -> u64 {
            let at = self.scratch + self.next;
            self.p
                .mm
                .write_user(at, &[s.as_bytes(), b"\0"].concat())
                .unwrap();
            self.next += s.len() as u64 + 1;
            at
        }

        fn watch(
            &mut self,
            path: &str,
            mask: u32,
        ) -> Result<SyscallResult, crate::syscall::SyscallError> {
            let path = self.string(path);
            self.p
                .syscall(nr::INOTIFY_ADD_WATCH, [3, path, mask.into(), 0, 0, 0])
        }

        fn call(
            &mut self,
            number: u64,
            paths: &[&str],
            rest: &[u64],
        ) -> Result<SyscallResult, crate::syscall::SyscallError> {
            let mut args = [0u64; 6];
            let mut at = 0;
            for path in paths {
                args[at] = CWD;
                args[at + 1] = self.string(path);
                at += 2;
            }
            for (i, &value) in rest.iter().enumerate() {
                args[at + i] = value;
            }
            self.p.syscall(number, args)
        }

        /// The events read now, as (wd, mask, cookie, name).
        fn events(&mut self) -> Vec<(i32, u32, u32, String)> {
            let buf = self.scratch;
            let Ok(SyscallResult::Return(len)) = self.p.syscall(nr::READ, [3, buf, 2048, 0, 0, 0])
            else {
                panic!("no read");
            };
            if len > 2048 {
                return Vec::new();
            }
            let mut raw = vec![0u8; usize::try_from(len).unwrap()];
            self.p.mm.read_user(buf, &mut raw).unwrap();
            let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
            let mut out = Vec::new();
            let mut at = 0;
            while at < raw.len() {
                let len = word(at + 12) as usize;
                let name = raw[at + 16..at + 16 + len]
                    .split(|&b| b == 0)
                    .next()
                    .unwrap();
                out.push((
                    word(at).cast_signed(),
                    word(at + 4),
                    word(at + 8),
                    String::from_utf8(name.to_vec()).unwrap(),
                ));
                at += 16 + len;
            }
            out
        }
    }

    #[test]
    fn a_watched_directory_hears_of_links() {
        let mut g = Guest::new();
        assert_eq!(g.watch("/d", IN_CREATE), ret(1));
        let (target, link) = (g.string("/d"), g.string("/d/l"));
        assert_eq!(
            g.p.syscall(nr::SYMLINKAT, [target, CWD, link, 0, 0, 0]),
            ret(0)
        );
        // Not a directory, though it leads to one.
        assert_eq!(g.events(), [(1, IN_CREATE, 0, "l".into())]);
    }

    #[test]
    fn a_watched_directory_hears_names_made_and_removed() {
        let mut g = Guest::new();
        assert_eq!(g.watch("/d", IN_CREATE | IN_DELETE), ret(1));
        assert_eq!(g.call(nr::MKDIRAT, &["/d/sub"], &[0o755]), ret(0));
        assert_eq!(g.call(nr::OPENAT, &["/d/new"], &[0o100 | 1, 0o644]), ret(4));
        assert_eq!(
            g.call(nr::OPENAT, &["/d/f"], &[0o100 | 1, 0o644]),
            ret(5),
            "made already"
        );
        assert_eq!(g.call(nr::UNLINKAT, &["/d/new"], &[0]), ret(0));
        assert_eq!(g.call(nr::UNLINKAT, &["/d/sub"], &[0x200]), ret(0));
        assert_eq!(g.call(nr::MKDIRAT, &["/elsewhere"], &[0o755]), ret(0));
        assert_eq!(
            g.events(),
            [
                (1, IN_CREATE | IN_ISDIR, 0, "sub".into()),
                (1, IN_CREATE, 0, "new".into()),
                (1, IN_DELETE, 0, "new".into()),
                (1, IN_DELETE | IN_ISDIR, 0, "sub".into()),
            ]
        );
        assert_eq!(
            g.p.syscall(nr::READ, [3, g.scratch, 64, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
    }

    #[test]
    fn moves_are_told_at_both_ends_with_one_cookie() {
        let mut g = Guest::new();
        assert_eq!(g.call(nr::MKDIRAT, &["/e"], &[0o755]), ret(0));
        assert_eq!(g.watch("/d", IN_MOVED_FROM), ret(1));
        assert_eq!(g.watch("/e", IN_MOVED_TO), ret(2));
        assert_eq!(g.watch("/d/f", IN_MOVE_SELF), ret(3));
        assert_eq!(g.call(nr::RENAMEAT2, &["/d/f", "/e/g"], &[0]), ret(0));
        let events = g.events();
        assert_eq!(events.len(), 3, "{events:?}");
        let (from, to) = (&events[0], &events[1]);
        assert_eq!((from.0, from.1, from.3.as_str()), (1, IN_MOVED_FROM, "f"));
        assert_eq!((to.0, to.1, to.3.as_str()), (2, IN_MOVED_TO, "g"));
        assert!(from.2 != 0 && from.2 == to.2, "one cookie");
        assert_eq!(events[2], (3, IN_MOVE_SELF, 0, String::new()));
        // Swapped, both names move, each its own way.
        assert_eq!(g.call(nr::OPENAT, &["/d/h"], &[0o100 | 1, 0o644]), ret(4));
        assert_eq!(g.call(nr::RENAMEAT2, &["/d/h", "/e/g"], &[2]), ret(0));
        let events = g.events();
        let names: Vec<_> = events.iter().map(|e| (e.0, e.1, e.3.as_str())).collect();
        assert_eq!(
            names,
            [
                (1, IN_MOVED_FROM, "h"),
                (2, IN_MOVED_TO, "g"),
                (3, IN_MOVE_SELF, "")
            ]
        );
        assert_ne!(events[0].2, from.2, "a cookie of its own");
        // Swapped back: the file watched itself returns (moving from `/d`
        // to `/e`), and is not taken for one replaced.
        let swapped = g.call(nr::RENAMEAT2, &["/e/g", "/d/h"], &[2]);
        assert_eq!(swapped, ret(0));
        let names: Vec<_> = g.events().iter().map(|e| (e.0, e.1, e.3.clone())).collect();
        assert_eq!(
            names,
            [
                (1, IN_MOVED_FROM, "h".to_string()),
                (2, IN_MOVED_TO, "g".to_string()),
                (3, IN_MOVE_SELF, String::new())
            ]
        );
    }

    #[test]
    fn a_watched_file_hears_its_own_end() {
        let mut g = Guest::new();
        assert_eq!(g.watch("/d/f", IN_DELETE_SELF | IN_ATTRIB), ret(1));
        assert_eq!(g.call(nr::UNLINKAT, &["/d/f"], &[0]), ret(0));
        assert_eq!(
            g.events(),
            [
                (1, IN_DELETE_SELF, 0, String::new()),
                (1, IN_IGNORED, 0, String::new())
            ]
        );
        // Replaced by a rename, a file is deleted too.
        assert_eq!(g.call(nr::OPENAT, &["/d/a"], &[0o100 | 1, 0o644]), ret(4));
        assert_eq!(g.call(nr::OPENAT, &["/d/b"], &[0o100 | 1, 0o644]), ret(5));
        assert_eq!(g.watch("/d/b", IN_DELETE_SELF), ret(2));
        assert_eq!(g.call(nr::RENAMEAT2, &["/d/a", "/d/b"], &[0]), ret(0));
        assert_eq!(
            g.events(),
            [
                (2, IN_DELETE_SELF, 0, String::new()),
                (2, IN_IGNORED, 0, String::new())
            ]
        );
    }

    #[test]
    fn watches_take_flags_and_are_removed() {
        let mut g = Guest::new();
        assert_eq!(g.watch("/d/f", IN_CREATE | IN_ONLYDIR), err(Errno::ENOTDIR));
        assert_eq!(g.watch("/missing", IN_CREATE), err(Errno::ENOENT));
        assert_eq!(g.watch("/d", 0), err(Errno::EINVAL));
        assert_eq!(
            g.watch("/link", IN_CREATE | IN_ONLYDIR),
            ret(1),
            "followed to /d"
        );
        assert_eq!(g.watch("/d", IN_CREATE), ret(1), "the same");
        assert_eq!(
            g.watch("/link", IN_CREATE | IN_DONT_FOLLOW),
            ret(2),
            "the link"
        );
        assert_eq!(
            g.p.syscall(nr::INOTIFY_RM_WATCH, [3, 1, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.p.syscall(nr::INOTIFY_RM_WATCH, [3, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        // FIONREAD counts the one event waiting.
        let count = g.scratch + 8;
        assert_eq!(g.p.syscall(nr::IOCTL, [3, 0x541b, count, 0, 0, 0]), ret(0));
        let mut raw = [0u8; 4];
        g.p.mm.read_user(count, &mut raw).unwrap();
        assert_eq!(i32::from_le_bytes(raw), 16);
        assert_eq!(g.events(), [(1, IN_IGNORED, 0, String::new())]);
        // Other requests are not FIONREAD's.
        assert_eq!(
            g.p.syscall(nr::IOCTL, [3, 0x5401, count, 0, 0, 0]),
            err(Errno::ENOTTY)
        );
        // Only an inotify instance takes watches.
        let path = g.string("/d");
        assert_eq!(
            g.p.syscall(nr::INOTIFY_ADD_WATCH, [0, path, 0x100, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.p.syscall(nr::INOTIFY_ADD_WATCH, [99, path, 0x100, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            g.p.syscall(nr::INOTIFY_RM_WATCH, [0, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.p.syscall(nr::INOTIFY_INIT1, [1, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        // Closed on exec, and nonblocking.
        assert_eq!(g.p.syscall(nr::FCNTL, [3, 1, 0, 0, 0, 0]), ret(1));
        assert_eq!(g.p.syscall(nr::FCNTL, [3, 3, 0, 0, 0, 0]), ret(0o4000));
    }

    #[test]
    fn a_blocking_read_waits_for_an_event() {
        let dir = TempDir::new();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let (mut p, scratch) = process_in(dir.path());
        assert_eq!(p.syscall(nr::INOTIFY_INIT1, [0, 0, 0, 0, 0, 0]), ret(3));
        p.mm.write_user(scratch, b"/d\0/d/x\0").unwrap();
        assert_eq!(
            p.syscall(nr::INOTIFY_ADD_WATCH, [3, scratch, 0x100, 0, 0, 0]),
            ret(1)
        );
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::READ, [3, scratch + 64, 64, 0, 0, 0])
        else {
            panic!("no wait");
        };
        assert_eq!(block.waiter().ended(), None);
        assert_eq!(
            p.syscall(nr::MKDIRAT, [CWD, scratch + 3, 0o755, 0, 0, 0]),
            ret(0)
        );
        assert!(block.waiter().ended().is_some(), "woken");
        let read = p.finish_block(&block, crate::wait::WaitEnd::Woken);
        assert_eq!(read, SyscallResult::Return(32));
    }
}
