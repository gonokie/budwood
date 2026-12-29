//! Extended attribute calls: `{,l,f}{get,set,list,remove}xattr`.
//!
//! The attributes are those of [`crate::fs::xattr`], kept on host files.
//! A path call follows a final link and its `l` form does not; an `f` call
//! works on an open host file. Files the runtime makes up, pipes, sockets
//! and the like keep none (`EOPNOTSUPP`).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;

use super::SysResult;
use super::fs::CWD;
use crate::errno::Errno;
use crate::fs::xattr::{self, NAME_MAX, XATTR_SIZE_MAX};
use crate::fs::{Follow, OpenFlags, access, fd_arg};
use crate::platform::XattrTarget;
use crate::process::Process;

/// What an attribute call names: a host path, or an open host descriptor
/// (kept open by its description while the call runs).
enum Target {
    Path(CString),
    Fd(std::sync::Arc<crate::fs::Description>),
}

impl Target {
    fn with<T>(&self, call: impl FnOnce(XattrTarget<'_>) -> T) -> T {
        match self {
            Self::Path(path) => call(XattrTarget::Path(path)),
            Self::Fd(file) => {
                let host = file.file().expect("a host file");
                call(XattrTarget::Fd(host.host_fd()))
            }
        }
    }
}

impl Process {
    /// The file at guest path `path`, its final link followed as `follow`
    /// says.
    fn xattr_path(&mut self, path: u64, follow: Follow) -> Result<Target, Errno> {
        let path = self.read_path(path)?;
        if path.starts_with(b"/") && self.is_generated(&path) {
            return Err(Errno::EOPNOTSUPP);
        }
        let host = self.resolve_at(CWD, &path, follow)?.host;
        CString::new(host.as_os_str().as_bytes())
            .map(Target::Path)
            .map_err(|_| Errno::EINVAL)
    }

    /// The file open at `fd`.
    fn xattr_fd(&self, fd: u64) -> Result<Target, Errno> {
        let file = self.fds.get(fd_arg(fd)?)?;
        let host = file.file().ok_or(Errno::EOPNOTSUPP)?;
        if OpenFlags(host.status_flags()).has(OpenFlags::PATH) {
            return Err(Errno::EBADF);
        }
        Ok(Target::Fd(std::sync::Arc::clone(file)))
    }

    /// An attribute name, as the calls read it.
    fn xattr_name(&mut self, name: u64) -> Result<Vec<u8>, Errno> {
        self.read_cstr(name, NAME_MAX + 1, Errno::ERANGE)
    }

    /// Copies `bytes` to the guest's buffer of `size` bytes at `out`, as an
    /// attribute call gives its answer: their length.
    fn xattr_out(&mut self, bytes: &[u8], out: u64, size: u64) -> SysResult {
        if let Some(bytes) = xattr::sized(bytes, size)? {
            self.mm.write_user(out, bytes)?;
        }
        Ok(bytes.len() as u64)
    }

    /// Checks that this process may use `target`'s attribute `name`.
    fn check_xattr(&self, target: &Target, name: &[u8], write: bool) -> Result<(), Errno> {
        let (ids, who) = (self.root().ids(), self.credentials());
        target.with(|t| access::check_xattr(ids, who, t, name, write))
    }

    fn xattr_get(&mut self, target: &Target, name: u64, out: u64, size: u64) -> SysResult {
        let name = self.xattr_name(name)?;
        self.check_xattr(target, &name, false)?;
        let value = target.with(|t| xattr::get(t, &name))?;
        self.xattr_out(&value, out, size)
    }

    fn xattr_set(
        &mut self,
        target: &Target,
        name: u64,
        value: u64,
        size: u64,
        flags: u64,
    ) -> SysResult {
        let name = self.xattr_name(name)?;
        if size > XATTR_SIZE_MAX as u64 {
            return Err(Errno::E2BIG.into());
        }
        let mut bytes = vec![0u8; usize::try_from(size).expect("at most 64 KiB")];
        self.mm.read_user(value, &mut bytes)?;
        self.check_xattr(target, &name, true)?;
        target.with(|t| xattr::set(t, &name, &bytes, flags))?;
        Ok(0)
    }

    fn xattr_list(&mut self, target: &Target, out: u64, size: u64) -> SysResult {
        let names = target.with(xattr::list)?;
        self.xattr_out(&names, out, size)
    }

    fn xattr_remove(&mut self, target: &Target, name: u64) -> SysResult {
        let name = self.xattr_name(name)?;
        self.check_xattr(target, &name, true)?;
        target.with(|t| xattr::remove(t, &name))?;
        Ok(0)
    }

    /// `getxattr(path, name, value, size)` and `lgetxattr`.
    pub(super) fn sys_getxattr(
        &mut self,
        path: u64,
        name: u64,
        out: u64,
        size: u64,
        follow: Follow,
    ) -> SysResult {
        let target = self.xattr_path(path, follow)?;
        self.xattr_get(&target, name, out, size)
    }

    /// `fgetxattr(fd, name, value, size)`.
    pub(super) fn sys_fgetxattr(&mut self, fd: u64, name: u64, out: u64, size: u64) -> SysResult {
        let target = self.xattr_fd(fd)?;
        self.xattr_get(&target, name, out, size)
    }

    /// `setxattr(path, name, value, size, flags)` and `lsetxattr`.
    pub(super) fn sys_setxattr(
        &mut self,
        path: u64,
        name: u64,
        value: u64,
        size: u64,
        flags: u64,
        follow: Follow,
    ) -> SysResult {
        let target = self.xattr_path(path, follow)?;
        self.xattr_set(&target, name, value, size, flags)
    }

    /// `fsetxattr(fd, name, value, size, flags)`.
    pub(super) fn sys_fsetxattr(
        &mut self,
        fd: u64,
        name: u64,
        value: u64,
        size: u64,
        flags: u64,
    ) -> SysResult {
        let target = self.xattr_fd(fd)?;
        self.xattr_set(&target, name, value, size, flags)
    }

    /// `listxattr(path, list, size)` and `llistxattr`.
    pub(super) fn sys_listxattr(
        &mut self,
        path: u64,
        out: u64,
        size: u64,
        follow: Follow,
    ) -> SysResult {
        let target = self.xattr_path(path, follow)?;
        self.xattr_list(&target, out, size)
    }

    /// `flistxattr(fd, list, size)`.
    pub(super) fn sys_flistxattr(&mut self, fd: u64, out: u64, size: u64) -> SysResult {
        let target = self.xattr_fd(fd)?;
        self.xattr_list(&target, out, size)
    }

    /// `removexattr(path, name)` and `lremovexattr`.
    pub(super) fn sys_removexattr(&mut self, path: u64, name: u64, follow: Follow) -> SysResult {
        let target = self.xattr_path(path, follow)?;
        self.xattr_remove(&target, name)
    }

    /// `fremovexattr(fd, name)`.
    pub(super) fn sys_fremovexattr(&mut self, fd: u64, name: u64) -> SysResult {
        let target = self.xattr_fd(fd)?;
        self.xattr_remove(&target, name)
    }
}

#[cfg(test)]
mod tests {
    use crate::errno::Errno;
    use crate::fs::testing::TempDir;
    use crate::fs::xattr::{NAME_MAX, UNLABELED, XATTR_SIZE_MAX};
    use crate::process::Process;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    /// Whether the host keeps attributes on links and values as large as
    /// Linux's: macOS does; a Linux host (CI's) keeps no `user.`
    /// attributes on links, and ext4 a block of them a file.
    const HOST_KEEPS_ALL: bool = cfg!(target_os = "macos");

    /// The length of one name listed with the label every file has:
    /// `user.a\0security.selinux\0`.
    const LISTED: u64 = 7 + 17;

    /// A root with the file `/file`, the link `/link` to it and the
    /// directory `/dir`, and a process in it with strings and buffers
    /// placed from `scratch`.
    struct Guest {
        p: Process,
        scratch: u64,
        next: u64,
        _dir: TempDir,
    }

    type Answer = Result<SyscallResult, SyscallError>;

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            std::fs::write(dir.path().join("file"), b"f").unwrap();
            std::fs::create_dir(dir.path().join("dir")).unwrap();
            std::os::unix::fs::symlink("file", dir.path().join("link")).unwrap();
            let (p, scratch) = process_in(dir.path());
            Self {
                p,
                scratch,
                next: 0,
                _dir: dir,
            }
        }

        fn bytes(&mut self, bytes: &[u8]) -> u64 {
            let addr = self.scratch + self.next;
            self.p.mm.write_user(addr, bytes).unwrap();
            self.next += bytes.len() as u64;
            addr
        }

        fn string(&mut self, s: &str) -> u64 {
            self.bytes(&[s.as_bytes(), b"\0"].concat())
        }

        /// A buffer of `len` bytes.
        fn buffer(&mut self, len: usize) -> u64 {
            self.bytes(&vec![0; len])
        }

        fn read(&mut self, addr: u64, len: u64) -> Vec<u8> {
            let mut out = vec![0; usize::try_from(len).unwrap()];
            self.p.mm.read_user(addr, &mut out).unwrap();
            out
        }

        fn set(&mut self, call: u64, path: &str, name: &str, value: &[u8], flags: u64) -> Answer {
            let (path, name) = (self.string(path), self.string(name));
            let at = self.bytes(value);
            let len = value.len() as u64;
            self.p.syscall(call, [path, name, at, len, flags, 0])
        }

        /// The value of `name` at `path` through `call`, read into a
        /// buffer of 256 bytes, or the errno.
        fn get(&mut self, call: u64, path: &str, name: &str) -> Result<Vec<u8>, u64> {
            let (path, name) = (self.string(path), self.string(name));
            let out = self.buffer(256);
            match self.p.syscall(call, [path, name, out, 256, 0, 0]) {
                Ok(SyscallResult::Return(len)) if len <= 256 => Ok(self.read(out, len)),
                Ok(SyscallResult::Return(e)) => Err(e),
                other => panic!("{other:?}"),
            }
        }

        fn open(&mut self, path: &str, flags: u64) -> u64 {
            let path = self.string(path);
            let cwd = (-100i64).cast_unsigned();
            match self.p.syscall(nr::OPENAT, [cwd, path, flags, 0, 0, 0]) {
                Ok(SyscallResult::Return(fd)) => fd,
                other => panic!("{other:?}"),
            }
        }
    }

    /// What [`Guest::get`] gives for `errno`.
    fn no(errno: Errno) -> Result<Vec<u8>, u64> {
        Err(errno.as_syscall_return())
    }

    #[test]
    fn path_calls_follow_the_final_link_and_l_calls_do_not() {
        let mut g = Guest::new();
        assert_eq!(g.set(nr::SETXATTR, "/link", "user.a", b"file's", 0), ret(0));
        assert_eq!(
            g.get(nr::LGETXATTR, "/link", "user.a"),
            no(Errno::ENODATA),
            "the link's"
        );
        assert_eq!(
            g.get(nr::GETXATTR, "/file", "user.a"),
            Ok(b"file's".to_vec())
        );
        assert_eq!(
            g.get(nr::GETXATTR, "/link", "user.a"),
            Ok(b"file's".to_vec())
        );
        assert_eq!(
            g.get(nr::GETXATTR, "file", "user.a"),
            Ok(b"file's".to_vec()),
            "relative"
        );
        let label = g.get(nr::GETXATTR, "dir", "security.selinux");
        assert_eq!(label, Ok(UNLABELED.to_vec()));

        let (file, out) = (g.string("/file"), g.buffer(256));
        assert_eq!(
            g.p.syscall(nr::LISTXATTR, [file, 0, 0, 0, 0, 0]),
            ret(LISTED),
            "the size"
        );
        assert_eq!(
            g.p.syscall(nr::LISTXATTR, [file, out, 3, 0, 0, 0]),
            err(Errno::ERANGE)
        );
        assert_eq!(
            g.p.syscall(nr::LISTXATTR, [file, out, 256, 0, 0, 0]),
            ret(LISTED)
        );
        assert!(
            g.read(out, LISTED)
                .split(|&b| b == 0)
                .any(|n| n == b"user.a")
        );

        let (link, name) = (g.string("/link"), g.string("user.a"));
        // Linux keeps no `user.` attributes, the host names, on links.
        if HOST_KEEPS_ALL {
            let set = g.set(nr::LSETXATTR, "/link", "user.a", b"link's", 0);
            assert_eq!(set, ret(0));
            assert_eq!(
                g.get(nr::LGETXATTR, "/link", "user.a"),
                Ok(b"link's".to_vec())
            );
            assert_eq!(
                g.get(nr::GETXATTR, "/link", "user.a"),
                Ok(b"file's".to_vec())
            );
            let listed = g.p.syscall(nr::LLISTXATTR, [link, out, 256, 0, 0, 0]);
            assert_eq!(listed, ret(LISTED));
            let removed = g.p.syscall(nr::LREMOVEXATTR, [link, name, 0, 0, 0, 0]);
            assert_eq!(removed, ret(0));
            assert_eq!(g.get(nr::LGETXATTR, "/link", "user.a"), no(Errno::ENODATA));
        } else {
            // Answered, if only with the host's refusal.
            let value = g.bytes(b"v");
            for (call, args) in [
                (nr::LSETXATTR, [link, name, value, 1, 0, 0]),
                (nr::LLISTXATTR, [link, out, 256, 0, 0, 0]),
                (nr::LREMOVEXATTR, [link, name, 0, 0, 0, 0]),
            ] {
                let answer = g.p.syscall(call, args);
                assert!(
                    matches!(answer, Ok(SyscallResult::Return(_))),
                    "{call}: {answer:?}"
                );
            }
        }
        assert_eq!(
            g.get(nr::GETXATTR, "/link", "user.a"),
            Ok(b"file's".to_vec())
        );
        assert_eq!(
            g.p.syscall(nr::REMOVEXATTR, [link, name, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(g.get(nr::GETXATTR, "/file", "user.a"), no(Errno::ENODATA));
        assert_eq!(
            g.p.syscall(nr::REMOVEXATTR, [link, name, 0, 0, 0, 0]),
            err(Errno::ENODATA)
        );
    }

    #[test]
    fn f_calls_take_open_host_files() {
        let mut g = Guest::new();
        let fd = g.open("/file", 2);
        let (name, value, out) = (g.string("user.a"), g.bytes(b"v"), g.buffer(256));
        assert_eq!(
            g.p.syscall(nr::FSETXATTR, [fd, name, value, 1, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.p.syscall(nr::FGETXATTR, [fd, name, out, 256, 0, 0]),
            ret(1)
        );
        assert_eq!(g.read(out, 1), b"v");
        assert_eq!(
            g.p.syscall(nr::FLISTXATTR, [fd, out, 256, 0, 0, 0]),
            ret(LISTED)
        );
        assert_eq!(
            g.p.syscall(nr::FREMOVEXATTR, [fd, name, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.p.syscall(nr::FREMOVEXATTR, [fd, name, 0, 0, 0, 0]),
            err(Errno::ENODATA)
        );
        let path_only = g.open("/file", 0o10_000_000);
        let got =
            g.p.syscall(nr::FGETXATTR, [path_only, name, out, 256, 0, 0]);
        assert_eq!(got, err(Errno::EBADF), "O_PATH");
        assert_eq!(
            g.p.syscall(nr::FGETXATTR, [99, name, out, 256, 0, 0]),
            err(Errno::EBADF)
        );
        // A named pipe has them too.
        let host = g._dir.path().join("fifo");
        let host = std::ffi::CString::new(host.to_str().unwrap()).unwrap();
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(host.as_ptr(), 0o600) }, 0);
        let fifo = g.open("/fifo", 2);
        let absent = g.p.syscall(nr::FGETXATTR, [fifo, name, out, 256, 0, 0]);
        assert_eq!(absent, err(Errno::ENODATA));
    }

    #[test]
    fn names_and_values_have_linuxs_limits() {
        let mut g = Guest::new();
        let longest = format!("user.{}", "n".repeat(NAME_MAX - 5));
        assert_eq!(g.set(nr::SETXATTR, "/file", &longest, b"", 0), ret(0));
        let too_long = format!("{longest}n");
        assert_eq!(
            g.set(nr::SETXATTR, "/file", &too_long, b"", 0),
            err(Errno::ERANGE)
        );
        assert_eq!(g.get(nr::GETXATTR, "/file", &too_long), no(Errno::ERANGE));
        assert_eq!(g.set(nr::SETXATTR, "/file", "", b"", 0), err(Errno::ERANGE));

        // The size is checked before the value is read: none is at 0.
        let (file, name) = (g.string("/file"), g.string("user.big"));
        let max = XATTR_SIZE_MAX as u64;
        let unread = g.p.syscall(nr::SETXATTR, [file, name, 0, max + 1, 0, 0]);
        assert_eq!(unread, err(Errno::E2BIG));
        let read = g.p.syscall(nr::SETXATTR, [file, name, 0, max, 0, 0]);
        assert_eq!(read, err(Errno::EFAULT), "the largest is read");
        if HOST_KEEPS_ALL {
            let (file, name, small) = (g.string("/file"), g.string("user.big"), g.buffer(8));
            let max = XATTR_SIZE_MAX as u64;
            // The largest value, from memory of its own.
            // MAP_PRIVATE | MAP_ANONYMOUS, as Linux numbers them.
            let anonymous = 0x22;
            let Ok(SyscallResult::Return(big)) =
                g.p.syscall(nr::MMAP, [0, max + 4096, 3, anonymous, u64::MAX, 0])
            else {
                panic!("no memory");
            };
            g.p.mm.write_user(big, &vec![3; XATTR_SIZE_MAX]).unwrap();
            assert_eq!(
                g.p.syscall(nr::SETXATTR, [file, name, big, max, 0, 0]),
                ret(0)
            );
            let over = [file, name, big, max + 1, 0, 0];
            assert_eq!(g.p.syscall(nr::SETXATTR, over), err(Errno::E2BIG));
            assert_eq!(
                g.p.syscall(nr::GETXATTR, [file, name, 0, 0, 0, 0]),
                ret(max)
            );
            assert_eq!(
                g.p.syscall(nr::GETXATTR, [file, name, small, 8, 0, 0]),
                err(Errno::ERANGE)
            );
        }

        assert_eq!(
            g.set(nr::SETXATTR, "/file", "user.big", b"", 4),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.set(nr::SETXATTR, "/file", "system.x", b"", 0),
            err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            g.set(nr::SETXATTR, "/missing", "user.a", b"", 0),
            err(Errno::ENOENT)
        );
        let generated = g.get(nr::GETXATTR, "/proc/self/maps", "user.a");
        assert_eq!(generated, no(Errno::EOPNOTSUPP));
    }
}
