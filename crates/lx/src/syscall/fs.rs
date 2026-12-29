//! File system calls: opening, inspecting and navigating files.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::sync::Arc;

use super::io::SyscallOutcome;
use super::thread::{Block, Resume};
use super::{SysError, SysResult, SyscallResult};
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::fs::{
    Description, Follow, MAX_PIPE_CAPACITY, Name, Node, Object, OpenFile, OpenFlags, Opening,
    PATH_MAX, PIPE_CAPACITY, PipeEnd, Resolved, STAT_SIZE, access, fd_arg, host_stat, stat_path,
    statx_of,
};
use crate::fuse::Want;
use crate::layout::{PAGE_SIZE, align_down, to_usize};
use crate::platform::XattrTarget;
use crate::process::Process;
use crate::selinux::ContextQuery;
use crate::wait::{WaitEnd, Waiter};

/// `dirfd` meaning the working directory.
pub(super) const AT_FDCWD: i32 = -100;
/// `AT_FDCWD` as a raw argument.
pub(super) const CWD: u64 = (AT_FDCWD as i64).cast_unsigned();
const AT_SYMLINK_FOLLOW: u64 = 0x400;
pub(super) const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EACCESS: u64 = 0x200;
const AT_NO_AUTOMOUNT: u64 = 0x800;
/// How fresh `statx`'s answers from a file server are to be: as `stat`'s,
/// or one of these bits. The host's are always as `stat`'s.
const AT_STATX_SYNC_TYPE: u64 = 0x6000;
/// The one bit of `statx`'s mask that is refused.
const STATX_RESERVED: u64 = 0x8000_0000;
pub(super) const AT_EMPTY_PATH: u64 = 0x1000;
const AT_REMOVEDIR: u64 = 0x200;

const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;
const RENAME_WHITEOUT: u64 = 4;

const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_SETPIPE_SZ: u64 = 1031;
const F_GETPIPE_SZ: u64 = 1032;
const FD_CLOEXEC: u64 = 1;
/// The requests of fs-verity, which seals a file with a hash of it.
const FS_IOC_ENABLE_VERITY: u64 = 0x4080_6685;
const FS_IOC_MEASURE_VERITY: u64 = 0xc004_6686;
/// A file's flags and the project it counts towards, of which none are kept.
const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
const FS_IOC_FSGETXATTR: u64 = 0x801c_581f;
const FS_IOC_FSSETXATTR: u64 = 0x401c_5820;

/// Size of the arm64 `struct statfs`.
const STATFS_SIZE: usize = 120;
/// The file system type reported for every file: the Android images that
/// roots come from are ext4.
const EXT4_SUPER_MAGIC: u64 = 0xef53;
/// Set in every `f_flags` that Linux reports.
#[cfg(test)]
const ST_VALID: u64 = 0x20;
const NAME_MAX: u64 = 255;

/// A `/proc/self` entry the runtime emulates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcEntry {
    /// `/proc/self/exe`.
    Exe,
    /// `/proc/self/fd/N`.
    Fd(usize),
}

/// A host path as a C string.
fn c_path(path: &std::path::Path) -> Result<CString, Errno> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)
}

/// Turns a host call's -1 into the guest's error.
fn host_ok(result: libc::c_int) -> Result<(), Errno> {
    if result == 0 {
        Ok(())
    } else {
        Err(Errno::last_host())
    }
}

/// The flags `newfstatat` takes, and `statx` with its own.
const STAT_FLAGS: u64 = AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH;
/// The nanoseconds that mean now in `utimensat`, and those that leave a
/// time as it is.
const UTIME_NOW: i64 = 0x3fff_ffff;
const UTIME_OMIT: i64 = 0x3fff_fffe;
/// The flags `fchownat` and `utimensat` take.
const PATH_FLAGS: u64 = AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH;

/// Sets the owner of a host path to host IDs `uid` and `gid`, not following
/// a final host link (the guest's links were resolved already).
/// `statfs` of selinuxfs: its type, and a writable mount with nothing in
/// it to count, as libselinux checks it before using it.
fn selinuxfs_statfs() -> [u8; STATFS_SIZE] {
    const PAGE: u64 = 4096;
    let words = [
        crate::selinux::SELINUX_MAGIC,
        PAGE,
        0,
        0,
        0,
        0,
        0,
        0,
        NAME_MAX,
        PAGE,
        0,
    ];
    let mut out = [0u8; STATFS_SIZE];
    for (slot, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *slot = word.to_le_bytes();
    }
    out
}

/// Converts a host `statfs` into the guest's layout.
fn linux_statfs(host: &libc::statfs) -> [u8; STATFS_SIZE] {
    let (host_flags, bsize) = crate::platform::statfs_flags_and_bsize(host);
    // SAFETY: `fsid_t` is `struct { int32_t val[2]; }`, whose field the
    // libc crate keeps private.
    let [fsid0, fsid1]: [i32; 2] = unsafe { core::mem::transmute(host.f_fsid) };
    let fsid = u64::from(fsid0.cast_unsigned()) | u64::from(fsid1.cast_unsigned()) << 32;
    let words = [
        EXT4_SUPER_MAGIC,
        bsize,
        host.f_blocks,
        host.f_bfree,
        host.f_bavail,
        host.f_files,
        host.f_ffree,
        fsid,
        NAME_MAX,
        bsize, // f_frsize
        host_flags,
    ];
    let mut out = [0u8; STATFS_SIZE];
    for (slot, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *slot = word.to_le_bytes();
    }
    out
}

const TCGETS: u64 = 0x5401;
const TIOCGWINSZ: u64 = 0x5413;
/// F2FS's `F2FS_IOC_GET_FEATURES`, which SQLite asks of its database to see
/// whether the file system writes atomically.
const F2FS_IOC_GET_FEATURES: u64 = 0x8004_f50c;
const FIONCLEX: u64 = 0x5450;
const FIOCLEX: u64 = 0x5451;
/// `FIONREAD`: how many bytes there are to read.
const FIONREAD: u64 = 0x541b;

/// A `dirfd` argument: a C `int`.
pub(super) fn dirfd_arg(arg: u64) -> i32 {
    ((arg & 0xffff_ffff) as u32).cast_signed()
}

/// The directory `file` is, or `ENOTDIR`.
fn directory(file: &Description) -> Result<&Arc<OpenFile>, Errno> {
    file.host()
        .filter(|file| file.is_directory())
        .ok_or(Errno::ENOTDIR)
}

impl Process {
    /// The host file behind `fd`, for a `call` that pipes and eventfds do
    /// not support here.
    fn host_file(&self, fd: u64, call: &str) -> Result<Arc<OpenFile>, SysError> {
        let file = self.fds.get(fd_arg(fd)?)?;
        let host = file
            .file()
            .ok_or_else(|| SysError::Unsupported(format!("{call} on a pipe or eventfd")))?;
        Ok(Arc::clone(host))
    }

    /// Copies a NUL-terminated string from the guest up to `max_len` bytes
    /// (excluding the NUL), returning `too_long` if it reaches `max_len`.
    /// Reads stop at page boundaries so a string ending just before unmapped
    /// memory succeeds.
    pub(super) fn read_cstr(
        &mut self,
        addr: u64,
        max_len: usize,
        too_long: Errno,
    ) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        let mut cursor = addr;
        loop {
            let page_end = align_down(cursor, PAGE_SIZE)
                .checked_add(PAGE_SIZE)
                .ok_or(Errno::EFAULT)?;
            let mut chunk = vec![0u8; to_usize(page_end - cursor)];
            self.mm.read_user(cursor, &mut chunk)?;
            if let Some(nul) = chunk.iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..nul]);
                return if out.len() < max_len {
                    Ok(out)
                } else {
                    Err(too_long)
                };
            }
            out.extend_from_slice(&chunk);
            if out.len() >= max_len {
                return Err(too_long);
            }
            cursor = page_end;
        }
    }

    /// Copies a NUL-terminated path from the guest. Reads stop at page
    /// boundaries, so a path ending just before unmapped memory is fine.
    pub(super) fn read_path(&mut self, addr: u64) -> Result<Vec<u8>, Errno> {
        self.read_cstr(addr, PATH_MAX, Errno::ENAMETOOLONG)
    }

    /// The directory a `*at` call resolves `path` against: irrelevant for an
    /// absolute path, the working directory for `AT_FDCWD`, else `dirfd`,
    /// which must be a directory.
    fn at_base(&self, dirfd: u64, path: &[u8]) -> Result<Vec<u8>, Errno> {
        // Linux rejects an empty path before looking at the descriptor.
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.starts_with(b"/") {
            return Ok(b"/".to_vec());
        }
        let dirfd = dirfd_arg(dirfd);
        if dirfd == AT_FDCWD {
            return Ok(self.cwd().to_vec());
        }
        let file = self
            .fds
            .get(usize::try_from(dirfd).map_err(|_| Errno::EBADF)?)?;
        Ok(directory(file)?.path().to_vec())
    }

    /// The path at guest address `path`. If it starts at `dirfd` and that is a
    /// directory the runtime lists, it is given from the root, by which what
    /// the runtime makes up is known.
    fn read_path_at(&mut self, dirfd: u64, path: u64) -> Result<Vec<u8>, SysError> {
        let path = self.read_path(path)?;
        if path.is_empty() || path.starts_with(b"/") {
            return Ok(path);
        }
        let file = usize::try_from(dirfd_arg(dirfd)).ok();
        let file = file.and_then(|fd| self.fds.get(fd).ok()?.host());
        Ok(match file.filter(|file| file.listed().is_some()) {
            Some(directory) => [directory.path(), b"/", &path].concat(),
            None => path,
        })
    }

    /// Resolves `path` relative to `dirfd`, as the `*at` calls do. A
    /// followed `/proc/self` link leads to what it names, as on Linux, even
    /// if that has been renamed.
    pub(super) fn resolve_at(
        &self,
        dirfd: u64,
        path: &[u8],
        follow: Follow,
    ) -> Result<Resolved, Errno> {
        self.resolve_as(self.credentials(), dirfd, path, follow)
    }

    /// [`Self::resolve_at`] with `who`'s rights to the directories on the way.
    fn resolve_as(
        &self,
        who: &Credentials,
        dirfd: u64,
        path: &[u8],
        follow: Follow,
    ) -> Result<Resolved, Errno> {
        let base = self.at_base(dirfd, path)?;
        if follow == Follow::Yes
            && let Some(entry) = self.proc_entry(path)
        {
            return match entry {
                ProcEntry::Exe => self.root().resolve(b"/", self.exe(), Follow::Yes),
                ProcEntry::Fd(fd) => {
                    // Linux reopens a pipe without a name through its link;
                    // that, and anything else without a path, is not
                    // supported.
                    let file = self.fds.get(fd)?.file().ok_or(Errno::ENXIO)?;
                    Ok(Resolved {
                        guest: file.path().to_vec(),
                        host: file.host_path().to_path_buf(),
                        kept: None,
                    })
                }
            };
        }
        self.root().resolve_for(who, &base, path, follow)
    }

    /// The SELinux file at guest path `path`, which opens writable, if it
    /// is one: a thread's attribute, or selinuxfs's `context`.
    fn security_file(&self, path: &[u8]) -> Option<Object> {
        if path == b"/sys/fs/selinux/context" {
            return Some(Object::Context(ContextQuery::default()));
        }
        self.attr_file(path).map(Object::Attr)
    }

    pub(super) fn sys_openat(
        &mut self,
        dirfd: u64,
        path: u64,
        flags: u64,
        mode: u64,
    ) -> SyscallOutcome {
        let path = self.read_path_at(dirfd, path)?;
        let flags = OpenFlags((flags & 0xffff_ffff) as u32);
        if flags.has(OpenFlags::TMPFILE) {
            let fd = self.open_temporary(dirfd, &path, flags, mode)?;
            return Ok(SyscallResult::Return(fd));
        }
        // An exclusive create must not follow a link to an existing file.
        let follow =
            if flags.has(OpenFlags::NOFOLLOW) || flags.has(OpenFlags::CREAT | OpenFlags::EXCL) {
                Follow::No
            } else {
                Follow::Yes
            };
        if let Some(object) = self.security_file(&path) {
            if flags.has(OpenFlags::DIRECTORY) {
                return Err(Errno::ENOTDIR.into());
            }
            if flags.has(super::binder::CREATE_NEW) {
                return Err(Errno::EEXIST.into());
            }
            let file = Description::special(object, flags.0);
            let fd = self
                .fds
                .insert(Arc::new(file), flags.has(OpenFlags::CLOEXEC))?;
            return Ok(SyscallResult::Return(fd as u64));
        }
        if path.starts_with(b"/")
            && let Some(file) = self.open_generated(&path)
        {
            if flags.access() != OpenFlags::RDONLY || flags.has(OpenFlags::CREAT) {
                return Err(Errno::EACCES.into());
            }
            let file = file?;
            if flags.has(OpenFlags::DIRECTORY) && !file.is_directory() {
                return Err(Errno::ENOTDIR.into());
            }
            let fd = self
                .fds
                .insert(Arc::new(file.into()), flags.has(OpenFlags::CLOEXEC))?;
            return Ok(SyscallResult::Return(fd as u64));
        }
        if let Some(fd) = self.open_device(dirfd, &path, flags)? {
            return Ok(SyscallResult::Return(fd));
        }
        let resolved = self.resolve_at(dirfd, &path, follow)?;
        if let Some(file) = self
            .kernel()
            .cgroups()
            .open(&resolved, flags, self.ids().pid)?
        {
            access::check_open(self.root().ids(), self.credentials(), &resolved.host, flags)?;
            let file = Description::special(Object::Cgroup(file), flags.0);
            let fd = self
                .fds
                .insert(Arc::new(file), flags.has(OpenFlags::CLOEXEC))?;
            return Ok(SyscallResult::Return(fd as u64));
        }
        // The host applies its own umask too; it is normally no stricter.
        let mode = u32::try_from(mode & 0o7777).expect("masked") & !self.umask;
        let mut file = self.open_resolved(&resolved, flags, mode)?;
        if file.is_named_pipe() {
            let opened = self.kernel().open_fifo(Arc::new(file), flags)?;
            return self.finish_fifo(opened, flags);
        }
        // Reopened through its link, a memfd keeps its seals: they are the
        // file's.
        if follow == Follow::Yes
            && let Some(ProcEntry::Fd(source)) = self.proc_entry(&path)
            && let Some(source) = self.fds.get(source)?.host()
        {
            file.share_seals(source);
        }
        let fd = self
            .fds
            .insert(Arc::new(file.into()), flags.has(OpenFlags::CLOEXEC))?;
        Ok(SyscallResult::Return(fd as u64))
    }

    /// Gives a descriptor for the end of a named pipe, once somebody has
    /// the other open. A signal ends the wait (`ERESTARTSYS`).
    fn finish_fifo(
        &mut self,
        opened: Result<PipeEnd, Opening>,
        flags: OpenFlags,
    ) -> SyscallOutcome {
        let waiter = Arc::new(Waiter::new());
        let opening = match opened.or_else(|opening| opening.finish(&waiter)) {
            Ok(end) => {
                let file = Arc::new(Description::fifo(end));
                let fd = self.fds.insert(file, flags.has(OpenFlags::CLOEXEC))?;
                return Ok(SyscallResult::Return(fd as u64));
            }
            Err(opening) => opening,
        };
        if self.has_deliverable_signal() {
            return Err(Errno::ERESTARTSYS.into());
        }
        self.block_on(&waiter);
        let resume: Resume = Box::new(move |p, end| match end {
            WaitEnd::Interrupted => Err(Errno::ERESTARTSYS.into()),
            WaitEnd::Woken | WaitEnd::TimedOut => p.finish_fifo(Err(opening), flags),
        });
        Ok(SyscallResult::Block(Block::for_retry(waiter, None, resume)))
    }

    /// Opens the file at `path` for `truncate`, which takes only regular
    /// files this process may write.
    pub(super) fn open_to_truncate(&mut self, path: &[u8]) -> Result<OpenFile, Errno> {
        let resolved = self.resolve_at(CWD, path, Follow::Yes)?;
        if resolved.kept.is_none() {
            // Not opened to find out: opening a FIFO waits for a reader.
            match host_stat(&resolved.host, false)?.st_mode & libc::S_IFMT {
                libc::S_IFREG => {}
                libc::S_IFDIR => return Err(Errno::EISDIR),
                _ => return Err(Errno::EINVAL),
            }
        }
        self.open_resolved(&resolved, OpenFlags(OpenFlags::WRONLY), 0)
    }

    /// Makes a file without a name in the directory `path` (`O_TMPFILE`).
    fn open_temporary(
        &mut self,
        dirfd: u64,
        path: &[u8],
        flags: OpenFlags,
        mode: u64,
    ) -> SysResult {
        if !flags.has(OpenFlags::DIRECTORY) || flags.access() == OpenFlags::RDONLY {
            return Err(Errno::EINVAL.into());
        }
        let directory = self.resolve_at(dirfd, path, Follow::Yes)?;
        let meta = std::fs::metadata(&directory.host).map_err(|e| Errno::from_io(&e))?;
        if !meta.is_dir() {
            return Err(Errno::ENOTDIR.into());
        }
        if directory.kept.is_some() {
            return Err(Errno::EOPNOTSUPP.into());
        }
        let ids = self.root().ids();
        access::check_create(ids, self.credentials(), &directory.host.join("new"))?;
        let mode = u32::try_from(mode & 0o7777).expect("masked") & !self.umask;
        let file = OpenFile::temporary(&directory, flags, mode)?;
        access::own_new(ids, self.credentials(), file.host_path())?;
        let fd = self
            .fds
            .insert(Arc::new(file.into()), flags.has(OpenFlags::CLOEXEC))?;
        Ok(fd as u64)
    }

    /// Opens what a path was found to name, from where it is kept.
    fn open_resolved(
        &mut self,
        resolved: &Resolved,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<OpenFile, Errno> {
        match &resolved.kept {
            Some(kept) => self.open_kept(kept, resolved, flags, mode),
            None => self.open_or_create(resolved, flags, mode),
        }
    }

    /// Opens `resolved` if this process may, or makes it, its own, if
    /// `flags` ask for that and it is not there.
    fn open_or_create(
        &self,
        resolved: &Resolved,
        flags: OpenFlags,
        mode: u32,
    ) -> Result<OpenFile, Errno> {
        let ids = self.root().ids();
        while flags.has(OpenFlags::CREAT)
            && host_stat(&resolved.host, false).err() == Some(Errno::ENOENT)
        {
            access::check_create(ids, self.credentials(), &resolved.host)?;
            // Exclusively, so as to know that it is new.
            match OpenFile::open(resolved, flags.with(OpenFlags::EXCL), mode) {
                // Made by another meanwhile, for this open to find.
                Err(Errno::EEXIST) => {}
                Err(errno) => return Err(errno),
                Ok(file) => {
                    access::own_new(ids, self.credentials(), &resolved.host)?;
                    self.notify_created(&resolved.host);
                    return Ok(file);
                }
            }
        }
        let is_fifo = access::check_open(ids, self.credentials(), &resolved.host, flags)?;
        // The host has those that came with a descriptor open already.
        if is_fifo
            && !flags.has(OpenFlags::PATH)
            && !flags.has(OpenFlags::DIRECTORY)
            && !flags.has(OpenFlags::CREAT | OpenFlags::EXCL)
            && !resolved.host.starts_with("/dev/fd")
        {
            return OpenFile::named_pipe(resolved, flags);
        }
        OpenFile::open(resolved, flags, mode)
    }

    pub(super) fn sys_close(&mut self, fd: u64) -> SysResult {
        let fd = fd_arg(fd)?;
        let file = Arc::clone(self.fds.get(fd)?);
        self.fds.close(fd)?;
        self.closed(&file);
        drop(file);
        // The descriptor may have been a socket's last outside a queue.
        self.kernel().names().collect();
        Ok(0)
    }

    /// What closing a descriptor of `file` does, whether or not others are
    /// still open.
    fn closed(&self, file: &Description) {
        self.drop_record_locks(file);
        if let Some(Object::Binder(binder)) = file.object_ref() {
            binder.flush();
        }
    }

    pub(super) fn sys_lseek(&mut self, fd: u64, offset: u64, whence: u64) -> SysResult {
        let file = self.fds.get(fd_arg(fd)?)?.host_or(Errno::ESPIPE)?;
        let whence = u32::try_from(whence).map_err(|_| Errno::EINVAL)?;
        Ok(file.seek(offset.cast_signed(), whence)?)
    }

    pub(super) fn sys_fstat(&mut self, fd: u64, buf: u64) -> SysResult {
        let stat = self.fds.get(fd_arg(fd)?)?.stat(self.root().ids())?;
        self.mm.write_user(buf, &stat)?;
        Ok(0)
    }

    /// The host owner a chown to guest `uid` and `gid` sets, as in a Linux
    /// user namespace: -1 leaves an ID as it is, and an ID the namespace
    /// does not map is `EINVAL`.
    /// `chown`'s IDs: C `uid_t` and `gid_t`, so the low 32 bits.
    fn owner_args(uid: u64, gid: u64) -> (u32, u32) {
        ((uid & 0xffff_ffff) as u32, (gid & 0xffff_ffff) as u32)
    }

    pub(super) fn sys_fchown(&mut self, fd: u64, uid: u64, gid: u64) -> SysResult {
        let file = self.host_file(fd, "fchown")?;
        let (uid, gid) = Self::owner_args(uid, gid);
        let ids = self.root().ids();
        let target = XattrTarget::Fd(file.host_fd());
        let mode = access::check_chown(ids, self.credentials(), target, uid, gid)?;
        file.chown(ids, uid, gid)?;
        access::drop_set_ids(target, mode)?;
        Ok(0)
    }

    pub(super) fn sys_fchownat(
        &mut self,
        dirfd: u64,
        path: u64,
        uid: u64,
        gid: u64,
        flags: u64,
    ) -> SysResult {
        if flags & !PATH_FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let host = self.changed_host(dirfd, path, flags, "fchownat")?;
        let (uid, gid) = Self::owner_args(uid, gid);
        let (ids, path) = (self.root().ids(), c_path(&host)?);
        let target = XattrTarget::Path(&path);
        let mode = access::check_chown(ids, self.credentials(), target, uid, gid)?;
        crate::fs::chown_path(ids, &host, uid, gid)?;
        access::drop_set_ids(target, mode)?;
        Ok(0)
    }

    /// The host path of a file whose owner or times `call` changes.
    fn changed_host(
        &mut self,
        dirfd: u64,
        path: u64,
        flags: u64,
        call: &str,
    ) -> Result<std::path::PathBuf, SysError> {
        let path = self.read_path(path)?;
        if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return self.empty_path_host(dirfd, call);
        }
        // What the runtime makes up belongs to nobody to change.
        if path.starts_with(b"/") && self.is_generated(&path) {
            return Err(Errno::EPERM.into());
        }
        let follow = if flags & AT_SYMLINK_NOFOLLOW == 0 {
            Follow::Yes
        } else {
            Follow::No
        };
        Ok(self.resolve_at(dirfd, &path, follow)?.host)
    }

    /// `utimensat(dirfd, path, times, flags)`: sets when a file was last
    /// read and written, to now without `times`. Without a path, the file
    /// is `dirfd` itself (`futimens`).
    pub(super) fn sys_utimensat(
        &mut self,
        dirfd: u64,
        path: u64,
        times: u64,
        flags: u64,
    ) -> SysResult {
        let mut set = [(0, UTIME_NOW); 2];
        if times != 0 {
            let mut words = [0; 32];
            self.mm.read_user(times, &mut words)?;
            let word = |i| i64::from_le_bytes(words.as_chunks().0[i]);
            set = [(word(0), word(1)), (word(2), word(3))];
            if set.iter().all(|&(_, nanos)| nanos == UTIME_OMIT) {
                // Linux does not even look for the file.
                return Ok(0);
            }
        }
        if path == 0 && dirfd_arg(dirfd) != AT_FDCWD {
            if flags != 0 {
                return Err(Errno::EINVAL.into());
            }
            let file = self.host_file(dirfd, "utimensat")?;
            if file.is_path_only() {
                return Err(Errno::EBADF.into());
            }
            self.set_times(XattrTarget::Fd(file.host_fd()), set)?;
            return Ok(0);
        }
        if flags & !PATH_FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let host = c_path(&self.changed_host(dirfd, path, flags, "utimensat")?)?;
        self.set_times(XattrTarget::Path(&host), set)?;
        Ok(0)
    }

    /// Sets when `target` was last read and written, each as seconds and
    /// nanoseconds, if this process may.
    fn set_times(&self, target: XattrTarget<'_>, times: [(i64, i64); 2]) -> Result<(), Errno> {
        let mut host = [libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }; 2];
        for (host, (seconds, nanos)) in host.iter_mut().zip(times) {
            host.tv_sec = seconds;
            host.tv_nsec = match nanos {
                UTIME_NOW => libc::UTIME_NOW,
                UTIME_OMIT => libc::UTIME_OMIT,
                0..1_000_000_000 => nanos,
                _ => return Err(Errno::EINVAL),
            };
        }
        let touch = times.iter().all(|&(_, nanos)| nanos == UTIME_NOW);
        access::check_times(self.root().ids(), self.credentials(), target, touch)?;
        // The guest's links were resolved already.
        host_ok(match target {
            // SAFETY: the path is NUL-terminated, and there are two times.
            XattrTarget::Path(path) => unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    host.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            },
            // SAFETY: there are two times.
            XattrTarget::Fd(fd) => unsafe { libc::futimens(fd, host.as_ptr()) },
        })
    }

    pub(super) fn sys_fchmod(&mut self, fd: u64, mode: u64) -> SysResult {
        let mode = u32::try_from(mode & 0o7777).expect("masked");
        let file = self.host_file(fd, "fchmod")?;
        let (ids, target) = (self.root().ids(), XattrTarget::Fd(file.host_fd()));
        let mode = access::check_chmod(ids, self.credentials(), target, mode)?;
        file.chmod(mode)?;
        Ok(0)
    }

    /// Sets the mode of a host path, if this process may, without following
    /// a final host link (the guest's links were resolved already).
    fn chmod_host(&self, host: &std::path::Path, mode: u32) -> Result<(), Errno> {
        let path = c_path(host)?;
        let (ids, target) = (self.root().ids(), XattrTarget::Path(&path));
        let mode = access::check_chmod(ids, self.credentials(), target, mode)?;
        host_ok(crate::platform::chmod_nofollow(&path, mode))
    }

    /// Resolves `dirfd` itself for `*at` calls with `AT_EMPTY_PATH` and an
    /// empty path.
    fn empty_path_host(&self, dirfd: u64, call: &str) -> Result<std::path::PathBuf, SysError> {
        if dirfd_arg(dirfd) == AT_FDCWD {
            Ok(self.root().resolve(b"/", self.cwd(), Follow::Yes)?.host)
        } else {
            Ok(self.host_file(dirfd, call)?.host_path().to_path_buf())
        }
    }

    pub(super) fn sys_fchmodat(
        &mut self,
        dirfd: u64,
        path: u64,
        mode: u64,
        flags: u64,
    ) -> SysResult {
        if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let mode = u32::try_from(mode & 0o7777).expect("masked");
        let path = self.read_path(path)?;
        if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            // The descriptor's file itself, which works even through an
            // O_PATH descriptor (unlike fchmod).
            let host = self.empty_path_host(dirfd, "fchmodat")?;
            self.chmod_host(&host, mode)?;
            return Ok(0);
        }
        let follow = if flags & AT_SYMLINK_NOFOLLOW == 0 {
            Follow::Yes
        } else {
            Follow::No
        };
        let resolved = self.resolve_at(dirfd, &path, follow)?;
        let meta = std::fs::symlink_metadata(&resolved.host).map_err(|e| Errno::from_io(&e))?;
        if meta.file_type().is_symlink() {
            // Linux cannot change a link's own mode.
            return Err(Errno::EOPNOTSUPP.into());
        }
        self.chmod_host(&resolved.host, mode)?;
        Ok(0)
    }

    /// Makes a regular file or a named pipe. Sockets are only made by binding
    /// them, and devices by nobody, as without `CAP_MKNOD`.
    pub(super) fn sys_mknodat(&mut self, dirfd: u64, path: u64, mode: u64) -> SysResult {
        // The kernel takes a `umode_t`, of 16 bits.
        let kind = mode & 0o170_000;
        let is_pipe = match kind {
            0 | 0o100_000 => false,
            0o010_000 => true,
            0o020_000 | 0o040_000 | 0o060_000 | 0o140_000 => return Err(Errno::EPERM.into()),
            _ => return Err(Errno::EINVAL.into()),
        };
        let path = self.read_path(path)?;
        let resolved = self.resolve_at(dirfd, &path, Follow::No)?;
        if resolved.host.symlink_metadata().is_ok() {
            return Err(Errno::EEXIST.into());
        }
        if path.ends_with(b"/") {
            return Err(Errno::ENOENT.into());
        }
        if resolved.kept.is_some() {
            return Err(Errno::EPERM.into());
        }
        self.kernel().cgroups().check_names_change(&resolved.host)?;
        let (ids, creds) = (self.root().ids(), self.credentials());
        access::check_create(ids, creds, &resolved.host)?;
        let mode = u32::try_from(mode & 0o7777).expect("masked") & !self.umask;
        if is_pipe {
            let host = c_path(&resolved.host)?;
            let mode = libc::mode_t::try_from(mode).expect("masked");
            // SAFETY: the path is NUL-terminated.
            host_ok(unsafe { libc::mkfifo(host.as_ptr(), mode) })?;
        } else {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&resolved.host)
                .map_err(|e| Errno::from_io(&e))?;
        }
        access::own_new(ids, creds, &resolved.host)?;
        self.notify_created(&resolved.host);
        Ok(0)
    }

    pub(super) fn sys_mkdirat(&mut self, dirfd: u64, path: u64, mode: u64) -> SysResult {
        let path = self.read_path(path)?;
        let resolved = self.resolve_at(dirfd, &path, Follow::No)?;
        let mode = u32::try_from(mode & 0o7777).expect("masked") & !self.umask;
        if let Some(kept) = &resolved.kept {
            let made = self.ask_keeper(kept, Want::MakeDir(mode));
            if made.is_err() && resolved.host.symlink_metadata().is_ok() {
                // It need not be asked.
                self.keeper.asked = None;
                return Err(Errno::EEXIST.into());
            }
            made?;
            return Ok(0);
        }
        let (ids, creds) = (self.root().ids(), self.credentials());
        access::check_create(ids, creds, &resolved.host)?;
        let mode = libc::mode_t::try_from(mode).expect("masked");
        // SAFETY: the path is NUL-terminated.
        host_ok(unsafe { libc::mkdir(c_path(&resolved.host)?.as_ptr(), mode) })?;
        access::own_new(ids, creds, &resolved.host)?;
        for control in self.kernel().cgroups().made_directory(&resolved.host)? {
            access::own_new(ids, creds, &control)?;
        }
        self.notify_created(&resolved.host);
        Ok(0)
    }

    /// The target is kept as the guest gave it, and resolved in the root
    /// whenever the link is followed.
    pub(super) fn sys_symlinkat(&mut self, target: u64, dirfd: u64, path: u64) -> SysResult {
        let target = self.read_path(target)?;
        if target.is_empty() {
            return Err(Errno::ENOENT.into());
        }
        let path = self.read_path(path)?;
        // A trailing slash asks for a directory, which a new link is not. It
        // must not lead through a link already there, either.
        let end = path.iter().rposition(|&b| b != b'/').map_or(1, |i| i + 1);
        let name = &path[..end.min(path.len())];
        let resolved = self.resolve_at(dirfd, name, Follow::No)?;
        if name.len() < path.len() && resolved.host.symlink_metadata().is_err() {
            return Err(Errno::ENOENT.into());
        }
        self.kernel().cgroups().check_names_change(&resolved.host)?;
        access::check_create(self.root().ids(), self.credentials(), &resolved.host)?;
        let target = CString::new(target).expect("read up to a NUL");
        // SAFETY: both paths are NUL-terminated.
        host_ok(unsafe { libc::symlink(target.as_ptr(), c_path(&resolved.host)?.as_ptr()) })?;
        access::own_new(self.root().ids(), self.credentials(), &resolved.host)?;
        self.notify_created(&resolved.host);
        Ok(0)
    }

    /// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`.
    pub(super) fn sys_linkat(
        &mut self,
        [old_dirfd, old]: [u64; 2],
        [new_dirfd, new]: [u64; 2],
        flags: u64,
    ) -> SysResult {
        if flags & !(AT_SYMLINK_FOLLOW + AT_EMPTY_PATH) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let mut old = self.read_path(old)?;
        let new = self.read_path(new)?;
        let mut follow = Follow::No;
        if old.is_empty() && flags & AT_EMPTY_PATH != 0 {
            old = format!("/proc/self/fd/{}", fd_arg(old_dirfd)?).into_bytes();
            follow = Follow::Yes;
        } else if flags & AT_SYMLINK_FOLLOW != 0 {
            follow = Follow::Yes;
        }
        if follow == Follow::Yes
            && let Some(ProcEntry::Fd(fd)) = self.proc_entry(&old)
            && !(self.fds.get(fd)?.file())
                .ok_or(Errno::EXDEV)?
                .is_linkable()
        {
            return Err(Errno::ENOENT.into());
        }
        let old = self.resolve_at(old_dirfd, &old, follow)?;
        let new = self.resolve_at(new_dirfd, &new, Follow::No)?;
        // A FUSE file system's have one name. The host refuses directories.
        if old.kept.as_ref().or(new.kept.as_ref()).is_some() {
            return Err(Errno::EPERM.into());
        }
        let (ids, who) = (self.root().ids(), self.credentials());
        access::check_link(ids, who, &old.host)?;
        self.kernel().cgroups().check_names_change(&new.host)?;
        access::check_create(ids, who, &new.host)?;
        std::fs::hard_link(&old.host, &new.host).map_err(|e| Errno::from_io(&e))?;
        self.notify_created(&new.host);
        Ok(0)
    }

    pub(super) fn sys_unlinkat(&mut self, dirfd: u64, path: u64, flags: u64) -> SysResult {
        if flags & !AT_REMOVEDIR != 0 {
            return Err(Errno::EINVAL.into());
        }
        let path = self.read_path(path)?;
        let resolved = self.resolve_at(dirfd, &path, Follow::No)?;
        if let Some(kept) = &resolved.kept {
            let want = if flags & AT_REMOVEDIR != 0 {
                Want::RemoveDir
            } else {
                Want::Unlink
            };
            self.ask_keeper(kept, want)?;
            return Ok(0);
        }
        access::check_remove(self.root().ids(), self.credentials(), &resolved.host)?;
        let host = c_path(&resolved.host)?;
        let watched = self.watched_entry(&resolved.host);
        if flags & AT_REMOVEDIR != 0 {
            self.kernel().cgroups().remove(&resolved.host)?;
            // SAFETY: the path is NUL-terminated.
            host_ok(unsafe { libc::rmdir(host.as_ptr()) })?;
        } else {
            // macOS says EPERM for a directory, Linux EISDIR.
            let st = host_stat(&resolved.host, false)?;
            if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(Errno::EISDIR.into());
            }
            self.kernel().cgroups().check_names_change(&resolved.host)?;
            // SAFETY: the path is NUL-terminated.
            host_ok(unsafe { libc::unlink(host.as_ptr()) })?;
            if st.st_mode & libc::S_IFMT == libc::S_IFSOCK {
                self.kernel().names().unbind(&Name::Node(Node::of(&st)));
            }
            // A pin goes with its name.
            self.kernel().unpin_bpf(crate::fs::file_id(&st));
        }
        if let Some(entry) = watched {
            self.notify_removed(&resolved.host, entry);
        }
        Ok(0)
    }

    pub(super) fn sys_renameat2(
        &mut self,
        old_dirfd: u64,
        old: u64,
        new_dirfd: u64,
        new: u64,
        flags: u64,
    ) -> SysResult {
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0
            || flags & RENAME_NOREPLACE != 0 && flags & RENAME_EXCHANGE != 0
        {
            return Err(Errno::EINVAL.into());
        }
        if flags & RENAME_WHITEOUT != 0 {
            return Err(SysError::Unsupported("RENAME_WHITEOUT".into()));
        }
        let old = self.read_path(old)?;
        let new = self.read_path(new)?;
        let from = self.resolve_at(old_dirfd, &old, Follow::No)?;
        let to = self.resolve_at(new_dirfd, &new, Follow::No)?;
        match (from.kept, to.kept) {
            (None, None) => {}
            (Some(from), Some(to)) if Arc::ptr_eq(&from.keeper, &to.keeper) => {
                let flags = u32::try_from(flags).expect("checked");
                let to = to.names;
                self.ask_keeper(&from, Want::Rename { to, flags })?;
                return Ok(0);
            }
            // Two file systems.
            _ => return Err(Errno::EXDEV.into()),
        }
        let (from_host, to_host) = (from.host, to.host);
        for host in [&from_host, &to_host] {
            self.kernel().cgroups().check_names_change(host)?;
        }
        // One that may not replace anything says so first.
        if flags & RENAME_NOREPLACE == 0 || to_host.symlink_metadata().is_err() {
            access::check_rename(
                self.root().ids(),
                self.credentials(),
                &from_host,
                &to_host,
                flags & RENAME_EXCHANGE != 0,
            )?;
        }
        let (from, to) = (c_path(&from_host)?, c_path(&to_host)?);
        let moved = self.watched_entry(&from_host);
        let replaced = moved.and(super::inotify::Entry::at(&to_host));
        crate::platform::rename_with_flags(
            &from,
            &to,
            flags == RENAME_NOREPLACE,
            flags == RENAME_EXCHANGE,
            self.root().ids() != crate::fs::IdMap::Identity,
        )?;
        if let Some(moved) = moved {
            self.notify_moved(
                &from_host,
                &to_host,
                moved,
                replaced,
                flags == RENAME_EXCHANGE,
            );
        }
        Ok(0)
    }

    pub(super) fn sys_umask(&mut self, mask: u64) -> SysResult {
        let old = self.umask;
        self.umask = u32::try_from(mask & 0o777).expect("masked");
        Ok(old.into())
    }

    pub(super) fn sys_statfs(&mut self, path: u64, buf: u64) -> SysResult {
        let path = self.read_path(path)?;
        if crate::selinux::in_selinuxfs(&path) {
            self.mm.write_user(buf, &selinuxfs_statfs())?;
            return Ok(0);
        }
        let resolved = self.resolve_at(CWD, &path, Follow::Yes)?;
        let host = CString::new(resolved.host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        // SAFETY: an all-zero statfs is a valid value to overwrite.
        let mut stat: libc::statfs = unsafe { core::mem::zeroed() };
        // SAFETY: `host` is NUL-terminated and `stat` is a valid out-pointer.
        if unsafe { libc::statfs(host.as_ptr(), &mut stat) } != 0 {
            return Err(Errno::last_host().into());
        }
        self.mm.write_user(buf, &linux_statfs(&stat))?;
        Ok(0)
    }

    pub(super) fn sys_fstatfs(&mut self, fd: u64, buf: u64) -> SysResult {
        let file = self.host_file(fd, "fstatfs")?;
        // SAFETY: an all-zero statfs is a valid value to overwrite.
        let mut stat: libc::statfs = unsafe { core::mem::zeroed() };
        // SAFETY: the descriptor is open for as long as `file` lives, and
        // `stat` is a valid out-pointer.
        if unsafe { libc::fstatfs(file.host_fd(), &mut stat) } != 0 {
            return Err(Errno::last_host().into());
        }
        self.mm.write_user(buf, &linux_statfs(&stat))?;
        Ok(0)
    }

    pub(super) fn sys_newfstatat(
        &mut self,
        dirfd: u64,
        path: u64,
        buf: u64,
        flags: u64,
    ) -> SysResult {
        if flags & !STAT_FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let stat = self.stat_at(dirfd, path, flags)?;
        self.mm.write_user(buf, &stat)?;
        Ok(0)
    }

    pub(super) fn sys_statx(
        &mut self,
        dirfd: u64,
        path: u64,
        flags: u64,
        mask: u64,
        buf: u64,
    ) -> SysResult {
        // Both are 32 bits wide.
        let flags = flags & 0xffff_ffff;
        if flags & !(STAT_FLAGS + AT_STATX_SYNC_TYPE) != 0
            || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE
            || mask & STATX_RESERVED != 0
        {
            return Err(Errno::EINVAL.into());
        }
        let stat = self.stat_at(dirfd, path, flags)?;
        self.mm.write_user(buf, &statx_of(&stat))?;
        Ok(0)
    }

    /// The `struct stat` of the file at `path` from `dirfd`, or with
    /// `AT_EMPTY_PATH` of `dirfd` itself.
    fn stat_at(&mut self, dirfd: u64, path: u64, flags: u64) -> Result<[u8; STAT_SIZE], SysError> {
        let path = self.read_path_at(dirfd, path)?;
        Ok(if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            if dirfd_arg(dirfd) == AT_FDCWD {
                let cwd = self.root().resolve(b"/", self.cwd(), Follow::Yes)?;
                stat_path(&cwd.host, true, self.root().ids())?
            } else {
                self.fds.get(fd_arg(dirfd)?)?.stat(self.root().ids())?
            }
        } else if path.starts_with(b"/")
            && let Some(file) = self.open_generated(&path)
        {
            file?.stat(self.root().ids())?
        } else if flags & AT_SYMLINK_NOFOLLOW == 0
            && let Some(ProcEntry::Fd(fd)) = self.proc_entry(&path)
        {
            // What is open, whether or not a path leads to it: macOS cannot
            // look at a directory through its own links to descriptors.
            let file = self.fds.get(fd).map_err(|_| Errno::ENOENT)?;
            file.stat(self.root().ids())?
        } else {
            let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
            let resolved =
                self.resolve_at(dirfd, &path, if follow { Follow::Yes } else { Follow::No })?;
            if let Some(kept) = &resolved.kept {
                self.ask_keeper(kept, Want::Find)?;
            }
            stat_path(&resolved.host, follow, self.root().ids())?
        })
    }

    pub(super) fn sys_faccessat(
        &mut self,
        dirfd: u64,
        path: u64,
        mode: u64,
        flags: u64,
    ) -> SysResult {
        if mode & !0o7 != 0 || flags & !(AT_SYMLINK_NOFOLLOW | AT_EACCESS | AT_EMPTY_PATH) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let path = self.read_path_at(dirfd, path)?;
        // Binder devices are character devices anyone may read and write,
        // as Android's `ueventd` makes them.
        if self.is_binder_device(dirfd, &path) {
            const X_OK: u64 = 1;
            return if mode & X_OK == 0 {
                Ok(0)
            } else {
                Err(Errno::EACCES.into())
            };
        }
        if self.is_dma_heap(dirfd, &path) {
            const R_OK: u64 = 4;
            return if mode & !R_OK == 0 {
                Ok(0)
            } else {
                Err(Errno::EACCES.into())
            };
        }
        // Generated files are read-only, as `openat` opens them; the
        // directories among them may be searched.
        if path.starts_with(b"/") && self.is_generated(&path) {
            const W_OK: u64 = 2;
            const W_OR_X_OK: u64 = 3;
            let denied = if self.generated_listing(&path).is_some() {
                W_OK
            } else {
                W_OR_X_OK
            };
            return if mode & denied == 0 {
                Ok(0)
            } else {
                Err(Errno::EACCES.into())
            };
        }
        let real;
        let who = if flags & AT_EACCESS == 0 {
            real = self.credentials().for_access();
            &real
        } else {
            self.credentials()
        };
        let host = if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            self.empty_path_host(dirfd, "faccessat")?
        } else {
            let follow = if flags & AT_SYMLINK_NOFOLLOW == 0 {
                Follow::Yes
            } else {
                Follow::No
            };
            let resolved = self.resolve_as(who, dirfd, &path, follow)?;
            if let Some(kept) = &resolved.kept {
                let uses = u32::try_from(mode).expect("masked");
                let want = if uses == 0 {
                    Want::Find
                } else {
                    Want::Access(uses)
                };
                self.ask_keeper(kept, want)?;
                return Ok(0);
            }
            resolved.host
        };
        let want = u32::try_from(mode).expect("masked");
        access::check(self.root().ids(), who, &host, want)?;
        let c_path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
        // R_OK, W_OK and X_OK have the same values on both systems.
        let host_mode = i32::try_from(mode).expect("masked");
        // `resolve_at` already resolved every symlink that should be followed
        // inside the guest root, so never let the host follow one.
        // SAFETY: `c_path` is NUL-terminated.
        if unsafe {
            libc::faccessat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                host_mode,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(Errno::last_host().into());
        }
        Ok(0)
    }

    /// Which of the `/proc/self` links the runtime emulates `path` is, if
    /// any. Only absolute paths spelled this way are recognized.
    fn proc_entry(&self, path: &[u8]) -> Option<ProcEntry> {
        let pid = self.ids().pid.to_string();
        let rest = path
            .strip_prefix(b"/proc/self/")
            .or_else(|| path.strip_prefix(format!("/proc/{pid}/").as_bytes()))?;
        if rest == b"exe" {
            return Some(ProcEntry::Exe);
        }
        let fd = rest.strip_prefix(b"fd/")?;
        // Digits only: `parse` would also accept a leading `+`.
        if fd.is_empty() || !fd.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(fd)
            .ok()?
            .parse()
            .ok()
            .map(ProcEntry::Fd)
    }

    /// The target of one of the `/proc/self` links the runtime emulates.
    fn proc_link(&self, path: &[u8]) -> Option<Result<Vec<u8>, Errno>> {
        Some(match self.proc_entry(path)? {
            ProcEntry::Exe => Ok(self.exe().to_vec()),
            ProcEntry::Fd(fd) => self.fds.get(fd).map(|f| f.path()),
        })
    }

    pub(super) fn sys_readlinkat(
        &mut self,
        dirfd: u64,
        path: u64,
        buf: u64,
        size: u64,
    ) -> SysResult {
        let size = i32::try_from(size)
            .ok()
            .filter(|&s| s > 0)
            .ok_or(Errno::EINVAL)?;
        let path = self.read_path_at(dirfd, path)?;
        let target = match self.proc_link(&path) {
            Some(target) => target?,
            None => {
                let resolved = self.resolve_at(dirfd, &path, Follow::No)?;
                let target =
                    std::fs::read_link(&resolved.host).map_err(|e| match e.raw_os_error() {
                        Some(libc::EINVAL) => Errno::EINVAL, // not a link
                        _ => Errno::from_io(&e),
                    })?;
                std::os::unix::ffi::OsStrExt::as_bytes(target.as_os_str()).to_vec()
            }
        };
        let n = target.len().min(size.unsigned_abs() as usize);
        self.mm.write_user(buf, &target[..n])?;
        Ok(n as u64)
    }

    pub(super) fn sys_getdents64(&mut self, fd: u64, buf: u64, count: u64) -> SysResult {
        let file = Arc::clone(directory(self.fds.get(fd_arg(fd)?)?)?);
        let capacity = to_usize(count.min(u64::from(u32::MAX)));
        self.mm
            .check_user(buf, capacity as u64, crate::vma::Access::Write)?;
        let records = match file.listed() {
            Some(listing) => file.read_listing(capacity, || self.list(listing))?,
            None => {
                let shown = self.names_shown(&file)?;
                file.read_directory(capacity, shown.as_deref())?
            }
        };
        self.mm.write_user(buf, &records)?;
        Ok(records.len() as u64)
    }

    pub(super) fn sys_dup(&mut self, fd: u64) -> SysResult {
        let file = Arc::clone(self.fds.get(fd_arg(fd)?)?);
        Ok(self.fds.insert(file, false)? as u64)
    }

    pub(super) fn sys_dup3(&mut self, old: u64, new: u64, flags: u64) -> SysResult {
        if flags & !u64::from(OpenFlags::CLOEXEC) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let (old, new) = (fd_arg(old)?, fd_arg(new)?);
        if old == new {
            return Err(Errno::EINVAL.into());
        }
        let file = Arc::clone(self.fds.get(old)?);
        let replaced = self.fds.get(new).ok().map(Arc::clone);
        self.fds.insert_at(new, file, flags != 0)?;
        // It closed whatever `new` was.
        // Dropped at the end of the block, before the names are collected.
        if let Some(replaced) = replaced {
            self.closed(&replaced);
        }
        self.kernel().names().collect();
        Ok(new as u64)
    }

    pub(super) fn sys_fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> SysResult {
        let fd = fd_arg(fd)?;
        let file = Arc::clone(self.fds.get(fd)?);
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min = fd_arg(arg).map_err(|_| Errno::EINVAL)?;
                Ok(self.fds.insert_from(min, file, cmd == F_DUPFD_CLOEXEC)? as u64)
            }
            F_GETFD => Ok(u64::from(self.fds.cloexec(fd)?)),
            F_SETFD => {
                self.fds.set_cloexec(fd, arg & FD_CLOEXEC != 0)?;
                Ok(0)
            }
            F_GETFL => Ok(u64::from(file.status_flags())),
            F_SETFL => {
                file.set_status_flags((arg & 0xffff_ffff) as u32)?;
                Ok(0)
            }
            super::memfd::F_ADD_SEALS | super::memfd::F_GET_SEALS => {
                let host = file.host_or(Errno::EINVAL)?;
                self.seals_fcntl(host, cmd, arg)
            }
            F_GETPIPE_SZ => Ok(match file.object_ref() {
                Some(Object::Pipe(end)) => end.capacity() as u64,
                _ if file.host().is_some_and(|host| host.is_fifo()) => PIPE_CAPACITY as u64,
                _ => return Err(Errno::EBADF.into()),
            }),
            F_SETPIPE_SZ => self.set_pipe_size(&file, arg),
            _ => Err(SysError::Unsupported(format!("fcntl command {cmd}"))),
        }
    }

    /// `F_SETPIPE_SZ`: has a pipe hold at least `size` bytes, and gives how
    /// many it does: whole pages, and a power of two of them.
    fn set_pipe_size(&self, file: &Description, size: u64) -> SysResult {
        let size = to_usize(size & 0xffff_ffff);
        let pipe = match file.object_ref() {
            Some(Object::Pipe(end)) => Some(end),
            _ if file.host().is_some_and(|host| host.is_fifo()) => None,
            _ => return Err(Errno::EBADF.into()),
        };
        if size > 1 << 31 {
            return Err(Errno::EINVAL.into());
        }
        let capacity = size.max(to_usize(PAGE_SIZE)).next_power_of_two();
        // One of the Mac's is as big as it is.
        let limit = match pipe {
            None => PIPE_CAPACITY,
            Some(_) if self.credentials().capable(cap::SYS_RESOURCE) => usize::MAX,
            Some(end) => MAX_PIPE_CAPACITY.max(end.capacity()),
        };
        if capacity > limit {
            return Err(Errno::EPERM.into());
        }
        let Some(end) = pipe else {
            return Ok(PIPE_CAPACITY as u64);
        };
        end.set_capacity(capacity)?;
        Ok(capacity as u64)
    }

    /// `FIONREAD`: writes how many bytes `file` has to read, in the 32 bits
    /// Linux has for them.
    fn bytes_to_read(&mut self, file: &Description, arg: u64) -> SysResult {
        let bytes = match (file.object_ref(), file.host()) {
            (Some(Object::Pipe(end)), _) => Some(end.available() as u64),
            (Some(Object::Inotify(inotify)), _) => Some(inotify.available() as u64),
            (Some(Object::Internet(socket)), _) => Some(socket.available()?.into()),
            (_, Some(host)) => match host.left()? {
                None if !host.is_fifo() => return Err(Errno::ENOTTY.into()),
                left => left.map(i64::cast_unsigned),
            },
            _ => None,
        };
        let Some(bytes) = bytes else {
            return Err(SysError::Unsupported(format!(
                "ioctl request {FIONREAD:#x}"
            )));
        };
        self.mm.write_user(arg, &bytes.to_le_bytes()[..4])?;
        Ok(0)
    }

    pub(super) fn sys_ioctl(
        &mut self,
        fd: u64,
        request: u64,
        arg: u64,
    ) -> Result<SyscallResult, SysError> {
        let fd = fd_arg(fd)?;
        let file = Arc::clone(self.fds.get(fd)?);
        let request = request & 0xffff_ffff;
        if !matches!(request, FIOCLEX | FIONCLEX) {
            match file.object_ref() {
                Some(Object::Userfaultfd(uffd)) => {
                    return self
                        .userfaultfd_ioctl(uffd, request, arg)
                        .map(SyscallResult::Return);
                }
                Some(Object::Binder(_)) => return self.binder_ioctl(file, request, arg),
                Some(Object::Input(device)) => {
                    let done = self.input_ioctl(device, request, arg);
                    return done.map(SyscallResult::Return);
                }
                Some(Object::DmaHeap) => {
                    return self.dma_heap_ioctl(request, arg).map(SyscallResult::Return);
                }
                Some(Object::Fuse(device)) => {
                    // The number of a descriptor. Nothing else is known.
                    if request != crate::fuse::PASSTHROUGH_OPEN {
                        return Err(Errno::ENOTTY.into());
                    }
                    let mut passed = [0; 4];
                    self.mm.read_user(arg, &mut passed)?;
                    let passed = self.fds.get(fd_arg(u32::from_le_bytes(passed).into())?)?;
                    let passed = Arc::clone(passed);
                    let number = device.pass(passed);
                    return Ok(SyscallResult::Return(number.into()));
                }
                _ => {}
            }
            if let Some(host) = file.host()
                && host.seals().is_some()
                && super::memfd::is_ashmem_request(request)
            {
                return self
                    .memfd_ashmem_ioctl(host, request, arg)
                    .map(SyscallResult::Return);
            }
            if file.host().is_some_and(|host| host.seals().is_some())
                && super::dma_heap::is_buffer_request(request)
            {
                return self.dma_buf_ioctl(request, arg).map(SyscallResult::Return);
            }
        }
        let result = match request {
            // Terminals are not emulated yet: report "not a terminal", which
            // every program must handle.
            // And no file system here is F2FS.
            // Nor does one keep flags or quotas.
            TCGETS
            | TIOCGWINSZ
            | F2FS_IOC_GET_FEATURES
            | FS_IOC_GETFLAGS
            | FS_IOC_FSGETXATTR
            | FS_IOC_FSSETXATTR => Err(Errno::ENOTTY.into()),
            // As an ext4 made without fs-verity.
            FS_IOC_ENABLE_VERITY | FS_IOC_MEASURE_VERITY if file.host().is_some() => {
                Err(Errno::EOPNOTSUPP.into())
            }
            FIONREAD => self.bytes_to_read(&file, arg),
            crate::fs::SIOCGIFCONF if file.is_socket() && self.kernel().network().is_some() => {
                // `struct ifconf` on AArch64: `i32 ifc_len`, 4-byte pad, `u64 ifc_buf`.
                let mut ifconf = [0u8; 16];
                self.mm.read_user(arg, &mut ifconf)?;
                let len = i32::from_le_bytes(ifconf[..4].try_into().expect("4 bytes"));
                let buf = u64::from_le_bytes(ifconf[8..16].try_into().expect("8 bytes"));
                let entries = crate::fs::interface_addresses();
                let written = if buf == 0 {
                    entries.len() * crate::fs::IFREQ
                } else {
                    let room = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
                    let count = (room / crate::fs::IFREQ).min(entries.len());
                    let out = entries[..count].concat();
                    self.mm.write_user(buf, &out)?;
                    out.len()
                };
                let written = i32::try_from(written).unwrap_or(i32::MAX);
                self.mm.write_user(arg, &written.to_le_bytes())?;
                Ok(0)
            }
            _ if crate::fs::asks_of_interface(request)
                && file.is_socket()
                && self.kernel().network().is_some() =>
            {
                let mut ifreq = [0; crate::fs::IFREQ];
                self.mm.read_user(arg, &mut ifreq)?;
                crate::fs::ask_interface(request, &mut ifreq)?;
                self.mm.write_user(arg, &ifreq)?;
                Ok(0)
            }
            FIOCLEX | FIONCLEX => {
                self.fds.set_cloexec(fd, request == FIOCLEX)?;
                Ok(0)
            }
            other => Err(SysError::Unsupported(format!("ioctl request {other:#x}"))),
        };
        result.map(SyscallResult::Return)
    }

    pub(super) fn sys_getcwd(&mut self, buf: u64, size: u64) -> SysResult {
        let mut cwd = self.cwd().to_vec();
        cwd.push(0);
        if (cwd.len() as u64) > size {
            return Err(Errno::ERANGE.into());
        }
        self.mm.write_user(buf, &cwd)?;
        Ok(cwd.len() as u64)
    }

    pub(super) fn sys_chdir(&mut self, path: u64) -> SysResult {
        let path = self.read_path(path)?;
        let resolved = self.resolve_at(CWD, &path, Follow::Yes)?;
        let metadata = std::fs::metadata(&resolved.host).map_err(|e| Errno::from_io(&e))?;
        if !metadata.is_dir() {
            return Err(Errno::ENOTDIR.into());
        }
        let ids = self.root().ids();
        access::check(ids, self.credentials(), &resolved.host, access::EXEC)?;
        self.set_cwd(resolved.guest);
        Ok(0)
    }

    pub(super) fn sys_fchdir(&mut self, fd: u64) -> SysResult {
        let file = Arc::clone(directory(self.fds.get(fd_arg(fd)?)?)?);
        let ids = self.root().ids();
        access::check(ids, self.credentials(), file.host_path(), access::EXEC)?;
        self.set_cwd(file.path().to_vec());
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::fs::testing::TempDir;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_in, ret};
    use crate::syscall::{SyscallError, SyscallResult};
    use crate::wait::WaitEnd;

    const CWD: u64 = (-100i64).cast_unsigned();

    /// A root with `/etc/hosts`, `/lib -> /usr/lib` and `/usr/lib/libc.so`.
    fn root() -> TempDir {
        let dir = TempDir::new();
        let p = dir.path();
        std::fs::create_dir_all(p.join("etc")).unwrap();
        std::fs::write(p.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
        std::fs::create_dir_all(p.join("usr/lib")).unwrap();
        std::fs::write(p.join("usr/lib/libc.so"), b"\x7fELF").unwrap();
        symlink("/usr/lib", p.join("lib")).unwrap();
        dir
    }

    struct Guest {
        p: Process,
        scratch: u64,
        _dir: TempDir,
    }

    impl Guest {
        fn new() -> Self {
            let dir = root();
            let (p, scratch) = process_in(dir.path());
            Self {
                p,
                scratch,
                _dir: dir,
            }
        }

        /// Places a NUL-terminated string in scratch memory at `slot`.
        fn string(&mut self, slot: u64, s: &str) -> u64 {
            let addr = self.scratch + slot * 512;
            let mut bytes = s.as_bytes().to_vec();
            bytes.push(0);
            self.p.mm.write_user(addr, &bytes).unwrap();
            addr
        }

        fn call(&mut self, number: u64, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
            self.p.syscall(number, args)
        }

        fn value(&mut self, number: u64, args: [u64; 6]) -> u64 {
            match self.call(number, args) {
                Ok(SyscallResult::Return(v)) if v.cast_signed() >= 0 => v,
                other => panic!("syscall {number} failed: {other:?}"),
            }
        }

        fn open(&mut self, path: &str, flags: u64) -> u64 {
            let path = self.string(0, path);
            self.value(nr::OPENAT, [CWD, path, flags, 0o644, 0, 0])
        }

        fn read_bytes(&mut self, addr: u64, len: usize) -> Vec<u8> {
            let mut buf = vec![0u8; len];
            self.p.mm.read_user(addr, &mut buf).unwrap();
            buf
        }
    }

    #[test]
    fn open_resolves_inside_the_root() {
        let mut g = Guest::new();
        let fd = g.open("/lib/libc.so", 0);
        assert_eq!(fd, 3, "after the standard streams");
        let buf = g.scratch + 4096;
        assert_eq!(g.call(nr::READ, [fd, buf, 16, 0, 0, 0]), ret(4));
        assert_eq!(g.read_bytes(buf, 4), b"\x7fELF");
        // Relative to a directory descriptor, and with `..` at the root.
        let etc = g.open("/etc", u64::from(OpenFlags::DIRECTORY));
        let name = g.string(1, "../../etc/hosts");
        let hosts = g.value(nr::OPENAT, [etc, name, 0, 0, 0, 0]);
        assert_eq!(hosts, 5);
        // Errors.
        let missing = g.string(2, "/etc/nope");
        assert_eq!(
            g.call(nr::OPENAT, [CWD, missing, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        let not_dir = g.string(3, "hosts");
        assert_eq!(
            g.call(nr::OPENAT, [hosts, not_dir, 0, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
        let link = g.string(4, "/lib");
        assert_eq!(
            g.call(
                nr::OPENAT,
                [CWD, link, u64::from(OpenFlags::NOFOLLOW), 0, 0, 0]
            ),
            err(Errno::ELOOP)
        );
        assert_eq!(
            g.call(
                nr::OPENAT,
                [CWD, missing, u64::from(OpenFlags::TMPFILE), 0, 0, 0]
            ),
            err(Errno::EINVAL),
            "neither for a directory nor to write"
        );
        assert_eq!(
            g.call(nr::OPENAT, [CWD, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn create_write_and_reopen() {
        let mut g = Guest::new();
        let flags = OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::EXCL | OpenFlags::CLOEXEC;
        let fd = g.open("/etc/new", u64::from(flags));
        assert_eq!(
            g.call(nr::FCNTL, [fd, F_GETFD, 0, 0, 0, 0]),
            ret(FD_CLOEXEC)
        );
        let data = g.string(1, "written");
        assert_eq!(g.call(nr::WRITE, [fd, data, 7, 0, 0, 0]), ret(7));
        let path = g.string(0, "/etc/new");
        assert_eq!(
            g.call(nr::OPENAT, [CWD, path, u64::from(flags), 0, 0, 0]),
            err(Errno::EEXIST)
        );
        let r = g.open("/etc/new", 0);
        let buf = g.scratch + 4096;
        assert_eq!(g.call(nr::READ, [r, buf, 100, 0, 0, 0]), ret(7));
        assert_eq!(g.read_bytes(buf, 7), b"written");
        assert_eq!(
            std::fs::read(g._dir.path().join("etc/new")).unwrap(),
            b"written"
        );
    }

    #[test]
    fn umask_applies_to_new_files() {
        let mut g = Guest::new();
        assert_eq!(
            g.call(nr::UMASK, [0o077 | 0o7000, 0, 0, 0, 0, 0]),
            ret(0o022)
        );
        assert_eq!(
            g.call(nr::UMASK, [0o027, 0, 0, 0, 0, 0]),
            ret(0o077),
            "only the permission bits"
        );
        let flags = OpenFlags::WRONLY | OpenFlags::CREAT;
        let path = g.string(0, "/etc/masked");
        assert_eq!(
            g.call(nr::OPENAT, [CWD, path, u64::from(flags), 0o777, 0, 0]),
            ret(3)
        );
        let meta = std::fs::metadata(g._dir.path().join("etc/masked")).unwrap();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
            0o750
        );
    }

    #[test]
    fn symlinks_are_made_and_followed_in_the_root() {
        let mut g = Guest::new();
        let link = |g: &mut Guest, target: &str, dirfd: u64, path: &str| {
            let (target, path) = (g.string(0, target), g.string(1, path));
            g.call(nr::SYMLINKAT, [target, dirfd, path, 0, 0, 0])
        };
        // An absolute target is the guest's, kept as given.
        assert_eq!(link(&mut g, "/etc", CWD, "/usr/0"), ret(0));
        let host = g._dir.path().to_path_buf();
        let target = |path: &str| std::fs::read_link(host.join(path)).unwrap();
        assert_eq!(target("usr/0").as_os_str(), "/etc");
        g.open("/usr/0/hosts", 0);
        // Relative to a directory, whose own links are followed.
        let usr = g.open("/usr", u64::from(OpenFlags::DIRECTORY));
        assert_eq!(link(&mut g, "../etc/hosts", usr, "h"), ret(0));
        assert_eq!(target("usr/h").as_os_str(), "../etc/hosts");
        assert_eq!(link(&mut g, "libc.so", CWD, "/lib/libm.so"), ret(0));
        assert_eq!(target("usr/lib/libm.so").as_os_str(), "libc.so");
        // A target need not exist; a dangling link is there all the same.
        assert_eq!(link(&mut g, "/etc/gone", CWD, "/etc/dangling"), ret(0));
        for (path, errno) in [
            ("/etc/dangling", Errno::EEXIST),
            ("/etc/dangling/", Errno::EEXIST),
            ("/etc/hosts", Errno::EEXIST),
            ("/etc", Errno::EEXIST),
            ("/etc//", Errno::EEXIST),
            ("/", Errno::EEXIST),
            ("//", Errno::EEXIST),
            ("/etc/new/", Errno::ENOENT),
            ("/none/new", Errno::ENOENT),
            ("/etc/hosts/new", Errno::ENOTDIR),
            ("", Errno::ENOENT),
        ] {
            assert_eq!(link(&mut g, "/etc", CWD, path), err(errno), "{path}");
        }
        assert!(!host.join("etc/gone").exists() && !host.join("etc/new").exists());
        assert_eq!(link(&mut g, "", CWD, "/etc/new"), err(Errno::ENOENT));
        // The target is read first.
        let taken = g.string(1, "/etc");
        for (target, path) in [(0x10, taken), (taken, 0x10)] {
            assert_eq!(
                g.call(nr::SYMLINKAT, [target, CWD, path, 0, 0, 0]),
                err(Errno::EFAULT)
            );
        }
    }

    #[test]
    fn files_and_pipes_are_made() {
        let mut g = Guest::new();
        let make = |g: &mut Guest, path: &str, mode: u64| {
            let path = g.string(0, path);
            g.call(nr::MKNODAT, [CWD, path, mode, 0, 0, 0])
        };
        for (path, mode, there) in [
            ("/etc/pipe", 0o010_666, 0o010_644),
            ("/etc/file", 0o100_600, 0o100_600),
            ("/etc/plain", 0o666, 0o100_644),
        ] {
            assert_eq!(make(&mut g, path, mode), ret(0), "{path}");
            let made = g._dir.path().join(&path[1..]).metadata().unwrap();
            assert_eq!(
                std::os::unix::fs::MetadataExt::mode(&made),
                there,
                "{path}: the umask applies"
            );
            assert_eq!(make(&mut g, path, mode), err(Errno::EEXIST), "{path}");
        }
        // A link is there, wherever it leads.
        assert_eq!(make(&mut g, "/lib", 0o010_666), err(Errno::EEXIST));
        for (path, mode, error) in [
            ("/etc/new/", 0o010_666, Errno::ENOENT),
            ("/none/new", 0o010_666, Errno::ENOENT),
            ("/etc/new", 0o020_666, Errno::EPERM),
            ("/etc/new", 0o040_777, Errno::EPERM),
            ("/etc/new", 0o060_666, Errno::EPERM),
            ("/etc/new", 0o140_666, Errno::EPERM),
            ("/etc/new", 0o030_666, Errno::EINVAL),
        ] {
            assert_eq!(make(&mut g, path, mode), err(error), "{path} {mode:o}");
        }
        assert!(!g._dir.path().join("etc/new").exists());
        // Open for both, a pipe waits for nobody.
        let pipe = g.open("/etc/pipe", 2);
        let text = g.string(1, "hello");
        assert_eq!(g.value(nr::WRITE, [pipe, text, 5, 0, 0, 0]), 5);
        assert_eq!(g.value(nr::READ, [pipe, text, 9, 0, 0, 0]), 5);
    }

    #[test]
    fn directories_and_unlinking() {
        let mut g = Guest::new();
        let dir = g.string(0, "/etc/sub");
        assert_eq!(g.call(nr::MKDIRAT, [CWD, dir, 0o777, 0, 0, 0]), ret(0));
        assert_eq!(mode_of(&g, "etc/sub"), 0o755, "the umask applies");
        assert_eq!(
            g.call(nr::MKDIRAT, [CWD, dir, 0o777, 0, 0, 0]),
            err(Errno::EEXIST)
        );
        let link = g.string(1, "/lib");
        assert_eq!(
            g.call(nr::MKDIRAT, [CWD, link, 0o777, 0, 0, 0]),
            err(Errno::EEXIST),
            "a link is there"
        );
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, dir, 0, 0, 0, 0]),
            err(Errno::EISDIR)
        );
        let file = g.string(2, "/etc/sub/f");
        let create = u64::from(OpenFlags::CREAT);
        g.value(nr::OPENAT, [CWD, file, create, 0o644, 0, 0]);
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, dir, AT_REMOVEDIR, 0, 0, 0]),
            err(Errno::ENOTEMPTY)
        );
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, file, AT_REMOVEDIR, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
        assert_eq!(g.call(nr::UNLINKAT, [CWD, file, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, file, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, dir, AT_REMOVEDIR, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.call(nr::UNLINKAT, [CWD, dir, 1, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        // Unlinking a link removes the link, not its target.
        assert_eq!(g.call(nr::UNLINKAT, [CWD, link, 0, 0, 0, 0]), ret(0));
        assert!(g._dir.path().join("usr/lib/libc.so").exists());
        assert!(g._dir.path().join("lib").symlink_metadata().is_err());
    }

    #[test]
    fn a_file_gets_its_name_once_written() {
        const TMPFILE: u64 = (OpenFlags::TMPFILE | OpenFlags::DIRECTORY | OpenFlags::RDWR) as u64;
        let mut g = Guest::new();
        let etc = g._dir.path().join("etc");
        let on_host = || std::fs::read_dir(&etc).unwrap().count();
        let before = on_host();
        let shown = |g: &mut Guest| {
            let dir = g.open("/etc", u64::from(OpenFlags::DIRECTORY));
            let buf = g.scratch + 8192;
            let len = g.value(nr::GETDENTS64, [dir, buf, 4096, 0, 0, 0]);
            g.call(nr::CLOSE, [dir, 0, 0, 0, 0, 0]).unwrap();
            len
        };
        let listed = shown(&mut g);

        let fd = g.open("/etc", TMPFILE);
        assert_eq!(on_host(), before + 1);
        assert_eq!(shown(&mut g), listed, "it has no name");
        let text = g.string(0, "report");
        assert_eq!(g.call(nr::WRITE, [fd, text, 6, 0, 0, 0]), ret(6));
        let link = g.string(1, &format!("/proc/self/fd/{fd}"));
        let new = g.string(2, "/etc/tombstone_00");
        let name = [CWD, link, CWD, new, AT_SYMLINK_FOLLOW, 0];
        assert_eq!(g.call(nr::LINKAT, name), ret(0));
        assert_eq!(g.call(nr::LINKAT, name), err(Errno::EEXIST));
        assert_eq!(g.call(nr::WRITE, [fd, text, 6, 0, 0, 0]), ret(6));
        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            std::fs::read(etc.join("tombstone_00")).unwrap(),
            b"reportreport"
        );
        assert_eq!(on_host(), before + 1, "only that name is left");

        // By descriptor, unless it was not to have a name.
        let fd = g.open("/etc", TMPFILE | u64::from(OpenFlags::EXCL));
        let (empty, other) = (g.string(3, ""), g.string(4, "/etc/other"));
        let by_fd = [fd, empty, CWD, other, AT_EMPTY_PATH, 0];
        assert_eq!(g.call(nr::LINKAT, by_fd), err(Errno::ENOENT));
        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        let fd = g.open("/etc", TMPFILE);
        assert_eq!(
            g.call(nr::LINKAT, [fd, empty, CWD, other, AT_EMPTY_PATH, 0]),
            ret(0)
        );

        // Its mode is what the umask leaves of the one asked for.
        let umask = g.value(nr::UMASK, [0o022, 0, 0, 0, 0, 0]);
        let at = g.string(5, "/etc");
        let fd = g.value(nr::OPENAT, [CWD, at, TMPFILE, 0o10_0662, 0, 0]);
        let file = g.p.fds.get(to_usize(fd)).unwrap().host().unwrap();
        let meta = std::fs::metadata(file.host_path()).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
        assert_eq!(mode & 0o7777, 0o640);
        g.value(nr::UMASK, [umask, 0, 0, 0, 0, 0]);

        let mut made = |path: &str, flags| {
            let path = g.string(5, path);
            g.call(nr::OPENAT, [CWD, path, flags, 0o600, 0, 0])
        };
        assert_eq!(made("/etc/hosts", TMPFILE), err(Errno::ENOTDIR));
        assert_eq!(made("/missing", TMPFILE), err(Errno::ENOENT));
        let read_only = u64::from(OpenFlags::TMPFILE | OpenFlags::DIRECTORY);
        assert_eq!(made("/etc", read_only), err(Errno::EINVAL));
        assert_eq!(
            made("/etc", TMPFILE & !u64::from(OpenFlags::DIRECTORY)),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn hard_links() {
        let mut g = Guest::new();
        let etc = g._dir.path().join("etc");
        let hosts = g.string(0, "/etc/hosts");
        let new = g.string(1, "/etc/linked");
        let link = |old, new, flags| [CWD, old, CWD, new, flags, 0];
        assert_eq!(g.call(nr::LINKAT, link(hosts, new, 0)), ret(0));
        std::fs::write(etc.join("hosts"), "changed").unwrap();
        assert_eq!(std::fs::read(etc.join("linked")).unwrap(), b"changed");
        let another = g.string(2, "/etc/another");
        assert_eq!(
            g.call(nr::LINKAT, link(hosts, another, 1)),
            err(Errno::EINVAL)
        );
        let dir = g.string(3, "/etc");
        assert_eq!(g.call(nr::LINKAT, link(dir, another, 0)), err(Errno::EPERM));
        let empty = g.string(5, "");
        assert_eq!(
            g.call(nr::LINKAT, link(empty, another, 0)),
            err(Errno::ENOENT)
        );
        // A link itself, unless it is to be followed; and a path is a path.
        symlink("hosts", etc.join("alias")).unwrap();
        let alias = g.string(6, "/etc/alias");
        for (name, flags, is_link) in [
            ("itself", 0, true),
            ("by-path", AT_EMPTY_PATH, true),
            ("target", AT_SYMLINK_FOLLOW, false),
        ] {
            let to = g.string(7, &format!("/etc/{name}"));
            assert_eq!(g.call(nr::LINKAT, link(alias, to, flags)), ret(0));
            let meta = etc.join(name).symlink_metadata().unwrap();
            assert_eq!(meta.is_symlink(), is_link, "{name}");
        }
        let missing = g.string(4, "/etc/missing");
        assert_eq!(
            g.call(nr::LINKAT, link(missing, another, 0)),
            err(Errno::ENOENT)
        );
    }

    #[test]
    fn renames() {
        let mut g = Guest::new();
        let hosts = g.string(0, "/etc/hosts");
        let moved = g.string(1, "/etc/moved");
        let libc = g.string(2, "/usr/lib/libc.so");
        assert_eq!(g.call(nr::RENAMEAT, [CWD, hosts, CWD, moved, 0, 0]), ret(0));
        assert!(g._dir.path().join("etc/moved").exists());
        assert_eq!(
            g.call(nr::RENAMEAT2, [CWD, moved, CWD, libc, RENAME_NOREPLACE, 0]),
            err(Errno::EEXIST)
        );
        assert_eq!(
            g.call(nr::RENAMEAT2, [CWD, moved, CWD, libc, RENAME_EXCHANGE, 0]),
            ret(0)
        );
        assert_eq!(
            std::fs::read(g._dir.path().join("etc/moved")).unwrap(),
            b"\x7fELF",
            "swapped"
        );
        assert_eq!(
            g.call(nr::RENAMEAT2, [CWD, moved, CWD, hosts, 3, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.call(nr::RENAMEAT2, [CWD, moved, CWD, hosts, RENAME_WHITEOUT, 0]),
            Err(SyscallError::Unsupported("RENAME_WHITEOUT".into()))
        );
        assert_eq!(
            g.call(nr::RENAMEAT2, [CWD, hosts, CWD, moved, 0, 0]),
            err(Errno::ENOENT)
        );
        // A link is renamed itself.
        let link = g.string(3, "/lib");
        let renamed = g.string(4, "/lib2");
        assert_eq!(
            g.call(nr::RENAMEAT, [CWD, link, CWD, renamed, 0, 0]),
            ret(0)
        );
        let meta = g._dir.path().join("lib2").symlink_metadata().unwrap();
        assert!(meta.file_type().is_symlink());
    }

    #[test]
    fn statx_says_what_stat_does() {
        let mut g = Guest::new();
        let (buf, buf2) = (g.scratch + 4096, g.scratch + 5120);
        let lib = g.string(0, "/lib");
        let empty = g.string(1, "");
        let generated = g.string(2, "/proc/self/stat");
        let missing = g.string(3, "/etc/missing");
        let hosts = g.open("/etc/hosts", 0);
        for (dirfd, path, flags) in [
            (CWD, lib, 0),
            (CWD, lib, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT),
            (hosts, empty, AT_EMPTY_PATH),
            (CWD, empty, AT_EMPTY_PATH),
        ] {
            assert_eq!(
                g.call(nr::NEWFSTATAT, [dirfd, path, buf, flags, 0, 0]),
                ret(0)
            );
            // Any mask, junk above 32 bits, and either kind of freshness.
            for (more, mask) in [(0, 0x7ff), (0x2000, 0), (1 << 32 | 0x4000, 0x7fff_ffff)] {
                assert_eq!(
                    g.call(nr::STATX, [dirfd, path, flags | more, mask, buf2, 0]),
                    ret(0)
                );
                let stat = g.read_bytes(buf, STAT_SIZE).try_into().unwrap();
                assert_eq!(g.read_bytes(buf2, 256), statx_of(&stat));
            }
        }
        // A generated file is a new one each time.
        assert_eq!(g.call(nr::STATX, [CWD, generated, 0, 0, buf2, 0]), ret(0));
        assert_eq!(g.read_bytes(buf2 + 28, 2), 0o100_444u16.to_le_bytes());
        for (flags, mask) in [(4, 0), (0x6000, 0), (0, 0x8000_0000)] {
            assert_eq!(
                g.call(nr::STATX, [CWD, lib, flags, mask, buf, 0]),
                err(Errno::EINVAL)
            );
        }
        for (path, to, error) in [
            (missing, buf, Errno::ENOENT),
            (empty, buf, Errno::ENOENT),
            (lib, 0x10, Errno::EFAULT),
        ] {
            assert_eq!(g.call(nr::STATX, [CWD, path, 0, 0, to, 0]), err(error));
        }
    }

    #[test]
    fn stat_family() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        let mode =
            |g: &mut Guest| u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap());
        let size =
            |g: &mut Guest| u64::from_le_bytes(g.read_bytes(buf + 48, 8).try_into().unwrap());

        let lib = g.string(0, "/lib");
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, lib, buf, 0, 0, 0]), ret(0));
        assert_eq!(
            mode(&mut g) & 0o170_000,
            0o040_000,
            "followed to a directory"
        );
        assert_eq!(
            g.call(nr::NEWFSTATAT, [CWD, lib, buf, AT_SYMLINK_NOFOLLOW, 0, 0]),
            ret(0)
        );
        assert_eq!(mode(&mut g) & 0o170_000, 0o120_000, "the link itself");

        let fd = g.open("/etc/hosts", 0);
        assert_eq!(g.call(nr::FSTAT, [fd, buf, 0, 0, 0, 0]), ret(0));
        assert_eq!(size(&mut g), 20);
        let empty = g.string(1, "");
        assert_eq!(
            g.call(nr::NEWFSTATAT, [fd, empty, buf, AT_EMPTY_PATH, 0, 0]),
            ret(0)
        );
        assert_eq!(size(&mut g), 20);
        assert_eq!(
            g.call(nr::NEWFSTATAT, [fd, empty, buf, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::NEWFSTATAT, [CWD, lib, buf, 0x4, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.call(nr::FSTAT, [fd, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );

        let hosts = g.string(2, "/etc/hosts");
        assert_eq!(g.call(nr::FACCESSAT, [CWD, hosts, 4, 0, 0, 0]), ret(0));
        let missing = g.string(3, "/etc/missing");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, missing, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, hosts, 8, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        // AT_EMPTY_PATH checks the descriptor (or cwd for AT_FDCWD).
        assert_eq!(
            g.call(nr::FACCESSAT2, [fd, empty, 4, AT_EMPTY_PATH, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, empty, 4, AT_EMPTY_PATH, 0, 0]),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [fd, empty, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        // AT_SYMLINK_NOFOLLOW checks the symlink itself without dereferencing
        // it, so a dangling link exists (F_OK) and an absolute guest link to a
        // host-only path does not escape the guest root.
        symlink("/etc/no-such-target", g._dir.path().join("etc/dangling")).unwrap();
        let dangling = g.string(4, "/etc/dangling");
        assert_eq!(
            g.call(
                nr::FACCESSAT2,
                [CWD, dangling, 0, AT_SYMLINK_NOFOLLOW, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, dangling, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        symlink("/etc/passwd", g._dir.path().join("etc/escape")).unwrap();
        let escape = g.string(5, "/etc/escape");
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, escape, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, escape, 2, AT_SYMLINK_NOFOLLOW, 0, 0]),
            ret(0)
        );
        // A symlink to a read-only target still checks the symlink itself (not
        // the target's permissions) under AT_SYMLINK_NOFOLLOW.
        assert_eq!(g.call(nr::FCHMODAT, [CWD, hosts, 0o444, 0, 0, 0]), ret(0));
        symlink("/etc/hosts", g._dir.path().join("etc/ro-link")).unwrap();
        let ro_link = g.string(6, "/etc/ro-link");
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, ro_link, 2, 0, 0, 0]),
            err(Errno::EACCES)
        );
        assert_eq!(
            g.call(nr::FACCESSAT2, [CWD, ro_link, 2, AT_SYMLINK_NOFOLLOW, 0, 0]),
            ret(0)
        );
        assert_eq!(g.call(nr::FCHMODAT, [CWD, hosts, 0o644, 0, 0, 0]), ret(0));
    }

    #[test]
    fn statfs() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        let word = |g: &mut Guest, i: u64| {
            u64::from_le_bytes(g.read_bytes(buf + i * 8, 8).try_into().unwrap())
        };
        let hosts = g.string(0, "/etc/hosts");
        assert_eq!(g.call(nr::STATFS, [hosts, buf, 0, 0, 0, 0]), ret(0));
        assert_eq!(word(&mut g, 0), EXT4_SUPER_MAGIC);
        assert!(word(&mut g, 1).is_power_of_two(), "block size");
        assert_eq!(word(&mut g, 8), NAME_MAX);
        assert_ne!(word(&mut g, 10) & ST_VALID, 0);
        let fsid = word(&mut g, 7);
        let fd = g.open("/etc/hosts", 0);
        g.p.mm.write_user(buf, &[0; STATFS_SIZE]).unwrap();
        assert_eq!(g.call(nr::FSTATFS, [fd, buf, 0, 0, 0, 0]), ret(0));
        assert_eq!(word(&mut g, 7), fsid, "the same file system");
        let missing = g.string(1, "/etc/missing");
        assert_eq!(
            g.call(nr::STATFS, [missing, buf, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        let empty = g.string(2, "");
        assert_eq!(
            g.call(nr::STATFS, [empty, buf, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::FSTATFS, [99, buf, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(
            g.call(nr::FSTATFS, [fd, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    fn mode_of(g: &Guest, guest_path: &str) -> u32 {
        let meta = std::fs::metadata(g._dir.path().join(guest_path)).unwrap();
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777
    }

    #[test]
    fn chmod_family() {
        let mut g = Guest::new();
        let fd = g.open("/etc/hosts", u64::from(OpenFlags::RDWR));
        assert_eq!(g.call(nr::FCHMOD, [fd, 0o600, 0, 0, 0, 0]), ret(0));
        assert_eq!(mode_of(&g, "etc/hosts"), 0o600);
        let hosts = g.string(0, "/etc/hosts");
        assert_eq!(g.call(nr::FCHMODAT, [CWD, hosts, 0o640, 0, 0, 0]), ret(0));
        assert_eq!(mode_of(&g, "etc/hosts"), 0o640);
        // Through a guest link, which leads to the target.
        let via_link = g.string(1, "/lib/libc.so");
        assert_eq!(
            g.call(nr::FCHMODAT, [CWD, via_link, 0o700, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(mode_of(&g, "usr/lib/libc.so"), 0o700);
        let link = g.string(2, "/lib");
        assert_eq!(
            g.call(nr::FCHMODAT2, [CWD, link, 0o700, AT_SYMLINK_NOFOLLOW, 0, 0]),
            err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            g.call(nr::FCHMODAT2, [CWD, hosts, 0o700, 1, 0, 0]),
            err(Errno::EINVAL)
        );
        let missing = g.string(3, "/etc/missing");
        assert_eq!(
            g.call(nr::FCHMODAT, [CWD, missing, 0o700, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::FCHMOD, [99, 0o700, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn o_path_descriptors_chmod_through_proc_self() {
        // Bionic's fchmod falls back to this when the kernel says EBADF.
        let mut g = Guest::new();
        let flags = OpenFlags::PATH | OpenFlags::NOFOLLOW | OpenFlags::CLOEXEC;
        let fd = g.open("/etc/hosts", u64::from(flags));
        assert_eq!(
            g.call(nr::FCHMOD, [fd, 0o644, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        let magic = g.string(1, &format!("/proc/self/fd/{fd}"));
        assert_eq!(g.call(nr::FCHMODAT, [CWD, magic, 0o604, 0, 0, 0]), ret(0));
        assert_eq!(mode_of(&g, "etc/hosts"), 0o604);
        let empty = g.string(2, "");
        assert_eq!(
            g.call(nr::FCHMODAT2, [fd, empty, 0o614, AT_EMPTY_PATH, 0, 0]),
            ret(0)
        );
        assert_eq!(mode_of(&g, "etc/hosts"), 0o614);
    }

    #[test]
    fn proc_self_links_resolve_to_their_files() {
        let mut g = Guest::new();
        let fd = g.open("/lib/libc.so", 0);
        // Opened through the /lib link; the magic link leads to the file.
        let buf = g.scratch + 4096;
        let magic = g.string(1, &format!("/proc/4242/fd/{fd}"));
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, magic, buf, 0, 0, 0]), ret(0));
        let size = u64::from_le_bytes(g.read_bytes(buf + 48, 8).try_into().unwrap());
        assert_eq!(size, 4);
        let again = g.value(nr::OPENAT, [CWD, magic, 0, 0, 0, 0]);
        assert_eq!(g.call(nr::READ, [again, buf, 4, 0, 0, 0]), ret(4));
        assert_eq!(g.read_bytes(buf, 4), b"\x7fELF");
        for bad in ["/proc/self/fd/+3", "/proc/self/fd/99"] {
            let path = g.string(2, bad);
            let result = g.call(nr::NEWFSTATAT, [CWD, path, buf, 0, 0, 0]);
            assert!(
                matches!(result, Ok(SyscallResult::Return(v)) if v.cast_signed() < 0),
                "{bad}"
            );
        }
        // The directory, however it is written.
        let all = g.string(2, "/proc/self/fd/");
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, all, buf, 0, 0, 0]), ret(0));
        // Nothing to follow when the link itself is asked about.
        let exe = g.string(3, "/proc/self/exe");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, exe, 0, AT_SYMLINK_NOFOLLOW, 0, 0]),
            err(Errno::ENOENT)
        );
    }

    #[test]
    fn proc_self_fd_links_show_what_is_open() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        let list = g.open("/proc/self/fd", u64::from(OpenFlags::DIRECTORY));
        let ends = g.scratch + 2048;
        assert_eq!(g.call(nr::PIPE2, [ends, 0, 0, 0, 0, 0]), ret(0));
        let pipe = u32::from_le_bytes(g.read_bytes(ends, 4).try_into().unwrap());
        let mode = |g: &mut Guest, fd: u64| {
            let link = g.string(1, &format!("/proc/self/fd/{fd}"));
            assert_eq!(g.call(nr::NEWFSTATAT, [CWD, link, buf, 0, 0, 0]), ret(0));
            u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap())
        };
        // The listing itself, as C++'s `directory_iterator` asks for each entry.
        assert_eq!(mode(&mut g, list), 0o40500);
        assert_eq!(mode(&mut g, u64::from(pipe)), 0o10600);
        let closed = g.string(1, "/proc/self/fd/99");
        assert_eq!(
            g.call(nr::NEWFSTATAT, [CWD, closed, buf, 0, 0, 0]),
            err(Errno::ENOENT)
        );
    }

    #[test]
    fn generated_files_open_read_only() {
        let mut g = Guest::new();
        let fd = g.open("/proc/self/maps", u64::from(OpenFlags::CLOEXEC));
        let buf = g.scratch + 4096;
        let n = g.value(nr::READ, [fd, buf, 4096, 0, 0, 0]);
        let maps = g.read_bytes(buf, usize::try_from(n).unwrap());
        assert!(maps.ends_with(b"\n") && maps.contains(&b'-'));
        let path = g.string(0, "/proc/self/maps");
        let write = u64::from(OpenFlags::WRONLY);
        assert_eq!(
            g.call(nr::OPENAT, [CWD, path, write, 0, 0, 0]),
            err(Errno::EACCES)
        );
        let dir = u64::from(OpenFlags::DIRECTORY);
        assert_eq!(
            g.call(nr::OPENAT, [CWD, path, dir, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
        let link = g.string(1, &format!("/proc/self/fd/{fd}"));
        assert_eq!(g.call(nr::READLINKAT, [CWD, link, buf, 100, 0, 0]), ret(15));
        assert_eq!(g.read_bytes(buf, 15), b"/proc/self/maps");
    }

    #[test]
    fn provided_files_replace_the_root() {
        let mut g = Guest::new();
        g.p.kernel()
            .provide_file(b"/etc/hosts", Arc::from(&b"provided"[..]));
        let buf = g.scratch + 4096;
        let hosts = g.string(0, "/etc/hosts");
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, hosts, buf, 0, 0, 0]), ret(0));
        let mode = u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap());
        assert_eq!(mode, 0o100_444);
        let size = u64::from_le_bytes(g.read_bytes(buf + 48, 8).try_into().unwrap());
        assert_eq!(size, 8);
        let fd = g.open("/etc/hosts", 0);
        assert_eq!(g.call(nr::READ, [fd, buf, 100, 0, 0, 0]), ret(8));
        assert_eq!(g.read_bytes(buf, 8), b"provided");
        // access agrees: there and readable, but not writable or executable.
        let missing = g.string(1, "/apex/apex-info-list.xml");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, missing, 4, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        g.p.kernel()
            .provide_file(b"/apex/apex-info-list.xml", Arc::from(&b"<x/>"[..]));
        for (mode, result) in [
            (0, ret(0)),
            (4, ret(0)),
            (2, err(Errno::EACCES)),
            (1, err(Errno::EACCES)),
        ] {
            assert_eq!(
                g.call(nr::FACCESSAT, [CWD, missing, mode, 0, 0, 0]),
                result,
                "mode {mode}"
            );
        }
    }

    #[test]
    fn live_files_are_the_runtimes_file_and_wake_its_futexes() {
        let mut g = Guest::new();
        let dir = TempDir::new();
        let host = dir.path().join("area");
        let mut contents = vec![0u8; 8192];
        contents[..4].copy_from_slice(b"PROP");
        std::fs::write(&host, &contents).unwrap();
        let kernel = Arc::clone(g.p.kernel());
        assert_eq!(
            kernel.provide_live_file(b"/dev/props", dir.path().join("gone")),
            Err(Errno::ENOENT)
        );
        kernel
            .provide_live_file(b"/dev/props", host.clone())
            .unwrap();
        assert_eq!(kernel.wake_live_file(b"/dev/other", 4), 0);
        let props = g.string(0, "/dev/props");
        // Read-only, and a file of its own size.
        assert_eq!(g.call(nr::FACCESSAT, [CWD, props, 4, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, props, 2, 0, 0, 0]),
            err(Errno::EACCES)
        );
        assert_eq!(
            g.call(nr::OPENAT, [CWD, props, 2, 0, 0, 0]),
            err(Errno::EACCES)
        );
        let buf = g.scratch + 4096;
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, props, buf, 0, 0, 0]), ret(0));
        let size = u64::from_le_bytes(g.read_bytes(buf + 48, 8).try_into().unwrap());
        assert_eq!(size, 8192);
        // Each open has its own offset.
        let first = g.open("/dev/props", 0);
        let second = g.open("/dev/props", 0);
        assert_eq!(g.call(nr::READ, [first, buf, 100, 0, 0, 0]), ret(100));
        let mapped = match g.call(nr::MMAP, [0, 8192, 1, 1, second, 0]) {
            Ok(SyscallResult::Return(addr)) => addr,
            other => panic!("mmap failed: {other:?}"),
        };
        assert_eq!(g.call(nr::READ, [second, buf, 4, 0, 0, 0]), ret(4));
        assert_eq!(g.read_bytes(buf, 4), b"PROP");
        assert_eq!(g.read_bytes(mapped, 4), b"PROP");
        // The runtime changes the file under the mapping, and wakes a
        // waiter on it.
        let block = match g.call(nr::FUTEX, [mapped + 4100, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected a wait, got {other:?}"),
        };
        std::os::unix::fs::FileExt::write_at(
            &std::fs::File::options().write(true).open(&host).unwrap(),
            &7u32.to_le_bytes(),
            4100,
        )
        .unwrap();
        assert_eq!(g.read_bytes(mapped + 4100, 4), 7u32.to_le_bytes());
        assert_eq!(kernel.wake_live_file(b"/dev/props", 4096), 0);
        assert_eq!(kernel.wake_live_file(b"/dev/props", 4100), 1);
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn selinux_shows_as_present_and_permissive() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        // selinuxfs is its own, writable file system.
        for path in ["/sys/fs/selinux", "/sys/fs/selinux/status"] {
            let at = g.string(0, path);
            assert_eq!(g.call(nr::STATFS, [at, buf, 0, 0, 0, 0]), ret(0), "{path}");
            let word = |g: &mut Guest, i: u64| {
                u64::from_le_bytes(g.read_bytes(buf + i * 8, 8).try_into().unwrap())
            };
            assert_eq!(word(&mut g, 0), crate::selinux::SELINUX_MAGIC);
            assert_eq!(
                (word(&mut g, 1), word(&mut g, 9)),
                (4096, 4096),
                "block sizes"
            );
            assert_eq!(word(&mut g, 8), NAME_MAX);
            assert_eq!(word(&mut g, 10), 0, "not read-only");
            assert_eq!(word(&mut g, 2), 0, "nothing to count");
        }
        let fd = g.open("/sys/fs/selinux/enforce", 0);
        assert_eq!(g.call(nr::READ, [fd, buf, 8, 0, 0, 0]), ret(1));
        assert_eq!(g.read_bytes(buf, 1), b"0");
        // Every thread's context is the one.
        let pid = g.p.ids().pid;
        for path in [
            "/proc/self/attr/current".to_owned(),
            format!("/proc/{pid}/attr/current"),
            format!("/proc/self/task/{pid}/attr/current"),
            "/proc/thread-self/attr/current".to_owned(),
        ] {
            let fd = g.open(&path, 0);
            let len = crate::selinux::CONTEXT.len();
            assert_eq!(
                g.call(nr::READ, [fd, buf, 64, 0, 0, 0]),
                ret(len as u64),
                "{path}"
            );
            assert_eq!(g.read_bytes(buf, len), crate::selinux::CONTEXT, "{path}");
        }
        for path in [
            "/proc/self/attr/prev",
            "/proc/self/task//attr/current",
            "/proc/self/task/x/attr/current",
            "/proc/self/task/1attr/current",
        ] {
            let at = g.string(0, path);
            // Not generated, and the root has no /proc.
            assert_eq!(
                g.call(nr::OPENAT, [CWD, at, 0, 0, 0, 0]),
                err(Errno::ENOENT),
                "{path} is not the context"
            );
        }
    }

    #[test]
    fn selinux_contexts_are_each_threads_own() {
        let mut g = Guest::new();
        let buf = g.scratch + 8192;
        let rdwr = u64::from(OpenFlags::RDWR);
        let write = |g: &mut Guest, fd: u64, data: &[u8]| {
            g.p.mm.write_user(buf, data).unwrap();
            g.call(nr::WRITE, [fd, buf, data.len() as u64, 0, 0, 0])
        };
        let read = |g: &mut Guest, path: &str| {
            let fd = g.open(path, 0);
            let len = g.value(nr::READ, [fd, buf, 256, 0, 0, 0]);
            g.value(nr::CLOSE, [fd, 0, 0, 0, 0, 0]);
            g.read_bytes(buf, usize::try_from(len).unwrap())
        };
        // setcon, as libselinux does it.
        let fd = g.open("/proc/thread-self/attr/current", rdwr);
        assert_eq!(write(&mut g, fd, b"u:r:system_server:s0\0"), ret(21));
        assert_eq!(write(&mut g, fd, b"system_server"), err(Errno::EINVAL));
        assert_eq!(
            read(&mut g, "/proc/self/attr/current"),
            b"u:r:system_server:s0\0"
        );
        // It is a file anyone may read and write.
        let st = g.scratch + 4096;
        g.value(nr::FSTAT, [fd, st, 0, 0, 0, 0]);
        let mode = u32::from_le_bytes(g.read_bytes(st + 16, 4).try_into().unwrap());
        assert_eq!(mode, 0o100_666);
        assert_eq!(
            g.p.fds.get(usize::try_from(fd).unwrap()).unwrap().poll(),
            0x145,
            "always ready"
        );
        // Its status flags are the open's.
        let flags = OpenFlags::RDWR | OpenFlags::NONBLOCK | OpenFlags::CLOEXEC | OpenFlags::CREAT;
        let nonblocking = g.open("/proc/self/attr/sockcreate", u64::from(flags));
        assert_eq!(
            g.call(nr::FCNTL, [nonblocking, F_GETFL, 0, 0, 0, 0]),
            ret(u64::from(OpenFlags::RDWR | OpenFlags::NONBLOCK))
        );
        let read_only = g.open("/proc/self/attr/current", 0);
        assert_eq!(write(&mut g, read_only, b"u:r:su:s0"), err(Errno::EBADF));
        let write_only = g.open("/proc/self/attr/current", u64::from(OpenFlags::WRONLY));
        assert_eq!(
            g.call(nr::READ, [write_only, buf, 8, 0, 0, 0]),
            err(Errno::EBADF)
        );
        for (flags, errno) in [
            (OpenFlags::DIRECTORY, Errno::ENOTDIR),
            (OpenFlags::CREAT | OpenFlags::EXCL, Errno::EEXIST),
        ] {
            let path = g.string(0, "/proc/self/attr/exec");
            assert_eq!(
                g.call(nr::OPENAT, [CWD, path, u64::from(flags), 0, 0, 0]),
                err(errno)
            );
        }
        // A new thread starts with a copy, and changes only its own.
        let leader = g.p.current_tid();
        let tid = g.p.add_thread(0);
        g.p.switch_to(tid);
        let own = format!("/proc/self/task/{tid}/attr/current");
        assert_eq!(read(&mut g, &own), b"u:r:system_server:s0\0");
        let fd = g.open(&own, rdwr);
        assert_eq!(write(&mut g, fd, b"u:r:shell:s0\n"), ret(13));
        assert_eq!(
            read(&mut g, "/proc/thread-self/attr/current"),
            b"u:r:shell:s0\0"
        );
        assert_eq!(
            read(&mut g, "/proc/self/attr/current"),
            b"u:r:system_server:s0\0"
        );
        let theirs = g.open("/proc/self/attr/current", rdwr);
        assert_eq!(write(&mut g, theirs, b"u:r:shell:s0"), err(Errno::EACCES));
        g.p.switch_to(leader);
        let theirs = format!("/proc/{}/task/{tid}/attr/current", g.p.ids().pid);
        assert_eq!(read(&mut g, &theirs), b"u:r:shell:s0\0");
        let gone = format!("/proc/self/task/{}/attr/current", tid + 1);
        assert_eq!(g.p.attr_file(gone.as_bytes()).map(|f| f.contents()), None);
        assert!(g.p.generated_file(b"/proc/self/cmdline").is_some());
        // So does a new process.
        let child = g.p.fork_process(None, 0).unwrap();
        let fd = g.open("/proc/self/attr/fscreate", rdwr);
        assert_eq!(write(&mut g, fd, b"u:object_r:system_file:s0"), ret(25));
        assert_eq!(
            read(&mut g, "/proc/self/attr/fscreate"),
            b"u:object_r:system_file:s0\0"
        );
        assert_eq!(
            child.generated_file(b"/proc/self/attr/fscreate"),
            Some(Vec::new())
        );
        assert_eq!(
            child.generated_file(b"/proc/self/attr/current"),
            Some(b"u:r:system_server:s0\0".to_vec())
        );
        // selinuxfs checks contexts.
        let fd = g.open("/sys/fs/selinux/context", rdwr);
        assert_eq!(write(&mut g, fd, b"u:r:su"), err(Errno::EINVAL));
        assert_eq!(
            write(&mut g, fd, b"u:r:untrusted_app:s0:c512,c768"),
            ret(30)
        );
        assert_eq!(g.call(nr::READ, [fd, buf, 256, 0, 0, 0]), ret(31));
        assert_eq!(g.read_bytes(buf, 31), b"u:r:untrusted_app:s0:c512,c768\0");
    }

    #[test]
    fn binder_devices_are_readable_and_writable() {
        let mut g = Guest::new();
        let binder = g.string(0, "/dev/binder");
        for (mode, result) in [
            (0, ret(0)),
            (4, ret(0)),
            (2, ret(0)),
            (6, ret(0)),
            (1, err(Errno::EACCES)),
        ] {
            assert_eq!(
                g.call(nr::FACCESSAT, [CWD, binder, mode, 0, 0, 0]),
                result,
                "mode {mode}"
            );
        }
        // Relative to the working directory, but not to another directory,
        // which the root has no /dev in.
        std::fs::create_dir_all(g._dir.path().join("dev")).unwrap();
        let dev = g.string(1, "/dev");
        assert_eq!(g.call(nr::CHDIR, [dev, 0, 0, 0, 0, 0]), ret(0));
        let etc = g.open("/etc", 0);
        let relative = g.string(2, "binder");
        assert_eq!(g.call(nr::FACCESSAT, [CWD, relative, 6, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::FACCESSAT, [etc, relative, 6, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        let hw = g.string(0, "/dev/hwbinder");
        assert_eq!(g.call(nr::FACCESSAT, [CWD, hw, 6, 0, 0, 0]), ret(0));
        let other = g.string(3, "/dev/vndbinder");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, other, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
    }

    /// A guest whose root shows the host user and group as root's, as
    /// `--root` does.
    fn rooted_guest() -> Guest {
        let dir = root();
        let root =
            crate::fs::Root::new(dir.path()).with_ids(crate::fs::IdMap::current_user_as(0, 0));
        let (p, scratch) =
            crate::syscall::testing::process_rooted(&crate::kernel::Kernel::new(), IDS, root);
        Guest {
            p,
            scratch,
            _dir: dir,
        }
    }

    const UNCHANGED: u64 = u32::MAX as u64;
    const NOFOLLOW: u64 = AT_SYMLINK_NOFOLLOW;

    #[test]
    fn chown_to_root_is_the_host_user_under_a_root() {
        let mut g = rooted_guest();
        // Only root gives files away.
        g.p.set_ids_for_test(0);
        let hosts = g.string(0, "/etc/hosts");
        for (owner, group) in [
            (0, 0),
            (UNCHANGED, 0),
            (0, UNCHANGED),
            (UNCHANGED, UNCHANGED),
        ] {
            assert_eq!(
                g.call(nr::FCHOWNAT, [CWD, hosts, owner, group, 0, 0]),
                ret(0),
                "{owner} {group}"
            );
        }
        // Only the low 32 bits count.
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, hosts, 1 << 32, u64::MAX, 0, 0]),
            ret(0)
        );
        // Android's other users are kept as the guest sees them, with -1
        // keeping what it saw.
        let owner_of = |g: &mut Guest, path: u64| {
            let buf = g.scratch + 4096;
            assert_eq!(g.call(nr::NEWFSTATAT, [CWD, path, buf, 0, 0, 0]), ret(0));
            let ids = g.read_bytes(buf + 24, 8);
            (
                u32::from_le_bytes(ids[..4].try_into().unwrap()),
                u32::from_le_bytes(ids[4..].try_into().unwrap()),
            )
        };
        for (owner, group, seen) in [
            (1000, 0, (1000, 0)),
            (0, 1000, (0, 1000)),
            (2000, UNCHANGED, (2000, 1000)),
            (UNCHANGED, 9997, (2000, 9997)),
            (0, 0, (0, 0)),
        ] {
            assert_eq!(
                g.call(nr::FCHOWNAT, [CWD, hosts, owner, group, 0, 0]),
                ret(0),
                "{owner} {group}"
            );
            assert_eq!(owner_of(&mut g, hosts), seen, "{owner} {group}");
        }
        // The path is looked up first.
        let missing = g.string(1, "/etc/missing");
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, missing, 1000, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, hosts, 0, 0, 0x2, 0]),
            err(Errno::EINVAL),
            "unknown flags"
        );
        // A link itself, or what it leads to.
        symlink("/etc/gone", g._dir.path().join("etc/dangling")).unwrap();
        let dangling = g.string(1, "/etc/dangling");
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, dangling, 0, 0, NOFOLLOW, 0]),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, dangling, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        // A descriptor's file, with AT_EMPTY_PATH alone.
        let fd = g.open("/etc/hosts", 0);
        let empty = g.string(1, "");
        assert_eq!(
            g.call(nr::FCHOWNAT, [fd, empty, 0, 0, AT_EMPTY_PATH, 0]),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FCHOWNAT, [fd, empty, 1000, 0, AT_EMPTY_PATH, 0]),
            ret(0)
        );
        assert_eq!(owner_of(&mut g, hosts), (1000, 0), "the descriptor's file");
        assert_eq!(
            g.call(nr::FCHOWNAT, [fd, empty, 0, 0, 0, 0]),
            err(Errno::ENOENT),
            "an empty path without the flag"
        );
        // With the flag, a path still counts: from /etc, "hosts".
        let etc = g.open("/etc", 0);
        let relative = g.string(2, "hosts");
        assert_eq!(
            g.call(nr::FCHOWNAT, [etc, relative, 0, 0, AT_EMPTY_PATH, 0]),
            ret(0)
        );
        let gone = g.string(2, "gone");
        assert_eq!(
            g.call(nr::FCHOWNAT, [etc, gone, 0, 0, AT_EMPTY_PATH, 0]),
            err(Errno::ENOENT)
        );
        assert_eq!(g.call(nr::FCHOWN, [fd, 0, 0, 0, 0, 0]), ret(0));
        // Opening /etc reused the path's slot.
        let hosts = g.string(0, "/etc/hosts");
        assert_eq!(owner_of(&mut g, hosts), (0, 0));
        assert_eq!(g.call(nr::FCHOWN, [fd, 1000, 3003, 0, 0, 0]), ret(0));
        let buf = g.scratch + 4096;
        assert_eq!(g.call(nr::FSTAT, [fd, buf, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            g.read_bytes(buf + 24, 8),
            [1000u32.to_le_bytes(), 3003u32.to_le_bytes()].concat()
        );
        assert_eq!(owner_of(&mut g, hosts), (1000, 3003), "by path too");
        assert_eq!(g.call(nr::FCHOWN, [99, 0, 0, 0, 0, 0]), err(Errno::EBADF));
        // Not through an O_PATH descriptor.
        const O_PATH: u64 = 0o10_000_000;
        let path_only = g.open("/etc/hosts", O_PATH);
        assert_eq!(
            g.call(nr::FCHOWN, [path_only, 0, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        // What the runtime makes up is nobody's to give.
        let maps = g.string(1, "/proc/self/maps");
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, maps, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
    }

    /// When the file at `path` (a guest string) was last read and written.
    fn times_of(g: &mut Guest, path: u64) -> [(i64, i64); 2] {
        let buf = g.scratch + 4096;
        let nofollow = AT_SYMLINK_NOFOLLOW;
        assert_eq!(
            g.call(nr::NEWFSTATAT, [CWD, path, buf, nofollow, 0, 0]),
            ret(0)
        );
        let words = g.read_bytes(buf + 72, 32);
        let word = |i| i64::from_le_bytes(words.as_chunks().0[i]);
        [(word(0), word(1)), (word(2), word(3))]
    }

    /// Puts two times in the guest's memory.
    fn put_times(g: &mut Guest, times: [(i64, i64); 2]) -> u64 {
        let at = g.scratch + 8192;
        let words = times.iter().flat_map(|&(s, n)| [s, n]);
        let bytes: Vec<u8> = words.flat_map(i64::to_le_bytes).collect();
        g.p.mm.write_user(at, &bytes).unwrap();
        at
    }

    #[test]
    fn a_files_times_are_set() {
        let mut g = rooted_guest();
        let hosts = g.string(0, "/etc/hosts");
        let set = [(1_000, 5), (2_000, 999_999_999)];
        let times = put_times(&mut g, set);
        // Another user's, who does not let others write to it.
        for (times, errno) in [(times, Errno::EPERM), (0, Errno::EACCES)] {
            assert_eq!(
                g.call(nr::UTIMENSAT, [CWD, hosts, times, 0, 0, 0]),
                err(errno)
            );
        }
        g.p.set_ids_for_test(0);
        assert_eq!(g.call(nr::UTIMENSAT, [CWD, hosts, times, 0, 0, 0]), ret(0));
        assert_eq!(times_of(&mut g, hosts), set);
        // Either can stay, or be now.
        let times = put_times(&mut g, [(9, UTIME_OMIT), (3_000, 0)]);
        assert_eq!(g.call(nr::UTIMENSAT, [CWD, hosts, times, 0, 0, 0]), ret(0));
        assert_eq!(times_of(&mut g, hosts), [(1_000, 5), (3_000, 0)]);
        let times = put_times(&mut g, [(9, UTIME_NOW), (9, UTIME_OMIT)]);
        assert_eq!(g.call(nr::UTIMENSAT, [CWD, hosts, times, 0, 0, 0]), ret(0));
        let now = times_of(&mut g, hosts);
        assert!(now[0].0 > 1_000_000_000);
        assert_eq!(now[1], (3_000, 0));
        // Without times, both are now.
        assert_eq!(g.call(nr::UTIMENSAT, [CWD, hosts, 0, 0, 0, 0]), ret(0));
        assert!(times_of(&mut g, hosts)[1].0 > 1_000_000_000);

        // An open file, by its number alone or with an empty path.
        let fd = g.open("/etc/hosts", 0);
        let times = put_times(&mut g, set);
        assert_eq!(g.call(nr::UTIMENSAT, [fd, 0, times, 0, 0, 0]), ret(0));
        assert_eq!(times_of(&mut g, hosts), set);
        let empty = g.string(1, "");
        let other = [(7, 0), (8, 0)];
        let times = put_times(&mut g, other);
        assert_eq!(
            g.call(nr::UTIMENSAT, [fd, empty, times, AT_EMPTY_PATH, 0, 0]),
            ret(0)
        );
        assert_eq!(times_of(&mut g, hosts), other);

        // A link's own times, or its file's.
        let link = g.string(2, "/etc/link");
        let name = g.string(3, "hosts");
        assert_eq!(g.call(nr::SYMLINKAT, [name, CWD, link, 0, 0, 0]), ret(0));
        let times = put_times(&mut g, set);
        let nofollow = AT_SYMLINK_NOFOLLOW;
        assert_eq!(
            g.call(nr::UTIMENSAT, [CWD, link, times, nofollow, 0, 0]),
            ret(0)
        );
        assert_eq!(times_of(&mut g, link), set);
        assert_eq!(times_of(&mut g, hosts), other);
        assert_eq!(g.call(nr::UTIMENSAT, [CWD, link, times, 0, 0, 0]), ret(0));
        assert_eq!(times_of(&mut g, hosts), set);
    }

    #[test]
    fn times_that_cannot_be_set_are_refused() {
        let mut g = rooted_guest();
        g.p.set_ids_for_test(0);
        let hosts = g.string(0, "/etc/hosts");
        let missing = g.string(1, "/etc/missing");
        let made_up = g.string(2, "/proc/self/maps");
        let fd = g.open("/etc/hosts", 0);
        let path_only = g.open("/etc/hosts", 0o10_000_000);
        let before = times_of(&mut g, hosts);
        // With neither to set, nothing is looked at.
        let times = put_times(&mut g, [(0, UTIME_OMIT); 2]);
        assert_eq!(
            g.call(nr::UTIMENSAT, [CWD, missing, times, 1, 0, 0]),
            ret(0)
        );
        for nanos in [-1, 1_000_000_000, UTIME_NOW + 1] {
            for set in [[(1, nanos), (1, 0)], [(1, 0), (1, nanos)]] {
                let times = put_times(&mut g, set);
                assert_eq!(
                    g.call(nr::UTIMENSAT, [CWD, hosts, times, 0, 0, 0]),
                    err(Errno::EINVAL),
                    "{nanos}"
                );
            }
        }
        let times = put_times(&mut g, [(1, 0); 2]);
        for (args, errno) in [
            ([CWD, missing, times, 0], Errno::ENOENT),
            ([CWD, hosts, times, 1], Errno::EINVAL),
            ([CWD, hosts, 8, 0], Errno::EFAULT),
            ([CWD, 0, times, 0], Errno::EFAULT),
            ([CWD, made_up, times, 0], Errno::EPERM),
            ([fd, 0, times, AT_SYMLINK_NOFOLLOW], Errno::EINVAL),
            ([path_only, 0, times, 0], Errno::EBADF),
            ([99, 0, times, 0], Errno::EBADF),
        ] {
            let [a, b, c, d] = args;
            assert_eq!(
                g.call(nr::UTIMENSAT, [a, b, c, d, 0, 0]),
                err(errno),
                "{args:x?}"
            );
        }
        assert_eq!(times_of(&mut g, hosts), before);
    }

    #[test]
    fn chown_without_a_root_is_the_hosts_to_allow() {
        let mut g = Guest::new();
        // SAFETY: getuid has no preconditions.
        let owner = unsafe { libc::getuid() };
        // SAFETY: getgid has no preconditions.
        let group = unsafe { libc::getgid() };
        let hosts = g.string(0, "/etc/hosts");
        assert_eq!(
            g.call(nr::FCHOWNAT, [CWD, hosts, owner.into(), group.into(), 0, 0]),
            ret(0)
        );
        if owner != 0 {
            assert_eq!(
                g.call(nr::FCHOWNAT, [CWD, hosts, 0, UNCHANGED, 0, 0]),
                err(Errno::EPERM),
                "another user's"
            );
        }
    }

    #[test]
    fn readlink_and_proc_self() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        let lib = g.string(0, "/lib");
        assert_eq!(g.call(nr::READLINKAT, [CWD, lib, buf, 100, 0, 0]), ret(8));
        assert_eq!(
            g.read_bytes(buf, 8),
            b"/usr/lib",
            "the guest-visible target"
        );
        assert_eq!(
            g.call(nr::READLINKAT, [CWD, lib, buf, 3, 0, 0]),
            ret(3),
            "truncated"
        );
        let hosts = g.string(1, "/etc/hosts");
        assert_eq!(
            g.call(nr::READLINKAT, [CWD, hosts, buf, 100, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.call(nr::READLINKAT, [CWD, lib, buf, 0, 0, 0]),
            err(Errno::EINVAL)
        );

        let fd = g.open("/lib/libc.so", 0);
        let link = g.string(2, &format!("/proc/self/fd/{fd}"));
        assert_eq!(g.call(nr::READLINKAT, [CWD, link, buf, 100, 0, 0]), ret(16));
        assert_eq!(
            g.read_bytes(buf, 16),
            b"/usr/lib/libc.so",
            "the canonical path"
        );
        let stale = g.string(3, "/proc/4242/fd/99");
        assert_eq!(
            g.call(nr::READLINKAT, [CWD, stale, buf, 100, 0, 0]),
            err(Errno::EBADF)
        );
    }

    #[test]
    fn null_stdio_reads_nothing_and_takes_every_write() {
        let mut g = Guest::new();
        g.p.null_stdio().unwrap();
        let buf = g.scratch + 4096;
        g.p.mm.write_user(buf, b"gone").unwrap();
        assert_eq!(g.call(nr::READ, [0, buf, 4, 0, 0, 0]), ret(0), "at its end");
        assert_eq!(g.call(nr::WRITE, [1, buf, 4, 0, 0, 0]), ret(4));
        assert_eq!(g.call(nr::WRITE, [2, buf, 4, 0, 0, 0]), ret(4));
        assert_eq!(g.call(nr::WRITE, [0, buf, 4, 0, 0, 0]), err(Errno::EBADF));
        assert_eq!(g.call(nr::READ, [1, buf, 4, 0, 0, 0]), err(Errno::EBADF));
        assert_eq!(g.call(nr::READ, [2, buf, 4, 0, 0, 0]), err(Errno::EBADF));
        let link = g.string(1, "/proc/self/fd/2");
        assert_eq!(g.call(nr::READLINKAT, [CWD, link, buf, 64, 0, 0]), ret(9));
        assert_eq!(g.read_bytes(buf, 9), b"/dev/null");
    }

    #[test]
    fn directory_listing() {
        let mut g = Guest::new();
        let fd = g.open("/usr/lib", u64::from(OpenFlags::DIRECTORY));
        let buf = g.scratch + 4096;
        let n = g.value(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]);
        let records = g.read_bytes(buf, usize::try_from(n).unwrap());
        assert!(records.windows(8).any(|w| w == b"libc.so\0"));
        assert_eq!(g.call(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::LSEEK, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]),
            ret(n),
            "rewound"
        );
        let file = g.open("/etc/hosts", 0);
        assert_eq!(
            g.call(nr::GETDENTS64, [file, buf, 4096, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
    }

    /// The inode numbers, names and types in `getdents64` records.
    fn dirents(records: &[u8]) -> Vec<(u64, String, u8)> {
        let mut out = Vec::new();
        let mut rest = records;
        while !rest.is_empty() {
            let len = usize::from(u16::from_le_bytes([rest[16], rest[17]]));
            let name = &rest[19..len];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap()];
            let ino = u64::from_le_bytes(rest[..8].try_into().unwrap());
            out.push((ino, String::from_utf8(name.to_vec()).unwrap(), rest[18]));
            rest = &rest[len..];
        }
        out
    }

    #[test]
    fn proc_self_task_lists_the_threads() {
        // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD.
        const THREAD: u64 = 0x1_0f00;
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        let made = g.call(nr::CLONE, [THREAD, 0, 0, 0, 0, 0]);
        let Ok(SyscallResult::Spawn(thread)) = made else {
            panic!("{made:?}");
        };
        for path in ["/proc/self/task", "/proc/4242/task//"] {
            let fd = g.open(path, u64::from(OpenFlags::DIRECTORY));
            let n = g.value(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]);
            let (own, other) = (4242u64, u64::from(thread.tid));
            let names = [".".into(), "..".into(), own.to_string(), other.to_string()];
            let inos = [1, 2, 3 + own, 3 + other];
            let expected: Vec<_> = inos.into_iter().zip(names).collect();
            let entries = dirents(&g.read_bytes(buf, usize::try_from(n).unwrap()));
            let folders = entries.into_iter().map(|(ino, name, kind)| {
                assert_eq!(kind, libc::DT_DIR);
                (ino, name)
            });
            assert_eq!(folders.collect::<Vec<_>>(), expected);
            // Unlike its descriptors, anyone may see them: dr-xr-xr-x.
            assert_eq!(g.call(nr::FSTAT, [fd, buf, 0, 0, 0, 0]), ret(0));
            let mode = u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap());
            assert_eq!(mode, 0o40555);
        }
        let other = g.string(0, "/proc/self/tasks");
        assert_eq!(
            g.call(nr::OPENAT, [CWD, other, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
    }

    #[test]
    fn proc_self_fd_lists_the_open_descriptors() {
        let mut g = Guest::new();
        let hosts = g.open("/etc/hosts", 0);
        let fd = g.open("/proc/self/fd", u64::from(OpenFlags::DIRECTORY));
        assert_eq!((hosts, fd), (3, 4));
        let buf = g.scratch + 4096;
        let list = |g: &mut Guest| {
            let n = g.value(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]);
            dirents(&g.read_bytes(buf, usize::try_from(n).unwrap()))
        };
        let (dir, link) = (libc::DT_DIR, libc::DT_LNK);
        let own = |n: &str| (n.to_string(), link);
        let kinds: Vec<(String, u8)> = list(&mut g).into_iter().map(|(_, n, k)| (n, k)).collect();
        assert_eq!(
            kinds,
            [
                (".".into(), dir),
                ("..".into(), dir),
                own("0"),
                own("1"),
                own("2"),
                own("3"),
                own("4")
            ],
            "its own descriptor too, as Linux lists it"
        );
        assert_eq!(g.call(nr::GETDENTS64, [fd, buf, 4096, 0, 0, 0]), ret(0));
        // Read again after a rewind: what is open then.
        assert_eq!(g.call(nr::CLOSE, [hosts, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::CLOSE, [1, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::LSEEK, [fd, 0, 0, 0, 0, 0]), ret(0));
        let names: Vec<String> = list(&mut g).into_iter().map(|(_, n, _)| n).collect();
        assert_eq!(names, [".", "..", "0", "2", "4"]);
        // The inode numbers differ.
        assert_eq!(g.call(nr::LSEEK, [fd, 0, 0, 0, 0, 0]), ret(0));
        let inos: Vec<u64> = list(&mut g).into_iter().map(|(ino, ..)| ino).collect();
        assert_eq!(inos, [1, 2, 3, 5, 7]);
        // It is a directory, dr-x------, under its pid too.
        let path = g.string(1, "/proc/self/fd");
        assert_eq!(g.call(nr::NEWFSTATAT, [CWD, path, buf, 0, 0, 0]), ret(0));
        let mode = u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap());
        assert_eq!(mode, 0o40500);
        let by_pid = g.open("/proc/4242/fd", u64::from(OpenFlags::DIRECTORY));
        assert_eq!(g.call(nr::FSTAT, [by_pid, buf, 0, 0, 0, 0]), ret(0));
        let mode = u32::from_le_bytes(g.read_bytes(buf + 16, 4).try_into().unwrap());
        assert_eq!(mode, 0o40500);
        // Read-only, searchable, and nobody else's.
        assert_eq!(g.call(nr::FACCESSAT, [CWD, path, 5, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, path, 2, 0, 0, 0]),
            err(Errno::EACCES)
        );
        assert_eq!(
            g.call(
                nr::OPENAT,
                [CWD, path, u64::from(OpenFlags::WRONLY), 0, 0, 0]
            ),
            err(Errno::EACCES)
        );
        let other = g.string(2, "/proc/4243/fd");
        assert_eq!(
            g.call(nr::OPENAT, [CWD, other, 0, 0, 0, 0]),
            err(Errno::ENOENT)
        );
        // A file the runtime makes up is still no directory.
        let maps = g.string(3, "/proc/self/maps");
        assert_eq!(
            g.call(
                nr::OPENAT,
                [CWD, maps, u64::from(OpenFlags::DIRECTORY), 0, 0, 0]
            ),
            err(Errno::ENOTDIR)
        );
        let x = g.string(3, "/proc/self/maps");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, x, 1, 0, 0, 0]),
            err(Errno::EACCES)
        );
        assert_eq!(g.call(nr::FACCESSAT, [CWD, x, 4, 0, 0, 0]), ret(0));
    }

    #[test]
    fn a_file_tells_how_much_is_left_to_read() {
        let mut g = Guest::new();
        let fd = g.open("/f", 0o102);
        let text = g.string(1, "hello");
        assert_eq!(g.value(nr::WRITE, [fd, text, 5, 0, 0, 0]), 5);
        let at = g.string(2, "-------");
        let ask = |fd: u64| [fd, FIONREAD, at, 0, 0, 0];
        for (offset, bytes) in [(0, 5i32), (3, 2), (5, 0), (8, -3)] {
            g.value(nr::LSEEK, [fd, offset, 0, 0, 0, 0]);
            assert_eq!(g.call(nr::IOCTL, ask(fd)), ret(0));
            assert_eq!(g.read_bytes(at, 4), bytes.to_le_bytes(), "from {offset}");
        }
        assert_eq!(g.read_bytes(at + 4, 4), b"---\0", "32 bits");
        let unwritable = g.call(nr::IOCTL, [fd, FIONREAD, 8, 0, 0, 0]);
        assert_eq!(unwritable, err(Errno::EFAULT));
        let dir = g.open("/etc", 0);
        assert_eq!(g.call(nr::IOCTL, ask(dir)), err(Errno::ENOTTY));
        // A pipe, from either end.
        let fds = g.string(3, "-------");
        g.value(nr::PIPE2, [fds, 0, 0, 0, 0, 0]);
        let ends = g.read_bytes(fds, 8);
        let [reader, writer] = [0, 4].map(|n| u64::from(ends[n]));
        g.value(nr::WRITE, [writer, text, 4, 0, 0, 0]);
        for end in [reader, writer] {
            assert_eq!(g.call(nr::IOCTL, ask(end)), ret(0));
            assert_eq!(g.read_bytes(at, 4), 4i32.to_le_bytes());
        }
        // Not known of other files yet, which is said.
        let fifo = CString::new(g._dir.path().join("fifo").as_os_str().as_bytes());
        // SAFETY: the path is NUL-terminated.
        assert_eq!(unsafe { libc::mkfifo(fifo.unwrap().as_ptr(), 0o600) }, 0);
        let named = g.open("/fifo", 2);
        g.value(nr::WRITE, [named, text, 3, 0, 0, 0]);
        assert_eq!(g.call(nr::IOCTL, ask(named)), ret(0));
        assert_eq!(g.read_bytes(at, 4), 3i32.to_le_bytes());
        let other = g.value(nr::EVENTFD2, [0; 6]);
        let unknown = SyscallError::Unsupported("ioctl request 0x541b".into());
        assert_eq!(g.call(nr::IOCTL, ask(other)), Err(unknown));
    }

    /// Opens the named pipe `/fifo`, making it if it is not there.
    fn open_fifo(g: &mut Guest, flags: u64) -> Result<SyscallResult, SyscallError> {
        let host = g._dir.path().join("fifo");
        if !host.exists() {
            let host = CString::new(host.as_os_str().as_bytes()).unwrap();
            // SAFETY: the path is NUL-terminated.
            assert_eq!(unsafe { libc::mkfifo(host.as_ptr(), 0o640) }, 0);
        }
        let path = g.string(0, "/fifo");
        g.call(nr::OPENAT, [CWD, path, flags, 0, 0, 0])
    }

    #[test]
    fn named_pipes_wait_for_the_other_end() {
        const NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
        for first in [0, 1] {
            let mut g = Guest::new();
            let Ok(SyscallResult::Block(block)) = open_fifo(&mut g, first) else {
                panic!("nobody has the other end");
            };
            assert_eq!(block.waiter().ended(), None);
            // Another that waits likewise does not end it.
            let Ok(SyscallResult::Block(_)) = open_fifo(&mut g, first) else {
                panic!("nobody has the other end");
            };
            let Ok(SyscallResult::Return(second)) = open_fifo(&mut g, 1 - first) else {
                panic!("the other end waits");
            };
            assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
            let SyscallResult::Return(first_fd) = g.p.finish_block(&block, WaitEnd::Woken) else {
                panic!("the other end is open");
            };
            let (read, write) = if first == 0 {
                (first_fd, second)
            } else {
                (second, first_fd)
            };
            let text = g.string(1, "hello");
            assert_eq!(g.call(nr::WRITE, [write, text, 5, 0, 0, 0]), ret(5));
            assert_eq!(g.call(nr::READ, [read, text + 8, 9, 0, 0, 0]), ret(5));
            assert_eq!(g.read_bytes(text + 8, 5), b"hello");
            // Empty, it waits, and lets others go on.
            let Ok(SyscallResult::Block(block)) = g.call(nr::READ, [read, text, 9, 0, 0, 0]) else {
                panic!("nothing to read");
            };
            assert_eq!(g.call(nr::WRITE, [write, text, 1, 0, 0, 0]), ret(1));
            assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        }
        // One that does not wait.
        let mut g = Guest::new();
        assert_eq!(open_fifo(&mut g, 1 + NONBLOCK), err(Errno::ENXIO));
        let read = open_fifo(&mut g, NONBLOCK);
        assert!(matches!(read, Ok(SyscallResult::Return(_))), "{read:?}");
        let write = open_fifo(&mut g, 1);
        assert!(matches!(write, Ok(SyscallResult::Return(_))), "{write:?}");
        assert_eq!(open_fifo(&mut g, 3), err(Errno::EINVAL));
    }

    #[test]
    fn a_signal_ends_the_wait_for_the_other_end() {
        let mut g = Guest::new();
        let Ok(SyscallResult::Block(block)) = open_fifo(&mut g, 0) else {
            panic!("nobody has the other end");
        };
        let result = g.p.finish_block(&block, WaitEnd::Interrupted);
        let restart = Errno::ERESTARTSYS.as_syscall_return();
        assert_eq!(result, SyscallResult::Return(restart));
        // It reads no more.
        let write = 1 + u64::from(OpenFlags::NONBLOCK);
        assert_eq!(open_fifo(&mut g, write), err(Errno::ENXIO));
    }

    #[test]
    fn named_pipes_are_told_of_as_files() {
        let mut g = Guest::new();
        let Ok(SyscallResult::Return(both)) = open_fifo(&mut g, 2 + 0o4000) else {
            panic!("it is its own other end");
        };
        let at = g.string(1, "");
        assert_eq!(g.call(nr::FSTAT, [both, at, 0, 0, 0, 0]), ret(0));
        let host = std::fs::metadata(g._dir.path().join("fifo")).unwrap();
        let ino = std::os::unix::fs::MetadataExt::ino(&host);
        assert_eq!(g.read_bytes(at + 8, 8), ino.to_le_bytes());
        assert_eq!(g.read_bytes(at + 16, 4), 0o010_640u32.to_le_bytes());
        assert_eq!(g.call(nr::FCHMOD, [both, 0o600, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::FSTAT, [both, at, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.read_bytes(at + 16, 4), 0o010_600u32.to_le_bytes());
        let flags = g.value(nr::FCNTL, [both, F_GETFL, 0, 0, 0, 0]);
        assert_eq!(flags, 0o4002 + u64::from(OpenFlags::LARGEFILE));
        assert_eq!(g.p.fds.get(to_usize(both)).unwrap().path(), b"/fifo");
        // Read and written with one descriptor.
        assert_eq!(g.call(nr::WRITE, [both, at, 5, 0, 0, 0]), ret(5));
        assert_eq!(g.call(nr::READ, [both, at, 9, 0, 0, 0]), ret(5));
        assert_eq!(g.call(nr::READ, [both, at, 9, 0, 0, 0]), err(Errno::EAGAIN));
        // One only to name it neither waits nor counts, and it is no
        // directory.
        let path = u64::from(OpenFlags::PATH);
        let named = open_fifo(&mut g, path);
        assert!(matches!(named, Ok(SyscallResult::Return(_))), "{named:?}");
        let directory = open_fifo(&mut g, u64::from(OpenFlags::DIRECTORY));
        assert_eq!(directory, err(Errno::ENOTDIR));
        let exclusive = u64::from(OpenFlags::CREAT | OpenFlags::EXCL);
        assert_eq!(open_fifo(&mut g, exclusive), err(Errno::EEXIST));
        assert_eq!(g.call(nr::CLOSE, [both, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(open_fifo(&mut g, 1 + 0o4000), err(Errno::ENXIO));
    }

    #[test]
    fn named_pipes_are_opened_as_their_modes_say() {
        use std::os::unix::fs::PermissionsExt as _;
        const NONBLOCK: u64 = OpenFlags::NONBLOCK as u64;
        let mut g = Guest::new();
        let named = open_fifo(&mut g, u64::from(OpenFlags::PATH)).unwrap();
        let host = g._dir.path().join("fifo");
        let mode = || std::fs::metadata(&host).unwrap().permissions().mode() & 0o7777;
        let no = Err(Errno::EACCES);
        // To read, to write, and both.
        for (allows, results) in [
            (0o600, [Ok(()), Err(Errno::ENXIO), Ok(())]),
            (0o400, [Ok(()), no, no]),
            (0o200, [no, Err(Errno::ENXIO), no]),
            (0, [no; 3]),
        ] {
            let allowed = std::fs::Permissions::from_mode(allows);
            std::fs::set_permissions(&host, allowed).unwrap();
            for (access, result) in (0..).zip(results) {
                let opened = open_fifo(&mut g, access + NONBLOCK);
                match (&opened, result) {
                    (&Ok(SyscallResult::Return(fd)), Ok(())) => {
                        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
                    }
                    (_, Err(errno)) => assert_eq!(opened, err(errno), "{allows:o}, {access}"),
                    _ => panic!("{allows:o}, {access}: {opened:?}"),
                }
                assert_eq!(mode(), allows, "as it was");
            }
            // What is wrong with these comes first.
            let exclusive = u64::from(OpenFlags::CREAT | OpenFlags::EXCL);
            assert_eq!(open_fifo(&mut g, exclusive), err(Errno::EEXIST));
            let directory = open_fifo(&mut g, u64::from(OpenFlags::DIRECTORY));
            assert_eq!(directory, err(Errno::ENOTDIR));
        }
        drop(named);
    }

    #[test]
    fn open_named_pipes_are_reached_through_their_descriptors() {
        let mut g = Guest::new();
        let Ok(SyscallResult::Return(both)) = open_fifo(&mut g, 2) else {
            panic!("it is its own other end");
        };
        let link = g.string(1, &format!("/proc/self/fd/{both}"));
        assert_eq!(g.call(nr::FCHMODAT, [CWD, link, 0o600, 0, 0, 0]), ret(0));
        let host = g._dir.path().join("fifo");
        let mode = std::os::unix::fs::PermissionsExt::mode(&host.metadata().unwrap().permissions());
        assert_eq!(mode & 0o7777, 0o600);
        // The same pipe again.
        let write = g.value(nr::OPENAT, [CWD, link, 1, 0, 0, 0]);
        let text = g.string(2, "hello");
        assert_eq!(g.call(nr::WRITE, [write, text, 5, 0, 0, 0]), ret(5));
        assert_eq!(g.call(nr::READ, [both, text + 8, 9, 0, 0, 0]), ret(5));
        // Another name for it.
        let (empty, other) = (g.string(1, ""), g.string(2, "/other"));
        let args = [both, empty, CWD, other, AT_EMPTY_PATH, 0];
        assert_eq!(g.call(nr::LINKAT, args), ret(0));
        assert!(g._dir.path().join("other").exists());
    }

    #[test]
    fn descriptors() {
        let mut g = Guest::new();
        let fd = g.open("/etc/hosts", 0);
        let dup = g.value(nr::DUP, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(dup, fd + 1);
        assert_eq!(
            g.call(nr::DUP3, [fd, 10, u64::from(OpenFlags::CLOEXEC), 0, 0, 0]),
            ret(10)
        );
        assert_eq!(
            g.call(nr::FCNTL, [10, F_GETFD, 0, 0, 0, 0]),
            ret(FD_CLOEXEC)
        );
        assert_eq!(g.call(nr::DUP3, [fd, fd, 0, 0, 0, 0]), err(Errno::EINVAL));
        assert_eq!(g.call(nr::DUP3, [fd, 11, 1, 0, 0, 0]), err(Errno::EINVAL));
        assert_eq!(g.call(nr::FCNTL, [fd, F_DUPFD, 20, 0, 0, 0]), ret(20));
        assert_eq!(
            g.call(nr::FCNTL, [fd, F_DUPFD_CLOEXEC, 20, 0, 0, 0]),
            ret(21)
        );
        assert_eq!(g.call(nr::FCNTL, [21, F_SETFD, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::FCNTL, [21, F_GETFD, 0, 0, 0, 0]), ret(0));
        let status = u64::from(OpenFlags::LARGEFILE);
        assert_eq!(g.call(nr::FCNTL, [fd, F_GETFL, 0, 0, 0, 0]), ret(status));
        assert_eq!(
            g.call(
                nr::FCNTL,
                [fd, F_SETFL, u64::from(OpenFlags::NONBLOCK), 0, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(
            g.call(nr::FCNTL, [dup, F_GETFL, 0, 0, 0, 0]),
            ret(status | u64::from(OpenFlags::NONBLOCK)),
            "status flags are shared by duplicates"
        );
        assert_eq!(
            g.call(nr::FCNTL, [fd, 99, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("fcntl command 99".into()))
        );
        assert_eq!(
            g.call(nr::IOCTL, [fd, TCGETS, 0, 0, 0, 0]),
            err(Errno::ENOTTY)
        );
        for request in [
            F2FS_IOC_GET_FEATURES,
            FS_IOC_GETFLAGS,
            FS_IOC_FSGETXATTR,
            FS_IOC_FSSETXATTR,
        ] {
            let asked = g.call(nr::IOCTL, [fd, request, 0, 0, 0, 0]);
            assert_eq!(asked, err(Errno::ENOTTY), "{request:#x}");
        }
        assert_eq!(g.call(nr::IOCTL, [fd, FIOCLEX, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            g.call(nr::FCNTL, [fd, F_GETFD, 0, 0, 0, 0]),
            ret(FD_CLOEXEC)
        );
        assert_eq!(
            g.call(nr::IOCTL, [99, TCGETS, 0, 0, 0, 0]),
            err(Errno::EBADF)
        );
        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::CLOSE, [fd, 0, 0, 0, 0, 0]), err(Errno::EBADF));
        let buf = g.scratch + 4096;
        assert_eq!(
            g.call(nr::READ, [dup, buf, 4, 0, 0, 0]),
            ret(4),
            "the duplicate survives"
        );
    }

    #[test]
    fn working_directory() {
        let mut g = Guest::new();
        let buf = g.scratch + 4096;
        assert_eq!(g.call(nr::GETCWD, [buf, 100, 0, 0, 0, 0]), ret(2));
        assert_eq!(g.read_bytes(buf, 2), b"/\0");
        let lib = g.string(0, "lib");
        assert_eq!(g.call(nr::CHDIR, [lib, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::GETCWD, [buf, 100, 0, 0, 0, 0]), ret(9));
        assert_eq!(g.read_bytes(buf, 9), b"/usr/lib\0", "canonical");
        assert_eq!(g.call(nr::GETCWD, [buf, 5, 0, 0, 0, 0]), err(Errno::ERANGE));
        let libc = g.string(1, "libc.so");
        assert_eq!(
            g.call(nr::FACCESSAT, [CWD, libc, 0, 0, 0, 0]),
            ret(0),
            "relative to the new cwd"
        );
        assert_eq!(
            g.call(nr::CHDIR, [libc, 0, 0, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
        let etc = g.open("/etc", u64::from(OpenFlags::DIRECTORY));
        assert_eq!(g.call(nr::FCHDIR, [etc, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.call(nr::GETCWD, [buf, 100, 0, 0, 0, 0]), ret(5));
        let file = g.open("hosts", 0);
        assert_eq!(
            g.call(nr::FCHDIR, [file, 0, 0, 0, 0, 0]),
            err(Errno::ENOTDIR)
        );
    }

    #[test]
    fn paths_are_bounded() {
        let mut g = Guest::new();
        // A path ending exactly at the end of the mapping is fine.
        let end = g.scratch + 16 * 4096;
        g.p.mm.write_user(end - 5, b"/etc\0").unwrap();
        assert_eq!(g.p.read_path(end - 5), Ok(b"/etc".to_vec()));
        // Without a NUL before the end of the mapping: EFAULT.
        g.p.mm.write_user(end - 3, b"abc").unwrap();
        assert_eq!(g.p.read_path(end - 3), Err(Errno::EFAULT));
        // Too long.
        let long = vec![b'a'; PATH_MAX];
        g.p.mm.write_user(g.scratch, &long).unwrap();
        g.p.mm
            .write_user(g.scratch + PATH_MAX as u64, &[0])
            .unwrap();
        assert_eq!(g.p.read_path(g.scratch), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn ioctl_siocgifconf_lists_ipv4_interfaces() {
        let mut g = Guest::new();
        let fd = match g.call(nr::SOCKET, [1, 1, 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) => fd,
            other => panic!("socket failed: {other:?}"),
        };
        let ifconf = g.scratch;
        let buf = g.scratch + 64;

        // Without a network configured, SIOCGIFCONF is unsupported.
        assert_eq!(
            g.call(nr::IOCTL, [fd, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            Err(SyscallError::Unsupported("ioctl request 0x8912".into()))
        );

        g.p.kernel().set_network(crate::network::Network::default());

        // Non-socket fd does not take SIOCGIFCONF.
        assert_eq!(
            g.call(nr::IOCTL, [1, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            Err(SyscallError::Unsupported("ioctl request 0x8912".into()))
        );

        // Null buffer queries required byte length.
        let mut req = [0u8; 16];
        g.p.mm.write_user(ifconf, &req).unwrap();
        assert_eq!(
            g.call(nr::IOCTL, [fd, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            ret(0)
        );
        g.p.mm.read_user(ifconf, &mut req).unwrap();
        let ifreq = i32::try_from(crate::fs::IFREQ).unwrap();
        let total = i32::from_le_bytes(req[..4].try_into().unwrap());
        assert_eq!(total, 2 * ifreq);

        // Negative length with non-null buffer returns EINVAL.
        req[..4].copy_from_slice(&(-1i32).to_le_bytes());
        req[8..16].copy_from_slice(&buf.to_le_bytes());
        g.p.mm.write_user(ifconf, &req).unwrap();
        assert_eq!(
            g.call(nr::IOCTL, [fd, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            err(Errno::EINVAL)
        );

        // Room for only one entry truncates cleanly to one IFREQ.
        req[..4].copy_from_slice(&(ifreq + 8).to_le_bytes());
        g.p.mm.write_user(ifconf, &req).unwrap();
        assert_eq!(
            g.call(nr::IOCTL, [fd, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            ret(0)
        );
        g.p.mm.read_user(ifconf, &mut req).unwrap();
        assert_eq!(i32::from_le_bytes(req[..4].try_into().unwrap()), ifreq);

        // Full buffer returns both lo and eth0.
        req[..4].copy_from_slice(&total.to_le_bytes());
        g.p.mm.write_user(ifconf, &req).unwrap();
        assert_eq!(
            g.call(nr::IOCTL, [fd, crate::fs::SIOCGIFCONF, ifconf, 0, 0, 0]),
            ret(0)
        );
        let mut out = vec![0u8; 2 * crate::fs::IFREQ];
        g.p.mm.read_user(buf, &mut out).unwrap();
        assert!(out[..crate::fs::IFREQ].starts_with(b"lo\0"));
        assert!(out[crate::fs::IFREQ..].starts_with(b"eth0\0"));
    }
}
