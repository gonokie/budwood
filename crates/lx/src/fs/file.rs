//! Open files.

use std::collections::HashSet;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::{DirEntryExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::ids::IdMap;
use super::owner::{READ, with_mode};
use super::path::Resolved;
use crate::cpus::CpuListing;
use crate::errno::Errno;
use crate::fuse::Opened;
use crate::platform::XattrTarget;
use crate::shared::{HostMapping, SharedFile, WriteMapGuard};
use crate::vma::FileContents;

/// The seals a memfd can carry (`F_SEAL_*`), as `fcntl(2)` describes.
pub(crate) mod seal {
    /// No more seals can be added.
    pub(crate) const SEAL: u32 = 0x1;
    /// The file cannot shrink.
    pub(crate) const SHRINK: u32 = 0x2;
    /// The file cannot grow.
    pub(crate) const GROW: u32 = 0x4;
    /// The contents cannot change.
    pub(crate) const WRITE: u32 = 0x8;
    /// The contents cannot change through new writes or mappings; existing
    /// writable mappings still write.
    pub(crate) const FUTURE_WRITE: u32 = 0x10;
    /// The execute bits of the mode cannot change.
    pub(crate) const EXEC: u32 = 0x20;
    /// Every seal.
    pub(crate) const ALL: u32 = SEAL | SHRINK | GROW | WRITE | FUTURE_WRITE | EXEC;
}

/// Makes a host file with no name, readable and writable, for contents that
/// live only as long as their descriptors.
pub(crate) fn unlinked_temp_file() -> Result<OwnedFd, Errno> {
    let mut template = std::env::temp_dir()
        .join("budwood-XXXXXX")
        .into_os_string()
        .into_vec();
    template.push(0);
    // SAFETY: `template` is a writable, NUL-terminated buffer ending in the
    // six X's mkstemp replaces.
    let fd = unsafe { libc::mkstemp(template.as_mut_ptr().cast()) };
    if fd < 0 {
        return Err(Errno::last_host());
    }
    // SAFETY: `fd` was just created and is owned by nothing else.
    let host = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `template` now holds the NUL-terminated name mkstemp chose.
    if unsafe { libc::unlink(template.as_ptr().cast()) } != 0 {
        return Err(Errno::last_host());
    }
    // SAFETY: F_SETFD has no memory-safety preconditions.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
        return Err(Errno::last_host());
    }
    Ok(host)
}

/// A shared memory object of `len` bytes with no name, all 0.
fn unlinked_memory_object(len: u64) -> Result<OwnedFd, Errno> {
    static MADE: AtomicU64 = AtomicU64::new(0);
    let len = libc::off_t::try_from(len).map_err(|_| Errno::ENOMEM)?;
    // The name lives only until `shm_unlink` below, and macOS allows 31
    // bytes.
    let n = MADE.fetch_add(1, Ordering::Relaxed);
    let name = format!("/budwood-{}-{n:x}", std::process::id());
    let name = std::ffi::CString::new(name).expect("no NUL in it");
    let flags = [libc::O_RDWR, libc::O_CREAT, libc::O_EXCL].iter().sum();
    // SAFETY: `name` is NUL-terminated. The descriptor closes on exec.
    let fd = unsafe { libc::shm_open(name.as_ptr(), flags, 0o600) };
    if fd.is_negative() {
        return Err(Errno::last_host());
    }
    // SAFETY: `fd` was just created and is owned by nothing else.
    let host = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `name` is NUL-terminated.
    if unsafe { libc::shm_unlink(name.as_ptr()) } != 0 {
        return Err(Errno::last_host());
    }
    // SAFETY: ftruncate has no memory-safety preconditions.
    if unsafe { libc::ftruncate(fd, len) } != 0 {
        return Err(Errno::last_host());
    }
    Ok(host)
}

/// Whether a program has flushed a file ([`OpenFile::sync`]), so that the
/// drive's cache may hold what it was told is saved.
pub static SYNCED: AtomicBool = AtomicBool::new(false);

/// `open(2)` flags, with Linux's arm64 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenFlags(pub u32);

impl OpenFlags {
    /// These and `flags`.
    #[must_use]
    pub fn with(self, flags: u32) -> Self {
        Self(self.0 | flags)
    }

    /// Mask of the access mode bits.
    pub const ACCMODE: u32 = 0o3;
    /// Read-only access.
    pub const RDONLY: u32 = 0o0;
    /// Write-only access.
    pub const WRONLY: u32 = 0o1;
    /// Read-write access.
    pub const RDWR: u32 = 0o2;
    /// Create the file if missing.
    pub const CREAT: u32 = 0o100;
    /// With `CREAT`, fail if the file exists.
    pub const EXCL: u32 = 0o200;
    /// Do not become the controlling terminal.
    pub const NOCTTY: u32 = 0o400;
    /// Truncate to zero length.
    pub const TRUNC: u32 = 0o1000;
    /// Append on every write.
    pub const APPEND: u32 = 0o2000;
    /// Non-blocking I/O.
    pub const NONBLOCK: u32 = 0o4000;
    /// Synchronized data writes.
    pub const DSYNC: u32 = 0o1_0000;
    /// Signal-driven I/O.
    pub const ASYNC: u32 = 0o2_0000;
    /// Fail unless the path is a directory.
    pub const DIRECTORY: u32 = 0o4_0000;
    /// Do not follow a symbolic link in the last component.
    pub const NOFOLLOW: u32 = 0o10_0000;
    /// Bypass the page cache (a hint).
    pub const DIRECT: u32 = 0o20_0000;
    /// Large file support (always on for 64-bit processes).
    pub const LARGEFILE: u32 = 0o40_0000;
    /// Do not update access times (a hint).
    pub const NOATIME: u32 = 0o100_0000;
    /// Close on `execve`.
    pub const CLOEXEC: u32 = 0o200_0000;
    /// Synchronized writes (with `DSYNC`).
    pub const SYNC: u32 = 0o400_0000;
    /// A handle for path operations only.
    pub const PATH: u32 = 0o1000_0000;
    /// An unnamed temporary file (with `DIRECTORY`).
    pub const TMPFILE: u32 = 0o2000_0000;

    /// Flags kept as the open file's status (`F_GETFL`), as Linux keeps them.
    const STATUS: u32 = Self::ACCMODE
        | Self::APPEND
        | Self::NONBLOCK
        | Self::DSYNC
        | Self::ASYNC
        | Self::DIRECT
        | Self::NOATIME
        | Self::SYNC
        | Self::PATH;
    /// Status flags `F_SETFL` may change.
    pub const SETTABLE: u32 =
        Self::APPEND | Self::NONBLOCK | Self::ASYNC | Self::DIRECT | Self::NOATIME;

    /// Whether every bit of `flag` is set.
    pub const fn has(self, flag: u32) -> bool {
        self.0 & flag == flag && flag != 0
    }

    /// The access mode.
    pub const fn access(self) -> u32 {
        self.0 & Self::ACCMODE
    }

    /// The host `open(2)` flags. Links are resolved in guest terms before
    /// the host opens the result, so the host never follows one.
    fn host(self) -> libc::c_int {
        let mut host = libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NOCTTY;
        host |= match self.access() {
            Self::WRONLY => libc::O_WRONLY,
            Self::RDWR => libc::O_RDWR,
            _ => libc::O_RDONLY,
        };
        let pairs = [
            (Self::CREAT, libc::O_CREAT),
            (Self::EXCL, libc::O_EXCL),
            (Self::TRUNC, libc::O_TRUNC),
            (Self::APPEND, libc::O_APPEND),
            (Self::NONBLOCK, libc::O_NONBLOCK),
            (Self::DSYNC, libc::O_DSYNC),
            (Self::SYNC, libc::O_SYNC),
            (Self::DIRECTORY, libc::O_DIRECTORY),
        ];
        for (linux, mac) in pairs {
            if self.has(linux) {
                host |= mac;
            }
        }
        if self.has(Self::PATH) {
            // A path handle cannot read or write; opening it read-only is
            // the closest host equivalent. It waits for nobody to open the
            // other end of a named pipe.
            host &= !(libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC);
            host |= libc::O_NONBLOCK;
        }
        host
    }
}

/// A snapshot of a directory's entries, for `getdents64`.
#[derive(Debug, Default)]
struct Directory {
    entries: Vec<DirEntry>,
    position: usize,
    loaded: bool,
}

/// One entry of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Its inode number.
    pub ino: u64,
    /// Its `d_type`.
    pub kind: u8,
    /// Its name.
    pub name: Vec<u8>,
}

/// A directory whose entries the runtime makes up when it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// `/proc/self/fd`: the reader's open descriptors.
    Fds,
    /// `/proc/<pid>/task`: that process's threads.
    Threads(u32),
    /// `/proc/<pid>`.
    Process(u32),
    /// `/proc/<pid>/task/<tid>`.
    Thread,
    /// `/sys/devices/system/cpu`, or one in it.
    Cpu(CpuListing),
}

/// `d_type` values (the same on Linux and macOS).
fn dirent_type(file_type: std::fs::FileType) -> u8 {
    if file_type.is_dir() {
        libc::DT_DIR
    } else if file_type.is_file() {
        libc::DT_REG
    } else if file_type.is_symlink() {
        libc::DT_LNK
    } else if file_type.is_char_device() {
        libc::DT_CHR
    } else if file_type.is_block_device() {
        libc::DT_BLK
    } else if file_type.is_fifo() {
        libc::DT_FIFO
    } else if file_type.is_socket() {
        libc::DT_SOCK
    } else {
        libc::DT_UNKNOWN
    }
}

/// Size of a `linux_dirent64` record with a `name_len`-byte name: the fixed
/// 19-byte header, the name and its NUL, rounded up to 8 bytes.
const fn dirent_size(name_len: usize) -> usize {
    (19 + name_len + 1).next_multiple_of(8)
}

/// The entries of host directory `host`, `.` and `..` first.
fn host_entries(host: &Path) -> Result<Vec<DirEntry>, Errno> {
    let io = |e: std::io::Error| Errno::from_io(&e);
    let this = std::fs::metadata(host).map_err(io)?;
    let parent = std::fs::metadata(host.join("..")).map_or(this.ino(), |m| m.ino());
    let mut entries = vec![
        DirEntry {
            ino: this.ino(),
            kind: libc::DT_DIR,
            name: b".".to_vec(),
        },
        DirEntry {
            ino: parent,
            kind: libc::DT_DIR,
            name: b"..".to_vec(),
        },
    ];
    for entry in std::fs::read_dir(host).map_err(io)? {
        let entry = entry.map_err(io)?;
        if entry
            .file_name()
            .as_bytes()
            .starts_with(TEMPORARY.as_bytes())
        {
            continue;
        }
        let kind = entry.file_type().map_or(libc::DT_UNKNOWN, dirent_type);
        entries.push(DirEntry {
            ino: entry.ino(),
            kind,
            name: entry.file_name().as_bytes().to_vec(),
        });
    }
    Ok(entries)
}

impl Directory {
    /// Encodes as many entries as fit in `capacity` bytes as
    /// `linux_dirent64` records, advancing the position. An empty result
    /// means the end of the directory. The entries come from `load` at the
    /// first read, and again after a rewind.
    fn read(
        &mut self,
        capacity: usize,
        load: impl FnOnce() -> Result<Vec<DirEntry>, Errno>,
    ) -> Result<Vec<u8>, Errno> {
        if !self.loaded {
            self.entries = load()?;
            self.loaded = true;
        }
        let mut out = Vec::new();
        while let Some(entry) = self.entries.get(self.position) {
            let size = dirent_size(entry.name.len());
            if out.len() + size > capacity {
                if out.is_empty() {
                    return Err(Errno::EINVAL);
                }
                break;
            }
            let next = self.position as u64 + 1;
            out.extend_from_slice(&entry.ino.to_le_bytes());
            out.extend_from_slice(&next.to_le_bytes()); // d_off: cookie for the next entry
            out.extend_from_slice(&u16::try_from(size).expect("names are short").to_le_bytes());
            out.push(entry.kind);
            out.extend_from_slice(&entry.name);
            out.resize(out.len() + size - 19 - entry.name.len(), 0);
            self.position += 1;
        }
        Ok(out)
    }

    /// Moves to the entry after cookie `cookie` (0 rewinds), as `lseek` on a
    /// directory does.
    fn seek(&mut self, cookie: u64) -> Result<u64, Errno> {
        self.position = usize::try_from(cookie).map_err(|_| Errno::EINVAL)?;
        if cookie == 0 {
            self.loaded = false; // rewinddir sees new entries
        }
        Ok(cookie)
    }
}

/// Size of Linux's arm64 `struct stat`.
pub const STAT_SIZE: usize = 128;

/// Encodes host metadata as Linux's arm64 (asm-generic) `struct stat`, with
/// owners shown through `ids`. File type and permission bits have the same
/// values on both systems.
pub fn linux_stat(st: &libc::stat, ids: IdMap) -> [u8; STAT_SIZE] {
    stat_with_owner(st, (ids.uid(st.st_uid), ids.gid(st.st_gid)))
}

/// Size of Linux's `struct statx`.
pub(super) const STATX_SIZE: usize = 256;

/// The `struct statx` with what the arm64 `struct stat` `stat` says: Linux's
/// `STATX_BASIC_STATS`, whatever a caller asks for.
pub fn statx_of(stat: &[u8; STAT_SIZE]) -> [u8; STATX_SIZE] {
    const BASIC_STATS: u32 = 0x7ff;
    let mut out = [0; STATX_SIZE];
    out[..4].copy_from_slice(&BASIC_STATS.to_le_bytes());
    for (from, len, to) in [
        (56, 4, 4),    // block size
        (20, 4, 16),   // links
        (24, 8, 20),   // user and group
        (16, 2, 28),   // mode
        (8, 8, 32),    // inode
        (48, 8, 40),   // size
        (64, 8, 48),   // blocks
        (72, 12, 64),  // access time
        (104, 12, 96), // change time
        (88, 12, 112), // modification time
    ] {
        out[to..to + len].copy_from_slice(&stat[from..from + len]);
    }
    // Devices are in two parts, as C libraries split `stat`'s.
    for (from, to) in [(32, 128), (0, 136)] {
        let device = u64::from_le_bytes(stat[from..from + 8].try_into().expect("8 bytes"));
        let major = (device >> 8 & 0xfff) + (device >> 32 & 0xffff_f000);
        let minor = (device & 0xff) + (device >> 12 & 0xffff_ff00);
        let both = major + (minor << 32);
        out[to..to + 8].copy_from_slice(&both.to_le_bytes());
    }
    out
}

/// `linux_stat` of host path `host` (following a final host link if
/// `follow`), with the guest owner the file keeps, if any.
pub fn stat_path(host: &Path, follow: bool, ids: IdMap) -> Result<[u8; STAT_SIZE], Errno> {
    let st = host_stat(host, follow)?;
    let path = std::ffi::CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    let target = XattrTarget::Path(&path);
    let owner = super::owner::guest_owner(ids, target, (st.st_uid, st.st_gid));
    Ok(stat_with_owner(&st, owner))
}

/// Encodes host metadata as Linux's `struct stat`, owned by `(uid, gid)`.
fn stat_with_owner(st: &libc::stat, (uid, gid): (u32, u32)) -> [u8; STAT_SIZE] {
    let mut out = [0u8; STAT_SIZE];
    let mut put =
        |offset: usize, bytes: &[u8]| out[offset..offset + bytes.len()].copy_from_slice(bytes);
    let (dev, mode, nlink, rdev, blksize) = crate::platform::stat_fields(st);
    put(0, &dev.to_le_bytes());
    put(8, &st.st_ino.to_le_bytes());
    put(16, &mode.to_le_bytes());
    put(20, &nlink.to_le_bytes());
    put(24, &uid.to_le_bytes());
    put(28, &gid.to_le_bytes());
    put(32, &rdev.to_le_bytes());
    put(48, &st.st_size.to_le_bytes());
    put(56, &blksize.to_le_bytes());
    put(64, &st.st_blocks.to_le_bytes());
    put(72, &st.st_atime.to_le_bytes());
    put(80, &st.st_atime_nsec.to_le_bytes());
    put(88, &st.st_mtime.to_le_bytes());
    put(96, &st.st_mtime_nsec.to_le_bytes());
    put(104, &st.st_ctime.to_le_bytes());
    put(112, &st.st_ctime_nsec.to_le_bytes());
    out
}

/// The host `stat` of `path`, following a final link if `follow`.
pub fn host_stat(path: &Path, follow: bool) -> Result<libc::stat, Errno> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    // SAFETY: an all-zero `stat` is a valid value of this plain C struct.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    let result = if follow {
        // SAFETY: `c_path` is NUL-terminated and `st` is a valid out-pointer.
        unsafe { libc::stat(c_path.as_ptr(), &raw mut st) }
    } else {
        // SAFETY: as above.
        unsafe { libc::lstat(c_path.as_ptr(), &raw mut st) }
    };
    if result != 0 {
        return Err(Errno::last_host());
    }
    Ok(st)
}

/// Converts a host call's `ssize_t` result.
/// `fstat` on a host descriptor.
pub(super) fn host_fd_stat(fd: RawFd) -> Result<libc::stat, Errno> {
    // SAFETY: an all-zero `stat` is a valid value of this plain C struct.
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    // SAFETY: `st` is a valid out-pointer.
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return Err(Errno::last_host());
    }
    Ok(st)
}

fn host_result(n: isize) -> Result<usize, Errno> {
    usize::try_from(n).map_err(|_| Errno::last_host())
}

/// The name of the file behind a shared anonymous mapping, as Linux's is.
const SHARED_ANONYMOUS: &[u8] = b"/dev/zero (deleted)";

/// State shared by every open file description of one memfd across processes.
#[derive(Debug)]
struct MemfdState {
    seals: Mutex<u32>,
    /// Live writable `MAP_SHARED` VMAs referencing this memfd in any process.
    writable_mappings: Arc<AtomicUsize>,
}

/// An open file description, shared by duplicated descriptors (so they
/// share the file offset, as on Linux).
#[derive(Debug)]
pub struct OpenFile {
    host: OwnedFd,
    host_path: std::path::PathBuf,
    path: Vec<u8>,
    status: Mutex<u32>,
    directory: Mutex<Directory>,
    /// What the runtime lists in this directory, if it makes it up.
    listing: Option<Listing>,
    /// A memfd's seals and writable-mapping count, shared by every description
    /// of it across processes; `None` for other files.
    memfd: Option<Arc<MemfdState>>,
    /// Its number and size, if it is a shared memory object of the host's,
    /// and no file of a file system.
    object: Option<MemoryObject>,
    /// That it is open, for the program that keeps it, if one does.
    opened: Option<Arc<Opened>>,
    /// The name it has on the host, if it has none for the guest.
    temporary: Option<Temporary>,
    /// Whether it only tells of a named pipe.
    is_named_pipe: bool,
}

/// How the host names of `O_TMPFILE`'s files start, which guests are not
/// shown.
const TEMPORARY: &str = ".budwood-unnamed-";

/// The host name of an `O_TMPFILE` file, which goes when it is closed. The
/// host can give a file another name only by one it has.
#[derive(Debug)]
struct Temporary {
    name: std::path::PathBuf,
    /// Whether `linkat` may name it: not with `O_EXCL`.
    linkable: bool,
}

impl Drop for Temporary {
    fn drop(&mut self) {
        // Its directory may be gone, and the name with it.
        let _ = std::fs::remove_file(&self.name);
    }
}

/// A shared memory object, as its [`OpenFile`] tells of it: the host can
/// neither tell one from another, nor give the size it was made with.
#[derive(Debug, Clone, Copy)]
struct MemoryObject {
    number: u64,
    size: u64,
}

/// The device number shared memory objects have for the guest: none of the
/// host's file systems.
const OBJECT_DEVICE: libc::dev_t = libc::dev_t::MAX;

impl OpenFile {
    /// Opens a resolved path. `mode` is the permission for a created file.
    pub fn open(resolved: &Resolved, flags: OpenFlags, mode: u32) -> Result<Self, Errno> {
        let c_path = std::ffi::CString::new(resolved.host.as_os_str().as_bytes())
            .map_err(|_| Errno::EINVAL)?;
        let mode = libc::c_uint::from(u16::try_from(mode & 0o7777).expect("masked"));
        let fd = crate::platform::open_host(&c_path, flags.host(), mode);
        if fd < 0 {
            return Err(match Errno::last_host() {
                // Linux opens no socket files (macOS says EOPNOTSUPP).
                Errno::EOPNOTSUPP
                    if host_stat(&resolved.host, true)
                        .is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFSOCK) =>
                {
                    Errno::ENXIO
                }
                errno => errno,
            });
        }
        // SAFETY: `fd` was just opened and is owned by nothing else.
        let host = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            host,
            host_path: resolved.host.clone(),
            path: resolved.guest.clone(),
            status: Mutex::new(flags.0 & OpenFlags::STATUS | OpenFlags::LARGEFILE),
            directory: Mutex::new(Directory::default()),
            listing: None,
            memfd: None,
            object: None,
            opened: None,
            temporary: None,
            is_named_pipe: false,
        })
    }

    /// Opens the named pipe at `resolved`, only to tell of it: a [`Fifo`]
    /// holds what goes through it. `flags` are what the program asked for.
    ///
    /// [`Fifo`]: super::pipe::Fifo
    pub(crate) fn named_pipe(resolved: &Resolved, flags: OpenFlags) -> Result<Self, Errno> {
        let host = std::ffi::CString::new(resolved.host.as_os_str().as_bytes())
            .map_err(|_| Errno::EINVAL)?;
        // The host lets nobody have a file open who may not read it, but whom
        // the pipe is for has been checked.
        let open = || Self::open(resolved, OpenFlags(OpenFlags::PATH), 0);
        let mut file = with_mode(XattrTarget::Path(&host), READ, open)?;
        file.status = Mutex::new(flags.0 & OpenFlags::STATUS | OpenFlags::LARGEFILE);
        file.is_named_pipe = true;
        Ok(file)
    }

    /// Whether [`OpenFile::named_pipe`] opened it.
    pub(crate) fn is_named_pipe(&self) -> bool {
        self.is_named_pipe
    }

    /// A new file in `directory` without a name there (`O_TMPFILE`).
    pub fn temporary(directory: &Resolved, flags: OpenFlags, mode: u32) -> Result<Self, Errno> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("{TEMPORARY}{}-{number}", std::process::id());
        let at = Resolved {
            guest: [&directory.guest, format!("/#{number} (deleted)").as_bytes()].concat(),
            host: directory.host.join(name),
            kept: None,
        };
        let making =
            OpenFlags(flags.0 & !OpenFlags::DIRECTORY).with(OpenFlags::CREAT + OpenFlags::EXCL);
        let mut file = Self::open(&at, making, mode)?;
        file.temporary = Some(Temporary {
            name: at.host,
            linkable: !flags.has(OpenFlags::EXCL),
        });
        Ok(file)
    }

    /// Whether `linkat` may give it a name.
    pub fn is_linkable(&self) -> bool {
        self.temporary.as_ref().is_none_or(|t| t.linkable)
    }

    /// A read-only file holding `contents`, for files the kernel generates
    /// (such as `/proc/self/maps`). It lives in an unlinked host temporary
    /// file, so every file operation, `mmap` included, works on it.
    pub fn from_contents(path: &[u8], contents: &[u8]) -> Result<Self, Errno> {
        let host = unlinked_temp_file()?;
        // SAFETY: fchmod has no memory-safety preconditions.
        if unsafe { libc::fchmod(host.as_raw_fd(), 0o444) } != 0 {
            return Err(Errno::last_host());
        }
        let mut file = std::fs::File::from(host);
        std::io::Write::write_all(&mut file, contents).map_err(|e| Errno::from_io(&e))?;
        std::io::Seek::rewind(&mut file).map_err(|e| Errno::from_io(&e))?;
        Ok(Self::unnamed(file.into(), path, OpenFlags::RDONLY, None))
    }

    /// A read-only directory at guest path `path` whose entries the
    /// runtime gives at each read ([`OpenFile::read_listing`]). It is an
    /// empty host directory, removed once open, so `fstat` and the rest see
    /// a directory. Its mode is as on Linux, where only the user sees its
    /// descriptors.
    pub fn listing(path: &[u8], listing: Listing) -> Result<Self, Errno> {
        let mut template = std::env::temp_dir()
            .join("budwood-XXXXXX")
            .into_os_string()
            .into_vec();
        template.push(0);
        // SAFETY: `template` is a writable, NUL-terminated buffer ending in
        // the six X's mkdtemp replaces.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(Errno::last_host());
        }
        template.pop();
        let dir = std::path::PathBuf::from(std::ffi::OsString::from_vec(template));
        let io = |e: std::io::Error| Errno::from_io(&e);
        // Opened close-on-exec, as std opens files; gone whether or not
        // that worked.
        let opened = std::fs::File::open(&dir);
        std::fs::remove_dir(&dir).map_err(io)?;
        let host = opened.map_err(io)?;
        let mode = match listing {
            Listing::Fds => 0o500,
            Listing::Threads(_) | Listing::Process(_) | Listing::Thread | Listing::Cpu(_) => 0o555,
        };
        host.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))
            .map_err(io)?;
        let mut file = Self::unnamed(host.into(), path, OpenFlags::RDONLY, None);
        file.listing = Some(listing);
        Ok(file)
    }

    /// What the runtime lists in this directory, if it makes it up.
    pub fn listed(&self) -> Option<Listing> {
        self.listing
    }

    /// A new, empty memfd named `name` (`memfd_create(2)`), with permission
    /// bits `mode` and the seals `seals`.
    pub fn memfd(name: &[u8], mode: u32, seals: u32) -> Result<Self, Errno> {
        let host = unlinked_temp_file()?;
        let mode = libc::mode_t::try_from(mode & 0o7777).expect("masked");
        // SAFETY: fchmod has no memory-safety preconditions.
        if unsafe { libc::fchmod(host.as_raw_fd(), mode) } != 0 {
            return Err(Errno::last_host());
        }
        let path = [b"/memfd:", name, b" (deleted)"].concat();
        Ok(Self::unnamed(host, &path, OpenFlags::RDWR, Some(seals)))
    }

    /// A memfd named `name` of `len` bytes, all 0, whose size cannot change,
    /// for memory the GPU uses too. On the host it is a shared memory object,
    /// and never a file on a disk: macOS deadlocks when it writes a file back
    /// just as the GPU's driver faults in pages of it, and nothing but a
    /// restart ends that.
    ///
    /// It is there to be mapped. `read(2)`, `write(2)` and `lseek(2)` at its
    /// offset fail, as the host has none for such an object.
    pub fn memory_object(name: &[u8], len: u64) -> Result<Self, Errno> {
        static MADE: AtomicU64 = AtomicU64::new(1);
        let host = unlinked_memory_object(len)?;
        let path = [b"/memfd:", name, b" (deleted)"].concat();
        let seals = seal::SHRINK + seal::GROW + seal::SEAL;
        let mut file = Self::unnamed(host, &path, OpenFlags::RDWR, Some(seals));
        file.object = Some(MemoryObject {
            number: MADE.fetch_add(1, Ordering::Relaxed),
            size: len,
        });
        Ok(file)
    }

    /// Says it is closed, once it is, to the program that `opened` it.
    pub(crate) fn keep(&mut self, opened: Arc<Opened>) {
        self.opened = Some(opened);
    }

    /// The directory that is open in the program that keeps it, if one does
    /// and has to say what is in it before the next read.
    pub(crate) fn unlisted(&self) -> Option<&Arc<Opened>> {
        let opened = self.opened.as_ref().filter(|o| o.is_directory())?;
        let loaded = self.directory.lock().expect("not poisoned").loaded;
        (!loaded).then_some(opened)
    }

    /// A file at `path` that holds `contents`, to read.
    pub(crate) fn read_out(path: &[u8], contents: &std::fs::File) -> Result<Self, Errno> {
        let host = contents.try_clone().map_err(|e| Errno::from_io(&e))?;
        Ok(Self::unnamed(host.into(), path, OpenFlags::RDONLY, None))
    }

    /// Whether it is a [`Self::memory_object`].
    pub fn is_memory_object(&self) -> bool {
        self.object.is_some()
    }

    /// The host's mapping of `object`, for the runtime to read or write the
    /// `len` bytes at `offset`; and where in it those that are in the object
    /// start, and how many they are.
    fn map_part(
        &self,
        object: MemoryObject,
        offset: u64,
        len: usize,
    ) -> Result<Option<(HostMapping, usize, usize)>, Errno> {
        let len = object.size.saturating_sub(offset).min(len as u64);
        if len == 0 {
            return Ok(None);
        }
        // All of it: only the pages that are used cost anything.
        let mapping = self.map_host(0, object.size, true)?;
        let small = |n: u64| usize::try_from(n).map_err(|_| Errno::EINVAL);
        Ok(Some((mapping, small(offset)?, small(len)?)))
    }

    fn read_object(
        &self,
        object: MemoryObject,
        buf: &mut [u8],
        offset: u64,
    ) -> Result<usize, Errno> {
        let Some((mapping, at, len)) = self.map_part(object, offset, buf.len())? else {
            return Ok(0);
        };
        // SAFETY: `at` is in the mapping.
        let from = unsafe { mapping.base().add(at) };
        // SAFETY: `len` bytes from there are in the mapping, and `buf` has
        // them too and is the host's own. The guest may write meanwhile, as
        // with any shared memory.
        unsafe { from.copy_to_nonoverlapping(NonNull::from(buf).cast(), len) };
        Ok(len)
    }

    fn write_object(&self, object: MemoryObject, data: &[u8], offset: u64) -> Result<usize, Errno> {
        let Some((mapping, at, len)) = self.map_part(object, offset, data.len())? else {
            return Ok(0);
        };
        // SAFETY: `at` is in the mapping.
        let to = unsafe { mapping.base().add(at) };
        // SAFETY: as for reading.
        unsafe { to.copy_from_nonoverlapping(NonNull::from(data).cast(), len) };
        Ok(len)
    }

    /// `len` bytes of zeros to map shared, as a shared anonymous mapping
    /// is: Linux backs one with an unnamed file too.
    pub fn shared_anonymous(len: u64) -> Result<Self, Errno> {
        let host = unlinked_temp_file()?;
        let len = libc::off_t::try_from(len).map_err(|_| Errno::ENOMEM)?;
        // SAFETY: ftruncate has no memory-safety preconditions.
        if unsafe { libc::ftruncate(host.as_raw_fd(), len) } != 0 {
            return Err(Errno::last_host());
        }
        Ok(Self::unnamed(host, SHARED_ANONYMOUS, OpenFlags::RDWR, None))
    }

    fn unnamed(host: OwnedFd, path: &[u8], access: u32, seals: Option<u32>) -> Self {
        Self {
            host_path: format!("/dev/fd/{}", host.as_raw_fd()).into(),
            host,
            path: path.to_vec(),
            status: Mutex::new(access | OpenFlags::LARGEFILE),
            directory: Mutex::new(Directory::default()),
            listing: None,
            memfd: seals.map(|seals| {
                Arc::new(MemfdState {
                    seals: Mutex::new(seals),
                    writable_mappings: Arc::new(AtomicUsize::new(0)),
                })
            }),
            object: None,
            opened: None,
            temporary: None,
            is_named_pipe: false,
        }
    }

    /// The runtime's host file at `host`, opened read-only as the guest
    /// file `path`. It keeps its host path, so a shared mapping of it maps
    /// the file itself, which the runtime may change.
    pub fn from_host_path(path: &[u8], host: &Path) -> Result<Self, Errno> {
        let file = std::fs::File::open(host).map_err(|e| Errno::from_io(&e))?;
        Ok(Self {
            host_path: host.to_path_buf(),
            ..Self::unnamed(file.into(), path, OpenFlags::RDONLY, None)
        })
    }

    /// Wraps a duplicate of the runtime's own descriptor `fd` (a standard
    /// stream), or `None` if it is not open. Its `/proc/self/fd` link
    /// names what the descriptor is, or `fallback` if nothing does.
    pub fn from_host_stdio(fd: RawFd, fallback: &[u8]) -> Option<Self> {
        // SAFETY: F_DUPFD_CLOEXEC has no memory-safety preconditions.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return None;
        }
        // SAFETY: as F_GETFL has no preconditions.
        let host_flags = unsafe { libc::fcntl(dup, libc::F_GETFL) };
        let access = match host_flags & libc::O_ACCMODE {
            libc::O_WRONLY => OpenFlags::WRONLY,
            libc::O_RDWR => OpenFlags::RDWR,
            _ => OpenFlags::RDONLY,
        };
        Some(Self {
            // SAFETY: `dup` is a fresh descriptor owned by nothing else.
            host: unsafe { OwnedFd::from_raw_fd(dup) },
            // macOS's own magic link to the descriptor.
            host_path: format!("/dev/fd/{dup}").into(),
            path: crate::platform::fd_name(dup).unwrap_or_else(|| fallback.to_vec()),
            status: Mutex::new(access | OpenFlags::LARGEFILE),
            directory: Mutex::new(Directory::default()),
            listing: None,
            memfd: None,
            object: None,
            opened: None,
            temporary: None,
            is_named_pipe: false,
        })
    }

    /// The canonical guest path it was opened by.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// Where it was on the host when it was opened.
    pub fn host_path(&self) -> &Path {
        &self.host_path
    }

    pub(crate) fn is_path_only(&self) -> bool {
        OpenFlags(self.status_flags()).has(OpenFlags::PATH)
    }

    /// Changes the file's permission bits, as `fchmod(2)`.
    pub fn chmod(&self, mode: u32) -> Result<(), Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        if self.sealed(seal::EXEC)
            && (mode ^ crate::platform::stat_fields(&self.host_stat()?).1) & 0o111 != 0
        {
            return Err(Errno::EPERM);
        }
        let mode = libc::mode_t::try_from(mode & 0o7777).expect("masked");
        // SAFETY: fchmod has no memory-safety preconditions.
        if unsafe { libc::fchmod(self.host_fd(), mode) } != 0 {
            return Err(Errno::last_host());
        }
        Ok(())
    }

    /// Changes the file's owner to guest IDs `uid` and `gid` (`u32::MAX`
    /// for either leaves it), as `fchown(2)`, through `ids`.
    pub fn chown(&self, ids: IdMap, uid: u32, gid: u32) -> Result<(), Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        let st = self.host_stat()?;
        let target = XattrTarget::Fd(self.host_fd());
        super::owner::chown(ids, target, (st.st_uid, st.st_gid), uid, gid)
    }

    /// The host descriptor.
    pub fn host_fd(&self) -> RawFd {
        self.host.as_raw_fd()
    }

    /// The Linux status flags (`F_GETFL`).
    pub fn status_flags(&self) -> u32 {
        *self.status.lock().expect("not poisoned")
    }

    /// Changes the settable status flags (`F_SETFL`).
    pub fn set_status_flags(&self, flags: u32) -> Result<(), Errno> {
        let new = OpenFlags(flags);
        let mut host = 0;
        if new.has(OpenFlags::APPEND) {
            host |= libc::O_APPEND;
        }
        if new.has(OpenFlags::NONBLOCK) {
            host |= libc::O_NONBLOCK;
        }
        // SAFETY: F_SETFL has no memory-safety preconditions.
        if unsafe { libc::fcntl(self.host_fd(), libc::F_SETFL, host) } != 0 {
            return Err(Errno::last_host());
        }
        let mut status = self.status.lock().expect("not poisoned");
        *status = *status & !OpenFlags::SETTABLE | flags & OpenFlags::SETTABLE;
        Ok(())
    }

    fn check_access(&self, write: bool) -> Result<(), Errno> {
        let flags = OpenFlags(self.status_flags());
        let allowed = match flags.access() {
            _ if flags.has(OpenFlags::PATH) => false,
            OpenFlags::RDONLY => !write,
            OpenFlags::WRONLY => write,
            _ => true,
        };
        if allowed { Ok(()) } else { Err(Errno::EBADF) }
    }

    /// The readiness, as Linux's `poll` reports it, asking the host without
    /// waiting. Regular files are always ready.
    pub fn poll(&self) -> u32 {
        use crate::wait::events;
        if self.object.is_some() {
            return events::IN + events::OUT + events::RDNORM + events::WRNORM;
        }
        // The basic bits have the same values on both systems; the normal
        // data bits do not, so they are derived, as Linux sets them.
        let host = crate::platform::file_readiness(self.host_fd());
        let mut ready = host & (events::IN | events::PRI | events::OUT | events::ERR | events::HUP);
        if ready & events::IN != 0 {
            ready |= events::RDNORM;
        }
        if ready & events::OUT != 0 {
            ready |= events::WRNORM;
        }
        ready
    }

    /// Whether the file was opened for reading.
    pub fn is_readable(&self) -> bool {
        self.check_access(false).is_ok()
    }

    /// Whether the file was opened for writing.
    pub fn is_writable(&self) -> bool {
        self.check_access(true).is_ok()
    }

    /// Reads at the file offset.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.check_access(false)?;
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
        host_result(unsafe { libc::read(self.host_fd(), buf.as_mut_ptr().cast(), buf.len()) })
    }

    /// Reads at `offset` without moving the file offset.
    pub fn pread(&self, buf: &mut [u8], offset: u64) -> Result<usize, Errno> {
        self.check_access(false)?;
        if let Some(object) = self.object {
            return self.read_object(object, buf, offset);
        }
        let offset = i64::try_from(offset).map_err(|_| Errno::EINVAL)?;
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
        host_result(unsafe {
            libc::pread(self.host_fd(), buf.as_mut_ptr().cast(), buf.len(), offset)
        })
    }

    /// Writes at the file offset (or the end, with `O_APPEND`).
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        self.check_access(true)?;
        if self.seals().is_some() {
            let at = if OpenFlags(self.status_flags()).has(OpenFlags::APPEND) {
                self.size()?
            } else {
                // SAFETY: lseek has no memory-safety preconditions.
                let at = unsafe { libc::lseek(self.host_fd(), 0, libc::SEEK_CUR) };
                u64::try_from(at).map_err(|_| Errno::last_host())?
            };
            self.check_write_seals(at, data.len())?;
        }
        // SAFETY: `data` is valid for reads of `data.len()` bytes.
        host_result(unsafe { libc::write(self.host_fd(), data.as_ptr().cast(), data.len()) })
    }

    /// Writes at `offset` without moving the file offset; at the end of
    /// the file instead with `O_APPEND`, as Linux does (macOS honours the
    /// offset).
    pub fn pwrite(&self, data: &[u8], offset: u64) -> Result<usize, Errno> {
        let offset = if OpenFlags(self.status_flags()).has(OpenFlags::APPEND) {
            self.size()?
        } else {
            offset
        };
        self.write_exactly_at(data, offset)
    }

    /// Writes at `offset`, `O_APPEND` or not.
    fn write_exactly_at(&self, data: &[u8], offset: u64) -> Result<usize, Errno> {
        self.check_access(true)?;
        self.check_write_seals(offset, data.len())?;
        if let Some(object) = self.object {
            return self.write_object(object, data, offset);
        }
        let at = i64::try_from(offset).map_err(|_| Errno::EINVAL)?;
        host_result(crate::platform::pwrite_at(self.host_fd(), data, at))
    }

    /// Fails with `EPERM` if the seals forbid writing `len` bytes at `at`.
    fn check_write_seals(&self, at: u64, len: usize) -> Result<(), Errno> {
        if self.sealed(seal::WRITE | seal::FUTURE_WRITE) {
            return Err(Errno::EPERM);
        }
        if self.sealed(seal::GROW) && at + len as u64 > self.size()? {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Sets the file's size, as `ftruncate(2)`: `EINVAL` unless it is a
    /// regular file open for writing, `EPERM` if the seals forbid it.
    pub fn truncate(&self, len: u64) -> Result<(), Errno> {
        if !self.is_writable() || !self.is_regular() {
            return Err(Errno::EINVAL);
        }
        let size = self.size()?;
        if (len < size && self.sealed(seal::SHRINK)) || (len > size && self.sealed(seal::GROW)) {
            return Err(Errno::EPERM);
        }
        if self.object.is_some() {
            // As it is: the host sets such an object's size once.
            return Ok(());
        }
        let len = libc::off_t::try_from(len).map_err(|_| Errno::EINVAL)?;
        // SAFETY: ftruncate has no memory-safety preconditions.
        if unsafe { libc::ftruncate(self.host_fd(), len) } != 0 {
            return Err(Errno::last_host());
        }
        Ok(())
    }

    /// Flushes the file to the drive, in order: what is flushed later is
    /// never there without it. Linux's `fsync` also promises that it is there
    /// now. On macOS it may still be in the drive's cache, so a power cut can
    /// lose the last of it; [`SYNCED`] tells the runtime to empty that as it
    /// ends. Only regular files and directories can be synced (`EINVAL`), and
    /// not through an `O_PATH` description (`EBADF`).
    pub fn sync(&self) -> Result<(), Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        if !self.is_regular_or_directory() {
            return Err(Errno::EINVAL);
        }
        if self.object.is_some() {
            // Nothing to flush it to.
            return Ok(());
        }
        if crate::platform::sync_fd(self.host_fd()) != 0 {
            return Err(Errno::last_host());
        }
        SYNCED.store(true, Ordering::Relaxed);
        #[cfg(test)]
        super::testing::SYNCS.set(super::testing::SYNCS.get() + 1);
        Ok(())
    }

    /// Takes or drops a `flock(2)` lock, never waiting: `EAGAIN` while
    /// another description holds a conflicting lock. Locks belong to the
    /// description, as on Linux.
    pub fn lock(&self, lock: Lock) -> Result<(), Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        let operation = match lock {
            Lock::Shared => LOCK_SHARED,
            Lock::Exclusive => LOCK_EXCLUSIVE,
            Lock::Unlocked => libc::LOCK_UN,
        };
        // SAFETY: flock has no memory-safety preconditions.
        if unsafe { libc::flock(self.host_fd(), operation) } != 0 {
            return Err(Errno::last_host());
        }
        Ok(())
    }

    /// Writes `len` zero bytes at `offset`, as punching a hole or zeroing
    /// a range leaves them. The space stays allocated.
    pub fn zero(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let zeros = vec![0u8; usize::try_from(ZERO_CHUNK.min(len)).expect("small")];
        let mut done = 0;
        while done < len {
            let n = usize::try_from(ZERO_CHUNK.min(len - done)).expect("small");
            match self.write_exactly_at(&zeros[..n], offset + done)? {
                0 => return Err(Errno::EIO),
                written => done += written as u64,
            }
        }
        Ok(())
    }

    /// Makes this description of a file share the seals and mapping state of
    /// `other`, a description of the same file.
    pub fn share_seals(&mut self, other: &Self) {
        self.memfd.clone_from(&other.memfd);
    }

    /// A memfd's seals, or `None` for another file.
    pub fn seals(&self) -> Option<u32> {
        self.memfd
            .as_ref()
            .map(|memfd| *memfd.seals.lock().expect("not poisoned"))
    }

    /// Whether any of `seals` is set.
    pub fn sealed(&self, seals: u32) -> bool {
        self.seals().is_some_and(|set| set & seals != 0)
    }

    /// Whether any process currently holds a writable `MAP_SHARED` mapping of
    /// this memfd.
    pub fn is_writably_mapped(&self) -> bool {
        self.memfd
            .as_ref()
            .is_some_and(|memfd| memfd.writable_mappings.load(Ordering::Acquire) > 0)
    }

    /// Adds `seals` to a memfd, as `F_ADD_SEALS`. Sealing against writes
    /// fails with `EBUSY` while any process holds a writable shared mapping.
    pub fn add_seals(&self, seals: u32) -> Result<(), Errno> {
        if !self.is_writable() {
            return Err(Errno::EPERM);
        }
        if seals & !seal::ALL != 0 {
            return Err(Errno::EINVAL);
        }
        let memfd = self.memfd.as_ref().ok_or(Errno::EINVAL)?;
        let mut set = memfd.seals.lock().expect("not poisoned");
        if *set & seal::SEAL != 0 {
            return Err(Errno::EPERM);
        }
        if seals & seal::WRITE != 0 && self.is_writably_mapped() {
            return Err(Errno::EBUSY);
        }
        *set |= seals;
        Ok(())
    }

    /// Whether this description may write a shared mapping of the file: it
    /// is open for writing, and no seal forbids new writes.
    pub fn may_write_shared(&self) -> bool {
        self.is_writable() && !self.sealed(seal::WRITE | seal::FUTURE_WRITE)
    }

    /// The host descriptor's access mode (`O_RDONLY`, `O_WRONLY` or
    /// `O_RDWR`).
    fn host_access(&self) -> libc::c_int {
        // SAFETY: F_GETFL has no memory-safety preconditions.
        unsafe { libc::fcntl(self.host_fd(), libc::F_GETFL) & libc::O_ACCMODE }
    }

    /// A read-write host descriptor of this very file, if the host allows
    /// one.
    fn reopen_read_write(&self) -> Option<OwnedFd> {
        let path = std::ffi::CString::new(self.host_path.as_os_str().as_bytes()).ok()?;
        let flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        // SAFETY: `path` is NUL-terminated.
        let fd = unsafe { libc::open(path.as_ptr(), flags) };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` was just opened and is owned by nothing else.
        let reopened = unsafe { OwnedFd::from_raw_fd(fd) };
        // The path may name another file by now.
        let same = host_fd_stat(reopened.as_raw_fd())
            .ok()
            .zip(self.host_stat().ok());
        same.filter(|(a, b)| (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
            .map(|_| reopened)
    }

    fn host_stat(&self) -> Result<libc::stat, Errno> {
        let mut st = host_fd_stat(self.host_fd())?;
        if let Some(object) = self.object {
            // A regular file, as Linux has a memfd, unlike any other.
            st.st_mode = libc::S_IFREG + 0o600;
            st.st_dev = OBJECT_DEVICE;
            st.st_ino = object.number;
            st.st_size = libc::off_t::try_from(object.size).map_err(|_| Errno::EOVERFLOW)?;
        }
        Ok(st)
    }

    /// Whether this is a regular file.
    pub fn is_regular(&self) -> bool {
        self.is_type(|kind| kind == libc::S_IFREG)
    }

    /// Whether the file type (`S_IFMT` bits) passes `test`.
    fn is_type(&self, test: impl FnOnce(libc::mode_t) -> bool) -> bool {
        self.host_stat()
            .is_ok_and(|st| test(st.st_mode & libc::S_IFMT))
    }

    /// How many bytes there are from the file offset to the end of a regular
    /// file: less than none past it. `None` for any other.
    pub fn left(&self) -> Result<Option<i64>, Errno> {
        let st = self.host_stat()?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(None);
        }
        let position = self.seek(0, 1)?;
        Ok(Some(st.st_size.wrapping_sub_unsigned(position)))
    }

    /// Moves the file offset, as `lseek(2)`; on a directory, positions the
    /// `getdents64` stream.
    pub fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        let host_whence = match whence {
            0 => libc::SEEK_SET,
            1 => libc::SEEK_CUR,
            2 => libc::SEEK_END,
            3 => libc::SEEK_DATA,
            4 => libc::SEEK_HOLE,
            _ => return Err(Errno::EINVAL),
        };
        if self.is_directory() {
            if host_whence != libc::SEEK_SET {
                return Err(Errno::EINVAL);
            }
            let cookie = u64::try_from(offset).map_err(|_| Errno::EINVAL)?;
            return self.directory.lock().expect("not poisoned").seek(cookie);
        }
        // SAFETY: lseek has no memory-safety preconditions.
        let position = unsafe { libc::lseek(self.host_fd(), offset, host_whence) };
        u64::try_from(position).map_err(|_| Errno::last_host())
    }

    /// The file's metadata as a Linux `struct stat`, with owners shown
    /// through `ids`, or the guest owner it keeps.
    pub fn stat(&self, ids: IdMap) -> Result<[u8; STAT_SIZE], Errno> {
        let st = self.host_stat()?;
        let target = XattrTarget::Fd(self.host_fd());
        let owner = super::owner::guest_owner(ids, target, (st.st_uid, st.st_gid));
        Ok(stat_with_owner(&st, owner))
    }

    /// Whether this is a regular file or a directory: what `poll` always
    /// reports ready.
    pub fn is_regular_or_directory(&self) -> bool {
        self.is_type(|kind| matches!(kind, libc::S_IFREG | libc::S_IFDIR))
    }

    /// Whether this is a directory.
    pub fn is_directory(&self) -> bool {
        self.is_type(|kind| kind == libc::S_IFDIR)
    }

    /// Whether this is a FIFO (a named pipe).
    pub fn is_fifo(&self) -> bool {
        self.is_type(|kind| kind == libc::S_IFIFO)
    }

    /// The next directory entries as `linux_dirent64` records, at most
    /// `capacity` bytes: those in `shown`, if given, are all there are.
    pub fn read_directory(
        &self,
        capacity: usize,
        shown: Option<&HashSet<Vec<u8>>>,
    ) -> Result<Vec<u8>, Errno> {
        if self.is_path_only() {
            return Err(Errno::EBADF);
        }
        if !self.is_directory() {
            return Err(Errno::ENOTDIR);
        }
        self.directory
            .lock()
            .expect("not poisoned")
            .read(capacity, || {
                let mut entries = host_entries(&self.host_path)?;
                if let Some(shown) = shown {
                    let links = [&b"."[..], b".."];
                    entries.retain(|e| links.contains(&&*e.name) || shown.contains(&e.name));
                }
                Ok(entries)
            })
    }

    /// [`OpenFile::read_directory`] for a directory the runtime lists,
    /// whose entries `entries` gives when they are needed.
    pub fn read_listing(
        &self,
        capacity: usize,
        entries: impl FnOnce() -> Vec<DirEntry>,
    ) -> Result<Vec<u8>, Errno> {
        self.directory
            .lock()
            .expect("not poisoned")
            .read(capacity, || Ok(entries()))
    }
}

/// A `flock(2)` lock to take, or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    /// A shared lock, which others may hold too (`LOCK_SH`).
    Shared,
    /// A lock no one else may hold (`LOCK_EX`).
    Exclusive,
    /// No lock (`LOCK_UN`).
    Unlocked,
}

/// The host operations for [`Lock`]: never waiting, as callers wait their
/// own way.
const LOCK_SHARED: libc::c_int = libc::LOCK_SH | libc::LOCK_NB;
const LOCK_EXCLUSIVE: libc::c_int = libc::LOCK_EX | libc::LOCK_NB;

/// How much [`OpenFile::zero`] writes at a time.
const ZERO_CHUNK: u64 = 65_536;

impl SharedFile for OpenFile {
    fn punch(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.zero(offset, len.min(self.size()?.saturating_sub(offset)))
    }

    fn is_memory(&self) -> bool {
        self.memfd.is_some() || self.path == SHARED_ANONYMOUS
    }

    fn is_stored(&self) -> bool {
        self.object.is_none() && !self.is_memory() && self.is_regular()
    }

    fn map_host(&self, offset: u64, len: u64, writable: bool) -> Result<HostMapping, Errno> {
        let prot = if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        // The hypervisor refuses shared memory the host could never write,
        // so a file open read-only on the host is mapped through a second,
        // read-write descriptor of the same file. Where the host does not
        // allow that, the window holds what the file held when it was mapped
        // (a private mapping on macOS is a snapshot).
        let reopened;
        let (fd, flags) = if self.host_access() == libc::O_RDWR {
            (self.host_fd(), libc::MAP_SHARED)
        } else if writable {
            return Err(Errno::EACCES);
        } else if let Some(file) = self.reopen_read_write() {
            reopened = file;
            (reopened.as_raw_fd(), libc::MAP_SHARED)
        } else {
            (self.host_fd(), libc::MAP_PRIVATE)
        };
        let offset = libc::off_t::try_from(offset).map_err(|_| Errno::EOVERFLOW)?;
        let len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        // SAFETY: a new mapping anywhere, of a descriptor of this file; the
        // mapping outlives the descriptor.
        let base = unsafe { libc::mmap(core::ptr::null_mut(), len, prot, flags, fd, offset) };
        if base == libc::MAP_FAILED {
            return Err(Errno::last_host());
        }
        let base = NonNull::new(base.cast()).expect("mmap never returns null here");
        // SAFETY: the mapping was just made, and is handed over whole.
        let mapping = unsafe { HostMapping::from_raw(base, len) };
        Ok(if flags == libc::MAP_PRIVATE {
            mapping.as_snapshot()
        } else {
            mapping
        })
    }

    fn size(&self) -> Result<u64, Errno> {
        u64::try_from(self.host_stat()?.st_size).map_err(|_| Errno::EIO)
    }

    fn identity(&self) -> (u64, u64) {
        self.host_stat().map_or((0, 0), |st| {
            (crate::platform::stat_fields(&st).0, st.st_ino)
        })
    }

    fn name(&self) -> &[u8] {
        self.path()
    }

    fn sync(&self) -> Result<(), Errno> {
        OpenFile::sync(self)
    }

    fn track_writable_map(&self) -> Option<WriteMapGuard> {
        self.memfd
            .as_ref()
            .map(|memfd| WriteMapGuard::new(Arc::clone(&memfd.writable_mappings)))
    }
}

impl FileContents for OpenFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(object) = self.object {
            let read = self.read_object(object, buf, offset);
            return read.map_err(|_| std::io::Error::from_raw_os_error(libc::EIO));
        }
        let offset =
            i64::try_from(offset).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        // SAFETY: `buf` is valid for writes of `buf.len()` bytes. Mappings
        // read even if the descriptor was later closed, so this bypasses the
        // access-mode check (mmap checked readability).
        let n = unsafe { libc::pread(self.host_fd(), buf.as_mut_ptr().cast(), buf.len(), offset) };
        usize::try_from(n).map_err(|_| std::io::Error::last_os_error())
    }

    fn name(&self) -> &[u8] {
        self.path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use crate::layout::HOST_PAGE_SIZE;

    fn resolved(dir: &TempDir, name: &str) -> Resolved {
        Resolved {
            guest: format!("/{name}").into_bytes(),
            host: dir.path().join(name),
            kept: None,
        }
    }

    /// Whether the host has the memory at `base` in a file of a file system,
    /// as `proc_pidinfo` tells.
    #[cfg(target_os = "macos")]
    fn is_in_a_file(base: NonNull<u8>) -> bool {
        const PROC_PIDREGIONPATHINFO: libc::c_int = 8;
        /// `proc_regioninfo`'s size, and in the `vinfo_stat` after it the
        /// inode's place.
        const INODE: usize = 96 + 8;
        let mut info = [0u8; 4096];
        let pid = libc::c_int::try_from(std::process::id()).unwrap();
        // SAFETY: `info` is a valid out-buffer of its size, more than
        // `proc_regionwithpathinfo` takes.
        let len = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDREGIONPATHINFO,
                base.as_ptr() as u64,
                info.as_mut_ptr().cast(),
                1272,
            )
        };
        assert_eq!(len, 1272, "{}", std::io::Error::last_os_error());
        info[INODE..INODE + 8] != [0; 8]
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn memory_objects_are_in_no_file() {
        // The kernel may write a file back at any time, and deadlock with
        // the GPU's driver.
        let map = |file: OpenFile| file.map_host(0, HOST_PAGE_SIZE, true).unwrap();
        let object = map(OpenFile::memory_object(b"x", HOST_PAGE_SIZE).unwrap());
        let file = map(OpenFile::shared_anonymous(HOST_PAGE_SIZE).unwrap());
        for mapping in [&object, &file] {
            // SAFETY: the mapping has a byte, and nobody else uses it.
            unsafe { mapping.base().write_volatile(1) };
        }
        assert!(is_in_a_file(file.base()), "how a file looks");
        assert!(!is_in_a_file(object.base()));
    }

    #[test]
    fn memory_objects_are_files_to_the_guest() {
        let size = 2 * HOST_PAGE_SIZE + 5;
        let make = || OpenFile::memory_object(b"name", size).unwrap();
        let (file, other) = (make(), make());
        assert!(file.is_memory_object() && file.is_memory() && file.is_regular());
        assert!(
            !OpenFile::memfd(b"name", 0o600, 0)
                .unwrap()
                .is_memory_object()
        );
        assert_eq!(file.path(), b"/memfd:name (deleted)");
        assert_eq!(SharedFile::size(&file), Ok(size));
        assert_eq!(file.identity(), file.identity());
        assert_ne!(file.identity(), other.identity());
        // Read and written across pages, and no further than its end.
        let at = HOST_PAGE_SIZE - 2;
        assert_eq!(file.pwrite(b"across", at), Ok(6));
        let mut read = [9; 8];
        assert_eq!(file.pread(&mut read, at - 1), Ok(8));
        assert_eq!(&read, b"\0across\0");
        assert_eq!(file.read_at(at, &mut read).unwrap(), 8);
        assert_eq!(&read, b"across\0\0");
        assert_eq!(file.pread(&mut read, size - 3), Ok(3));
        assert_eq!(file.pread(&mut read, size), Ok(0));
        assert_eq!(file.pread(&mut read, u64::MAX), Ok(0));
        assert_eq!(file.pwrite(b"four", size - 3), Err(Errno::EPERM), "grow");
        // Every mapping of it is the same memory.
        let mapping = file.map_host(0, HOST_PAGE_SIZE, false).unwrap();
        file.pwrite(b"z", 3).unwrap();
        // SAFETY: the byte is in the mapping.
        let byte = unsafe { mapping.base().add(3) };
        // SAFETY: as above, and nobody writes it now.
        assert_eq!(unsafe { byte.read_volatile() }, b'z');
        // Its size stays, and there is nothing to flush it to.
        assert_eq!(file.truncate(size), Ok(()));
        assert_eq!(file.truncate(size + 1), Err(Errno::EPERM));
        assert_eq!(file.truncate(0), Err(Errno::EPERM));
        assert_eq!(file.sync(), Ok(()));
        use crate::wait::events;
        let ready = events::IN | events::OUT | events::RDNORM | events::WRNORM;
        assert_eq!(file.poll(), ready);
    }

    #[test]
    fn devices_are_ready_and_terminals_when_they_are() {
        use crate::wait::events;
        let write = events::OUT | events::WRNORM;
        let read = events::IN | events::RDNORM;
        let open = |path: &str| {
            let file = std::fs::File::options().read(true).write(true).open(path);
            let file = file.unwrap();
            OpenFile::from_host_stdio(file.as_raw_fd(), b"/dev/fd").unwrap()
        };
        for path in ["/dev/null", "/dev/zero", "/dev/urandom"] {
            assert_eq!(open(path).poll(), read | write, "{path}");
        }
        let (mut ours, mut theirs) = (-1, -1);
        let none = std::ptr::null_mut();
        // SAFETY: the two descriptors are written, and the rest may be null.
        let made = unsafe {
            libc::openpty(
                &raw mut ours,
                &raw mut theirs,
                none,
                none.cast(),
                none.cast(),
            )
        };
        assert_eq!(made, 0);
        // SAFETY: just opened, and owned by nothing else.
        let [ours, theirs] = [ours, theirs].map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let terminal = OpenFile::from_host_stdio(theirs.as_raw_fd(), b"/dev/tty").unwrap();
        assert_eq!(terminal.poll(), write);
        std::io::Write::write_all(&mut std::fs::File::from(ours), b"typed\n").unwrap();
        assert_eq!(terminal.poll() & read, read);
    }

    #[test]
    fn statx_has_stats_fields_in_its_own_places() {
        // Each byte its own offset, but for the devices.
        let mut stat: [u8; STAT_SIZE] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        stat[..8].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        stat[32..40].copy_from_slice(&0x0000_0000_0010_3a07u64.to_le_bytes());
        let statx = statx_of(&stat);
        let word = |at: usize| u32::from_le_bytes(statx[at..at + 4].try_into().unwrap());
        assert_eq!(word(0), 0x7ff);
        let mut expected = [0; STATX_SIZE];
        for (to, from) in [
            (4..8, 56),
            (16..20, 20),
            (20..28, 24),
            (28..30, 16),
            (32..40, 8),
            (40..48, 48),
            (48..56, 64),
            (64..76, 72),
            (96..108, 104),
            (112..124, 88),
        ] {
            for (i, at) in to.enumerate() {
                expected[at] = from + u8::try_from(i).unwrap();
            }
        }
        assert_eq!(statx[4..128], expected[4..128]);
        // The special file's device, then the file's: major, minor.
        assert_eq!([word(128), word(132)], [0x3a, 0x107]);
        assert_eq!(
            [word(136), word(140)],
            [0x1234_5cde, 0x6789_abf0 & 0xffff_ff00 | 0xf0]
        );
        assert_eq!(statx[144..], [0; 112]);
    }

    #[test]
    fn flags_are_added_once() {
        let excl = OpenFlags(OpenFlags::WRONLY).with(OpenFlags::EXCL);
        assert_eq!(excl.0, OpenFlags::WRONLY | OpenFlags::EXCL);
        assert_eq!(excl.with(OpenFlags::EXCL), excl);
    }

    #[test]
    fn generated_files_read_like_files() {
        let file = OpenFile::from_contents(b"/proc/self/cmdline", b"a\0b\0").unwrap();
        assert_eq!(file.path(), b"/proc/self/cmdline");
        let mut buf = [0u8; 16];
        assert_eq!(file.read(&mut buf), Ok(4));
        assert_eq!(&buf[..4], b"a\0b\0");
        assert_eq!(file.read(&mut buf), Ok(0), "then end of file");
        assert_eq!(file.pread(&mut buf[..1], 2), Ok(1));
        assert_eq!(buf[0], b'b');
        assert_eq!(file.write(b"x"), Err(Errno::EBADF), "read-only");
        assert_eq!(
            FileContents::read_at(&file, 0, &mut buf).unwrap(),
            4,
            "mappable"
        );
        assert_eq!(file.seek(0, 0), Ok(0));
        let stat = file.stat(IdMap::Identity).unwrap();
        assert_eq!(u64::from_le_bytes(stat[48..56].try_into().unwrap()), 4);
        let mode = u32::from_le_bytes(stat[16..20].try_into().unwrap());
        assert_eq!(mode, 0o100_444, "a read-only regular file");
        // SAFETY: F_GETFD has no preconditions.
        let fd_flags = unsafe { libc::fcntl(file.host_fd(), libc::F_GETFD) };
        assert_eq!(fd_flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        // The host file has no name; it is reachable only through the
        // descriptor.
        assert!(file.host_path().starts_with("/dev/fd"));
        assert_eq!(host_stat(file.host_path(), true).unwrap().st_nlink, 0);
    }

    #[test]
    fn a_runtime_file_keeps_its_host_path() {
        let dir = TempDir::new();
        let host = dir.path().join("area");
        std::fs::write(&host, b"live").unwrap();
        let file = OpenFile::from_host_path(b"/dev/__properties__", &host).unwrap();
        // So a shared mapping can reopen the file itself read-write.
        assert_eq!(file.host_path(), host);
        assert_eq!(file.host_access(), libc::O_RDONLY);
        assert!(file.reopen_read_write().is_some());
        assert_eq!(
            OpenFile::from_host_path(b"/x", &dir.path().join("gone")).err(),
            Some(Errno::ENOENT)
        );
    }

    /// The first `len` bytes of a host mapping.
    fn mapped(mapping: &HostMapping, len: usize) -> Vec<u8> {
        // SAFETY: the mapping is live and longer than `len`.
        unsafe { std::slice::from_raw_parts(mapping.base().as_ptr(), len) }.to_vec()
    }

    #[test]
    fn shared_mappings_see_the_file() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("f"), b"before").unwrap();
        let rw = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDWR), 0).unwrap();
        let ro = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        let page = usize::try_from(HOST_PAGE_SIZE).unwrap();
        let shared = rw.map_host(0, page as u64, true).unwrap();
        let read_only = ro.map_host(0, page as u64, false).unwrap();
        assert_eq!(shared.len(), page);
        assert_eq!(mapped(&read_only, 6), b"before");
        // Written through the shared mapping, and then by a write, the file
        // changes for both.
        // SAFETY: the mapping is live, writable and a page long.
        unsafe { shared.base().as_ptr().copy_from(b"middle".as_ptr(), 6) };
        assert_eq!(mapped(&read_only, 6), b"middle");
        assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), b"middle");
        assert_eq!(rw.pwrite(b"after!", 0), Ok(6));
        assert_eq!(mapped(&read_only, 6), b"after!");
        assert_eq!(mapped(&shared, 6), b"after!");
        // A file read-only on the host cannot be mapped for writing.
        assert_eq!(
            ro.map_host(0, page as u64, true).unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(rw.identity(), ro.identity(), "the same file");
        assert_eq!(rw.size(), Ok(6));
    }

    #[test]
    fn files_the_host_cannot_write_map_as_they_were() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new();
        let path = dir.path().join("f");
        std::fs::write(&path, b"kept").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let ro = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        assert!(ro.reopen_read_write().is_none());
        let mapping = ro.map_host(0, HOST_PAGE_SIZE, false).unwrap();
        assert_eq!(mapped(&mapping, 4), b"kept");
        // Nor is another file at its path taken for it.
        std::fs::write(dir.path().join("g"), b"other").unwrap();
        std::fs::rename(dir.path().join("g"), &path).unwrap();
        assert!(ro.reopen_read_write().is_none());
    }

    #[test]
    fn flags_translate_to_host() {
        let host =
            OpenFlags(OpenFlags::WRONLY | OpenFlags::CREAT | OpenFlags::TRUNC | OpenFlags::CLOEXEC)
                .host();
        assert_eq!(host & libc::O_ACCMODE, libc::O_WRONLY);
        assert_ne!(host & libc::O_CREAT, 0);
        assert_ne!(host & libc::O_TRUNC, 0);
        assert_ne!(host & libc::O_NOFOLLOW, 0, "the host never follows links");
        assert_ne!(host & libc::O_CLOEXEC, 0, "host descriptors never leak");
        let dir = OpenFlags(OpenFlags::DIRECTORY).host();
        assert_ne!(dir & libc::O_DIRECTORY, 0);
        let path = OpenFlags(OpenFlags::PATH | OpenFlags::RDWR).host();
        assert_eq!(path & libc::O_ACCMODE, libc::O_RDONLY);
    }

    #[test]
    fn read_write_seek_and_status() {
        let dir = TempDir::new();
        let rw = OpenFlags(OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::EXCL);
        let file = OpenFile::open(&resolved(&dir, "f"), rw, 0o600).unwrap();
        assert_eq!(file.write(b"hello world").unwrap(), 11);
        assert_eq!(file.seek(0, 0).unwrap(), 0);
        let mut buf = [0u8; 5];
        assert_eq!(file.read(&mut buf).unwrap(), 5);
        assert_eq!(&buf, b"hello");
        assert_eq!(file.pread(&mut buf, 6).unwrap(), 5);
        assert_eq!(&buf, b"world");
        assert_eq!(
            file.seek(0, 1).unwrap(),
            5,
            "pread does not move the offset"
        );
        assert_eq!(file.seek(-1, 2).unwrap(), 10);
        assert_eq!(file.seek(0, 9), Err(Errno::EINVAL));
        assert_eq!(file.status_flags(), OpenFlags::RDWR | OpenFlags::LARGEFILE);
        file.set_status_flags(OpenFlags::APPEND | OpenFlags::CREAT)
            .unwrap();
        assert_eq!(
            file.status_flags(),
            OpenFlags::RDWR | OpenFlags::LARGEFILE | OpenFlags::APPEND
        );
        assert_eq!(file.path(), b"/f");
        assert_eq!(
            OpenFile::open(&resolved(&dir, "f"), rw, 0o600).unwrap_err(),
            Errno::EEXIST
        );

        let ro = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        assert_eq!(ro.write(b"x"), Err(Errno::EBADF));
        let wo = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::WRONLY), 0).unwrap();
        assert_eq!(wo.read(&mut buf), Err(Errno::EBADF));
        assert!(!wo.is_readable());
        let path = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::PATH), 0).unwrap();
        assert_eq!(path.read(&mut buf), Err(Errno::EBADF));
        assert_eq!(path.seek(0, 0), Err(Errno::EBADF));
    }

    #[test]
    fn stat_layout() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("f"), b"12345").unwrap();
        let file = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        let st = file.stat(IdMap::Identity).unwrap();
        let u32_at = |o: usize| u32::from_le_bytes(st[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(st[o..o + 8].try_into().unwrap());
        let meta = std::fs::metadata(dir.path().join("f")).unwrap();
        assert_eq!(u64_at(8), meta.ino());
        assert_eq!(
            u32_at(16),
            0o100_000 | 0o644 & meta.mode(),
            "S_IFREG and permissions"
        );
        assert_eq!(u32_at(20), 1, "st_nlink");
        assert_eq!(u64_at(48), 5, "st_size");
        assert_eq!(u64_at(88), meta.mtime().cast_unsigned(), "st_mtime");
        assert_eq!(u64_at(120), 0, "unused tail");
    }

    #[test]
    fn directory_entries() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("file"), b"").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let root = Resolved {
            guest: b"/".to_vec(),
            host: dir.path().to_path_buf(),
            kept: None,
        };
        let d = OpenFile::open(&root, OpenFlags(OpenFlags::DIRECTORY), 0).unwrap();
        assert!(d.is_directory());

        let parse = |records: &[u8]| {
            let mut names = Vec::new();
            let mut at = 0;
            while at < records.len() {
                let reclen = usize::from(u16::from_le_bytes([records[at + 16], records[at + 17]]));
                assert_eq!(reclen % 8, 0);
                let name = &records[at + 19..at + reclen];
                let name = &name[..name.iter().position(|&b| b == 0).unwrap()];
                names.push((String::from_utf8(name.to_vec()).unwrap(), records[at + 18]));
                at += reclen;
            }
            names
        };
        // One record at a time, then a too-small buffer.
        let first = d.read_directory(24, None).unwrap();
        assert_eq!(parse(&first), [(".".to_string(), libc::DT_DIR)]);
        assert_eq!(d.read_directory(8, None), Err(Errno::EINVAL));
        let mut rest = parse(&d.read_directory(4096, None).unwrap());
        rest.sort();
        assert_eq!(
            rest,
            [
                ("..".into(), libc::DT_DIR),
                ("file".into(), libc::DT_REG),
                ("sub".into(), libc::DT_DIR)
            ]
        );
        assert!(
            d.read_directory(4096, None).unwrap().is_empty(),
            "end of directory"
        );
        assert_eq!(d.seek(0, 0), Ok(0));
        assert_eq!(
            parse(&d.read_directory(4096, None).unwrap()).len(),
            4,
            "rewound"
        );
        assert_eq!(d.seek(0, 1), Err(Errno::EINVAL));

        let file =
            OpenFile::open(&resolved(&dir, "file"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        assert_eq!(file.read_directory(4096, None), Err(Errno::ENOTDIR));
        assert_eq!(dirent_size(1), 24);
        assert_eq!(dirent_size(4), 24);
        assert_eq!(dirent_size(5), 32);
    }

    #[test]
    fn mapped_reads_ignore_offset_and_mode() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("f"), b"abcdef").unwrap();
        let file = OpenFile::open(&resolved(&dir, "f"), OpenFlags(OpenFlags::RDONLY), 0).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(file.read_at(2, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"cdef");
        assert_eq!(file.read_at(6, &mut buf).unwrap(), 0);
        assert_eq!(file.seek(0, 1).unwrap(), 0);
    }

    #[test]
    fn stdio_wrapping() {
        let stdin = OpenFile::from_host_stdio(0, b"/dev/stdin");
        if let Some(stdin) = stdin {
            assert_ne!(
                stdin.host_fd(),
                0,
                "a duplicate, so closing it keeps the runtime's"
            );
        }
        assert!(OpenFile::from_host_stdio(-1, b"x").is_none());
    }

    #[test]
    fn stdio_is_named_by_what_it_is() {
        use std::os::fd::AsRawFd;
        let name = |fd: RawFd| {
            OpenFile::from_host_stdio(fd, b"/dev/stdin")
                .unwrap()
                .path()
                .to_vec()
        };
        let ino = |fd: RawFd| {
            // SAFETY: an all-zero `stat` is valid for fstat to fill.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is a valid, writable `stat`.
            assert_eq!(unsafe { libc::fstat(fd, &raw mut st) }, 0);
            st.st_ino
        };
        // As init gives Zygote its streams.
        let null = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(name(null.as_raw_fd()), b"/dev/null");
        // A file outside the root keeps its host path.
        let dir = TempDir::new();
        let path = dir.path().join("input");
        std::fs::write(&path, b"x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let real = match path.strip_prefix("/.nofollow") {
            Ok(real) => Path::new("/").join(real),
            Err(_) => path,
        };
        assert_eq!(name(file.as_raw_fd()), real.as_os_str().as_bytes());
        // Pipes and sockets by their inode, as Linux names them.
        let (reader, _writer) = std::io::pipe().unwrap();
        let fd = reader.as_raw_fd();
        assert_eq!(name(fd), format!("pipe:[{}]", ino(fd)).into_bytes());
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd = socket.as_raw_fd();
        assert_eq!(name(fd), format!("socket:[{}]", ino(fd)).into_bytes());
    }
}
