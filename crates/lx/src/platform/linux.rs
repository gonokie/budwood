//! Linux host implementations for [`crate::platform`] (used in CI).

use std::ffi::CStr;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::path::PathBuf;

use crate::errno::Errno;
use crate::fs::TCP_INFO_SIZE;
use crate::platform::{
    HostAddress, done, host_connect, host_name, host_send, internet_kind, opened,
    set_socket_option, socket_bytes,
};

/// Host clock backing Linux `CLOCK_MONOTONIC`.
pub(crate) const CLOCK_MONOTONIC: libc::clockid_t = libc::CLOCK_MONOTONIC;
/// Host clock backing Linux `CLOCK_BOOTTIME`.
pub(crate) const CLOCK_BOOTTIME: libc::clockid_t = libc::CLOCK_BOOTTIME;

pub(crate) const MNT_RDONLY: u64 = libc::ST_RDONLY;
pub(crate) const MNT_NOSUID: u64 = libc::ST_NOSUID;
pub(crate) const MNT_NODEV: u64 = libc::ST_NODEV;
pub(crate) const MNT_NOEXEC: u64 = libc::ST_NOEXEC;

/// What `/proc/self/fd` shows for host descriptor `fd`: the host's own
/// name for it, which is already Linux's.
pub(crate) fn fd_name(fd: RawFd) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStringExt;
    let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    Some(link.into_os_string().into_vec())
}

/// Just `path`: only macOS has a path no link is followed on.
pub fn no_links(path: PathBuf) -> PathBuf {
    path
}

/// The host's errno for an attribute a file does not have.
pub(crate) const NO_ATTRIBUTE: libc::c_int = libc::ENODATA;

// The attribute reads below take `out`, null to ask for a size, or room
// for `len` bytes; their callers promise it.

/// `lgetxattr`.
pub(crate) unsafe fn path_getxattr(path: &CStr, name: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: `out` is as promised; the strings are NUL-terminated.
    unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), out.cast(), len) }
}

/// `fgetxattr`.
pub(crate) unsafe fn fd_getxattr(fd: RawFd, name: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::fgetxattr(fd, name.as_ptr(), out.cast(), len) }
}

/// `llistxattr`.
pub(crate) unsafe fn path_listxattr(path: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::llistxattr(path.as_ptr(), out.cast(), len) }
}

/// `flistxattr`.
pub(crate) unsafe fn fd_listxattr(fd: RawFd, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::flistxattr(fd, out.cast(), len) }
}

/// `lsetxattr`.
pub(crate) fn path_setxattr(path: &CStr, name: &CStr, value: &[u8]) -> libc::c_int {
    // SAFETY: `value` holds its length; the strings are NUL-terminated.
    unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    }
}

/// `fsetxattr`.
pub(crate) fn fd_setxattr(fd: RawFd, name: &CStr, value: &[u8]) -> libc::c_int {
    // SAFETY: as for `path_setxattr`.
    unsafe { libc::fsetxattr(fd, name.as_ptr(), value.as_ptr().cast(), value.len(), 0) }
}

/// `lremovexattr`.
pub(crate) fn path_removexattr(path: &CStr, name: &CStr) -> libc::c_int {
    // SAFETY: the strings are NUL-terminated.
    unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) }
}

/// `fremovexattr`.
pub(crate) fn fd_removexattr(fd: RawFd, name: &CStr) -> libc::c_int {
    // SAFETY: `name` is NUL-terminated.
    unsafe { libc::fremovexattr(fd, name.as_ptr()) }
}

/// Drops the host pages at `ptr..ptr + len`; they read back as zero.
pub(crate) fn discard_host_pages(ptr: *mut u8, len: usize) {
    // SAFETY: the caller passes a page-aligned range inside a live private
    // anonymous mapping whose contents it no longer needs.
    unsafe { libc::madvise(ptr.cast(), len, libc::MADV_DONTNEED) };
}

/// Nothing to do on Linux: discarded pages come back on first touch.
pub(crate) fn reuse_host_pages(_ptr: *mut u8, _len: usize) {}

/// Changes `path`'s mode (guest links were already resolved).
pub(crate) fn chmod_nofollow(path: &CStr, mode: u32) -> libc::c_int {
    // Linux rejects `AT_SYMLINK_NOFOLLOW` in `fchmodat`.
    // SAFETY: `path` is NUL-terminated.
    unsafe { libc::chmod(path.as_ptr(), mode) }
}

/// Renames `from` to `to` with optional `RENAME_NOREPLACE` or `RENAME_EXCHANGE`,
/// if the host lets its user.
pub(crate) fn rename(from: &CStr, to: &CStr, noreplace: bool, exchange: bool) -> Result<(), Errno> {
    let flags = if noreplace {
        libc::RENAME_NOREPLACE
    } else if exchange {
        libc::RENAME_EXCHANGE
    } else {
        0
    };
    // SAFETY: both paths are NUL-terminated.
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            flags,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(Errno::last_host())
    }
}

/// Opens a host path with `flags` and `mode`.
///
/// On Linux, `/dev/fd/N` is a symlink chain (`/dev/fd` -> `/proc/self/fd`),
/// so reopening the runtime's own unnamed descriptors clears `O_NOFOLLOW`.
pub(crate) fn open_host(path: &CStr, flags: libc::c_int, mode: libc::c_uint) -> libc::c_int {
    let flags = if path.to_bytes().starts_with(b"/dev/fd/") {
        flags & !libc::O_NOFOLLOW
    } else {
        flags
    };
    // SAFETY: `path` is NUL-terminated.
    unsafe { libc::open(path.as_ptr(), flags, mode) }
}

/// Writes `data` at `offset` on `fd`, ignoring `O_APPEND`.
///
/// Linux `pwrite(2)` appends when `O_APPEND` is set on the file description,
/// so clear `O_APPEND` for the call and restore it afterwards.
pub(crate) fn pwrite_at(fd: RawFd, data: &[u8], offset: i64) -> libc::ssize_t {
    // SAFETY: `fd` is an open host descriptor; `F_GETFL` has no preconditions.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let append = flags & libc::O_APPEND != 0;
    if append {
        // SAFETY: `F_SETFL` has no memory-safety preconditions.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_APPEND) };
    }
    // SAFETY: `data` is valid for reads of `data.len()` bytes.
    let written = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), offset) };
    if append {
        // SAFETY: `F_SETFL` has no memory-safety preconditions.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags) };
    }
    written
}

/// How many of the host's CPUs are slower ones: none that is known of.
pub(crate) fn slow_cpus() -> usize {
    0
}

/// How much memory the host can spare: only asked of macOS, which programs
/// run on.
pub(crate) fn available_memory() -> Option<u64> {
    None
}

/// Flushes a host file descriptor with `fsync`.
pub(crate) fn sync_fd(fd: RawFd) -> libc::c_int {
    // SAFETY: `fsync` has no memory-safety preconditions.
    unsafe { libc::fsync(fd) }
}

/// Returns `(f_flags, f_bsize)` from a Linux `statfs`.
///
/// Rust's `libc::statfs` on x86_64 Linux keeps `f_flags` inside private
/// padding, so the Linux CI shim reports 0 here while `translate_statfs_flags`
/// unit tests exercise each mount flag bit directly.
pub(crate) fn statfs_raw(host: &libc::statfs) -> (u64, u64) {
    (0, u64::try_from(host.f_bsize).unwrap_or(0))
}

/// Extracts `(dev, mode, nlink, rdev, blksize)` normalized for Linux arm64 `struct stat`.
pub(crate) fn stat_fields(st: &libc::stat) -> (u64, u32, u32, u64, i32) {
    (
        st.st_dev,
        st.st_mode,
        u32::try_from(st.st_nlink).unwrap_or(u32::MAX),
        st.st_rdev,
        i32::try_from(st.st_blksize).unwrap_or(i32::MAX),
    )
}

/// Nanoseconds in a tick of the counter programs read, as a fraction: on
/// Linux nothing runs them, so any will do.
pub(crate) fn counter_ratio() -> Option<(u16, u16)> {
    Some((1, 1))
}

/// `SO_LINGER`, whose time is in seconds.
pub(crate) const SO_LINGER_SECONDS: libc::c_int = libc::SO_LINGER;
/// How long a connection is idle before its first keep-alive probe.
pub(crate) const TCP_KEEPIDLE: libc::c_int = libc::TCP_KEEPIDLE;

/// A new TCP (`stream`) or UDP socket over IPv6 or IPv4, which never
/// blocks and is closed in programs budwood starts.
pub(crate) fn internet_socket(ipv6: bool, stream: bool) -> Result<OwnedFd, Errno> {
    let (family, kind) = internet_kind(ipv6, stream);
    let kind = kind + libc::SOCK_NONBLOCK + libc::SOCK_CLOEXEC;
    // SAFETY: `socket` has no memory-safety preconditions.
    let fd = unsafe { libc::socket(family, kind, 0) };
    // SAFETY: just opened, and owned by nothing else.
    unsafe { opened(fd) }
}

/// Connects socket `fd`, or says how that goes.
pub(crate) fn connect(fd: RawFd, to: &HostAddress, _connecting: bool) -> Result<(), Errno> {
    host_connect(fd, to)
}

/// Sends `data`, to an address if given, without raising `SIGPIPE`.
pub(crate) fn send(
    fd: RawFd,
    data: &[u8],
    to: Option<&HostAddress>,
    _stream: bool,
) -> Result<usize, Errno> {
    host_send(fd, data, to, libc::MSG_NOSIGNAL)
}

/// The address socket `fd` has, or if `peer` is connected to.
pub(crate) fn socket_name(fd: RawFd, peer: bool) -> Result<Option<SocketAddr>, Errno> {
    host_name(fd, peer)
}

/// `SO_REUSEADDR`.
pub(crate) fn reuse_address(fd: RawFd, _stream: bool, on: bool) -> Result<(), Errno> {
    set_socket_option(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, i32::from(on))
}

/// Whether UDP socket `fd` never has its datagrams sent in pieces.
pub(crate) fn send_whole(fd: RawFd, ipv6: bool, on: bool) -> Result<(), Errno> {
    let (level, name) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    };
    let value = if on {
        libc::IP_PMTUDISC_DO
    } else {
        libc::IP_PMTUDISC_WANT
    };
    set_socket_option(fd, level, name, value)
}

/// How TCP socket `fd` fares.
pub(crate) fn tcp_info(fd: RawFd) -> Result<[u8; TCP_INFO_SIZE], Errno> {
    let mut info = [0; TCP_INFO_SIZE];
    socket_bytes(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut info)?;
    Ok(info)
}

/// How many bytes socket `fd` has to read (`FIONREAD`).
pub(crate) fn unread(fd: RawFd) -> Result<u32, Errno> {
    let mut bytes: libc::c_int = 0;
    // SAFETY: `FIONREAD` writes one int, to `bytes`.
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut bytes) } == 0 {
        Ok(bytes.unsigned_abs())
    } else {
        Err(Errno::last_host())
    }
}

/// What `poll` says of file `fd`.
pub(crate) fn file_readiness(fd: RawFd) -> u32 {
    let mut entry = libc::pollfd {
        fd,
        events: libc::POLLIN + libc::POLLPRI + libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`; it does not wait.
    unsafe { libc::poll(&raw mut entry, 1, 0) };
    entry.revents.cast_unsigned().into()
}

/// What `poll` says of socket `fd`.
pub(crate) fn socket_readiness(fd: RawFd) -> u32 {
    let mut entry = libc::pollfd {
        fd,
        events: libc::POLLIN
            + libc::POLLOUT
            + libc::POLLRDNORM
            + libc::POLLWRNORM
            + libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`; it does not wait.
    unsafe { libc::poll(&raw mut entry, 1, 0) };
    entry.revents.cast_unsigned().into()
}

/// Hears of changes to many sockets, for one thread: an epoll instance.
#[derive(Debug)]
pub(crate) struct SocketWatcher(OwnedFd);

impl SocketWatcher {
    /// One that watches nothing yet.
    pub(crate) fn new() -> Result<Self, Errno> {
        // SAFETY: `epoll_create1` has no memory-safety preconditions.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        // SAFETY: just opened, and owned by nothing else.
        unsafe { opened(fd) }.map(Self)
    }

    /// Reports `fd`'s changes as `id`'s, until it is closed.
    pub(crate) fn add(&self, fd: RawFd, id: u64) -> Result<(), Errno> {
        let wanted = libc::EPOLLIN + libc::EPOLLOUT + libc::EPOLLRDHUP;
        let mut event = libc::epoll_event {
            events: wanted.cast_unsigned() + libc::EPOLLET.cast_unsigned(),
            u64: id,
        };
        // SAFETY: `event` is a valid event.
        done(unsafe {
            libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &raw mut event)
        })
    }

    /// Waits for changes, and gives each with its socket's `id`.
    pub(crate) fn wait(&self) -> Vec<(u64, u32)> {
        let mut changed = [libc::epoll_event { events: 0, u64: 0 }; 64];
        // SAFETY: `changed` has room for the events asked for.
        let count = unsafe { libc::epoll_wait(self.0.as_raw_fd(), changed.as_mut_ptr(), 64, -1) };
        changed[..usize::try_from(count).unwrap_or(0)]
            .iter()
            .map(|event| (event.u64, event.events))
            .collect()
    }
}
