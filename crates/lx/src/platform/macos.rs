//! macOS host implementations for [`crate::platform`].

use std::ffi::{CStr, OsStr};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::errno::Errno;
use crate::fs::TCP_INFO_SIZE;
use crate::platform::{
    HostAddress, done, host_connect, host_name, host_send, internet_kind, opened,
    set_socket_option, socket_bytes, socket_option,
};
use crate::wait::events;

/// Host clock backing Linux `CLOCK_MONOTONIC` (stops during suspend).
pub(crate) const CLOCK_MONOTONIC: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
/// Host clock backing Linux `CLOCK_BOOTTIME` (counts during suspend).
pub(crate) const CLOCK_BOOTTIME: libc::clockid_t = libc::CLOCK_MONOTONIC;

pub(crate) const MNT_RDONLY: u64 = libc::MNT_RDONLY.cast_unsigned() as u64;
pub(crate) const MNT_NOSUID: u64 = libc::MNT_NOSUID.cast_unsigned() as u64;
pub(crate) const MNT_NODEV: u64 = libc::MNT_NODEV.cast_unsigned() as u64;
pub(crate) const MNT_NOEXEC: u64 = libc::MNT_NOEXEC.cast_unsigned() as u64;

/// What Linux's `/proc/self/fd` would show for host descriptor `fd`: a
/// pipe or socket by its inode, anything else by the path it was opened
/// at (`F_GETPATH`: `/dev/null`, a terminal, a file), if it has one.
pub(crate) fn fd_name(fd: RawFd) -> Option<Vec<u8>> {
    // SAFETY: an all-zero `stat` is a valid value for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is a valid, writable `stat`.
    if unsafe { libc::fstat(fd, &raw mut st) } != 0 {
        return None;
    }
    match st.st_mode & libc::S_IFMT {
        libc::S_IFIFO => return Some(format!("pipe:[{}]", st.st_ino).into_bytes()),
        libc::S_IFSOCK => return Some(format!("socket:[{}]", st.st_ino).into_bytes()),
        _ => {}
    }
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes at most PATH_MAX bytes, NUL included, to `buf`.
    if unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
        return None;
    }
    let len = buf.iter().position(|&b| b == 0)?;
    buf.truncate(len);
    Some(buf)
}

/// Before a path, has macOS refuse with `ELOOP` to go through any link on
/// it, whatever the call.
const NO_LINKS: &str = "/.nofollow";

/// `path`, by which the host never goes through a link, there or below: one
/// that takes a directory's place after the guest's path was resolved leads
/// nowhere. On a macOS that cannot do that, just `path`.
pub fn no_links(path: PathBuf) -> PathBuf {
    static KNOWN: OnceLock<bool> = OnceLock::new();
    let known = || Path::new(NO_LINKS).join("").symlink_metadata().is_ok();
    if path.starts_with(NO_LINKS) || !*KNOWN.get_or_init(known) {
        return path;
    }
    // Links on the way there are the user's own, such as `/tmp`.
    let Ok(real) = path.canonicalize() else {
        return path;
    };
    let below = real.strip_prefix("/").expect("a real path is absolute");
    Path::new(NO_LINKS).join(below)
}

/// The host's errno for an attribute a file does not have.
pub(crate) const NO_ATTRIBUTE: libc::c_int = libc::ENOATTR;

// The attribute reads below take `out`, null to ask for a size, or room
// for `len` bytes; their callers promise it. Path forms do not follow a
// final link.
const NOFOLLOW: libc::c_int = libc::XATTR_NOFOLLOW;

/// `getxattr` of host path `path`.
pub(crate) unsafe fn path_getxattr(path: &CStr, name: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: `out` is as promised; the strings are NUL-terminated.
    unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), out.cast(), len, 0, NOFOLLOW) }
}

/// `fgetxattr`.
pub(crate) unsafe fn fd_getxattr(fd: RawFd, name: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::fgetxattr(fd, name.as_ptr(), out.cast(), len, 0, 0) }
}

/// `listxattr` of host path `path`.
pub(crate) unsafe fn path_listxattr(path: &CStr, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::listxattr(path.as_ptr(), out.cast(), len, NOFOLLOW) }
}

/// `flistxattr`.
pub(crate) unsafe fn fd_listxattr(fd: RawFd, out: *mut u8, len: usize) -> isize {
    // SAFETY: as for `path_getxattr`.
    unsafe { libc::flistxattr(fd, out.cast(), len, 0) }
}

/// `setxattr` of host path `path`, its final link not followed.
pub(crate) fn path_setxattr(path: &CStr, name: &CStr, value: &[u8]) -> libc::c_int {
    let nofollow = libc::XATTR_NOFOLLOW;
    // SAFETY: `value` holds its length; the strings are NUL-terminated.
    unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            nofollow,
        )
    }
}

/// `fsetxattr`.
pub(crate) fn fd_setxattr(fd: RawFd, name: &CStr, value: &[u8]) -> libc::c_int {
    // SAFETY: `value` holds its length; `name` is NUL-terminated.
    unsafe { libc::fsetxattr(fd, name.as_ptr(), value.as_ptr().cast(), value.len(), 0, 0) }
}

/// `removexattr` of host path `path`, its final link not followed.
pub(crate) fn path_removexattr(path: &CStr, name: &CStr) -> libc::c_int {
    // SAFETY: the strings are NUL-terminated.
    unsafe { libc::removexattr(path.as_ptr(), name.as_ptr(), libc::XATTR_NOFOLLOW) }
}

/// `fremovexattr`.
pub(crate) fn fd_removexattr(fd: RawFd, name: &CStr) -> libc::c_int {
    // SAFETY: `name` is NUL-terminated.
    unsafe { libc::fremovexattr(fd, name.as_ptr(), 0) }
}

/// Tells macOS the host pages at `ptr..ptr + len` hold nothing worth keeping:
/// they leave the process footprint and may be reclaimed, reading back as
/// zero or old contents until [`reuse_host_pages`] is called.
pub(crate) fn discard_host_pages(ptr: *mut u8, len: usize) {
    // SAFETY: the caller passes a page-aligned range inside a live private
    // anonymous mapping whose contents it no longer needs.
    unsafe { libc::madvise(ptr.cast(), len, libc::MADV_FREE_REUSABLE) };
}

/// Undoes [`discard_host_pages`] before the range is used again, so its pages
/// count toward the process footprint once more.
pub(crate) fn reuse_host_pages(ptr: *mut u8, len: usize) {
    // SAFETY: as for `discard_host_pages`; this changes only accounting.
    unsafe { libc::madvise(ptr.cast(), len, libc::MADV_FREE_REUSE) };
}

/// Changes `path`'s mode without following a final host symlink.
pub(crate) fn chmod_nofollow(path: &CStr, mode: u32) -> libc::c_int {
    let mode = libc::mode_t::try_from(mode).expect("at most 0o7777");
    // SAFETY: `path` is NUL-terminated.
    unsafe {
        libc::fchmodat(
            libc::AT_FDCWD,
            path.as_ptr(),
            mode,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    }
}

/// Renames `from` to `to` with optional `RENAME_NOREPLACE` or `RENAME_EXCHANGE`.
pub(crate) fn rename_with_flags(
    from: &CStr,
    to: &CStr,
    noreplace: bool,
    exchange: bool,
) -> Result<(), Errno> {
    let flags = if noreplace {
        libc::RENAME_EXCL
    } else if exchange {
        libc::RENAME_SWAP
    } else {
        0
    };
    let rename = || {
        // SAFETY: both paths are NUL-terminated.
        if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) } == 0 {
            Ok(())
        } else {
            Err(Errno::last_host())
        }
    };
    let done = rename();
    if done != Err(Errno::EACCES) {
        return done;
    }
    // macOS 15 does not rename a directory that its owner may not write to,
    // even within its parent, which newer ones and Linux do.
    let Some(mode) = unwritable_directory(from, to) else {
        return done;
    };
    if chmod_nofollow(from, mode | 0o200) != 0 {
        return done;
    }
    let done = rename();
    chmod_nofollow(if done.is_ok() { to } else { from }, mode);
    done
}

/// The mode of `from`, if it is a directory that its owner may not write to,
/// and `to` is in the same parent.
fn unwritable_directory(from: &CStr, to: &CStr) -> Option<u32> {
    let [from, to] = [from, to].map(|path| Path::new(OsStr::from_bytes(path.to_bytes())));
    let about = from.symlink_metadata().ok()?;
    let mode = about.mode() & 0o7777;
    (about.is_dir() && mode & 0o200 == 0 && from.parent() == to.parent()).then_some(mode)
}

/// Opens a host path with `flags` and `mode`.
pub(crate) fn open_host(path: &CStr, flags: libc::c_int, mode: libc::c_uint) -> libc::c_int {
    // SAFETY: `path` is NUL-terminated.
    unsafe { libc::open(path.as_ptr(), flags, mode) }
}

/// Writes `data` at `offset` on `fd`, ignoring `O_APPEND` (which macOS `pwrite` already does).
pub(crate) fn pwrite_at(fd: RawFd, data: &[u8], offset: i64) -> libc::ssize_t {
    // SAFETY: `data` is valid for reads of `data.len()` bytes.
    unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), offset) }
}

/// The number macOS has by `name`, a `sysctl`.
pub fn system_number(name: &CStr) -> Option<u64> {
    // Little-endian, so a 32-bit one fills the lower half.
    let mut value = 0u64;
    let mut len = size_of::<u64>();
    // SAFETY: `name` is NUL-terminated, `value` has room for `len` bytes, and
    // nothing is set.
    let result = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &raw mut len,
            core::ptr::null_mut(),
            0,
        )
    };
    (result == 0).then_some(value)
}

/// How many of the Mac's CPUs are slower ones, which save power. macOS counts
/// them first.
pub(crate) fn slow_cpus() -> usize {
    system_number(c"hw.perflevel1.logicalcpu")
        .and_then(|cpus| usize::try_from(cpus).ok())
        .unwrap_or(0)
}

/// How much memory the Mac can spare without compressing or swapping any:
/// what is free, and what only caches files or may be thrown away.
pub(crate) fn available_memory() -> Option<u64> {
    let pages = system_number(c"vm.page_free_count")?
        + system_number(c"vm.page_pageable_external_count")?
        + system_number(c"vm.page_purgeable_count")?;
    Some(pages * system_number(c"hw.pagesize")?)
}

/// Hands a file's data to the drive, to be written before any that comes
/// later. The drive may still have it in its cache: `F_FULLFSYNC` would
/// empty that, but takes milliseconds, in which every other program's calls
/// that change a file wait too.
pub(crate) fn sync_fd(fd: RawFd) -> libc::c_int {
    // SAFETY: `F_BARRIERFSYNC` takes no argument.
    if unsafe { libc::fcntl(fd, libc::F_BARRIERFSYNC) } != 0 {
        // SAFETY: `fsync` has no memory-safety preconditions.
        return unsafe { libc::fsync(fd) };
    }
    0
}

/// Returns `(f_flags, f_bsize)` from a macOS `statfs`.
pub(crate) fn statfs_raw(host: &libc::statfs) -> (u64, u64) {
    (u64::from(host.f_flags), u64::from(host.f_bsize))
}

/// Extracts `(dev, mode, nlink, rdev, blksize)` normalized for Linux arm64 `struct stat`.
pub(crate) fn stat_fields(st: &libc::stat) -> (u64, u32, u32, u64, i32) {
    (
        u64::from(st.st_dev.cast_unsigned()),
        u32::from(st.st_mode),
        u32::from(st.st_nlink),
        u64::from(st.st_rdev.cast_unsigned()),
        st.st_blksize,
    )
}

/// Nanoseconds in a tick of the counter programs read, as a fraction, if it
/// is a simple one. The counter is `mach_absolute_time`, which
/// `CLOCK_UPTIME_RAW` ([`CLOCK_MONOTONIC`]) gives in nanoseconds.
pub(crate) fn counter_ratio() -> Option<(u16, u16)> {
    #[repr(C)]
    struct Timebase {
        numer: u32,
        denom: u32,
    }
    unsafe extern "C" {
        fn mach_timebase_info(info: *mut Timebase) -> libc::c_int;
    }
    let mut info = Timebase { numer: 0, denom: 0 };
    // SAFETY: `info` is a valid out-pointer.
    if unsafe { mach_timebase_info(&mut info) } != 0 || info.denom == 0 {
        return None;
    }
    // A larger one could overflow after some years of uptime.
    let numer = u16::try_from(info.numer).ok().filter(|&n| n <= 1000)?;
    Some((numer, u16::try_from(info.denom).ok()?))
}

/// `SO_LINGER` with its time in seconds, as Linux's is.
pub(crate) const SO_LINGER_SECONDS: libc::c_int = libc::SO_LINGER_SEC;
/// How long a connection is idle before its first keep-alive probe.
pub(crate) const TCP_KEEPIDLE: libc::c_int = libc::TCP_KEEPALIVE;

/// A new TCP (`stream`) or UDP socket over IPv6 or IPv4, which never
/// blocks, raises no signal, and is closed in programs budwood starts.
pub(crate) fn internet_socket(ipv6: bool, stream: bool) -> Result<OwnedFd, Errno> {
    let (family, kind) = internet_kind(ipv6, stream);
    // SAFETY: `socket` has no memory-safety preconditions.
    let fd = unsafe { libc::socket(family, kind, 0) };
    // SAFETY: just opened, and owned by nothing else.
    let socket = unsafe { opened(fd) }?;
    // SAFETY: changing the flags of a descriptor we own.
    let closed = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    // SAFETY: as above.
    let waits_not = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
    if (closed, waits_not) != (0, 0) {
        return Err(Errno::last_host());
    }
    set_socket_option(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1i32)?;
    if !stream {
        // Room for the largest datagram: macOS's own allows 9 KiB.
        set_socket_option(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 1i32 << 17)?;
    }
    Ok(socket)
}

/// Connects socket `fd`, or says how that goes if it was `connecting`:
/// macOS says it is connected already, even when connecting failed, where
/// Linux says how it went.
pub(crate) fn connect(fd: RawFd, to: &HostAddress, connecting: bool) -> Result<(), Errno> {
    match host_connect(fd, to) {
        Err(Errno::EISCONN) if connecting => {
            match socket_option(fd, libc::SOL_SOCKET, libc::SO_ERROR)? {
                0 => Ok(()),
                error => Err(Errno::from_host(error)),
            }
        }
        done => done,
    }
}

/// Sends `data`, to an address if given. macOS takes none on a connected
/// socket, even its own; and it says when a datagram finds no room on its
/// way out, where Linux loses it, as may happen to any. A `stream` loses
/// nothing.
pub(crate) fn send(
    fd: RawFd,
    data: &[u8],
    to: Option<&HostAddress>,
    stream: bool,
) -> Result<usize, Errno> {
    let mut sent = host_send(fd, data, to, 0);
    if let (Err(Errno::EISCONN), Some((to, _))) = (sent, to)
        && host_name(fd, true)? == crate::network::from_host(to)
    {
        sent = host_send(fd, data, None, 0);
    }
    match sent {
        Err(Errno::ENOBUFS) if !stream => Ok(data.len()),
        sent => sent,
    }
}

/// The address socket `fd` has, or if `peer` is connected to. macOS forgets
/// them when the connection ends, and says `EINVAL`.
pub(crate) fn socket_name(fd: RawFd, peer: bool) -> Result<Option<SocketAddr>, Errno> {
    match host_name(fd, peer) {
        Err(Errno::EINVAL) => Ok(None),
        name => name,
    }
}

/// Lets a socket bind an address in use, as Linux's `SO_REUSEADDR` does.
/// For UDP, macOS wants `SO_REUSEPORT` as well.
pub(crate) fn reuse_address(fd: RawFd, stream: bool, on: bool) -> Result<(), Errno> {
    let on = i32::from(on);
    set_socket_option(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, on)?;
    if stream {
        Ok(())
    } else {
        set_socket_option(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, on)
    }
}

/// How many bytes socket `fd` has to read: of the next message only, for
/// UDP, as on Linux. macOS's `FIONREAD` counts more.
pub(crate) fn unread(fd: RawFd) -> Result<u32, Errno> {
    socket_option(fd, libc::SOL_SOCKET, libc::SO_NREAD).map(i32::unsigned_abs)
}

/// Whether UDP socket `fd` never has its datagrams sent in pieces.
pub(crate) fn send_whole(fd: RawFd, ipv6: bool, on: bool) -> Result<(), Errno> {
    /// `IPV6_DONTFRAG`.
    const IPV6_DONTFRAG: libc::c_int = 62;
    let (level, name) = if ipv6 {
        (libc::IPPROTO_IPV6, IPV6_DONTFRAG)
    } else {
        (libc::IPPROTO_IP, libc::IP_DONTFRAG)
    };
    set_socket_option(fd, level, name, i32::from(on))
}

/// How TCP socket `fd` fares, as Linux's `struct tcp_info` says it. What
/// macOS does not tell is 0.
pub(crate) fn tcp_info(fd: RawFd) -> Result<[u8; TCP_INFO_SIZE], Errno> {
    /// Linux's number for each of macOS's `TCPS_*` states.
    const STATES: [u8; 11] = [7, 10, 2, 3, 1, 8, 4, 11, 9, 5, 6];
    // A `struct tcp_connection_info`, whose bit fields `libc` has wrong.
    let mut host = [0; 112];
    socket_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONNECTION_INFO, &mut host)?;
    let word = |at: usize| u32::from_ne_bytes(host[at..at + 4].try_into().expect("4 bytes"));
    let long = |at: usize| u64::from_ne_bytes(host[at..at + 8].try_into().expect("8 bytes"));
    let [state, send_scale, receive_scale, _, options, ..] = host;
    let mut info = [0; TCP_INFO_SIZE];
    info[0] = STATES.get(usize::from(state)).copied().unwrap_or(7);
    // Time stamps, selective acknowledgements and window scales: the same
    // bits.
    info[5] = options & 7;
    info[6] = (send_scale & 15) + (receive_scale << 4);
    let (segment, unsent) = (word(16), word(32));
    let few = |count: u64| u32::try_from(count).unwrap_or(u32::MAX);
    // Linux counts microseconds and segments, macOS milliseconds and bytes.
    let micros = |ms: u32| ms.saturating_mul(1000);
    let segments = |bytes: u32| bytes / segment.max(1);
    for (at, value) in [
        (8, micros(word(12))),
        (16, segment),
        (20, segment),
        // The window it offers.
        (64, word(36)),
        // The time there and back, and how much that varies.
        (68, micros(word(44))),
        (72, micros(word(48))),
        // The slow start threshold, and the congestion window.
        (76, segments(word(20))),
        (80, segments(word(24))),
        (84, segment),
        // Segments sent again, sent, and received.
        (100, few(long(104))),
        (136, few(long(56))),
        (140, few(long(80))),
    ] {
        info[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let acknowledged = long(64).saturating_sub(unsent.into());
    info[120..128].copy_from_slice(&acknowledged.to_le_bytes());
    info[128..136].copy_from_slice(&long(88).to_le_bytes());
    Ok(info)
}

fn poll_for(fd: RawFd, wanted: libc::c_short) -> libc::c_short {
    let mut entry = libc::pollfd {
        fd,
        events: wanted,
        revents: 0,
    };
    // SAFETY: one valid `pollfd`; it does not wait.
    if unsafe { libc::poll(&raw mut entry, 1, 0) } < 0 {
        return 0;
    }
    entry.revents
}

/// What Linux's `poll` would say of file `fd`, in the bits both systems have.
///
/// macOS's `poll` refuses devices such as `/dev/null` and `/dev/tty`, and its
/// `select` does not.
pub(crate) fn file_readiness(fd: RawFd) -> u32 {
    let ready = poll_for(fd, libc::POLLIN | libc::POLLPRI | libc::POLLOUT);
    if ready & libc::POLLNVAL == 0 {
        ready.cast_unsigned().into()
    } else {
        select_for(fd)
    }
}

/// What `select` says of `fd`, as `poll`'s bits.
fn select_for(fd: RawFd) -> u32 {
    unsafe extern "C" {
        /// `select` for descriptors past `FD_SETSIZE` too, as
        /// `_DARWIN_UNLIMITED_SELECT` gives C.
        #[link_name = "select$DARWIN_EXTSN"]
        fn select(
            count: libc::c_int,
            read: *mut u32,
            write: *mut u32,
            error: *mut u32,
            timeout: *mut libc::timeval,
        ) -> libc::c_int;
    }
    let Ok(number) = usize::try_from(fd) else {
        return events::ERR;
    };
    let (word, bit) = (number / 32, 1 << (number % 32));
    let mut read = vec![0; word + 1];
    read[word] = bit;
    let mut write = read.clone();
    let mut now = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    // SAFETY: both sets have a bit for every descriptor up to `fd`, and `now`
    // is valid; it does not wait.
    let count = unsafe {
        select(
            fd + 1,
            read.as_mut_ptr(),
            write.as_mut_ptr(),
            std::ptr::null_mut(),
            &raw mut now,
        )
    };
    if count < 0 {
        return events::ERR;
    }
    let when = |set: &[u32], event| if set[word] & bit == 0 { 0 } else { event };
    when(&read, events::IN) | when(&write, events::OUT)
}

/// What Linux's `poll` would say of connected or connecting socket `fd`.
///
/// macOS says less: once either direction ends it reports `POLLHUP`, and
/// no longer whether there is room to write; and it never reports a failed
/// connection as `POLLERR`. Asking about each direction by itself tells
/// which has ended, and a peek shows an error without taking it.
pub(crate) fn socket_readiness(fd: RawFd) -> u32 {
    const READ: u32 = events::IN | events::RDNORM;
    const WRITE: u32 = events::OUT | events::WRNORM;
    let both = poll_for(fd, libc::POLLIN | libc::POLLOUT);
    let mut ready = 0;
    if both & libc::POLLIN != 0 {
        ready |= READ;
    }
    if both & libc::POLLOUT != 0 {
        ready |= WRITE;
    }
    if both & libc::POLLHUP == 0 {
        return ready;
    }
    let mut byte = 0u8;
    // SAFETY: `byte` is valid for the one byte asked for.
    let peeked = unsafe { libc::recv(fd, (&raw mut byte).cast(), 1, libc::MSG_PEEK) };
    if peeked < 0 && Errno::last_host() != Errno::EAGAIN {
        return READ | WRITE | events::RDHUP | events::HUP | events::ERR;
    }
    let write = poll_for(fd, libc::POLLOUT);
    if write != 0 {
        // Writing after the end fails at once, so it does not wait.
        ready |= WRITE;
    }
    if poll_for(fd, libc::POLLIN) & libc::POLLHUP != 0 {
        ready |= READ | events::RDHUP;
        if write & libc::POLLHUP != 0 {
            ready |= events::HUP;
        }
    }
    ready
}

/// Hears of changes to many sockets, for one thread: a `kqueue`.
#[derive(Debug)]
pub(crate) struct SocketWatcher(OwnedFd);

impl SocketWatcher {
    /// One that watches nothing yet.
    pub(crate) fn new() -> Result<Self, Errno> {
        // SAFETY: `kqueue` has no preconditions. macOS does not pass one on
        // to programs budwood starts.
        let fd = unsafe { libc::kqueue() };
        // SAFETY: just opened, and owned by nothing else.
        unsafe { opened(fd) }.map(Self)
    }

    /// Reports `fd`'s changes as `id`'s, until it is closed.
    pub(crate) fn add(&self, fd: RawFd, id: u64) -> Result<(), Errno> {
        let change = |filter| libc::kevent64_s {
            ident: fd.cast_unsigned().into(),
            filter,
            // Changes, not states: nothing has to be asked for again.
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: id,
            ext: [0; 2],
        };
        let changes = [change(libc::EVFILT_READ), change(libc::EVFILT_WRITE)];
        // SAFETY: `changes` holds two valid changes; no events are asked for.
        done(unsafe {
            libc::kevent64(
                self.0.as_raw_fd(),
                changes.as_ptr(),
                2,
                std::ptr::null_mut(),
                0,
                0,
                std::ptr::null(),
            )
        })
    }

    /// Waits for changes, and gives each with its socket's `id`.
    pub(crate) fn wait(&self) -> Vec<(u64, u32)> {
        const MOST: i32 = 64;
        // SAFETY: an all-zero `kevent64_s` is a valid value for the call
        // to fill.
        let mut changed: [libc::kevent64_s; MOST as usize] = unsafe { std::mem::zeroed() };
        // SAFETY: `changed` has room for the events asked for.
        let count = unsafe {
            libc::kevent64(
                self.0.as_raw_fd(),
                std::ptr::null(),
                0,
                changed.as_mut_ptr(),
                MOST,
                0,
                std::ptr::null(),
            )
        };
        changed[..usize::try_from(count).unwrap_or(0)]
            .iter()
            .map(|event| {
                let mut what = if event.filter == libc::EVFILT_READ {
                    events::IN | events::RDNORM
                } else {
                    events::OUT | events::WRNORM
                };
                if event.flags & libc::EV_EOF != 0 {
                    what |= events::RDHUP | events::HUP | events::ERR;
                }
                (event.udata, what)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd as _;

    use super::*;

    #[test]
    fn a_directory_is_unwritable_within_its_parent() {
        let dir = crate::fs::testing::TempDir::new();
        let path = |name: &str| {
            let path = dir.path().join(name);
            std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap()
        };
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("f"), "").unwrap();
        let (d, f) = (path("d"), path("f"));
        assert_eq!(unwritable_directory(&d, &path("e")), None);
        assert_eq!(chmod_nofollow(&d, 0o1555), 0);
        assert_eq!(chmod_nofollow(&f, 0o444), 0);
        assert_eq!(unwritable_directory(&d, &path("e")), Some(0o1555));
        assert_eq!(unwritable_directory(&d, &path("in/e")), None);
        assert_eq!(unwritable_directory(&f, &path("e")), None);
        assert_eq!(unwritable_directory(&path("none"), &path("e")), None);
        assert_eq!(rename_with_flags(&d, &path("e"), false, false), Ok(()));
        let moved = dir.path().join("e").metadata().unwrap();
        assert_eq!(moved.mode() & 0o7777, 0o1555, "as it was");
    }

    #[test]
    fn select_takes_any_descriptor() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is valid; raising the soft limit harms nobody.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) };
        limit.rlim_cur = limit.rlim_cur.max(4096);
        // SAFETY: as above.
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) };
        let null = std::fs::File::open("/dev/null").unwrap();
        // SAFETY: `F_DUPFD_CLOEXEC` has no memory-safety preconditions.
        let high = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3000) };
        assert!(high >= 3000);
        // SAFETY: just opened, and owned by nothing else.
        let high = unsafe { OwnedFd::from_raw_fd(high) };
        assert_eq!(select_for(high.as_raw_fd()), events::IN | events::OUT);
        assert_eq!(select_for(-1), events::ERR);
    }
}
