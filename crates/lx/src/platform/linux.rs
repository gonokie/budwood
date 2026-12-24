//! Linux host implementations for [`crate::platform`] (used in CI).

use std::ffi::CStr;
use std::os::fd::RawFd;
use std::path::PathBuf;

use crate::errno::Errno;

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

/// Renames `from` to `to` with optional `RENAME_NOREPLACE` or `RENAME_EXCHANGE`.
pub(crate) fn rename_with_flags(
    from: &CStr,
    to: &CStr,
    noreplace: bool,
    exchange: bool,
) -> Result<(), Errno> {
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
