//! macOS host implementations for [`crate::platform`].

use std::ffi::CStr;
use std::os::fd::RawFd;

use crate::errno::Errno;

/// Host clock backing Linux `CLOCK_MONOTONIC` (stops during suspend).
pub(crate) const CLOCK_MONOTONIC: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
/// Host clock backing Linux `CLOCK_BOOTTIME` (counts during suspend).
pub(crate) const CLOCK_BOOTTIME: libc::clockid_t = libc::CLOCK_MONOTONIC;

pub(crate) const MNT_RDONLY: u64 = libc::MNT_RDONLY.cast_unsigned() as u64;
pub(crate) const MNT_NOSUID: u64 = libc::MNT_NOSUID.cast_unsigned() as u64;
pub(crate) const MNT_NODEV: u64 = libc::MNT_NODEV.cast_unsigned() as u64;
pub(crate) const MNT_NOEXEC: u64 = libc::MNT_NOEXEC.cast_unsigned() as u64;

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
    // SAFETY: both paths are NUL-terminated.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), flags) } == 0 {
        Ok(())
    } else {
        Err(Errno::last_host())
    }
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

/// Flushes a host file descriptor, preferring `F_FULLFSYNC` on macOS.
pub(crate) fn sync_fd(fd: RawFd) -> libc::c_int {
    // SAFETY: `F_FULLFSYNC` takes no argument.
    if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } != 0 {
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
