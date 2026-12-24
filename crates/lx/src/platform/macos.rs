//! macOS host implementations for [`crate::platform`].

use std::ffi::CStr;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::errno::Errno;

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
