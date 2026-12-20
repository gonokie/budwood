//! Thin host-OS wrappers so `lx` builds and passes its unit and mutation tests
//! on both macOS (the production host) and Linux (fast hosted CI runners).

#[cfg(target_os = "macos")]
#[path = "platform/macos.rs"]
mod imp;

#[cfg(not(target_os = "macos"))]
#[path = "platform/linux.rs"]
mod imp;

pub(crate) use imp::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, chmod_nofollow, discard_host_pages, fd_name, open_host,
    pwrite_at, rename_with_flags, reuse_host_pages, stat_fields, sync_fd,
};

/// What an extended attribute call works on: a host path, whose last
/// component is never followed (the guest's links are resolved already),
/// or an open host descriptor.
#[derive(Debug, Clone, Copy)]
pub(crate) enum XattrTarget<'a> {
    /// A host path.
    Path(&'a std::ffi::CStr),
    /// An open host descriptor.
    Fd(std::os::fd::RawFd),
}

/// `value` if the last host call failed for want of the attribute, or of
/// extended attributes on that file system; else that failure.
fn if_absent<T>(value: T) -> Result<T, crate::errno::Errno> {
    let errno = std::io::Error::last_os_error().raw_os_error();
    if errno == Some(imp::NO_ATTRIBUTE) || errno == Some(libc::ENOTSUP) {
        Ok(value)
    } else {
        Err(crate::errno::Errno::last_host())
    }
}

/// Extended attribute `name` of `target` (at most 64 bytes, as the
/// runtime's own are), or `None` if it has none.
pub(crate) fn get_xattr(
    target: XattrTarget<'_>,
    name: &std::ffi::CStr,
) -> Result<Option<Vec<u8>>, crate::errno::Errno> {
    let mut buf = vec![0u8; 64];
    let len = match target {
        XattrTarget::Path(path) => imp::path_getxattr(path, name, &mut buf),
        XattrTarget::Fd(fd) => imp::fd_getxattr(fd, name, &mut buf),
    };
    match usize::try_from(len) {
        Ok(len) => {
            buf.truncate(len);
            Ok(Some(buf))
        }
        Err(_) => if_absent(None),
    }
}

/// Sets extended attribute `name` of `target` to `value`.
pub(crate) fn set_xattr(
    target: XattrTarget<'_>,
    name: &std::ffi::CStr,
    value: &[u8],
) -> Result<(), crate::errno::Errno> {
    let result = match target {
        XattrTarget::Path(path) => imp::path_setxattr(path, name, value),
        XattrTarget::Fd(fd) => imp::fd_setxattr(fd, name, value),
    };
    if result == 0 {
        Ok(())
    } else {
        Err(crate::errno::Errno::last_host())
    }
}

/// Removes extended attribute `name` of `target`, if it has one.
pub(crate) fn remove_xattr(
    target: XattrTarget<'_>,
    name: &std::ffi::CStr,
) -> Result<(), crate::errno::Errno> {
    let result = match target {
        XattrTarget::Path(path) => imp::path_removexattr(path, name),
        XattrTarget::Fd(fd) => imp::fd_removexattr(fd, name),
    };
    if result == 0 { Ok(()) } else { if_absent(()) }
}

const ST_RDONLY: u64 = 0x0001;
const ST_NOSUID: u64 = 0x0002;
const ST_NODEV: u64 = 0x0004;
const ST_NOEXEC: u64 = 0x0008;
const ST_VALID: u64 = 0x0020;

/// Translates host mount flags into Linux `statfs.f_flags`.
fn translate_statfs_flags(raw_flags: u64) -> u64 {
    let mut flags = ST_VALID;
    for (host_bit, linux_bit) in [
        (imp::MNT_RDONLY, ST_RDONLY),
        (imp::MNT_NOSUID, ST_NOSUID),
        (imp::MNT_NODEV, ST_NODEV),
        (imp::MNT_NOEXEC, ST_NOEXEC),
    ] {
        if raw_flags & host_bit != 0 {
            flags += linux_bit;
        }
    }
    flags
}

/// Extracts Linux `(f_flags, f_bsize)` from a host `statfs`.
pub(crate) fn statfs_flags_and_bsize(host: &libc::statfs) -> (u64, u64) {
    let (raw_flags, bsize) = imp::statfs_raw(host);
    (translate_statfs_flags(raw_flags), bsize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statfs_flag_translation_covers_each_mount_bit() {
        // SAFETY: an all-zero `libc::statfs` is valid plain data.
        let mut host: libc::statfs = unsafe { core::mem::zeroed() };
        host.f_bsize = 4096;
        assert_eq!(statfs_flags_and_bsize(&host), (ST_VALID, 4096));

        for (host_bit, linux_bit) in [
            (imp::MNT_RDONLY, ST_RDONLY),
            (imp::MNT_NOSUID, ST_NOSUID),
            (imp::MNT_NODEV, ST_NODEV),
            (imp::MNT_NOEXEC, ST_NOEXEC),
        ] {
            assert_eq!(translate_statfs_flags(host_bit), ST_VALID | linux_bit);
        }
    }
}
