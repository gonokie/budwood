//! Thin host-OS wrappers so `lx` builds and passes its unit and mutation tests
//! on both macOS (the production host) and Linux (fast hosted CI runners).

#[cfg(target_os = "macos")]
#[path = "platform/macos.rs"]
mod imp;

#[cfg(not(target_os = "macos"))]
#[path = "platform/linux.rs"]
mod imp;

#[cfg(target_os = "macos")]
pub use imp::system_number;

mod rename;

pub use imp::no_links;
pub(crate) use imp::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, available_memory, chmod_nofollow, counter_ratio,
    discard_host_pages, fd_name, open_host, pwrite_at, reuse_host_pages, stat_fields, sync_fd,
};
pub(crate) use imp::{
    SO_LINGER_SECONDS, SocketWatcher, TCP_KEEPIDLE, connect, file_readiness, internet_socket,
    reuse_address, send, send_whole, slow_cpus, socket_name, socket_readiness, tcp_info, unread,
};
pub(crate) use rename::{change_modes, rename_with_flags};

/// The descriptor a host call just opened, or its error if it is negative.
///
/// # Safety
///
/// Nothing else may own `fd`.
unsafe fn opened(fd: std::os::fd::RawFd) -> Result<std::os::fd::OwnedFd, crate::errno::Errno> {
    if fd < 0 {
        Err(crate::errno::Errno::last_host())
    } else {
        // SAFETY: open, and owned by nothing else, as the caller promises.
        Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) })
    }
}

/// What a host call that returns 0 when it is done gave.
fn done(returned: libc::c_int) -> Result<(), crate::errno::Errno> {
    if returned == 0 {
        Ok(())
    } else {
        Err(crate::errno::Errno::last_host())
    }
}

/// An address for the host, and its size.
pub(crate) type HostAddress = (libc::sockaddr_storage, libc::socklen_t);

/// `connect`, as the host has it.
fn host_connect(
    fd: std::os::fd::RawFd,
    (to, len): &HostAddress,
) -> Result<(), crate::errno::Errno> {
    // SAFETY: `to` is a valid address of `len` bytes.
    done(unsafe { libc::connect(fd, std::ptr::from_ref(to).cast(), *len) })
}

/// `send`, or `sendto` with an address, as the host has it.
fn host_send(
    fd: std::os::fd::RawFd,
    data: &[u8],
    to: Option<&HostAddress>,
    flags: i32,
) -> Result<usize, crate::errno::Errno> {
    let (to, to_len) = to.map_or((std::ptr::null(), 0), |(to, len)| {
        (std::ptr::from_ref(to).cast(), *len)
    });
    // SAFETY: `data` is valid for reads of its length, and `to` is null or
    // a valid address of `to_len` bytes.
    let sent = unsafe { libc::sendto(fd, data.as_ptr().cast(), data.len(), flags, to, to_len) };
    usize::try_from(sent).map_err(|_| crate::errno::Errno::last_host())
}

/// The address host socket `fd` has, or if `peer` is connected to, as the
/// host gives it.
fn host_name(
    fd: std::os::fd::RawFd,
    peer: bool,
) -> Result<Option<std::net::SocketAddr>, crate::errno::Errno> {
    let ask = if peer {
        libc::getpeername
    } else {
        libc::getsockname
    };
    // SAFETY: an all-zero `sockaddr_storage` is a valid value.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = socklen(&address);
    // SAFETY: `address` has room for any address, as `len` says.
    done(unsafe { ask(fd, (&raw mut address).cast(), &raw mut len) })?;
    Ok(crate::network::from_host(&address))
}

/// The host's family and type of a TCP (`stream`) or UDP socket over IPv6
/// or IPv4.
fn internet_kind(ipv6: bool, stream: bool) -> (libc::c_int, libc::c_int) {
    (
        if ipv6 { libc::AF_INET6 } else { libc::AF_INET },
        if stream {
            libc::SOCK_STREAM
        } else {
            libc::SOCK_DGRAM
        },
    )
}

/// The size of `value`, as socket calls take it.
pub(crate) fn socklen<T>(value: &T) -> libc::socklen_t {
    libc::socklen_t::try_from(size_of_val(value)).expect("small")
}

/// Number option `name` of `level` of host socket `fd`.
pub(crate) fn socket_option(
    fd: std::os::fd::RawFd,
    level: i32,
    name: i32,
) -> Result<i32, crate::errno::Errno> {
    let mut raw = [0; 4];
    socket_bytes(fd, level, name, &mut raw)?;
    Ok(i32::from_ne_bytes(raw))
}

/// Writes option `name` of `level` of host socket `fd` to `room`, as much as
/// it has or there is room for; how much that is.
pub(crate) fn socket_bytes(
    fd: std::os::fd::RawFd,
    level: i32,
    name: i32,
    room: &mut [u8],
) -> Result<usize, crate::errno::Errno> {
    let mut len = libc::socklen_t::try_from(room.len()).expect("small");
    // SAFETY: `room` is `len` bytes, which may be any.
    done(unsafe { libc::getsockopt(fd, level, name, room.as_mut_ptr().cast(), &raw mut len) })?;
    Ok(len as usize)
}

/// Sets option `name` of `level` of host socket `fd`.
pub(crate) fn set_socket_option<T: Copy>(
    fd: std::os::fd::RawFd,
    level: i32,
    name: i32,
    value: T,
) -> Result<(), crate::errno::Errno> {
    let len = socklen(&value);
    // SAFETY: `value` is a plain value of `len` bytes, only read.
    done(unsafe { libc::setsockopt(fd, level, name, (&raw const value).cast(), len) })
}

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
    match usize::try_from(getxattr(target, name, &mut buf)) {
        Ok(len) => {
            buf.truncate(len);
            Ok(Some(buf))
        }
        Err(_) => if_absent(None),
    }
}

/// `buf`'s address for an attribute read: null when it is empty, which
/// asks for a size.
fn out_ptr(buf: &mut [u8]) -> *mut u8 {
    if buf.is_empty() {
        std::ptr::null_mut()
    } else {
        buf.as_mut_ptr()
    }
}

/// Reads extended attribute `name` of `target` into `buf` (its size, if
/// empty), as the host's `getxattr` answers.
fn getxattr(target: XattrTarget<'_>, name: &std::ffi::CStr, buf: &mut [u8]) -> isize {
    let (out, len) = (out_ptr(buf), buf.len());
    match target {
        // SAFETY: `out` is null or has room for `len` bytes.
        XattrTarget::Path(path) => unsafe { imp::path_getxattr(path, name, out, len) },
        // SAFETY: as above.
        XattrTarget::Fd(fd) => unsafe { imp::fd_getxattr(fd, name, out, len) },
    }
}

/// Calls `call` with a buffer of the size it gives when asked (an empty
/// buffer): the bytes read, or `absent` if the file has no such
/// attribute, or no attributes. An attribute that grows between the two
/// calls fails them with `ERANGE`, as Linux's would.
fn read_sized(
    absent: Option<Vec<u8>>,
    mut call: impl FnMut(&mut [u8]) -> isize,
) -> Result<Option<Vec<u8>>, crate::errno::Errno> {
    let Ok(size) = usize::try_from(call(&mut [])) else {
        return if_absent(absent);
    };
    let mut buf = vec![0u8; size];
    let Ok(len) = usize::try_from(call(&mut buf)) else {
        return if_absent(absent);
    };
    buf.truncate(len);
    Ok(Some(buf))
}

/// Extended attribute `name` of `target`, whatever its size, or `None` if
/// it has none.
pub(crate) fn get_xattr_whole(
    target: XattrTarget<'_>,
    name: &std::ffi::CStr,
) -> Result<Option<Vec<u8>>, crate::errno::Errno> {
    read_sized(None, |buf| getxattr(target, name, buf))
}

/// The names of `target`'s extended attributes, each NUL-terminated:
/// none on a file system without them.
pub(crate) fn list_xattr(target: XattrTarget<'_>) -> Result<Vec<u8>, crate::errno::Errno> {
    let names = read_sized(Some(Vec::new()), |buf| {
        let (out, len) = (out_ptr(buf), buf.len());
        match target {
            // SAFETY: `out` is null or has room for `len` bytes.
            XattrTarget::Path(path) => unsafe { imp::path_listxattr(path, out, len) },
            // SAFETY: as above.
            XattrTarget::Fd(fd) => unsafe { imp::fd_listxattr(fd, out, len) },
        }
    })?;
    Ok(names.unwrap_or_default())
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

    #[test]
    fn a_tick_of_the_counter_takes_time() {
        let (numer, denom) = counter_ratio().unwrap();
        assert!(numer > 0 && denom > 0);
    }
}
