//! Socket files: what binding a Unix socket to a path leaves in the file
//! system.
//!
//! Linux makes an inode of type `S_IFSOCK` at the path, and connecting
//! finds the socket through that inode. Budwood makes a real socket file on
//! the host by binding a host Unix socket there and closing it at once (the
//! file stays, as Linux's does), and finds the guest's socket by the file's
//! device and inode. So `stat` and `ls` show it, `unlink` removes it, and
//! binding over anything already there fails, as on Linux.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::file::host_stat;
use crate::errno::Errno;

/// A socket file's identity: its device and inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Node {
    /// The device.
    pub dev: u64,
    /// The inode.
    pub ino: u64,
}

impl Node {
    pub(crate) fn of(st: &libc::stat) -> Self {
        Self {
            dev: crate::platform::stat_fields(st).0,
            ino: st.st_ino,
        }
    }
}

/// The socket file at `path`, if that is what is there, for connecting
/// to it. A link there is not followed: the guest's links are the
/// resolver's to follow, as their targets are guest paths.
///
/// Connecting needs write permission on the file, as on Linux: the host's
/// here, and the caller checks the guest's (`access::check`).
pub fn socket_at(path: &Path) -> Result<Option<Node>, Errno> {
    let st = host_stat(path, false)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
        return Ok(None);
    }
    let c_path = c_path(path)?;
    // SAFETY: `c_path` is NUL-terminated.
    if unsafe { libc::access(c_path.as_ptr(), libc::W_OK) } != 0 {
        return Err(Errno::last_host());
    }
    Ok(Some(Node::of(&st)))
}

/// Makes a socket file at `path` with permissions `mode`, failing with
/// `EADDRINUSE` if anything is there already (a dangling link included).
///
/// The host's `bind` would follow a link at `path`, out of the guest's
/// root even, so the file is made under a fresh name and renamed into
/// place: a rename keeps the inode, never follows a link at its target,
/// and with `RENAME_EXCL` replaces nothing. The fresh name is in the same
/// directory if a host `sockaddr_un` can hold it, else in the host's
/// temporary directory.
pub fn create_socket_file(path: &Path, mode: u32) -> Result<Node, Errno> {
    let parent = path.parent().ok_or(Errno::EADDRINUSE)?;
    if host_stat(parent, true)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(Errno::ENOTDIR);
    }
    let temporary = [parent.to_path_buf(), std::env::temp_dir()]
        .into_iter()
        .map(|dir| temporary_path(&dir))
        .find(|candidate| path_fits(candidate))
        .ok_or(Errno::ENAMETOOLONG)?;
    bind_host_socket(&temporary)?;
    let node = finish(&temporary, mode)?;
    if let Err(errno) = rename_excl(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(errno);
    }
    Ok(node)
}

/// Sets the permissions of the socket file just made at `made` and reads
/// its identity; removes it if either fails.
fn finish(made: &Path, mode: u32) -> Result<Node, Errno> {
    let result = (|| {
        let c_path = c_path(made)?;
        let mode = libc::mode_t::try_from(mode & 0o7777).expect("masked");
        // SAFETY: `c_path` is NUL-terminated.
        if unsafe { libc::chmod(c_path.as_ptr(), mode) } != 0 {
            return Err(Errno::last_host());
        }
        Ok(Node::of(&host_stat(made, false)?))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(made);
    }
    result
}

/// The most a host `sun_path` holds, with its NUL.
const HOST_SUN_PATH: usize = 104;

fn path_fits(path: &Path) -> bool {
    path.as_os_str().len() < HOST_SUN_PATH
}

fn c_path(path: &Path) -> Result<CString, Errno> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)
}

/// Binds a throwaway host socket at `path`, which leaves the file there.
fn bind_host_socket(path: &Path) -> Result<(), Errno> {
    // SAFETY: socket has no preconditions.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(Errno::last_host());
    }
    // SAFETY: `fd` was just made and is owned by nothing else.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: an all-zero `sockaddr_un` is a valid value of this C struct.
    let mut addr: libc::sockaddr_un = unsafe { core::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).expect("small");
    let bytes = path.as_os_str().as_bytes();
    for (slot, &byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = byte.cast_signed();
    }
    let len = libc::socklen_t::try_from(size_of::<libc::sockaddr_un>()).expect("small");
    // SAFETY: `addr` is a valid `sockaddr_un` of `len` bytes, its path
    // NUL-terminated (`path_fits` left room).
    let bound = unsafe { libc::bind(socket.as_raw_fd(), (&raw const addr).cast(), len) };
    if bound != 0 {
        return Err(match Errno::last_host() {
            // Something is there already, whatever it is.
            Errno::EEXIST => Errno::EADDRINUSE,
            errno => errno,
        });
    }
    Ok(())
}

/// Renames `from` to `to` unless `to` exists.
fn rename_excl(from: &Path, to: &Path) -> Result<(), Errno> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    crate::platform::rename_with_flags(&from, &to, true, false, false).map_err(
        |errno| match errno {
            Errno::EEXIST => Errno::EADDRINUSE,
            // Another volume: no short path there to make it at.
            Errno::EXDEV => Errno::ENAMETOOLONG,
            other => other,
        },
    )
}

/// A fresh path in `dir`.
fn temporary_path(dir: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".budwood-{}-{n}.sock", std::process::id()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;

    #[test]
    fn socket_files_are_sockets_with_the_mode_asked_for() {
        let dir = TempDir::new();
        let path = dir.path().join("s");
        let node = create_socket_file(&path, 0o755).unwrap();
        let st = host_stat(&path, false).unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFSOCK);
        assert_eq!(st.st_mode & 0o7777, 0o755);
        assert_eq!(socket_at(&path), Ok(Some(node)));
        // Anything there already is in use.
        assert_eq!(create_socket_file(&path, 0o777), Err(Errno::EADDRINUSE));
        std::fs::write(dir.path().join("f"), b"").unwrap();
        assert_eq!(
            create_socket_file(&dir.path().join("f"), 0o777),
            Err(Errno::EADDRINUSE)
        );
        std::os::unix::fs::symlink("nowhere", dir.path().join("l")).unwrap();
        assert_eq!(
            create_socket_file(&dir.path().join("l"), 0o777),
            Err(Errno::EADDRINUSE),
            "a dangling link"
        );
        assert_eq!(socket_at(&dir.path().join("f")), Ok(None));
        assert_eq!(socket_at(&dir.path().join("l")), Ok(None), "not followed");
        assert_eq!(socket_at(&dir.path().join("x")), Err(Errno::ENOENT));
        assert_eq!(
            create_socket_file(&dir.path().join("no/s"), 0o777),
            Err(Errno::ENOENT)
        );
        // The link's target was not made, and nothing else was left.
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["f", "l", "s"]);
        // Connecting needs write permission.
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o555))
            .unwrap();
        assert_eq!(socket_at(&path), Err(Errno::EACCES));
        // Two live socket files have distinct identities.
        let other = create_socket_file(&dir.path().join("s2"), 0o700).unwrap();
        assert_ne!(other, node);
        // Unlinked, the path is free again (the host filesystem may reuse the
        // freed inode number, so verify the fresh file's mode and lookup).
        std::fs::remove_file(&path).unwrap();
        let again = create_socket_file(&path, 0o777).unwrap();
        assert_eq!(socket_at(&path), Ok(Some(again)));
        assert_eq!(host_stat(&path, false).unwrap().st_mode & 0o7777, 0o777);
    }

    #[test]
    fn long_paths_are_made_elsewhere_and_moved() {
        let dir = TempDir::new();
        let mut parent = dir.path().to_path_buf();
        while parent.as_os_str().len() < HOST_SUN_PATH {
            parent.push("a-rather-long-directory-name");
        }
        std::fs::create_dir_all(&parent).unwrap();
        let path = parent.join("s");
        let node = create_socket_file(&path, 0o700).unwrap();
        assert_eq!(socket_at(&path), Ok(Some(node)));
        assert_eq!(host_stat(&path, false).unwrap().st_mode & 0o7777, 0o700);
        assert_eq!(create_socket_file(&path, 0o700), Err(Errno::EADDRINUSE));
    }
}
