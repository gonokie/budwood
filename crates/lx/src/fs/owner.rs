//! File owners the host cannot hold.
//!
//! With an image root, the guest's root is the host user, like a user
//! namespace with one mapping, and no other guest ID is a host ID. A device
//! has files of many users (system, shell, everybody), so such an owner is
//! kept in an extended attribute on the host file instead, as `uid:gid`,
//! and the host owner stays the host user.

use std::ffi::CStr;
use std::sync::{Mutex, PoisonError};

use super::ids::IdMap;
use crate::errno::Errno;
use crate::platform::{XattrTarget, get_xattr, remove_xattr, set_xattr};

/// The attribute that holds a guest owner.
const OWNER: &CStr = c"user.budwood.owner";

/// The mode bit that lets an owner read.
pub(super) const READ: u32 = 0o400;
/// The mode bit that lets an owner write.
const WRITE: u32 = 0o200;

/// The ID that leaves an owner unchanged in `chown`.
const UNCHANGED: u32 = u32::MAX;

/// A guest owner as the attribute holds it.
fn encode(uid: u32, gid: u32) -> Vec<u8> {
    format!("{uid}:{gid}").into_bytes()
}

/// The owner in an attribute's value, if it is one.
fn decode(value: &[u8]) -> Option<(u32, u32)> {
    let (uid, gid) = std::str::from_utf8(value).ok()?.split_once(':')?;
    Some((uid.parse().ok()?, gid.parse().ok()?))
}

/// The guest owner of the host file `target`, whose host owner is
/// `host_uid` and `host_gid`: the one kept in its attribute, if the map
/// keeps owners that way and it has one, or else the mapped host owner.
pub(crate) fn guest_owner(ids: IdMap, target: XattrTarget<'_>, host: (u32, u32)) -> (u32, u32) {
    stored_owner(ids, target).unwrap_or_else(|| (ids.uid(host.0), ids.gid(host.1)))
}

/// The owner kept in `target`'s attribute, if the map keeps owners that
/// way and it has one.
fn stored_owner(ids: IdMap, target: XattrTarget<'_>) -> Option<(u32, u32)> {
    match ids {
        IdMap::Identity => None,
        IdMap::Single { .. } => {
            let value = with_mode(target, READ, || get_xattr(target, OWNER));
            decode(&value.ok()??)
        }
    }
}

/// Changes the host owner of `target`.
fn chown_host(target: XattrTarget<'_>, uid: u32, gid: u32) -> Result<(), Errno> {
    let result = match target {
        // SAFETY: the path is NUL-terminated.
        XattrTarget::Path(path) => unsafe { libc::lchown(path.as_ptr(), uid, gid) },
        // SAFETY: fchown has no memory-safety preconditions.
        XattrTarget::Fd(fd) => unsafe { libc::fchown(fd, uid, gid) },
    };
    if result != 0 {
        return Err(Errno::last_host());
    }
    Ok(())
}

/// Held while a file has another mode for [`with_mode`], so that no other
/// takes that mode for the one to put back.
static MODES: Mutex<()> = Mutex::new(());

/// Runs `call`, a call on `target`'s attributes, or one that opens it to tell
/// of it. The host allows those as it does the contents, and the file's mode may deny its owner, the host
/// user: then the mode gains `bit`, the owner's to read or write, for the
/// call.
pub(super) fn with_mode<T>(
    target: XattrTarget<'_>,
    bit: u32,
    call: impl Fn() -> Result<T, Errno>,
) -> Result<T, Errno> {
    match call() {
        Err(Errno::EACCES) => {}
        result => return result,
    }
    let _guard = MODES.lock().unwrap_or_else(PoisonError::into_inner);
    let mode = crate::platform::stat_fields(&stat(target)?).1 & 0o7777;
    set_mode(target, mode | bit)?;
    let result = call();
    set_mode(target, mode)?;
    result
}

/// The host `stat` of `target`, not following a link.
pub(super) fn stat(target: XattrTarget<'_>) -> Result<libc::stat, Errno> {
    match target {
        XattrTarget::Path(path) => {
            use std::os::unix::ffi::OsStrExt as _;
            let path = std::ffi::OsStr::from_bytes(path.to_bytes());
            super::file::host_stat(path.as_ref(), false)
        }
        XattrTarget::Fd(fd) => super::file::host_fd_stat(fd),
    }
}

/// Sets `target`'s mode on the host.
pub(super) fn set_mode(target: XattrTarget<'_>, mode: u32) -> Result<(), Errno> {
    let result = match target {
        XattrTarget::Path(path) => crate::platform::chmod_nofollow(path, mode),
        XattrTarget::Fd(fd) => {
            let mode = libc::mode_t::try_from(mode).expect("at most 0o7777");
            // SAFETY: fchmod has no memory-safety preconditions.
            unsafe { libc::fchmod(fd, mode) }
        }
    };
    if result != 0 {
        return Err(Errno::last_host());
    }
    Ok(())
}

/// `chown` of the host file `target` to guest `uid` and `gid` (either
/// [`UNCHANGED`]), whose host owner is `host`. Under the identity map the
/// host owner changes, as the host allows. Otherwise an owner the map holds
/// changes the host owner and drops any kept one, and any other is kept in
/// the attribute.
pub(crate) fn chown(
    ids: IdMap,
    target: XattrTarget<'_>,
    host: (u32, u32),
    uid: u32,
    gid: u32,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return chown_host(target, uid, gid);
    }
    let stored = stored_owner(ids, target);
    let (old_uid, old_gid) = stored.unwrap_or_else(|| (ids.uid(host.0), ids.gid(host.1)));
    let uid = if uid == UNCHANGED { old_uid } else { uid };
    let gid = if gid == UNCHANGED { old_gid } else { gid };
    match (ids.host_uid(uid), ids.host_gid(gid)) {
        // Linux refuses to remove `user.` attributes of links, which never
        // have one: remove only what is there.
        (Some(host_uid), Some(host_gid)) => {
            chown_host(target, host_uid, host_gid)?;
            match stored {
                Some(_) => with_mode(target, WRITE, || remove_xattr(target, OWNER)),
                None => Ok(()),
            }
        }
        _ => {
            let owner = encode(uid, gid);
            with_mode(target, WRITE, || set_xattr(target, OWNER, &owner))
        }
    }
}

/// `chown` of the host file at `host` (its final component not followed)
/// to guest `uid` and `gid`, as a guest's `chown` would under `ids`: an
/// owner the map has no host owner for is kept with the file, as the
/// runtime keeps it.
///
/// # Errors
///
/// The file cannot be looked at, or its owner cannot be changed or kept.
pub fn chown_path(ids: IdMap, host: &std::path::Path, uid: u32, gid: u32) -> Result<(), Errno> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(host).map_err(|e| Errno::from_io(&e))?;
    let path = std::ffi::CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    chown(
        ids,
        XattrTarget::Path(&path),
        (meta.uid(), meta.gid()),
        uid,
        gid,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::OVERFLOW_ID;
    use crate::fs::testing::TempDir;
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    /// A new file in `dir`, and its path for the attribute calls.
    fn new_file(dir: &TempDir) -> (std::path::PathBuf, CString) {
        let path = dir.path().join("file");
        std::fs::write(&path, b"x").unwrap();
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        (path, c)
    }

    fn host_owner(path: &std::path::Path) -> (u32, u32) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        (meta.uid(), meta.gid())
    }

    #[test]
    fn owners_round_trip_through_the_attribute() {
        assert_eq!(encode(2000, 9997), b"2000:9997");
        assert_eq!(decode(b"2000:9997"), Some((2000, 9997)));
        assert_eq!(decode(&encode(0, u32::MAX - 1)), Some((0, u32::MAX - 1)));
        for bad in [&b"2000"[..], b"2000:", b":1", b"a:1", b"1:b", b"\xff:1"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn unmapped_owners_are_kept_and_mapped_ones_restored() {
        let dir = TempDir::new();
        let path = dir.path().join("user0");
        std::fs::create_dir(&path).unwrap();
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        let target = XattrTarget::Path(&c);
        let host = host_owner(&path);
        let ids = IdMap::current_user_as(0, 0);
        assert_eq!(
            guest_owner(ids, target, host),
            (0, 0),
            "the host user is root"
        );
        // As Zygote prepares /mnt/user/0: shell, everybody.
        chown(ids, target, host, 2000, 9997).unwrap();
        assert_eq!(guest_owner(ids, target, host), (2000, 9997));
        assert_eq!(host_owner(&path), host, "the host owner stays");
        // -1 keeps what the guest sees.
        chown(ids, target, host, UNCHANGED, 1000).unwrap();
        assert_eq!(guest_owner(ids, target, host), (2000, 1000));
        chown(ids, target, host, 1000, UNCHANGED).unwrap();
        assert_eq!(guest_owner(ids, target, host), (1000, 1000));
        chown(ids, target, host, UNCHANGED, UNCHANGED).unwrap();
        assert_eq!(guest_owner(ids, target, host), (1000, 1000));
        // Half mapped is still kept.
        chown(ids, target, host, 0, 1000).unwrap();
        assert_eq!(guest_owner(ids, target, host), (0, 1000));
        chown(ids, target, host, 1000, 0).unwrap();
        assert_eq!(guest_owner(ids, target, host), (1000, 0));
        // Back to root: the attribute goes.
        chown(ids, target, host, 0, 0).unwrap();
        assert_eq!(get_xattr(target, OWNER), Ok(None));
        assert_eq!(guest_owner(ids, target, host), (0, 0));
        // Removing what is not there is fine.
        chown(ids, target, host, 0, UNCHANGED).unwrap();
        assert_eq!(guest_owner(ids, target, host), (0, 0));
    }

    #[test]
    fn descriptors_keep_owners_too() {
        let dir = TempDir::new();
        let path = dir.path().join("file");
        std::fs::write(&path, b"x").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let target = XattrTarget::Fd(file.as_raw_fd());
        let host = host_owner(&path);
        let ids = IdMap::current_user_as(0, 0);
        chown(ids, target, host, 1000, 1000).unwrap();
        assert_eq!(guest_owner(ids, target, host), (1000, 1000));
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            guest_owner(ids, XattrTarget::Path(&c), host),
            (1000, 1000),
            "the same file by path"
        );
        // Back to root by descriptor too.
        chown(ids, target, host, 0, 0).unwrap();
        assert_eq!(get_xattr(target, OWNER), Ok(None));
        // A value that is not an owner is ignored.
        set_xattr(target, OWNER, b"junk").unwrap();
        assert_eq!(guest_owner(ids, target, host), (0, 0));
    }

    #[test]
    fn attribute_calls_fail_only_for_real() {
        let missing = XattrTarget::Path(c"/nonexistent/budwood");
        assert_eq!(get_xattr(missing, OWNER), Err(Errno::ENOENT));
        assert_eq!(set_xattr(missing, OWNER, b"1:1"), Err(Errno::ENOENT));
        assert_eq!(remove_xattr(missing, OWNER), Err(Errno::ENOENT));
        assert_eq!(get_xattr(XattrTarget::Fd(-1), OWNER), Err(Errno::EBADF));
        // An empty value is a value.
        let dir = TempDir::new();
        let (_, c) = new_file(&dir);
        let target = XattrTarget::Path(&c);
        assert_eq!(get_xattr(target, OWNER), Ok(None));
        set_xattr(target, OWNER, b"").unwrap();
        assert_eq!(get_xattr(target, OWNER), Ok(Some(Vec::new())));
        remove_xattr(target, OWNER).unwrap();
        assert_eq!(get_xattr(target, OWNER), Ok(None));
        assert_eq!(remove_xattr(target, OWNER), Ok(()), "nothing to remove");
    }

    #[test]
    fn the_identity_map_leaves_owners_to_the_host() {
        let dir = TempDir::new();
        let (path, c) = new_file(&dir);
        let target = XattrTarget::Path(&c);
        let host = host_owner(&path);
        let ids = IdMap::Identity;
        assert_eq!(guest_owner(ids, target, host), host);
        // The host refuses another owner to an ordinary user...
        let other = host.0 + 1;
        assert_eq!(
            chown(ids, target, host, other, UNCHANGED),
            Err(Errno::EPERM)
        );
        // ...and an attribute is never read.
        set_xattr(target, OWNER, &encode(7, 7)).unwrap();
        assert_eq!(guest_owner(ids, target, host), host);
        chown(ids, target, host, host.0, host.1).unwrap();
        assert_eq!(get_xattr(target, OWNER), Ok(Some(encode(7, 7))));
    }

    #[test]
    fn owners_are_kept_whatever_the_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new();
        let ids = IdMap::current_user_as(0, 0);
        for mode in [0o060, 0o222, 0o444, 0o4511] {
            let (path, c) = new_file(&dir);
            let set = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
            let kept = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            set(mode).unwrap();
            chown_path(ids, &path, 1000, 3007).unwrap();
            assert_eq!(kept(), mode);
            let owner = guest_owner(ids, XattrTarget::Path(&c), (0, 0));
            assert_eq!(owner, (1000, 3007), "{mode:o}");
            let file = std::fs::File::open(&path);
            if let Ok(file) = file {
                let fd = XattrTarget::Fd(file.as_raw_fd());
                chown(ids, fd, (0, 0), UNCHANGED, 5).unwrap();
                assert_eq!(guest_owner(ids, fd, (0, 0)), (1000, 5));
            }
            chown_path(ids, &path, 0, 0).unwrap();
            assert_eq!(
                guest_owner(ids, XattrTarget::Path(&c), (1, 1)).0,
                OVERFLOW_ID
            );
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn a_mode_gains_only_what_it_lacks_and_only_for_the_call() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = TempDir::new();
        let (path, c) = new_file(&dir);
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        for (before, during) in [(0o040, 0o440), (0o600, 0o600)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(before)).unwrap();
            let seen = std::cell::RefCell::new(Vec::new());
            let result = with_mode(XattrTarget::Path(&c), READ, || {
                seen.borrow_mut().push(mode());
                Err::<(), _>(Errno::EACCES)
            });
            assert_eq!(result, Err(Errno::EACCES));
            assert_eq!(*seen.borrow(), [before, during]);
            assert_eq!(mode(), before);
        }
    }
}
