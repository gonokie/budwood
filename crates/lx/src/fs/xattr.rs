//! Extended attributes, as guests see them.
//!
//! A guest's attribute lives on the host file, under [`HOST_PREFIX`] and
//! then its guest name: guests see only those, never the host's own (such
//! as macOS's `com.apple.*`) or the runtime's (its owner attribute), and
//! cannot change them. As under SELinux, every file has a label: one
//! nothing has labelled reads as [`UNLABELED`]. The rules are Linux's:
//! names are in the `security.`, `trusted.` or `user.` namespace, values
//! at most [`XATTR_SIZE_MAX`] bytes. Names are at most [`NAME_MAX`]
//! bytes, less than Linux's 255: the host keeps them under the prefix, in
//! macOS's 127.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::errno::Errno;
use crate::platform::{self, XattrTarget};

/// Where the host keeps a guest's attributes: this, then the guest name.
const HOST_PREFIX: &[u8] = b"user.budwood.attr.";
/// The longest attribute name the host keeps, in bytes: Linux's 255, or
/// macOS's 127.
const HOST_NAME_MAX: usize = if cfg!(target_os = "macos") { 127 } else { 255 };
/// The longest guest name, in bytes: what the host keeps under
/// [`HOST_PREFIX`].
pub(crate) const NAME_MAX: usize = HOST_NAME_MAX - HOST_PREFIX.len();
/// The largest value, in bytes.
pub(crate) const XATTR_SIZE_MAX: usize = 65_536;
/// `XATTR_CREATE`: fail with `EEXIST` if the attribute is there.
pub(crate) const XATTR_CREATE: u64 = 1;
/// `XATTR_REPLACE`: fail with `ENODATA` if it is not.
pub(crate) const XATTR_REPLACE: u64 = 2;

/// The flags `setxattr` takes.
const FLAGS: u64 = XATTR_CREATE | XATTR_REPLACE;

/// The attribute holding a file's SELinux label.
pub(super) const SELINUX: &[u8] = b"security.selinux";
/// The label of a file nothing has labelled, as SELinux gives it: its
/// `unlabeled` initial context, NUL included.
pub(crate) const UNLABELED: &[u8] = b"u:object_r:unlabeled:s0\0";

/// The namespaces a guest's attributes may be in. `system.` holds POSIX
/// ACLs, which the runtime does not keep.
const NAMESPACES: [&[u8]; 3] = [b"security.", b"trusted.", b"user."];

/// The host name of guest attribute `name`: `ERANGE` for a name empty or
/// too long, `EOPNOTSUPP` for one outside the namespaces kept.
pub(crate) fn host_name(name: &[u8]) -> Result<CString, Errno> {
    if name.is_empty() || name.len() > NAME_MAX {
        return Err(Errno::ERANGE);
    }
    let known = NAMESPACES
        .iter()
        .any(|space| name.len() > space.len() && name.starts_with(space));
    if !known {
        return Err(Errno::EOPNOTSUPP);
    }
    CString::new([HOST_PREFIX, name].concat()).map_err(|_| Errno::EINVAL)
}

/// Guest attribute `name` of `target`: `ENODATA` if it has none.
pub(crate) fn get(target: XattrTarget<'_>, name: &[u8]) -> Result<Vec<u8>, Errno> {
    let host = host_name(name)?;
    match platform::get_xattr_whole(target, &host)? {
        Some(value) => Ok(value),
        None if name == SELINUX => Ok(UNLABELED.to_vec()),
        None => Err(Errno::ENODATA),
    }
}

/// Sets guest attribute `name` of `target` to `value`, as `flags`
/// (`XATTR_CREATE`, `XATTR_REPLACE`) ask.
pub(crate) fn set(
    target: XattrTarget<'_>,
    name: &[u8],
    value: &[u8],
    flags: u64,
) -> Result<(), Errno> {
    if flags & !FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    let host = host_name(name)?;
    if value.len() > XATTR_SIZE_MAX {
        return Err(Errno::E2BIG);
    }
    if flags != 0 {
        let there = platform::get_xattr_whole(target, &host)?.is_some();
        if there && flags & XATTR_CREATE != 0 {
            return Err(Errno::EEXIST);
        }
        if !there && flags & XATTR_REPLACE != 0 {
            return Err(Errno::ENODATA);
        }
    }
    platform::set_xattr(target, &host, value)
}

/// Labels the host file at `host` with the SELinux context `context`, as
/// a policy's file contexts label files: what `getfilecon` then gives,
/// NUL-terminated as the kernel keeps labels.
///
/// # Errors
///
/// The host cannot set the attribute.
pub fn set_label(host: &Path, context: &str) -> Result<(), Errno> {
    let path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    let mut value = context.as_bytes().to_vec();
    value.push(0);
    set(XattrTarget::Path(&path), SELINUX, &value, 0)
}

/// The guest attributes of `target`, by name, each NUL-terminated.
pub(crate) fn list(target: XattrTarget<'_>) -> Result<Vec<u8>, Errno> {
    let names = platform::list_xattr(target)?;
    let mut guest = guest_names(&names);
    // Every file has its label.
    if !guest.split(|&b| b == 0).any(|n| n == SELINUX) {
        guest.extend_from_slice(SELINUX);
        guest.push(0);
    }
    Ok(guest)
}

/// The guest names among host attribute names `names`, each
/// NUL-terminated.
fn guest_names(names: &[u8]) -> Vec<u8> {
    let mut guest = Vec::new();
    for name in names.split(|&b| b == 0) {
        if let Some(own) = name.strip_prefix(HOST_PREFIX).filter(|n| !n.is_empty()) {
            guest.extend_from_slice(own);
            guest.push(0);
        }
    }
    guest
}

/// Removes guest attribute `name` of `target`: `ENODATA` if it has none.
pub(crate) fn remove(target: XattrTarget<'_>, name: &[u8]) -> Result<(), Errno> {
    let host = host_name(name)?;
    if platform::get_xattr_whole(target, &host)?.is_none() {
        return Err(Errno::ENODATA);
    }
    platform::remove_xattr(target, &host)
}

/// Copies `value` out as an attribute call does into a buffer of `size`
/// bytes: none, giving its length, when `size` is 0; `ERANGE` when it
/// does not fit. Gives the bytes to copy.
pub(crate) fn sized(value: &[u8], size: u64) -> Result<Option<&[u8]>, Errno> {
    match size {
        0 => Ok(None),
        size if (value.len() as u64) > size => Err(Errno::ERANGE),
        _ => Ok(Some(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;

    #[test]
    fn names_are_kept_apart_from_the_hosts() {
        assert_eq!(
            host_name(b"security.selinux").unwrap().as_bytes(),
            b"user.budwood.attr.security.selinux"
        );
        assert_eq!(
            host_name(b"user.budwood.owner").unwrap().as_bytes(),
            b"user.budwood.attr.user.budwood.owner",
            "not the runtime's own"
        );
        for name in [&b"trusted.x"[..], b"user.a"] {
            assert!(host_name(name).is_ok());
        }
        for name in [
            &b"system.posix_acl_access"[..],
            b"other.x",
            b"user.",
            b"security",
        ] {
            assert_eq!(host_name(name), Err(Errno::EOPNOTSUPP), "{name:?}");
        }
        assert_eq!(host_name(b""), Err(Errno::ERANGE));
        let long = [b"user.".as_slice(), &[b'a'; NAME_MAX - 5]].concat();
        assert_eq!(long.len(), NAME_MAX);
        assert!(host_name(&long).is_ok());
        assert_eq!(
            host_name(&[long, b"a".to_vec()].concat()),
            Err(Errno::ERANGE)
        );
        assert_eq!(host_name(b"user.a\0b"), Err(Errno::EINVAL));
    }

    #[test]
    fn only_the_guests_names_are_listed() {
        let host = b"com.apple.provenance\0user.budwood.owner\0user.budwood.attr.user.a\0\
                     user.budwood.attr.\0user.budwood.attr.security.selinux\0";
        assert_eq!(guest_names(host), b"user.a\0security.selinux\0");
        assert!(guest_names(b"").is_empty());
    }

    #[test]
    fn values_fit_their_buffers() {
        assert_eq!(sized(b"abc", 0), Ok(None), "the length asked");
        assert_eq!(sized(b"abc", 2), Err(Errno::ERANGE));
        assert_eq!(sized(b"abc", 3), Ok(Some(&b"abc"[..])));
        assert_eq!(sized(b"", 1), Ok(Some(&b""[..])));
    }

    #[test]
    fn a_label_set_is_what_getfilecon_gives() {
        let dir = TempDir::new();
        let path = dir.path().join("file");
        std::fs::write(&path, b"").unwrap();
        set_label(&path, "u:object_r:fs_bpf:s0").unwrap();
        let host = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(
            get(XattrTarget::Path(&host), SELINUX),
            Ok(b"u:object_r:fs_bpf:s0\0".to_vec())
        );
        let missing = dir.path().join("missing");
        assert_eq!(set_label(&missing, "u:object_r:x:s0"), Err(Errno::ENOENT));
    }

    #[test]
    fn attributes_are_set_got_listed_and_removed() {
        let dir = TempDir::new();
        let path = dir.path().join("file");
        std::fs::write(&path, b"").unwrap();
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let file = XattrTarget::Path(&path);
        assert_eq!(get(file, b"user.a"), Err(Errno::ENODATA));
        assert_eq!(
            get(file, b"security.selinux"),
            Ok(UNLABELED.to_vec()),
            "unlabeled"
        );
        assert_eq!(list(file), Ok(b"security.selinux\0".to_vec()), "its label");
        assert_eq!(remove(file, b"user.a"), Err(Errno::ENODATA));
        assert_eq!(
            set(file, b"user.a", b"one", XATTR_REPLACE),
            Err(Errno::ENODATA)
        );
        set(file, b"user.a", b"one", XATTR_CREATE).unwrap();
        assert_eq!(
            set(file, b"user.a", b"two", XATTR_CREATE),
            Err(Errno::EEXIST)
        );
        set(file, b"user.a", b"two", XATTR_REPLACE).unwrap();
        set(file, b"security.selinux", b"u:object_r:x:s0\0", 0).unwrap();
        assert_eq!(get(file, b"user.a"), Ok(b"two".to_vec()));
        assert_eq!(
            get(file, b"security.selinux"),
            Ok(b"u:object_r:x:s0\0".to_vec())
        );
        // More than a page; ext4, on CI's Linux host, keeps less than one.
        let big = vec![
            7u8;
            if cfg!(target_os = "macos") {
                4096
            } else {
                1024
            }
        ];
        set(file, b"user.big", &big, 0).unwrap();
        assert_eq!(get(file, b"user.big"), Ok(big));
        let mut names = list(file).unwrap();
        names.sort_unstable();
        let mut expected = b"user.a\0security.selinux\0user.big\0".to_vec();
        expected.sort_unstable();
        assert_eq!(names, expected);
        remove(file, b"user.a").unwrap();
        assert_eq!(get(file, b"user.a"), Err(Errno::ENODATA));
        assert_eq!(set(file, b"user.a", b"", 4), Err(Errno::EINVAL));
        assert_eq!(
            set(file, b"user.a", &vec![0; XATTR_SIZE_MAX + 1], 0),
            Err(Errno::E2BIG)
        );
        // Too big before missing, as Linux checks; the largest is never.
        let too_big = set(
            file,
            b"user.none",
            &vec![0; XATTR_SIZE_MAX + 1],
            XATTR_REPLACE,
        );
        assert_eq!(too_big, Err(Errno::E2BIG));
        let largest = set(file, b"user.none", &vec![0; XATTR_SIZE_MAX], XATTR_REPLACE);
        assert_eq!(largest, Err(Errno::ENODATA));
        if cfg!(target_os = "macos") {
            set(file, b"user.a", &vec![1; XATTR_SIZE_MAX], 0).unwrap();
            let largest = get(file, b"user.a").map(|v| v.len());
            assert_eq!(largest, Ok(XATTR_SIZE_MAX), "the largest");
        }
        assert_eq!(get(file, b"system.x"), Err(Errno::EOPNOTSUPP));
    }
}
