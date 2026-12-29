//! Renames, for guests that may do what the host does not let its user do.

use std::ffi::{CStr, OsStr};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{chmod_nofollow, imp, open_host, opened};
use crate::errno::Errno;

/// To be held while a file has another mode for a moment, so that no other
/// takes that mode for the one to put back.
pub(crate) fn change_modes() -> MutexGuard<'static, ()> {
    static MODES: Mutex<()> = Mutex::new(());
    MODES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Renames `from` to `to` with optional `RENAME_NOREPLACE` or `RENAME_EXCHANGE`.
/// `checked` says that the guest may, by rules of its own and not the host's.
pub(crate) fn rename_with_flags(
    from: &CStr,
    to: &CStr,
    noreplace: bool,
    exchange: bool,
    checked: bool,
) -> Result<(), Errno> {
    let rename = || imp::rename(from, to, noreplace, exchange);
    let done = rename();
    if done != Err(Errno::EACCES) {
        return done;
    }
    // The host does not give a directory that its owner may not write to
    // another parent, which a guest that may do anything can. macOS 15 does
    // not rename one within its parent either, which newer ones and Linux do.
    let parent = |path| host_path(path).parent();
    if !checked && parent(from) != parent(to) {
        return done;
    }
    let _modes = change_modes();
    let both = [Some(from), exchange.then_some(to)];
    let opened: Vec<_> = both.into_iter().flatten().filter_map(Opened::new).collect();
    if opened.is_empty() {
        return done;
    }
    rename()
}

fn host_path(path: &CStr) -> &Path {
    Path::new(OsStr::from_bytes(path.to_bytes()))
}

/// A directory that its owner may not write to, but may as long as this is
/// there. Wherever it is by then, it is that one which gets its mode back.
struct Opened {
    directory: std::fs::File,
    mode: u32,
}

impl Opened {
    /// The one at `path`, if one is there.
    fn new(path: &CStr) -> Option<Self> {
        let about = host_path(path).symlink_metadata().ok()?;
        let mode = about.mode() & 0o7777;
        if !about.is_dir() || mode & 0o200 != 0 {
            return None;
        }
        // Only one that may be read can be opened.
        if mode & 0o400 == 0 && chmod_nofollow(path, mode | 0o400) != 0 {
            return None;
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: just opened, and owned by nothing else.
        let directory = unsafe { opened(open_host(path, flags, 0)) }.ok()?.into();
        let this = Self { directory, mode };
        this.set_mode(mode | 0o200).then_some(this)
    }

    fn set_mode(&self, mode: u32) -> bool {
        let mode = libc::mode_t::try_from(mode).expect("at most 0o7777");
        // SAFETY: fchmod has no memory-safety preconditions.
        unsafe { libc::fchmod(self.directory.as_raw_fd(), mode) == 0 }
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        self.set_mode(self.mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_may_be_written_to_for_a_moment() {
        let dir = crate::fs::testing::TempDir::new();
        let host = |name: &str| dir.path().join(name);
        let path = |name: &str| std::ffi::CString::new(host(name).as_os_str().as_bytes()).unwrap();
        let mode = |name: &str| host(name).symlink_metadata().unwrap().mode() & 0o7777;
        std::fs::create_dir(host("d")).unwrap();
        std::fs::write(host("f"), "").unwrap();
        assert!(Opened::new(&path("d")).is_none(), "it may already");
        assert_eq!(chmod_nofollow(&path("f"), 0o444), 0);
        assert!(Opened::new(&path("f")).is_none());
        assert!(Opened::new(&path("none")).is_none());
        for (before, during) in [(0o1555, 0o1755), (0o011, 0o211), (0, 0o200)] {
            assert_eq!(chmod_nofollow(&path("d"), before), 0);
            let opened = Opened::new(&path("d")).unwrap();
            assert_eq!(mode("d"), during);
            // Another takes its place.
            std::fs::rename(host("d"), host("moved")).unwrap();
            std::fs::create_dir(host("d")).unwrap();
            let other = mode("d");
            drop(opened);
            assert_eq!((mode("moved"), mode("d")), (before, other));
            std::fs::remove_dir(host("moved")).unwrap();
        }
    }

    #[test]
    fn a_directory_that_may_not_be_written_to_moves_if_that_was_checked() {
        let dir = crate::fs::testing::TempDir::new();
        let host = |name: &str| dir.path().join(name);
        let path = |name: &str| std::ffi::CString::new(host(name).as_os_str().as_bytes()).unwrap();
        let mode = |name: &str| host(name).symlink_metadata().unwrap().mode() & 0o7777;
        for (name, mode) in [("a", 0o755), ("d", 0o1555), ("a/e", 0o511)] {
            std::fs::create_dir(host(name)).unwrap();
            assert_eq!(chmod_nofollow(&path(name), mode), 0);
        }
        let rename = |from, to, exchange, checked| {
            rename_with_flags(&path(from), &path(to), false, exchange, checked)
        };
        assert_eq!(rename("d", "b", false, false), Ok(()), "in its parent");
        assert_eq!(mode("b"), 0o1555, "as it was");
        for exchange in [false, true] {
            let to = if exchange { "a/e" } else { "a/b" };
            assert_eq!(rename("b", to, exchange, false), Err(Errno::EACCES));
        }
        assert_eq!(rename("b", "a/e", true, true), Ok(()));
        assert_eq!((mode("b"), mode("a/e")), (0o511, 0o1555));
        assert_eq!(rename("b", "a/b", false, true), Ok(()));
        assert_eq!(mode("a/b"), 0o511);
        // Nothing helps where the parent may not be written to.
        assert_eq!(chmod_nofollow(&path("a"), 0o555), 0);
        assert_eq!(rename("a/b", "b", false, true), Err(Errno::EACCES));
        assert_eq!(mode("a/b"), 0o511);
        assert_eq!(chmod_nofollow(&path("a"), 0o755), 0);
    }
}
