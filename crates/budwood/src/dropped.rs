//! Files the user drops on a window: they are copied to Android's `Download`,
//! and its media service is told of them, so that apps find them.
//!
//! The process that has the window copies them, as macOS lets that one read what
//! was dropped there. The one that runs Android tells it ([`tell`]).

use std::ffi::{CString, OsStr};
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lx::fs::IdMap;

use crate::installs;
use crate::transactions::Composer;

/// The folder in Android's root that has what is dropped, by its parts, any of
/// which could be a link that leads anywhere on the Mac.
const FOLDER: [&str; 4] = ["data", "media", "0", "Download"];
/// The same as Android's apps see it.
const SEEN_AT: &str = "file:///storage/emulated/0/Download/";
/// What may be done with a file there, as Android has it.
const MODE: u32 = 0o660;
/// What apps come in. They are installed, not copied.
const APPS: [&str; 4] = ["apk", "apks", "apkm", "xapk"];
/// How many files may have one name, but for their number.
const MOST: u32 = 1000;

/// Where what is dropped goes in the Android root at `root`.
fn folder(root: &Path) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();
    for part in FOLDER {
        path.push(part);
        let is_there = path.symlink_metadata().is_ok_and(|there| there.is_dir());
        if !is_there {
            return Err("Android has no folder for downloads yet".into());
        }
    }
    Ok(path)
}

/// `name`, or with a number before its extension if this is not the first try.
fn numbered(name: &str, tried: u32) -> String {
    if tried == 0 {
        return name.to_owned();
    }
    let path = Path::new(name);
    let part = |part: Option<&OsStr>| part.map(|part| part.to_string_lossy().into_owned());
    let stem = part(path.file_stem()).unwrap_or_default();
    part(path.extension()).map_or_else(
        || format!("{stem} ({tried})"),
        |extension| format!("{stem} ({tried}).{extension}"),
    )
}

/// Copies the file `from` to `to`, where nothing may be.
fn copy_new(from: &Path, to: &Path) -> io::Result<()> {
    let c = |path: &Path| CString::new(path.as_os_str().as_bytes()).map_err(io::Error::from);
    let (from_c, to_c) = (c(from)?, c(to)?);
    // On the same disk the two share what is in them, until one changes.
    // SAFETY: both are C strings.
    if unsafe { libc::clonefile(from_c.as_ptr(), to_c.as_ptr(), 0) } == 0 {
        // One that is locked on the Mac is not here.
        // SAFETY: a C string.
        unsafe { libc::chflags(to_c.as_ptr(), 0) };
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::EXDEV | libc::ENOTSUP)) {
        return Err(error);
    }
    let mut source = File::open(from)?;
    let mut copy = File::create_new(to)?;
    io::copy(&mut source, &mut copy).map(drop).inspect_err(|_| {
        let _ = fs::remove_file(to);
    })
}

/// Copies the file `from` to `folder`, for the one the folder is of. Its name
/// there, which no other file had.
fn add(owners: IdMap, folder: &Path, from: &Path) -> Result<String, String> {
    let name = from.file_name().unwrap_or_default().to_string_lossy();
    let cannot = |why: &dyn std::fmt::Display| format!("cannot copy {name} to Android: {why}");
    if !fs::metadata(from).map_err(|e| cannot(&e))?.is_file() {
        return Err(cannot(&"it is a folder"));
    }
    let extension = from.extension().unwrap_or_default();
    if APPS.iter().any(|app| extension.eq_ignore_ascii_case(app)) {
        return Err(cannot(&"it is an app, which has to be installed"));
    }
    for tried in 0..MOST {
        let new = numbered(&name, tried);
        let to = folder.join(&new);
        match copy_new(from, &to) {
            Ok(()) => {
                let given = crate::data::owner(owners, folder)
                    .and_then(|owner| crate::data::own(owners, &to, owner))
                    .and_then(|()| fs::set_permissions(&to, Permissions::from_mode(MODE)));
                return given.map(|()| new).map_err(|e| {
                    let _ = fs::remove_file(&to);
                    cannot(&e)
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(cannot(&e)),
        }
    }
    Err(cannot(&"there are too many of that name"))
}

/// Copies `files` to the Android root at `root`. The names of those that are
/// there now, and why others are not.
pub(crate) fn copy(root: &Path, files: &[PathBuf]) -> (Vec<String>, Vec<String>) {
    // As `--root` has them.
    let owners = IdMap::current_user_as(0, 0);
    let folder = match folder(root) {
        Ok(folder) => folder,
        Err(why) => return (Vec::new(), vec![why]),
    };
    let (mut names, mut whys) = (Vec::new(), Vec::new());
    for file in files {
        match add(owners, &folder, file) {
            Ok(name) => names.push(name),
            Err(why) => whys.push(why),
        }
    }
    (names, whys)
}

/// The link to the file `name` there, as apps see it.
fn link(name: &str) -> String {
    let mut link = SEEN_AT.to_owned();
    for &byte in name.as_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            link.push(char::from(byte));
        } else {
            link.push_str(&format!("%{byte:02X}"));
        }
    }
    link
}

/// Has Android's media service look at the files `names`. It waits for that.
pub(crate) fn tell(composer: &Arc<Composer>, names: &[String]) {
    for name in names {
        let link = link(name);
        let scan = [
            "broadcast",
            "-a",
            "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
            "-d",
            &link,
        ];
        if let Err(why) = installs::activity(composer, &scan) {
            eprintln!("budwood: warning: apps may not find {name}: {why}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn files_are_copied_for_the_one_the_folder_is_of() {
        let directory = TempDir::new("dropped");
        let root = directory.join("root");
        let there = root.join("data/media/0/Download");
        let file = directory.join("a b.txt");
        fs::write(&file, "one").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o444)).unwrap();
        let files = [file];
        assert_eq!(copy(&root, &files).1.len(), 1, "no folder yet");

        fs::create_dir_all(&there).unwrap();
        let owners = IdMap::current_user_as(0, 0);
        crate::data::own(owners, &there, [10120, 10121]).unwrap();
        for name in ["a b.txt", "a b (1).txt", "a b (2).txt"] {
            assert_eq!(copy(&root, &files), (vec![name.into()], vec![]));
            let copied = there.join(name);
            assert_eq!(fs::read(&copied).unwrap(), b"one");
            let owner = crate::data::owner(owners, &copied).unwrap();
            assert_eq!(owner, [10120, 10121]);
            let mode = fs::metadata(&copied).unwrap().permissions().mode();
            assert_eq!(mode & 0o7777, MODE);
        }
    }

    #[test]
    fn folders_apps_and_what_is_gone_are_not_copied() {
        let directory = TempDir::new("dropped-not");
        let there = directory.join("data/media/0/Download");
        fs::create_dir_all(&there).unwrap();
        let app = directory.join("x.APK");
        fs::write(&app, "").unwrap();
        let files = [there.clone(), app, directory.join("gone")];
        let (names, whys) = copy(&directory, &files);
        assert_eq!((names.len(), whys.len()), (0, 3));
        assert_eq!(fs::read_dir(&there).unwrap().count(), 0);
    }

    #[test]
    fn a_link_out_of_androids_root_is_not_followed() {
        let directory = TempDir::new("dropped-link");
        let out = directory.join("out");
        fs::create_dir(&out).unwrap();
        let user = directory.join("root/data/media/0");
        fs::create_dir_all(&user).unwrap();
        symlink(&out, user.join("Download")).unwrap();
        let file = directory.join("a");
        fs::write(&file, "").unwrap();
        assert_eq!(copy(&directory.join("root"), &[file]).1.len(), 1);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    }

    #[test]
    fn names_get_numbers_and_links() {
        assert_eq!(numbered("a.tar.gz", 0), "a.tar.gz");
        assert_eq!(numbered("a.tar.gz", 2), "a.tar (2).gz");
        assert_eq!(numbered(".hidden", 1), ".hidden (1)");
        assert_eq!(numbered("none", 1), "none (1)");
        assert_eq!(
            link("a b#é.png").strip_prefix(SEEN_AT),
            Some("a%20b%23%C3%A9.png")
        );
    }
}
