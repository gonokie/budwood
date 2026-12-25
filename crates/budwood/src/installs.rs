//! Installs apps: an APK, or a bundle of the parts of one.
//!
//! The budwood app makes copies of the APKs ([`Staged`]), as only it may read
//! a file that was dropped on it. Android's package service then reads them
//! from there ([`install`]). It is called as `cmd package` would call it, whose
//! commands and answers these are.
//!
//! The call and its layout are Android 16's.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::channel;

use lx::binder::parcel::Parcel;
use lx::errno::Errno;
use lx::fs::{Description, OpenFile};

use crate::transactions::Composer;

/// `IBinder.SHELL_COMMAND_TRANSACTION`.
const SHELL_COMMAND: u32 = u32::from_be_bytes(*b"_CMD");
/// The most that is read of an answer.
const LONGEST: usize = 1 << 16;
/// The bundles there are: ZIP files with an app's APKs.
const BUNDLES: [&str; 3] = ["apkm", "apks", "xapk"];
/// What is in the names of APKs with code for other processors.
const FOREIGN: [&str; 4] = ["armeabi", "x86", "mips", "riscv64"];
/// What Android says of an app it does not install, and what that means.
const REASONS: [(&str, &str); 7] = [
    (
        "NO_MATCHING_ABIS",
        "it has no code for 64-bit ARM, which the Mac's processor needs",
    ),
    (
        "UPDATE_INCOMPATIBLE",
        "it is installed already, from someone else",
    ),
    ("VERSION_DOWNGRADE", "a newer version of it is installed"),
    ("OLDER_SDK", "it needs a newer Android"),
    (
        "MISSING_SPLIT",
        "it is only a part of the app, and the others are missing",
    ),
    ("PARSE_FAILED", "it is damaged, or no app at all"),
    ("INSUFFICIENT_STORAGE", "there is not enough space"),
];

fn extension(path: &Path) -> String {
    let extension = path.extension().and_then(OsStr::to_str);
    extension.unwrap_or_default().to_ascii_lowercase()
}

/// Copies of an app's APKs, which are deleted with this.
#[derive(Debug)]
pub(crate) struct Staged {
    directory: PathBuf,
    apks: Vec<PathBuf>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Made below. macOS deletes what is left of it some day.
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl Staged {
    /// Those of the app at `path`, or why there are none.
    pub(crate) fn new(path: &Path) -> Result<Self, String> {
        static MADE: AtomicU32 = AtomicU32::new(0);
        let is_bundle = BUNDLES.contains(&extension(path).as_str());
        if !is_bundle && extension(path) != "apk" {
            return Err("it is not an APK, or a bundle of them".into());
        }
        let made = MADE.fetch_add(1, Ordering::Relaxed);
        let name = format!("budwood-install-{}-{made}", std::process::id());
        let mut staged = Self {
            directory: std::env::temp_dir().join(name),
            apks: Vec::new(),
        };
        let failed = |e: io::Error| format!("it cannot be copied: {e}");
        fs::create_dir(&staged.directory).map_err(failed)?;
        if is_bundle {
            staged.unpack(path)?;
        } else {
            // On the same disk it takes no space, and no time.
            let apk = staged.directory.join("base.apk");
            fs::copy(path, &apk).map_err(failed)?;
            staged.apks.push(apk);
        }
        Ok(staged)
    }

    fn unpack(&mut self, bundle: &Path) -> Result<(), String> {
        // Without the directories they are in, so all are in this one.
        let unpacked = Command::new("/usr/bin/unzip")
            .args(["-q", "-o", "-j", "-C"])
            .arg(bundle)
            .args(["*.apk", "*.obb", "-x", "standalones/*", "-d"])
            .arg(&self.directory)
            .output()
            .map_err(|e| format!("it cannot be unpacked: {e}"))?;
        // 11: there is nothing of one of the kinds.
        if !matches!(unpacked.status.code(), Some(0 | 1 | 11)) {
            return Err("it cannot be unpacked".into());
        }
        let files = fs::read_dir(&self.directory).map_err(|e| e.to_string())?;
        for file in files.flatten() {
            // One that is a link is not followed.
            let is_file = file.file_type().is_ok_and(|kind| kind.is_file());
            let path = file.path();
            if is_file && extension(&path) == "obb" {
                return Err("it has more files than APKs, which budwood cannot install yet".into());
            }
            let name = file.file_name().to_string_lossy().to_ascii_lowercase();
            if is_file && !FOREIGN.iter().any(|foreign| name.contains(foreign)) {
                self.apks.push(path);
            }
        }
        self.apks.sort();
        if self.apks.is_empty() {
            return Err("there is no APK in it".into());
        }
        Ok(())
    }

    /// Where they are.
    pub(crate) fn paths(&self) -> Vec<String> {
        let path = |path: &PathBuf| path.to_string_lossy().into_owned();
        self.apks.iter().map(path).collect()
    }
}

/// Android's package service, as its command has it.
struct Packages(Arc<Composer>);

/// The call that has a service do what `arguments` say, with `input`. It
/// writes what comes of it to `output`.
fn command(arguments: &[&str], input: OpenFile, output: &Arc<Description>) -> Parcel {
    let mut call = Parcel::new();
    call.file(Arc::new(Description::from(input)))
        .file(Arc::clone(output))
        .file(Arc::clone(output))
        .i32(i32::try_from(arguments.len()).expect("a few"));
    for argument in arguments {
        call.string(Some(argument));
    }
    // Nothing opens files for it, or takes its status: the text has that.
    call.null_binder().null_binder();
    call
}

impl Packages {
    /// Runs a command, and waits for what it says.
    fn run(&self, arguments: &[&str], input: &Path) -> Result<String, String> {
        let failed = |e: Errno| format!("budwood cannot ask Android: {e:?}");
        let input = OpenFile::from_host_path(b"", input).map_err(failed)?;
        let output = OpenFile::memfd(b"budwood", 0o600, 0).map_err(failed)?;
        let output = Arc::new(Description::from(output));
        let call = command(arguments, input, &output);
        let (tell, told) = channel();
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            let _ = tell.send(reply.is_some());
            Parcel::new()
        });
        self.0.ask_packages(SHELL_COMMAND, call, on_reply);
        if told.recv() != Ok(true) {
            return Err("Android does not answer".into());
        }
        let mut said = vec![0; LONGEST];
        let output = output.host_or(Errno::EBADF).map_err(failed)?;
        let len = output.pread(&mut said, 0).map_err(failed)?;
        said.truncate(len);
        let said = String::from_utf8_lossy(&said).trim().to_owned();
        if said.starts_with("Success") {
            Ok(said)
        } else {
            Err(explain(&said))
        }
    }

    fn write(&self, session: &str, place: usize, path: &str) -> Result<(), String> {
        let file = fs::metadata(path).map_err(|e| format!("it cannot be read: {e}"))?;
        let size = file.len().to_string();
        let name = format!("{place}.apk");
        let write = ["install-write", "-S", &size, session, &name, "-"];
        self.run(&write, Path::new(path)).map(drop)
    }
}

/// Where nothing is read from.
const NOTHING: &str = "/dev/null";

/// Has Android install the app whose APKs are `paths`, and waits for that. Why
/// it did not, otherwise.
pub(crate) fn install(composer: Arc<Composer>, paths: &[String]) -> Result<(), String> {
    let packages = Packages(composer);
    let made = packages.run(&["install-create", "-r"], NOTHING.as_ref())?;
    let session = session(&made).ok_or("Android does not say how")?;
    let written = paths
        .iter()
        .enumerate()
        .try_for_each(|(place, path)| packages.write(session, place, path));
    let done = written.and_then(|()| {
        packages
            .run(&["install-commit", session], NOTHING.as_ref())
            .map(drop)
    });
    if done.is_err() {
        // One that Android ended itself is gone already.
        let _ = packages.run(&["install-abandon", session], NOTHING.as_ref());
    }
    done
}

/// The number in "Success: created install session [1]".
fn session(made: &str) -> Option<&str> {
    let (_, number) = made.split_once('[')?;
    let (number, _) = number.split_once(']')?;
    number
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then_some(number)
}

/// Why an app was not installed, where Android `said` so.
fn explain(said: &str) -> String {
    let known = REASONS.iter().find(|(code, _)| said.contains(code));
    known.map_or_else(
        || {
            let line = said.lines().find(|line| !line.trim().is_empty());
            format!("Android says: {}", line.unwrap_or("nothing").trim())
        },
        |(_, why)| (*why).to_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_has_its_files_and_words() {
        let input = OpenFile::from_host_path(b"", Path::new(NOTHING)).unwrap();
        let output = OpenFile::memfd(b"", 0o600, 0).unwrap();
        let output = Arc::new(Description::from(output));
        let call = command(&["a", "b"], input, &output);
        assert_eq!(call.files().len(), 3);
        let data = call.into_data();
        let mut r = lx::binder::parcel::Reader::new(&data);
        r.skip(3 * 24).unwrap();
        assert_eq!(r.i32(), Some(2));
        assert_eq!(r.string(), Some(Some("a".to_owned())));
        assert_eq!(r.string(), Some(Some("b".to_owned())));
        assert_eq!(SHELL_COMMAND, 0x5f43_4d44);
    }

    #[test]
    fn answers_are_read() {
        let made = "Success: created install session [1520]";
        assert_eq!(session(made), Some("1520"));
        assert_eq!(session("Success"), None);
        assert_eq!(session("[-1 --x]"), None);
        let old = "Failure [INSTALL_FAILED_VERSION_DOWNGRADE: Downgrade detected]";
        assert_eq!(explain(old), "a newer version of it is installed");
        assert_eq!(
            explain("\nFailure [NEW]\nat x"),
            "Android says: Failure [NEW]"
        );
        assert_eq!(explain(""), "Android says: nothing");
    }

    #[test]
    fn a_bundle_is_staged_without_other_processors_code() {
        let directory = std::env::temp_dir().join(format!("budwood-bundle-{}", std::process::id()));
        fs::create_dir_all(directory.join("in")).unwrap();
        let zip = |bundle: &str, names: &[&str]| {
            for name in names {
                fs::write(directory.join(name), name).unwrap();
            }
            let zipped = Command::new("/usr/bin/zip")
                .args(["-q", bundle])
                .args(names)
                .current_dir(&directory)
                .status();
            assert!(zipped.unwrap().success());
            Staged::new(&directory.join(bundle))
        };
        let names = [
            "base.apk",
            "in/config.arm64_v8a.apk",
            "in/config.x86_64.apk",
            "a.json",
        ];
        let staged = zip("app.XAPK", &names).unwrap();
        let has: Vec<_> = staged
            .apks
            .iter()
            .map(|apk| apk.file_name().unwrap())
            .collect();
        assert_eq!(has, ["base.apk", "config.arm64_v8a.apk"]);
        assert_eq!(staged.paths().len(), 2);
        let copies = staged.directory.clone();
        drop(staged);
        assert!(!copies.exists());
        assert!(zip("more.xapk", &["base.apk", "main.obb"]).is_err());
        assert!(zip("none.apks", &["a.json"]).is_err());

        let alone = Staged::new(&directory.join("base.apk")).unwrap();
        assert_eq!(fs::read(&alone.apks[0]).unwrap(), b"base.apk");
        assert!(Staged::new(&directory.join("a.json")).is_err());
        assert!(Staged::new(&directory.join("gone.apk")).is_err());
        fs::remove_dir_all(&directory).unwrap();
    }
}
