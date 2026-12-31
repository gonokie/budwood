//! Installs apps: an APK, or the parts of one.
//!
//! Android's package service reads them from where they are ([`install`]). It is
//! called as `cmd package` would call it, whose commands and answers these are.
//!
//! The call and its layout are Android 16's.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::channel;

use lx::binder::host::OnReply;
use lx::binder::parcel::Parcel;
use lx::errno::Errno;
use lx::fs::{Description, OpenFile};

use crate::transactions::Composer;

/// `IBinder.SHELL_COMMAND_TRANSACTION`.
const SHELL_COMMAND: u32 = u32::from_be_bytes(*b"_CMD");
/// `IBinder.DUMP_TRANSACTION`.
const DUMP: u32 = u32::from_be_bytes(*b"_DMP");
/// The most that is read of an answer.
const LONGEST: usize = 1 << 20;
/// What Android says of an app it does not install, and what that means.
const REASONS: [(&str, &str); 7] = [
    (
        "NO_MATCHING_ABIS",
        "it has no code for 64-bit ARM, which the Mac's processor needs",
    ),
    (
        "UPDATE_INCOMPATIBLE",
        "it is installed already, signed with another key",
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

/// What starts it: an app that is there is replaced, and keeps its data, and one
/// that is only for tests is taken too, as Android Studio makes them.
const CREATE: [&str; 3] = ["install-create", "-r", "-t"];

/// Android's package service, as its command has it.
pub(crate) struct Packages(pub(crate) Arc<Composer>);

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

/// Has a service do what `arguments` say, with `input`, by a call that `ask`
/// makes, and waits for what it says.
fn say(
    arguments: &[&str],
    input: &Path,
    ask: impl FnOnce(u32, Parcel, OnReply),
) -> Result<String, String> {
    let failed = |e: Errno| format!("budwood cannot ask Android: {e:?}");
    let input = OpenFile::from_host_path(b"", input).map_err(failed)?;
    let output = OpenFile::memfd(b"budwood", 0o600, 0).map_err(failed)?;
    let output = Arc::new(Description::from(output));
    let call = command(arguments, input, &output);
    answer(&output, |on_reply| ask(SHELL_COMMAND, call, on_reply))
}

/// Has `ask` make a call, waits until it is done, and reads what the service
/// wrote to `output`.
fn answer(output: &Arc<Description>, ask: impl FnOnce(OnReply)) -> Result<String, String> {
    let failed = |e: Errno| format!("budwood cannot ask Android: {e:?}");
    let (tell, told) = channel();
    ask(Box::new(move |reply: Option<(&[u8], &_)>| {
        let _ = tell.send(reply.is_some());
        Parcel::new()
    }));
    if told.recv() != Ok(true) {
        return Err("Android does not answer".into());
    }
    let mut said = vec![0; LONGEST];
    let output = output.host_or(Errno::EBADF).map_err(failed)?;
    let len = output.pread(&mut said, 0).map_err(failed)?;
    said.truncate(len);
    Ok(String::from_utf8_lossy(&said).trim().to_owned())
}

/// Has Android's service for what apps do run a command, as `cmd activity`
/// would, and waits for that.
pub(crate) fn activity(composer: &Arc<Composer>, arguments: &[&str]) -> Result<String, String> {
    say(arguments, NOTHING.as_ref(), |code, call, on_reply| {
        composer.ask_activities(code, call, on_reply);
    })
}

impl Packages {
    /// Runs a command, and waits for what it says of its success.
    fn run(&self, arguments: &[&str], input: &Path) -> Result<String, String> {
        let said = self.say(arguments, input)?;
        if said.starts_with("Success") {
            Ok(said)
        } else {
            Err(explain(&said))
        }
    }

    /// Runs a command, and waits for what it says.
    pub(crate) fn say(&self, arguments: &[&str], input: &Path) -> Result<String, String> {
        say(arguments, input, |code, call, on_reply| {
            self.0.ask_packages(code, call, on_reply);
        })
    }

    /// What the service tells of `package`, for people to read.
    pub(crate) fn describe(&self, package: &str) -> Result<String, String> {
        let failed = |e: Errno| format!("budwood cannot ask Android: {e:?}");
        let output = OpenFile::memfd(b"budwood", 0o600, 0).map_err(failed)?;
        let output = Arc::new(Description::from(output));
        let mut call = Parcel::new();
        call.file(Arc::clone(&output)).i32(1).string(Some(package));
        answer(&output, |on_reply| {
            self.0.ask_packages(DUMP, call, on_reply);
        })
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
pub(crate) const NOTHING: &str = "/dev/null";

/// Has Android install the app whose APKs are `paths`, and waits for that. Why
/// it did not, otherwise.
pub(crate) fn install(composer: Arc<Composer>, paths: &[String]) -> Result<(), String> {
    let packages = Packages(composer);
    let made = packages.run(&CREATE, NOTHING.as_ref())?;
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

/// Has Android remove the app `package`, with its data, and waits for that. Why
/// it did not, otherwise.
pub(crate) fn remove(composer: Arc<Composer>, package: &str) -> Result<(), String> {
    let packages = Packages(composer);
    // Of one that came with Android, only its newer version would go.
    let others = packages.say(&["list", "packages", "-3"], NOTHING.as_ref())?;
    if !has(&others, package) {
        return Err("it came with Android, or is not there".into());
    }
    packages
        .run(&["uninstall", package], NOTHING.as_ref())
        .map(drop)
}

/// Whether `package` is in `list`, which has a line for each.
fn has(list: &str, package: &str) -> bool {
    let named = |line: &str| line.trim().strip_prefix("package:") == Some(package);
    list.lines().any(named)
}

/// The number in `Success: created install session [1]`.
fn session(made: &str) -> Option<&str> {
    let (_, number) = made.split_once('[')?;
    let (number, _) = number.split_once(']')?;
    number
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then_some(number)
}

/// Why an app was not installed, where Android `said` so.
pub(crate) fn explain(said: &str) -> String {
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
    fn an_app_is_found_by_its_whole_name() {
        let list = "package:a.bc\npackage:a.b.c\n";
        assert!(has(list, "a.b.c"));
        for other in ["a.b", "b.c", "", "package:a.bc"] {
            assert!(!has(list, other), "{other}");
        }
    }

    #[test]
    fn answers_are_read() {
        let made = "Success: created install session [1520]";
        assert_eq!(session(made), Some("1520"));
        assert_eq!(session("Success"), None);
        assert_eq!(session("[-1 --x]"), None);
        let old = "Failure [INSTALL_FAILED_VERSION_DOWNGRADE: Downgrade detected]";
        assert_eq!(explain(old), "a newer version of it is installed");
        let other = "Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE: signatures do not match]";
        assert_eq!(
            explain(other),
            "it is installed already, signed with another key"
        );
        assert_eq!(
            explain("\nFailure [NEW]\nat x"),
            "Android says: Failure [NEW]"
        );
        assert_eq!(explain(""), "Android says: nothing");
    }
}
