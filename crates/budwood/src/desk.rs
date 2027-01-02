//! What a program with windows of its own needs, to show and open the apps of
//! an Android that budwood runs.
//!
//! It does not run Android itself. It starts the budwood program for that
//! ([`Desk::program`]), or joins the one that another app started, and asks it.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

pub use crate::apps::{Launcher, OnDone, OnInstall, OnLauncher, OnPermissions};
pub use crate::bundle::Setup;
pub use crate::labels::Label;
pub use crate::permissions::Permission;

use crate::apps::Manage as _;
use crate::window::far;
use crate::{bundle, labels, serving};

/// How often the launcher is asked for an app's name, and how long apart: it
/// comes to one only some time after Android has started, or got it.
const TRIES: u32 = 60;
const APART: Duration = Duration::from_millis(500);

/// What a program without windows waits for.
enum Told {
    /// Android has started.
    Up,
    /// It did what it was asked, or not, and why.
    Installed(Result<(), String>),
    /// What opens an app, if Android says.
    Opens(Option<Option<Launcher>>),
    /// It has ended, and why.
    Ended(String),
}

/// Who is told that Android has started. One waits for that at a time.
static WAITS: Mutex<Option<Sender<Told>>> = Mutex::new(None);

fn is_up() {
    let waits = WAITS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(waits) = &*waits {
        // One that waits no longer needs not know.
        let _ = waits.send(Told::Up);
    }
}

/// The Android that is shown, and what runs it.
#[derive(Debug, Clone)]
pub struct Desk {
    /// How it starts.
    pub setup: Setup,
    /// The budwood program, which is signed for macOS to let it run others.
    pub program: PathBuf,
    /// How often the Mac's screen shows something new, in a second.
    pub hertz: u16,
}

impl Desk {
    /// Joins Android, which is started if it does not run, and stays with it
    /// for as long as it runs. `on_up` is called once Android has started, and
    /// must not wait. Gives why this cannot go on.
    pub fn join(&self, on_up: fn()) -> String {
        let arguments = self.arguments();
        far::join(&self.setup, &self.program, self.hertz, &arguments, on_up)
    }

    /// The refresh rate of the Mac's screen, for [`Desk::hertz`].
    #[must_use]
    pub fn screen_hertz() -> u16 {
        crate::window::hertz()
    }

    /// Joins Android as [`Desk::join`] does, and has `ask` ask it for something
    /// once it has started. Gives the answer, without waiting for more. Only
    /// for a program that has not joined, and once in it.
    fn ask_once<T>(
        &self,
        ask: impl Fn(Sender<Told>),
        answer: impl Fn(Told) -> Option<Result<T, String>>,
    ) -> Result<T, String> {
        let (tell, told) = channel();
        *WAITS.lock().unwrap_or_else(PoisonError::into_inner) = Some(tell.clone());
        let (desk, ends) = (self.clone(), tell.clone());
        std::thread::spawn(move || ends.send(Told::Ended(desk.join(is_up))));
        loop {
            match told.recv().map_err(|e| e.to_string())? {
                Told::Up => ask(tell.clone()),
                Told::Ended(why) => return Err(why),
                other => {
                    if let Some(answer) = answer(other) {
                        return answer;
                    }
                    std::thread::sleep(APART);
                    ask(tell.clone());
                }
            }
        }
    }

    /// The whole paths of `apks`, the parts of an app, for
    /// [`Desk::install_now`], or why one cannot be installed.
    pub fn parts(apks: &[PathBuf]) -> Result<Vec<String>, String> {
        apks.iter().map(|apk| part(apk)).collect()
    }

    /// Has Android install the app whose parts are at `apks`, starts it for that
    /// if it does not run, and waits until it has. Gives the app's package. For
    /// a program that has not joined.
    pub fn install_now(&self, apks: &[String]) -> Result<String, String> {
        let before = installed(&self.setup.root);
        self.ask_once(
            |tell| {
                let on_install = move |done| {
                    let _ = tell.send(Told::Installed(done));
                };
                self.install(apks.to_vec(), Box::new(on_install));
            },
            |told| match told {
                Told::Installed(done) => {
                    Some(done.map_err(|why| format!("cannot install the app: {why}")))
                }
                _ => None,
            },
        )?;
        let after = installed(&self.setup.root);
        let new = after.difference(&before).next();
        let package = new.and_then(|folder| package(folder));
        package.ok_or_else(|| "Android does not say which app it installed".into())
    }

    /// Makes a Mac app of `package`'s app in the user's folder of apps, if it is
    /// not there, and gives where it is. Android is started if it has to say
    /// what the app is called. For a program that has not joined.
    pub fn make_app(&self, package: &str) -> Result<PathBuf, String> {
        let label = match self.label(package, None) {
            Some(label) => label,
            None => self.ask_label(package)?,
        };
        bundle::made(&self.program, &self.setup, package, &label)
    }

    fn ask_label(&self, package: &str) -> Result<Label, String> {
        let tries = std::cell::Cell::new(0);
        self.ask_once(
            |tell| {
                let on_launcher = move |what| {
                    let _ = tell.send(Told::Opens(what));
                };
                self.launcher(package, Box::new(on_launcher));
            },
            |told| {
                tries.set(tries.get() + 1);
                let label = match told {
                    Told::Opens(Some(Some(launcher))) => self.label(package, Some(&launcher)),
                    Told::Opens(Some(None)) => {
                        return Some(Err(format!("{package} is not installed, or does not open")));
                    }
                    _ => None,
                };
                let is_last = tries.get() == TRIES;
                let unnamed = || Err(format!("Android does not say what {package} is called"));
                label.map(Ok).or_else(|| is_last.then(unnamed))
            },
        )
    }

    /// What budwood is started with.
    fn arguments(&self) -> Vec<OsString> {
        let mut arguments = vec!["--root".into(), self.setup.root.clone().into()];
        if let Some(vulkan) = &self.setup.vulkan {
            arguments.extend(["--vulkan".into(), vulkan.clone().into()]);
        }
        arguments.extend(self.setup.network.iter().cloned());
        arguments.push("--window".into());
        arguments
    }

    /// Asks what opens the app `package`. Only once this has joined.
    pub fn launcher(&self, package: &str, on_launcher: OnLauncher) {
        far::far().launcher(package, on_launcher);
    }

    /// Has Android install the app whose parts are at `apks`. Only once this
    /// has joined.
    pub fn install(&self, apks: Vec<String>, on_install: OnInstall) {
        far::far().install(apks, on_install);
    }

    /// Has Android remove the app `package`, with its data, unless it came with
    /// Android. Only once this has joined.
    pub fn remove(&self, package: &str, on_done: OnDone) {
        far::far().remove(package.to_owned(), on_done);
    }

    /// Takes away the Mac app that [`Desk::open`] made for `package`, if it did.
    pub fn forget(&self, package: &str) -> Result<(), String> {
        bundle::remove(&self.setup.root, package)
    }

    /// Asks what the app `package` asks to be let do. Android gives it the rest
    /// by itself. Only once this has joined.
    pub fn permissions(&self, package: &str, on_permissions: OnPermissions) {
        far::far().permissions(package.to_owned(), on_permissions);
    }

    /// Lets the app `package` do what the permissions `names` say, or no
    /// longer. Android ends an app that something is taken from. Only once this
    /// has joined.
    pub fn permit(&self, package: &str, names: Vec<String>, gives: bool, on_done: OnDone) {
        far::far().permit(package.to_owned(), names, gives, on_done);
    }

    /// What the app `package` is called, and its icon, if that is known.
    #[must_use]
    pub fn label(&self, package: &str, launcher: Option<&Launcher>) -> Option<Label> {
        labels::find(&self.setup.root, package, launcher)
    }

    /// Opens `package`'s app as a Mac app, shown as `label` says, which is made
    /// in the user's folder of apps if it is not there.
    pub fn open(&self, package: &str, label: &Label) -> Result<(), String> {
        let path = bundle::made(&self.program, &self.setup, package, label)?;
        let status = Command::new("/usr/bin/open")
            .arg(&path)
            .status()
            .map_err(|e| e.to_string())?;
        let failed = || format!("macOS does not open {}", path.display());
        status.success().then_some(()).ok_or_else(failed)
    }

    /// A name for this Android, which no other on the Mac has.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        serving::name(&self.setup.root)
    }

    /// Where the budwood that runs it writes what happens.
    #[must_use]
    pub fn log(&self) -> Option<PathBuf> {
        far::log(&self.setup.root)
    }
}

/// The whole path of `apk`, a part of an app, as another program is to read it.
fn part(apk: &Path) -> Result<String, String> {
    /// What some sites have all parts of an app in.
    const ALL: [&str; 3] = ["apkm", "apks", "xapk"];
    let failed = |why: &dyn std::fmt::Display| format!("cannot install {}: {why}", apk.display());
    let extension = apk.extension().unwrap_or_default();
    if ALL.iter().any(|all| extension.eq_ignore_ascii_case(all)) {
        return Err(failed(
            &"it has an app's parts in it. Unpack it, and give the APKs",
        ));
    }
    let path = apk.canonicalize().map_err(|e| failed(&e))?;
    if !path.is_file() {
        return Err(failed(&"it is no file"));
    }
    std::fs::File::open(&path).map_err(|e| failed(&e))?;
    let path = path.into_os_string().into_string();
    path.map_err(|_| failed(&"its name is no text"))
}

/// The folders of the apps that were installed in the Android under `root`. One
/// that is installed again gets another.
fn installed(root: &Path) -> BTreeSet<String> {
    let inside = |folder: PathBuf| std::fs::read_dir(folder).into_iter().flatten().flatten();
    inside(root.join("data/app"))
        .flat_map(|folder| inside(folder.path()))
        .filter_map(|folder| folder.file_name().into_string().ok())
        .collect()
}

/// The package whose app is in `folder`, which Android calls so and 16 bytes of
/// chance in Base64.
fn package(folder: &str) -> Option<String> {
    const CHANCE: usize = 24;
    let (package, chance) = folder.split_at_checked(folder.len().checked_sub(CHANCE + 1)?)?;
    (chance.starts_with('-') && !package.is_empty()).then(|| package.to_owned())
}

/// The bundle identifier of the Mac app that [`Desk::open`] makes for `package`.
#[must_use]
pub fn identifier(package: &str) -> String {
    bundle::identifier(package)
}

/// Whether there is an Android under `root`.
#[must_use]
pub fn is_android(root: &Path) -> bool {
    crate::android::is_android_root(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_that_was_installed_is_known_by_its_folder() {
        let root = crate::testing::TempDir::new("desk-installed");
        assert!(installed(&root).is_empty());
        let new = "a.b_c-SRIYH9Ie4ClMOIy_mx1s-A==";
        let folder = root.join("data/app/~~0mrSyTzKwzZG21WFFTZW_A==").join(new);
        std::fs::create_dir_all(folder).unwrap();
        assert_eq!(installed(&root), BTreeSet::from([new.to_owned()]));
        assert_eq!(package(new).as_deref(), Some("a.b_c"));
        for other in [
            "",
            "a.b",
            "-SRIYH9Ie4ClMOIy_mx1s-A==",
            "é-SRIYH9Ie4ClMOIy_mx1s-A=",
        ] {
            assert_eq!(package(other), None, "{other}");
        }
    }

    #[test]
    fn parts_are_files_named_from_the_top() {
        let folder = crate::testing::TempDir::new("desk-parts");
        let apk = folder.join("a.apk");
        assert!(part(&apk).is_err(), "not there");
        std::fs::write(&apk, "").unwrap();
        let whole = apk.canonicalize().unwrap();
        assert_eq!(part(&folder.join("./a.apk")).map(PathBuf::from), Ok(whole));
        assert!(part(&folder).is_err(), "a folder");
        let all = folder.join("a.XAPK");
        std::fs::write(&all, "").unwrap();
        assert!(part(&all).unwrap_err().contains("Unpack"));
    }

    #[test]
    fn budwood_is_started_with_what_it_needs() {
        let desk = Desk {
            setup: Setup {
                root: "/root".into(),
                vulkan: Some("/v".into()),
                network: vec!["--no-network".into()],
            },
            program: "/budwood".into(),
            hertz: 60,
        };
        let expected = [
            "--root",
            "/root",
            "--vulkan",
            "/v",
            "--no-network",
            "--window",
        ];
        assert_eq!(desk.arguments(), expected);
    }
}
