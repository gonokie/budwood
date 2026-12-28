//! What a program with windows of its own needs, to show and open the apps of
//! an Android that budwood runs.
//!
//! It does not run Android itself. It starts the budwood program for that
//! ([`Desk::program`]), or joins the one that another app started, and asks it.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

pub use crate::apps::{Launcher, OnDone, OnInstall, OnLauncher, OnPermissions};
pub use crate::bundle::Setup;
pub use crate::labels::Label;
pub use crate::permissions::Permission;

use crate::apps::Manage as _;
use crate::window::far;
use crate::{bundle, labels, serving};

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
