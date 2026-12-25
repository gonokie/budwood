//! What apps may do: Android's own permissions, which its package service keeps.
//!
//! Only those that an app has to be given are here. Android gives it the others
//! as it is installed. The service's description of an app has them, and its
//! commands `grant` and `revoke` change them. Both are Android 16's.

use std::sync::Arc;

use crate::installs::{NOTHING, Packages, explain};
use crate::transactions::Composer;

/// Something that an app asks to be let do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    /// Its name, such as `android.permission.CAMERA`.
    pub name: String,
    /// Whether the app may.
    pub is_given: bool,
    /// Whether Android lets nobody change that.
    pub is_fixed: bool,
}

/// What a list of them begins with, and what each line of it has.
const LIST: &str = "runtime permissions:";
const GIVEN: &str = ": granted=";
const FIXED: [&str; 2] = ["SYSTEM_FIXED", "POLICY_FIXED"];

/// Those that mean nothing for an app made for this version of Android or a
/// newer one, which Android's own settings do not show either.
const OLD: [(&str, u32); 2] = [
    ("android.permission.READ_EXTERNAL_STORAGE", 33),
    ("android.permission.WRITE_EXTERNAL_STORAGE", 30),
];
const MADE_FOR: &str = "targetSdk=";

/// Reads what the package service describes an app with.
fn read(described: &str) -> Vec<Permission> {
    let mut found: Vec<Permission> = Vec::new();
    let mut is_listed = false;
    let version = described.split_once(MADE_FOR).map(|(_, rest)| rest);
    let version = version.and_then(|rest| rest.split_whitespace().next());
    let version: u32 = version.and_then(|n| n.parse().ok()).unwrap_or(0);
    let is_old = |name: &str| {
        OLD.iter()
            .any(|(old, since)| *old == name && version >= *since)
    };
    for line in described.lines().map(str::trim) {
        let permission = line.split_once(GIVEN).filter(|_| is_listed);
        let Some((name, more)) = permission else {
            is_listed = line == LIST;
            continue;
        };
        // An app that shares its user with others has the user's.
        if !is_old(name) && found.iter().all(|other| other.name != name) {
            let flags = more.split_once("flags=[").map_or("", |(_, flags)| flags);
            let mut flags = flags.split(['|', ']', ' ']);
            found.push(Permission {
                name: name.to_owned(),
                is_given: more.starts_with("true"),
                is_fixed: flags.any(|flag| FIXED.contains(&flag)),
            });
        }
    }
    found
}

/// What `package` asks for. It waits for Android.
pub(crate) fn of(composer: Arc<Composer>, package: &str) -> Result<Vec<Permission>, String> {
    let described = Packages(composer).describe(package)?;
    if !described.contains(&format!("Package [{package}]")) {
        return Err(format!("{package} is not installed"));
    }
    Ok(read(&described))
}

/// Lets `package` do all that `names` say, or no longer. It waits for Android,
/// which ends an app that something is taken from.
pub(crate) fn change(
    composer: &Arc<Composer>,
    package: &str,
    names: &[String],
    gives: bool,
) -> Result<(), String> {
    // The commands would change more than these.
    let known = of(Arc::clone(composer), package)?;
    let packages = Packages(Arc::clone(composer));
    for name in names {
        let known = known.iter().find(|known| known.name == *name);
        let known = known.ok_or_else(|| format!("the app does not ask for {name}"))?;
        if known.is_given == gives {
            continue;
        }
        if known.is_fixed {
            return Err("Android does not let this be changed".into());
        }
        let command = if gives { "grant" } else { "revoke" };
        let said = packages.say(&[command, "--user", "0", package, name], NOTHING.as_ref())?;
        // It has nothing to say if it worked.
        if !said.is_empty() {
            return Err(explain(&said));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_are_read() {
        let described = "\
Packages:
  Package [a.b] (1234):
    versionCode=1 minSdk=21 targetSdk=32
    requested permissions:
      android.permission.INTERNET
    install permissions:
      android.permission.INTERNET: granted=true
    User 0: installed=true
      runtime permissions:
        android.permission.CAMERA: granted=false, flags=[ USER_SET|USER_SENSITIVE_WHEN_GRANTED]
        android.permission.READ_CONTACTS: granted=true, flags=[ SYSTEM_FIXED|GRANTED_BY_DEFAULT]
        android.permission.READ_EXTERNAL_STORAGE: granted=true
        android.permission.WRITE_EXTERNAL_STORAGE: granted=true
      disabledComponents:
Shared users:
      runtime permissions:
        android.permission.CAMERA: granted=true, flags=[ ]
        android.permission.SEND_SMS: granted=true
";
        let found = read(described);
        let found: Vec<_> = found
            .iter()
            .map(|one| (one.name.as_str(), one.is_given, one.is_fixed))
            .collect();
        assert_eq!(
            found,
            [
                ("android.permission.CAMERA", false, false),
                ("android.permission.READ_CONTACTS", true, true),
                ("android.permission.READ_EXTERNAL_STORAGE", true, false),
                ("android.permission.SEND_SMS", true, false),
            ]
        );
        assert_eq!(read(""), []);
    }
}
