//! Mac apps made of Android's.
//!
//! Such an app is budwood itself, with an Android app's name and icon and the
//! arguments that open it, in a bundle as macOS has apps: so Finder, the Dock
//! and the menu bar take it for what it shows. It uses the Android root it was
//! made from.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::{fs, io};

use crate::labels::Label;
use crate::window::mac_icon;

/// What budwood needs of macOS to run programs.
const ENTITLEMENTS: &str = include_str!("../../../entitlements.plist");
/// What starts the identifiers of the apps made here.
const IDENTIFIER: &str = "io.github.gonokie.budwood.";
/// In the bundle: budwood, its arguments with a NUL after each, the app's name,
/// and the Vulkan library.
const PROGRAM: &str = "Contents/MacOS/budwood";
const ARGUMENTS: &str = "Contents/Resources/arguments";
const NAME: &str = "Contents/Resources/name";
/// Which budwood made it.
const MAKER: &str = "Contents/Resources/maker";
/// Its icon as Android has it, if there was one.
const ICON: &str = "Contents/Resources/icon.png";
const VULKAN: &str = "Contents/Frameworks/libMoltenVK.dylib";
/// The attribute by which macOS knows what was downloaded.
const DOWNLOADED: &CStr = c"com.apple.quarantine";
/// Where Homebrew has that library.
const HOMEBREW: [&str; 2] = [
    "/opt/homebrew/lib/libMoltenVK.dylib",
    "/usr/local/lib/libMoltenVK.dylib",
];

/// What an app needs to start as this budwood did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup {
    /// Android's root.
    pub root: PathBuf,
    /// The Vulkan library.
    pub vulkan: Option<PathBuf>,
    /// The options for the network, if there were any.
    pub network: Vec<OsString>,
}

/// The bundle this budwood is in, if it is in one made here.
fn own() -> Option<PathBuf> {
    let program = std::env::current_exe().ok()?.canonicalize().ok()?;
    let bundle = program.ancestors().nth(3)?;
    (program == bundle.join(PROGRAM) && bundle.join(ARGUMENTS).is_file())
        .then(|| bundle.to_path_buf())
}

/// Whether this budwood is such an app.
pub fn is_own() -> bool {
    own().is_some()
}

/// Its arguments, if it is.
pub fn arguments() -> Option<Vec<OsString>> {
    let arguments = fs::read(own()?.join(ARGUMENTS)).ok()?;
    Some(split(&arguments))
}

/// Its name, if it is.
pub(crate) fn name() -> Option<String> {
    fs::read_to_string(own()?.join(NAME)).ok()
}

/// The Vulkan library to use if none is given: the app's own, or Homebrew's.
pub fn vulkan() -> Option<PathBuf> {
    let own = own().map(|bundle| bundle.join(VULKAN));
    let others = HOMEBREW.iter().map(PathBuf::from);
    own.into_iter().chain(others).find(|path| path.is_file())
}

fn split(arguments: &[u8]) -> Vec<OsString> {
    let mut parts: Vec<_> = arguments.split(|&byte| byte == 0).collect();
    // After the last NUL.
    parts.pop();
    let owned = |part: &[u8]| OsString::from_vec(part.to_vec());
    parts.into_iter().map(owned).collect()
}

/// The arguments that open `package` as `setup` says.
fn join(setup: &Setup, package: &str) -> Vec<u8> {
    let root = [OsStr::new("--root"), setup.root.as_os_str()];
    let app = [OsStr::new("--app"), OsStr::new(package)];
    let network = setup.network.iter().map(OsString::as_os_str);
    let all = root.into_iter().chain(app).chain(network);
    all.flat_map(|part| [part.as_bytes(), b"\0"].concat())
        .collect()
}

/// `text` as XML has it.
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn identifier(package: &str) -> String {
    // One has no underscores.
    format!("{IDENTIFIER}{}", package.replace('_', "-"))
}

/// What macOS shows as it asks the user whether the app may know where the Mac
/// is.
const LOCATION: &str = "The Android app asks where you are. Android asks you too, and keeps \
                        your choice for each of its apps.";

/// And whether it may film.
const CAMERA: &str = "The Android app takes pictures. Android asks you too, and keeps your \
                      choice for each of its apps.";

/// And whether it may listen.
const MICROPHONE: &str = "The Android app records sound. Android asks you too, and keeps your \
                          choice for each of its apps.";

fn info(name: &str, package: &str, has_icon: bool) -> String {
    let name = escape(name);
    let identifier = identifier(package);
    let version = env!("CARGO_PKG_VERSION");
    // Numbers only, as macOS has it.
    let number = version.split('-').next().unwrap_or(version);
    let icon = if has_icon {
        "\n    <key>CFBundleIconFile</key>\n    <string>app.icns</string>"
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>budwood</string>
    <key>CFBundleIdentifier</key>
    <string>{identifier}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>{name}</string>
    <key>CFBundleDisplayName</key>
    <string>{name}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>{number}</string>
    <key>CFBundleVersion</key>
    <string>{number}</string>
    <key>NSMicrophoneUsageDescription</key>
    <string>{MICROPHONE}</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSCameraUsageDescription</key>
    <string>{CAMERA}</string>
    <key>NSLocationUsageDescription</key>
    <string>{LOCATION}</string>
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>{LOCATION}</string>{icon}
</dict>
</plist>
"#
    )
}

/// A name for a file that is `name` as far as one can be.
fn file_name(name: &str, package: &str) -> String {
    let legal = |c: char| if c == '/' || c == ':' { '-' } else { c };
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    let name: String = name
        .trim()
        .trim_start_matches('.')
        .chars()
        .map(legal)
        .collect();
    // 255 bytes is the most, and there is more to come.
    if name.is_empty() || name.len() > 200 {
        package.to_owned()
    } else {
        name
    }
}

/// What the Mac app of one with `name` is called: the Mac has a Clock and a
/// Settings of its own.
fn shown(name: &str) -> String {
    format!("{name} (Android)")
}

/// Whether the app at `path` was made here, of `package`.
fn is_of(path: &Path, package: &str) -> bool {
    let same = format!("<string>{}</string>", identifier(package));
    let info = fs::read_to_string(path.join("Contents/Info.plist"));
    path.join(ARGUMENTS).is_file() && info.is_ok_and(|info| info.contains(&same))
}

/// Where in `directory` the app goes: nothing else is there, or an app made
/// here of the same package.
fn place(directory: &Path, name: &str, package: &str) -> Option<PathBuf> {
    // Two apps may have the same name.
    let names = [
        format!("{}.app", shown(name)),
        format!("{name} ({package}).app"),
    ];
    let mut paths = names.into_iter().map(|name| directory.join(name));
    paths.find(|path| path.symlink_metadata().is_err() || is_of(path, package))
}

/// Takes away the app of `package` in `directory` with the name it had before
/// that said that it is Android's.
fn remove_old(directory: &Path, name: &str, package: &str) {
    let path = directory.join(format!("{name}.app"));
    if is_of(&path, package) {
        // One that stays does no harm.
        let _ = fs::remove_dir_all(path);
    }
}

/// Takes away the Mac app that was made here of `package`, an app of the Android
/// under `root`, if there is one.
pub(crate) fn remove(root: &Path, package: &str) -> Result<(), String> {
    remove_from(&applications()?, root, package)
}

/// `root` as the apps made here name it: from the top, as macOS opens them
/// elsewhere, and in one way only.
fn whole(root: &Path) -> PathBuf {
    let whole = root.canonicalize().or_else(|_| std::path::absolute(root));
    whole.unwrap_or_else(|_| root.to_owned())
}

fn remove_from(directory: &Path, root: &Path, package: &str) -> Result<(), String> {
    let failed = |path: &Path, e| format!("cannot remove {}: {e}", path.display());
    let files = fs::read_dir(directory).map_err(|e| failed(directory, e))?;
    // Whatever it is called: the app may have had another name then.
    for path in files.flatten().map(|file| file.path()) {
        let is_app = path.extension().is_some_and(|kind| kind == "app") && !path.is_symlink();
        if is_app && is_of(&path, package) && runs(&path, root) {
            fs::remove_dir_all(&path).map_err(|e| failed(&path, e))?;
        }
    }
    Ok(())
}

/// Whether the app at `path`, which was made here, is of the Android under
/// `root`.
fn runs(path: &Path, root: &Path) -> bool {
    let arguments = split(&fs::read(path.join(ARGUMENTS)).unwrap_or_default());
    let mut pairs = arguments.windows(2);
    pairs.any(|pair| pair[0] == "--root" && whole(Path::new(&pair[1])) == whole(root))
}

/// What tells the budwood at `program` from others. The one in an app is as
/// the one that made it, though it was signed again.
fn maker(program: &Path) -> Vec<u8> {
    let own = own().and_then(|bundle| fs::read(bundle.join(MAKER)).ok());
    own.unwrap_or_else(|| {
        let program = fs::read(program).unwrap_or_default();
        // FNV-1a.
        let hash = program.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        });
        format!("{hash:016x}").into_bytes()
    })
}

/// The user's own folder of apps, there if it was not.
fn applications() -> Result<PathBuf, String> {
    let home = std::env::home_dir().ok_or("there is no home folder")?;
    let applications = home.join("Applications");
    let failed = |e| format!("cannot make {}: {e}", applications.display());
    fs::create_dir_all(&applications).map_err(failed)?;
    Ok(applications)
}

/// The Mac app of `package`'s app, shown as `label` says: the one there is, or
/// a new one if the budwood at `program`, started as `setup` says, did not make
/// that, or had no Vulkan library or icon for it then.
pub(crate) fn made(
    program: &Path,
    setup: &Setup,
    package: &str,
    label: &Label,
) -> Result<PathBuf, String> {
    /// Two at a time do not both make it.
    static MAKES: Mutex<()> = Mutex::new(());
    let _one = MAKES.lock().unwrap_or_else(PoisonError::into_inner);
    made_in(&applications()?, program, setup, package, label)
}

fn made_in(
    directory: &Path,
    program: &Path,
    setup: &Setup,
    package: &str,
    label: &Label,
) -> Result<PathBuf, String> {
    let setup = &Setup {
        root: whole(&setup.root),
        ..setup.clone()
    };
    let has = |path: &Path, file, what: &[u8]| fs::read(path.join(file)).is_ok_and(|is| is == what);
    let lacks = |path: &Path, file, is_known| is_known && !path.join(file).is_file();
    let name = file_name(&label.name, package);
    match place(directory, &name, package) {
        Some(path)
            if has(&path, MAKER, &maker(program))
                && has(&path, ARGUMENTS, &join(setup, package))
                && !lacks(&path, VULKAN, setup.vulkan.is_some())
                && !lacks(&path, ICON, !label.icon.is_empty()) =>
        {
            Ok(path)
        }
        _ => make(directory, program, setup, package, label),
    }
}

/// Runs one of macOS's own programs.
fn run(program: &str, arguments: &[&OsStr]) -> Result<(), String> {
    let output = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let why = String::from_utf8_lossy(&output.stderr);
        Err(format!("{program} failed: {}", why.trim()))
    }
}

/// Makes a Mac app of `package`'s app, shown as `label` says, in `directory`,
/// from the budwood at `program`. An older one of the same app is replaced.
pub(crate) fn make(
    directory: &Path,
    program: &Path,
    setup: &Setup,
    package: &str,
    label: &Label,
) -> Result<PathBuf, String> {
    let name = file_name(&label.name, package);
    let place = place(directory, &name, package)
        .ok_or_else(|| format!("{} has another {name}", directory.display()))?;
    // Made beside it, so that it is there whole or not at all.
    let new = directory.join(format!(".budwood-{}-{package}", std::process::id()));
    let made = fill(&new, program, setup, package, label).and_then(|()| {
        let failed = |e| format!("cannot write {}: {e}", place.display());
        if place.exists() {
            fs::remove_dir_all(&place).map_err(failed)?;
        }
        fs::rename(&new, &place).map_err(failed)
    });
    if made.is_err() {
        // Its own directory, made above.
        let _ = fs::remove_dir_all(&new);
    }
    made.map(|()| {
        remove_old(directory, &name, package);
        place
    })
}

/// Copies a file of budwood's to `new`, which is not a download, even if
/// budwood was. macOS would not open an app that is, as Apple has not checked
/// it: it was made here.
fn copy(file: &Path, new: &Path) -> io::Result<()> {
    fs::copy(file, new)?;
    // macOS changes no marks of a file that its owner may not write to, as
    // Homebrew's libraries are.
    let mut mode = fs::metadata(new)?.permissions();
    mode.set_mode(mode.mode() | 0o200);
    fs::set_permissions(new, mode)?;
    let path = CString::new(new.as_os_str().as_bytes())?;
    // SAFETY: both strings end with a NUL.
    if unsafe { libc::removexattr(path.as_ptr(), DOWNLOADED.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        // It had no such mark.
        error if error.raw_os_error() == Some(libc::ENOATTR) => Ok(()),
        error => Err(error),
    }
}

fn fill(
    bundle: &Path,
    program: &Path,
    setup: &Setup,
    package: &str,
    label: &Label,
) -> Result<(), String> {
    let failed = |e| format!("cannot write {}: {e}", bundle.display());
    for part in [PROGRAM, ARGUMENTS, VULKAN] {
        let directory = bundle.join(part);
        fs::create_dir_all(directory.parent().expect("in a directory")).map_err(failed)?;
    }
    copy(program, &bundle.join(PROGRAM)).map_err(failed)?;
    if let Some(vulkan) = &setup.vulkan {
        copy(vulkan, &bundle.join(VULKAN)).map_err(failed)?;
        // Signed again, as what is in a bundle has to be.
        let library = bundle.join(VULKAN);
        let sign = ["--force", "--sign", "-"].map(OsStr::new);
        run(
            "/usr/bin/codesign",
            &[&sign[..], &[library.as_os_str()]].concat(),
        )?;
    }
    fs::write(bundle.join(ARGUMENTS), join(setup, package)).map_err(failed)?;
    fs::write(bundle.join(NAME), &label.name).map_err(failed)?;
    fs::write(bundle.join(MAKER), maker(program)).map_err(failed)?;
    let resources = bundle.join("Contents/Resources");
    let has_icon = !label.icon.is_empty() && {
        let picture = bundle.join(ICON);
        let shaped = mac_icon(&label.icon);
        fs::write(&picture, shaped.as_ref().unwrap_or(&label.icon)).map_err(failed)?;
        let icon = resources.join("app.icns");
        let convert = ["-s", "format", "icns", "-z", "512", "512"].map(OsStr::new);
        let files = [picture.as_os_str(), OsStr::new("--out"), icon.as_os_str()];
        // An app with no icon is as good.
        let converted = run("/usr/bin/sips", &[&convert[..], &files].concat());
        converted.is_ok() && icon.is_file()
    };
    let info = info(&shown(&label.name), package, has_icon);
    fs::write(bundle.join("Contents/Info.plist"), info).map_err(failed)?;
    // Not in the bundle, whose contents are signed.
    let entitlements = std::env::temp_dir().join(format!("budwood-{}.plist", std::process::id()));
    fs::write(&entitlements, ENTITLEMENTS).map_err(failed)?;
    let sign = ["--force", "--sign", "-", "--entitlements"].map(OsStr::new);
    let files = [entitlements.as_os_str(), bundle.as_os_str()];
    let signed = run("/usr/bin/codesign", &[&sign[..], &files].concat());
    let _ = fs::remove_file(&entitlements);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_split_as_joined() {
        let setup = Setup {
            root: "/a b/root".into(),
            vulkan: None,
            network: vec!["--no-network".into()],
        };
        let parts = ["--root", "/a b/root", "--app", "c.d", "--no-network"];
        assert_eq!(split(&join(&setup, "c.d")), parts);
        assert_eq!(split(b""), [""; 0]);
    }

    #[test]
    fn a_name_is_one_a_file_can_have() {
        assert_eq!(file_name("Clock", "a.b"), "Clock");
        assert_eq!(file_name(" ../A:b\n", "a.b"), "-A-b");
        assert_eq!(file_name("..", "a.b"), "a.b");
        assert_eq!(file_name(&"x".repeat(201), "a.b"), "a.b");
    }

    #[test]
    fn a_copy_of_a_download_is_none() {
        let directory = std::env::temp_dir().join(format!("budwood-copy-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let [file, new] = ["file", "new"].map(|name| directory.join(name));
        fs::write(&file, "what it has").unwrap();
        // One nobody may write to, as Homebrew's are.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        copy(&file, &new).expect("it needs no mark");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let mark = ["-w", "com.apple.quarantine", "0081;0;Safari;"].map(OsStr::new);
        run("/usr/bin/xattr", &[&mark[..], &[file.as_os_str()]].concat()).unwrap();
        let is_marked = |path: &Path| {
            let print = ["-p", "com.apple.quarantine"].map(OsStr::new);
            run(
                "/usr/bin/xattr",
                &[&print[..], &[path.as_os_str()]].concat(),
            )
            .is_ok()
        };
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        copy(&file, &new).unwrap();
        assert_eq!((is_marked(&file), is_marked(&new)), (true, false));
        assert_eq!(fs::read(&new).unwrap(), b"what it has");
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn an_app_is_made_and_replaced_but_no_other() {
        let directory = std::env::temp_dir().join(format!("budwood-apps-{}", std::process::id()));
        fs::create_dir_all(directory.join("R&D (Android).app/Contents")).unwrap();
        let setup = Setup {
            root: "/root".into(),
            ..Setup::default()
        };
        let label = Label {
            name: "R&D".into(),
            icon: Vec::new(),
        };
        let program = std::env::current_exe().unwrap();
        let make = || make(&directory, &program, &setup, "a.b_c", &label);
        let made = make().unwrap();
        // Another app has the name.
        assert_eq!(made, directory.join("R&D (a.b_c).app"));
        // One of an older budwood.
        let old = directory.join("R&D.app");
        fs::rename(&made, &old).unwrap();
        assert_eq!(make().as_ref(), Ok(&made));
        assert!(!old.exists(), "the new one is in its place");
        // One that is not budwood's.
        fs::create_dir(&old).unwrap();
        assert_eq!(make().as_ref(), Ok(&made), "in the place of the first");
        fs::remove_dir(&old).expect("left alone");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        let info = fs::read_to_string(made.join("Contents/Info.plist")).unwrap();
        assert!(info.contains("<string>R&amp;D (Android)</string>"));
        assert!(info.contains("<string>io.github.gonokie.budwood.a.b-c</string>"));
        let verify = ["--verify", "--strict"].map(OsStr::new);
        let checked = [&verify[..], &[made.as_os_str()]].concat();
        assert_eq!(run("/usr/bin/codesign", &checked), Ok(()));
        // One of another package has a place of its own.
        let other = super::make(&directory, &program, &setup, "x.y", &label);
        assert_eq!(other, Ok(directory.join("R&D (x.y).app")));
        // It is made again only if it would be another.
        let mark = made.join("mark");
        fs::write(&mark, "").unwrap();
        let has = |setup| made_in(&directory, &program, setup, "a.b_c", &label);
        assert_eq!((has(&setup).as_ref(), mark.exists()), (Ok(&made), true));
        let moved = Setup {
            root: "/other".into(),
            ..Setup::default()
        };
        assert_eq!((has(&moved).as_ref(), mark.exists()), (Ok(&made), false));
        // What there was not when it was made, and is there now.
        let with_vulkan = Setup {
            vulkan: Some(program.clone()),
            ..moved.clone()
        };
        let with_icon = Label {
            name: label.name.clone(),
            icon: b"no picture".to_vec(),
        };
        for (setup, label) in [(&with_vulkan, &label), (&with_vulkan, &with_icon)] {
            let has = || made_in(&directory, &program, setup, "a.b_c", label);
            fs::write(&mark, "").unwrap();
            assert_eq!((has().as_ref(), mark.exists()), (Ok(&made), false));
            fs::write(&mark, "").unwrap();
            assert_eq!((has().as_ref(), mark.exists()), (Ok(&made), true));
        }
        // One that has more is as good.
        assert_eq!((has(&moved).as_ref(), mark.exists()), (Ok(&made), true));
        // Only that app goes, and only with its own Android.
        let left = || fs::read_dir(&directory).unwrap().count();
        let before = left();
        let remove = |root: &str, package| remove_from(&directory, Path::new(root), package);
        assert_eq!((remove("/root", "a.b_c"), left()), (Ok(()), before));
        assert_eq!((remove("/other", "a.b"), left()), (Ok(()), before));
        assert_eq!((remove("/other", "a.b_c"), left()), (Ok(()), before - 1));
        assert!(!made.exists());
        // The Android may be named in another way.
        let there = directory.join("root");
        fs::create_dir(&there).unwrap();
        let linked = directory.join("linked");
        std::os::unix::fs::symlink(&there, &linked).unwrap();
        let named = Setup {
            root: linked.clone(),
            ..Setup::default()
        };
        assert_eq!(has(&named).as_ref(), Ok(&made));
        let arguments = split(&fs::read(made.join(ARGUMENTS)).unwrap());
        assert_eq!(Path::new(&arguments[1]), there.canonicalize().unwrap());
        assert_eq!(remove_from(&directory, &linked, "a.b_c"), Ok(()));
        assert!(!made.exists());
        assert!(whole(Path::new("not/there")).is_absolute());
        fs::remove_dir_all(&directory).unwrap();
    }
}
