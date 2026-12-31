//! Android's `/data`, laid out as init and vold lay it out at boot.
//!
//! On a device, init's `post-fs-data` trigger makes `/data`'s directories,
//! each with its mode and owner, and its `init_user0` has vold prepare user
//! 0's storage: `/data/user/0`, where `/data/data` is bound, and the rest.
//! installd and system_server expect all of it. budwood plays that part of
//! init's: it makes, in a root's `/data`, what the image's own `.rc` files
//! make there in `post-fs-data`, in their order, then what vold makes for
//! user 0, and a directory for each APEX's data. As init does, it gives a directory that is there already the
//! mode and owner it should have, and leaves what is in it. And it gives what init mounts there: `/data/user/0`, and `/data_mirror`.
//!
//! Owners are Android's users, by name in the `.rc` files: [`aid`] has
//! every one the image's bionic knows. A name it does not know leaves the
//! directory root's.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lx::fs::{IdMap, Tmpfs};

/// A directory to make, as a `.rc` file's `mkdir` makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mkdir {
    /// Its guest path, under `/data`.
    pub path: String,
    /// Its mode.
    pub mode: u32,
    /// Its owner, by Android's user name.
    pub user: String,
    /// Its group, by name.
    pub group: String,
}

impl Mkdir {
    fn new(path: &str, mode: u32, user: &str, group: &str) -> Self {
        Self {
            path: path.to_owned(),
            mode,
            user: user.to_owned(),
            group: group.to_owned(),
        }
    }
}

/// Where user 0's app data is, and the directory bound there.
pub const USER_0: &str = "/data/user/0";
/// The directory bound at [`USER_0`].
pub const DATA_DATA: &str = "/data/data";

/// Android's users and groups, by name, as the image's bionic gives them
/// (`android_filesystem_config.h`), in order.
const AIDS: [(&str, u32); 113] = [
    ("root", 0),
    ("system", 1000),
    ("radio", 1001),
    ("bluetooth", 1002),
    ("graphics", 1003),
    ("input", 1004),
    ("audio", 1005),
    ("camera", 1006),
    ("log", 1007),
    ("compass", 1008),
    ("mount", 1009),
    ("wifi", 1010),
    ("adb", 1011),
    ("install", 1012),
    ("media", 1013),
    ("dhcp", 1014),
    ("sdcard_rw", 1015),
    ("vpn", 1016),
    ("keystore", 1017),
    ("usb", 1018),
    ("drm", 1019),
    ("mdnsr", 1020),
    ("gps", 1021),
    ("media_rw", 1023),
    ("mtp", 1024),
    ("drmrpc", 1026),
    ("nfc", 1027),
    ("sdcard_r", 1028),
    ("clat", 1029),
    ("loop_radio", 1030),
    ("mediadrm", 1031),
    ("package_info", 1032),
    ("sdcard_pics", 1033),
    ("sdcard_av", 1034),
    ("sdcard_all", 1035),
    ("logd", 1036),
    ("shared_relro", 1037),
    ("dbus", 1038),
    ("tlsdate", 1039),
    ("mediaex", 1040),
    ("audioserver", 1041),
    ("metrics_coll", 1042),
    ("metricsd", 1043),
    ("webserv", 1044),
    ("debuggerd", 1045),
    ("mediacodec", 1046),
    ("cameraserver", 1047),
    ("firewall", 1048),
    ("trunks", 1049),
    ("nvram", 1050),
    ("dns", 1051),
    ("dns_tether", 1052),
    ("webview_zygote", 1053),
    ("vehicle_network", 1054),
    ("media_audio", 1055),
    ("media_video", 1056),
    ("media_image", 1057),
    ("tombstoned", 1058),
    ("media_obb", 1059),
    ("ese", 1060),
    ("ota_update", 1061),
    ("automotive_evs", 1062),
    ("lowpan", 1063),
    ("hsm", 1064),
    ("reserved_disk", 1065),
    ("statsd", 1066),
    ("incidentd", 1067),
    ("secure_element", 1068),
    ("lmkd", 1069),
    ("llkd", 1070),
    ("iorapd", 1071),
    ("gpu_service", 1072),
    ("network_stack", 1073),
    ("gsid", 1074),
    ("fsverity_cert", 1075),
    ("credstore", 1076),
    ("external_storage", 1077),
    ("ext_data_rw", 1078),
    ("ext_obb_rw", 1079),
    ("context_hub", 1080),
    ("virtualizationservice", 1081),
    ("artd", 1082),
    ("uwb", 1083),
    ("thread_network", 1084),
    ("diced", 1085),
    ("dmesgd", 1086),
    ("jc_weaver", 1087),
    ("jc_strongbox", 1088),
    ("jc_identitycred", 1089),
    ("sdk_sandbox", 1090),
    ("security_log_writer", 1091),
    ("prng_seeder", 1092),
    ("uprobestats", 1093),
    ("cros_ec", 1094),
    ("mmd", 1095),
    ("update_engine_log", 1096),
    ("shell", 2000),
    ("cache", 2001),
    ("diag", 2002),
    ("net_bt_admin", 3001),
    ("net_bt", 3002),
    ("inet", 3003),
    ("net_raw", 3004),
    ("net_admin", 3005),
    ("net_bw_stats", 3006),
    ("net_bw_acct", 3007),
    ("readproc", 3009),
    ("wakelock", 3010),
    ("uhid", 3011),
    ("readtracefs", 3012),
    ("everybody", 9997),
    ("misc", 9998),
    ("nobody", 9999),
];

/// The ID of Android's user or group `name`, as the image's bionic gives
/// it.
pub fn aid(name: &str) -> Option<u32> {
    AIDS.iter().find(|(n, _)| *n == name).map(|&(_, id)| id)
}

/// The commands of a `.rc` file's plain `trigger` sections, in order, each
/// as its words. A trigger that also waits on a property is left out:
/// it runs only when the property says so.
pub fn commands<'a>(rc: &'a str, trigger: &str) -> Vec<Vec<&'a str>> {
    let mut in_section = false;
    let mut commands = Vec::new();
    for line in rc.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first().copied() {
            Some("on") => in_section = words[1..] == [trigger],
            Some("service" | "import") => in_section = false,
            Some(_) if in_section => commands.push(words),
            _ => {}
        }
    }
    commands
}

/// The directories `commands` make under `top`. A `mkdir` gives a path,
/// then optionally a mode (octal), a user and a group (`root`, as init
/// takes them, if left out), and then options (`encryption=`), which say
/// nothing to budwood.
fn mkdirs_under(commands: &[Vec<&str>], top: &str) -> Vec<Mkdir> {
    let mkdir = |words: &Vec<&str>| {
        let (&"mkdir", path) = (words.first()?, words.get(1)?) else {
            return None;
        };
        path.strip_prefix(top)?.strip_prefix('/')?;
        let mode = words
            .get(2)
            .and_then(|m| u32::from_str_radix(m, 8).ok())
            .unwrap_or(0o755);
        let user = words.get(3).copied().unwrap_or("root");
        let group = words.get(4).copied().unwrap_or(user);
        Some(Mkdir::new(path.trim_end_matches('/'), mode, user, group))
    };
    commands.iter().filter_map(mkdir).collect()
}

/// Where init mounts a second view of the apps' data. Zygote hides
/// `/data/user` and the like from each app, and binds back the app's own
/// directories from here.
pub const MIRROR: &str = "/data_mirror";

/// What `commands` bind under [`MIRROR`], as (source, mount point).
fn mirrored<'a>(commands: &[Vec<&'a str>]) -> Vec<(&'a str, &'a str)> {
    let bind = |words: &Vec<&'a str>| match words[..] {
        ["mount", _, source, at, "bind", ..] => {
            at.strip_prefix(MIRROR)?.strip_prefix('/')?;
            Some((source, at))
        }
        _ => None,
    };
    commands.iter().filter_map(bind).collect()
}

/// What vold makes for user 0 as init runs `init_user0`: its device- and
/// credential-encrypted storage, in the order vold makes it.
pub fn user_0() -> Vec<Mkdir> {
    vec![
        Mkdir::new("/data/system/users", 0o775, "system", "system"),
        Mkdir::new("/data/system/users/0", 0o700, "system", "system"),
        Mkdir::new("/data/misc/profiles", 0o771, "system", "system"),
        Mkdir::new("/data/misc/profiles/cur", 0o771, "system", "system"),
        Mkdir::new("/data/misc/profiles/cur/0", 0o771, "system", "system"),
        Mkdir::new("/data/system_de/0", 0o770, "system", "system"),
        Mkdir::new("/data/misc_de/0", 0o1771, "system", "misc"),
        Mkdir::new("/data/user_de/0", 0o771, "system", "system"),
        Mkdir::new("/data/system_ce/0", 0o770, "system", "system"),
        Mkdir::new("/data/misc_ce/0", 0o1771, "system", "misc"),
        Mkdir::new("/data/media", 0o770, "media_rw", "media_rw"),
        Mkdir::new("/data/media/0", 0o770, "media_rw", "media_rw"),
        Mkdir::new(DATA_DATA, 0o771, "system", "system"),
        Mkdir::new(USER_0, 0o771, "system", "system"),
    ]
}

/// The modules' own directories, for the APEXes named `apexes`: init makes
/// each its `/data/misc/apexdata` as it activates them, and vold's
/// `vold_prepare_subdirs` the rest, in user 0's storage, with those of a
/// few services.
pub fn module_data<'a>(apexes: &(impl Iterator<Item = &'a str> + Clone)) -> Vec<Mkdir> {
    let mut mkdirs = Vec::new();
    for storage in ["/data/misc", "/data/misc_de/0", "/data/misc_ce/0"] {
        let apexdata = format!("{storage}/apexdata");
        mkdirs.push(Mkdir::new(&apexdata, 0o711, "root", "root"));
        for apex in apexes.clone() {
            let path = format!("{apexdata}/{apex}");
            mkdirs.push(Mkdir::new(&path, 0o771, "root", "system"));
        }
        if storage == "/data/misc" {
            continue;
        }
        let sandbox = format!("{storage}/sdksandbox");
        mkdirs.push(Mkdir::new(&sandbox, 0o771, "system", "system"));
        for name in ["vold", "storaged", "rollback", "apexrollback"] {
            let path = format!("{storage}/{name}");
            mkdirs.push(Mkdir::new(&path, 0o700, "root", "root"));
        }
    }
    mkdirs.extend([
        Mkdir::new("/data/misc_ce/0/checkin", 0o770, "system", "cache"),
        Mkdir::new("/data/system_ce/0/backup", 0o700, "system", "system"),
        Mkdir::new("/data/system_ce/0/backup_stage", 0o700, "system", "system"),
    ]);
    mkdirs
}

/// The `.rc` files of the image at `root` in the order init reads them:
/// its own `init.rc`, then each init directory's files by name.
pub fn rc_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![root.join("system/etc/init/hw/init.rc")];
    for dir in [
        "system/etc/init",
        "system_ext/etc/init",
        "product/etc/init",
        "vendor/etc/init",
    ] {
        files.extend(rc_in(&root.join(dir)));
    }
    files
}

/// The `.rc` files in the directory `dir`, by name.
pub(crate) fn rc_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = entries
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "rc"))
        .collect();
    found.sort();
    found
}

/// Makes `mkdirs` in the root at `root`, its owners kept as `owners` maps
/// them, as init's `mkdir` does: each whose parent is there is made if it is
/// absent, and has its owner and mode corrected if not. Modes are set once
/// all are made, deepest first, so that a directory that takes no new
/// entries (`/data/user`, 0511) still gets the ones made in it. Of two for
/// one path, the later has its way. Gives the directories made. Programs
/// that do this to one root at the same time do it one after the other.
///
/// # Errors
///
/// A directory cannot be made or looked at, or its owner or mode set.
pub fn make(root: &Path, owners: IdMap, mkdirs: &[Mkdir]) -> io::Result<Vec<String>> {
    // Programs started together in one root take turns.
    let turn = std::fs::File::open(root)?;
    // SAFETY: flock has no memory-safety preconditions.
    if unsafe { libc::flock(turn.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // A program may have left links there, out of the root.
    let root = lx::fs::no_links(root.to_path_buf());
    let mut made = Vec::new();
    let mut wanted = BTreeMap::new();
    for mkdir in mkdirs {
        let host = root.join(mkdir.path.trim_start_matches('/'));
        match host.symlink_metadata() {
            Ok(there) if there.is_dir() => {}
            Err(_) if host.parent().is_some_and(Path::exists) => {
                std::fs::create_dir(&host)?;
                made.push(mkdir.path.clone());
            }
            // init leaves what is not a directory, and complains.
            Ok(_) | Err(_) => continue,
        }
        wanted.insert(host, mkdir);
    }
    // In reverse, what is in a directory comes before it.
    for (host, mkdir) in wanted.iter().rev() {
        let want = [&mkdir.user, &mkdir.group].map(|name| aid(name).unwrap_or(0));
        own(owners, host, want)?;
        std::fs::set_permissions(host, std::fs::Permissions::from_mode(mkdir.mode))?;
    }
    Ok(made)
}

/// The user and the group what is at `host` is of.
///
/// # Errors
///
/// It cannot be looked at.
pub(crate) fn owner(owners: IdMap, host: &Path) -> io::Result<[u32; 2]> {
    let stat = lx::fs::stat_path(host, false, owners)
        .map_err(|errno| io::Error::from_raw_os_error(errno.get()))?;
    let word = |at: usize| u32::from_le_bytes(stat[at..at + 4].try_into().expect("four"));
    Ok([word(24), word(28)])
}

/// Gives what is at `host` to `want`, a user and a group, unless it is
/// theirs.
///
/// # Errors
///
/// It cannot be looked at, or its owner cannot be set.
pub(crate) fn own(owners: IdMap, host: &Path, want: [u32; 2]) -> io::Result<()> {
    let from_errno = |errno: lx::errno::Errno| io::Error::from_raw_os_error(errno.get());
    if owner(owners, host)? != want {
        lx::fs::chown_path(owners, host, want[0], want[1]).map_err(from_errno)?;
    }
    Ok(())
}

/// What to mount for an Android root's data, in order.
#[derive(Debug)]
pub struct Mounts {
    /// The file system for [`MIRROR`].
    pub mirror: Arc<Tmpfs>,
    /// Host directories, by the guest path to bind each at.
    pub binds: Vec<(Vec<u8>, PathBuf)>,
}

/// Lays out the `/data` of the Android root at `root`, as init and vold
/// would at boot: see the module's documentation. Gives what they mount.
///
/// # Errors
///
/// A directory cannot be made.
pub fn prepare(root: &Path, owners: IdMap) -> io::Result<Mounts> {
    let rcs: Vec<String> = rc_files(root)
        .into_iter()
        .filter_map(|rc| std::fs::read_to_string(rc).ok())
        .collect();
    let commands: Vec<Vec<&str>> = rcs
        .iter()
        .flat_map(|rc| commands(rc, "post-fs-data"))
        .collect();
    let mut mkdirs = mkdirs_under(&commands, "/data");
    mkdirs.extend(user_0());
    let apexes = crate::android::installed_apexes(root);
    mkdirs.extend(module_data(&apexes.iter().map(|apex| apex.name.as_str())));
    make(root, owners, &mkdirs)?;

    // init's options: mode=0700,uid=0,gid=1000.
    let mirror = Tmpfs::new(0o700).map_err(|e| io::Error::from_raw_os_error(e.get()))?;
    lx::fs::chown_path(owners, mirror.host(), 0, 1000)
        .map_err(|e| io::Error::from_raw_os_error(e.get()))?;
    let mut mkdirs = mkdirs_under(&commands, MIRROR);
    for mkdir in &mut mkdirs {
        mkdir.path.drain(..MIRROR.len());
    }
    make(mirror.host(), owners, &mkdirs)?;

    let root = lx::fs::no_links(root.to_path_buf());
    let host = |guest: &str| root.join(guest.trim_start_matches('/'));
    let mut binds = vec![(USER_0.as_bytes().to_vec(), host(DATA_DATA))];
    for (source, at) in mirrored(&commands) {
        if !host(source).is_dir() {
            continue;
        }
        binds.push((at.as_bytes().to_vec(), host(source)));
        // On a device `/data` is a shared mount, so what is bound in it
        // shows in its mirror too.
        if let Some(below) = USER_0.strip_prefix(source) {
            binds.push((format!("{at}{below}").into_bytes(), host(DATA_DATA)));
        }
    }
    Ok(Mounts { mirror, binds })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    /// A directory of its own under the temporary directory, removed when
    /// dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("budwood-data-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("data")).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            // Make everything writable again to remove it.
            for entry in walk(&self.0) {
                let _ = std::fs::set_permissions(entry, std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut found = vec![dir.to_path_buf()];
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                found.extend(walk(&entry.path()));
            }
        }
        found
    }

    #[test]
    fn post_fs_data_gives_the_mkdirs_under_data_in_order() {
        let rc = "\
on early-boot
    mkdir /data/early 0700 system system
on post-fs-data
    mkdir /data/misc 01771 system misc encryption=Require
    mkdir /data/misc/keystore 0700 keystore
    mkdir /data/bare
    mkdir /dev/not-data 0700 root root
    mkdir /data/misc/stats/ 0770 statsd system
    chown system system /data/misc
service thing /system/bin/thing
    mkdir /data/in-a-service 0700 root root
on post-fs-data && property:x=1
    mkdir /data/conditional 0700 root root
on post-fs-data
    mkdir /data/again 0750 shell shell
    mkdir /data_mirror/data_ce 0700 root root
    mount tmpfs tmpfs /data_mirror nodev noexec nosuid mode=0700,uid=0,gid=1000
    mount none /data/user /data_mirror/data_ce/null bind rec
    mount none /mnt/user/0 /storage bind rec
    mount none /data/x /data_mirrored/x bind rec
";
        let commands = commands(rc, "post-fs-data");
        assert_eq!(
            mkdirs_under(&commands, MIRROR),
            [Mkdir::new("/data_mirror/data_ce", 0o700, "root", "root")]
        );
        assert_eq!(
            mirrored(&commands),
            [("/data/user", "/data_mirror/data_ce/null")]
        );
        assert_eq!(
            mkdirs_under(&commands, "/data"),
            [
                Mkdir::new("/data/misc", 0o1771, "system", "misc"),
                Mkdir::new("/data/misc/keystore", 0o700, "keystore", "keystore"),
                Mkdir::new("/data/bare", 0o755, "root", "root"),
                Mkdir::new("/data/misc/stats", 0o770, "statsd", "system"),
                Mkdir::new("/data/again", 0o750, "shell", "shell"),
            ]
        );
    }

    #[test]
    fn aids_are_the_images() {
        // As `id -u NAME` gives them in the image, through its bionic.
        let image = "audioserver 1041;bluetooth 1002;cache 2001;cameraserver 1047;\
                     credstore 1076;dhcp 1014;drm 1019;incidentd 1067;keystore 1017;log 1007;\
                     logd 1036;media 1013;media_rw 1023;mediadrm 1031;misc 9998;nfc 1027;\
                     radio 1001;root 0;shared_relro 1037;shell 2000;statsd 1066;system 1000;\
                     update_engine_log 1096;uprobestats 1093;vpn 1016;wifi 1010";
        for entry in image.split(';') {
            let (name, id) = entry.split_once(' ').unwrap();
            assert_eq!(aid(name), Some(id.parse().unwrap()), "{name}");
        }
    }

    #[test]
    fn aids_are_bionics_each_once_in_order() {
        assert!(
            AIDS.windows(2).all(|w| w[0].1 < w[1].1),
            "in order, each once"
        );
        let mut names: Vec<&str> = AIDS.iter().map(|&(n, _)| n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), AIDS.len(), "each name once");
        for &(name, id) in &AIDS {
            assert_eq!(aid(name), Some(id), "{name}");
        }
        assert_eq!(AIDS.first(), Some(&("root", 0)));
        assert_eq!(AIDS.last(), Some(&("nobody", 9999)));
    }

    #[test]
    fn user_0s_app_data_is_data_data() {
        let user_0 = user_0();
        let at = |path: &str| user_0.iter().position(|m| m.path == path).unwrap();
        assert!(at(DATA_DATA) < at(USER_0), "both made, the bound one first");
        assert!(at("/data/media") < at("/data/media/0"), "parents first");
        for mkdir in &user_0 {
            assert!(
                aid(&mkdir.user).is_some() && aid(&mkdir.group).is_some(),
                "{mkdir:?}"
            );
        }
        assert_eq!(
            (
                aid("system"),
                aid("artd"),
                aid("nobody"),
                aid("no_such_user")
            ),
            (Some(1000), Some(1082), Some(9999), None)
        );
    }

    #[test]
    fn each_module_has_a_directory_system_may_write() {
        let mkdirs = module_data(&["com.android.a", "com.android.b"].into_iter());
        for path in [
            "/data/misc/apexdata/com.android.a",
            "/data/misc/apexdata/com.android.b",
            "/data/misc_de/0/apexdata/com.android.b",
            "/data/misc_ce/0/apexdata/com.android.a",
        ] {
            let mkdir = Mkdir::new(path, 0o771, "root", "system");
            assert!(mkdirs.contains(&mkdir), "{path}");
        }
        for (at, mkdir) in mkdirs.iter().enumerate() {
            let known = aid(&mkdir.user).is_some() && aid(&mkdir.group).is_some();
            assert!(known, "{mkdir:?}");
            let child = |m: &Mkdir| m.path.starts_with(&format!("{}/", mkdir.path));
            assert!(!mkdirs[..at].iter().any(child), "parents first: {mkdir:?}");
        }
        assert!(!mkdirs.iter().any(|m| m.path == "/data/misc/rollback"));
    }

    /// A link a program left in `/data`, out of the root.
    #[cfg(target_os = "macos")]
    #[test]
    fn nothing_is_made_through_a_link() {
        let (scratch, outside) = (Scratch::new("links"), Scratch::new("outside"));
        let link = scratch.0.join("data/misc");
        std::os::unix::fs::symlink(&outside.0, &link).unwrap();
        let mode = || std::fs::metadata(&outside.0).unwrap().mode();
        let before = mode();
        let mkdirs = [
            Mkdir::new("/data/misc", 0o700, "root", "root"),
            Mkdir::new("/data/misc/new", 0o700, "root", "root"),
            Mkdir::new("/data/misc/data", 0o500, "root", "root"),
        ];
        let made = make(&scratch.0, IdMap::current_user_as(0, 0), &mkdirs).unwrap();
        assert_eq!(made, [""; 0]);
        assert_eq!(mode(), before);
        assert!(!outside.0.join("new").exists());
        let inside = std::fs::metadata(outside.0.join("data")).unwrap();
        assert_ne!(inside.mode() & 0o7777, 0o500);
    }

    #[test]
    fn made_directories_have_their_modes_and_owners() {
        let scratch = Scratch::new("make");
        let root = &scratch.0;
        std::fs::create_dir(root.join("data/kept")).unwrap();
        std::fs::write(root.join("data/kept/inside"), b"").unwrap();
        std::fs::write(root.join("data/file"), b"").unwrap();
        let owners = IdMap::current_user_as(0, 0);
        let mkdirs = [
            Mkdir::new("/data/user", 0o511, "system", "system"),
            Mkdir::new("/data/user/0", 0o771, "system", "system"),
            Mkdir::new("/data/kept", 0o755, "root", "root"),
            Mkdir::new("/data/kept", 0o700, "system", "system"),
            Mkdir::new("/data/file", 0o700, "system", "system"),
            Mkdir::new("/data/no/parent", 0o700, "root", "root"),
            Mkdir::new("/data/unknown", 0o750, "no_such_user", "misc"),
        ];
        let made = make(root, owners, &mkdirs).unwrap();
        assert_eq!(made, ["/data/user", "/data/user/0", "/data/unknown"]);
        let mode = |path: &str| std::fs::metadata(root.join(path)).unwrap().mode() & 0o7777;
        assert_eq!(mode("data/user"), 0o511, "set after what is made in it");
        assert_eq!(mode("data/user/0"), 0o771);
        assert_eq!(mode("data/kept"), 0o700, "what is there is corrected");
        assert!(root.join("data/file").is_file(), "but not made a directory");
        assert_ne!(mode("data/file"), 0o700);
        let owner = |path: &str| {
            let stat = lx::fs::stat_path(&root.join(path), false, owners).unwrap();
            let word = |at: usize| u32::from_le_bytes(stat[at..at + 4].try_into().unwrap());
            (word(24), word(28))
        };
        assert_eq!(owner("data/user/0"), (1000, 1000));
        assert_eq!(owner("data/kept"), (1000, 1000));
        assert_eq!(owner("data/kept/inside"), (0, 0), "only the directory");
        assert_eq!(owner("data/unknown"), (0, 9998), "an unknown user is root");
        // Made again, nothing changes.
        assert!(make(root, owners, &mkdirs).unwrap().is_empty());
    }

    #[test]
    fn programs_started_together_make_each_directory_once() {
        let scratch = Scratch::new("together");
        let owners = IdMap::current_user_as(0, 0);
        let mkdirs: Vec<Mkdir> = (0..50)
            .map(|n| Mkdir::new(&format!("/data/{n}"), 0o771, "system", "system"))
            .collect();
        let made: usize = std::thread::scope(|scope| {
            let make = || make(&scratch.0, owners, &mkdirs).unwrap().len();
            let programs: Vec<_> = (0..4).map(|_| scope.spawn(make)).collect();
            programs.into_iter().map(|p| p.join().unwrap()).sum()
        });
        assert_eq!(made, mkdirs.len());
    }

    #[test]
    fn prepare_lays_out_data_from_the_images_rc_files() {
        let scratch = Scratch::new("prepare");
        let root = &scratch.0;
        std::fs::create_dir_all(root.join("system/etc/init/hw")).unwrap();
        std::fs::write(
            root.join("system/etc/init/hw/init.rc"),
            "on post-fs-data\n    mkdir /data/misc 01771 system misc\n    \
             mkdir /data/user 0511 system system\n    mkdir /data/user_de 0511 system system\n    \
             mkdir /data/system 0775 system system\n    mkdir /data/system_de 0550 system system\n    \
             mkdir /data/system_ce 0550 system system\n    mkdir /data/misc_de 0551 system misc\n    \
             mkdir /data/misc_ce 0551 system misc\n    \
             mkdir /data_mirror/data_ce 0700 root root\n    \
             mkdir /data_mirror/data_ce/null 0711 root root\n    \
             mount none /data/user /data_mirror/data_ce/null bind rec\n    \
             mount none /data/user_de /data_mirror/data_de/null bind rec\n    \
             mount none /data/absent /data_mirror/absent bind rec\n",
        )
        .unwrap();
        std::fs::write(
            root.join("system/etc/init/b.rc"),
            "on post-fs-data\n    mkdir /data/misc/b 0700 system system\n",
        )
        .unwrap();
        std::fs::write(
            root.join("system/etc/init/a.rc"),
            "on post-fs-data\n    mkdir /data/misc/a 0700 system system\n",
        )
        .unwrap();
        assert_eq!(
            rc_files(root)[1..],
            [
                root.join("system/etc/init/a.rc"),
                root.join("system/etc/init/b.rc")
            ],
            "init.rc first, then by name"
        );
        let mounts = prepare(root, IdMap::current_user_as(0, 0)).unwrap();
        let binds: Vec<(&str, &Path)> = mounts
            .binds
            .iter()
            .map(|(at, host)| (std::str::from_utf8(at).unwrap(), host.as_path()))
            .collect();
        let root = &lx::fs::no_links(root.to_path_buf());
        let (data_data, user) = (root.join("data/data"), root.join("data/user"));
        assert_eq!(
            binds,
            [
                ("/data/user/0", data_data.as_path()),
                ("/data_mirror/data_ce/null", &user),
                ("/data_mirror/data_ce/null/0", &data_data),
                ("/data_mirror/data_de/null", &root.join("data/user_de")),
            ],
            "user 0's data shows in the mirror; what is not there is left out"
        );
        let mirror = mounts.mirror.host();
        let mode = |path: &str| {
            let meta = std::fs::metadata(mirror.join(path)).unwrap();
            meta.permissions().mode() & 0o7777
        };
        assert_eq!((mode(""), mode("data_ce/null")), (0o700, 0o711));
        assert!(!root.join("data_mirror").exists(), "not in the image");
        for path in [
            "data/misc/a",
            "data/misc/b",
            "data/user/0",
            "data/user_de/0",
            "data/system/users/0",
            "data/misc_ce/0",
            "data/media/0",
            "data/misc/apexdata",
            "data/misc_de/0/rollback",
            "data/system_ce/0/backup",
        ] {
            assert!(root.join(path).is_dir(), "{path}");
        }
    }
}
