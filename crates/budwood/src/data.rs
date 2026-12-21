//! Android's `/data`, laid out as init and vold lay it out at boot.
//!
//! On a device, init's `post-fs-data` trigger makes `/data`'s directories,
//! each with its mode and owner, and its `init_user0` has vold prepare user
//! 0's storage: `/data/user/0`, where `/data/data` is bound, and the rest.
//! installd and system_server expect all of it. budwood plays that part of
//! init's: it makes, in a root's `/data`, what the image's own `.rc` files
//! make there in `post-fs-data`, in their order, and then what vold makes
//! for user 0. A directory that is there already is left as it is.
//!
//! Owners are Android's users, by name in the `.rc` files: [`aid`] has
//! every one the image's bionic knows. A name it does not know leaves the
//! directory root's.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use lx::fs::IdMap;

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

/// The `mkdir`s under `/data` in the `post-fs-data` sections of `rc`, an
/// `.rc` file, in order, outside triggers that also wait on properties. A
/// `mkdir` gives a path, then optionally a mode
/// (octal), a user and a group (`root`, as init takes them, if left out),
/// and then options (`encryption=`), which say nothing to budwood.
pub fn post_fs_data(rc: &str) -> Vec<Mkdir> {
    let mut in_section = false;
    let mut mkdirs = Vec::new();
    for line in rc.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first().copied() {
            // Only the plain trigger: one that waits on a property as well
            // runs only when the property says so.
            Some("on") => in_section = words[1..] == ["post-fs-data"],
            Some("service" | "import") => in_section = false,
            Some("mkdir") if in_section => {
                let Some(path) = words.get(1).filter(|p| p.starts_with("/data/")) else {
                    continue;
                };
                let mode = words
                    .get(2)
                    .and_then(|m| u32::from_str_radix(m, 8).ok())
                    .unwrap_or(0o755);
                let user = words.get(3).copied().unwrap_or("root");
                let group = words.get(4).copied().unwrap_or(user);
                mkdirs.push(Mkdir::new(path.trim_end_matches('/'), mode, user, group));
            }
            _ => {}
        }
    }
    mkdirs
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
/// them: each that is absent and whose parent is there, as init's `mkdir`
/// makes one. Modes are set once all are made, deepest first, so that a
/// directory that takes no new entries (`/data/user`, 0511) still gets the
/// ones made in it. Gives the directories made.
///
/// # Errors
///
/// A directory cannot be made, or its owner or mode set.
pub fn make(root: &Path, owners: IdMap, mkdirs: &[Mkdir]) -> io::Result<Vec<String>> {
    let mut made = Vec::new();
    for mkdir in mkdirs {
        let host = root.join(mkdir.path.trim_start_matches('/'));
        if host.symlink_metadata().is_ok() || !host.parent().is_some_and(Path::exists) {
            continue;
        }
        std::fs::create_dir(&host)?;
        let uid = aid(&mkdir.user).unwrap_or(0);
        let gid = aid(&mkdir.group).unwrap_or(0);
        lx::fs::chown_path(owners, &host, uid, gid)
            .map_err(|errno| io::Error::from_raw_os_error(errno.get()))?;
        made.push((host, mkdir));
    }
    for (host, mkdir) in made.iter().rev() {
        std::fs::set_permissions(host, std::fs::Permissions::from_mode(mkdir.mode))?;
    }
    Ok(made.into_iter().map(|(_, m)| m.path.clone()).collect())
}

/// Lays out the `/data` of the Android root at `root`, as init and vold
/// would at boot: see the module's documentation. Gives the host
/// directory to bind at [`USER_0`].
///
/// # Errors
///
/// A directory cannot be made.
pub fn prepare(root: &Path, owners: IdMap) -> io::Result<PathBuf> {
    let mut mkdirs = Vec::new();
    for rc in rc_files(root) {
        if let Ok(text) = std::fs::read_to_string(rc) {
            mkdirs.extend(post_fs_data(&text));
        }
    }
    mkdirs.extend(user_0());
    make(root, owners, &mkdirs)?;
    Ok(root.join(DATA_DATA.trim_start_matches('/')))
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
";
        assert_eq!(
            post_fs_data(rc),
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
    fn made_directories_have_their_modes_and_owners() {
        let scratch = Scratch::new("make");
        let root = &scratch.0;
        std::fs::create_dir(root.join("data/kept")).unwrap();
        let owners = IdMap::current_user_as(0, 0);
        let mkdirs = [
            Mkdir::new("/data/user", 0o511, "system", "system"),
            Mkdir::new("/data/user/0", 0o771, "system", "system"),
            Mkdir::new("/data/kept", 0o700, "system", "system"),
            Mkdir::new("/data/no/parent", 0o700, "root", "root"),
            Mkdir::new("/data/unknown", 0o750, "no_such_user", "misc"),
        ];
        let made = make(root, owners, &mkdirs).unwrap();
        assert_eq!(made, ["/data/user", "/data/user/0", "/data/unknown"]);
        let mode = |path: &str| std::fs::metadata(root.join(path)).unwrap().mode() & 0o7777;
        assert_eq!(mode("data/user"), 0o511, "set after what is made in it");
        assert_eq!(mode("data/user/0"), 0o771);
        assert_ne!(mode("data/kept"), 0o700, "what is there stays");
        let owner = |path: &str| {
            let stat = lx::fs::stat_path(&root.join(path), false, owners).unwrap();
            let word = |at: usize| u32::from_le_bytes(stat[at..at + 4].try_into().unwrap());
            (word(24), word(28))
        };
        assert_eq!(owner("data/user/0"), (1000, 1000));
        assert_eq!(owner("data/unknown"), (0, 9998), "an unknown user is root");
        // Made again, nothing changes.
        assert!(make(root, owners, &mkdirs).unwrap().is_empty());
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
             mkdir /data/misc_ce 0551 system misc\n",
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
        let bound = prepare(root, IdMap::current_user_as(0, 0)).unwrap();
        assert_eq!(bound, root.join("data/data"));
        for path in [
            "data/misc/a",
            "data/misc/b",
            "data/user/0",
            "data/user_de/0",
            "data/system/users/0",
            "data/misc_ce/0",
            "data/media/0",
        ] {
            assert!(root.join(path).is_dir(), "{path}");
        }
    }
}
