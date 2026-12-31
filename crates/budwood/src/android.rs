//! What Android's init and apexd provide before any program runs, for roots
//! that hold an Android system image.
//!
//! Init loads the `build.prop` files into the system property area, which
//! Bionic maps from `/dev/__properties__`. Budwood builds the same area and
//! provides it as a read-only file. It uses the single-area layout Bionic
//! reads when `/dev/__properties__` is a file rather than a directory of
//! per-SELinux-context areas.
//!
//! Apexd mounts each APEX at `/apex/<name>` and lists the active ones in
//! `/apex/apex-info-list.xml`, which `linkerconfig` reads. Budwood expects
//! the APEXes already extracted there and provides the list.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lx::fs::Tmpfs;

/// Where Bionic looks for the property area.
pub const PROPERTY_AREA_PATH: &[u8] = b"/dev/__properties__";

/// The property files init loads, in its order (`PropertyLoadBootDefaults`).
/// Later files override earlier ones.
const PROPERTY_FILES: &[&str] = &[
    "system/etc/prop.default",
    "system/build.prop",
    "system_ext/etc/build.prop",
    "vendor/default.prop",
    "vendor/build.prop",
    "odm/etc/build.prop",
    "product/etc/build.prop",
];

/// What the device budwood presents sets in its vendor properties, under
/// any the image sets. Its kernel has userfaultfd, so ART's compacting
/// collector can run, as devices enable it with `PRODUCT_ENABLE_UFFD_GC`;
/// without it, ART falls back to a collector its boot image was not
/// compiled for, and runs without the image.
///
/// Its init's property service takes Bionic's second protocol. It has no
/// GPU, so Zygote does not preload graphics drivers. Its memfds answer
/// ashmem's ioctls, as Android's kernels' do, and it has no `/dev/ashmem`,
/// so libcutils makes shared memory regions from memfds.
const DEVICE_PROPERTIES: &[(&str, &str)] = &[
    // Music goes to the output for what may be late, which costs less.
    ("audio.deep_buffer.media", "true"),
    // Of Android's two ways to find what decodes sound and video, the one its
    // own decoders are found by.
    ("media.c2.hal.selection", "aidl"),
    // What videos its cameras make: Android looks for it from the directory it
    // is in, and finds files of budwood's by their whole paths only.
    ("media.settings.xml", crate::camera::PROFILES_PATH),
    // Its processor runs 64-bit programs only, so of ART's two compilers it
    // has this one; `artd` takes the other unless told.
    ("dalvik.vm.dex2oat64.enabled", "true"),
    // The media service says who may open a shared file, and the runtime
    // opens it, as Android's own kernels do.
    // A display plugged in, as an app's own is, is used without asking.
    ("persist.sys.display.enable_on_connect.external", "true"),
    ("persist.sys.fuse.passthrough.enable", "true"),
    // It has no buttons of its own: Android draws a navigation bar, and
    // tells the launcher, whose taskbar is that bar, what is behind it.
    ("qemu.hw.mainkeys", "0"),
    // As loud as it goes, until someone turns it down: the Mac has a volume
    // of its own.
    ("ro.config.media_vol_default", "15"),
    ("ro.dalvik.vm.enable_uffd_gc", "true"),
    ("ro.property_service.version", "2"),
    ("ro.zygote.disable_gl_preload", "true"),
    ("sys.use_memfd", "true"),
];

/// The sizes of programs' heaps.
const HEAP_PROPERTIES: [&str; 6] = [
    "dalvik.vm.heapstartsize",
    "dalvik.vm.heapgrowthlimit",
    "dalvik.vm.heapsize",
    "dalvik.vm.heaptargetutilization",
    "dalvik.vm.heapminfree",
    "dalvik.vm.heapmaxfree",
];

/// The sizes Android gives phones with so many MiB of memory or more, in its
/// `phone-xhdpi-*-dalvik-heap.mk`. With none set, a program's heap grows to
/// 16 MB at most, too little for `system_server`.
const HEAPS: [(u64, [&str; 6]); 4] = [
    (6144, ["16m", "256m", "512m", "0.5", "8m", "32m"]),
    (4096, ["8m", "192m", "512m", "0.6", "8m", "16m"]),
    (2048, ["8m", "192m", "512m", "0.75", "512k", "8m"]),
    (0, ["8m", "96m", "256m", "0.75", "512k", "8m"]),
];

/// The sizes of heaps for programs that may use `memory` bytes in all.
fn heap_properties(memory: u64) -> impl Iterator<Item = (&'static str, &'static str)> {
    let sizes = HEAPS.iter().find(|(least, _)| memory >> 20 >= *least);
    let sizes = sizes.map(|(_, sizes)| *sizes);
    HEAP_PROPERTIES.into_iter().zip(sizes.into_iter().flatten())
}

/// Where apexd lists the active APEXes.
pub const APEX_INFO_LIST_PATH: &[u8] = b"/apex/apex-info-list.xml";

/// Where a device's vendor partition declares its HALs, as servicemanager
/// reads them to tell which it may register and clients may wait for.
pub const VENDOR_MANIFEST_PATH: &[u8] = b"/vendor/etc/vintf/manifest.xml";

/// An AIDL HAL budwood answers, as a VINTF manifest declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredHal {
    /// Its package, such as `android.hardware.health`.
    pub package: &'static str,
    /// Its interface version.
    pub version: i32,
    /// Its interface and instance, such as `IHealth/default`.
    pub instance: &'static str,
}

/// A device manifest declaring `hals`, and the graphics buffer mapper with
/// the suffix `mapper`, for a root whose vendor partition declares nothing:
/// budwood answers for the vendor's HALs. It is made for the system's own
/// release. `None` if the root has a vendor manifest of its own, which stays.
pub fn vendor_manifest(root: &Path, hals: &[DeclaredHal], mapper: &str) -> Option<String> {
    let own = std::str::from_utf8(VENDOR_MANIFEST_PATH).expect("ASCII");
    if root.join(own.trim_start_matches('/')).exists() {
        return None;
    }
    let level = vendor_level(root);
    let mut xml = String::from("<manifest version=\"1.0\" type=\"device\"");
    if let Some(level) = level {
        let _ = write!(xml, " target-level=\"{level}\"");
    }
    xml.push_str(">\n");
    for hal in hals {
        let _ = write!(
            xml,
            "    <hal format=\"aidl\">\n        <name>{}</name>\n        \
             <version>{}</version>\n        <fqname>{}</fqname>\n    </hal>\n",
            hal.package, hal.version, hal.instance
        );
    }
    // A library, not a service: programs load it.
    let _ = write!(
        xml,
        "    <hal format=\"native\">\n        <name>mapper</name>\n        \
         <version>5.0</version>\n        <interface>\n            \
         <instance>{mapper}</instance>\n        </interface>\n    </hal>\n"
    );
    if let Some(level) = level {
        // The release's SELinux policy has the same number.
        let _ = write!(
            xml,
            "    <sepolicy>\n        <version>{level}</version>\n    </sepolicy>\n"
        );
    }
    xml.push_str("</manifest>\n");
    Some(xml)
}

/// Where a device's vendor partition says what it needs of the system.
pub const VENDOR_MATRIX_PATH: &[u8] = b"/vendor/etc/vintf/compatibility_matrix.xml";
/// The matrix of a device that needs nothing in particular. Without one Android
/// cannot tell that the device and the system fit, and warns the user.
pub const VENDOR_MATRIX: &str = "<compatibility-matrix version=\"1.0\" type=\"device\" />\n";

/// Where a device's vendor adds to the system calls that mediaextractor,
/// which reads sound and video files, may make.
pub const EXTRACTOR_POLICY_PATH: &[u8] = b"/vendor/etc/seccomp_policy/mediaextractor.policy";
/// The calls it needs on budwood, whose shared memory is memfds
/// (`sys.use_memfd`): the image's policy expects `/dev/ashmem`.
pub const EXTRACTOR_POLICY: &str = "memfd_create: 1\nftruncate: 1\nfcntl: 1\n";

/// The vendor interface of the system in `root`, by the year and month of its
/// release, such as 202504: the latest it has a compatibility matrix for.
/// `None` for one from before 2024, which are numbered otherwise.
fn vendor_level(root: &Path) -> Option<u32> {
    let matrices = std::fs::read_dir(root.join("system/etc/vintf")).ok()?;
    let level = |entry: std::io::Result<std::fs::DirEntry>| {
        let name = entry.ok()?.file_name().into_string().ok()?;
        let number = name.strip_prefix("compatibility_matrix.")?;
        number.strip_suffix(".xml")?.parse::<u32>().ok()
    };
    matrices.filter_map(level).filter(|&n| n > 200_000).max()
}

/// Where a device's vendor partition declares its features, for programs to
/// ask for.
pub const FEATURES_PATH: &[u8] = b"/vendor/etc/permissions";

/// What the device budwood presents has, of what Android lists for phones
/// (`handheld_core_hardware.xml`). Android starts the services of these alone:
/// the launcher crashes with no widgets, and games made with SDL with no USB
/// service, though there are no devices.
const FEATURES: [&str; 16] = [
    "android.hardware.camera",
    "android.hardware.camera.any",
    "android.hardware.camera.front",
    "android.hardware.location",
    "android.hardware.location.gps",
    "android.hardware.microphone",
    "android.hardware.screen.landscape",
    "android.hardware.screen.portrait",
    "android.hardware.sensor.accelerometer",
    "android.hardware.touchscreen",
    "android.hardware.usb.accessory",
    "android.software.activities_on_secondary_displays",
    "android.software.app_widgets",
    "android.software.home_screen",
    "android.software.input_methods",
    "android.software.picture_in_picture",
];

/// A file system for [`FEATURES_PATH`] which declares the device's features.
/// `None` if the root's vendor partition has declarations of its own, which
/// stay.
pub fn features(root: &Path) -> std::io::Result<Option<Arc<Tmpfs>>> {
    let own = std::str::from_utf8(FEATURES_PATH).expect("ASCII");
    if root.join(own.trim_start_matches('/')).exists() {
        return Ok(None);
    }
    let tmpfs = Tmpfs::new(0o755).map_err(|errno| std::io::Error::other(format!("{errno:?}")))?;
    let mut xml = String::from("<permissions>\n");
    for feature in FEATURES {
        let _ = writeln!(xml, "    <feature name=\"{feature}\" />");
    }
    xml.push_str("</permissions>\n");
    std::fs::write(tmpfs.host().join("budwood.xml"), xml)?;
    Ok(Some(tmpfs))
}

/// The directories Android's `init.rc` makes in `/mnt`, with their
/// permissions, in the order it makes them: the storage tree Zygote binds
/// for each app (`/mnt/user/<user>`, `/mnt/pass_through/<user>`) and the
/// rest of what `on post-fs` sets up there.
const MNT_DIRECTORIES: &[(&str, u32)] = &[
    ("secure", 0o700),
    ("secure/asec", 0o700),
    ("asec", 0o755),
    ("obb", 0o755),
    ("media_rw", 0o750),
    ("user", 0o755),
    ("user/0", 0o755),
    ("user/0/self", 0o755),
    ("user/0/emulated", 0o755),
    ("user/0/emulated/0", 0o755),
    ("pass_through", 0o700),
    ("pass_through/0", 0o710),
    ("pass_through/0/self", 0o710),
    ("pass_through/0/emulated", 0o710),
    ("pass_through/0/emulated/0", 0o710),
    ("expand", 0o771),
    ("appfuse", 0o711),
    ("runtime", 0o700),
    ("runtime/default", 0o755),
    ("runtime/default/self", 0o755),
    ("runtime/read", 0o755),
    ("runtime/read/self", 0o755),
    ("runtime/write", 0o755),
    ("runtime/write/self", 0o755),
    ("runtime/full", 0o755),
    ("runtime/full/self", 0o755),
];

/// The links `init.rc` makes in `/mnt`, as (link, target).
const MNT_LINKS: &[(&str, &str)] = &[
    ("sdcard", "/storage/self/primary"),
    ("runtime/default/self/primary", "/mnt/user/0/primary"),
    // What vold makes for a started user.
    ("user/0/self/primary", "/storage/emulated/0"),
    ("pass_through/0/self/primary", "/storage/emulated/0"),
];

/// The views of `/mnt/user` in `/mnt`: Zygote binds each user's directory
/// in one of them at `/storage` for apps that may write to others' shared
/// files, such as installers. init makes them before it runs `init.rc`.
const MNT_USER_VIEWS: [&str; 2] = ["installer", "androidwritable"];

/// A file system for `/mnt` as Android's first-stage init mounts it (a
/// tmpfs, `0755`) and init and `init.rc` fill it, so nothing is written to
/// the system image. [`mnt_binds`] gives what init binds there.
pub fn mnt_tmpfs() -> std::io::Result<Arc<Tmpfs>> {
    use std::os::unix::fs::PermissionsExt as _;
    let tmpfs = Tmpfs::new(0o755).map_err(|errno| std::io::Error::other(format!("{errno:?}")))?;
    let views = MNT_USER_VIEWS.iter().map(|view| (*view, 0o755));
    for (dir, mode) in MNT_DIRECTORIES.iter().copied().chain(views) {
        let path = tmpfs.host().join(dir);
        std::fs::create_dir(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
    }
    for (link, target) in MNT_LINKS {
        std::os::unix::fs::symlink(target, tmpfs.host().join(link))?;
    }
    Ok(tmpfs)
}

/// What init binds in `/mnt`, the file system [`mnt_tmpfs`] made: the views
/// of `/mnt/user`. As guest paths and the host directory each shows.
pub fn mnt_binds(mnt: &Tmpfs) -> Vec<(Vec<u8>, PathBuf)> {
    MNT_USER_VIEWS
        .iter()
        .map(|view| (format!("/mnt/{view}").into_bytes(), mnt.host().join("user")))
        .collect()
}

/// A view of Android's shared storage, to mount at a guest path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedView {
    /// The guest path.
    pub at: Vec<u8>,
    /// The host directory it shows.
    pub host: PathBuf,
    /// Whether the media service says who may use what in it.
    pub kept: bool,
}

/// What vold mounts then: user 0's shared storage in `root`, in each view.
/// The media service keeps those apps have, but for the folders of apps' own.
/// Its own view, of the files themselves, is `pass_through`.
pub fn shared_storage(root: &Path) -> Vec<SharedView> {
    let root = lx::fs::no_links(root.to_path_buf());
    let shared = root.join(crate::vold::SHARED_DATA.trim_start_matches('/'));
    let views = MNT_USER_VIEWS.iter().chain(&["user", "pass_through"]);
    views
        .flat_map(|tree| {
            let own = if *tree == "pass_through" {
                &[][..]
            } else {
                &["/0/Android/data", "/0/Android/obb"]
            };
            let view = |inside: &str, kept| SharedView {
                at: format!("/mnt/{tree}/0/emulated{inside}").into_bytes(),
                host: match inside.strip_prefix('/') {
                    Some(inside) => shared.join(inside),
                    None => shared.clone(),
                },
                kept,
            };
            let mut views = vec![view("", !own.is_empty())];
            views.extend(own.iter().map(|inside| view(inside, false)));
            views
        })
        .collect()
}

/// The group of those who see every process in `/proc` (`AID_READPROC`).
/// Android's init mounts it with `hidepid=2` and this group.
pub const READPROC: u32 = 3009;

/// Where init has programs looked for (`_PATH_DEFPATH` in bionic).
const PATH: &str = "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:\
                    /apex/com.android.virt/bin:/system_ext/bin:/system/bin:/system/xbin:\
                    /odm/bin:/vendor/bin:/vendor/xbin";

/// The environment init gives what it starts: its own `PATH`, what `root`'s
/// `init.environ.rc` exports, and what derive_classpath found.
pub fn environment(root: &Path) -> Vec<(String, String)> {
    let files = ["init.environ.rc", "data/system/environ/classpath"];
    let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap_or_default();
    let mut all: Vec<_> = files
        .map(read)
        .iter()
        .flat_map(|text| exports(text))
        .collect();
    if !all.iter().any(|(name, _)| name == "PATH") {
        all.push(("PATH".to_owned(), PATH.to_owned()));
    }
    all
}

/// The `export NAME VALUE` lines of `text`.
fn exports(text: &str) -> Vec<(String, String)> {
    let export = |line: &str| {
        let (name, value) = line
            .trim()
            .strip_prefix("export ")?
            .trim()
            .split_once(' ')?;
        Some((name.to_owned(), value.trim().to_owned()))
    };
    text.lines().filter_map(export).collect()
}

/// Whether `root` holds an Android system image.
pub fn is_android_root(root: &Path) -> bool {
    root.join("system/build.prop").is_file()
}

/// Apps of the image that budwood leaves out:
///
/// - The setup of the device it was made for, Google's emulator. It turns on
///   that device's Wi-Fi, and crashes with none. As the first home app it is
///   started again each time, and no other is.
/// - The search widget, which crashes at each start, on any device: it makes
///   a `PendingIntent` as Android has refused since version 12.
const LEFT_OUT_APPS: [&str; 2] = [
    "/product/app/QuickSearchBox",
    "/system_ext/priv-app/SdkSetup",
];

/// Empty file systems for the directories of the apps in `root` that are
/// left out, so that Android does not find them.
pub fn hidden_apps(root: &Path) -> std::io::Result<Vec<(Vec<u8>, Arc<Tmpfs>)>> {
    LEFT_OUT_APPS
        .iter()
        .filter(|app| root.join(app.trim_start_matches('/')).is_dir())
        .map(|app| {
            let empty =
                Tmpfs::new(0o755).map_err(|errno| std::io::Error::other(format!("{errno:?}")))?;
            Ok((app.as_bytes().to_vec(), empty))
        })
        .collect()
}

/// The properties init would load from the image at `root`, on the device
/// budwood presents.
pub fn load_properties(root: &Path, memory: u64) -> BTreeMap<String, String> {
    let mut properties: BTreeMap<String, String> = DEVICE_PROPERTIES
        .iter()
        .copied()
        .chain(heap_properties(memory))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    for file in PROPERTY_FILES {
        if let Ok(text) = std::fs::read_to_string(root.join(file)) {
            parse_properties(&text, &mut properties);
        }
    }
    derive_properties(&mut properties);
    properties
}

/// The security patch level of the vendor partition.
const VENDOR_SECURITY_PATCH: &str = "ro.vendor.build.security_patch";

/// Sets the properties init derives at boot from the partitions' own, in
/// its order, where the image leaves them unset: the product's names, the
/// build fingerprint, and the ABI lists. And the vendor's patch level,
/// which a device's vendor partition sets.
fn derive_properties(properties: &mut BTreeMap<String, String>) {
    let get = |properties: &BTreeMap<String, String>, name: &str| {
        properties
            .get(name)
            .filter(|value| !value.is_empty())
            .cloned()
    };
    // init's `property_initialize_ro_product_props`.
    let order = get(properties, "ro.product.property_source_order")
        .unwrap_or_else(|| "product,odm,vendor,system_ext,system".to_owned());
    for prop in ["brand", "device", "manufacturer", "model", "name"] {
        let name = format!("ro.product.{prop}");
        if get(properties, &name).is_some() {
            continue;
        }
        let found = order
            .split(',')
            .find_map(|source| get(properties, &format!("ro.product.{source}.{prop}")));
        if let Some(value) = found {
            properties.insert(name, value);
        }
    }
    // With no vendor partition's build.prop, its patch level is the
    // system's: the vendor's KeyMint waits until there is one.
    if get(properties, VENDOR_SECURITY_PATCH).is_none()
        && let Some(level) = get(properties, "ro.build.version.security_patch")
    {
        properties.insert(VENDOR_SECURITY_PATCH.to_owned(), level);
    }
    // `property_derive_build_fingerprint`.
    if get(properties, "ro.build.fingerprint").is_none() {
        let part = |name: &str| get(properties, name).unwrap_or_else(|| "unknown".to_owned());
        let fingerprint = format!(
            "{}/{}/{}:{}/{}/{}:{}/{}",
            part("ro.product.brand"),
            part("ro.product.name"),
            part("ro.product.device"),
            part("ro.build.version.release_or_codename"),
            part("ro.build.id"),
            part("ro.build.version.incremental"),
            part("ro.build.type"),
            part("ro.build.tags"),
        );
        properties.insert("ro.build.fingerprint".to_owned(), fingerprint);
    }
    // `property_initialize_ro_cpu_abilist`: the first source that sets
    // either list, as an unset list and an empty one look alike.
    if get(properties, "ro.product.cpu.abilist").is_none() {
        let lists = ["product", "odm", "vendor", "system"]
            .iter()
            .map(|source| {
                let list = |bits| {
                    get(
                        properties,
                        &format!("ro.{source}.product.cpu.abilist{bits}"),
                    )
                };
                (list(64), list(32))
            })
            .find(|lists| *lists != (None, None))
            .unwrap_or_default();
        let (abilist64, abilist32) = (lists.0.unwrap_or_default(), lists.1.unwrap_or_default());
        let abilist = [abilist64.as_str(), abilist32.as_str()]
            .into_iter()
            .filter(|list| !list.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        // Read-only properties are set once: one the image set stays.
        for (name, value) in [
            ("ro.product.cpu.abilist", abilist),
            ("ro.product.cpu.abilist32", abilist32),
            ("ro.product.cpu.abilist64", abilist64),
        ] {
            properties.entry(name.to_owned()).or_insert(value);
        }
    }
}

/// Adds the assignments in a `build.prop` file to `properties`.
///
/// Lines are `name=value`, or `name?=value` to set only an unset property.
/// Comments start with `#`; `import` lines are not followed.
fn parse_properties(text: &str, properties: &mut BTreeMap<String, String>) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("import ") {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let (name, optional) = match name.strip_suffix('?') {
            Some(name) => (name, true),
            None => (name, false),
        };
        let (name, value) = (name.trim(), value.trim());
        if name.is_empty() || (optional && properties.contains_key(name)) {
            continue;
        }
        properties.insert(name.to_owned(), value.to_owned());
    }
}

/// What an APEX's `apex_manifest.pb` says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexManifest {
    /// The module name, which is also its directory under `/apex`.
    pub name: String,
    /// The version code.
    pub version: i64,
}

/// A malformed `apex_manifest.pb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadManifest;

impl ApexManifest {
    /// Decodes the fields budwood needs from the protobuf: `name` (field 1)
    /// and `version` (field 2). Other fields are skipped.
    pub fn parse(mut bytes: &[u8]) -> Result<Self, BadManifest> {
        let mut name = None;
        let mut version = 0;
        while !bytes.is_empty() {
            let key = read_varint(&mut bytes)?;
            match (key >> 3, key & 7) {
                (field, 0) => {
                    let value = read_varint(&mut bytes)?;
                    if field == 2 {
                        version = value.cast_signed();
                    }
                }
                (field, 2) => {
                    let len = usize::try_from(read_varint(&mut bytes)?).map_err(|_| BadManifest)?;
                    let (value, rest) = bytes.split_at_checked(len).ok_or(BadManifest)?;
                    if field == 1 {
                        name = Some(String::from_utf8(value.to_vec()).map_err(|_| BadManifest)?);
                    }
                    bytes = rest;
                }
                (_, 1) => bytes = bytes.get(8..).ok_or(BadManifest)?,
                (_, 5) => bytes = bytes.get(4..).ok_or(BadManifest)?,
                _ => return Err(BadManifest),
            }
        }
        Ok(Self {
            name: name.ok_or(BadManifest)?,
            version,
        })
    }
}

/// Reads a base-128 varint.
fn read_varint(bytes: &mut &[u8]) -> Result<u64, BadManifest> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = bytes.split_first().ok_or(BadManifest)?;
        *bytes = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(BadManifest)
}

/// The APEXes extracted under `root/apex`, by name.
pub fn installed_apexes(root: &Path) -> Vec<ApexManifest> {
    let Ok(entries) = std::fs::read_dir(root.join("apex")) else {
        return Vec::new();
    };
    let mut apexes: Vec<ApexManifest> = entries
        .filter_map(|entry| std::fs::read(entry.ok()?.path().join("apex_manifest.pb")).ok())
        .filter_map(|bytes| ApexManifest::parse(&bytes).ok())
        .collect();
    apexes.sort_by(|a, b| a.name.cmp(&b.name));
    apexes
}

/// `/apex/apex-info-list.xml` for `apexes`, all active and preinstalled on
/// the system partition, where the image keeps them.
pub fn apex_info_list(root: &Path, apexes: &[ApexManifest]) -> String {
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<apex-info-list>\n");
    for apex in apexes {
        let file = apex_file(root, &apex.name);
        xml.push_str(&format!(
            "    <apex-info moduleName=\"{name}\" modulePath=\"{file}\" \
             preinstalledModulePath=\"{file}\" versionCode=\"{version}\" versionName=\"\" \
             isFactory=\"true\" isActive=\"true\" provideSharedApexLibs=\"false\" \
             partition=\"SYSTEM\"></apex-info>\n",
            name = xml_escape(&apex.name),
            file = xml_escape(&file),
            version = apex.version,
        ));
    }
    xml.push_str("</apex-info-list>\n");
    xml
}

/// The guest path of the package APEX `name` came from: its compressed
/// or plain file under `/system/apex`.
pub fn apex_file(root: &Path, name: &str) -> String {
    ["capex", "apex"]
        .iter()
        .map(|ext| format!("/system/apex/{name}.{ext}"))
        .find(|path| root.join(&path[1..]).is_file())
        .unwrap_or_else(|| format!("/system/apex/{name}.apex"))
}

/// The APEXes `apexes` budwood activated, as `apexservice` reports them.
pub fn active_apexes(root: &Path, apexes: &[ApexManifest]) -> Vec<crate::apexservice::ActiveApex> {
    apexes
        .iter()
        .map(|apex| crate::apexservice::ActiveApex::new(apex, apex_file(root, &apex.name)))
        .collect()
}

/// Escapes text for an XML attribute value.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Bionic's `prop_area`: a 128-byte header, then a trie of name segments
/// whose nodes point at property records. Offsets are from the start of the
/// data that follows the header; 0 means none.
#[derive(Debug)]
pub struct PropertyArea {
    data: Vec<u8>,
    /// The area's serial, which changes with every property.
    serial: u32,
    /// The words below `published` that the change being made has set (the
    /// links that make its new nodes reachable), with their old values.
    links: Vec<(usize, u32)>,
    published: usize,
}

/// How a change to an area that programs are reading is published, so
/// that they never see it half made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// New nodes and records were appended at `tail`, then the words at
    /// `links`, already there, set to reach them: the tail must be written
    /// first.
    Added {
        /// The appended data.
        tail: std::ops::Range<usize>,
        /// The words that now link to it.
        links: Vec<usize>,
    },
    /// The record at `record` has a new value: while it is written, the
    /// record's serial must be `dirty`, with the old value in the dirty
    /// backup area for readers.
    Updated {
        /// The record.
        record: usize,
        /// The serial readers see meanwhile.
        dirty: u32,
    },
}

/// The area is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AreaFull;

/// Size of the whole area, as init creates it (`PA_SIZE`).
pub const AREA_SIZE: usize = 128 * 1024;
/// Where the data starts, after the header.
pub const HEADER_SIZE: usize = 128;
/// Where the area's serial sits in the header.
pub const AREA_SERIAL: usize = 4;
/// Where a record's serial sits in it.
pub const RECORD_SERIAL: usize = info::SERIAL;
/// Where a record's inline value sits in it.
pub const RECORD_VALUE: usize = info::VALUE;
/// Where readers find a value being changed: after the root node.
pub const DIRTY_BACKUP: usize = node::NAME;
const AREA_MAGIC: u32 = 0x504f_5250; // "PROP"
const AREA_VERSION: u32 = 0xfc6e_d0ab;
/// Longest value, with its NUL, stored inline (`PROP_VALUE_MAX`).
pub const VALUE_MAX: usize = 92;
/// Set in a record's serial when its value is stored out of line.
const LONG_FLAG: u32 = 1 << 16;
/// What a long property's inline value says, for old readers.
const LONG_LEGACY_ERROR: &[u8] = b"Must use __system_property_read_callback() to read";
/// Where a long property's value offset sits in its record: after the
/// serial and the 56-byte error buffer.
const LONG_OFFSET_FIELD: usize = 4 + 56;

/// The dirty bit of a record's serial, set while its value changes.
const DIRTY: u32 = 1;

/// `prop_bt` (a trie node): name length, then the offsets of its property,
/// left and right siblings and first child, then the name.
mod node {
    pub(super) const NAMELEN: usize = 0;
    pub(super) const PROP: usize = 4;
    pub(super) const LEFT: usize = 8;
    pub(super) const RIGHT: usize = 12;
    pub(super) const CHILDREN: usize = 16;
    pub(super) const NAME: usize = 20;
}

/// `prop_info` (a property): serial, inline value, then the full name.
mod info {
    pub(super) const SERIAL: usize = 0;
    pub(super) const VALUE: usize = 4;
    pub(super) const NAME: usize = 4 + super::VALUE_MAX;
}

impl Default for PropertyArea {
    fn default() -> Self {
        Self::new()
    }
}

impl PropertyArea {
    /// An empty area: the trie's root node, and the dirty backup area
    /// after it, as Bionic's `prop_area` starts.
    pub fn new() -> Self {
        Self {
            data: vec![0; DIRTY_BACKUP + VALUE_MAX.next_multiple_of(4)],
            serial: 0,
            links: Vec::new(),
            published: 0,
        }
    }

    /// The data after the header, as far as it is used.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The area's serial.
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// The record of property `name`, if it has one.
    pub fn find(&self, name: &str) -> Option<usize> {
        let mut node = 0;
        for segment in name.split('.') {
            let mut sibling = self.u32_at(node + node::CHILDREN) as usize;
            loop {
                if sibling == 0 {
                    return None;
                }
                sibling = match compare_segments(segment.as_bytes(), self.node_name(sibling)) {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => self.u32_at(sibling + node::LEFT) as usize,
                    std::cmp::Ordering::Greater => self.u32_at(sibling + node::RIGHT) as usize,
                };
            }
            node = sibling;
        }
        match self.u32_at(node + node::PROP) {
            0 => None,
            record => Some(record as usize),
        }
    }

    /// Sets property `name` to `value`, as init's property service does:
    /// adds it, or changes its value in place, which must then be short
    /// (below [`VALUE_MAX`] with its NUL) and was short. Returns how to
    /// publish the change.
    ///
    /// # Panics
    ///
    /// Panics if a value to change in place is long, or was.
    pub fn set(&mut self, name: &str, value: &str) -> Result<Change, AreaFull> {
        self.serial = self.serial.wrapping_add(1);
        let Some(record) = self.find(name) else {
            let start = self.data.len();
            (self.published, self.links) = (start, Vec::new());
            let added = self.add(name, value);
            self.published = 0;
            let links = std::mem::take(&mut self.links);
            if let Err(full) = added {
                for &(link, old) in links.iter().rev() {
                    self.set_u32(link, old);
                }
                self.data.truncate(start);
                self.serial = self.serial.wrapping_sub(1);
                return Err(full);
            }
            return Ok(Change::Added {
                tail: start..self.data.len(),
                links: links.into_iter().map(|(link, _)| link).collect(),
            });
        };
        let serial = self.u32_at(record + info::SERIAL);
        assert!(
            serial & LONG_FLAG == 0 && value.len() < VALUE_MAX,
            "a long value is set once"
        );
        let old = (serial >> 24) as usize;
        let value_at = record + info::VALUE;
        // The old value, with its NUL, for readers meanwhile.
        self.data
            .copy_within(value_at..=value_at + old, DIRTY_BACKUP);
        let dirty = serial | DIRTY;
        self.data[value_at..value_at + VALUE_MAX].fill(0);
        self.data[value_at..value_at + value.len()].copy_from_slice(value.as_bytes());
        let len = u32::try_from(value.len()).expect("short");
        self.set_u32(
            record + info::SERIAL,
            len << 24 | (dirty.wrapping_add(1) & 0x00ff_ffff),
        );
        Ok(Change::Updated { record, dirty })
    }

    /// Builds an area holding `properties`.
    pub fn from_properties<'a>(
        properties: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, AreaFull> {
        let mut area = Self::new();
        for (name, value) in properties {
            area.add(name, value)?;
        }
        Ok(area)
    }

    /// The area as Bionic maps it: header, data, zero padding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0; AREA_SIZE];
        let used = u32::try_from(self.data.len()).expect("bounded by AREA_SIZE");
        out[0..4].copy_from_slice(&used.to_le_bytes());
        out[AREA_SERIAL..AREA_SERIAL + 4].copy_from_slice(&self.serial.to_le_bytes());
        out[8..12].copy_from_slice(&AREA_MAGIC.to_le_bytes());
        out[12..16].copy_from_slice(&AREA_VERSION.to_le_bytes());
        out[HEADER_SIZE..HEADER_SIZE + self.data.len()].copy_from_slice(&self.data);
        out
    }

    fn u32_at(&self, offset: usize) -> u32 {
        u32::from_le_bytes(self.data[offset..offset + 4].try_into().expect("4 bytes"))
    }

    fn set_u32(&mut self, offset: usize, value: u32) {
        if offset < self.published {
            self.links.push((offset, self.u32_at(offset)));
        }
        self.data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Reserves `size` bytes, 4-byte aligned, as Bionic's `allocate_obj`.
    fn allocate(&mut self, size: usize) -> Result<usize, AreaFull> {
        let offset = self.data.len();
        let new_len = offset + size.next_multiple_of(4);
        if HEADER_SIZE + new_len > AREA_SIZE {
            return Err(AreaFull);
        }
        self.data.resize(new_len, 0);
        Ok(offset)
    }

    fn new_node(&mut self, name: &[u8]) -> Result<usize, AreaFull> {
        let offset = self.allocate(node::NAME + name.len() + 1)?;
        self.set_u32(
            offset + node::NAMELEN,
            u32::try_from(name.len()).expect("short"),
        );
        self.data[offset + node::NAME..offset + node::NAME + name.len()].copy_from_slice(name);
        Ok(offset)
    }

    fn node_name(&self, node: usize) -> &[u8] {
        let len = self.u32_at(node + node::NAMELEN) as usize;
        &self.data[node + node::NAME..node + node::NAME + len]
    }

    /// Finds the sibling named `name` in the tree rooted at `node`, adding it
    /// if absent. Siblings form a binary tree ordered by length, then bytes.
    fn find_or_add_sibling(&mut self, mut node: usize, name: &[u8]) -> Result<usize, AreaFull> {
        loop {
            let link = match compare_segments(name, self.node_name(node)) {
                std::cmp::Ordering::Equal => return Ok(node),
                std::cmp::Ordering::Less => node + node::LEFT,
                std::cmp::Ordering::Greater => node + node::RIGHT,
            };
            match self.u32_at(link) {
                0 => {
                    let added = self.new_node(name)?;
                    self.set_u32(link, offset_u32(added));
                    return Ok(added);
                }
                next => node = next as usize,
            }
        }
    }

    /// Adds a property, as init's first `__system_property_add` does. Names
    /// must be new, with no empty segment.
    pub fn add(&mut self, name: &str, value: &str) -> Result<(), AreaFull> {
        let mut node = 0;
        for segment in name.split('.') {
            assert!(
                !segment.is_empty(),
                "property name {name:?} has an empty segment"
            );
            node = match self.u32_at(node + node::CHILDREN) {
                0 => {
                    let child = self.new_node(segment.as_bytes())?;
                    self.set_u32(node + node::CHILDREN, offset_u32(child));
                    child
                }
                first => self.find_or_add_sibling(first as usize, segment.as_bytes())?,
            };
        }
        assert_eq!(
            self.u32_at(node + node::PROP),
            0,
            "property {name:?} added twice"
        );
        let record = self.new_record(name.as_bytes(), value.as_bytes())?;
        self.set_u32(node + node::PROP, offset_u32(record));
        Ok(())
    }

    /// Writes a `prop_info` record, with a long value stored after it.
    fn new_record(&mut self, name: &[u8], value: &[u8]) -> Result<usize, AreaFull> {
        let record = self.allocate(info::NAME + name.len() + 1)?;
        self.data[record + info::NAME..record + info::NAME + name.len()].copy_from_slice(name);
        if value.len() < VALUE_MAX {
            let serial = u32::try_from(value.len()).expect("short") << 24;
            self.set_u32(record + info::SERIAL, serial);
            self.data[record + info::VALUE..record + info::VALUE + value.len()]
                .copy_from_slice(value);
        } else {
            let long = self.allocate(value.len() + 1)?;
            self.data[long..long + value.len()].copy_from_slice(value);
            let error_len = u32::try_from(LONG_LEGACY_ERROR.len()).expect("short");
            self.set_u32(record + info::SERIAL, error_len << 24 | LONG_FLAG);
            let error = record + info::VALUE;
            self.data[error..error + LONG_LEGACY_ERROR.len()].copy_from_slice(LONG_LEGACY_ERROR);
            // The offset is from the record, not from the data start.
            self.set_u32(record + LONG_OFFSET_FIELD, offset_u32(long - record));
        }
        Ok(record)
    }
}

fn offset_u32(offset: usize) -> u32 {
    u32::try_from(offset).expect("bounded by AREA_SIZE")
}

/// Bionic's `cmp_prop_name`: shorter names first, then byte order.
fn compare_segments(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Reading areas as Bionic does, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Looks a property up in a serialized area exactly as Bionic's
    /// `prop_area::find` and `__system_property_read_callback` do.
    pub(crate) fn lookup(area: &[u8], name: &str) -> Option<String> {
        let u32_at = |offset: usize| {
            u32::from_le_bytes(area[offset..offset + 4].try_into().unwrap()) as usize
        };
        assert_eq!(u32_at(8), AREA_MAGIC as usize);
        assert_eq!(u32_at(12), AREA_VERSION as usize);
        let data = HEADER_SIZE;
        let name_of = |node: usize| {
            let len = u32_at(data + node + node::NAMELEN);
            &area[data + node + node::NAME..data + node + node::NAME + len]
        };
        let mut node = 0;
        for segment in name.split('.') {
            let mut sibling = u32_at(data + node + node::CHILDREN);
            loop {
                if sibling == 0 {
                    return None;
                }
                match compare_segments(segment.as_bytes(), name_of(sibling)) {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => sibling = u32_at(data + sibling + node::LEFT),
                    std::cmp::Ordering::Greater => sibling = u32_at(data + sibling + node::RIGHT),
                }
            }
            node = sibling;
        }
        let record = data + u32_at(data + node + node::PROP);
        if record == data {
            return None;
        }
        let serial = u32::try_from(u32_at(record + info::SERIAL)).unwrap();
        let stored_name = &area[record + info::NAME..];
        let end = stored_name.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&stored_name[..end], name.as_bytes());
        let value = if serial & LONG_FLAG != 0 {
            let long = record + u32_at(record + LONG_OFFSET_FIELD);
            let end = area[long..].iter().position(|&b| b == 0).unwrap();
            &area[long..long + end]
        } else if serial & DIRTY != 0 {
            // Being changed: the old value is in the backup.
            let len = (serial >> 24) as usize;
            &area[data + DIRTY_BACKUP..data + DIRTY_BACKUP + len]
        } else {
            let len = (serial >> 24) as usize;
            &area[record + info::VALUE..record + info::VALUE + len]
        };
        Some(String::from_utf8(value.to_vec()).unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::lookup;
    use super::*;

    #[test]
    fn exports_are_read_from_rc_files() {
        let text = "# export NO no\non early-init\n    export A /a\nexport B b:c \nexport C\n";
        let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        assert_eq!(exports(text), [pair("A", "/a"), pair("B", "b:c")]);
    }

    #[test]
    fn programs_have_a_path_unless_the_root_exports_one() {
        let root = Tmpfs::new(0o755).unwrap();
        let path = |root: &Path| {
            let all = environment(root).into_iter();
            all.filter(|(name, _)| name == "PATH").collect::<Vec<_>>()
        };
        assert_eq!(path(root.host()), [("PATH".to_owned(), PATH.to_owned())]);
        assert!(PATH.split(':').all(|directory| directory.ends_with("bin")));
        let rc = root.host().join("init.environ.rc");
        std::fs::write(rc, "    export PATH /own\n").unwrap();
        assert_eq!(path(root.host()), [("PATH".to_owned(), "/own".to_owned())]);
    }

    #[test]
    fn the_device_has_features_unless_the_root_declares_its_own() {
        let root = Tmpfs::new(0o755).unwrap();
        let features = features(root.host()).unwrap().expect("budwood's");
        let xml = std::fs::read_to_string(features.host().join("budwood.xml")).unwrap();
        let lines: Vec<&str> = xml.lines().collect();
        assert_eq!(lines.len(), 2 + FEATURES.len());
        assert_eq!((lines[0], lines[17]), ("<permissions>", "</permissions>"));
        let widgets = "    <feature name=\"android.software.app_widgets\" />";
        assert!(lines.contains(&widgets));
        std::fs::create_dir_all(root.host().join("vendor/etc/permissions")).unwrap();
        assert!(super::features(root.host()).unwrap().is_none());
    }

    #[test]
    fn the_vendor_manifest_declares_budwoods_hals_unless_the_root_has_one() {
        let root = std::env::temp_dir().join(format!("budwood-vintf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let hals = [
            DeclaredHal {
                package: "android.hardware.health",
                version: 4,
                instance: "IHealth/default",
            },
            DeclaredHal {
                package: "test.hal",
                version: 1,
                instance: "IThing/other",
            },
        ];
        assert_eq!(
            vendor_manifest(&root, &hals, "own").as_deref(),
            Some(
                "<manifest version=\"1.0\" type=\"device\">\n\
                 \x20   <hal format=\"aidl\">\n\
                 \x20       <name>android.hardware.health</name>\n\
                 \x20       <version>4</version>\n\
                 \x20       <fqname>IHealth/default</fqname>\n\
                 \x20   </hal>\n\
                 \x20   <hal format=\"aidl\">\n\
                 \x20       <name>test.hal</name>\n\
                 \x20       <version>1</version>\n\
                 \x20       <fqname>IThing/other</fqname>\n\
                 \x20   </hal>\n\
                 \x20   <hal format=\"native\">\n\
                 \x20       <name>mapper</name>\n\
                 \x20       <version>5.0</version>\n\
                 \x20       <interface>\n\
                 \x20           <instance>own</instance>\n\
                 \x20       </interface>\n\
                 \x20   </hal>\n\
                 </manifest>\n"
            )
        );
        // It is for the latest release the system knows.
        let matrices = root.join("system/etc/vintf");
        std::fs::create_dir_all(&matrices).unwrap();
        let add = |name: &str| std::fs::write(matrices.join(name), []).unwrap();
        add("compatibility_matrix.8.xml");
        add("compatibility_matrix.device.xml");
        add("manifest.xml");
        assert_eq!(vendor_level(&root), None);
        add("compatibility_matrix.202504.xml");
        add("compatibility_matrix.202404.xml");
        assert_eq!(vendor_level(&root), Some(202_504));
        let made = vendor_manifest(&root, &hals, "own").unwrap();
        let start = "<manifest version=\"1.0\" type=\"device\" target-level=\"202504\">\n";
        assert!(made.starts_with(start), "{made}");
        let policy =
            "<sepolicy>\n        <version>202504</version>\n    </sepolicy>\n</manifest>\n";
        assert!(made.ends_with(policy), "{made}");
        let own = root.join("vendor/etc/vintf");
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("manifest.xml"), "<manifest/>").unwrap();
        let kept = vendor_manifest(&root, &hals, "own");
        assert_eq!(kept, None, "the root's own stays");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn mnt_holds_what_init_makes_there() {
        use std::os::unix::fs::PermissionsExt as _;
        let mnt = mnt_tmpfs().unwrap();
        let mode = |dir: &str| {
            std::fs::symlink_metadata(mnt.host().join(dir))
                .unwrap()
                .permissions()
                .mode()
        };
        assert_eq!(mode(""), 0o40755);
        assert_eq!(mode("user/0/emulated/0"), 0o40755);
        assert_eq!(mode("pass_through/0/emulated"), 0o40710);
        assert_eq!(mode("secure"), 0o40700);
        assert_eq!(mode("media_rw"), 0o40750);
        assert_eq!(mode("expand"), 0o40771);
        assert_eq!(mode("appfuse"), 0o40711);
        assert_eq!(mode("runtime/full/self"), 0o40755);
        let entries = std::fs::read_dir(mnt.host()).unwrap().count();
        assert_eq!(entries, 12, "eleven directories and /mnt/sdcard");
        assert_eq!(mode("installer"), 0o40755);
        let user = mnt.host().join("user");
        let paths = |binds: Vec<(Vec<u8>, PathBuf)>| -> Vec<(String, PathBuf)> {
            let path = |at| String::from_utf8(at).unwrap();
            binds
                .into_iter()
                .map(|(at, host)| (path(at), host))
                .collect()
        };
        assert_eq!(
            paths(mnt_binds(&mnt)),
            ["/mnt/installer", "/mnt/androidwritable"].map(|at| (at.to_owned(), user.clone()))
        );
        let shared = shared_storage(Path::new("/r"));
        let at = |at: &str| {
            let found = shared.iter().filter(|view| view.at == at.as_bytes());
            let [view] = found.collect::<Vec<_>>()[..] else {
                panic!("{at} is there once");
            };
            (view.host.to_str().unwrap().to_owned(), view.kept)
        };
        for tree in ["installer", "androidwritable", "user"] {
            let view = format!("/mnt/{tree}/0/emulated");
            assert_eq!(at(&view), ("/r/data/media".to_owned(), true));
            for own in ["data", "obb"] {
                let own = format!("/0/Android/{own}");
                let host = format!("/r/data/media{own}");
                assert_eq!(at(&format!("{view}{own}")), (host, false));
            }
        }
        let own = at("/mnt/pass_through/0/emulated");
        assert_eq!(own, ("/r/data/media".to_owned(), false));
        assert_eq!(shared.len(), 10);
        let link = |at: &str| std::fs::read_link(mnt.host().join(at)).unwrap();
        assert_eq!(link("sdcard"), Path::new("/storage/self/primary"));
        assert_eq!(
            link("runtime/default/self/primary"),
            Path::new("/mnt/user/0/primary")
        );
        assert_eq!(
            link("user/0/self/primary"),
            Path::new("/storage/emulated/0")
        );
        let host = mnt.host().to_path_buf();
        drop(mnt);
        assert!(!host.exists(), "gone with the last mount");
    }

    fn derived(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut properties = pairs
            .iter()
            .map(|&(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        derive_properties(&mut properties);
        properties
    }

    #[test]
    fn product_names_come_from_the_first_partition_that_has_them() {
        let p = derived(&[
            ("ro.product.system.model", "mainline"),
            ("ro.product.system_ext.model", "SDK"),
            ("ro.product.vendor.brand", "vendor-brand"),
            ("ro.product.odm.brand", ""),
            ("ro.product.system.name", "sys"),
            ("ro.product.manufacturer", "set"),
            ("ro.product.system.manufacturer", "ignored"),
        ]);
        assert_eq!(p["ro.product.model"], "SDK", "system_ext before system");
        assert_eq!(
            p["ro.product.brand"], "vendor-brand",
            "an empty one skipped"
        );
        assert_eq!(p["ro.product.name"], "sys");
        assert_eq!(p["ro.product.manufacturer"], "set", "set by the image");
        assert!(!p.contains_key("ro.product.device"), "no source");
        // The image may order the sources itself.
        let p = derived(&[
            ("ro.product.property_source_order", "system,system_ext"),
            ("ro.product.system.model", "mainline"),
            ("ro.product.system_ext.model", "SDK"),
        ]);
        assert_eq!(p["ro.product.model"], "mainline");
    }

    #[test]
    fn the_vendors_patch_level_is_the_systems_unless_it_has_one() {
        let level = |text: &str| {
            let mut properties = BTreeMap::new();
            parse_properties(text, &mut properties);
            derive_properties(&mut properties);
            properties.get(VENDOR_SECURITY_PATCH).cloned()
        };
        let system = "ro.build.version.security_patch=2025-07-05\n";
        assert_eq!(level(system).as_deref(), Some("2025-07-05"));
        let both = format!("{system}{VENDOR_SECURITY_PATCH}=2024-01-01\n");
        assert_eq!(level(&both).as_deref(), Some("2024-01-01"));
        assert_eq!(level(""), None);
    }

    #[test]
    fn the_fingerprint_is_built_from_its_parts() {
        let p = derived(&[
            ("ro.product.system.brand", "Android"),
            ("ro.product.system.name", "sdk"),
            ("ro.product.system.device", "emu64a"),
            ("ro.build.version.release_or_codename", "16"),
            ("ro.build.id", "BP22"),
            ("ro.build.version.incremental", "123"),
            ("ro.build.type", "userdebug"),
            ("ro.build.tags", "dev-keys"),
        ]);
        assert_eq!(
            p["ro.build.fingerprint"],
            "Android/sdk/emu64a:16/BP22/123:userdebug/dev-keys"
        );
        let p = derived(&[("ro.build.id", "X")]);
        assert_eq!(
            p["ro.build.fingerprint"],
            "unknown/unknown/unknown:unknown/X/unknown:unknown/unknown"
        );
        let p = derived(&[("ro.build.fingerprint", "kept"), ("ro.build.id", "X")]);
        assert_eq!(p["ro.build.fingerprint"], "kept");
    }

    #[test]
    fn abi_lists_come_from_one_partition() {
        let p = derived(&[
            ("ro.system.product.cpu.abilist64", "arm64-v8a"),
            ("ro.system.product.cpu.abilist32", ""),
        ]);
        assert_eq!(p["ro.product.cpu.abilist"], "arm64-v8a");
        assert_eq!(p["ro.product.cpu.abilist64"], "arm64-v8a");
        assert_eq!(p["ro.product.cpu.abilist32"], "");
        // Both lists from the first partition with either, vendor's here.
        let p = derived(&[
            ("ro.system.product.cpu.abilist64", "system64"),
            ("ro.vendor.product.cpu.abilist32", "armeabi-v7a,armeabi"),
            ("ro.vendor.product.cpu.abilist64", "arm64-v8a"),
            ("ro.odm.product.cpu.abilist64", ""),
        ]);
        assert_eq!(p["ro.product.cpu.abilist"], "arm64-v8a,armeabi-v7a,armeabi");
        assert_eq!(p["ro.product.cpu.abilist64"], "arm64-v8a");
        assert_eq!(p["ro.product.cpu.abilist32"], "armeabi-v7a,armeabi");
        let p = derived(&[("ro.product.cpu.abilist32", "x")]);
        assert_eq!(p["ro.product.cpu.abilist"], "", "no source");
        assert_eq!(p["ro.product.cpu.abilist32"], "x", "set once, by the image");
        assert_eq!(p["ro.product.cpu.abilist64"], "");
        // A list the image sets keeps the others as they are.
        let p = derived(&[
            ("ro.product.cpu.abilist", "set"),
            ("ro.system.product.cpu.abilist64", "arm64-v8a"),
        ]);
        assert_eq!(p["ro.product.cpu.abilist"], "set");
        assert!(!p.contains_key("ro.product.cpu.abilist64"));
    }

    #[test]
    fn properties_are_found_as_bionic_finds_them() {
        let props = [
            ("ro.build.version.sdk", "36"),
            ("ro.build.version.release", "16"),
            ("ro.product.cpu.abilist", "arm64-v8a"),
            ("ro.debuggable", "0"),
            ("persist.sys.locale", "en-US"),
            ("ro", "root-level"),
            ("a.b.c.d.e", ""),
        ];
        let area = PropertyArea::from_properties(props).unwrap().to_bytes();
        assert_eq!(area.len(), AREA_SIZE);
        for (name, value) in props {
            assert_eq!(lookup(&area, name).as_deref(), Some(value), "{name}");
        }
        assert_eq!(
            lookup(&area, "ro.build"),
            None,
            "an inner node has no value"
        );
        assert_eq!(lookup(&area, "ro.build.version.codename"), None);
        assert_eq!(lookup(&area, "missing"), None);
    }

    #[test]
    fn long_values_are_stored_out_of_line() {
        let long = "x".repeat(VALUE_MAX + 10);
        let exact = "y".repeat(VALUE_MAX - 1);
        let area = PropertyArea::from_properties([
            ("ro.long", long.as_str()),
            ("ro.exact", exact.as_str()),
        ])
        .unwrap()
        .to_bytes();
        assert_eq!(lookup(&area, "ro.long"), Some(long));
        assert_eq!(
            lookup(&area, "ro.exact"),
            Some(exact),
            "the longest inline value"
        );
    }

    #[test]
    fn header_and_alignment() {
        let area = PropertyArea::from_properties([("odd.n", "v")]).unwrap();
        assert!(area.data.len().is_multiple_of(4));
        let bytes = area.to_bytes();
        let used = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        assert_eq!(used, area.data.len());
        assert!(bytes[HEADER_SIZE + used..].iter().all(|&b| b == 0));
    }

    #[test]
    fn a_new_area_holds_a_dirty_backup_after_its_root() {
        let area = PropertyArea::new();
        assert_eq!(area.data().len(), node::NAME + VALUE_MAX);
        assert_eq!(DIRTY_BACKUP, node::NAME);
        assert_eq!(area.serial(), 0);
        assert_eq!(area.find("ro.anything"), None);
    }

    #[test]
    fn setting_adds_and_tells_what_links_the_new_nodes() {
        let mut area = PropertyArea::from_properties([("ro.a", "1")]).unwrap();
        let before = area.data().len();
        // A sibling of `a` under `ro`: one word, `a`'s right link, joins it.
        let change = area.set("ro.bb", "2").unwrap();
        let Change::Added { tail, links } = change else {
            panic!("an addition, got {change:?}");
        };
        assert_eq!(tail, before..area.data().len());
        assert_eq!(links.len(), 1);
        assert!(links.iter().all(|&link| link < before));
        let bytes = area.to_bytes();
        assert_eq!(lookup(&bytes, "ro.bb").as_deref(), Some("2"));
        assert_eq!(area.serial(), 1);
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 1);
        // A property at an inner node that had none: its record link.
        let change = area.set("ro", "top").unwrap();
        let Change::Added { links, .. } = change else {
            panic!("an addition");
        };
        assert_eq!(links.len(), 1);
        assert_eq!(lookup(&area.to_bytes(), "ro").as_deref(), Some("top"));
        // Into an empty area: the root's first child.
        let mut empty = PropertyArea::new();
        let Change::Added { links, .. } = empty.set("x", "y").unwrap() else {
            panic!("an addition");
        };
        assert_eq!(links, [node::CHILDREN]);
    }

    #[test]
    fn setting_again_changes_the_value_in_place() {
        let mut area = PropertyArea::from_properties([("sys.x", "old")]).unwrap();
        let record = area.find("sys.x").unwrap();
        let before = area.data().len();
        let change = area.set("sys.x", "newer").unwrap();
        assert_eq!(area.data().len(), before, "nothing added");
        let Change::Updated {
            record: changed,
            dirty,
        } = change
        else {
            panic!("an update, got {change:?}");
        };
        assert_eq!(changed, record);
        assert_eq!(dirty, 3 << 24 | DIRTY, "the old length, dirty");
        let serial = area.u32_at(record + info::SERIAL);
        assert_eq!(serial, 5 << 24 | 2);
        let mut bytes = area.to_bytes();
        assert_eq!(lookup(&bytes, "sys.x").as_deref(), Some("newer"));
        // Readers that see the dirty serial get the old value.
        let at = HEADER_SIZE + record + info::SERIAL;
        bytes[at..at + 4].copy_from_slice(&dirty.to_le_bytes());
        assert_eq!(lookup(&bytes, "sys.x").as_deref(), Some("old"));
        // A shorter value leaves nothing of the longer one.
        area.set("sys.x", "n").unwrap();
        let value = &area.data()[record + info::VALUE..record + info::VALUE + VALUE_MAX];
        assert_eq!(value[0], b'n');
        assert!(value[1..].iter().all(|&b| b == 0));
        assert_eq!(area.u32_at(record + info::SERIAL), 1 << 24 | 4);
        assert_eq!(area.serial(), 2);
    }

    #[test]
    fn a_failed_addition_leaves_the_area_as_it_was() {
        let mut area = PropertyArea::new();
        let value = "v".repeat(50);
        let room = |area: &PropertyArea| AREA_SIZE - HEADER_SIZE - area.data().len();
        let mut added = 0;
        while room(&area) > 1000 {
            area.set(&format!("p.n{added}"), &value).unwrap();
            added += 1;
        }
        // Fill all but 40 bytes with a long value: a 24-byte node "f", a
        // 100-byte record, and the value.
        let filler = "f".repeat(room(&area) - 40 - 24 - 100 - 1);
        area.set("f", &filler).unwrap();
        assert_eq!(room(&area), 40);
        let (data, serial) = (area.data().to_vec(), area.serial());
        assert_eq!(serial, added + 1);
        // Its first node fits, and is linked in, before the rest does not.
        assert_eq!(area.set("q.long.name", &value), Err(AreaFull));
        assert_eq!((area.data(), area.serial()), (&data[..], serial));
        assert_eq!(area.find("q.long.name"), None);
        assert_eq!(area.find("q"), None);
        // Changing a value still works.
        assert!(matches!(area.set("p.n0", "w"), Ok(Change::Updated { .. })));
    }

    #[test]
    fn the_area_fills_up() {
        let mut area = PropertyArea::new();
        let value = "v".repeat(50);
        let mut added = 0;
        while area.add(&format!("p.n{added}"), &value).is_ok() {
            added += 1;
        }
        assert!(added > 500, "{added} properties fit");
        assert!(HEADER_SIZE + area.data.len() <= AREA_SIZE);
    }

    /// Encodes a manifest the way protoc would, with an extra field to skip.
    fn manifest_bytes(name: &str, version: u64) -> Vec<u8> {
        let mut out = vec![0x0a, u8::try_from(name.len()).unwrap()];
        out.extend_from_slice(name.as_bytes());
        out.push(0x10);
        let mut v = version;
        loop {
            let byte = u8::try_from(v & 0x7f).unwrap();
            v >>= 7;
            if v == 0 {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
        out.extend_from_slice(&[0x3a, 0x07]);
        out.extend_from_slice(b"libx.so");
        out
    }

    #[test]
    fn manifests() {
        let parsed = ApexManifest::parse(&manifest_bytes("com.android.art", 360_090_000)).unwrap();
        assert_eq!(
            parsed,
            ApexManifest {
                name: "com.android.art".into(),
                version: 360_090_000
            }
        );
        // The bytes from a real image's com.android.art manifest.
        let real = [
            0x0a, 0x0f, b'c', b'o', b'm', b'.', b'a', b'n', b'd', b'r', b'o', b'i', b'd', b'.',
            b'a', b'r', b't', 0x10, 0x9f, 0x96, 0xf3, 0xab, 0x01,
        ];
        assert_eq!(ApexManifest::parse(&real).unwrap().version, 360_499_999);
        assert_eq!(
            ApexManifest::parse(&real[..10]),
            Err(BadManifest),
            "truncated"
        );
        assert_eq!(
            ApexManifest::parse(&[0x10, 0x01]),
            Err(BadManifest),
            "no name"
        );
        assert_eq!(
            ApexManifest::parse(&[0x0b]),
            Err(BadManifest),
            "unknown wire type"
        );
        assert_eq!(
            ApexManifest::parse(&[0x10; 12]),
            Err(BadManifest),
            "endless varint"
        );
    }

    #[test]
    fn apex_info_lists() {
        let dir = std::env::temp_dir().join(format!("budwood-apex-{}", std::process::id()));
        for (name, version) in [("com.android.art", 7), ("com.android.i18n", 3)] {
            std::fs::create_dir_all(dir.join("apex").join(name)).unwrap();
            std::fs::write(
                dir.join("apex").join(name).join("apex_manifest.pb"),
                manifest_bytes(name, version),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.join("apex/not-an-apex")).unwrap();
        std::fs::create_dir_all(dir.join("system/apex")).unwrap();
        std::fs::write(dir.join("system/apex/com.android.art.capex"), b"").unwrap();
        let apexes = installed_apexes(&dir);
        assert_eq!(apexes.len(), 2);
        let xml = apex_info_list(&dir, &apexes);
        assert!(xml.contains(
            r#"moduleName="com.android.art" modulePath="/system/apex/com.android.art.capex""#
        ));
        assert!(xml.contains(
            r#"moduleName="com.android.i18n" modulePath="/system/apex/com.android.i18n.apex""#
        ));
        assert!(xml.contains(r#"versionCode="7""#));
        assert_eq!(xml.matches("isActive=\"true\"").count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(xml_escape(r#"a&"<>"#), "a&amp;&quot;&lt;&gt;");
    }

    #[test]
    fn build_prop_parsing() {
        let mut props = BTreeMap::new();
        parse_properties(
            "# comment\n\
             ro.a=1\n\
             import /vendor/x.prop\n\
             ro.b = spaced value \n\
             ro.a?=ignored\n\
             ro.c?=set\n\
             no-equals-sign\n\
             =no-name\n",
            &mut props,
        );
        parse_properties("ro.a=2\n", &mut props);
        let expect: BTreeMap<String, String> =
            [("ro.a", "2"), ("ro.b", "spaced value"), ("ro.c", "set")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
        assert_eq!(props, expect);
    }

    #[test]
    fn heaps_have_a_phones_sizes_unless_the_image_says() {
        let root = std::env::temp_dir().join(format!("budwood-heap-{}", std::process::id()));
        std::fs::create_dir_all(root.join("vendor")).unwrap();
        std::fs::write(root.join("vendor/build.prop"), "dalvik.vm.heapsize=1g\n").unwrap();
        let props = load_properties(&root, 6 << 30);
        std::fs::remove_dir_all(&root).unwrap();
        let get = |name: &str| props.get(name).map(String::as_str);
        assert_eq!(get("dalvik.vm.heapgrowthlimit"), Some("256m"));
        assert_eq!(get("qemu.hw.mainkeys"), Some("0"), "no buttons");
        assert_eq!(get("dalvik.vm.dex2oat64.enabled"), Some("true"));
        assert_eq!(get("dalvik.vm.heapsize"), Some("1g"));
        for (mib, growth, utilization) in [
            (16384, "256m", "0.5"),
            (6144, "256m", "0.5"),
            (6143, "192m", "0.6"),
            (4096, "192m", "0.6"),
            (2048, "192m", "0.75"),
            (2047, "96m", "0.75"),
            (0, "96m", "0.75"),
        ] {
            let heap: BTreeMap<_, _> = heap_properties(mib << 20).collect();
            assert_eq!(heap["dalvik.vm.heapgrowthlimit"], growth, "{mib}");
            assert_eq!(
                heap["dalvik.vm.heaptargetutilization"], utilization,
                "{mib}"
            );
        }
    }

    #[test]
    fn the_device_enables_the_compacting_collector_unless_the_image_says() {
        let root = std::env::temp_dir().join(format!("budwood-props-{}", std::process::id()));
        std::fs::create_dir_all(root.join("system")).unwrap();
        std::fs::write(root.join("system/build.prop"), "ro.x=1\n").unwrap();
        let props = load_properties(&root, 6 << 30);
        assert_eq!(
            props.get("ro.dalvik.vm.enable_uffd_gc").map(String::as_str),
            Some("true")
        );
        assert_eq!(props.get("ro.x").map(String::as_str), Some("1"));
        std::fs::create_dir_all(root.join("vendor")).unwrap();
        std::fs::write(
            root.join("vendor/build.prop"),
            "ro.dalvik.vm.enable_uffd_gc=false\n",
        )
        .unwrap();
        let props = load_properties(&root, 6 << 30);
        assert_eq!(
            props.get("ro.dalvik.vm.enable_uffd_gc").map(String::as_str),
            Some("false")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn apps_left_out_are_hidden_where_they_are() {
        let root = Tmpfs::new(0o755).unwrap();
        assert!(hidden_apps(root.host()).unwrap().is_empty());
        let app = "system_ext/priv-app/SdkSetup";
        std::fs::create_dir_all(root.host().join(app)).unwrap();
        let hidden = hidden_apps(root.host()).unwrap();
        let [(path, empty)] = &hidden[..] else {
            panic!("{hidden:?}");
        };
        assert_eq!(path, format!("/{app}").as_bytes());
        assert_eq!(std::fs::read_dir(empty.host()).unwrap().count(), 0);
    }
}
