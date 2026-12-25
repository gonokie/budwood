//! Makes an Android root from Google's emulator image: what an Android
//! device's init and apexd would present to its programs.
//!
//! There are `/system`, `/system_ext` and `/product` from the image's
//! partitions, the software `KeyMint` from its `/vendor`, and every APEX of
//! `/system/apex` unpacked at `/apex/<name>`. Each file has the owner, mode and
//! label the image gives it. What init sets up before any app runs is done by
//! Android's own programs, under budwood.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread;

mod bytes;
mod disk;
mod download;
mod ext4;
mod mapped;
mod tree;
mod zip;

use mapped::Mapped;
use tree::Tree;

pub use download::{SIZE, TERMS, download};

/// How far an Android root is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// This many of the image's bytes are there, of so many.
    Downloading(u64, u64),
    /// The image is unpacked to this percentage.
    Unpacking(u8),
    /// Android's own programs do the rest.
    Finishing,
}

/// Told how far it is, from any thread.
pub type OnStep<'a> = &'a (dyn Fn(Step) + Sync);

/// The room that is needed next to the root while it is made, in bytes. Of it
/// 1.5 GB are the root's.
const ROOM: u64 = 5_000_000_000;

/// The partitions mounted under `/`, after system: `system_ext` for the
/// platform's own additions, product for the image's apps, its overlays and its
/// configuration.
const PARTITIONS: [&str; 2] = ["system_ext", "product"];

/// What budwood runs of the vendor partition: its software `KeyMint`, which
/// keystore2 keeps its keys with, and the libraries that takes. The rest is for
/// the emulator's hardware (a radio, sensors, cameras), which budwood does not
/// have, and declaring it would have `system_server` wait for it.
const VENDOR_FILES: [&str; 24] = [
    "bin/hw/android.hardware.security.keymint-service",
    "etc/init/android.hardware.security.keymint-service.rc",
    "etc/vintf/manifest/android.hardware.security.keymint-service.xml",
    "etc/vintf/manifest/android.hardware.security.secureclock-service.xml",
    "etc/vintf/manifest/android.hardware.security.sharedsecret-service.xml",
    "lib64/android.hardware.security.keymint-V4-ndk.so",
    "lib64/android.hardware.security.rkp-V3-ndk.so",
    "lib64/android.hardware.security.secureclock-V1-ndk.so",
    "lib64/android.hardware.security.sharedsecret-V1-ndk.so",
    "lib64/lib_android_keymaster_keymint_utils.so",
    "lib64/libbase.so",
    "lib64/libc++.so",
    "lib64/libcppbor.so",
    "lib64/libcppcose_rkp.so",
    "lib64/libcrypto.so",
    "lib64/libcutils.so",
    "lib64/libhardware.so",
    "lib64/libhidlbase.so",
    "lib64/libkeymaster_messages.so",
    "lib64/libkeymaster_portable.so",
    "lib64/libkeymint.so",
    "lib64/libpuresoftkeymasterdevice.so",
    "lib64/libsoft_attestation_cert.so",
    "lib64/libutils.so",
];

/// What init makes at boot that programs rely on: linkerconfig writes to
/// `/linkerconfig`, `derive_classpath` to `/data/system/environ`, and programs
/// keep their files in `/data/local/tmp`.
const BOOT_DIRECTORIES: [&str; 3] = ["linkerconfig", "data/system/environ", "data/local/tmp"];

/// Makes an Android root at `root`, which must not be there or be empty, from
/// the zip file `image`. `budwood` is the program to run Android's with. Nothing
/// is at `root` before all of it is.
pub fn prepare(root: &Path, image: &Path, budwood: &Path, on: OnStep<'_>) -> Result<(), String> {
    let is_used = match fs::read_dir(root) {
        Ok(mut entries) => entries.next().is_some(),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    };
    if is_used {
        return Err(format!("{} is there, and is not empty", root.display()));
    }
    let name = root.file_name().ok_or("the root needs a name")?;
    let parent = match root.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let failed = |e| format!("cannot write in {}: {e}", parent.display());
    fs::create_dir_all(parent).map_err(failed)?;
    let mut hidden = std::ffi::OsString::from(".");
    hidden.push(name);
    hidden.push(".preparing");
    let work = parent.join(hidden);
    // One that was not finished.
    remove(&work)?;
    if room(parent).is_some_and(|room| room < ROOM) {
        let needs = ROOM / 1_000_000_000;
        return Err(format!(
            "Android needs {needs} GB free while it is prepared"
        ));
    }
    fs::create_dir(&work).map_err(failed)?;
    let made =
        make(&work, image, budwood, on).and_then(|made| fs::rename(made, root).map_err(failed));
    let removed = remove(&work);
    made.and(removed)
}

/// Makes the root in `work`, and gives where it is.
fn make(work: &Path, image: &Path, budwood: &Path, on: OnStep<'_>) -> Result<PathBuf, String> {
    let root = work.join("root");
    on(Step::Unpacking(0));
    let disk = {
        let zip = Mapped::open(image)?;
        let system = zip::Entry::find(&zip, "arm64-v8a/system.img")?;
        let size = u64::try_from(system.size).expect("a size");
        let mut disk = Mapped::create(&work.join("system.img"), size)?;
        system.unpack(&mut disk)?;
        disk
    };
    // It stays for as long as it is mapped.
    fs::remove_file(work.join("system.img")).map_err(|e| e.to_string())?;
    on(Step::Unpacking(20));
    let partitions = disk::partitions(&disk)?;
    let partition = |name: &str| {
        let found = partitions.iter().find(|(other, _)| other == name);
        let (_, data) = found.ok_or_else(|| format!("the image has no {name}"))?;
        ext4::Ext4::new(data).map_err(|e| format!("{name}: {e}"))
    };
    let mut trees = vec![Tree::make(&partition("system")?, &root, None)?];
    for name in PARTITIONS {
        trees.push(Tree::make(&partition(name)?, &root.join(name), None)?);
    }
    let vendor = partition("vendor")?;
    let vendor = Tree::make(&vendor, &root.join("vendor"), Some(&VENDOR_FILES))?;
    trees.push(vendor);
    let files: Vec<_> = trees.iter().flat_map(Tree::files).collect();
    each(
        &files,
        |file| file.size(),
        (20, 60),
        on,
        |file| file.write(),
    )?;

    let apexes = root.join("system/apex");
    let mut packed = Vec::new();
    for entry in fs::read_dir(&apexes).map_err(|e| format!("no APEXes: {e}"))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path
            .extension()
            .is_some_and(|kind| kind == "apex" || kind == "capex")
        {
            let size = path.metadata().map_err(|e| e.to_string())?.len();
            packed.push((path, size));
        }
    }
    // The largest first, so that none is left for the end.
    packed.sort_by_key(|(_, size)| std::cmp::Reverse(*size));
    let into = root.join("apex");
    each(
        &packed,
        |(_, size)| *size,
        (60, 100),
        on,
        |(path, _)| {
            let name = path.file_stem().expect("a file");
            unpack_apex(path, &into.join(name)).map_err(|e| format!("{}: {e}", path.display()))
        },
    )?;
    // Last, as nothing can be put in some after.
    for tree in &trees {
        tree.finish()?;
    }
    drop(trees);

    on(Step::Finishing);
    boot(&root, budwood)?;
    Ok(root)
}

/// Unpacks the APEX at `path` to `to`.
fn unpack_apex(path: &Path, to: &Path) -> Result<(), String> {
    let mut apex = Mapped::open(path)?;
    if let Ok(original) = zip::Entry::find(&apex, "original_apex") {
        // One that is compressed has the other in it.
        let mut inner = Mapped::memory(original.size)?;
        original.unpack(&mut inner)?;
        apex = inner;
    }
    let payload = zip::Entry::find(&apex, "apex_payload.img")?;
    let unpacked;
    let image = if let Some(stored) = payload.stored() {
        stored
    } else {
        let mut memory = Mapped::memory(payload.size)?;
        payload.unpack(&mut memory)?;
        unpacked = memory;
        &unpacked
    };
    let tree = Tree::make(&ext4::Ext4::new(image)?, to, None)?;
    tree.files().try_for_each(tree::Node::write)?;
    tree.finish()
}

/// Does `work` for each of `all` on as many threads as the Mac has processors.
/// How far it is goes from the one percentage to the other, by the `size` of
/// what is done.
fn each<T: Sync>(
    all: &[T],
    size: impl Fn(&T) -> u64 + Sync,
    (from, to): (u8, u8),
    on: OnStep<'_>,
    work: impl Fn(&T) -> Result<(), String> + Sync,
) -> Result<(), String> {
    let total = all.iter().map(&size).sum::<u64>().max(1);
    let (next, done) = (AtomicUsize::new(0), AtomicU64::new(0));
    let run = || {
        while let Some(one) = all.get(next.fetch_add(1, Ordering::Relaxed)) {
            if let Err(why) = work(one) {
                // Nothing more is begun.
                next.store(all.len(), Ordering::Relaxed);
                return Err(why);
            }
            let before = done.fetch_add(size(one), Ordering::Relaxed);
            let percent = |done: u64| {
                let part = done * u64::from(to - from) / total;
                from + u8::try_from(part).expect("a part of 100")
            };
            let now = percent(before + size(one));
            if now != percent(before) {
                on(Step::Unpacking(now));
            }
        }
        Ok(())
    };
    let threads = thread::available_parallelism().map_or(4, usize::from);
    thread::scope(|scope| {
        let running: Vec<_> = (0..threads).map(|_| scope.spawn(run)).collect();
        let ends = running.into_iter().map(|one| one.join().expect("no panic"));
        ends.fold(Ok(()), Result::and)
    })
}

/// Does what init does at boot, before any app runs, in `root`.
fn boot(root: &Path, budwood: &Path) -> Result<(), String> {
    for directory in BOOT_DIRECTORIES {
        fs::create_dir_all(root.join(directory)).map_err(|e| format!("{directory}: {e}"))?;
    }
    let run = |arguments: &[&str]| {
        let output = Command::new(budwood)
            .arg("--root")
            .arg(root)
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", budwood.display()))?;
        let said = || String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let failed = || format!("{} failed: {}", arguments[0], said());
        output.status.success().then_some(()).ok_or_else(failed)
    };
    // The dynamic linker reads its namespaces from /linkerconfig. Without it,
    // programs in APEXes cannot find their libraries.
    run(&[
        "/apex/com.android.runtime/bin/linkerconfig",
        "--target",
        "/linkerconfig",
    ])?;
    // BOOTCLASSPATH and the other classpaths, which ART needs, as exports in
    // /data/system/environ/classpath.
    run(&["/apex/com.android.sdkext/bin/derive_classpath"])
}

/// The bytes that are free where `path` is.
fn room(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut found = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` ends with a NUL, and `found` has room for the answer.
    let failed = unsafe { libc::statfs(path.as_ptr(), found.as_mut_ptr()) };
    if failed != 0 {
        return None;
    }
    // SAFETY: it did not fail, so it is filled in.
    let found = unsafe { found.assume_init() };
    Some(found.f_bavail * u64::from(found.f_bsize))
}

/// Removes the directory `path`, if it is there, with what Android lets nobody
/// change.
fn remove(path: &Path) -> Result<(), String> {
    fn open(path: &Path) -> io::Result<()> {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                open(&entry.path())?;
            }
        }
        Ok(())
    }
    match fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }
    open(path)
        .and_then(|()| fs::remove_dir_all(path))
        .map_err(|e| format!("cannot remove {}: {e}", path.display()))
}

/// Opens `path` to be read.
fn open(path: &Path) -> Result<File, String> {
    File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_is_shared_and_its_progress_told() {
        let told = std::sync::Mutex::new(Vec::new());
        let on = |step| told.lock().unwrap().push(step);
        let sum = AtomicU64::new(0);
        let work = |n: &u64| {
            sum.fetch_add(*n, Ordering::Relaxed);
            Ok(())
        };
        let all: Vec<u64> = (1..=100).collect();
        each(&all, |n| *n, (20, 60), &on, work).unwrap();
        assert_eq!(sum.into_inner(), 5050);
        assert!(told.lock().unwrap().contains(&Step::Unpacking(60)));
        let stops = |n: &u64| if *n == 3 { Err("three".into()) } else { Ok(()) };
        assert_eq!(
            each(&all, |n| *n, (0, 1), &|_| {}, stops),
            Err("three".into())
        );
    }

    #[test]
    fn a_used_directory_is_left_alone() {
        let directory = crate::testing::TempDir::new("prepare-used");
        fs::write(directory.join("mine"), "").unwrap();
        let nowhere = Path::new("/nowhere");
        let why = prepare(&directory, nowhere, nowhere, &|_| {}).unwrap_err();
        assert!(why.ends_with("is not empty"), "{why}");
        assert!(directory.join("mine").exists());
    }

    #[test]
    fn a_failure_leaves_nothing() {
        let directory = crate::testing::TempDir::new("prepare-fails");
        let image = directory.join("image.zip");
        fs::write(&image, "no zip").unwrap();
        let root = directory.join("root");
        assert!(prepare(&root, &image, Path::new("/nowhere"), &|_| {}).is_err());
        assert_eq!(fs::read_dir(&*directory).unwrap().count(), 1);
    }
}
