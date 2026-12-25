//! Android's volume and storage daemons, answered by budwood, for a Mac
//! whose disks are macOS's.
//!
//! On a device vold mounts the storage StorageManagerService asks for:
//! it partitions and formats disks, sets up FUSE for shared storage,
//! makes and unlocks each user's encryption keys, and checkpoints
//! updates. It does so through device-mapper, loop devices, FUSE and
//! mounts, none of which budwood has, and a Mac's disks are macOS's
//! anyway. budwood lays out `/data` for the guest itself (see
//! [`crate::data`]), so its vold has nothing to do but say so:
//!
//! - Users, their storage and their keys: accepted, as done. Storage is
//!   not encrypted, so every user's is unlocked.
//! - No checkpoint, no rollback, and no incremental file system.
//! - Maintenance (`fstrim`, idle maintenance): done at once, as its
//!   listener hears.
//! - Each user's shared storage: a volume of its own, as the emulated one
//!   of a device without an SD card, at [`SHARED`], which shows
//!   [`SHARED_DATA`]. On a device a FUSE file system in between checks what
//!   each app may see. There is none here, so apps reach shared files as
//!   the permissions of `/data/media` let them: through Android's providers.
//! - Each app's own folders in it, such as `Android/data/<package>`: made as
//!   vold makes them, but for what budwood does not have, the access lists
//!   and quotas that go with them.
//! - How large the disk is: as large as the Mac's that has `/data`.
//! - Other disks and volumes, OBBs, FUSE and other statistics are not
//!   supported.
//!
//! storaged, which reports how the disk performs and wears, has no
//! figures to give either.
//!
//! Codes are the order of `IVold`'s and `IStoraged`'s methods, as the
//! image's `framework.jar` numbers them.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{Callbacks, HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::{Description, IdMap};
use lx::fuse::FileSystem;

/// Why vold refuses what it does not do.
const REFUSAL: &str = "macOS manages a Mac's disks";

/// vold's name in servicemanager.
pub const NAME: &str = "vold";
/// storaged's.
pub const STORAGED_NAME: &str = "storaged";

/// `IVold`'s calls budwood answers.
const SET_LISTENER: u32 = 1;
const MONITOR: u32 = 3;
const RESET: u32 = 4;
const SHUTDOWN: u32 = 5;
const ON_USER_ADDED: u32 = 6;
const ON_USER_REMOVED: u32 = 7;
const ON_USER_STARTED: u32 = 8;
const ON_USER_STOPPED: u32 = 9;
const ADD_APP_IDS: u32 = 10;
const ADD_SANDBOX_IDS: u32 = 11;
const ON_SECURE_KEYGUARD_STATE_CHANGED: u32 = 12;
const MOUNT: u32 = 15;
const UNMOUNT: u32 = 16;
const REMOUNT_UID: u32 = 20;
const REMOUNT_APP_STORAGE_DIRS: u32 = 21;
const UNMOUNT_APP_STORAGE_DIRS: u32 = 22;
const SETUP_APP_DIR: u32 = 23;
const FIXUP_APP_DIR: u32 = 24;
const ENSURE_APP_DIRS_CREATED: u32 = 25;
const FSTRIM: u32 = 28;
const RUN_IDLE_MAINT: u32 = 29;
const ABORT_IDLE_MAINT: u32 = 30;
const SET_GC_URGENT_PACE: u32 = 32;
const REFRESH_LATEST_WRITE: u32 = 33;
const FBE_ENABLE: u32 = 37;
const INIT_USER_0: u32 = 38;
const SET_STORAGE_BINDING_SEED: u32 = 41;
const CREATE_USER_STORAGE_KEYS: u32 = 42;
const DESTROY_USER_STORAGE_KEYS: u32 = 43;
const SET_CE_STORAGE_PROTECTION: u32 = 44;
const GET_UNLOCKED_USERS: u32 = 45;
const UNLOCK_CE_STORAGE: u32 = 46;
const LOCK_CE_STORAGE: u32 = 47;
const PREPARE_USER_STORAGE: u32 = 48;
const DESTROY_USER_STORAGE: u32 = 49;
const PREPARE_SANDBOX_FOR_APP: u32 = 50;
const DESTROY_SANDBOX_FOR_APP: u32 = 51;
const NEEDS_CHECKPOINT: u32 = 53;
const NEEDS_ROLLBACK: u32 = 54;
const IS_CHECKPOINTING: u32 = 55;
const ABORT_CHANGES: u32 = 56;
const COMMIT_CHANGES: u32 = 57;
const MARK_BOOT_ATTEMPT: u32 = 61;
const SUPPORTS_CHECKPOINT: u32 = 62;
const SUPPORTS_BLOCK_CHECKPOINT: u32 = 63;
const SUPPORTS_FILE_CHECKPOINT: u32 = 64;
const EARLY_BOOT_ENDED: u32 = 66;
const INC_FS_ENABLED: u32 = 70;
const GET_STORAGE_SIZE: u32 = 76;
/// Its last call: `getWriteBoosterLifeTimeEstimate`.
const LAST_CALL: u32 = 82;

/// `IStoraged`'s calls.
const STORAGED_ON_USER_STARTED: u32 = 1;
const STORAGED_ON_USER_STOPPED: u32 = 2;
const GET_RECENT_PERF: u32 = 3;

/// Where a user's shared storage is, in a directory of the user's ID.
pub const SHARED: &str = "/storage/emulated";
/// Where its files are kept, in the same way.
pub const SHARED_DATA: &str = "/data/media";

/// The user whose shared storage is, `media_rw`.
pub const MEDIA_RW: u32 = 1023;
/// The folders in a user's `Android` that hold a folder for each app, and
/// the group of each.
const APP_FOLDERS: [(&str, u32); 3] = [("data", 1078), ("media", MEDIA_RW), ("obb", 1079)];
/// The mode of those folders: all may pass, and what is made in one gets
/// its group.
const FOLDERS_MODE: u32 = 0o2771;
/// The mode of an app's.
const APP_MODE: u32 = 0o2770;
/// How many user IDs each Android user has.
const USER_RANGE: i32 = 100_000;

/// `IVoldListener`'s interface and calls.
const LISTENER: &str = "android.os.IVoldListener";
const ON_VOLUME_CREATED: u32 = 5;
const ON_VOLUME_STATE_CHANGED: u32 = 6;
const ON_VOLUME_PATH_CHANGED: u32 = 8;
const ON_VOLUME_INTERNAL_PATH_CHANGED: u32 = 9;
const ON_VOLUME_DESTROYED: u32 = 10;
/// `IVoldMountCallback`'s interface, and `onVolumeChecking(fuseFd, path,
/// internalPath)`.
const MOUNT_CALLBACK: &str = "android.os.IVoldMountCallback";
const ON_VOLUME_CHECKING: u32 = 1;
/// `VOLUME_TYPE_EMULATED`.
const EMULATED: i32 = 2;

/// `IVoldTaskListener.onFinished(status, extras)`.
const ON_FINISHED: u32 = 2;
/// Its interface.
const TASK_LISTENER: &str = "android.os.IVoldTaskListener";

/// The users whose storage is unlocked: every one, as nothing is
/// encrypted. User 0 is the one there is.
const UNLOCKED_USERS: [i32; 1] = [0];

/// `onFinished(0, {})`: a task done, with no extras.
fn finished() -> Parcel {
    let mut call = Parcel::new();
    // Status 0, then the extras, present: an empty `PersistableBundle`.
    call.interface_token(TASK_LISTENER).i32(0).i32(1).i32(0);
    call
}

/// What a volume is doing: its `VOLUME_STATE_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VolumeState {
    Unmounted = 0,
    Checking = 1,
    Mounted = 2,
    Ejecting = 5,
}

#[derive(Debug, Default)]
struct Volumes {
    /// Whom to tell of them, as the runtime's handle.
    listener: Option<u32>,
    /// The state of each started user's shared storage.
    shared: BTreeMap<i32, VolumeState>,
}

/// The volume with user `user`'s shared storage.
fn id(user: i32) -> String {
    format!("emulated;{user}")
}

/// A call of the listener's about volume `id`, with `rest` after its name.
fn news(id: &str, rest: impl FnOnce(&mut Parcel)) -> Parcel {
    let mut call = Parcel::new();
    call.interface_token(LISTENER).string(Some(id));
    rest(&mut call);
    call
}

/// The calls that tell the listener what happened, in order.
type News = Vec<(u32, Parcel)>;

impl Volumes {
    fn set(&mut self, user: i32, state: VolumeState, told: &mut News) {
        self.shared.insert(user, state);
        let call = news(&id(user), |c| {
            c.i32(state as i32).i32(user);
        });
        told.push((ON_VOLUME_STATE_CHANGED, call));
    }

    /// Makes `user`'s volume, unless there is one.
    fn start(&mut self, user: i32, told: &mut News) {
        if self.shared.contains_key(&user) {
            return;
        }
        let call = news(&id(user), |c| {
            // On no disk, and no partition.
            c.i32(EMULATED).string(Some("")).string(Some("")).i32(user);
        });
        told.push((ON_VOLUME_CREATED, call));
        self.set(user, VolumeState::Unmounted, told);
    }

    /// Takes `user`'s volume away, if there is one.
    fn stop(&mut self, user: i32, told: &mut News) {
        self.unmount(user, told);
        if self.shared.remove(&user).is_some() {
            told.push((ON_VOLUME_DESTROYED, news(&id(user), |_| {})));
        }
    }

    /// Starts to mount `user`'s volume: whether it was there and unmounted.
    fn check(&mut self, user: i32, told: &mut News) -> bool {
        if self.shared.get(&user) != Some(&VolumeState::Unmounted) {
            return false;
        }
        self.set(user, VolumeState::Checking, told);
        for (code, path) in [
            (ON_VOLUME_INTERNAL_PATH_CHANGED, SHARED_DATA),
            (ON_VOLUME_PATH_CHANGED, SHARED),
        ] {
            let call = news(&id(user), |c| {
                c.string(Some(path));
            });
            told.push((code, call));
        }
        true
    }

    /// Ends what [`Volumes::check`] started, if nothing else did.
    fn mounted(&mut self, user: i32, told: &mut News) {
        if self.shared.get(&user) == Some(&VolumeState::Checking) {
            self.set(user, VolumeState::Mounted, told);
        }
    }

    fn unmount(&mut self, user: i32, told: &mut News) {
        let state = self.shared.get(&user);
        if matches!(state, Some(VolumeState::Checking | VolumeState::Mounted)) {
            self.set(user, VolumeState::Ejecting, told);
            self.set(user, VolumeState::Unmounted, told);
        }
    }

    /// The user whose volume `id` is.
    fn user(&self, volume: &str) -> Option<i32> {
        self.shared.keys().copied().find(|&user| id(user) == volume)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it whole.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What to do with an app's folder that is there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum There {
    /// Give it, not what is in it, to the app.
    SetUp,
    /// Give it to the app with what is in it, and make none.
    FixUp,
    /// Leave it.
    Leave,
}

/// Gives the folder `host` to `owner`, with `mode`, made if it is missing.
fn prepare(owners: IdMap, host: &Path, mode: u32, owner: [u32; 2]) -> io::Result<()> {
    // A link in it is an app's, and may lead anywhere on the Mac.
    match host.symlink_metadata() {
        Ok(there) if there.is_dir() => {}
        Ok(_) => return Err(io::ErrorKind::NotADirectory.into()),
        Err(_) => std::fs::create_dir(host)?,
    }
    give(owners, host, mode, owner)
}

/// Gives what is at `host`, no link, to `owner`, with `mode`.
fn give(owners: IdMap, host: &Path, mode: u32, owner: [u32; 2]) -> io::Result<()> {
    crate::data::own(owners, host, owner)?;
    std::fs::set_permissions(host, std::fs::Permissions::from_mode(mode))
}

/// `IVold`, whose volumes are users' shared storage.
#[derive(Debug)]
pub struct Vold {
    volumes: Arc<Mutex<Volumes>>,
    /// User 0's shared storage as apps see it, which Android's media service
    /// keeps.
    system: Arc<FileSystem>,
    callbacks: Mutex<Callbacks>,
    /// [`SHARED_DATA`] on the Mac.
    shared: PathBuf,
    owners: IdMap,
}

impl Vold {
    /// vold for the Android root at `root`, whose files' owners are kept
    /// as `owners` says, whose apps see shared storage as `system`.
    pub fn new(root: &Path, owners: IdMap, system: Arc<FileSystem>) -> Self {
        Self {
            volumes: Arc::default(),
            system,
            callbacks: Mutex::default(),
            shared: lx::fs::no_links(root.to_path_buf()).join(SHARED_DATA.trim_start_matches('/')),
            owners,
        }
    }

    /// Sees to the folder `path` of the app with user ID `uid`, and to
    /// those it is in: `None` if it is no app's folder in the storage of
    /// the app's user.
    fn app_folder(&self, path: &str, uid: i32, there: There) -> Option<io::Result<()>> {
        let user = uid / USER_RANGE;
        if self.volumes().shared.get(&user) != Some(&VolumeState::Mounted) {
            return None;
        }
        let names = path.strip_prefix(&format!("{SHARED}/{user}/Android/"))?;
        let names: Vec<&str> = names.split('/').filter(|n| !n.is_empty()).collect();
        let [kind, own @ ..] = names.as_slice() else {
            return None;
        };
        let (_, group) = APP_FOLDERS.iter().find(|(name, _)| name == kind)?;
        if own.is_empty() || own.iter().any(|n| matches!(*n, "." | "..")) {
            return None;
        }
        let owner = [u32::try_from(uid).ok()?, *group];
        let android = self.shared.join(user.to_string()).join("Android");
        Some(self.make_app_folder(&android, kind, own, owner, there))
    }

    fn make_app_folder(
        &self,
        android: &Path,
        kind: &str,
        own: &[&str],
        owner: [u32; 2],
        there: There,
    ) -> io::Result<()> {
        let mut folder = android.join(kind);
        let whole = own
            .iter()
            .fold(folder.clone(), |path, name| path.join(name));
        let exists = whole.symlink_metadata().is_ok();
        if exists && there == There::Leave || !exists && there == There::FixUp {
            return Ok(());
        }
        prepare(self.owners, android, FOLDERS_MODE, [MEDIA_RW; 2])?;
        for (name, group) in APP_FOLDERS {
            let folder = android.join(name);
            prepare(self.owners, &folder, FOLDERS_MODE, [MEDIA_RW, group])?;
        }
        for name in own {
            folder.push(name);
            prepare(self.owners, &folder, APP_MODE, owner)?;
            if there == There::FixUp {
                for entry in std::fs::read_dir(&folder)? {
                    let entry = entry?;
                    if !entry.file_type()?.is_symlink() {
                        give(self.owners, &entry.path(), APP_MODE, owner)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// `setupAppDir`, `fixupAppDir` and `ensureAppDirsCreated`, with
    /// `data`: `None` if it is not understood.
    fn app_folders(&self, code: u32, data: &[u8]) -> Option<Result<Parcel, i32>> {
        let mut args = Reader::new(data);
        args.interface_token()?;
        let (count, there) = match code {
            SETUP_APP_DIR => (1, There::SetUp),
            FIXUP_APP_DIR => (1, There::FixUp),
            _ => (args.i32()?, There::Leave),
        };
        let paths: Vec<String> = (0..count).map(|_| args.string()?).collect::<Option<_>>()?;
        let uid = args.i32()?;
        for path in paths {
            let failed = match self.app_folder(&path, uid, there) {
                Some(Ok(())) => continue,
                Some(Err(e)) => e.raw_os_error().unwrap_or(libc::EIO),
                None => libc::EINVAL,
            };
            return Some(Parcel::service_specific(-failed, &path));
        }
        Some(Parcel::ok(|_| {}))
    }

    fn volumes(&self) -> MutexGuard<'_, Volumes> {
        lock(&self.volumes)
    }

    /// Mounts the volume that `data` names, as `mount` asks, for Android's
    /// media service to keep: `callback` hears where to answer. Only once
    /// the service does is the volume mounted. `None` if there is no such
    /// volume, or the call is not understood.
    fn mount_kept(&self, data: &[u8], callback: u32) -> Option<Result<Parcel, i32>> {
        let mut args = Reader::new(data);
        args.interface_token()?;
        let mut volumes = self.volumes();
        let user = volumes.user(&args.string()??)?;
        let mut told = News::new();
        let checking = volumes.check(user, &mut told);
        let listener = volumes.listener;
        drop(volumes);
        let mut reply = Parcel::new();
        reply.no_exception();
        for (code, call) in told {
            if let Some(listener) = listener {
                reply.then_call(listener, code, call);
            }
        }
        if !checking {
            return Some(Ok(reply));
        }
        let (connection, device) = self.system.mount();
        let (volumes, callbacks) = (Arc::clone(&self.volumes), lock(&self.callbacks).clone());
        connection.on_ready(move || {
            let mut told = News::new();
            let listener = {
                let mut volumes = lock(&volumes);
                volumes.mounted(user, &mut told);
                volumes.listener
            };
            if let Some(listener) = listener {
                let calls = told.into_iter().map(|(code, call)| (listener, code, call));
                callbacks.send(calls.collect(), &[]);
            }
        });
        let mut call = Parcel::new();
        call.interface_token(MOUNT_CALLBACK)
            .file(Arc::new(Description::fuse(device)))
            .string(Some(SHARED))
            .string(Some(SHARED_DATA));
        reply.then_call(callback, ON_VOLUME_CHECKING, call);
        Some(Ok(reply))
    }

    /// Does what call `code` asks of users' volumes, and gives what to tell
    /// the listener. `None` if there is no such volume, or the call is not
    /// understood.
    fn change(&self, code: u32, data: &[u8]) -> Option<News> {
        let mut volumes = self.volumes();
        let mut args = Reader::new(data);
        let mut told = News::new();
        if code == RESET || code == SHUTDOWN {
            for user in volumes.shared.keys().copied().collect::<Vec<_>>() {
                volumes.stop(user, &mut told);
            }
            self.system.unmount();
            return Some(told);
        }
        args.interface_token()?;
        match code {
            ON_USER_STARTED => volumes.start(args.i32()?, &mut told),
            ON_USER_STOPPED => {
                volumes.stop(args.i32()?, &mut told);
                self.system.unmount();
            }
            _ => {
                let user = volumes.user(&args.string()??)?;
                if code == MOUNT {
                    // With nobody to keep it.
                    if volumes.check(user, &mut told) {
                        volumes.mounted(user, &mut told);
                    }
                } else {
                    volumes.unmount(user, &mut told);
                    self.system.unmount();
                }
            }
        }
        Some(told)
    }
}

/// The bytes of the disk that has `path`, used and free.
fn disk_size(path: &Path) -> io::Result<i64> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: a `statfs` is numbers alone, for which zeros will do.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated, and `stat` is one to write to.
    if unsafe { libc::statfs(path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let size = stat.f_blocks.saturating_mul(stat.f_bsize.into());
    Ok(i64::try_from(size).unwrap_or(i64::MAX))
}

impl HostService for Vold {
    fn descriptor(&self) -> &str {
        "android.os.IVold"
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            RESET | SHUTDOWN | ON_USER_STARTED | ON_USER_STOPPED | MOUNT | UNMOUNT => {
                let Some(told) = self.change(code, data) else {
                    return Parcel::unsupported(REFUSAL);
                };
                let mut reply = Parcel::ok(|_| {})?;
                let listener = self.volumes().listener;
                if let Some(listener) = listener {
                    for (code, call) in told {
                        reply.then_call(listener, code, call);
                    }
                }
                Ok(reply)
            }
            SETUP_APP_DIR | FIXUP_APP_DIR | ENSURE_APP_DIRS_CREATED => self
                .app_folders(code, data)
                .unwrap_or_else(|| Parcel::unsupported(REFUSAL)),
            // Accepted, and nothing to do: `/data` is laid out for every
            // user.
            SET_LISTENER
            | MONITOR
            | ON_USER_ADDED
            | ON_USER_REMOVED
            | ADD_APP_IDS
            | ADD_SANDBOX_IDS
            | ON_SECURE_KEYGUARD_STATE_CHANGED
            | REMOUNT_UID
            | REMOUNT_APP_STORAGE_DIRS
            | UNMOUNT_APP_STORAGE_DIRS
            | ABORT_IDLE_MAINT
            | SET_GC_URGENT_PACE
            | REFRESH_LATEST_WRITE
            | FBE_ENABLE
            | INIT_USER_0
            | SET_STORAGE_BINDING_SEED
            | CREATE_USER_STORAGE_KEYS
            | DESTROY_USER_STORAGE_KEYS
            | SET_CE_STORAGE_PROTECTION
            | UNLOCK_CE_STORAGE
            | LOCK_CE_STORAGE
            | PREPARE_USER_STORAGE
            | DESTROY_USER_STORAGE
            | PREPARE_SANDBOX_FOR_APP
            | DESTROY_SANDBOX_FOR_APP
            | ABORT_CHANGES
            | COMMIT_CHANGES
            | MARK_BOOT_ATTEMPT
            | EARLY_BOOT_ENDED
            // Done at once: the Mac's file system looks after its disk.
            | FSTRIM
            | RUN_IDLE_MAINT => Parcel::ok(|_| {}),
            GET_UNLOCKED_USERS => Parcel::ok(|r| {
                r.i32(i32::try_from(UNLOCKED_USERS.len()).expect("a few users"));
                for user in UNLOCKED_USERS {
                    r.i32(user);
                }
            }),
            NEEDS_CHECKPOINT
            | NEEDS_ROLLBACK
            | IS_CHECKPOINTING
            | SUPPORTS_CHECKPOINT
            | SUPPORTS_BLOCK_CHECKPOINT
            | SUPPORTS_FILE_CHECKPOINT
            | INC_FS_ENABLED => Parcel::ok(|r| {
                r.bool(false);
            }),
            GET_STORAGE_SIZE => match disk_size(&self.shared) {
                Ok(size) => Parcel::ok(|r| {
                    r.i64(size);
                }),
                Err(_) => Parcel::unsupported(REFUSAL),
            },
            // Disks, volumes, OBBs, FUSE, checkpoints and statistics.
            1..=LAST_CALL => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }

    fn served(&self, callbacks: Callbacks) {
        *lock(&self.callbacks) = callbacks;
    }

    /// Maintenance's listener hears at once that it is done, the volumes'
    /// is kept, and a mount's hears where to answer.
    fn call_with_binders(
        &self,
        code: u32,
        data: &[u8],
        binders: &[u32],
        sender: Sender,
    ) -> Result<Parcel, i32> {
        if let (MOUNT, &[callback]) = (code, binders) {
            let mounted = self.mount_kept(data, callback);
            return mounted.unwrap_or_else(|| Parcel::unsupported(REFUSAL));
        }
        let mut reply = self.call(code, data, sender)?;
        if let (FSTRIM | RUN_IDLE_MAINT, &[listener]) = (code, binders) {
            reply.then_call(listener, ON_FINISHED, finished());
        }
        if let (SET_LISTENER, &[listener]) = (code, binders) {
            reply.keep(listener);
            self.volumes().listener = Some(listener);
        }
        Ok(reply)
    }
}

/// `IStoraged`, with no figures.
#[derive(Debug, Default)]
pub struct Storaged;

impl HostService for Storaged {
    fn descriptor(&self) -> &str {
        "android.os.IStoraged"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            STORAGED_ON_USER_STARTED | STORAGED_ON_USER_STOPPED => Parcel::ok(|_| {}),
            // No recent performance measured: 0, as StorageManagerService
            // takes it.
            GET_RECENT_PERF => Parcel::ok(|r| {
                r.i32(0);
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// vold and storaged for the Android root at `root`, by their names in
/// servicemanager: see [`Vold::new`].
pub fn services(
    root: &Path,
    owners: IdMap,
    system: Arc<FileSystem>,
) -> [(String, Arc<dyn HostService>); 2] {
    [
        (NAME.to_owned(), Arc::new(Vold::new(root, owners, system))),
        (STORAGED_NAME.to_owned(), Arc::new(Storaged)),
    ]
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::EX_UNSUPPORTED_OPERATION;

    use super::*;
    use crate::testing::{SENDER, reply, words};

    fn vold() -> Vold {
        Vold::new(Path::new("/nowhere"), IdMap::Identity, Arc::default())
    }

    fn call(code: u32) -> Result<Vec<u8>, i32> {
        reply(&vold(), code)
    }

    #[test]
    fn users_and_their_storage_are_accepted_and_unlocked() {
        for code in [
            1, 3, 4, 5, 6, 7, 10, 11, 12, 20, 21, 22, 30, 32, 33, 37, 38, 41, 42, 43, 44, 46, 47,
            48, 49, 50, 51, 56, 57, 61, 66,
        ] {
            assert_eq!(call(code), Ok(words(&[0])), "{code}");
        }
        assert_eq!(call(45), Ok(words(&[0, 1, 0])), "user 0 unlocked");
    }

    #[test]
    fn there_is_no_checkpoint_rollback_or_incremental_file_system() {
        for code in [53, 54, 55, 62, 63, 64, 70] {
            assert_eq!(call(code), Ok(words(&[0, 0])), "{code}");
        }
    }

    #[test]
    fn maintenance_is_done_at_once_as_its_listener_hears() {
        for code in [28, 29] {
            let reply = vold().call_with_binders(code, &[], &[5], SENDER).unwrap();
            assert_eq!(reply.data(), words(&[0]), "{code}");
            let [(handle, callback, news)] = reply.calls() else {
                panic!("one call back");
            };
            assert_eq!((*handle, *callback), (5, ON_FINISHED));
            assert_eq!(news.data(), finished().data());
            let mut token = Parcel::new();
            token.interface_token(TASK_LISTENER);
            let status_and_extras = &news.data()[token.data().len()..];
            assert_eq!(status_and_extras, words(&[0, 1, 0]));
            // Without a listener, no one hears.
            assert!(call(code).is_ok_and(|r| r == words(&[0])));
        }
    }

    /// The calls to the listener that `code` with `args` makes.
    fn told(vold: &Vold, code: u32, args: impl FnOnce(&mut Parcel)) -> Vec<(u32, Vec<u8>)> {
        let mut call = Parcel::new();
        call.interface_token("android.os.IVold");
        args(&mut call);
        let reply = vold.call(code, call.data(), SENDER).unwrap();
        assert_eq!(reply.data(), words(&[0]), "{code}");
        let calls = reply.calls().iter();
        calls
            .map(|(handle, code, call)| {
                assert_eq!(*handle, 5);
                (*code, call.data().to_vec())
            })
            .collect()
    }

    #[test]
    fn a_started_user_has_shared_storage() {
        let vold = vold();
        let user = |c: &mut Parcel| {
            c.i32(0);
        };
        let volume = |c: &mut Parcel| {
            c.string(Some("emulated;0")).i32(1).i32(0);
        };
        let about = |rest: &dyn Fn(&mut Parcel)| {
            let mut call = Parcel::new();
            call.interface_token("android.os.IVoldListener");
            call.string(Some("emulated;0"));
            rest(&mut call);
            call.into_data()
        };
        let state = |state: i32| {
            (
                6,
                about(&|c| {
                    c.i32(state).i32(0);
                }),
            )
        };
        let path = |code: u32, path: &str| {
            (
                code,
                about(&|c| {
                    c.string(Some(path));
                }),
            )
        };
        let reply = vold.call_with_binders(1, &[], &[5], SENDER).unwrap();
        assert_eq!(reply.kept(), [5]);
        let created = about(&|c| {
            c.i32(2).string(Some("")).string(Some("")).i32(0);
        });
        let made = vec![(5, created), state(0)];
        let mounted = vec![
            state(1),
            path(9, "/data/media"),
            path(8, "/storage/emulated"),
            state(2),
        ];
        assert_eq!(told(&vold, 8, user), made);
        assert_eq!(told(&vold, 8, user), [], "it has one");
        assert_eq!(told(&vold, 16, volume), [], "not mounted");
        assert_eq!(told(&vold, 15, volume), mounted);
        assert_eq!(told(&vold, 15, volume), [], "mounted");
        assert_eq!(told(&vold, 16, volume), [state(5), state(0)]);
        // A reset, and a user who stops, take it away, mounted or not.
        let gone = (10, about(&|_| {}));
        assert_eq!(told(&vold, 9, user), std::slice::from_ref(&gone));
        assert_eq!(told(&vold, 9, user), []);
        for code in [4, 5] {
            assert_eq!(told(&vold, 8, user), made);
            assert_eq!(told(&vold, 15, volume), mounted);
            assert_eq!(
                told(&vold, code, |_| {}),
                [state(5), state(0), gone.clone()]
            );
        }
        let mut other = Parcel::new();
        other
            .interface_token("android.os.IVold")
            .string(Some("public:8,1"));
        let refused = vold.call(15, other.data(), SENDER).unwrap();
        assert_ne!(refused.data(), words(&[0]), "no such volume");
    }

    #[test]
    fn storage_is_mounted_once_the_media_service_keeps_it() {
        let vold = vold();
        vold.call_with_binders(1, &[], &[5], SENDER).unwrap();
        told(&vold, 8, |c| {
            c.i32(0);
        });
        let state = || lock(&vold.volumes).shared[&0];
        let mount = |volume: &str| {
            let mut call = Parcel::new();
            call.interface_token("android.os.IVold");
            call.string(Some(volume)).i32(1).i32(0);
            let data = call.into_data();
            vold.call_with_binders(15, &data, &[7], SENDER).unwrap()
        };
        assert_ne!(mount("public:8,1").data(), words(&[0]), "no such volume");
        let mut reply = mount("emulated;0");
        assert_eq!(reply.data(), words(&[0]));
        let to: Vec<(u32, u32)> = reply.calls().iter().map(|c| (c.0, c.1)).collect();
        assert_eq!(to, [(5, 6), (5, 9), (5, 8), (7, 1)]);
        assert_eq!(state(), VolumeState::Checking);
        assert!(mount("emulated;0").calls().is_empty(), "already");
        // The callback has the file to answer in, then both paths.
        let call = &reply.calls()[3].2;
        let mut args = Parcel::new();
        args.interface_token("android.os.IVoldMountCallback");
        assert!(call.data().starts_with(args.data()));
        let mut paths = Parcel::new();
        paths.string(Some("/storage/emulated"));
        paths.string(Some("/data/media"));
        assert!(call.data().ends_with(paths.data()));
        let device = Arc::clone(&call.files()[0]);
        reply = Parcel::new();
        assert!(reply.calls().is_empty());
        assert!(vold.system.keeper().is_none());
        // Version 7 of the protocol, to its first question.
        let mut question = [0; 8192];
        assert!(device.read(&mut question).unwrap() > 40);
        let mut answer = words(&[24, 0]);
        answer.extend_from_slice(&question[8..16]);
        answer.extend(words(&[7, 31]));
        device.write(&answer, true).unwrap();
        assert_eq!(state(), VolumeState::Mounted);
        assert!(vold.system.keeper().is_some());
        // Unmounted, nobody keeps it.
        let volume = |c: &mut Parcel| {
            c.string(Some("emulated;0"));
        };
        assert_eq!(told(&vold, 16, volume).len(), 2);
        assert!(vold.system.keeper().is_none());
        // So it is when that comes before the service does, and at a reset.
        for code in [16, 4] {
            mount("emulated;0");
            assert_eq!(state(), VolumeState::Checking);
            let end = |c: &mut Parcel| {
                c.string(Some("emulated;0"));
            };
            assert!(told(&vold, code, end).len() >= 2);
        }
        assert!(lock(&vold.volumes).shared.is_empty());
    }

    #[test]
    fn apps_have_folders_of_their_own_in_shared_storage() {
        const APP: i32 = 10_087;
        let root = lx::fs::Tmpfs::new(0o755).unwrap();
        let owners = IdMap::current_user_as(0, 0);
        let media = root.host().join("data/media/0");
        std::fs::create_dir_all(&media).unwrap();
        let vold = Vold::new(root.host(), owners, Arc::default());
        let ask = |code: u32, paths: &[&str], uid: i32| {
            let mut call = Parcel::new();
            call.interface_token("android.os.IVold");
            if code == 25 {
                call.i32(i32::try_from(paths.len()).unwrap());
            }
            for path in paths {
                call.string(Some(path));
            }
            call.i32(uid);
            vold.call(code, call.data(), SENDER).unwrap().into_data() == words(&[0])
        };
        let of = |path: &str| {
            let stat = lx::fs::stat_path(&media.join(path), false, owners).unwrap();
            let word = |at: usize| u32::from_le_bytes(stat[at..at + 4].try_into().unwrap());
            (word(24), word(28), word(16) & 0o777)
        };
        let cache = "/storage/emulated/0/Android/data/a.b/cache/";
        assert!(!ask(23, &[cache], APP), "not mounted");
        told(&vold, 8, |c| {
            c.i32(0);
        });
        told(&vold, 15, |c| {
            c.string(Some("emulated;0"));
        });
        assert!(ask(24, &[cache], APP));
        assert!(!media.join("Android").exists(), "nothing to fix");
        assert!(ask(23, &[cache], APP));
        assert_eq!(of("Android"), (1023, 1023, 0o771));
        assert_eq!(of("Android/data"), (1023, 1078, 0o771));
        assert_eq!(of("Android/media"), (1023, 1023, 0o771));
        assert_eq!(of("Android/obb"), (1023, 1079, 0o771));
        assert_eq!(of("Android/data/a.b"), (10_087, 1078, 0o770));
        assert_eq!(of("Android/data/a.b/cache"), (10_087, 1078, 0o770));
        // Another app's by mistake: setting up takes the folder alone, and
        // fixing up what is in it too, but no link.
        let obb = ["/storage/emulated/0/Android/obb/a.b"];
        assert!(ask(25, &obb, APP + 1));
        std::fs::write(media.join("Android/obb/a.b/f"), b"").unwrap();
        std::os::unix::fs::symlink("/", media.join("Android/obb/a.b/up")).unwrap();
        let before = of("Android/obb/a.b/f");
        assert!(ask(25, &obb, APP));
        assert_eq!(of("Android/obb/a.b").0, 10_088, "left as it is");
        assert!(ask(23, &obb, APP));
        assert_eq!(of("Android/obb/a.b"), (10_087, 1079, 0o770));
        assert_eq!(of("Android/obb/a.b/f"), before);
        assert!(ask(24, &obb, APP));
        assert_eq!(of("Android/obb/a.b/f"), (10_087, 1079, 0o770));
        assert_ne!(of("Android/obb/a.b/up").0, 10_087);
        for wrong in [
            "/storage/emulated/0/Android/obb/a.b/up/tmp",
            "/storage/emulated/0/Android/obb/a.b/../c",
            "/storage/emulated/0/Android/obb",
            "/storage/emulated/0/Android/other/a.b",
            "/storage/emulated/0/DCIM/a.b",
            "/storage/emulated/10/Android/obb/a.b",
            "/data/a.b",
        ] {
            assert!(!ask(23, &[wrong], APP), "{wrong}");
        }
        assert!(!ask(23, &obb, 1_010_087), "another user's app");
        let link = media.join("Android/obb/a.b/up");
        let refused = prepare(owners, &link, APP_MODE, [10_087, 1079]);
        assert_eq!(
            refused.unwrap_err().kind(),
            io::ErrorKind::NotADirectory,
            "nor through a link"
        );
        let mut call = Parcel::new();
        call.interface_token("android.os.IVold");
        call.string(Some("/data/a.b")).i32(APP);
        let refused = vold.call(23, call.data(), SENDER).unwrap();
        let invalid = Parcel::service_specific(-22, "/data/a.b").unwrap();
        assert_eq!(refused.data(), invalid.data());
    }

    #[test]
    fn disks_and_volumes_are_refused() {
        let mut refused = Parcel::new();
        refused.exception(EX_UNSUPPORTED_OPERATION, "macOS manages a Mac's disks");
        for code in [2, 8, 9, 13, 15, 16, 17, 23, 24, 25, 26, 35, 52, 76, 82] {
            assert_eq!(call(code), Ok(refused.clone().into_data()), "{code}");
        }
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(83), Err(UNKNOWN_TRANSACTION));
        assert_eq!(vold().descriptor(), "android.os.IVold");
    }

    #[test]
    fn the_disk_is_as_large_as_the_macs() {
        let root = std::env::temp_dir().join(format!("budwood-disk-{}", std::process::id()));
        std::fs::create_dir_all(root.join("data/media")).unwrap();
        let vold = Vold::new(&root, IdMap::Identity, Arc::default());
        let told = reply(&vold, 76).unwrap();
        let mut told = Reader::new(&told);
        assert_eq!(told.i32(), Some(0), "no exception");
        let size = told.i64().unwrap();
        assert!(size > 1 << 30, "{size}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn storaged_has_no_figures() {
        for code in [1, 2] {
            assert_eq!(reply(&Storaged, code), Ok(words(&[0])));
        }
        assert_eq!(reply(&Storaged, 3), Ok(words(&[0, 0])));
        for code in [0, 4] {
            assert_eq!(reply(&Storaged, code), Err(UNKNOWN_TRANSACTION));
        }
        assert_eq!(Storaged.descriptor(), "android.os.IStoraged");
        let names =
            services(Path::new("/r"), IdMap::Identity, Arc::default()).map(|(name, _)| name);
        assert_eq!(names, [NAME, STORAGED_NAME]);
    }
}
