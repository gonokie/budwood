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
//! - Other disks and volumes, OBBs, FUSE and storage statistics are not
//!   supported.
//!
//! storaged, which reports how the disk performs and wears, has no
//! figures to give either.
//!
//! Codes are the order of `IVold`'s and `IStoraged`'s methods, as the
//! image's `framework.jar` numbers them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{Parcel, Reader};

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

/// `IVoldListener`'s interface and calls.
const LISTENER: &str = "android.os.IVoldListener";
const ON_VOLUME_CREATED: u32 = 5;
const ON_VOLUME_STATE_CHANGED: u32 = 6;
const ON_VOLUME_PATH_CHANGED: u32 = 8;
const ON_VOLUME_INTERNAL_PATH_CHANGED: u32 = 9;
const ON_VOLUME_DESTROYED: u32 = 10;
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

    fn mount(&mut self, user: i32, told: &mut News) {
        if self.shared.get(&user) != Some(&VolumeState::Unmounted) {
            return;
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
        self.set(user, VolumeState::Mounted, told);
    }

    fn unmount(&mut self, user: i32, told: &mut News) {
        if self.shared.get(&user) == Some(&VolumeState::Mounted) {
            self.set(user, VolumeState::Ejecting, told);
            self.set(user, VolumeState::Unmounted, told);
        }
    }

    /// The user whose volume `id` is.
    fn user(&self, volume: &str) -> Option<i32> {
        self.shared.keys().copied().find(|&user| id(user) == volume)
    }
}

/// `IVold`, whose volumes are users' shared storage.
#[derive(Debug, Default)]
pub struct Vold(Mutex<Volumes>);

impl Vold {
    fn volumes(&self) -> MutexGuard<'_, Volumes> {
        // Every update leaves them whole.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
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
            return Some(told);
        }
        args.interface_token()?;
        match code {
            ON_USER_STARTED => volumes.start(args.i32()?, &mut told),
            ON_USER_STOPPED => volumes.stop(args.i32()?, &mut told),
            _ => {
                let user = volumes.user(&args.string()??)?;
                if code == MOUNT {
                    volumes.mount(user, &mut told);
                } else {
                    volumes.unmount(user, &mut told);
                }
            }
        }
        Some(told)
    }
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
                if let Some(listener) = self.volumes().listener {
                    for (code, call) in told {
                        reply.then_call(listener, code, call);
                    }
                }
                Ok(reply)
            }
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
            | SETUP_APP_DIR
            | FIXUP_APP_DIR
            | ENSURE_APP_DIRS_CREATED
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
            // Disks, volumes, OBBs, FUSE, checkpoints and statistics.
            1..=LAST_CALL => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }

    /// Maintenance's listener hears at once that it is done, and the
    /// volumes' is kept.
    fn call_with_binders(
        &self,
        code: u32,
        data: &[u8],
        binders: &[u32],
        sender: Sender,
    ) -> Result<Parcel, i32> {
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

/// vold and storaged, by their names in servicemanager.
pub fn services() -> [(String, Arc<dyn HostService>); 2] {
    [
        (NAME.to_owned(), Arc::new(Vold::default())),
        (STORAGED_NAME.to_owned(), Arc::new(Storaged)),
    ]
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::EX_UNSUPPORTED_OPERATION;

    use super::*;
    use crate::testing::{SENDER, reply, words};

    fn call(code: u32) -> Result<Vec<u8>, i32> {
        reply(&Vold::default(), code)
    }

    #[test]
    fn users_and_their_storage_are_accepted_and_unlocked() {
        for code in [
            1, 3, 4, 5, 6, 7, 10, 11, 12, 20, 21, 22, 23, 24, 25, 30, 32, 33, 37, 38, 41, 42, 43,
            44, 46, 47, 48, 49, 50, 51, 56, 57, 61, 66,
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
            let reply = Vold::default()
                .call_with_binders(code, &[], &[5], SENDER)
                .unwrap();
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
        let vold = Vold::default();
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
    fn disks_and_volumes_are_refused() {
        let mut refused = Parcel::new();
        refused.exception(EX_UNSUPPORTED_OPERATION, "macOS manages a Mac's disks");
        for code in [2, 8, 9, 13, 15, 16, 17, 26, 35, 52, 76, 82] {
            assert_eq!(call(code), Ok(refused.clone().into_data()), "{code}");
        }
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(83), Err(UNKNOWN_TRANSACTION));
        assert_eq!(Vold::default().descriptor(), "android.os.IVold");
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
        let names = services().map(|(name, _)| name);
        assert_eq!(names, [NAME, STORAGED_NAME]);
    }
}
