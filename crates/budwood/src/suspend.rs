//! Android's suspend services, answered by budwood.
//!
//! On a device, the `system_suspend` daemon decides when the phone sleeps:
//! it holds wake locks for the framework, and writes `/sys/power/state`
//! once none is held. A program budwood runs is a macOS process, and the
//! Mac sleeps as macOS decides, so there is nothing to suspend: budwood
//! answers the daemon's services itself, every wake lock granted, nothing
//! ever suspended, and no statistics to report.
//!
//! - `android.system.suspend.ISystemSuspend/default` (stable, V1), which
//!   PowerManager waits for: `acquireWakeLock` gives an `IWakeLock`, whose
//!   `release` does nothing.
//! - `suspend_control_internal` (`ISuspendControlServiceInternal`):
//!   autosuspend can be enabled, a suspend is never forced, and the wake
//!   lock, wakeup and suspend statistics are empty. Codes and layouts are
//!   those of the framework's stubs (`framework.jar`).
//! - `suspend_control` (`ISuspendControlService`, stable, V1): callbacks
//!   are accepted, and never called, as nothing suspends or wakes.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::Parcel;

/// `getInterfaceVersion()`, which every stable interface has.
const GET_INTERFACE_VERSION: u32 = 0x00ff_fffe;
/// The version of the stable interfaces, as the image's libraries are
/// built against (`-V1`).
const VERSION: i32 = 1;

/// `ISystemSuspend`'s name in servicemanager.
pub const SYSTEM_SUSPEND: &str = "android.system.suspend.ISystemSuspend/default";
/// `ISuspendControlServiceInternal`'s.
pub const CONTROL_INTERNAL: &str = "suspend_control_internal";
/// `ISuspendControlService`'s.
pub const CONTROL: &str = "suspend_control";

/// `ISystemSuspend.acquireWakeLock(type, name)`.
const ACQUIRE_WAKE_LOCK: u32 = 1;
/// `IWakeLock.release()`, one-way.
const RELEASE: u32 = 1;

/// `ISuspendControlServiceInternal`'s calls.
const ENABLE_AUTOSUSPEND: u32 = 1;
const FORCE_SUSPEND: u32 = 2;
const GET_WAKE_LOCK_STATS: u32 = 3;
const GET_WAKE_LOCK_STATS_FILTERED: u32 = 4;
const GET_WAKEUP_STATS: u32 = 5;
const GET_SUSPEND_STATS: u32 = 6;

/// `ISuspendControlService`'s calls.
const REGISTER_CALLBACK: u32 = 1;
const REGISTER_WAKELOCK_CALLBACK: u32 = 2;

/// `SuspendInfo`'s fields, every one a count or a time: none, as nothing
/// suspends.
const SUSPEND_INFO_FIELDS: usize = 10;

/// The three services, by the names servicemanager gives them.
pub fn services() -> Vec<(String, Arc<dyn HostService>)> {
    let services: [(&str, Arc<dyn HostService>); 3] = [
        (SYSTEM_SUSPEND, Arc::new(SystemSuspend::new())),
        (CONTROL_INTERNAL, Arc::new(ControlInternal)),
        (CONTROL, Arc::new(Control)),
    ];
    services
        .into_iter()
        .map(|(name, service)| (name.to_owned(), service))
        .collect()
}

/// A reply with no exception, and what `write` adds.
fn ok(write: impl FnOnce(&mut Parcel)) -> Result<Parcel, i32> {
    let mut reply = Parcel::new();
    reply.no_exception();
    write(&mut reply);
    Ok(reply)
}

/// `ISystemSuspend`: every wake lock is granted, and is the one lock.
#[derive(Debug)]
pub struct SystemSuspend {
    lock: Arc<dyn HostService>,
}

impl SystemSuspend {
    /// The service.
    pub fn new() -> Self {
        Self {
            lock: Arc::new(WakeLock),
        }
    }
}

impl Default for SystemSuspend {
    fn default() -> Self {
        Self::new()
    }
}

impl HostService for SystemSuspend {
    fn descriptor(&self) -> &str {
        "android.system.suspend.ISystemSuspend"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            ACQUIRE_WAKE_LOCK => ok(|r| {
                r.service(Arc::clone(&self.lock));
            }),
            GET_INTERFACE_VERSION => ok(|r| {
                r.i32(VERSION);
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// An `IWakeLock`: there is nothing to release.
#[derive(Debug)]
struct WakeLock;

impl HostService for WakeLock {
    fn descriptor(&self) -> &str {
        "android.system.suspend.IWakeLock"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            RELEASE => ok(|_| {}),
            GET_INTERFACE_VERSION => ok(|r| {
                r.i32(VERSION);
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `ISuspendControlServiceInternal`.
#[derive(Debug)]
struct ControlInternal;

impl HostService for ControlInternal {
    fn descriptor(&self) -> &str {
        "android.system.suspend.internal.ISuspendControlServiceInternal"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            ENABLE_AUTOSUSPEND => ok(|r| {
                r.bool(true);
            }),
            FORCE_SUSPEND => ok(|r| {
                r.bool(false);
            }),
            // No wake locks, wakeups or suspends to tell of.
            GET_WAKE_LOCK_STATS | GET_WAKE_LOCK_STATS_FILTERED | GET_WAKEUP_STATS => ok(|r| {
                r.i32(0);
            }),
            GET_SUSPEND_STATS => ok(|r| {
                r.i32(1).parcelable(|p| {
                    for _ in 0..SUSPEND_INFO_FIELDS {
                        p.i64(0);
                    }
                });
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `ISuspendControlService`.
#[derive(Debug)]
struct Control;

impl HostService for Control {
    fn descriptor(&self) -> &str {
        "android.system.suspend.ISuspendControlService"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            REGISTER_CALLBACK | REGISTER_WAKELOCK_CALLBACK => ok(|r| {
                r.bool(true);
            }),
            GET_INTERFACE_VERSION => ok(|r| {
                r.i32(VERSION);
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    /// The reply's data, with the words `words` after "no exception".
    fn words(words: &[i32]) -> Vec<u8> {
        let mut reply = Parcel::new();
        reply.no_exception();
        for &word in words {
            reply.i32(word);
        }
        reply.into_data()
    }

    fn call(service: &dyn HostService, code: u32) -> Result<Vec<u8>, i32> {
        service.call(code, &[], SENDER).map(Parcel::into_data)
    }

    #[test]
    fn the_services_are_registered_by_their_names() {
        let names: Vec<String> = services().into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, [SYSTEM_SUSPEND, CONTROL_INTERNAL, CONTROL]);
        for (_, service) in services() {
            assert!(service.descriptor().starts_with("android.system.suspend."));
        }
    }

    #[test]
    fn every_wake_lock_is_granted() {
        let suspend = SystemSuspend::default();
        let reply = suspend.call(ACQUIRE_WAKE_LOCK, &[], SENDER).unwrap();
        // No exception, then the lock, a binder with system stability.
        assert_eq!(&reply.data()[..4], &[0; 4]);
        assert_eq!(reply.data().len(), 4 + 24 + 4);
        let (_, objects) = reply.into_parts();
        assert_eq!(objects, [4]);
        assert_eq!(call(&suspend, GET_INTERFACE_VERSION), Ok(words(&[1])));
        assert_eq!(call(&suspend, 2), Err(UNKNOWN_TRANSACTION));
        let lock = WakeLock;
        assert_eq!(lock.descriptor(), "android.system.suspend.IWakeLock");
        assert_eq!(call(&lock, RELEASE), Ok(words(&[])));
        assert_eq!(call(&lock, GET_INTERFACE_VERSION), Ok(words(&[1])));
        assert_eq!(call(&lock, 2), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn nothing_is_ever_suspended() {
        let control = ControlInternal;
        assert_eq!(call(&control, ENABLE_AUTOSUSPEND), Ok(words(&[1])));
        assert_eq!(call(&control, FORCE_SUSPEND), Ok(words(&[0])));
        for code in [
            GET_WAKE_LOCK_STATS,
            GET_WAKE_LOCK_STATS_FILTERED,
            GET_WAKEUP_STATS,
        ] {
            assert_eq!(call(&control, code), Ok(words(&[0])), "{code}");
        }
        // Present, then a `SuspendInfo` of ten zero longs: its size first.
        let mut stats = words(&[1, 4 + 8 * 10]);
        stats.resize(stats.len() + 8 * 10, 0);
        assert_eq!(call(&control, GET_SUSPEND_STATS), Ok(stats));
        assert_eq!(call(&control, 7), Err(UNKNOWN_TRANSACTION));
        assert_eq!(
            control.descriptor(),
            "android.system.suspend.internal.ISuspendControlServiceInternal"
        );
    }

    #[test]
    fn callbacks_are_taken_and_never_called() {
        let control = Control;
        for code in [REGISTER_CALLBACK, REGISTER_WAKELOCK_CALLBACK] {
            assert_eq!(call(&control, code), Ok(words(&[1])));
        }
        assert_eq!(call(&control, GET_INTERFACE_VERSION), Ok(words(&[1])));
        assert_eq!(call(&control, 3), Err(UNKNOWN_TRANSACTION));
        assert_eq!(
            control.descriptor(),
            "android.system.suspend.ISuspendControlService"
        );
    }
}
