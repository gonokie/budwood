//! `apexservice`, apexd's Binder service, answered by budwood.
//!
//! On a device, apexd activates the APEXes at boot, through loop devices
//! and device-mapper, then tells the framework what it activated through
//! `android.apex.IApexService`; system_server waits for it before it
//! starts its services. budwood activates the APEXes itself (it serves
//! them extracted, and writes `/apex/apex-info-list.xml`), so it answers
//! for apexd from what it activated: every APEX preinstalled on the system
//! partition, and active. It installs no updates, so it has no staged
//! sessions, and refuses to stage any.
//!
//! The transaction codes and the `ApexInfo` layout are the ones the
//! framework's stubs use (`framework.jar`'s `IApexService$Stub` and
//! `ApexInfo.writeToParcel`).

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::Parcel;

use crate::android::ApexManifest;

/// The interface.
pub const DESCRIPTOR: &str = "android.apex.IApexService";
/// The name servicemanager knows it by.
pub const NAME: &str = "apexservice";

/// `getSessions()`.
const GET_SESSIONS: u32 = 4;
/// `getActivePackages()`.
const GET_ACTIVE_PACKAGES: u32 = 7;
/// `getAllPackages()`.
const GET_ALL_PACKAGES: u32 = 8;
/// `markBootCompleted()`.
const MARK_BOOT_COMPLETED: u32 = 20;
/// The interface's last call, `installAndActivatePackage`.
const LAST_CALL: u32 = 23;

/// `ApexInfo.Partition.SYSTEM`.
const PARTITION_SYSTEM: i32 = 0;
/// `EX_UNSUPPORTED_OPERATION`.
const EX_UNSUPPORTED_OPERATION: i32 = -7;

/// An active APEX, as `ApexInfo` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveApex {
    /// The module name.
    pub name: String,
    /// The package file it came from, in the guest.
    pub path: String,
    /// The version code.
    pub version: i64,
}

impl ActiveApex {
    /// `apex`, from package file `path`.
    pub fn new(apex: &ApexManifest, path: String) -> Self {
        Self {
            name: apex.name.clone(),
            path,
            version: apex.version,
        }
    }

    /// Writes it as `ApexInfo.writeToParcel` does.
    fn write(&self, parcel: &mut Parcel) {
        parcel.parcelable(|p| {
            p.string(Some(&self.name))
                .string(Some(&self.path))
                .string(Some(&self.path))
                .i64(self.version)
                .string(Some(""))
                // isFactory, isActive, hasClassPathJars (only staged
                // packages say), activeApexChanged.
                .bool(true)
                .bool(true)
                .bool(false)
                .bool(false)
                .i32(PARTITION_SYSTEM);
        });
    }
}

/// apexd's service, for the APEXes budwood activated.
#[derive(Debug)]
pub struct ApexService {
    active: Vec<ActiveApex>,
}

impl ApexService {
    /// The service for the APEXes `active`.
    pub fn new(active: Vec<ActiveApex>) -> Self {
        Self { active }
    }
}

impl HostService for ApexService {
    fn descriptor(&self) -> &str {
        DESCRIPTOR
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        let mut reply = Parcel::new();
        match code {
            GET_ALL_PACKAGES | GET_ACTIVE_PACKAGES => {
                let count = i32::try_from(self.active.len()).expect("few APEXes");
                reply.no_exception().i32(count);
                for apex in &self.active {
                    // Present, then the parcelable.
                    reply.i32(1);
                    apex.write(&mut reply);
                }
            }
            GET_SESSIONS => {
                reply.no_exception().i32(0);
            }
            MARK_BOOT_COMPLETED => {
                reply.no_exception();
            }
            1..=LAST_CALL => {
                reply.exception(EX_UNSUPPORTED_OPERATION, "budwood installs no APEX updates");
            }
            _ => return Err(UNKNOWN_TRANSACTION),
        }
        Ok(reply)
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

    fn service() -> ApexService {
        ApexService::new(vec![
            ActiveApex {
                name: "com.android.art".into(),
                path: "/system/apex/com.android.art.capex".into(),
                version: 360_000_000,
            },
            ActiveApex {
                name: "com.android.i18n".into(),
                path: "/system/apex/com.android.i18n.apex".into(),
                version: 1,
            },
        ])
    }

    #[test]
    fn packages_are_the_apexes_budwood_activated() {
        let service = service();
        let mut expected = Parcel::new();
        expected.no_exception().i32(2);
        for apex in &service.active {
            expected.i32(1);
            apex.write(&mut expected);
        }
        let expected = expected.into_data();
        for code in [GET_ALL_PACKAGES, GET_ACTIVE_PACKAGES] {
            assert_eq!(
                service.call(code, &[], SENDER).map(Parcel::into_data),
                Ok(expected.clone())
            );
        }
        // Each `ApexInfo` as the framework reads it.
        let mut one = Parcel::new();
        service.active[1].write(&mut one);
        let mut fields = Parcel::new();
        fields
            .string(Some("com.android.i18n"))
            .string(Some("/system/apex/com.android.i18n.apex"))
            .string(Some("/system/apex/com.android.i18n.apex"))
            .i64(1)
            .string(Some(""))
            .i32(1)
            .i32(1)
            .i32(0)
            .i32(0)
            .i32(0);
        let fields = fields.into_data();
        let one = one.into_data();
        assert_eq!(
            &one[..4],
            &i32::try_from(4 + fields.len()).unwrap().to_le_bytes()
        );
        assert_eq!(&one[4..], &fields[..]);
    }

    #[test]
    fn there_are_no_sessions_to_stage() {
        let service = service();
        let mut none = Parcel::new();
        none.no_exception().i32(0);
        assert_eq!(
            service
                .call(GET_SESSIONS, &[], SENDER)
                .map(Parcel::into_data),
            Ok(none.into_data())
        );
        let mut ok = Parcel::new();
        ok.no_exception();
        assert_eq!(
            service
                .call(MARK_BOOT_COMPLETED, &[], SENDER)
                .map(Parcel::into_data),
            Ok(ok.into_data())
        );
        let mut refused = Parcel::new();
        refused.exception(EX_UNSUPPORTED_OPERATION, "budwood installs no APEX updates");
        let refused = refused.into_data();
        for code in [1, 2, 3, 5, 6, 9, 10, 11, 17, 19, 21, 22, LAST_CALL] {
            assert_eq!(
                service.call(code, &[], SENDER).map(Parcel::into_data),
                Ok(refused.clone()),
                "{code}"
            );
        }
        assert_eq!(
            service
                .call(LAST_CALL + 1, &[], SENDER)
                .map(Parcel::into_data),
            Err(UNKNOWN_TRANSACTION)
        );
        assert_eq!(service.descriptor(), DESCRIPTOR);
    }
}
