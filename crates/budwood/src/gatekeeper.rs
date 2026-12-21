//! Android's Gatekeeper, answered by budwood, for an app whose user is the
//! Mac's.
//!
//! On a device gatekeeperd enrolls and checks the lock screen's PIN,
//! pattern or password through the vendor's gatekeeper HAL. Each user who
//! has one has a secure user ID, and gatekeeperd gives keystore2 the auth
//! tokens that unlock the keys bound to it. LockSettingsService and the
//! biometric services ask it for those IDs as system_server starts.
//!
//! An app run as a Mac app has no Android lock screen: its user is the
//! Mac's, signed in already. So budwood's Gatekeeper has no credential to
//! enroll or check, and says so:
//!
//! - No user has a secure user ID: none has enrolled.
//! - Clearing one, and the end of the device's setup, are accepted.
//! - Enrolling and verifying a credential are refused, as the HAL refuses
//!   what it cannot do, with an error response.
//!
//! Codes are the order of `IGateKeeperService`'s methods, as the image's
//! `framework.jar` numbers them.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::Parcel;

/// Gatekeeper's name in servicemanager, which is its interface's.
pub const NAME: &str = "android.service.gatekeeper.IGateKeeperService";

/// `enroll`, `verify` and `verifyChallenge`: a credential's.
const ENROLL: u32 = 1;
const VERIFY_CHALLENGE: u32 = 3;
/// `getSecureUserId`.
const GET_SECURE_USER_ID: u32 = 4;
/// `clearSecureUserId` and `reportDeviceSetupComplete`, the last.
const CLEAR_SECURE_USER_ID: u32 = 5;
const REPORT_DEVICE_SETUP_COMPLETE: u32 = 6;

/// `GateKeeperResponse.RESPONSE_ERROR`.
const RESPONSE_ERROR: i32 = -1;
/// The secure user ID of a user with no credential.
const NO_SECURE_USER_ID: i64 = 0;

/// `IGateKeeperService`, with no credential to enroll or check.
#[derive(Debug, Default)]
pub struct GateKeeper;

impl HostService for GateKeeper {
    fn descriptor(&self) -> &str {
        NAME
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            // A `GateKeeperResponse`, not null, of an error: its code is
            // all an error response holds.
            ENROLL..=VERIFY_CHALLENGE => Parcel::ok(|r| {
                r.i32(1).i32(RESPONSE_ERROR);
            }),
            GET_SECURE_USER_ID => Parcel::ok(|r| {
                r.i64(NO_SECURE_USER_ID);
            }),
            CLEAR_SECURE_USER_ID | REPORT_DEVICE_SETUP_COMPLETE => Parcel::ok(|_| {}),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// Gatekeeper, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    (NAME.to_owned(), Arc::new(GateKeeper))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{reply, words};

    /// What Gatekeeper replies to `code`.
    fn call(code: u32) -> Result<Vec<u8>, i32> {
        reply(&GateKeeper, code)
    }

    #[test]
    fn credentials_are_neither_enrolled_nor_checked() {
        for code in [1, 2, 3] {
            assert_eq!(call(code), Ok(words(&[0, 1, -1])), "{code}");
        }
    }

    #[test]
    fn no_user_has_a_secure_user_id() {
        assert_eq!(call(4), Ok(words(&[0, 0, 0])));
        for code in [5, 6] {
            assert_eq!(call(code), Ok(words(&[0])), "{code}");
        }
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(7), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn it_is_found_by_its_interface() {
        assert_eq!(GateKeeper.descriptor(), NAME);
        assert_eq!(service().0, NAME);
    }
}
