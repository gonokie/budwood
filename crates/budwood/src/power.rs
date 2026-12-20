//! Android's power HAL, answered by budwood, for a Mac with nothing to
//! tune.
//!
//! On a device a vendor daemon answers `android.hardware.power.IPower`:
//! it raises clocks for boosts and modes, runs hint sessions that tell it
//! how threads keep to their deadlines, and reports CPU and GPU headroom.
//! macOS schedules a Mac's processors itself, so budwood's HAL supports
//! none of them: boosts and modes are accepted and ignored, sessions and
//! headroom refused, and `SupportInfo` says so up front,
//! as HintManagerService asks before it starts.
//!
//! Codes are the order of the interface's methods, version 6, as the
//! image's `framework.jar` numbers them; `SupportInfo`'s layout is its
//! `readFromParcel`'s.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{
    GET_INTERFACE_HASH, GET_INTERFACE_VERSION, HostService, UNKNOWN_TRANSACTION,
};
use lx::binder::parcel::{EX_UNSUPPORTED_OPERATION, Parcel};

/// The HAL's name in servicemanager.
pub const NAME: &str = "android.hardware.power.IPower/default";
/// Its package, as a VINTF manifest declares it.
pub const PACKAGE: &str = "android.hardware.power";
/// Its instance there.
pub const INSTANCE: &str = "IPower/default";
/// Its interface version.
pub const VERSION: i32 = 6;
/// Its interface's hash, as the image's version 6 has it.
const HASH: &str = "13171cf98a48de298baf85167633376ea3db4ea0";

/// `IPower`'s calls.
const SET_MODE: u32 = 1;
const IS_MODE_SUPPORTED: u32 = 2;
const SET_BOOST: u32 = 3;
const IS_BOOST_SUPPORTED: u32 = 4;
const GET_HINT_SESSION_PREFERRED_RATE: u32 = 6;
const CLOSE_SESSION_CHANNEL: u32 = 9;
const GET_SUPPORT_INFO: u32 = 10;
const SEND_COMPOSITION_DATA: u32 = 13;
const SEND_COMPOSITION_UPDATE: u32 = 14;
/// Its last call.
const LAST_CALL: u32 = SEND_COMPOSITION_UPDATE;

/// The preferred rate of a HAL without hint sessions.
const NO_SESSIONS: i64 = -1;

/// `SupportInfo`: no sessions, boosts or modes; composition data and
/// headroom unsupported.
const SUPPORT_INFO: fn(&mut Parcel) = |p| {
    // usesSessions, then the bit sets of boosts, modes, session hints,
    // session modes and session tags supported.
    p.bool(false).i64(0).i64(0).i64(0).i64(0).i64(0);
    // CompositionDataSupportInfo: unsupported, GPU fences not disabled,
    // no batches, not batched.
    p.i32(1).parcelable(|c| {
        c.bool(false).bool(false).i32(0).bool(false);
    });
    // HeadroomSupportInfo: neither CPU nor GPU, every interval and window
    // 0, and no threads.
    p.i32(1).parcelable(|h| {
        h.bool(false).bool(false);
        for _ in 0..7 {
            h.i32(0);
        }
    });
};

/// `IPower`, with nothing to tune.
#[derive(Debug, Default)]
pub struct Power;

impl HostService for Power {
    fn descriptor(&self) -> &str {
        "android.hardware.power.IPower"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            // Accepted, and nothing done: macOS sets the clocks.
            SET_MODE
            | SET_BOOST
            | CLOSE_SESSION_CHANNEL
            | SEND_COMPOSITION_DATA
            | SEND_COMPOSITION_UPDATE => Parcel::ok(|_| {}),
            IS_MODE_SUPPORTED | IS_BOOST_SUPPORTED => Parcel::ok(|r| {
                r.bool(false);
            }),
            GET_HINT_SESSION_PREFERRED_RATE => Parcel::ok(|r| {
                r.i64(NO_SESSIONS);
            }),
            GET_SUPPORT_INFO => Parcel::ok(|r| {
                r.i32(1).parcelable(SUPPORT_INFO);
            }),
            GET_INTERFACE_VERSION => Parcel::ok(|r| {
                r.i32(VERSION);
            }),
            GET_INTERFACE_HASH => Parcel::ok(|r| {
                r.string(Some(HASH));
            }),
            // Hint sessions, their channels, and headroom.
            1..=LAST_CALL => {
                let mut reply = Parcel::new();
                reply.exception(
                    EX_UNSUPPORTED_OPERATION,
                    "macOS schedules a Mac's processors",
                );
                Ok(reply)
            }
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// The HAL, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    (NAME.to_owned(), Arc::new(Power))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    fn call(code: u32) -> Result<Vec<u8>, i32> {
        Power.call(code, &[], SENDER).map(Parcel::into_data)
    }

    fn words(words: &[i32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn the_support_info_supports_nothing() {
        // No exception; present; then the info: its size, usesSessions and
        // five longs of no bits.
        let head = words(&[
            0,
            1,
            4 + 4 + 40 + (4 + 20) + (4 + 40),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]);
        // Then present, composition data: its size and four fields; and
        // present, headroom: its size and nine.
        let composition = words(&[1, 20, 0, 0, 0, 0]);
        let headroom = words(&[1, 40, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            call(GET_SUPPORT_INFO),
            Ok([head, composition, headroom].concat())
        );
    }

    #[test]
    fn boosts_and_modes_are_ignored_and_sessions_refused() {
        for code in [1, 3, 9, 13, 14] {
            assert_eq!(call(code), Ok(words(&[0])), "{code}");
        }
        assert_eq!(call(2), Ok(words(&[0, 0])), "no mode");
        assert_eq!(call(4), Ok(words(&[0, 0])), "no boost");
        assert_eq!(call(6), Ok(words(&[0, -1, -1])), "no sessions");
        let mut refused = Parcel::new();
        refused.exception(
            EX_UNSUPPORTED_OPERATION,
            "macOS schedules a Mac's processors",
        );
        for code in [5, 7, 8, 11, 12] {
            assert_eq!(call(code), Ok(refused.clone().into_data()), "{code}");
        }
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(15), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn it_is_version_6_of_the_interface() {
        assert_eq!(call(0x00ff_ffff), Ok(words(&[0, 6])));
        let mut hash = Parcel::new();
        hash.no_exception().string(Some(HASH));
        assert_eq!(call(0x00ff_fffe), Ok(hash.into_data()));
        assert_eq!(Power.descriptor(), "android.hardware.power.IPower");
        assert_eq!(service().0, NAME);
    }
}
