//! Keeps Android's screen on.
//!
//! Android turns it off a while after the last touch, to spare a phone's
//! battery. Here the Mac does that for its own screen, so budwood holds a
//! wake lock, as a video player does. The Power button turns the screen off
//! all the same.
//!
//! The call and its layout are Android 16's.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::Parcel;

/// Android's service for power, and its interface.
pub(crate) const POWER: &str = "power";
const POWER_INTERFACE: &str = "android.os.IPowerManager";
const ACQUIRE_WAKE_LOCK: u32 = 1;
/// `PowerManager.SCREEN_BRIGHT_WAKE_LOCK`.
const SCREEN_BRIGHT: i32 = 0x0a;
/// `Display.INVALID_DISPLAY`: for all of them.
const EVERY_DISPLAY: i32 = -1;

/// What the wake lock is known by, and held as long as.
#[derive(Debug)]
struct Lock;

impl HostService for Lock {
    fn descriptor(&self) -> &'static str {
        ""
    }

    fn call(&self, _: u32, _: &[u8], _: Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }
}

/// The call that has `power`, the service, keep the screen on.
pub(crate) fn keep(power: u32) -> (u32, u32, Parcel) {
    let mut call = Parcel::new();
    call.interface_token(POWER_INTERFACE)
        .service(Arc::new(Lock))
        .i32(SCREEN_BRIGHT)
        // Its name, and the package it is for.
        .string(Some("budwood"))
        .string(Some("android"))
        // No `WorkSource`, and no name for the history.
        .i32(0)
        .string(None)
        .i32(EVERY_DISPLAY)
        // No callback.
        .null_binder();
    (power, ACQUIRE_WAKE_LOCK, call)
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::Reader;

    use super::*;

    #[test]
    fn the_wake_lock_is_for_the_screen() {
        let (power, code, call) = keep(7);
        assert_eq!((power, code), (7, 1));
        let data = call.into_data();
        let mut r = Reader::new(&data);
        assert_eq!(r.interface_token().as_deref(), Some(POWER_INTERFACE));
        // The binder, and its stability.
        r.skip(24 + 4).unwrap();
        assert_eq!(r.i32(), Some(10));
        assert_eq!(r.string(), Some(Some("budwood".to_owned())));
        assert_eq!(r.string(), Some(Some("android".to_owned())));
        assert_eq!(r.i32(), Some(0));
        assert_eq!(r.string(), Some(None));
        assert_eq!(r.i32(), Some(-1));
    }
}
