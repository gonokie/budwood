//! Asks macOS where the Mac is, for the app that is this Mac app.
//!
//! macOS asks the user, at the first, whether the app may know, and shows its
//! arrow in the menu bar while it does. It is asked only while Android wants to
//! know (`gnss.rs`), and what it says goes there. It tells nothing to a program
//! that is no Mac app.

use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};

use super::app::{class_addMethod, objc_allocateClassPair, objc_registerClassPair};
use super::{Id, class, far, objc_msgSend, pooled, sel_registerName, selector, soon};
use crate::bundle;
use crate::gnss::{self, Position};

#[link(name = "CoreLocation", kind = "framework")]
unsafe extern "C" {
    /// As exact as the Mac can.
    static kCLLocationAccuracyBest: f64;
}

/// `CLLocationCoordinate2D`, in degrees.
#[repr(C)]
#[derive(Clone, Copy)]
struct Coordinate {
    latitude: f64,
    longitude: f64,
}

/// Whether Android wants to know.
static WANTED: AtomicBool = AtomicBool::new(false);

/// Has macOS tell where the Mac is, or no longer.
pub(super) fn want(wanted: bool) {
    if bundle::is_own() {
        WANTED.store(wanted, Ordering::Relaxed);
        soon(follow, null_mut());
    } else if wanted {
        gnss::cannot_ask();
    }
}

/// Starts or stops, on the main thread, whose loop macOS calls back on.
unsafe extern "C" fn follow(_: *mut c_void) {
    pooled(|| {
        let manager = manager();
        if WANTED.load(Ordering::Relaxed) {
            // This asks the user once. It starts when they allow it.
            send!(manager, c"requestWhenInUseAuthorization"; ());
            send!(manager, c"startUpdatingLocation"; ());
        } else {
            send!(manager, c"stopUpdatingLocation"; ());
        }
    });
}

/// What asks macOS, made once, on the main thread.
fn manager() -> Id {
    static MANAGER: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let made = MANAGER.get_or_init(|| {
        let name = c"BudwoodPlace".as_ptr();
        // SAFETY: a new class of a name of budwood's own, made once.
        let listener = unsafe { objc_allocateClassPair(class(c"NSObject"), name, 0) };
        let add = |name, method: *const c_void| {
            // SAFETY: the class is not registered yet, and each method takes two
            // objects and returns nothing, as its type says.
            unsafe {
                class_addMethod(listener, selector(name), method, c"v@:@@".as_ptr());
            }
        };
        add(
            c"locationManager:didUpdateLocations:",
            moved as *const c_void,
        );
        add(
            c"locationManager:didFailWithError:",
            failed as *const c_void,
        );
        // SAFETY: made above.
        unsafe { objc_registerClassPair(listener) };
        // The manager does not keep it, so nothing lets go of it.
        let listener = send!(listener, c"new"; Id);
        let manager = send!(class(c"CLLocationManager"), c"new"; Id);
        send!(manager, c"setDelegate:", listener => Id; ());
        // SAFETY: a constant of the framework's.
        let best = unsafe { kCLLocationAccuracyBest };
        send!(manager, c"setDesiredAccuracy:", best => f64; ());
        manager.addr()
    });
    std::ptr::with_exposed_provenance_mut(*made)
}

/// The Mac is somewhere else: the last of `places` is the latest.
unsafe extern "C" fn moved(_: Id, _: Id, _: Id, places: Id) {
    let place = send!(places, c"lastObject"; Id);
    if place.is_null() || !WANTED.load(Ordering::Relaxed) {
        return;
    }
    if let Some(position) = of(place) {
        far::far().located(position);
    }
}

/// The position that `place`, a `CLLocation`, is.
fn of(place: Id) -> Option<Position> {
    position(
        send!(place, c"coordinate"; Coordinate),
        send!(place, c"horizontalAccuracy"; f64),
        (
            send!(place, c"altitude"; f64),
            send!(place, c"verticalAccuracy"; f64),
        ),
        (send!(place, c"speed"; f64), send!(place, c"course"; f64)),
    )
}

/// The user may not have allowed it, or it is not known yet: macOS says more
/// once it is.
unsafe extern "C" fn failed(_: Id, _: Id, _: Id, _: Id) {}

/// The position macOS gives with these numbers. A negative one says that it does
/// not know.
fn position(
    at: Coordinate,
    within: f64,
    (height, height_within): (f64, f64),
    (speed, course): (f64, f64),
) -> Option<Position> {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "what is too large is as large as can be"
    )]
    let thousandths = |n: f64| (n >= 0.0).then(|| (n * 1000.0).round() as u32);
    #[expect(clippy::cast_possible_truncation, reason = "as above")]
    let height = (height * 1000.0).round() as i32;
    Some(Position {
        at: (
            Position::degrees(at.latitude, 90.0)?,
            Position::degrees(at.longitude, 180.0)?,
        ),
        within: thousandths(within)?,
        height: thousandths(height_within)
            .filter(|&within| within > 0)
            .map(|within| (height, within)),
        speed: thousandths(speed),
        course: thousandths(course),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_position_has_what_macos_knows() {
        let at = Coordinate {
            latitude: 1.5,
            longitude: -2.25,
        };
        let all = position(at, 35.0, (12.0, 3.0), (1.25, 90.0)).unwrap();
        let wanted = Position {
            at: (15_000_000, -22_500_000),
            within: 35_000,
            height: Some((12_000, 3000)),
            speed: Some(1250),
            course: Some(90_000),
        };
        assert_eq!(all, wanted);
        let least = position(at, 35.0, (12.0, -1.0), (-1.0, -1.0)).unwrap();
        let known = (least.height, least.speed, least.course);
        assert_eq!(known, (None, None, None));
        assert_eq!(position(at, -1.0, (0.0, 0.0), (0.0, 0.0)), None);
        let nowhere = Coordinate {
            latitude: 91.0,
            longitude: 0.0,
        };
        assert_eq!(position(nowhere, 1.0, (0.0, 0.0), (0.0, 0.0)), None);
    }

    #[test]
    fn a_position_of_macos_is_read() {
        pooled(|| {
            let place = send!(class(c"CLLocation"), c"alloc"; Id);
            let at = Coordinate {
                latitude: 48.85837,
                longitude: -2.294481,
            };
            let time = send!(class(c"NSDate"), c"date"; Id);
            let place = send!(
                place,
                c"initWithCoordinate:altitude:horizontalAccuracy:verticalAccuracy:course:speed:timestamp:",
                at => Coordinate, 12.5 => f64, 35.0 => f64, 3.0 => f64, 90.0 => f64,
                1.25 => f64, time => Id; Id
            );
            assert_eq!(of(place), position(at, 35.0, (12.5, 3.0), (1.25, 90.0)));
            assert_eq!(of(place).unwrap().at, (488_583_700, -22_944_810));
            send!(place, c"release"; ());
            // It is asked by one that hears of positions, and of none.
            let delegate = send!(manager(), c"delegate"; Id);
            let moved = selector(c"locationManager:didUpdateLocations:");
            let failed = selector(c"locationManager:didFailWithError:");
            assert!(send!(delegate, c"respondsToSelector:", moved => Id; bool));
            assert!(send!(delegate, c"respondsToSelector:", failed => Id; bool));
        });
    }

    #[test]
    fn a_program_that_is_no_mac_app_asks_nothing() {
        want(true);
        assert!(!WANTED.load(Ordering::Relaxed));
    }
}
