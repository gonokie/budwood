//! Tells Android of the game controllers that are connected to the Mac.
//!
//! macOS says to each Mac app which there are, and to the one that is used how
//! they are held ([`crate::gamepad`]). One that is left says that nothing is
//! held.

use std::ffi::{CStr, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use super::block::Block;
use super::film::queue_of;
use super::{
    Id, class, controls, dispatch_async_f, listener, objc_msgSend, observe, pooled,
    sel_registerName, selector,
};
use crate::gamepad::{Button, FAR, MOST, Pad};

#[link(name = "GameController", kind = "framework")]
unsafe extern "C" {}

/// Whether the app is the one that is used.
static USED: AtomicBool = AtomicBool::new(false);

/// The controllers macOS has, each kept, at the places Android has them.
fn places() -> MutexGuard<'static, [usize; MOST]> {
    static PLACES: Mutex<[usize; MOST]> = Mutex::new([0; MOST]);
    PLACES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where macOS says how they are held, so that a busy window is no reason to
/// wait.
fn queue() -> Id {
    static QUEUE: OnceLock<usize> = OnceLock::new();
    queue_of(&QUEUE, c"budwood.pads")
}

/// Follows the controllers from now on. For the main thread.
pub(super) fn follow() {
    let methods: [(_, super::Method); 4] = [
        (c"comes:", comes),
        (c"goes:", goes),
        (c"used:", used),
        (c"left:", left),
    ];
    let listener = listener(c"BudwoodPads", &methods);
    for (method, what) in [
        (c"comes:", c"GCControllerDidConnectNotification"),
        (c"goes:", c"GCControllerDidDisconnectNotification"),
        (c"used:", c"NSApplicationDidBecomeActiveNotification"),
        (c"left:", c"NSApplicationDidResignActiveNotification"),
    ] {
        observe(listener, null_mut(), method, what);
    }
    // Those that are there already.
    let all = send!(class(c"GCController"), c"controllers"; Id);
    for place in 0..send!(all, c"count"; u64) {
        add(send!(all, c"objectAtIndex:", place => u64; Id));
    }
}

/// The controller `notification` is of has been connected.
unsafe extern "C" fn comes(_: Id, _: Id, notification: Id) {
    add(send!(notification, c"object"; Id));
}

fn add(controller: Id) {
    let gamepad = send!(controller, c"extendedGamepad"; Id);
    if gamepad.is_null() {
        // A remote, which has no sticks.
        return;
    }
    let mut places = places();
    if places.contains(&controller.expose_provenance()) {
        return;
    }
    let Some(place) = places.iter_mut().find(|place| **place == 0) else {
        eprintln!("budwood: Android has {MOST} controllers, which is the most");
        return;
    };
    send!(controller, c"retain"; Id);
    *place = controller.expose_provenance();
    drop(places);
    send!(controller, c"setHandlerQueue:", queue() => Id; ());
    let block = (&raw const CHANGED).cast_mut().cast::<c_void>();
    send!(gamepad, c"setValueChangedHandler:", block => Id; ());
    soon();
}

/// The controller `notification` is of is no longer connected.
unsafe extern "C" fn goes(_: Id, _: Id, notification: Id) {
    let controller = send!(notification, c"object"; Id);
    let mut places = places();
    let is = |place: &usize| *place == controller.expose_provenance();
    let Some(which) = places.iter().position(is) else {
        return;
    };
    places[which] = 0;
    // With the places locked, so that nothing is said of it after.
    if let Some(inputs) = controls::inputs() {
        inputs.pad(which, None);
    }
    drop(places);
    send!(controller, c"release"; ());
}

unsafe extern "C" fn used(_: Id, _: Id, _: Id) {
    USED.store(true, Ordering::Relaxed);
    soon();
}

unsafe extern "C" fn left(_: Id, _: Id, _: Id) {
    USED.store(false, Ordering::Relaxed);
    soon();
}

/// Something of a controller has changed.
static CHANGED: Block<unsafe extern "C" fn(Id, Id, Id)> = Block::new(changed);

unsafe extern "C" fn changed(_: Id, _: Id, _: Id) {
    say();
}

/// Says how they are held, on their queue.
fn soon() {
    unsafe extern "C" fn on_queue(_: *mut c_void) {
        say();
    }
    // SAFETY: a function that takes nothing, on a queue that is never freed.
    unsafe { dispatch_async_f(queue(), null_mut(), on_queue) };
}

/// Says how each is held, if the app is used. What has not changed is not told
/// on.
fn say() {
    let Some(inputs) = controls::inputs() else {
        return;
    };
    pooled(|| {
        let places = places();
        for (which, &controller) in places.iter().enumerate() {
            let controller: Id = std::ptr::with_exposed_provenance_mut(controller);
            if controller.is_null() {
                continue;
            }
            let pad = if USED.load(Ordering::Relaxed) {
                held(send!(controller, c"extendedGamepad"; Id))
            } else {
                Pad::default()
            };
            inputs.pad(which, Some(pad));
        }
    });
}

/// The part `name` of something of a controller's, or null if it has none.
fn part(of: Id, name: &CStr) -> Id {
    send!(of, c"performSelector:", selector(name) => Id; Id)
}

/// How `gamepad`, a `GCExtendedGamepad`, is held.
fn held(gamepad: Id) -> Pad {
    let its = |name| part(gamepad, name);
    // Those a controller does not have are null, of which nothing is so.
    let is_down = |button: Id| send!(button, c"isPressed"; bool);
    let stick = |stick: Id| {
        let along = |axis| far(send!(part(stick, axis), c"value"; f32));
        // Up is more for macOS, and less for Android.
        (along(c"xAxis"), -along(c"yAxis"))
    };
    let pulled = |trigger: Id| far(send!(trigger, c"value"; f32));
    let direction = |name| part(its(c"dpad"), name);
    let pad = Pad {
        held: 0,
        left: stick(its(c"leftThumbstick")),
        right: stick(its(c"rightThumbstick")),
        pulled: (pulled(its(c"leftTrigger")), pulled(its(c"rightTrigger"))),
    };
    let buttons = [
        (Button::A, its(c"buttonA")),
        (Button::B, its(c"buttonB")),
        (Button::X, its(c"buttonX")),
        (Button::Y, its(c"buttonY")),
        (Button::LeftShoulder, its(c"leftShoulder")),
        (Button::RightShoulder, its(c"rightShoulder")),
        (Button::Select, its(c"buttonOptions")),
        (Button::Start, its(c"buttonMenu")),
        (Button::LeftStick, its(c"leftThumbstickButton")),
        (Button::RightStick, its(c"rightThumbstickButton")),
        (Button::Up, direction(c"up")),
        (Button::Down, direction(c"down")),
        (Button::Left, direction(c"left")),
        (Button::Right, direction(c"right")),
    ];
    let down = buttons.into_iter().filter(|&(_, button)| is_down(button));
    down.fold(pad, |pad, (button, _)| pad.with(button))
}

/// How far `value` of -1 to 1 is for Android.
fn far(value: f32) -> i32 {
    #[expect(clippy::cast_possible_truncation, reason = "it is clamped")]
    let far = (f64::from(value.clamp(-1.0, 1.0)) * f64::from(FAR)).round() as i32;
    far
}

#[cfg(test)]
mod tests {
    use super::super::notify::text;
    use super::*;

    #[link(name = "GameController", kind = "framework")]
    unsafe extern "C" {
        static GCControllerDidConnectNotification: Id;
        static GCControllerDidDisconnectNotification: Id;
    }

    #[test]
    fn macos_names_what_it_says_so() {
        pooled(|| {
            // SAFETY: constants of the framework's.
            let (comes, goes) = unsafe {
                (
                    GCControllerDidConnectNotification,
                    GCControllerDidDisconnectNotification,
                )
            };
            for (name, is) in [
                ("GCControllerDidConnectNotification", comes),
                ("GCControllerDidDisconnectNotification", goes),
            ] {
                assert!(send!(is, c"isEqualToString:", text(name) => Id; bool));
            }
        });
    }

    #[test]
    fn a_controller_is_read() {
        pooled(|| {
            // One of no device, whose values can be set.
            let controller = class(c"GCController");
            let controller = send!(controller, c"controllerWithExtendedGamepad"; Id);
            let gamepad = send!(controller, c"extendedGamepad"; Id);
            assert_eq!(held(gamepad), Pad::default());
            let its = |name| part(gamepad, name);
            let set = |stick: Id, x: f32, y: f32| {
                send!(stick, c"setValueForXAxis:yAxis:", x => f32, y => f32; ());
            };
            set(its(c"leftThumbstick"), 1.0, 0.0);
            set(its(c"rightThumbstick"), 0.0, 1.0);
            set(its(c"dpad"), -1.0, 0.0);
            for (name, value) in [
                (c"leftTrigger", 0.5),
                (c"buttonY", 1.0),
                (c"buttonMenu", 1.0),
            ] {
                send!(its(name), c"setValue:", value => f32; ());
            }
            let pad = Pad {
                left: (FAR, 0),
                right: (0, -FAR),
                pulled: (16384, 0),
                ..Pad::default()
            };
            let pad = pad.with(Button::Y).with(Button::Start).with(Button::Left);
            assert_eq!(held(gamepad), pad);
        });
    }
}
