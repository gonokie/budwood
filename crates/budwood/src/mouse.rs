//! The mouse, where a finger will not do.
//!
//! The left button is a finger on the touchscreen (`input.rs`), which is what
//! apps are made for. A finger cannot be over something without touching it,
//! and has no second button. For these, Android gets events of a mouse, from
//! its service for input, as Android's own `input` command has them. A mouse
//! in `/dev/input` would not do: it says how far it moved, not where it is, so
//! Android would have a pointer of its own that is somewhere else.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use lx::binder::parcel::Parcel;
use lx::clock;

/// Android's service for input, its interface, and the call that takes an
/// event. Unlike `inputflinger`, it is Java's.
pub(crate) const SERVICE: &str = "input";
const INTERFACE: &str = "android.hardware.input.IInputManager";
pub(crate) const INJECT: u32 = 11;

/// What the mouse does on a display, as large as that is turned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mouse {
    /// It is at this place, whether or not its second button is held.
    At(i32, i32),
    /// Its second button is pressed there.
    Pressed(i32, i32),
    /// That is let go.
    Released,
    /// It has left, or a finger is there in its place.
    Gone,
}

/// `MotionEvent`'s actions.
mod action {
    pub(super) const DOWN: i32 = 0;
    pub(super) const UP: i32 = 1;
    pub(super) const MOVE: i32 = 2;
    pub(super) const CANCEL: i32 = 3;
    pub(super) const HOVER_MOVE: i32 = 7;
    pub(super) const HOVER_ENTER: i32 = 9;
    pub(super) const HOVER_EXIT: i32 = 10;
    pub(super) const BUTTON_PRESS: i32 = 11;
    pub(super) const BUTTON_RELEASE: i32 = 12;
}
/// `BUTTON_SECONDARY`.
const SECOND: i32 = 2;
/// `SOURCE_MOUSE` and `TOOL_TYPE_MOUSE`.
const SOURCE: i32 = 0x2002;
const TOOL: i32 = 3;

/// The mouse, as Android knows it.
#[derive(Debug, Default)]
pub(crate) struct Pointer(Mutex<State>);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct State {
    /// The display it is on, and where.
    over: Option<(i32, (i32, i32))>,
    /// Since when its second button is held.
    pressed: Option<Duration>,
}

/// An event: its action, the button that changed, and those that are held.
type Event = (i32, i32, i32);

impl State {
    /// The events, and where they are, that Android gets as the mouse does
    /// `what` on `display`, `now`.
    fn next(&mut self, display: i32, what: Mouse, now: Duration) -> Vec<(Self, Event)> {
        let mut events = Vec::new();
        if self.over.is_some_and(|(other, _)| other != display) {
            events = self.leave();
        }
        match what {
            Mouse::At(x, y) => {
                let before = self.over.replace((display, (x, y)));
                if before == self.over {
                    return events;
                }
                if self.pressed.is_some() {
                    events.push((*self, (action::MOVE, 0, SECOND)));
                    return events;
                }
                if before.is_none() {
                    events.push((*self, (action::HOVER_ENTER, 0, 0)));
                }
                events.push((*self, (action::HOVER_MOVE, 0, 0)));
            }
            Mouse::Pressed(x, y) => {
                events.extend(self.leave());
                self.over = Some((display, (x, y)));
                self.pressed = Some(now);
                events.push((*self, (action::DOWN, 0, SECOND)));
                events.push((*self, (action::BUTTON_PRESS, SECOND, SECOND)));
            }
            Mouse::Released if self.pressed.is_some() => {
                events.push((*self, (action::BUTTON_RELEASE, SECOND, 0)));
                events.push((*self, (action::UP, 0, 0)));
                self.pressed = None;
                events.push((*self, (action::HOVER_ENTER, 0, 0)));
            }
            Mouse::Released => {}
            Mouse::Gone => events.extend(self.leave()),
        }
        events
    }

    /// The event with which it is no longer anywhere, if it was.
    fn leave(&mut self) -> Vec<(Self, Event)> {
        let last = std::mem::take(self);
        let end = match last.pressed {
            Some(_) => action::CANCEL,
            None => action::HOVER_EXIT,
        };
        let event = last.over.map(|_| (last, (end, 0, 0)));
        event.into_iter().collect()
    }

    /// The call that gives Android `event`, `now`.
    #[expect(clippy::cast_precision_loss, reason = "within a display")]
    fn call(&self, event: Event, now: Duration) -> Parcel {
        let (display, (x, y)) = self.over.unwrap_or_default();
        let (x, y) = (x as f32, y as f32);
        let nanos = |time: Duration| i64::try_from(time.as_nanos()).unwrap_or(i64::MAX);
        let (action, button, held) = event;
        let mut call = Parcel::new();
        call.interface_token(INTERFACE);
        // There is an event, a `MotionEvent`, of one pointer at one time.
        call.i32(1).i32(1).i32(1).i32(1);
        // Its ID, its device, which is none, and what kind that is.
        call.i32(0).i32(0).i32(SOURCE).i32(display);
        // No signature, which only Android's own events have.
        call.i32(32);
        for _ in 0..8 {
            call.i32(0);
        }
        // No flags, edges or keys, and nothing it is taken for.
        call.i32(action).i32(button).i32(0).i32(0).i32(0);
        call.i32(held).i32(0);
        // Not transformed, and as precise as pixels are.
        let transform = |call: &mut Parcel| {
            for part in [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
                call.f32(part);
            }
        };
        transform(&mut call);
        call.f32(1.0).f32(1.0).f32(x).f32(y);
        transform(&mut call);
        call.i64(nanos(self.pressed.unwrap_or(now)));
        call.i32(0).i32(TOOL).i64(nanos(now));
        // Its axes are X, Y and the pressure: the first three bits.
        call.i64(0b111 << 61);
        let presses = matches!(action, action::DOWN | action::MOVE | action::BUTTON_PRESS);
        call.f32(x).f32(y).f32(f32::from(u8::from(presses)));
        call.bool(false);
        // It is not waited for.
        call.i32(0);
        call
    }
}

impl Pointer {
    /// The calls that tell Android that the mouse does `what` on its `display`.
    pub(crate) fn calls(&self, display: i32, what: Mouse) -> Vec<Parcel> {
        let now = clock::now(clock::CLOCK_MONOTONIC);
        // Every update leaves it consistent.
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let events = state.next(display, what, now);
        let call = |(state, event): (State, Event)| state.call(event, now);
        events.into_iter().map(call).collect()
    }
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::Reader;

    use super::*;

    /// The display, place, action, and buttons of each event as the mouse does
    /// `what`.
    fn does(state: &mut State, display: i32, what: Mouse) -> Vec<(i32, (i32, i32), Event)> {
        let events = state.next(display, what, Duration::from_millis(5));
        let of = |(state, event): (State, Event)| {
            let (display, at) = state.over.expect("somewhere");
            (display, at, event)
        };
        events.into_iter().map(of).collect()
    }

    #[test]
    fn it_is_over_things_and_leaves() {
        let mut state = State::default();
        assert_eq!(does(&mut state, 0, Mouse::Gone), []);
        assert_eq!(does(&mut state, 0, Mouse::Released), []);
        let at = (3, 4);
        assert_eq!(
            does(&mut state, 0, Mouse::At(3, 4)),
            [(0, at, (9, 0, 0)), (0, at, (7, 0, 0))]
        );
        assert_eq!(does(&mut state, 0, Mouse::At(3, 4)), [], "as before");
        assert_eq!(
            does(&mut state, 0, Mouse::At(5, 4)),
            [(0, (5, 4), (7, 0, 0))]
        );
        // Another display.
        let at = (1, 1);
        assert_eq!(
            does(&mut state, 2, Mouse::At(1, 1)),
            [
                (0, (5, 4), (10, 0, 0)),
                (2, at, (9, 0, 0)),
                (2, at, (7, 0, 0))
            ]
        );
        assert_eq!(does(&mut state, 2, Mouse::Gone), [(2, at, (10, 0, 0))]);
        assert_eq!(state, State::default());
    }

    #[test]
    fn its_second_button_is_pressed_and_let_go() {
        let mut state = State::default();
        does(&mut state, 0, Mouse::At(3, 4));
        let at = (3, 4);
        assert_eq!(
            does(&mut state, 0, Mouse::Pressed(3, 4)),
            [(0, at, (10, 0, 0)), (0, at, (0, 0, 2)), (0, at, (11, 2, 2))]
        );
        let to = (9, 9);
        assert_eq!(does(&mut state, 0, Mouse::At(9, 9)), [(0, to, (2, 0, 2))]);
        assert_eq!(
            does(&mut state, 0, Mouse::Released),
            [(0, to, (12, 2, 0)), (0, to, (1, 0, 0)), (0, to, (9, 0, 0))]
        );
        does(&mut state, 0, Mouse::Pressed(3, 4));
        assert_eq!(does(&mut state, 0, Mouse::Gone), [(0, at, (3, 0, 0))]);
        assert_eq!(does(&mut state, 0, Mouse::Released), []);
    }

    #[test]
    fn android_is_told_of_a_press() {
        let state = State {
            over: Some((7, (3, 4))),
            pressed: Some(Duration::from_millis(5)),
        };
        let call = state.call((action::DOWN, 0, SECOND), Duration::from_millis(6));
        let mut r = Reader::new(call.data());
        assert_eq!(r.interface_token().as_deref(), Some(INTERFACE));
        let start = [1, 1, 1, 1, 0, 0, SOURCE, 7, 32, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(start.iter().all(|&part| r.i32() == Some(part)));
        assert!(
            [0, 0, 0, 0, 0, SECOND, 0]
                .iter()
                .all(|&part| r.i32() == Some(part))
        );
        let mut float = || r.i32().map(|bits| f32::from_bits(bits.cast_unsigned()));
        let still = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0];
        let floats = still.iter().chain(&[1.0, 1.0, 3.0, 4.0]).chain(&still);
        assert!(floats.eq((0..16).map(|_| float().unwrap()).collect::<Vec<_>>().iter()));
        assert_eq!(r.i64(), Some(5_000_000), "since when it is down");
        assert_eq!((r.i32(), r.i32()), (Some(0), Some(TOOL)));
        assert_eq!(r.i64(), Some(6_000_000));
        assert_eq!(r.i64(), Some(0b111 << 61));
        let mut float = || r.i32().map(|bits| f32::from_bits(bits.cast_unsigned()));
        assert_eq!(
            [float(), float(), float()],
            [Some(3.0), Some(4.0), Some(1.0)]
        );
        assert_eq!((r.i32(), r.i32(), r.i32()), (Some(0), Some(0), None));
    }
}
