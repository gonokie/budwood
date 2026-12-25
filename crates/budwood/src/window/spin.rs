//! How the phone turns when Android turns its display.
//!
//! Android turns what it shows the other way at that time, so that it stays
//! level, as on a phone in one's hand. So the phone is turned just as far as
//! each of its frames says it has come. Where Android turns its display in one
//! step, the phone turns by itself, in the time Android would take.
//!
//! A window is no larger than the phone, whose corners reach out of it as it
//! turns. So it turns in a clear window of its own, while the title bar is
//! away.

use std::ffi::c_void;
use std::ptr::{null_mut, without_provenance_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use super::frame::{Stage, bar_height};
use super::{
    _dispatch_main_q, BUFFERED, Id, Point, Rect, TURNED, at_once, class, objc_msgSend, pooled,
    sel_registerName, string, turned,
};
use crate::turn::Turn;

unsafe extern "C" {
    fn dispatch_async_f(
        queue: *const c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
    fn dispatch_after_f(
        when: u64,
        queue: *const c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
    fn dispatch_time(from: u64, nanoseconds: i64) -> u64;
}

/// How long Android takes for a quarter, and how it moves meanwhile: its
/// `config_screen_rotation_total_90` and `screen_rotation`.
const SECONDS: f64 = 0.283;
const CURVE: [f32; 4] = [0.15, 0.45, 0.33, 1.0];
/// How long it may take at most, should its last frame not say so.
const LONGEST: f64 = 3.0;
/// How long the title bar takes to come and go.
const FADE: f64 = 0.12;

/// `CGAffineTransform`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Affine([f64; 6]);

/// A turn that goes on.
#[derive(Debug, Clone, Copy)]
struct Spin {
    number: usize,
    /// How far the phone is turned at its start, in degrees to the left.
    from: f64,
    /// Whether Android's frames say how far it has come.
    follows: bool,
    /// How far the last of them had it turned.
    at: f64,
    /// The middle of the phone's window, and how far from it the phone starts.
    middle: Point,
    away: Point,
}

/// The turn that goes on, if one does. Whoever has it waits for nothing.
static SPIN: Mutex<Option<Spin>> = Mutex::new(None);
/// The number of the last one, by which what was to be done after an older
/// one is known.
static LAST: AtomicUsize = AtomicUsize::new(0);
/// What turns. There is one window.
static STAGE: OnceLock<Stage> = OnceLock::new();

fn spin<T>(with: impl FnOnce(&mut Option<Spin>) -> T) -> T {
    with(&mut SPIN.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Whether the phone turns now.
pub(super) fn goes_on() -> bool {
    spin(|spin| spin.is_some())
}

/// How far a phone turned from `old` to `new` starts, in degrees to the left
/// of where it ends: the shorter way.
fn start(old: Turn, new: Turn) -> f64 {
    match (new.rotation() - old.rotation()).rem_euclid(4) {
        0 => 0.0,
        1 => -90.0,
        2 => -180.0,
        _ => 90.0,
    }
}

/// Whether Android's picture, turned by `picture` degrees to the left, is
/// where it was on a phone that starts `from` degrees off.
fn is_level(from: f64, picture: f64) -> bool {
    let off = (from + picture).rem_euclid(360.0);
    off.min(360.0 - off) < 10.0
}

/// Whether a phone turned by `angle` still would be seen to jump, were it
/// upright in the next frame.
fn is_far(angle: f64) -> bool {
    angle.abs() > 30.0
}

/// Where the phone is when it is turned by `angle`.
fn position(spin: &Spin, angle: f64) -> Point {
    let left = (angle / spin.from).abs().min(1.0);
    Point {
        x: spin.middle.x + spin.away.x * left,
        y: spin.middle.y + spin.away.y * left,
    }
}

/// Has the main thread do `work` with `number` after `seconds`.
fn later(seconds: f64, work: unsafe extern "C" fn(*mut c_void), number: usize) {
    let after = std::time::Duration::from_secs_f64(seconds).as_nanos();
    let after = i64::try_from(after).expect("a moment");
    // SAFETY: a time from now (0).
    let when = unsafe { dispatch_time(0, after) };
    let number = without_provenance_mut(number);
    // SAFETY: the queue is there from the start; `work` takes a number.
    unsafe { dispatch_after_f(when, &raw const _dispatch_main_q, number, work) };
}

unsafe extern "C" fn end(number: *mut c_void) {
    if let Some(stage) = STAGE.get() {
        pooled(|| stage.end(number.addr()));
    }
}

unsafe extern "C" fn settle(number: *mut c_void) {
    if let Some(stage) = STAGE.get()
        && LAST.load(Ordering::Relaxed) == number.addr()
    {
        pooled(|| at_once(|| stage.home()));
        later(FADE, put_away, number.addr());
    }
}

/// Takes away the window the phone turned in.
unsafe extern "C" fn put_away(number: *mut c_void) {
    if let Some(stage) = STAGE.get()
        && LAST.load(Ordering::Relaxed) == number.addr()
    {
        pooled(|| {
            send!(stage.window, c"removeChildWindow:", stage.over => Id; ());
            send!(stage.over, c"orderOut:", null_mut() => Id; ());
        });
    }
}

/// Fades `window` in or out.
fn fade(window: Id, alpha: f64) {
    let context = class(c"NSAnimationContext");
    send!(context, c"beginGrouping"; ());
    let now = send!(context, c"currentContext"; Id);
    send!(now, c"setDuration:", FADE => f64; ());
    let animated = send!(window, c"animator"; Id);
    send!(animated, c"setAlphaValue:", alpha => f64; ());
    send!(context, c"endGrouping"; ());
}

/// The clear window the phone turns in.
pub(super) fn window() -> Id {
    let over = send!(class(c"NSWindow"), c"alloc"; Id);
    let over = send!(
        over,
        c"initWithContentRect:styleMask:backing:defer:",
        Rect::default() => Rect,
        0 => u64,
        BUFFERED => u64,
        false => bool;
        Id
    );
    let clear = send!(class(c"NSColor"), c"clearColor"; Id);
    send!(over, c"setBackgroundColor:", clear => Id; ());
    send!(over, c"setOpaque:", false => bool; ());
    send!(over, c"setHasShadow:", false => bool; ());
    send!(over, c"setIgnoresMouseEvents:", true => bool; ());
    let content = send!(over, c"contentView"; Id);
    send!(content, c"setWantsLayer:", true => bool; ());
    over
}

impl Stage {
    /// Turns the phone to `turn`, with the first `picture` of a display
    /// turned so, in which Android's own is turned by `angle` still. On the
    /// main thread.
    pub(super) fn turn(&self, turn: Turn, picture: Id, angle: Option<f64>) {
        let _ = STAGE.set(*self);
        let from = start(turned(), turn);
        if from == 0.0 || !send!(self.window, c"isVisible"; bool) {
            self.shape(turn, Some(picture));
            return;
        }
        // The phone is all of a window but the title bar.
        let phone = |window: Rect| Rect {
            height: window.height - bar_height(),
            ..window
        };
        let middle = |rect: Rect| Point {
            x: rect.x + rect.width / 2.0,
            y: rect.y + rect.height / 2.0,
        };
        let new = phone(self.place(turn));
        let (is, was) = (
            middle(new),
            middle(phone(send!(self.window, c"frame"; Rect))),
        );
        let away = Point {
            x: was.x - is.x,
            y: was.y - is.y,
        };
        // Room for its corners all the way.
        let reach = new.width.hypot(new.height) / 2.0 + away.x.abs().max(away.y.abs());
        let reach = reach.ceil();
        let room = Rect {
            x: is.x - reach,
            y: is.y - reach,
            width: 2.0 * reach,
            height: 2.0 * reach,
        };
        let number = LAST.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Spin {
            number,
            from,
            follows: angle.is_some_and(|angle| is_level(from, angle)),
            at: from,
            middle: Point { x: reach, y: reach },
            away,
        };
        spin(|spin| *spin = Some(now));
        TURNED.store(turn.rotation(), Ordering::Relaxed);
        // Both windows are there while the phone goes from one to the other:
        // it would blink otherwise.
        let above: i64 = 1;
        send!(self.over, c"setFrame:display:", room => Rect, true => bool; ());
        send!(self.window, c"addChildWindow:ordered:", self.over => Id, above => i64; ());
        at_once(|| {
            let content = send!(self.over, c"contentView"; Id);
            let ground = send!(content, c"layer"; Id);
            send!(ground, c"addSublayer:", self.phone => Id; ());
            self.lay((new.width, new.height), turn);
            send!(self.layer, c"setContents:", picture => Id; ());
            self.lean(&now, from);
            if !now.follows {
                self.lean(&now, 0.0);
                self.animate(from);
            }
            self.clear();
        });
        fade(self.window, 0.0);
        later(if now.follows { LONGEST } else { SECONDS }, end, number);
    }

    /// Turns the phone as far as Android has come in a new frame, in which
    /// its picture is turned by `angle` still, or no longer. On the thread
    /// that shows frames, in a transaction.
    pub(super) fn follow(&self, angle: Option<f64>) {
        let next = |spin: &mut Option<Spin>| {
            let spin = spin.as_mut().filter(|spin| spin.follows)?;
            let before = *spin;
            spin.at = -angle.unwrap_or(0.0);
            // Android may show its picture turned once, and then upright.
            spin.follows = angle.is_some() || !is_far(before.at);
            Some((before, *spin))
        };
        let Some((before, now)) = spin(next) else {
            return;
        };
        self.lean(&now, now.at);
        if !now.follows {
            self.animate(before.at);
            later(SECONDS, end, now.number);
        } else if angle.is_none() {
            let number = without_provenance_mut(now.number);
            // SAFETY: the queue is there from the start; `end` takes a
            // number.
            unsafe { dispatch_async_f(&raw const _dispatch_main_q, number, end) };
        }
    }

    /// Has the phone be turned by `angle`, in degrees to the left.
    fn lean(&self, now: &Spin, angle: f64) {
        let (sin, cos) = angle.to_radians().sin_cos();
        let turned = Affine([cos, sin, -sin, cos, 0.0, 0.0]);
        send!(self.phone, c"setAffineTransform:", turned => Affine; ());
        send!(self.phone, c"setPosition:", position(now, angle) => Point; ());
    }

    /// Turns the phone from `from` to where it is, as Android would.
    fn animate(&self, from: f64) {
        let path = string(c"transform.rotation.z");
        let turn = send!(class(c"CABasicAnimation"), c"animationWithKeyPath:", path => Id; Id);
        let number = |value: f64| send!(class(c"NSNumber"), c"numberWithDouble:", value => f64; Id);
        send!(turn, c"setFromValue:", number(from.to_radians()) => Id; ());
        send!(turn, c"setToValue:", number(0.0) => Id; ());
        send!(turn, c"setDuration:", SECONDS => f64; ());
        let [a, b, c, d] = CURVE;
        let curve = send!(
            class(c"CAMediaTimingFunction"),
            c"functionWithControlPoints::::",
            a => f32, b => f32, c => f32, d => f32;
            Id
        );
        send!(turn, c"setTimingFunction:", curve => Id; ());
        send!(self.phone, c"addAnimation:forKey:", turn => Id, path => Id; ());
    }

    /// Ends the turn with `number`, if it goes on: gives the window its shape
    /// and brings back the title bar, and then the phone.
    fn end(&self, number: usize) {
        let ends = |spin: &mut Option<Spin>| spin.take_if(|spin| spin.number == number);
        let Some(now) = spin(ends) else {
            return;
        };
        at_once(|| {
            self.lean(&now, 0.0);
            let frame = self.place(turned());
            send!(self.window, c"setFrame:display:", frame => Rect, true => bool; ());
            self.arrange(turned());
            self.clear();
        });
        fade(self.window, 1.0);
        later(FADE, settle, number);
    }

    /// Ends whatever turn goes on at once, with the phone back in its window.
    pub(super) fn stop(&self) {
        let number = LAST.fetch_add(1, Ordering::Relaxed) + 1;
        spin(|spin| *spin = None);
        send!(self.window, c"setAlphaValue:", 1.0 => f64; ());
        self.home();
        later(FADE, put_away, number);
    }

    /// Puts the phone in its window.
    fn home(&self) {
        let upright = Affine([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);
        send!(self.phone, c"removeAllAnimations"; ());
        send!(self.phone, c"setAffineTransform:", upright => Affine; ());
        let content = send!(self.window, c"contentView"; Id);
        let ground = send!(content, c"layer"; Id);
        // Behind the views.
        send!(ground, c"insertSublayer:atIndex:", self.phone => Id, 0 => u32; ());
        self.arrange(turned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phone_turns_the_shorter_way() {
        let turn = |rotation| Turn::from_rotation(rotation).unwrap();
        // Turned to the left, it starts to the right of where it ends.
        for (old, new, from) in [
            (0, 1, -90.0),
            (1, 0, 90.0),
            (0, 3, 90.0),
            (3, 0, -90.0),
            (1, 3, -180.0),
            (2, 2, 0.0),
        ] {
            assert_eq!(start(turn(old), turn(new)), from, "{old} to {new}");
        }
    }

    #[test]
    fn it_follows_a_picture_that_starts_where_it_was() {
        assert!(is_level(-90.0, 90.0) && is_level(90.0, -88.0) && is_level(-90.0, 85.0));
        assert!(is_level(-180.0, 180.0) && is_level(-180.0, -179.0));
        assert!(!is_level(-90.0, -90.0) && !is_level(-90.0, 0.0) && !is_level(90.0, 45.0));
    }

    #[test]
    fn only_a_phone_that_is_far_off_would_jump() {
        assert!(is_far(-90.0) && is_far(180.0));
        // As the last frames of Android's animation have it.
        assert!(!is_far(-2.0) && !is_far(0.0));
    }

    #[test]
    fn it_moves_to_its_place_as_it_turns() {
        let spin = Spin {
            number: 1,
            from: -90.0,
            follows: true,
            at: -90.0,
            middle: Point { x: 500.0, y: 500.0 },
            away: Point { x: 40.0, y: -20.0 },
        };
        let at = |angle| {
            let at = position(&spin, angle);
            (at.x, at.y)
        };
        assert_eq!(at(-90.0), (540.0, 480.0));
        assert_eq!(at(-45.0), (520.0, 490.0));
        assert_eq!(at(0.0), (500.0, 500.0));
        // Never further than where it starts.
        assert_eq!(at(-100.0), (540.0, 480.0));
    }
}
