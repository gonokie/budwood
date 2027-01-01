//! The phone around Android's screen: its body, and at its edge the buttons
//! a phone has there, which press for as long as the mouse holds them.
//!
//! It is outside Android's screen, but for the screen's corners, which are
//! round in it. Without it, the window's content is that screen alone.

use std::ffi::CStr;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};

use super::drops;
use super::{
    DEACTIVATED, Id, Point, Rect, STYLE, TURNED, around, at_once, class, event, fit, objc_msgSend,
    sel_registerName, spin, string, turned, writing,
};
use crate::input::{Button, Input};
use crate::turn::Turn;

/// How far the body goes around the screen, and the buttons around that, in
/// points.
pub(super) const BODY: f64 = 12.0;
const OUT: f64 = 4.0;
/// How far a pressed button still stands out.
const PRESSED: f64 = 2.0;
/// The radius of the screen's corners, as a phone's are round. It is as much
/// as leaves what Android has in its status bar whole; the body's go around
/// them.
pub(super) const ROUND: f64 = 20.0;

/// `NSVisualEffectMaterialTitlebar`.
const TITLE_BAR: i64 = 3;

/// The buttons, all on the right of an upright phone: what each does, what it
/// says of itself, and where it starts and ends, in parts of the side from
/// the top.
const BUTTONS: [(Button, &CStr, f64, f64); 3] = [
    (Button::Power, c"Power", 0.2, 0.27),
    (Button::VolumeUp, c"Volume Up", 0.32, 0.405),
    (Button::VolumeDown, c"Volume Down", 0.415, 0.5),
];

/// Whether the phone is shown. The main thread's to change.
static FRAMED: AtomicBool = AtomicBool::new(true);
/// The setting's name in the user's defaults, for when it is not.
const HIDDEN: &CStr = c"HideFrame";

/// What there is around a screen of `size`: how far, on every side.
fn margin(framed: bool) -> f64 {
    if framed { BODY + OUT } else { 0.0 }
}

/// Where the button from `start` to `end` of the phone's side takes the
/// mouse: from the screen to the end of the window's content, which is of
/// `width` by `height`. Rects count up from the bottom.
fn area((start, end): (f64, f64), (width, height): (f64, f64), turn: Turn) -> Rect {
    let deep = margin(true);
    let part = |side: f64| (side * start, side * (end - start));
    let upright = |x: f64, from_top: bool| {
        let (at, long) = part(height);
        Rect {
            x,
            y: if from_top { height - at - long } else { at },
            width: deep,
            height: long,
        }
    };
    let lying = |y: f64, from_left: bool| {
        let (at, long) = part(width);
        Rect {
            x: if from_left { at } else { width - at - long },
            y,
            width: long,
            height: deep,
        }
    };
    match turn.rotation() {
        // Turned left, the phone's right is up.
        1 => lying(height - deep, true),
        2 => upright(0.0, false),
        3 => lying(0.0, false),
        _ => upright(width - deep, true),
    }
}

/// What is seen of a button within its area of `width` by `height`: the
/// `out` points that are past the body.
fn seen(width: f64, height: f64, out: f64, turn: Turn) -> Rect {
    let body = BODY;
    let whole = Rect {
        x: 0.0,
        y: 0.0,
        width,
        height,
    };
    match turn.rotation() {
        1 => Rect {
            y: body,
            height: out,
            ..whole
        },
        2 => Rect {
            x: OUT - out,
            width: out,
            ..whole
        },
        3 => Rect {
            y: OUT - out,
            height: out,
            ..whole
        },
        _ => Rect {
            x: body,
            width: out,
            ..whole
        },
    }
}

fn contains(area: Rect, at: Point) -> bool {
    at.x >= area.x && at.y >= area.y && at.x < area.x + area.width && at.y < area.y + area.height
}

/// `rect`, smaller by `by` on every side.
pub(super) fn inset(rect: Rect, by: f64) -> Rect {
    Rect {
        x: rect.x + by,
        y: rect.y + by,
        width: rect.width - 2.0 * by,
        height: rect.height - 2.0 * by,
    }
}

/// The window and what is in it. AppKit has these for the life of the
/// process.
#[derive(Debug, Clone, Copy)]
pub(super) struct Stage {
    pub(super) window: Id,
    /// The view of Android's screen, which is clear: what is seen is in
    /// layers.
    pub(super) screen: Id,
    /// The phone, and in it its body, its glass, and what the display shows.
    pub(super) phone: Id,
    body: Id,
    glass: Id,
    pub(super) layer: Id,
    /// The window that the phone turns in.
    pub(super) over: Id,
    /// What is behind the title bar, as the rest of the window is clear.
    bar: Id,
    /// The view of each button, and the layer of the phone's that is seen.
    buttons: [(Id, Id); 3],
    /// The display's size, as it is upright.
    size: (usize, usize),
}

// SAFETY: views and the window are used on the main thread only; a `CALayer`
// may be changed from any within a transaction.
unsafe impl Send for Stage {}
// SAFETY: as above.
unsafe impl Sync for Stage {}

pub(super) fn grey(white: f64) -> Id {
    let class = class(c"NSColor");
    let color = send!(class, c"colorWithWhite:alpha:", white => f64, 1.0 => f64; Id);
    send!(color, c"CGColor"; Id)
}

/// A new view in `content`.
pub(super) fn view(content: Id) -> Id {
    let view = send!(class(c"NSView"), c"new"; Id);
    send!(content, c"addSubview:", view => Id; ());
    view
}

/// A new view of Android's screen in `content`, which hears of the mouse.
pub(super) fn screen(content: Id) -> Id {
    let screen = send!(writing::view_class(), c"new"; Id);
    send!(content, c"addSubview:", screen => Id; ());
    follow_mouse(screen);
    drops::are_taken(screen);
    screen
}

/// Has macOS say when the mouse moves in `view`, however large that gets, and
/// leaves it, while its window is the one used.
fn follow_mouse(view: Id) {
    /// `NSTrackingArea`'s options: that it enters and leaves, that it moves,
    /// only in the window used, and all that is seen of the view.
    const HOW: u64 = 0x01 | 0x02 | 0x20 | 0x200;
    let area = send!(class(c"NSTrackingArea"), c"alloc"; Id);
    let area = send!(
        area,
        c"initWithRect:options:owner:userInfo:",
        Rect::default() => Rect,
        HOW => u64,
        view => Id,
        null_mut() => Id;
        Id
    );
    send!(view, c"addTrackingArea:", area => Id; ());
    send!(area, c"release"; ());
}

/// A new layer in `parent`, of a grey and with round corners.
pub(super) fn layer_in(parent: Id, white: f64, round: f64) -> Id {
    let layer = send!(class(c"CALayer"), c"new"; Id);
    send!(layer, c"setBackgroundColor:", grey(white) => Id; ());
    send!(layer, c"setCornerRadius:", round => f64; ());
    send!(parent, c"addSublayer:", layer => Id; ());
    layer
}

/// A phone's body in `parent`, a layer.
pub(super) fn body_in(parent: Id) -> Id {
    let body = layer_in(parent, 0.09, ROUND + BODY);
    send!(body, c"setBorderColor:", grey(0.32) => Id; ());
    send!(body, c"setBorderWidth:", 1.5 => f64; ());
    body
}

/// What is behind a title bar in `content`, whose window has no ground.
pub(super) fn bar_ground(content: Id) -> Id {
    // As other windows have it, light or dark.
    let bar = send!(class(c"NSVisualEffectView"), c"new"; Id);
    send!(bar, c"setMaterial:", TITLE_BAR => i64; ());
    send!(bar, c"setWantsLayer:", true => bool; ());
    let ground = send!(bar, c"layer"; Id);
    send!(ground, c"setCornerRadius:", 12.0 => f64; ());
    send!(ground, c"setMasksToBounds:", true => bool; ());
    send!(content, c"addSubview:", bar => Id; ());
    bar
}

/// Has the mouse that `event` pressed move `window`, if that is on the phone
/// in it, which starts `out` from the edge, and not on its `screen`.
pub(super) fn carry(window: Id, screen: Id, out: f64, event: Id) {
    let at = send!(event, c"locationInWindow"; Point);
    let content = send!(window, c"contentLayoutRect"; Rect);
    let on_screen = contains(send!(screen, c"frame"; Rect), at);
    if contains(inset(content, out), at) && !on_screen {
        send!(window, c"performWindowDragWithEvent:", event => Id; ());
    }
}

/// The size of the content of a window for a display of `size`, on a screen
/// with `scale` pixels to a point that has room for `visible`.
pub(super) fn content(size: (usize, usize), scale: f64, visible: Rect) -> Rect {
    let bar = bar_height();
    let room = Rect {
        height: visible.height - bar,
        ..visible
    };
    let around = margin(is_shown());
    let content = inset(fit(size, scale, room, around), -around);
    Rect {
        height: content.height + bar,
        ..content
    }
}

pub(super) fn bar_height() -> f64 {
    let window = class(c"NSWindow");
    let content = Rect::default();
    send!(window, c"frameRectForContentRect:styleMask:", content => Rect, STYLE => u64; Rect).height
}

/// Whether the phone is shown.
pub(super) fn is_shown() -> bool {
    FRAMED.load(Ordering::Relaxed)
}

/// Shows the phone or not as the user left it the last time.
pub(super) fn recall() {
    let defaults = send!(class(c"NSUserDefaults"), c"standardUserDefaults"; Id);
    let hidden = send!(defaults, c"boolForKey:", string(HIDDEN) => Id; bool);
    FRAMED.store(!hidden, Ordering::Relaxed);
}

impl Stage {
    /// Fills `window`, for a display of `size`, with a view for its screen
    /// that shows `layer`, and the phone around it.
    pub(super) fn new(window: Id, layer: Id, size: (usize, usize)) -> Self {
        let content = send!(window, c"contentView"; Id);
        send!(content, c"setWantsLayer:", true => bool; ());
        let phone = send!(class(c"CALayer"), c"new"; Id);
        let body = body_in(phone);
        let buttons = BUTTONS.map(|(_, says, ..)| {
            let view = view(content);
            send!(view, c"setToolTip:", string(says) => Id; ());
            (view, layer_in(phone, 0.38, 1.5))
        });
        // What is behind the picture while the display is off.
        let glass = layer_in(phone, 0.0, ROUND);
        send!(glass, c"setMasksToBounds:", true => bool; ());
        send!(glass, c"addSublayer:", layer => Id; ());
        let bar = bar_ground(content);
        let stage = Self {
            window,
            screen: screen(content),
            phone,
            body,
            glass,
            layer,
            over: spin::window(),
            bar,
            buttons,
            size,
        };
        at_once(|| stage.stop());
        stage
    }

    /// Puts everything where it is in the window as large as it is now.
    pub(super) fn arrange(&self, turn: Turn) {
        let content = send!(self.window, c"contentView"; Id);
        let all = send!(content, c"bounds"; Rect);
        let bar = Rect {
            y: all.height - bar_height(),
            height: bar_height(),
            ..all
        };
        let framed = is_shown();
        send!(self.bar, c"setFrame:", bar => Rect; ());
        send!(self.bar, c"setHidden:", !framed => bool; ());
        let whole = Rect {
            height: bar.y,
            ..all
        };
        let screen = inset(whole, margin(framed));
        send!(self.screen, c"setFrame:", screen => Rect; ());
        let size = (whole.width, whole.height);
        for ((view, _), (.., start, end)) in self.buttons.into_iter().zip(BUTTONS) {
            let area = area((start, end), size, turn);
            send!(view, c"setFrame:", area => Rect; ());
            send!(view, c"setHidden:", !framed => bool; ());
        }
        // Unless it is still in the one it turns in.
        if send!(self.phone, c"superlayer"; Id) == send!(content, c"layer"; Id) {
            self.lay(size, turn);
            let middle = Point {
                x: whole.width / 2.0,
                y: whole.height / 2.0,
            };
            send!(self.phone, c"setPosition:", middle => Point; ());
        }
        if framed {
            self.clear();
        } else {
            let ground = send!(class(c"NSColor"), c"windowBackgroundColor"; Id);
            send!(self.window, c"setBackgroundColor:", ground => Id; ());
            send!(self.window, c"setOpaque:", true => bool; ());
        }
        send!(self.window, c"invalidateShadow"; ());
    }

    /// Has what is behind the window seen where nothing is in it.
    pub(super) fn clear(&self) {
        let ground = send!(class(c"NSColor"), c"clearColor"; Id);
        send!(self.window, c"setBackgroundColor:", ground => Id; ());
        send!(self.window, c"setOpaque:", false => bool; ());
    }

    /// Lays out the phone, of `size`, for a display turned by `turn`.
    pub(super) fn lay(&self, size: (f64, f64), turn: Turn) {
        let whole = Rect {
            x: 0.0,
            y: 0.0,
            width: size.0,
            height: size.1,
        };
        let framed = is_shown();
        let screen = inset(whole, margin(framed));
        send!(self.phone, c"setBounds:", whole => Rect; ());
        send!(self.glass, c"setFrame:", screen => Rect; ());
        let round = if framed { ROUND } else { 0.0 };
        send!(self.glass, c"setCornerRadius:", round => f64; ());
        let within = Rect {
            x: 0.0,
            y: 0.0,
            ..screen
        };
        send!(self.layer, c"setFrame:", within => Rect; ());
        send!(self.body, c"setFrame:", inset(whole, OUT) => Rect; ());
        send!(self.body, c"setHidden:", !framed => bool; ());
        for (i, (_, seen)) in self.buttons.into_iter().enumerate() {
            send!(seen, c"setHidden:", !framed => bool; ());
            self.push(i, false, turn);
        }
    }

    /// Where the window is for the display turned by `turn`: its middle stays,
    /// if that fits its screen.
    pub(super) fn place(&self, turn: Turn) -> Rect {
        let screen = send!(self.window, c"screen"; Id);
        let main = || send!(class(c"NSScreen"), c"mainScreen"; Id);
        let screen = if screen.is_null() { main() } else { screen };
        let visible = send!(screen, c"visibleFrame"; Rect);
        let scale = send!(screen, c"backingScaleFactor"; f64);
        let content = content(turn.size(self.size), scale, visible);
        let frame = send!(self.window, c"frameRectForContentRect:", content => Rect; Rect);
        let old = send!(self.window, c"frame"; Rect);
        around(frame, old, visible)
    }

    /// Gives the window the shape for the display turned by `turn` at once,
    /// and shows `picture` in it, if there is a new one.
    pub(super) fn shape(&self, turn: Turn, picture: Option<Id>) {
        TURNED.store(turn.rotation(), Ordering::Relaxed);
        at_once(|| {
            let frame = self.place(turn);
            send!(self.window, c"setFrame:display:", frame => Rect, true => bool; ());
            self.stop();
            if let Some(picture) = picture {
                send!(self.layer, c"setContents:", picture => Id; ());
            }
        });
    }

    /// Gives the window its size again if it is on a screen where that is
    /// another.
    pub(super) fn refit(&self) {
        let old = send!(self.window, c"frame"; Rect);
        // What turns gets its size at the end.
        if !spin::goes_on() && !super::is_as_large(self.place(turned()), old) {
            self.shape(turned(), None);
        }
    }

    /// Shows the phone, or no longer, now and the next time. Whether it is
    /// shown now.
    pub(super) fn toggle(&self) -> bool {
        if spin::goes_on() {
            return is_shown();
        }
        let shown = !is_shown();
        FRAMED.store(shown, Ordering::Relaxed);
        let defaults = send!(class(c"NSUserDefaults"), c"standardUserDefaults"; Id);
        if shown {
            send!(defaults, c"removeObjectForKey:", string(HIDDEN) => Id; ());
        } else {
            send!(defaults, c"setBool:forKey:", true => bool, string(HIDDEN) => Id; ());
        }
        self.shape(turned(), None);
        shown
    }

    /// Shows button `i` as pressed or not.
    fn push(&self, i: usize, down: bool, turn: Turn) {
        let (.., start, end) = BUTTONS[i];
        let phone = send!(self.phone, c"bounds"; Rect);
        let area = area((start, end), (phone.width, phone.height), turn);
        let out = if down { PRESSED } else { OUT };
        let seen = seen(area.width, area.height, out, turn);
        let seen = Rect {
            x: area.x + seen.x,
            y: area.y + seen.y,
            ..seen
        };
        send!(self.buttons[i].1, c"setFrame:", seen => Rect; ());
    }

    /// Takes `event` if it is the mouse on the phone around the screen:
    /// presses its buttons, of which `held` is the one that is down, and
    /// moves the window by its body.
    pub(super) fn hear(&self, event: Id, inputs: &dyn Input, held: &mut Option<usize>) {
        let release = |held: &mut Option<usize>| {
            if let Some(i) = held.take() {
                inputs.button(BUTTONS[i].0, false);
                at_once(|| self.push(i, false, turned()));
            }
        };
        match send!(event, c"type"; u64) {
            // Nothing is where it is seen while the phone turns.
            event::MOUSE_DOWN
                if is_shown() && !spin::goes_on() && send!(event, c"window"; Id) == self.window =>
            {
                release(held);
                let at = send!(event, c"locationInWindow"; Point);
                let frame = |view: Id| send!(view, c"frame"; Rect);
                let on = |view: Id| contains(frame(view), at);
                *held = self.buttons.iter().position(|&(view, _)| on(view));
                if let Some(i) = *held {
                    inputs.button(BUTTONS[i].0, true);
                    at_once(|| self.push(i, true, turned()));
                } else {
                    carry(self.window, self.screen, OUT, event);
                }
            }
            event::MOUSE_UP => release(held),
            event::APP_KIT if send!(event, c"subtype"; i16) == DEACTIVATED => release(held),
            _ => {}
        }
    }
}

/// Where `event` happened in `view`.
pub(super) fn place(view: Id, event: Id) -> Point {
    let at = send!(event, c"locationInWindow"; Point);
    send!(view, c"convertPoint:fromView:", at => Point, null_mut() => Id; Point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buttons_stay_on_the_phones_right_as_it_turns() {
        let area = |button: usize, size, rotation| {
            let (.., start, end) = BUTTONS[button];
            let turn = Turn::from_rotation(rotation).unwrap();
            let area = area((start, end), size, turn);
            let seen = seen(area.width, area.height, OUT, turn);
            let round = |rect: Rect| [rect.x, rect.y, rect.width, rect.height].map(f64::round);
            (round(area), round(seen))
        };
        let (upright, lying) = ((400.0, 1000.0), (1000.0, 400.0));
        // Power: 200 to 270 from the phone's top; 16 deep, the outer 4 seen.
        let (right, left) = ([12.0, 0.0, 4.0, 70.0], [0.0, 0.0, 4.0, 70.0]);
        assert_eq!(area(0, upright, 0), ([384.0, 730.0, 16.0, 70.0], right));
        assert_eq!(area(0, upright, 2), ([0.0, 200.0, 16.0, 70.0], left));
        let (above, below) = ([0.0, 12.0, 70.0, 4.0], [0.0, 0.0, 70.0, 4.0]);
        assert_eq!(area(0, lying, 1), ([200.0, 384.0, 70.0, 16.0], above));
        assert_eq!(area(0, lying, 3), ([730.0, 0.0, 70.0, 16.0], below));
        // One after the other, none over another.
        assert!(BUTTONS.is_sorted_by(|a, b| a.3 < b.2));
    }

    #[test]
    fn a_pressed_button_goes_into_the_body() {
        let turn = |rotation| Turn::from_rotation(rotation).unwrap();
        // The side at the body stays where it is.
        assert_eq!(seen(16.0, 70.0, PRESSED, turn(0)).x, BODY);
        assert_eq!(seen(70.0, 16.0, PRESSED, turn(1)).y, BODY);
        for (rotation, width, height) in [(2, 16.0, 70.0), (3, 70.0, 16.0)] {
            let seen = seen(width, height, PRESSED, turn(rotation));
            let end = seen.x.max(seen.y) + seen.width.min(seen.height);
            assert_eq!(end, OUT);
        }
    }

    #[test]
    fn the_mouse_is_in_a_place_up_to_its_end() {
        let place = Rect {
            x: 10.0,
            y: 20.0,
            width: 5.0,
            height: 6.0,
        };
        let on = |x, y| contains(place, Point { x, y });
        assert!(on(10.0, 20.0) && on(14.9, 25.9));
        assert!(!on(9.9, 21.0) && !on(11.0, 19.9) && !on(15.0, 21.0) && !on(11.0, 26.0));
        let wide = inset(place, -2.0);
        assert_eq!(
            (wide.x, wide.y, wide.width, wide.height),
            (8.0, 18.0, 9.0, 10.0)
        );
    }
}
