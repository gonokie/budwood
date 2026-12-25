//! The phone around Android's screen: its body, and at its edge the buttons
//! a phone has there, which press for as long as the mouse holds them.
//!
//! It is outside Android's screen, but for the screen's corners, which are
//! round in it. Without it, the window's content is that screen alone.

use std::ffi::CStr;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};

use super::{
    DEACTIVATED, Id, Point, Rect, STYLE, TURNED, around, at_once, class, event, fit, objc_msgSend,
    sel_registerName, string, turned,
};
use crate::input::{Button, Inputs};
use crate::turn::Turn;

/// How far the body goes around the screen, and the buttons around that, in
/// points.
const BODY: f64 = 12.0;
const OUT: f64 = 4.0;
/// How far a pressed button still stands out.
const PRESSED: f64 = 2.0;
/// The radius of the screen's corners, as a phone's are round. It is as much
/// as leaves what Android has in its status bar whole; the body's go around
/// them.
const ROUND: f64 = 20.0;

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
fn inset(rect: Rect, by: f64) -> Rect {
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
    /// The view of Android's screen, and the layer there that shows it.
    pub(super) screen: Id,
    pub(super) layer: Id,
    body: Id,
    /// What is behind the title bar, as the rest of the window is clear.
    bar: Id,
    /// The view of each button, and the layer that is seen of it.
    buttons: [(Id, Id); 3],
    /// The display's size, as it is upright.
    size: (usize, usize),
}

// SAFETY: views and the window are used on the main thread only; a `CALayer`
// may be changed from any within a transaction.
unsafe impl Send for Stage {}
// SAFETY: as above.
unsafe impl Sync for Stage {}

fn grey(white: f64) -> Id {
    let class = class(c"NSColor");
    let color = send!(class, c"colorWithWhite:alpha:", white => f64, 1.0 => f64; Id);
    send!(color, c"CGColor"; Id)
}

/// A new view in `content`, with a layer.
fn view(content: Id) -> (Id, Id) {
    let view = send!(class(c"NSView"), c"new"; Id);
    send!(view, c"setWantsLayer:", true => bool; ());
    send!(content, c"addSubview:", view => Id; ());
    (view, send!(view, c"layer"; Id))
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

fn bar_height() -> f64 {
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
        let (body, metal) = view(content);
        send!(metal, c"setBackgroundColor:", grey(0.09) => Id; ());
        send!(metal, c"setBorderColor:", grey(0.32) => Id; ());
        send!(metal, c"setBorderWidth:", 1.5 => f64; ());
        send!(metal, c"setCornerRadius:", ROUND + BODY => f64; ());
        let buttons = BUTTONS.map(|(_, says, ..)| {
            let (view, area) = view(content);
            send!(view, c"setToolTip:", string(says) => Id; ());
            let seen = send!(class(c"CALayer"), c"new"; Id);
            send!(seen, c"setCornerRadius:", 1.5 => f64; ());
            send!(seen, c"setBackgroundColor:", grey(0.38) => Id; ());
            send!(area, c"addSublayer:", seen => Id; ());
            (view, seen)
        });
        // As other windows have it, light or dark.
        let bar = send!(class(c"NSVisualEffectView"), c"new"; Id);
        send!(bar, c"setMaterial:", TITLE_BAR => i64; ());
        send!(bar, c"setWantsLayer:", true => bool; ());
        let ground = send!(bar, c"layer"; Id);
        send!(ground, c"setCornerRadius:", 12.0 => f64; ());
        send!(ground, c"setMasksToBounds:", true => bool; ());
        send!(content, c"addSubview:", bar => Id; ());
        let (screen, backing) = view(content);
        // What is behind the picture while the display is off.
        send!(backing, c"setBackgroundColor:", grey(0.0) => Id; ());
        send!(backing, c"setMasksToBounds:", true => bool; ());
        send!(backing, c"addSublayer:", layer => Id; ());
        let stage = Self {
            window,
            screen,
            layer,
            body,
            bar,
            buttons,
            size,
        };
        at_once(|| stage.arrange(Turn::default()));
        stage
    }

    /// Puts everything where it is in the window as large as it is now.
    fn arrange(&self, turn: Turn) {
        let content = send!(self.window, c"contentView"; Id);
        let all = send!(content, c"bounds"; Rect);
        let bar = Rect {
            y: all.height - bar_height(),
            height: bar_height(),
            ..all
        };
        send!(self.bar, c"setFrame:", bar => Rect; ());
        let whole = Rect {
            height: bar.y,
            ..all
        };
        let framed = is_shown();
        let screen = inset(whole, margin(framed));
        send!(self.screen, c"setFrame:", screen => Rect; ());
        let bounds = send!(self.screen, c"bounds"; Rect);
        send!(self.layer, c"setFrame:", bounds => Rect; ());
        let round = if framed { ROUND } else { 0.0 };
        let backing = send!(self.screen, c"layer"; Id);
        send!(backing, c"setCornerRadius:", round => f64; ());
        send!(self.body, c"setFrame:", inset(whole, OUT) => Rect; ());
        for view in [self.body, self.bar] {
            send!(view, c"setHidden:", !framed => bool; ());
        }
        for (i, (view, _)) in self.buttons.into_iter().enumerate() {
            let (.., start, end) = BUTTONS[i];
            let area = area((start, end), (whole.width, whole.height), turn);
            send!(view, c"setFrame:", area => Rect; ());
            send!(view, c"setHidden:", !framed => bool; ());
            self.push(i, false, turn);
        }
        // Around the phone, what is behind the window is seen.
        let color = class(c"NSColor");
        let ground = if framed {
            send!(color, c"clearColor"; Id)
        } else {
            send!(color, c"windowBackgroundColor"; Id)
        };
        send!(self.window, c"setBackgroundColor:", ground => Id; ());
        send!(self.window, c"setOpaque:", !framed => bool; ());
        send!(self.window, c"invalidateShadow"; ());
    }

    /// Gives the window the shape for the display turned by `turn`, with its
    /// middle where it is, and shows `picture` in it, if there is a new one.
    pub(super) fn shape(&self, turn: Turn, picture: Option<Id>) {
        let screen = send!(self.window, c"screen"; Id);
        let main = || send!(class(c"NSScreen"), c"mainScreen"; Id);
        let screen = if screen.is_null() { main() } else { screen };
        let visible = send!(screen, c"visibleFrame"; Rect);
        let scale = send!(screen, c"backingScaleFactor"; f64);
        let content = content(turn.size(self.size), scale, visible);
        let frame = send!(self.window, c"frameRectForContentRect:", content => Rect; Rect);
        let old = send!(self.window, c"frame"; Rect);
        let frame = around(frame, old, visible);
        at_once(|| {
            send!(self.window, c"setFrame:display:", frame => Rect, true => bool; ());
            self.arrange(turn);
            if let Some(picture) = picture {
                send!(self.layer, c"setContents:", picture => Id; ());
            }
        });
        TURNED.store(turn.rotation(), Ordering::Relaxed);
    }

    /// Shows the phone, or no longer, now and the next time. Whether it is
    /// shown now.
    pub(super) fn toggle(&self) -> bool {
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
        let (view, layer) = self.buttons[i];
        let area = send!(view, c"bounds"; Rect);
        let out = if down { PRESSED } else { OUT };
        let seen = seen(area.width, area.height, out, turn);
        send!(layer, c"setFrame:", seen => Rect; ());
    }

    /// Takes `event` if it is the mouse on the phone around the screen:
    /// presses its buttons, of which `held` is the one that is down, and
    /// moves the window by its body.
    pub(super) fn hear(&self, event: Id, inputs: &Inputs, held: &mut Option<usize>) {
        let release = |held: &mut Option<usize>| {
            if let Some(i) = held.take() {
                inputs.button(BUTTONS[i].0, false);
                at_once(|| self.push(i, false, turned()));
            }
        };
        match send!(event, c"type"; u64) {
            event::MOUSE_DOWN if is_shown() && send!(event, c"window"; Id) == self.window => {
                release(held);
                let at = send!(event, c"locationInWindow"; Point);
                let frame = |view: Id| send!(view, c"frame"; Rect);
                let on = |view: Id| contains(frame(view), at);
                *held = self.buttons.iter().position(|&(view, _)| on(view));
                if let Some(i) = *held {
                    inputs.button(BUTTONS[i].0, true);
                    at_once(|| self.push(i, true, turned()));
                } else if on(self.body) && !on(self.screen) {
                    send!(self.window, c"performWindowDragWithEvent:", event => Id; ());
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
