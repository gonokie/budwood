//! The phone around an app's window: a body with a title bar over it, and the
//! sizes it comes in.
//!
//! The app is laid out for one phone, whatever the size: that only scales what
//! is seen. Unlike the phone's own window (`frame.rs`), it has no buttons at
//! its side, as it is one app and not a whole phone.

use super::frame::{BODY, ROUND, bar_ground, bar_height, body_in, inset, layer_in, screen};
use super::{Id, Rect, at_once, class, objc_msgSend, sel_registerName, string};

/// The app's display as it is upright, in Android's own points: about that of
/// most phones, which every app has a layout for.
pub(super) const SIDES: (f64, f64) = (412.0, 915.0);
/// The fewest pixels to such a point: Android's pictures and thin lines look
/// poor with less.
const FEWEST: f64 = 1.5;
/// How far the phone is below the title bar, in the Mac's points.
const GAP: f64 = 4.0;
/// The size's name in the user's defaults.
const CHOSEN: &std::ffi::CStr = c"WindowSize";

/// How large the phones are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Size {
    Small,
    Medium,
    Large,
}

impl Size {
    /// How many of the Mac's points one of Android's takes.
    fn scale(self) -> f64 {
        match self {
            Self::Small => 0.6,
            Self::Medium => 0.75,
            Self::Large => 1.0,
        }
    }

    /// The one that `number` is kept for: 0 is for none.
    fn from_number(number: i64) -> Self {
        match number {
            1 => Self::Small,
            3 => Self::Large,
            _ => Self::Medium,
        }
    }

    /// The one the user chose.
    pub(super) fn chosen() -> Self {
        let defaults = send!(class(c"NSUserDefaults"), c"standardUserDefaults"; Id);
        Self::from_number(send!(defaults, c"integerForKey:", string(CHOSEN) => Id; i64))
    }

    /// Has it be the one from now on.
    pub(super) fn choose(self) {
        let number = match self {
            Self::Small => 1,
            Self::Medium => 2,
            Self::Large => 3,
        };
        let defaults = send!(class(c"NSUserDefaults"), c"standardUserDefaults"; Id);
        send!(defaults, c"setInteger:forKey:", number => i64, string(CHOSEN) => Id; ());
    }

    /// How large the phone is drawn on a screen with room for `visible`, under
    /// a title bar `bar` high: less than it is to be if it would not fit there
    /// both upright and on its side.
    fn fit(self, visible: Rect, bar: f64) -> f64 {
        let width = visible.width - 2.0 * BODY;
        let height = visible.height - 2.0 * BODY - GAP - bar;
        if width <= 0.0 || height <= 0.0 {
            return self.scale();
        }
        let (short, long) = SIDES;
        let upright = (width / short).min(height / long);
        let lying = (width / long).min(height / short);
        self.scale().min(upright).min(lying)
    }
}

/// The scale of a phone of the chosen size on a screen with room for
/// `visible`.
pub(super) fn scale(visible: Rect) -> f64 {
    Size::chosen().fit(visible, bar_height())
}

/// The pixels to give each of Android's points, for one drawn at `scale` on a
/// screen with `backing` pixels to a point: those there are.
pub(super) fn dots(scale: f64, backing: f64) -> f64 {
    (scale * backing).max(FEWEST)
}

/// The size of the content of a window with a phone drawn at `scale`, which
/// lies on its side if it is `wide`, under a title bar `bar` high.
fn content(scale: f64, wide: bool, bar: f64) -> (f64, f64) {
    let side = |side: f64| (side * scale).round() + 2.0 * BODY;
    let (short, long) = (side(SIDES.0), side(SIDES.1));
    if wide {
        (long, short + GAP + bar)
    } else {
        (short, long + GAP + bar)
    }
}

/// A window's phone. AppKit has what is in it for as long as the window.
#[derive(Debug, Clone, Copy)]
pub(super) struct Case {
    window: Id,
    /// What is behind the title bar, as the rest of the window is clear.
    bar: Id,
    body: Id,
    glass: Id,
    /// The view of the app's display, which is clear: what is seen is in a
    /// layer.
    pub(super) screen: Id,
}

impl Case {
    /// Fills `window` with a phone that shows `layer`.
    pub(super) fn new(window: Id, layer: Id) -> Self {
        let content = send!(window, c"contentView"; Id);
        send!(content, c"setWantsLayer:", true => bool; ());
        let ground = send!(content, c"layer"; Id);
        let body = body_in(ground);
        // What is seen where the app has not drawn.
        let glass = layer_in(ground, 0.0, ROUND);
        send!(glass, c"setMasksToBounds:", true => bool; ());
        send!(glass, c"addSublayer:", layer => Id; ());
        // `kCALayerWidthSizable` and `kCALayerHeightSizable`.
        send!(layer, c"setAutoresizingMask:", 2 | 16 => u32; ());
        let bounds = send!(glass, c"bounds"; Rect);
        send!(layer, c"setFrame:", bounds => Rect; ());
        let clear = send!(class(c"NSColor"), c"clearColor"; Id);
        send!(window, c"setBackgroundColor:", clear => Id; ());
        send!(window, c"setOpaque:", false => bool; ());
        let (bar, screen) = (bar_ground(content), screen(content));
        for part in [body, glass, bar, screen] {
            // What it is in has it now, and goes with the window.
            send!(part, c"release"; ());
        }
        Self {
            window,
            bar,
            body,
            glass,
            screen,
        }
    }

    /// Whether its window has the size for a phone drawn at `scale`, `wide` or
    /// not.
    pub(super) fn is_shaped(&self, scale: f64, wide: bool) -> bool {
        let (width, height) = content(scale, wide, bar_height());
        let all = Rect {
            width,
            height,
            ..Rect::default()
        };
        let all = send!(self.window, c"frameRectForContentRect:", all => Rect; Rect);
        super::is_as_large(all, send!(self.window, c"frame"; Rect))
    }

    /// Gives its window the size for a phone drawn at `scale`, `wide` or not,
    /// and puts everything in its place. The window's middle stays, if that
    /// fits `visible`.
    pub(super) fn shape(&self, scale: f64, wide: bool, visible: Rect) {
        let bar = bar_height();
        let (width, height) = content(scale, wide, bar);
        let all = Rect {
            width,
            height,
            ..Rect::default()
        };
        let new = send!(self.window, c"frameRectForContentRect:", all => Rect; Rect);
        let new = super::around(new, send!(self.window, c"frame"; Rect), visible);
        let body = Rect {
            height: height - bar - GAP,
            ..all
        };
        let bar = Rect {
            y: height - bar,
            height: bar,
            ..all
        };
        let screen = inset(body, BODY);
        let round = ROUND * scale;
        at_once(|| {
            send!(self.window, c"setFrame:display:", new => Rect, true => bool; ());
            send!(self.bar, c"setFrame:", bar => Rect; ());
            send!(self.body, c"setFrame:", body => Rect; ());
            send!(self.body, c"setCornerRadius:", round + BODY => f64; ());
            send!(self.glass, c"setFrame:", screen => Rect; ());
            send!(self.glass, c"setCornerRadius:", round => f64; ());
            send!(self.screen, c"setFrame:", screen => Rect; ());
        });
        send!(self.window, c"invalidateShadow"; ());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(width: f64, height: f64) -> Rect {
        Rect {
            width,
            height,
            ..Rect::default()
        }
    }

    #[test]
    fn a_phone_is_as_large_as_chosen_if_that_fits() {
        let large = room(3000.0, 2000.0);
        for size in [Size::Small, Size::Medium, Size::Large] {
            assert_eq!(size.fit(large, 28.0), size.scale());
            // Before there is a screen.
            assert_eq!(size.fit(Rect::default(), 28.0), size.scale());
        }
        // A laptop's: as large as its height lets it be, and the others are as
        // they are.
        let laptop = room(1440.0, 807.0);
        let scale = Size::Large.fit(laptop, 28.0);
        assert!(scale < 1.0 && scale > Size::Medium.scale());
        let (width, height) = content(scale, false, 28.0);
        assert!((height - laptop.height).abs() < 1.0 && width < laptop.width);
        assert_eq!(Size::Medium.fit(laptop, 28.0), Size::Medium.scale());
        // One that is narrow has room for it on its side.
        let narrow = room(500.0, 2000.0);
        let (width, _) = content(Size::Large.fit(narrow, 28.0), true, 28.0);
        assert!((width - narrow.width).abs() < 1.0);
    }

    #[test]
    fn a_phone_on_its_side_has_its_title_bar_on_top() {
        assert_eq!(content(1.0, false, 28.0), (436.0, 971.0));
        assert_eq!(content(1.0, true, 28.0), (939.0, 468.0));
    }

    #[test]
    fn an_app_has_the_pixels_that_are_seen() {
        assert_eq!(dots(1.0, 2.0), 2.0);
        assert_eq!(dots(0.75, 2.0), 1.5);
        assert_eq!(dots(0.75, 1.0), FEWEST);
    }

    #[test]
    fn a_size_that_was_never_chosen_is_medium() {
        let sizes = [0, 1, 2, 3, 9].map(Size::from_number);
        let medium = Size::Medium;
        assert_eq!(sizes, [medium, Size::Small, medium, Size::Large, medium]);
    }
}
