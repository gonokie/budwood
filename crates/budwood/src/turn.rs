//! How far Android has turned its display.
//!
//! A phone on its side has its screen turned, and Android lays out what it
//! shows for that. The window shows it upright, and takes its shape. Touches
//! go to Android as a touchscreen gives them, which does not know how it is
//! held, so they and the windows Android's input service is told of are in
//! the coordinates of the screen as it is upright: the panel's.

use crate::scene::Map;

/// How far the display is turned, counted in quarters to the left.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Turn(u8);

impl Turn {
    /// The one Android means by `rotation` (`Rotation.ROTATION_*`).
    pub(crate) fn from_rotation(rotation: i32) -> Option<Self> {
        let turn = u8::try_from(rotation).ok()?;
        (turn < 4).then_some(Self(turn))
    }

    /// The number Android gives it.
    pub(crate) fn rotation(self) -> i32 {
        self.0.into()
    }

    pub(crate) fn is_sideways(self) -> bool {
        self.0 % 2 == 1
    }

    /// The one to turn to from this: on its side, to the left or the right,
    /// or upright if it is on its side. Upside down looks no different.
    pub(crate) fn next(self, left: bool) -> Self {
        match (self.is_sideways(), left) {
            (true, _) => Self(0),
            (false, true) => Self(1),
            (false, false) => Self(3),
        }
    }

    /// The display's width and height, for a panel's.
    pub(crate) fn size<T>(self, (width, height): (T, T)) -> (T, T) {
        if self.is_sideways() {
            (height, width)
        } else {
            (width, height)
        }
    }

    /// From the display's coordinates to those of a panel of `width` by
    /// `height`.
    pub(crate) fn to_panel(self, (width, height): (f32, f32)) -> Map {
        let (a, b, c, d, tx, ty) = match self.0 {
            0 => (1.0, 0.0, 0.0, 1.0, 0.0, 0.0),
            1 => (0.0, -1.0, 1.0, 0.0, width, 0.0),
            2 => (-1.0, 0.0, 0.0, -1.0, width, height),
            _ => (0.0, 1.0, -1.0, 0.0, 0.0, height),
        };
        Map { a, b, c, d, tx, ty }
    }

    /// The pixel of a panel of `width` by `height` that shows the display's
    /// pixel at `x`, `y`.
    pub(crate) fn pixel(self, (x, y): (i32, i32), (width, height): (u16, u16)) -> (i32, i32) {
        let (right, bottom) = (i32::from(width) - 1, i32::from(height) - 1);
        match self.0 {
            0 => (x, y),
            1 => (right - y, x),
            2 => (right - x, bottom - y),
            _ => (y, bottom - x),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scene::Rect;

    #[test]
    fn a_display_is_turned_by_quarters() {
        for rotation in 0..4 {
            assert_eq!(Turn::from_rotation(rotation).unwrap().rotation(), rotation);
        }
        for none in [-1, 4, 256] {
            assert_eq!(Turn::from_rotation(none), None);
        }
        let sizes = [0, 1, 2, 3].map(|turn| Turn(turn).size((3, 5)));
        assert_eq!(sizes, [(3, 5), (5, 3), (3, 5), (5, 3)]);
    }

    #[test]
    fn it_turns_onto_a_side_and_back_upright() {
        for upright in [Turn(0), Turn(2)] {
            assert_eq!(upright.next(true), Turn(1));
            assert_eq!(upright.next(false), Turn(3));
        }
        for left in [true, false] {
            assert_eq!(Turn(1).next(left), Turn(0));
            assert_eq!(Turn(3).next(left), Turn(0));
        }
    }

    /// Where the display's top left corner is on the panel, by how a phone
    /// is held: with its top to the left, it is the panel's top right.
    #[test]
    fn pixels_and_maps_agree_on_the_panel() {
        let panel = (30, 50);
        let corners = [(0, 0), (29, 0), (29, 49), (0, 49)];
        for (turn, corner) in corners.into_iter().enumerate() {
            let turn = Turn(u8::try_from(turn).unwrap());
            assert_eq!(turn.pixel((0, 0), panel), corner);
            let map = turn.to_panel((30.0, 50.0));
            for (x, y) in [(0u8, 0u8), (29, 0), (7, 11)] {
                let pixel = turn.pixel((x.into(), y.into()), panel);
                let (x, y) = (f32::from(x), f32::from(y));
                let on_panel = map.bounds(Rect::new(x, y, x + 1.0, y + 1.0));
                #[expect(clippy::cast_precision_loss, reason = "small numbers")]
                let (x, y) = (pixel.0 as f32, pixel.1 as f32);
                assert_eq!(on_panel, Rect::new(x, y, x + 1.0, y + 1.0));
            }
        }
    }
}
