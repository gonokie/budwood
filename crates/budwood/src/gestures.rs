//! The trackpad's gestures, as fingers on Android's touchscreen.
//!
//! macOS says how far two fingers scroll and how much they pinch, not where
//! they are. A scroll is one finger that touches where the pointer is and
//! drags, which works in every app, and moves pages and shades too. Lifting
//! it lets Android glide on by itself, so macOS's own momentum is left out. A
//! pinch is two fingers around the pointer.
//!
//! No gesture presses what is under it: a finger touches only once it has
//! farther to go than a press may, and one that is not to count is taken
//! back, as Android does when a palm touches.

use std::time::Duration;

/// A place on the display, or a way across it, in pixels. A finger may go
/// past the edges once it touches.
pub(crate) type Point = (f64, f64);

/// The fingers that touch.
pub(crate) type Fingers = [Option<Point>; 2];

/// Where a gesture is (`NSEventPhase`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// It has none: a mouse's wheel turns.
    None,
    /// Fingers rest on the trackpad, and may begin one.
    Rests,
    /// It begins, or goes on.
    Moves,
    /// The fingers lift.
    Ends,
    /// It was none, or became another.
    Cancelled,
}

impl Phase {
    /// The one of `NSEventPhase`'s bits.
    pub(crate) fn of(bits: u64) -> Self {
        match bits {
            0 => Self::None,
            0x20 => Self::Rests,
            8 => Self::Ends,
            0x10 => Self::Cancelled,
            _ => Self::Moves,
        }
    }
}

/// What the touchscreen is to do.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Act {
    /// These touch, and no other.
    Touch(Fingers),
    /// What touches never did.
    TakeBack,
    /// A finger touches here and never did, which stops what glides.
    Stop(Point),
}

/// How far a finger goes before it touches: farther than a press may move,
/// which is 8 of the 420ths of an inch Android counts in, 21 pixels.
const FARTHER_THAN_A_PRESS: f64 = 24.0;
/// How long the wheel stands still before its finger lifts. Android takes a
/// finger that is still for 40 ms to have no speed.
const WHEEL_RESTS: Duration = Duration::from_millis(120);
/// How long Android may glide after a finger lifts.
const GLIDES: Duration = Duration::from_secs(4);
/// How far from the pointer a pinch's fingers start when they spread, and at
/// most when they close. Android takes fingers less than 446 pixels apart for
/// no pinch.
const NEAR: f64 = 250.0;
const FAR: f64 = 800.0;
/// How far from the display's edges they start: a finger on the status bar
/// would pull the shade, and one on the navigation bar press its buttons.
const CLEAR: f64 = 160.0;

/// The gesture that is made, if any.
#[derive(Debug, Default)]
enum Made {
    #[default]
    None,
    Scroll {
        start: Point,
        way: Point,
        touches: bool,
        /// When its finger lifts by itself, if the wheel makes it.
        until: Option<Duration>,
    },
    Pinch {
        middle: Point,
        /// How far from it the fingers are, once they touch.
        apart: Option<f64>,
    },
}

/// The gestures on the trackpad.
#[derive(Debug, Default)]
pub(crate) struct Gestures {
    made: Made,
    /// When a scroll lifted its finger last.
    lifted: Option<Duration>,
}

impl Gestures {
    /// Whether one touches.
    pub(crate) fn touches(&self) -> bool {
        match self.made {
            Made::None => false,
            Made::Scroll { touches, .. } => touches,
            Made::Pinch { apart, .. } => apart.is_some(),
        }
    }

    /// Two fingers scroll by `by`, or the wheel does, with the pointer at `at`
    /// and at the time `now`.
    pub(crate) fn scroll(
        &mut self,
        phase: Phase,
        at: Point,
        by: Point,
        now: Duration,
    ) -> Option<Act> {
        match phase {
            Phase::Rests => {
                let glides = self.lifted.take().is_some_and(|then| now - then < GLIDES);
                // A touch stops it, and this one does nothing else.
                return (glides && !self.touches()).then_some(Act::Stop(at));
            }
            Phase::Ends => return self.end(now),
            Phase::Cancelled => return self.take_back(),
            Phase::None | Phase::Moves => {}
        }
        if matches!(self.made, Made::Pinch { .. }) {
            return None;
        }
        if matches!(self.made, Made::None) {
            self.made = Made::Scroll {
                start: at,
                way: (0.0, 0.0),
                touches: false,
                until: None,
            };
        }
        let Made::Scroll {
            start,
            way,
            touches,
            until,
        } = &mut self.made
        else {
            return None;
        };
        *until = (phase == Phase::None).then(|| now + WHEEL_RESTS);
        *way = (way.0 + by.0, way.1 + by.1);
        if !*touches && way.0.hypot(way.1) < FARTHER_THAN_A_PRESS {
            return None;
        }
        *touches = true;
        Some(Act::Touch([Some((start.0 + way.0, start.1 + way.1)), None]))
    }

    /// Where the finger that is about to touch does so first, if a scroll has
    /// one: where the pointer was when it began.
    pub(crate) fn start(&self) -> Option<Point> {
        match self.made {
            Made::Scroll { start, .. } => Some(start),
            _ => None,
        }
    }

    /// Two fingers pinch, so that things are to be larger by `by` of their
    /// size, with the pointer at `at` on a display of `size`.
    pub(crate) fn pinch(&mut self, phase: Phase, at: Point, by: f64, size: Point) -> Option<Act> {
        match phase {
            Phase::Ends => return self.end(Duration::ZERO),
            Phase::Cancelled => return self.take_back(),
            Phase::None | Phase::Rests => return None,
            Phase::Moves => {}
        }
        if let Made::Scroll { .. } = self.made {
            let act = self.take_back();
            self.made = Made::Pinch {
                middle: at,
                apart: None,
            };
            return act;
        }
        if by == 0.0 {
            return None;
        }
        // Along the display's longer side, where there is room.
        let across = size.0 > size.1;
        let (long, short) = (size.0.max(size.1), size.0.min(size.1));
        let (middle, apart) = match self.made {
            Made::Pinch {
                middle,
                apart: Some(apart),
            } => (middle, apart * (1.0 + by).max(0.1)),
            _ => {
                let apart = if by > 0.0 {
                    NEAR
                } else {
                    FAR.min(long / 2.0 - CLEAR)
                };
                let along = |at: f64| at.clamp(CLEAR + apart, long - CLEAR - apart);
                let beside = |at: f64| at.clamp(CLEAR, short - CLEAR);
                let middle = if across {
                    (along(at.0), beside(at.1))
                } else {
                    (beside(at.0), along(at.1))
                };
                (middle, apart)
            }
        };
        self.made = Made::Pinch {
            middle,
            apart: Some(apart),
        };
        let finger = |way: f64| {
            Some(if across {
                (middle.0 + way, middle.1)
            } else {
                (middle.0, middle.1 + way)
            })
        };
        Some(Act::Touch([finger(-apart), finger(apart)]))
    }

    /// When the wheel's finger is to lift, for which [`Self::rest`] is called.
    pub(crate) fn until(&self) -> Option<Duration> {
        match self.made {
            Made::Scroll { until, .. } => until,
            _ => None,
        }
    }

    /// The wheel's finger lifts, if it is time.
    pub(crate) fn rest(&mut self, now: Duration) -> Option<Act> {
        self.until().filter(|&until| now >= until)?;
        self.end(now)
    }

    /// The fingers lift, if they touch.
    pub(crate) fn end(&mut self, now: Duration) -> Option<Act> {
        let touched = self.touches();
        if touched && matches!(self.made, Made::Scroll { .. }) {
            self.lifted = Some(now);
        }
        self.made = Made::None;
        touched.then_some(Act::Touch([None; 2]))
    }

    fn take_back(&mut self) -> Option<Act> {
        let touched = self.touches();
        self.made = Made::None;
        touched.then_some(Act::TakeBack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: Point = (500.0, 1000.0);
    const TALL: Point = (1080.0, 2400.0);

    fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn one(x: f64, y: f64) -> Option<Act> {
        Some(Act::Touch([Some((x, y)), None]))
    }

    const LIFT: Option<Act> = Some(Act::Touch([None; 2]));

    #[test]
    fn phases_are_app_kits() {
        let phases = [0, 1, 2, 4, 8, 0x10, 0x20].map(Phase::of);
        let moves = Phase::Moves;
        let (none, ends, rests) = (Phase::None, Phase::Ends, Phase::Rests);
        let all = [none, moves, moves, moves, ends, Phase::Cancelled, rests];
        assert_eq!(phases, all);
    }

    #[test]
    fn a_scroll_touches_only_once_it_is_no_press() {
        let mut pad = Gestures::default();
        let mut scroll = |phase, by| pad.scroll(phase, AT, by, ms(0));
        assert_eq!(scroll(Phase::Moves, (0.0, -20.0)), None);
        assert_eq!(scroll(Phase::Ends, (0.0, 0.0)), None, "it never touched");
        assert_eq!(scroll(Phase::Moves, (0.0, -20.0)), None);
        assert_eq!(scroll(Phase::Moves, (0.0, -10.0)), one(500.0, 970.0));
        // Then it follows, also back, and past the edge.
        assert_eq!(scroll(Phase::Moves, (0.0, 29.0)), one(500.0, 999.0));
        assert_eq!(scroll(Phase::Moves, (-900.0, 0.0)), one(-400.0, 999.0));
        assert_eq!(scroll(Phase::Ends, (0.0, 0.0)), LIFT);
        assert_eq!(scroll(Phase::Ends, (0.0, 0.0)), None);
        assert_eq!(scroll(Phase::Moves, (30.0, 0.0)), one(530.0, 1000.0));
        assert_eq!(scroll(Phase::Cancelled, (0.0, 0.0)), Some(Act::TakeBack));
        assert_eq!(scroll(Phase::Cancelled, (0.0, 0.0)), None);
    }

    #[test]
    fn resting_fingers_stop_what_glides() {
        let mut pad = Gestures::default();
        let mut scroll = |phase, now| pad.scroll(phase, AT, (0.0, 50.0), ms(now));
        assert_eq!(scroll(Phase::Rests, 0), None, "nothing glides");
        scroll(Phase::Moves, 0);
        scroll(Phase::Ends, 10);
        assert_eq!(scroll(Phase::Rests, 500), Some(Act::Stop(AT)));
        assert_eq!(scroll(Phase::Rests, 600), None, "it stopped");
        scroll(Phase::Moves, 700);
        scroll(Phase::Ends, 1000);
        assert_eq!(scroll(Phase::Rests, 5000), None, "it stopped by itself");
    }

    #[test]
    fn the_wheels_finger_lifts_once_the_wheel_rests() {
        let mut pad = Gestures::default();
        assert_eq!((pad.until(), pad.rest(ms(0))), (None, None));
        let turn = pad.scroll(Phase::None, AT, (0.0, 40.0), ms(0));
        assert_eq!(turn, one(500.0, 1040.0));
        assert_eq!((pad.until(), pad.rest(ms(119))), (Some(ms(120)), None));
        pad.scroll(Phase::None, AT, (0.0, 40.0), ms(100));
        assert_eq!((pad.rest(ms(219)), pad.rest(ms(220))), (None, LIFT));
        assert_eq!(pad.until(), None);
        // The trackpad's stays while the fingers do.
        pad.scroll(Phase::Moves, AT, (0.0, 40.0), ms(300));
        assert_eq!((pad.start(), pad.until()), (Some(AT), None));
        assert_eq!(pad.end(ms(400)), LIFT);
        assert_eq!((pad.start(), pad.touches()), (None, false));
    }

    #[test]
    fn a_pinch_is_two_fingers_around_the_pointer() {
        let mut pad = Gestures::default();
        let two = |a, b| Some(Act::Touch([Some(a), Some(b)]));
        let moves = Phase::Moves;
        assert_eq!(pad.pinch(moves, AT, 0.0, TALL), None);
        let spread = pad.pinch(moves, AT, 0.1, TALL);
        assert_eq!(spread, two((500.0, 750.0), (500.0, 1250.0)));
        let spread = pad.pinch(moves, (0.0, 0.0), 1.0, TALL);
        assert_eq!(spread, two((500.0, 500.0), (500.0, 1500.0)));
        assert_eq!(pad.scroll(moves, AT, (99.0, 0.0), ms(0)), None);
        assert!(pad.touches());
        assert_eq!(pad.pinch(Phase::Ends, AT, 0.0, TALL), LIFT);
        assert_eq!(pad.lifted, None, "nothing glides");
        // One that closes starts wide, inside the display.
        let close = pad.pinch(moves, AT, -0.1, TALL);
        assert_eq!(close, two((500.0, 200.0), (500.0, 1800.0)));
        let close = pad.pinch(moves, AT, -0.5, TALL);
        assert_eq!(close, two((500.0, 600.0), (500.0, 1400.0)));
        assert_eq!(
            pad.pinch(Phase::Cancelled, AT, 0.0, TALL),
            Some(Act::TakeBack)
        );
        for (by, apart) in [(0.1, 250.0), (-0.1, 800.0)] {
            // At the very top, below the status bar.
            let top = pad.pinch(moves, (500.0, 5.0), by, TALL);
            let low = CLEAR + 2.0 * apart;
            assert_eq!(top, two((500.0, CLEAR), (500.0, low)));
            pad.end(ms(0));
        }
        // Along the longer side, and clear of the edges.
        let wide = (2400.0, 1080.0);
        let spread = pad.pinch(moves, (3.0, 9.0), 0.1, wide);
        assert_eq!(spread, two((160.0, 160.0), (660.0, 160.0)));
        pad.end(ms(0));
        // A scroll that turns out to be a pinch did not happen.
        pad.scroll(moves, AT, (99.0, 0.0), ms(0));
        assert_eq!(pad.pinch(moves, AT, 0.1, TALL), Some(Act::TakeBack));
        assert!(matches!(
            pad.pinch(moves, AT, 0.1, TALL),
            Some(Act::Touch(_))
        ));
        for none in [Phase::None, Phase::Rests] {
            assert_eq!(pad.pinch(none, AT, 0.1, TALL), None);
        }
    }
}
