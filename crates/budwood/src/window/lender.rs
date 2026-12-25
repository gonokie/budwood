//! Lends the pictures of a display to the Mac app that shows it.

use std::sync::{Mutex, PoisonError};

use super::{Ask, Frames};
use crate::link::{Link, Message};
use crate::scene::{Frame, Screen};
use crate::turn::Turn;

/// What the app was told last.
#[derive(Debug, Default)]
struct Told {
    frames: Frames,
    /// The pictures it has.
    has: Vec<u32>,
    /// How the display is turned, and whether anything is on it.
    turn: Turn,
    filled: bool,
}

/// A display that another process shows.
#[derive(Debug)]
pub(crate) struct Lender {
    link: Link,
    hertz: u16,
    told: Mutex<Told>,
    /// The pictures it shows no longer. Who says so does not wait for one to
    /// be drawn.
    returned: Mutex<Vec<u32>>,
}

impl Lender {
    pub(crate) fn new(link: Link, hertz: u16) -> Self {
        Self {
            link,
            hertz,
            told: Mutex::new(Told {
                frames: Frames::lent(),
                ..Told::default()
            }),
            returned: Mutex::default(),
        }
    }

    /// The app shows picture `number` no longer.
    pub(crate) fn take_back(&self, number: u32) {
        let mut returned = self.returned.lock().unwrap_or_else(PoisonError::into_inner);
        // One that says so of none does not fill the memory.
        if returned.len() < super::MOST_FRAMES * 4 {
            returned.push(number);
        }
    }
}

impl Screen for Lender {
    fn show(&self, frame: Frame, size: (usize, usize), turn: Turn) {
        let returned = {
            let mut returned = self.returned.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *returned)
        };
        let filled = !frame.is_empty();
        // Every update leaves it consistent.
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        let Told { frames, has, .. } = &mut *told;
        for number in returned {
            frames.take_back(number);
        }
        let mut number = None;
        if let Some(i) = frames.draw(frame, turn.size(size), false) {
            let (picture, surface) = frames.lend(i);
            // Those of another size are gone.
            has.retain(|&number| frames.has(number));
            if !has.contains(&picture) {
                let Some(right) = surface else {
                    return;
                };
                let lent = Message::Lent {
                    number: picture,
                    first: has.is_empty(),
                };
                self.link.lend(right, lent);
                has.push(picture);
            }
            number = Some(picture);
        }
        if number.is_some() || (turn, filled) != (told.turn, told.filled) {
            (told.turn, told.filled) = (turn, filled);
            self.link.say(Message::Shows {
                number,
                turn: turn.rotation(),
                filled,
            });
        }
    }

    fn when_turned(&self, _: Ask) {}

    fn light(&self, _: bool) {}

    fn hertz(&self) -> u16 {
        self.hertz
    }
}
