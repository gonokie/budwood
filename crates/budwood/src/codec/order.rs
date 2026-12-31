//! The order pictures are shown in, which is not the one they are decoded in:
//! one that is to be shown between two others may be decoded after both.

use std::collections::VecDeque;

use super::wire::{END_OF_STREAM, Ordinal};

/// A frame that is being decoded.
#[derive(Debug)]
pub(super) struct Frame {
    pub(super) tag: u64,
    pub(super) flags: u32,
    pub(super) ordinal: Ordinal,
    /// Whether all before it are shown before it.
    pub(super) fresh: bool,
    /// How many pictures may wait from here on.
    pub(super) depth: usize,
    /// What is as it says from here on.
    pub(super) updates: Vec<u8>,
}

/// A frame that is done, and its picture if it has one.
#[derive(Debug)]
pub(super) struct Shown<P> {
    pub(super) frame: Frame,
    pub(super) picture: Option<P>,
    /// Whether nothing comes after it.
    pub(super) last: bool,
}

/// The frames that are being decoded, in the order they came in, and the
/// pictures that wait for others.
#[derive(Debug)]
pub(super) struct Order<P> {
    coming: VecDeque<(Frame, Option<Option<P>>)>,
    held: Vec<(Frame, P)>,
}

impl<P> Default for Order<P> {
    fn default() -> Self {
        Self {
            coming: VecDeque::new(),
            held: Vec::new(),
        }
    }
}

impl<P> Order<P> {
    pub(super) fn add(&mut self, frame: Frame) {
        self.coming.push_back((frame, None));
    }

    /// Takes the picture of frame `tag`, or that it has none.
    pub(super) fn decoded(&mut self, tag: u64, picture: Option<P>) {
        let mut coming = self.coming.iter_mut();
        if let Some((_, result)) = coming.find(|(frame, _)| frame.tag == tag) {
            *result = Some(picture);
        }
    }

    /// The next frame that is done.
    pub(super) fn next(&mut self) -> Option<Shown<P>> {
        loop {
            let (frame, result) = self.coming.front()?;
            result.as_ref()?;
            let ends = frame.flags & END_OF_STREAM != 0;
            if !self.held.is_empty() && (frame.fresh || ends) {
                // One that ends the stream is itself the last.
                return self.first();
            }
            let depth = frame.depth;
            let (frame, result) = self.coming.pop_front()?;
            let Some(picture) = result.flatten() else {
                return Some(Shown {
                    frame,
                    picture: None,
                    last: ends,
                });
            };
            if ends {
                return Some(Shown {
                    frame,
                    picture: Some(picture),
                    last: true,
                });
            }
            self.held.push((frame, picture));
            if self.held.len() > depth {
                return self.first();
            }
        }
    }

    /// The first of those that wait.
    pub(super) fn first(&mut self) -> Option<Shown<P>> {
        let times = self.held.iter().enumerate();
        let first = times.min_by_key(|(_, (frame, _))| (frame.ordinal.time, frame.tag));
        let at = first?.0;
        let (frame, picture) = self.held.remove(at);
        Some(Shown {
            frame,
            picture: Some(picture),
            last: false,
        })
    }

    /// Forgets all.
    pub(super) fn clear(&mut self) {
        self.coming.clear();
        self.held.clear();
    }

    /// Whether any is still being decoded.
    pub(super) fn is_waiting(&self) -> bool {
        self.coming.iter().any(|(_, result)| result.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(tag: u64, time: i64, fresh: bool, flags: u32) -> Frame {
        Frame {
            tag,
            flags,
            ordinal: Ordinal {
                time,
                ..Ordinal::default()
            },
            fresh,
            depth: 1,
            updates: Vec::new(),
        }
    }

    fn shown(order: &mut Order<char>) -> Vec<(i64, Option<char>, bool)> {
        std::iter::from_fn(|| order.next())
            .map(|shown| (shown.frame.ordinal.time, shown.picture, shown.last))
            .collect()
    }

    #[test]
    fn pictures_wait_for_those_shown_before() {
        let mut order = Order::default();
        for (tag, time) in [(1, 0), (2, 20), (3, 10), (4, 40)] {
            order.add(frame(tag, time, tag == 1, 0));
        }
        order.decoded(2, Some('c'));
        assert_eq!(shown(&mut order), [], "the first is not there");
        order.decoded(1, Some('a'));
        assert_eq!(shown(&mut order), [(0, Some('a'), false)]);
        order.decoded(3, Some('b'));
        assert_eq!(shown(&mut order), [(10, Some('b'), false)]);
        assert!(order.is_waiting());
        // One that could not be decoded waits for none.
        order.decoded(4, None);
        assert_eq!(shown(&mut order), [(40, None, false)]);
        assert!(!order.is_waiting());
        assert_eq!(order.first().unwrap().picture, Some('c'));
        assert!(order.first().is_none());
    }

    #[test]
    fn those_that_wait_are_shown_before_a_new_start_and_the_end() {
        let mut order = Order::default();
        // The second starts anew, at an earlier time.
        order.add(frame(1, 100, true, 0));
        order.add(frame(2, 0, true, 0));
        order.decoded(1, Some('a'));
        order.decoded(2, Some('b'));
        assert_eq!(shown(&mut order), [(100, Some('a'), false)]);
        order.add(frame(3, 0, false, END_OF_STREAM));
        order.decoded(3, None);
        let end = [(0, Some('b'), false), (0, None, true)];
        assert_eq!(shown(&mut order), end);
        order.add(frame(4, 0, false, END_OF_STREAM));
        order.decoded(4, Some('c'));
        assert_eq!(shown(&mut order), [(0, Some('c'), true)]);
        order.add(frame(5, 0, false, 0));
        order.clear();
        order.decoded(5, Some('d'));
        assert_eq!(shown(&mut order), []);
    }
}
