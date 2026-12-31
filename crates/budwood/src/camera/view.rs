//! What a phone's camera sees of the Mac's picture.
//!
//! The Mac's camera stands upright and sees a wide picture. A phone's is mounted
//! on its side, so that its wide picture is a tall one of a phone held upright,
//! and turns with the phone. So it is given the middle of the Mac's, as tall or
//! as wide as the phone is held, turned as it would see that.

use std::borrow::Cow;

/// How many parts of 1 a pixel's place is told in.
const PARTS: u32 = 256;

/// A picture of the Mac's: how bright each pixel is, and how blue and how red
/// each two by two are, next to each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Frame {
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) bright: Vec<u8>,
    pub(crate) colors: Vec<u8>,
    /// Whether these are colours as video has them, BT.709 and not of the whole
    /// range of a byte, and not as JPEG has them.
    pub(crate) is_video: bool,
}

/// What one colour is of another, in parts of 65536: what blue and red add to how
/// bright it is, how much brighter it is, and what is dark; and of blue and of
/// red, how much is of either.
struct Change {
    bright: (i32, i32, i32),
    dark: (i32, i32),
    blue: (i32, i32),
    red: (i32, i32),
}

/// From BT.601 of the whole range to BT.709 of the part that video has, and back.
const TO_VIDEO: Change = Change {
    bright: (56_284, -6_652, -11_971),
    dark: (0, 16),
    blue: (58_642, 6_598),
    red: (4_321, 59_027),
};
const FROM_VIDEO: Change = Change {
    bright: (76_309, 7_578, 14_628),
    dark: (16, 0),
    blue: (73_849, -8_255),
    red: (-5_405, 73_367),
};

impl Frame {
    /// One of a single grey.
    pub(super) fn grey(level: u8) -> Self {
        let (width, height) = (16, 16);
        Self {
            width,
            height,
            bright: vec![level; width * height],
            colors: vec![128; width * height / 2],
            is_video: false,
        }
    }

    /// One of `size` that a camera has filmed, as video has it: how bright it is,
    /// and then its colours.
    pub(crate) fn filmed((width, height): (usize, usize), mut all: Vec<u8>) -> Self {
        let colors = all.split_off(width * height);
        Self {
            width,
            height,
            bright: all,
            colors,
            is_video: true,
        }
    }

    /// It with its colours as video has them, or as JPEG has.
    pub(super) fn colored(&self, as_video: bool) -> Cow<'_, Self> {
        if self.is_video == as_video {
            return Cow::Borrowed(self);
        }
        let change = if as_video { TO_VIDEO } else { FROM_VIDEO };
        Cow::Owned(self.changed(&change))
    }

    fn changed(&self, change: &Change) -> Self {
        const HALF: i32 = 1 << 15;
        /// No colour.
        const NONE: i32 = 128;
        let level = |n: i32| (n >> 16).clamp(0, 255).to_le_bytes()[0];
        let of = |(more, by): (i32, i32), blue: i32, red: i32| {
            level(more * blue + by * red + (NONE << 16) + HALF)
        };
        let (more, of_blue, of_red) = change.bright;
        let dark = (change.dark.1 << 16) - change.dark.0 * more + HALF;
        let mut colors = Vec::with_capacity(self.colors.len());
        // What each pair of colours adds to how bright its pixels are.
        let mut adds = Vec::with_capacity(self.colors.len() / 2);
        for &[blue, red] in self.colors.as_chunks::<2>().0 {
            let (blue, red) = (i32::from(blue) - NONE, i32::from(red) - NONE);
            adds.push(of_blue * blue + of_red * red + dark);
            colors.extend([of(change.blue, blue, red), of(change.red, blue, red)]);
        }
        let mut bright = vec![0; self.bright.len()];
        let rows = self.bright.chunks_exact(self.width);
        for (y, (to, row)) in bright.chunks_exact_mut(self.width).zip(rows).enumerate() {
            let adds = &adds[y / 2 * (self.width / 2)..][..self.width / 2];
            let pairs = to.as_chunks_mut::<2>().0.iter_mut();
            for ((to, pair), add) in pairs.zip(row.as_chunks::<2>().0).zip(adds) {
                to[0] = level(more * i32::from(pair[0]) + add);
                to[1] = level(more * i32::from(pair[1]) + add);
            }
        }
        Self {
            width: self.width,
            height: self.height,
            bright,
            colors,
            is_video: !self.is_video,
        }
    }

    /// Its pixels, red lowest, if its colours are as JPEG has them.
    pub(super) fn pixels(&self) -> Vec<u32> {
        // In parts of 65536.
        const HALF: i32 = 1 << 15;
        let mut pixels = Vec::with_capacity(self.width * self.height);
        for (y, row) in self.bright.chunks_exact(self.width).enumerate() {
            let colors = &self.colors[y / 2 * self.width..][..self.width];
            for (x, &bright) in row.iter().enumerate() {
                let blue = i32::from(colors[x & !1]) - 128;
                let red = i32::from(colors[x | 1]) - 128;
                let bright = (i32::from(bright) << 16) + HALF;
                let [r, g, b] = [
                    bright + 91_881 * red,
                    bright - 22_554 * blue - 46_802 * red,
                    bright + 116_130 * blue,
                ]
                .map(|part| (part >> 16).clamp(0, 255).cast_unsigned());
                pixels.push(0xff << 24 | b << 16 | g << 8 | r);
            }
        }
        pixels
    }

    /// The one of these pixels, red lowest, with an even width and height.
    pub(super) fn of(pixels: &[u32], (width, height): (usize, usize)) -> Option<Self> {
        if width < 2 || height < 2 || pixels.len() < width * height {
            return None;
        }
        let stride = width;
        let (width, height) = (width & !1, height & !1);
        let part = |pixel: u32, shift: u32| f32::from((pixel >> shift & 0xff) as u8);
        let mut bright = Vec::with_capacity(width * height);
        let mut colors = Vec::with_capacity(width * height / 2);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a level within a byte"
        )]
        let level = |n: f32| n.round().clamp(0.0, 255.0) as u8;
        for y in 0..height {
            for x in 0..width {
                let pixel = pixels[y * stride + x];
                let (r, g, b) = (part(pixel, 0), part(pixel, 8), part(pixel, 16));
                bright.push(level(0.299 * r + 0.587 * g + 0.114 * b));
                if y % 2 == 0 && x % 2 == 0 {
                    colors.push(level(128.0 - 0.168_736 * r - 0.331_264 * g + 0.5 * b));
                    colors.push(level(128.0 + 0.5 * r - 0.418_688 * g - 0.081_312 * b));
                }
            }
        }
        Some(Self {
            width,
            height,
            bright,
            colors,
            is_video: false,
        })
    }
}

/// How the picture a camera gives has to be turned to be upright, in quarters to
/// the right: where it is mounted by `mounted` quarters, faces the user or not,
/// and the phone is turned by `turned` quarters to the left.
pub(super) fn quarters(mounted: u8, faces_user: bool, turned: u8) -> u8 {
    if faces_user {
        (mounted + turned) % 4
    } else {
        (mounted + 4 - turned % 4) % 4
    }
}

/// Where a line of samples is taken from: for each, the one it is at or after,
/// the next, and how much of that, in [`PARTS`].
type Line = Vec<(usize, usize, u32)>;

/// `count` places spread over the middle `part` of `of` samples, from the last to
/// the first if `back`.
fn line(count: usize, part: f64, of: usize, back: bool) -> Line {
    let (count_f, of_f) = (to_f64(count), to_f64(of));
    let first = of_f * (1.0 - part) / 2.0;
    let last = to_f64(of - 1);
    let mut places: Line = (0..count)
        .map(|i| {
            let at = first + (to_f64(i) + 0.5) * of_f * part / count_f - 0.5;
            let at = at.clamp(0.0, last);
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "within the line"
            )]
            let whole = at as usize;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "less than PARTS"
            )]
            let rest = (at.fract() * f64::from(PARTS)) as u32;
            (whole, (whole + 1).min(of - 1), rest)
        })
        .collect();
    if back {
        places.reverse();
    }
    places
}

#[expect(clippy::cast_precision_loss, reason = "a picture's side is small")]
fn to_f64(n: usize) -> f64 {
    n as f64
}

/// How one picture is seen in another.
#[derive(Debug)]
pub(super) struct View {
    quarters: u8,
    /// How much of the width and the height is seen.
    part: (f64, f64),
}

impl View {
    /// A picture of `size` that has to be turned by `quarters` to be upright, of
    /// `frame`.
    pub(super) fn new(frame: &Frame, size: (usize, usize), quarters: u8) -> Self {
        let (width, height) = (to_f64(size.0), to_f64(size.1));
        let seen = if quarters % 2 == 1 {
            height / width
        } else {
            width / height
        };
        let has = to_f64(frame.width) / to_f64(frame.height);
        Self {
            quarters,
            part: ((seen / has).min(1.0), (has / seen).min(1.0)),
        }
    }

    /// What is seen, as a picture of an even `size`.
    pub(super) fn take(&self, frame: &Frame, size: (usize, usize)) -> Frame {
        let of = (frame.width, frame.height);
        let bright = self.samples(frame.bright.as_chunks::<1>().0, of, size);
        let half = |(width, height)| (width / 2, height / 2);
        let colors = self.samples(frame.colors.as_chunks::<2>().0, half(of), half(size));
        Frame {
            width: size.0,
            height: size.1,
            bright: bright.into_flattened(),
            colors: colors.into_flattened(),
            is_video: frame.is_video,
        }
    }

    /// The samples of a picture of `size`, from those of one that is `of`.
    fn samples<const N: usize>(
        &self,
        from: &[[u8; N]],
        of: (usize, usize),
        size: (usize, usize),
    ) -> Vec<[u8; N]> {
        // The picture's rows are the Mac's, or its columns.
        let sideways = self.quarters % 2 == 1;
        let (across, down) = if sideways { (size.1, size.0) } else { size };
        // Where the upright picture's columns and rows are. Turned by one quarter
        // to the right, the last row of this is the first column there.
        let columns = line(across, self.part.0, of.0, matches!(self.quarters, 1 | 2));
        let rows = line(down, self.part.1, of.1, matches!(self.quarters, 2 | 3));
        if sideways {
            scaled(&flipped(from, of), of.1, &columns, &rows)
        } else {
            scaled(from, of.0, &rows, &columns)
        }
    }
}

/// These samples with their columns as rows: `of` is how many there were.
fn flipped<const N: usize>(from: &[[u8; N]], (width, height): (usize, usize)) -> Vec<[u8; N]> {
    /// As many at a time as the CPU has at hand.
    const SIDE: usize = 32;
    let mut to = vec![[0; N]; width * height];
    for top in (0..height).step_by(SIDE) {
        for left in (0..width).step_by(SIDE) {
            for y in top..(top + SIDE).min(height) {
                let row = &from[y * width..][..width];
                for (x, sample) in row.iter().enumerate().skip(left).take(SIDE) {
                    to[x * height + y] = *sample;
                }
            }
        }
    }
    to
}

/// The samples at these places of `rows` and `columns`, from rows of `stride`:
/// what lies between them is mixed.
fn scaled<const N: usize>(
    from: &[[u8; N]],
    stride: usize,
    rows: &[(usize, usize, u32)],
    columns: &[(usize, usize, u32)],
) -> Vec<[u8; N]> {
    let mut to = Vec::with_capacity(rows.len() * columns.len());
    // A whole row is mixed of two at first, which the CPU does many at a time.
    let mut mixed = vec![[0_u32; N]; stride];
    for &(up, low, lower) in rows {
        let row = |y: usize| &from[y * stride..][..stride];
        for ((mixed, up), low) in mixed.iter_mut().zip(row(up)).zip(row(low)) {
            for i in 0..N {
                mixed[i] = u32::from(up[i]) * (PARTS - lower) + u32::from(low[i]) * lower;
            }
        }
        to.extend(columns.iter().map(|&(left, right, more)| {
            let (left, right) = (&mixed[left], &mixed[right]);
            std::array::from_fn(|i| {
                let sum = left[i] * (PARTS - more) + right[i] * more;
                // Within a byte, as both were.
                ((sum + PARTS * PARTS / 2) / (PARTS * PARTS)).to_le_bytes()[0]
            })
        }));
    }
    to
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_is_turned_as_the_phone_would_see_it() {
        // Of a phone held upright, both have to be turned to be so.
        assert_eq!((quarters(1, false, 0), quarters(3, true, 0)), (1, 3));
        // On its left or its right side, its wide picture is upright, or stands
        // on its head.
        assert_eq!((quarters(1, false, 1), quarters(3, true, 1)), (0, 0));
        assert_eq!((quarters(1, false, 3), quarters(3, true, 3)), (2, 2));
        assert_eq!((quarters(1, false, 2), quarters(3, true, 2)), (3, 1));
    }

    /// A picture of `size` of one that is 1, 2 over 3, 4, turned.
    fn seen(size: (usize, usize), quarters: u8) -> Vec<u8> {
        let from = [[1], [2], [3], [4]];
        let view = View::new(&Frame::grey(0), size, quarters);
        view.samples(&from, (2, 2), size).into_flattened()
    }

    #[test]
    fn it_is_upright_once_turned_so_far() {
        assert_eq!(seen((2, 2), 0), [1, 2, 3, 4]);
        // Turned to the right once more, each of these is as the first.
        assert_eq!(seen((2, 2), 1), [2, 4, 1, 3]);
        assert_eq!(seen((2, 2), 2), [4, 3, 2, 1]);
        assert_eq!(seen((2, 2), 3), [3, 1, 4, 2]);
    }

    #[test]
    fn the_middle_is_seen_and_what_lies_between_is_mixed() {
        let frame = Frame {
            width: 4,
            height: 2,
            bright: vec![0, 10, 20, 90, 0, 10, 20, 90],
            colors: Vec::new(),
            is_video: false,
        };
        let row = |size: (usize, usize), quarters| {
            let view = View::new(&frame, size, quarters);
            let from = frame.bright.as_chunks::<1>().0;
            let mut all = view.samples(from, (4, 2), size).into_flattened();
            all.truncate(size.0);
            all
        };
        assert_eq!(row((2, 2), 0), [10, 20]);
        assert_eq!(row((2, 1), 0), [5, 55]);
        assert_eq!(row((4, 2), 0), [0, 10, 20, 90]);
        // As tall as it is wide there: one column of the middle.
        assert_eq!(row((4, 2), 1).len(), 4);
    }

    #[test]
    fn a_picture_has_its_colours_wherever_it_is_turned() {
        // Red to the left, and blue to the right.
        let row = [0xff00_00ff, 0xff00_00ff, 0xffff_0000, 0xffff_0000];
        let frame = Frame::of(&row.repeat(4), (4, 4)).unwrap();
        let near = |pixel: u32, wanted: u32| {
            let parts = |pixel: u32| pixel.to_le_bytes();
            let both = parts(pixel).into_iter().zip(parts(wanted));
            assert!(
                both.into_iter().all(|(a, b)| a.abs_diff(b) < 3),
                "{pixel:x}"
            );
        };
        let same = View::new(&frame, (4, 4), 0).take(&frame, (4, 4)).pixels();
        near(same[0], row[0]);
        near(same[15], row[3]);
        // It has to be turned to the right: what is to the left is below.
        let turned = View::new(&frame, (4, 4), 1).take(&frame, (4, 4)).pixels();
        near(turned[0], row[3]);
        near(turned[3], row[3]);
        near(turned[12], row[0]);
    }

    #[test]
    fn colours_are_as_video_has_them() {
        // Of each colour, what BT.709 has of it.
        for (pixel, bright, blue, red) in [
            (0xff_ffff, 235, 128, 128),
            (0x00_0000, 16, 128, 128),
            (0x00_00ff, 63, 102, 240),
            (0x00_ff00, 173, 42, 26),
            (0xff_0000, 32, 240, 118),
        ] {
            let frame = Frame::of(&[pixel; 4], (2, 2)).unwrap();
            assert_eq!(frame.colored(false).as_ref(), &frame);
            let video = frame.colored(true);
            let has = [video.bright[3], video.colors[0], video.colors[1]];
            let near = has.iter().zip([bright, blue, red]);
            let far = near
                .map(|(&one, other): (&u8, u8)| one.abs_diff(other))
                .max();
            assert!(far <= Some(1), "{pixel:x}: {has:?}");
            // And back.
            let back = Frame::filmed((2, 2), [&video.bright[..], &video.colors].concat());
            for (one, other) in back.colored(false).pixels()[0]
                .to_le_bytes()
                .iter()
                .zip(frame.pixels()[0].to_le_bytes())
            {
                assert!(one.abs_diff(other) < 5, "{pixel:x}");
            }
        }
    }

    #[test]
    fn colours_are_as_jpeg_has_them() {
        let red = Frame::of(&[0xff; 4], (2, 2)).unwrap();
        assert_eq!((red.bright, red.colors), (vec![76; 4], vec![85, 255]));
        let odd = Frame::of(&[0xff_ffff; 15], (5, 3)).unwrap();
        assert_eq!((odd.width, odd.height, odd.bright.len()), (4, 2, 8));
        assert_eq!(odd.colors, [128; 4]);
        assert_eq!(Frame::of(&[0; 3], (2, 2)), None);
        assert_eq!(Frame::of(&[0; 4], (1, 4)), None);
    }
}
