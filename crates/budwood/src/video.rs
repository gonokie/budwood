//! The colours of a video's picture: decoders give how bright each pixel is,
//! and for every two by two of them how blue and how red they are.

use crate::gamut::Gamut;

/// A `Dataspace`'s standard, and those of standard and extended definition
/// that are not as `BT.709` is.
const STANDARD: i32 = 0x3f << 16;
const BT601_625: i32 = 2 << 16;
const BT601_525_UNADJUSTED: i32 = 5 << 16;
const BT2020: i32 = 6 << 16;
const BT2020_CONSTANT_LUMINANCE: i32 = 7 << 16;
/// Its range, and the one that uses all of 0 to 255.
const RANGE: i32 = 7 << 27;
const FULL: i32 = 1 << 27;

/// How many pixels are worked out at a time.
pub(crate) const BLOCK: usize = 64;

/// What turns brightness, blueness and redness into red, green and blue, each
/// in 65536ths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Colors {
    /// The brightness of black.
    black: i32,
    bright: i32,
    red: i32,
    green: (i32, i32),
    blue: i32,
    /// What red, green and blue then are, as they are of what is no video.
    pub(crate) gamut: Gamut,
}

impl Colors {
    /// Those of a `Dataspace`. What it does not say is as in most video: high
    /// definition's standard, and 16 to 235.
    #[expect(clippy::cast_possible_truncation, reason = "none is over 3")]
    pub(crate) fn of(dataspace: i32) -> Self {
        // How much of the brightness red and blue make.
        let (red, blue): (f32, f32) = match dataspace & STANDARD {
            BT601_625..=BT601_525_UNADJUSTED => (0.299, 0.114),
            BT2020 | BT2020_CONSTANT_LUMINANCE => (0.2627, 0.0593),
            _ => (0.2126, 0.0722),
        };
        let full = dataspace & RANGE == FULL;
        let (black, bright, color) = if full {
            (0, 1.0, 1.0)
        } else {
            (16, 255.0 / 219.0, 255.0 / 224.0)
        };
        let part = |of: f32| (of * 65536.0).round() as i32;
        let green = 1.0 - red - blue;
        let (from_red, from_blue) = (2.0 * (1.0 - red) * color, 2.0 * (1.0 - blue) * color);
        Self {
            black,
            bright: part(bright),
            red: part(from_red),
            green: (part(from_blue * blue / green), part(from_red * red / green)),
            blue: part(from_blue),
            gamut: Gamut::of(dataspace),
        }
    }

    /// The brightness of black, and how much of brightness, redness and blueness
    /// goes into red, green and blue: as `gpu.metal` takes them.
    #[expect(clippy::cast_precision_loss, reason = "they are small")]
    pub(crate) fn parts(self) -> [f32; 6] {
        let part = |of: i32| of as f32 / 65536.0;
        [
            self.black as f32,
            part(self.bright),
            part(self.red),
            part(self.green.0),
            part(self.green.1),
            part(self.blue),
        ]
    }

    /// The `RGBX_8888` pixels of a block: of each its brightness, and of each
    /// two next to each other their blueness and redness.
    pub(crate) fn pixels(
        self,
        bright: &[u8; BLOCK],
        blue: &[u8; BLOCK / 2],
        red: &[u8; BLOCK / 2],
    ) -> [u32; BLOCK] {
        let mut pixels = [0; BLOCK];
        let colors = blue.iter().zip(red);
        let pairs = pixels
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(bright.as_chunks::<2>().0);
        for ((pixels, bright), (&blue, &red)) in pairs.zip(colors) {
            let (blue, red) = (i32::from(blue) - 128, i32::from(red) - 128);
            // With a half, to round.
            let add = [
                self.red * red,
                -self.green.0 * blue - self.green.1 * red,
                self.blue * blue,
            ]
            .map(|part| part + (1 << 15));
            for (pixel, &bright) in pixels.iter_mut().zip(bright) {
                let bright = (i32::from(bright) - self.black) * self.bright;
                let [r, g, b] =
                    add.map(|part| ((bright + part) >> 16).clamp(0, 255).cast_unsigned());
                *pixel = 0xff << 24 | b << 16 | g << 8 | r;
            }
        }
        pixels
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pixel of one brightness, blueness and redness.
    fn pixel(dataspace: i32, [bright, blue, red]: [u8; 3]) -> [u8; 4] {
        let pixels =
            Colors::of(dataspace).pixels(&[bright; BLOCK], &[blue; BLOCK / 2], &[red; BLOCK / 2]);
        assert!(pixels.iter().all(|&pixel| pixel == pixels[0]));
        pixels[0].to_le_bytes()
    }

    #[test]
    fn each_standard_has_its_colours() {
        const LIMITED: i32 = 2 << 27;
        // Red, green and blue in each, as the standards' own sums give them.
        for (dataspace, colors) in [
            (
                1 << 16 | LIMITED,
                [[63, 102, 240], [173, 42, 26], [32, 240, 118]],
            ),
            (
                2 << 16 | LIMITED,
                [[81, 90, 240], [145, 54, 34], [41, 240, 110]],
            ),
            (
                5 << 16 | LIMITED,
                [[81, 90, 240], [145, 54, 34], [41, 240, 110]],
            ),
            (
                6 << 16 | LIMITED,
                [[74, 97, 240], [164, 47, 25], [29, 240, 119]],
            ),
            (
                7 << 16 | LIMITED,
                [[74, 97, 240], [164, 47, 25], [29, 240, 119]],
            ),
            (
                2 << 16 | FULL,
                [[76, 85, 255], [150, 44, 21], [29, 255, 107]],
            ),
        ] {
            for (channel, color) in colors.into_iter().enumerate() {
                let pixel = pixel(dataspace, color);
                assert_eq!(pixel[3], 255);
                for (at, &part) in pixel[..3].iter().enumerate() {
                    let wanted = if at == channel { 255 } else { 0 };
                    assert!(
                        part.abs_diff(wanted) <= 2,
                        "{dataspace:x} {color:?} {pixel:?}"
                    );
                }
            }
        }
        // Most video, when it does not say.
        assert_eq!(Colors::of(0), Colors::of(1 << 16 | LIMITED));
    }

    #[test]
    fn black_white_and_what_is_beyond_them() {
        for (dataspace, bright, wanted) in [
            (0, 16, 0),
            (0, 0, 0),
            (0, 235, 255),
            (0, 255, 255),
            (0, 126, 128),
            (FULL, 0, 0),
            (FULL, 16, 16),
            (FULL, 255, 255),
        ] {
            let gray = [wanted, wanted, wanted, 255];
            assert_eq!(
                pixel(dataspace, [bright, 128, 128]),
                gray,
                "{dataspace:x} {bright}"
            );
        }
    }
}
