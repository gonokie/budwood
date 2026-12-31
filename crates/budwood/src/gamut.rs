//! What red, green and blue stand for: sRGB, as most of what programs draw, or
//! Display P3, whose colours are stronger and which Macs' own screens show.
//!
//! A window is of sRGB unless something wider is in it. Then the GPU draws it
//! in Display P3, with the rest made to look as it did (`window/gpu.metal`).
//! What the CPU draws is always sRGB, without the colours that has not.

use std::sync::OnceLock;

/// A `Dataspace`'s standard, and Display P3's.
const STANDARD: i32 = 0x3f << 16;
const DCI_P3: i32 = 10 << 16;
/// Its transfer, and the one of numbers that are as much light as they say.
const TRANSFER: i32 = 0x1f << 22;
const LINEAR: i32 = 1 << 22;

/// From light in Display P3 to light in sRGB, by rows.
const TO_SRGB: [[f32; 3]; 3] = [
    [1.224_940_1, -0.224_940_4, 0.0],
    [-0.042_056_9, 1.042_057_1, 0.0],
    [-0.019_637_6, -0.078_636_1, 1.098_273_5],
];

/// What the numbers of a picture's colours stand for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Gamut {
    /// Whether they are Display P3's, and not sRGB's.
    p3: bool,
    /// Whether they are as much light as they say. Others are as an eye sees
    /// them.
    linear: bool,
}

/// As much light as `color` of sRGB, or of Display P3, is; and less than
/// nothing for less than black, which linear colours may be.
fn light(color: f32) -> f32 {
    let size = color.abs();
    let light = if size <= 0.040_45 {
        size / 12.92
    } else {
        ((size + 0.055) / 1.055).powf(2.4)
    };
    light.copysign(color)
}

/// The colour that is as much light, from 0 to 1.
fn seen(light: f32) -> f32 {
    let color = if light <= 0.003_130_8 {
        light * 12.92
    } else {
        1.055 * light.powf(1.0 / 2.4) - 0.055
    };
    color.clamp(0.0, 1.0)
}

impl Gamut {
    /// That of a `Dataspace`. One that says nothing is sRGB.
    pub(crate) fn of(dataspace: i32) -> Self {
        Self {
            p3: dataspace & STANDARD == DCI_P3,
            linear: dataspace & TRANSFER == LINEAR,
        }
    }

    /// Whether its pixels are as sRGB has them.
    pub(crate) fn is_srgb(self) -> bool {
        self == Self::default()
    }

    /// Whether it may have colours that sRGB has not.
    pub(crate) fn is_wide(self) -> bool {
        !self.is_srgb()
    }

    /// It, as `gpu.metal` takes it.
    pub(crate) fn bits(self) -> u32 {
        u32::from(self.p3) | u32::from(self.linear) << 1
    }

    /// `color`, of light, in sRGB.
    fn converted(self, light: [f32; 3]) -> [f32; 3] {
        if !self.p3 {
            return light.map(seen);
        }
        let part = |row: [f32; 3]| row.iter().zip(light).map(|(a, b)| a * b).sum();
        TO_SRGB.map(part).map(seen)
    }

    /// `color`, premultiplied and with its alpha last, as an `RGBA_8888` pixel
    /// of sRGB.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "from 0 to 255, and no number is 0"
    )]
    pub(crate) fn pixel(self, [r, g, b, a]: [f32; 4]) -> u32 {
        let a = a.clamp(0.0, 1.0);
        let mut color = [r, g, b];
        if a == 0.0 {
            color = [0.0; 3];
        } else if self.is_wide() {
            let own = color.map(|c| if self.linear { c / a } else { light(c / a) });
            color = self.converted(own).map(|c| c * a);
        }
        let [r, g, b, a] =
            [color[0], color[1], color[2], a].map(|c| (c.clamp(0.0, 1.0) * 255.0).round() as u32);
        a << 24 | b << 16 | g << 8 | r
    }

    /// Makes `pixels`, of 8 bits a channel and premultiplied, sRGB's.
    pub(crate) fn make_srgb(self, pixels: &mut [u32]) {
        /// The light of each of the 256 colours of a channel.
        static LIGHT: OnceLock<[f32; 256]> = OnceLock::new();
        if self.is_srgb() {
            return;
        }
        #[expect(clippy::cast_precision_loss, reason = "up to 255")]
        let part = |c: usize| c as f32 / 255.0;
        let lights = LIGHT.get_or_init(|| std::array::from_fn(|c| light(part(c))));
        // Next to each other, many are the same.
        let mut last = (0, 0);
        for pixel in pixels {
            if *pixel != last.0 {
                let [r, g, b, a] = pixel.to_le_bytes().map(usize::from);
                let made = if a == 255 && !self.linear {
                    let color = self.converted([r, g, b].map(|c| lights[c]));
                    Self::default().pixel([color[0], color[1], color[2], 1.0])
                } else {
                    self.pixel([r, g, b, a].map(part))
                };
                last = (*pixel, made);
            }
            *pixel = last.1;
        }
    }
}

/// The number that `bits` is, of 16 bits: `RGBA_FP16`'s.
pub(crate) fn half(bits: u16) -> f32 {
    let (exponent, rest) = (bits >> 10 & 0x1f, f32::from(bits & 0x3ff));
    let size = match exponent {
        0 => rest * 2.0_f32.powi(-24),
        // Without end, or no number.
        0x1f => {
            return if rest == 0.0 && bits >> 15 == 0 {
                1.0
            } else {
                0.0
            };
        }
        _ => (1024.0 + rest) * 2.0_f32.powi(i32::from(exponent) - 25),
    };
    if bits >> 15 == 0 { size } else { -size }
}

/// The channels of `pixel`, `RGBA_1010102`.
pub(crate) fn tens(pixel: u32) -> [f32; 4] {
    #[expect(clippy::cast_precision_loss, reason = "up to 1023")]
    let ten = |at: u32| (pixel >> at & 0x3ff) as f32 / 1023.0;
    #[expect(clippy::cast_precision_loss, reason = "up to 3")]
    let alpha = (pixel >> 30) as f32 / 3.0;
    [ten(0), ten(10), ten(20), alpha]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `HAL_DATASPACE_DISPLAY_P3`, `V0_SRGB`, `V0_SCRGB_LINEAR`, and P3 of
    /// light.
    const P3: i32 = 143_261_696;
    const SRGB: i32 = 142_671_872;
    const SCRGB_LINEAR: i32 = 406_913_024;
    const P3_LINEAR: i32 = 139_067_392;

    #[test]
    fn dataspaces_say_which_colors_they_have() {
        for (dataspace, bits) in [
            (0, 0),
            (SRGB, 0),
            (P3, 1),
            (SCRGB_LINEAR, 2),
            (P3_LINEAR, 3),
        ] {
            let gamut = Gamut::of(dataspace);
            assert_eq!(gamut.bits(), bits, "{dataspace}");
            assert_eq!((gamut.is_wide(), gamut.is_srgb()), (bits != 0, bits == 0));
        }
    }

    #[test]
    fn colors_look_the_same_in_srgb() {
        let p3 = Gamut::of(P3);
        let one = |gamut: Gamut, pixel| {
            let mut pixels = [pixel, pixel];
            gamut.make_srgb(&mut pixels);
            assert_eq!(pixels[0], pixels[1]);
            pixels[0]
        };
        for (pixel, wanted) in [
            // Greys are the same.
            (0xffff_ffff, 0xffff_ffff),
            (0xff80_8080, 0xff80_8080),
            (0xff00_0000, 0xff00_0000),
            // sRGB's own red, in P3; and P3's, which it has not.
            (0xff23_33ea, 0xff00_00ff),
            (0xff00_00ff, 0xff00_00ff),
            // One within: `(147, 19, 68)` of sRGB.
            (0xff44_2287, 0xff44_1393),
            (0, 0),
        ] {
            let made = one(p3, pixel).to_le_bytes();
            let near = made.iter().zip(u32::to_le_bytes(wanted));
            assert!(
                near.clone().all(|(a, b)| a.abs_diff(b) <= 1),
                "{pixel:x}: {made:x?}"
            );
            assert_eq!(one(Gamut::default(), pixel), pixel, "as it is");
        }
        // Half of it is half as much of the same.
        let half = one(p3, 0x8011_1a75).to_le_bytes();
        assert!(half[0].abs_diff(0x80) <= 1 && half[3] == 0x80, "{half:x?}");
        // As much light as half of white.
        assert_eq!(one(Gamut::of(SCRGB_LINEAR), 0xff80_8080), 0xffbc_bcbc);
        // Brighter than white, and less than black.
        let far = Gamut::of(SCRGB_LINEAR).pixel([4.0, -1.0, 0.0, 1.0]);
        assert_eq!(far, 0xff00_00ff);
        assert_eq!(p3.pixel([1.0, 1.0, 1.0, 0.0]), 0);
    }

    #[test]
    fn numbers_of_other_sizes_are_read() {
        for (bits, wanted) in [
            (0x3c00, 1.0),
            (0xbc00, -1.0),
            (0x3800, 0.5),
            (0x4248, 3.140_625),
            (0x0001, 5.960_464_5e-8),
            (0x7c00, 1.0),
            (0xfc00, 0.0),
            (0x7e00, 0.0),
            (0, 0.0),
        ] {
            assert!((half(bits) - wanted).abs() < 1e-9, "{bits:x}");
        }
        assert_eq!(tens(0xc000_03ff), [1.0, 0.0, 0.0, 1.0]);
        assert_eq!(tens(0x3ff0_0000), [0.0, 0.0, 1.0, 0.0]);
        assert_eq!(tens(0x000f_fc00), [0.0, 1.0, 0.0, 0.0]);
    }
}
