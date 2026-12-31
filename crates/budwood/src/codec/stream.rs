//! What a decoder has to know of a stream before it decodes it: where its units
//! start, its parameter sets, and how far its pictures are out of order.

use std::collections::BTreeMap;

/// The formats there is a decoder for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Codec {
    Avc,
    Hevc,
}

/// The units of `bytes`, each after a start code, 0 0 1.
pub(super) fn units(bytes: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut at = 0;
    while let Some(three) = bytes.get(at..at + 3) {
        if three == [0, 0, 1] {
            starts.push(at + 3);
            at += 3;
        } else {
            // None starts before a byte over 1.
            at += if three[2] > 1 { 3 } else { 1 };
        }
    }
    let ends = starts.iter().skip(1).map(|start| start - 3);
    let ends = ends.chain([bytes.len()]);
    let units = starts.iter().zip(ends).map(|(&start, end)| {
        let unit = &bytes[start..end];
        // Zeros at its end are not its.
        let len = unit
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |at| at + 1);
        &unit[..len]
    });
    units.filter(|unit| !unit.is_empty()).collect()
}

/// What a unit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A parameter set, and of which kind: they are given in that order.
    Set(u8),
    /// Of a picture, before which all that were decoded are to be shown.
    Fresh,
    /// Of another picture.
    Picture,
    Other,
}

impl Codec {
    pub(super) fn kind(self, unit: &[u8]) -> Kind {
        match self {
            Self::Avc => match unit[0] & 0x1f {
                7 => Kind::Set(1),
                8 => Kind::Set(2),
                5 => Kind::Fresh,
                1..=4 => Kind::Picture,
                _ => Kind::Other,
            },
            Self::Hevc => match unit[0] >> 1 & 0x3f {
                32 => Kind::Set(0),
                33 => Kind::Set(1),
                34 => Kind::Set(2),
                // Nothing before such a picture is needed after it.
                16..=20 => Kind::Fresh,
                0..=31 => Kind::Picture,
                _ => Kind::Other,
            },
        }
    }
}

/// The parameter sets there are.
#[derive(Debug, Default)]
pub(super) struct Sets {
    /// By their kind, and their number.
    all: BTreeMap<(u8, u32), Vec<u8>>,
    /// Whether they are others than when they were last taken.
    changed: bool,
}

impl Sets {
    /// Takes `unit`, one of `kind`.
    pub(super) fn add(&mut self, codec: Codec, kind: u8, unit: &[u8]) {
        let head = if codec == Codec::Avc { 1 } else { 2 };
        let mut bits = Bits::of(unit.get(head..).unwrap_or_default());
        let number = match (codec, kind) {
            // Its profile and level are before it.
            (Codec::Avc, 1) => bits.skip(24).and_then(|()| bits.golomb()),
            (_, 2) => bits.golomb(),
            // Streams have one.
            _ => Some(0),
        };
        let key = (kind, number.unwrap_or(0));
        if self.all.get(&key).is_none_or(|old| old != unit) {
            self.all.insert(key, unit.to_vec());
            self.changed = true;
        }
    }

    /// All of them if they changed, once there is one of each kind that is
    /// needed.
    pub(super) fn news(&mut self, codec: Codec) -> Option<Vec<&[u8]>> {
        let has = |kind| {
            self.all
                .range((kind, 0)..=(kind, u32::MAX))
                .next()
                .is_some()
        };
        let first = u8::from(codec == Codec::Avc);
        if !self.changed || !(first..=2).all(has) {
            return None;
        }
        self.changed = false;
        Some(self.all.values().map(Vec::as_slice).collect())
    }

    /// How many pictures may have to wait for one that is decoded after them
    /// and shown before.
    pub(super) fn reorders(&self, codec: Codec) -> usize {
        /// The most either format allows.
        const MOST: usize = 16;
        let kind = u8::from(codec == Codec::Avc);
        let depths = self
            .all
            .range((kind, 0)..=(kind, u32::MAX))
            .map(|(_, unit)| {
                let depth = match codec {
                    Codec::Avc => avc_reorders(&unit[1..]),
                    Codec::Hevc => hevc_reorders(unit.get(2..).unwrap_or_default()),
                };
                depth.map_or(MOST, |depth| MOST.min(depth as usize))
            });
        depths.max().unwrap_or(MOST)
    }
}

/// Reads the bits of a unit.
#[derive(Debug)]
struct Bits {
    bytes: Vec<u8>,
    at: usize,
}

impl Bits {
    fn of(unit: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(unit.len());
        let mut zeros = 0;
        for &byte in unit {
            // After two zeros a 3 only keeps them from being a start code.
            if byte == 3 && zeros == 2 {
                zeros = 0;
                continue;
            }
            zeros = if byte == 0 { 2.min(zeros + 1) } else { 0 };
            bytes.push(byte);
        }
        Self { bytes, at: 0 }
    }

    fn bit(&mut self) -> Option<bool> {
        let byte = self.bytes.get(self.at / 8)?;
        let bit = byte >> (7 - self.at % 8) & 1 == 1;
        self.at += 1;
        Some(bit)
    }

    fn bits(&mut self, count: u32) -> Option<u32> {
        (0..count).try_fold(0, |all, _| Some(all << 1 | u32::from(self.bit()?)))
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        self.at += count;
        (self.at <= 8 * self.bytes.len()).then_some(())
    }

    /// An Exp-Golomb code.
    fn golomb(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while !self.bit()? {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        Some((1 << zeros) - 1 + self.bits(zeros)?)
    }
}

/// Passes over a scaling list of `size`, whose codes are signed.
fn pass_scaling_list(bits: &mut Bits, size: usize) -> Option<()> {
    let (mut last, mut next) = (8_i64, 8_i64);
    for _ in 0..size {
        if next != 0 {
            let code = i64::from(bits.golomb()?);
            let delta = if code % 2 == 1 {
                (code + 1) / 2
            } else {
                -code / 2
            };
            next = (last + delta).rem_euclid(256);
        }
        if next != 0 {
            last = next;
        }
    }
    Some(())
}

/// What a sequence parameter set of H.264 says: how many pictures are out of
/// order, or as many as its level allows.
fn avc_reorders(set: &[u8]) -> Option<u32> {
    let mut bits = Bits::of(set);
    let profile = bits.bits(8)?;
    let constraints = bits.bits(8)?;
    let level = bits.bits(8)?;
    bits.golomb()?;
    if [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135].contains(&profile) {
        let chroma = bits.golomb()?;
        if chroma == 3 {
            bits.bit()?;
        }
        bits.golomb()?;
        bits.golomb()?;
        bits.bit()?;
        if bits.bit()? {
            for list in 0..if chroma == 3 { 12 } else { 8 } {
                if bits.bit()? {
                    pass_scaling_list(&mut bits, if list < 6 { 16 } else { 64 })?;
                }
            }
        }
    }
    bits.golomb()?;
    match bits.golomb()? {
        0 => {
            bits.golomb()?;
        }
        1 => {
            bits.bit()?;
            bits.golomb()?;
            bits.golomb()?;
            for _ in 0..bits.golomb()? {
                bits.golomb()?;
            }
        }
        // They are in order.
        _ => return Some(0),
    }
    let references = bits.golomb()?;
    bits.bit()?;
    let width = bits.golomb()? + 1;
    let mut height = bits.golomb()? + 1;
    if !bits.bit()? {
        height *= 2;
        bits.bit()?;
    }
    bits.bit()?;
    if bits.bit()? {
        for _ in 0..4 {
            bits.golomb()?;
        }
    }
    if bits.bit()?
        && let Some(said) = usability(&mut bits)?
    {
        return Some(said);
    }
    // Profiles without pictures that wait for later ones.
    if profile == 66 || references == 0 {
        return Some(0);
    }
    let blocks = match level {
        // 1b too.
        9 | 10 => 396,
        11 if constraints & 0x10 != 0 => 396,
        11 => 900,
        12 | 13 | 20 => 2376,
        21 => 4752,
        22 | 30 => 8100,
        31 => 18000,
        32 => 20480,
        40 | 41 => 32768,
        42 => 34816,
        50 => 110_400,
        51 | 52 => 184_320,
        _ => 696_320,
    };
    Some((blocks / width.checked_mul(height)?).min(16))
}

/// What the usability information of H.264 says of the order, if it does.
#[expect(clippy::option_option, reason = "it may end early, or not say")]
fn usability(bits: &mut Bits) -> Option<Option<u32>> {
    if bits.bit()? && bits.bits(8)? == 255 {
        bits.skip(32)?;
    }
    if bits.bit()? {
        bits.bit()?;
    }
    if bits.bit()? {
        bits.skip(4)?;
        if bits.bit()? {
            bits.skip(24)?;
        }
    }
    if bits.bit()? {
        bits.golomb()?;
        bits.golomb()?;
    }
    if bits.bit()? {
        bits.skip(65)?;
    }
    let mut timed = false;
    for _ in 0..2 {
        if bits.bit()? {
            timed = true;
            let count = bits.golomb()?;
            bits.skip(8)?;
            for _ in 0..=count {
                bits.golomb()?;
                bits.golomb()?;
                bits.bit()?;
            }
            bits.skip(20)?;
        }
    }
    if timed {
        bits.bit()?;
    }
    bits.bit()?;
    if !bits.bit()? {
        return Some(None);
    }
    bits.bit()?;
    for _ in 0..4 {
        bits.golomb()?;
    }
    Some(Some(bits.golomb()?))
}

/// What a video parameter set of HEVC says: how many pictures are out of order.
fn hevc_reorders(set: &[u8]) -> Option<u32> {
    let mut bits = Bits::of(set);
    bits.skip(12)?;
    let layers = bits.bits(3)?;
    bits.skip(17)?;
    // Its profile and level, and those of its layers.
    bits.skip(96)?;
    let mut has = Vec::new();
    for _ in 0..layers {
        has.push((bits.bit()?, bits.bit()?));
    }
    if layers > 0 {
        bits.skip(2 * (8 - layers as usize))?;
    }
    for (profile, level) in has {
        bits.skip(if profile { 88 } else { 0 } + if level { 8 } else { 0 })?;
    }
    let from = if bits.bit()? { 0 } else { layers };
    let mut reorders = None;
    for _ in from..=layers {
        bits.golomb()?;
        reorders = Some(bits.golomb()?);
        bits.golomb()?;
    }
    reorders
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::bytes;

    #[test]
    fn units_are_between_start_codes() {
        let bytes = [
            0, 0, 0, 1, 0x67, 5, 0, 0, 1, 0x68, 0, 0, 0, 1, 0x65, 0, 2, 0, 0, 1,
        ];
        let all: Vec<&[u8]> = vec![&[0x67, 5], &[0x68], &[0x65, 0, 2]];
        assert_eq!(units(&bytes), all);
        assert_eq!(units(&[1, 2, 3]), Vec::<&[u8]>::new());
        assert_eq!(units(&[]), Vec::<&[u8]>::new());
        let kinds = units(&bytes).into_iter().map(|unit| Codec::Avc.kind(unit));
        let wanted = [Kind::Set(1), Kind::Set(2), Kind::Fresh];
        assert_eq!(kinds.collect::<Vec<_>>(), wanted);
        assert_eq!(Codec::Hevc.kind(&[0x40, 1]), Kind::Set(0));
        assert_eq!(Codec::Hevc.kind(&[0x26, 1]), Kind::Fresh);
        assert_eq!(Codec::Hevc.kind(&[2, 1]), Kind::Picture);
    }

    #[test]
    fn codes_are_read_without_what_keeps_start_codes_out() {
        assert_eq!(Bits::of(&[0, 0, 3, 3, 0, 3]).bytes, [0, 0, 3, 0, 3]);
        let mut bits = Bits::of(&[0, 0, 3, 1, 0b0010_1100]);
        assert_eq!(bits.bytes, [0, 0, 1, 0b0010_1100]);
        bits.skip(24).unwrap();
        // 00101, 1, and then a code that does not end.
        assert_eq!((bits.golomb(), bits.golomb()), (Some(4), Some(0)));
        assert_eq!(bits.golomb(), None);
    }

    #[test]
    fn streams_say_how_far_they_are_out_of_order() {
        let depth = |codec, kind, hex| {
            let mut sets = Sets::default();
            sets.add(codec, kind, &bytes(hex));
            sets.reorders(codec)
        };
        // x264's: with pictures between others, with colours, without either,
        // and interlaced.
        for (hex, wanted) in [
            ("6764001facd940a02ff97011000003000100000300780f183196", 2),
            (
                "6764001facd940a03db016e04040c8000003000800000303c078c18cb0",
                2,
            ),
            ("6742c020d9005005bb0110000003001000000780f1832480", 0),
            ("6764003eacd94078044fde0220000003002000000f03e3c7b2c0", 2),
        ] {
            assert_eq!(depth(Codec::Avc, 1, hex), wanted, "{hex}");
        }
        // One that does not say: as many as its level has room for, of main,
        // and none of baseline.
        assert_eq!(depth(Codec::Avc, 1, "674d401ff280a00b72"), 5);
        assert_eq!(depth(Codec::Avc, 1, "67"), 16);
        // x265's.
        for (hex, wanted) in [
            ("40010c01ffff01600000030090000003000003007b959809", 2),
            ("40010c01ffff01600000030090000003000003005a959809", 2),
        ] {
            assert_eq!(depth(Codec::Hevc, 0, hex), wanted, "{hex}");
        }
    }
}
