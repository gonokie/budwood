//! What Android's cameras say of themselves, of each picture, and are asked for
//! one: numbers under tags, packed as `libcamera_metadata.so` has them.
//!
//! A pack is a header; an entry of 16 bytes for each tag, in their order; and
//! then the numbers of those entries that have more than fit in one.

use std::collections::BTreeMap;

/// The size of the header, and of an entry.
const HEADER: usize = 48;
const ENTRY: usize = 16;
/// Its version, and the flag that says that the entries are in order.
const VERSION: u32 = 1;
const SORTED: u32 = 1;
/// `CAMERA_METADATA_INVALID_VENDOR_ID`: it has no tags of a vendor's.
const NO_VENDOR: u64 = u64::MAX;

/// The types of numbers, and the size of each.
const BYTE: u8 = 0;
const INT: u8 = 1;
const FLOAT: u8 = 2;
const LONG: u8 = 3;
const RATIONAL: u8 = 5;
const SIZES: [usize; 6] = [1, 4, 4, 8, 8, 8];

/// The numbers under one tag.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Numbers {
    kind: u8,
    bytes: Vec<u8>,
}

/// Numbers under tags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Metadata(BTreeMap<u32, Numbers>);

impl Metadata {
    fn set(&mut self, tag: u32, kind: u8, bytes: Vec<u8>) -> &mut Self {
        self.0.insert(tag, Numbers { kind, bytes });
        self
    }

    pub(super) fn bytes(&mut self, tag: u32, of: &[u8]) -> &mut Self {
        self.set(tag, BYTE, of.to_vec())
    }

    pub(super) fn ints(&mut self, tag: u32, of: &[i32]) -> &mut Self {
        let bytes = of.iter().flat_map(|n| n.to_le_bytes());
        self.set(tag, INT, bytes.collect())
    }

    pub(super) fn floats(&mut self, tag: u32, of: &[f32]) -> &mut Self {
        let bytes = of.iter().flat_map(|n| n.to_le_bytes());
        self.set(tag, FLOAT, bytes.collect())
    }

    pub(super) fn longs(&mut self, tag: u32, of: &[i64]) -> &mut Self {
        let bytes = of.iter().flat_map(|n| n.to_le_bytes());
        self.set(tag, LONG, bytes.collect())
    }

    /// Fractions: each its numerator, and its denominator.
    pub(super) fn rationals(&mut self, tag: u32, of: &[(i32, i32)]) -> &mut Self {
        let bytes = of
            .iter()
            .flat_map(|(n, d)| [n.to_le_bytes(), d.to_le_bytes()]);
        self.set(tag, RATIONAL, bytes.flatten().collect())
    }

    /// The first byte under `tag`, if there are bytes.
    pub(super) fn byte(&self, tag: u32) -> Option<u8> {
        let numbers = self.0.get(&tag).filter(|numbers| numbers.kind == BYTE)?;
        numbers.bytes.first().copied()
    }

    /// The 32-bit integers under `tag`.
    pub(super) fn all_ints(&self, tag: u32) -> Vec<i32> {
        let numbers = self.0.get(&tag).filter(|numbers| numbers.kind == INT);
        let (all, _) = numbers.map_or((&[][..], &[][..]), |numbers| numbers.bytes.as_chunks());
        all.iter().map(|&n| i32::from_le_bytes(n)).collect()
    }

    /// The tags there are.
    pub(super) fn tags(&self) -> Vec<i32> {
        self.0.keys().map(|tag| tag.cast_signed()).collect()
    }

    /// All there is here, and in `more`, which counts where both have some.
    pub(super) fn with(mut self, more: Self) -> Self {
        self.0.extend(more.0);
        self
    }

    /// The pack.
    pub(super) fn pack(&self) -> Vec<u8> {
        let word = |n: usize| u32::try_from(n).expect("a small pack").to_le_bytes();
        let mut entries = Vec::new();
        let mut data = Vec::new();
        for (tag, numbers) in &self.0 {
            entries.extend(tag.to_le_bytes());
            let size = SIZES[usize::from(numbers.kind)];
            entries.extend(word(numbers.bytes.len() / size));
            if numbers.bytes.len() <= 4 {
                let mut value = [0; 4];
                value[..numbers.bytes.len()].copy_from_slice(&numbers.bytes);
                entries.extend(value);
            } else {
                entries.extend(word(data.len()));
                data.extend(&numbers.bytes);
                data.resize(data.len().next_multiple_of(8), 0);
            }
            entries.extend([numbers.kind, 0, 0, 0]);
        }
        let count = word(self.0.len());
        let starts = (HEADER + entries.len()).next_multiple_of(8);
        let mut pack = Vec::with_capacity(starts + data.len());
        pack.extend(word(starts + data.len()));
        pack.extend(VERSION.to_le_bytes());
        pack.extend(SORTED.to_le_bytes());
        pack.extend([count, count, word(HEADER)].concat());
        pack.extend([word(data.len()), word(data.len()), word(starts), [0; 4]].concat());
        pack.extend(NO_VENDOR.to_le_bytes());
        pack.extend(entries);
        pack.resize(starts, 0);
        pack.extend(data);
        pack
    }

    /// What `pack` has, if it is one.
    pub(super) fn parse(pack: &[u8]) -> Option<Self> {
        let word = |at: usize| {
            let bytes = pack.get(at..)?.first_chunk()?;
            Some(u32::from_le_bytes(*bytes))
        };
        let place = |at: usize| usize::try_from(word(at)?).ok();
        (word(4)? == VERSION).then_some(())?;
        let (count, entries, data) = (place(12)?, place(20)?, place(32)?);
        (count <= pack.len() / ENTRY).then_some(())?;
        let mut metadata = Self::default();
        for i in 0..count {
            let at = entries.checked_add(i * ENTRY)?;
            let kind = *pack.get(at.checked_add(12)?)?;
            let size = SIZES.get(usize::from(kind))?;
            let len = place(at + 4)?.checked_mul(*size)?;
            let from = if len <= 4 {
                at + 8
            } else {
                data.checked_add(place(at + 8)?)?
            };
            let bytes = pack.get(from..from.checked_add(len)?)?;
            metadata.set(word(at)?, kind, bytes.to_vec());
        }
        Some(metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_packed_is_found_again() {
        let mut metadata = Metadata::default();
        metadata
            .longs(0xe_0010, &[1 << 40])
            .bytes(0x5_0000, &[1])
            .ints(0x7_0006, &[320, -240])
            .floats(0x9_0002, &[1.5])
            .rationals(0x1_0016, &[(1, 3)]);
        let pack = metadata.pack();
        assert_eq!(Metadata::parse(&pack), Some(metadata.clone()));
        assert_eq!(metadata.byte(0x5_0000), Some(1));
        assert_eq!(metadata.byte(0x7_0006), None);
        assert_eq!(metadata.all_ints(0x7_0006), [320, -240]);
        assert_eq!(metadata.all_ints(0x5_0000), []);
        let tags = [0x1_0016, 0x5_0000, 0x7_0006, 0x9_0002, 0xe_0010];
        assert_eq!(metadata.tags(), tags);
        // Its size, the entries, and the numbers of three of them.
        let word = |at: usize| u32::from_le_bytes(*pack[at..].first_chunk().unwrap());
        assert_eq!([word(0), word(12), word(20)], [152, 5, 48]);
        assert_eq!([word(24), word(32)], [24, 128]);
        assert_eq!((word(48), pack[60]), (0x1_0016, RATIONAL));
    }

    #[test]
    fn what_is_added_counts() {
        let mut one = Metadata::default();
        one.bytes(1, &[1]).bytes(2, &[1]);
        let mut other = Metadata::default();
        other.bytes(2, &[2]).bytes(3, &[2]);
        let both = one.with(other);
        assert_eq!([1, 2, 3].map(|tag| both.byte(tag)), [1, 2, 2].map(Some));
    }

    #[test]
    fn a_broken_pack_is_none() {
        let mut metadata = Metadata::default();
        metadata.longs(1, &[1, 2]);
        let pack = metadata.pack();
        for len in 0..pack.len() {
            assert_eq!(Metadata::parse(&pack[..len]), None, "{len}");
        }
        for at in [4, 12, 20, 32, 52, 56, 60] {
            let mut broken = pack.clone();
            broken[at..at + 4].fill(0xff);
            assert_eq!(Metadata::parse(&broken), None, "{at}");
        }
    }
}
