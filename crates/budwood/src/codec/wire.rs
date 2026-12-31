//! What Android's codec interfaces carry: the frames to decode, and those that
//! are. The names are those of `android.hardware.media.c2`.

use std::sync::Arc;

use lx::binder::host::Objects;
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::Description;

/// What a frame's flags say: nothing comes after it, and it has no picture but
/// what the decoder is to know.
pub(super) const END_OF_STREAM: u32 = 1 << 1;
pub(super) const CODEC_CONFIG: u32 = 1 << 31;

/// Which parts of a param's number say what it is about: a range of bytes, and
/// a part of a picture.
const LINEAR_RANGE: u32 = 0xe000_0000;
const CROP: u32 = 0xe000_0001;

/// How a `WorkOrdinal` names a frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Ordinal {
    pub(super) time: i64,
    pub(super) frame: i64,
    pub(super) custom: i64,
}

/// A `BufferStatusMessage`: what one who shares a pool of buffers says of one
/// of them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) transaction: i64,
    pub(super) buffer: i32,
    pub(super) status: i32,
    pub(super) connection: i64,
    pub(super) target: i64,
    pub(super) time: i64,
}

/// Where a frame's bytes are.
#[derive(Debug, Clone)]
pub(super) enum Block {
    /// In a file of their own.
    File(Arc<Description>),
    /// In a buffer of a pool.
    Pooled(Status),
}

/// The bytes of a frame: where, from which on, and how many.
#[derive(Debug, Clone)]
pub(super) struct Input {
    pub(super) block: Block,
    pub(super) offset: usize,
    pub(super) size: usize,
}

/// A frame to decode.
#[derive(Debug, Clone)]
pub(super) struct Work {
    pub(super) flags: u32,
    pub(super) ordinal: Ordinal,
    pub(super) input: Option<Input>,
}

/// Reads a parcelable that may be null, with what `fields` reads of it, and
/// passes over the rest.
pub(super) fn inside<'a, T>(
    r: &mut Reader<'a>,
    fields: impl FnOnce(&mut Reader<'a>) -> Option<T>,
) -> Option<Option<T>> {
    if r.i32()? == 0 {
        return Some(None);
    }
    let start = r.at();
    let end = start.checked_add(usize::try_from(r.i32()?).ok()?)?;
    let read = fields(r)?;
    r.skip(end.checked_sub(r.at())?)?;
    Some(Some(read))
}

/// Reads as many as an array says there are.
fn each<'a, T>(
    r: &mut Reader<'a>,
    mut one: impl FnMut(&mut Reader<'a>) -> Option<T>,
) -> Option<Vec<T>> {
    // Null has -1. A count that is too large ends where the parcel does.
    let count = r.i32()?.max(0);
    (0..count).map(|_| one(r)).collect()
}

/// A `NativeHandle`'s files, by where they are, and its numbers.
pub(super) fn native_handle(r: &mut Reader<'_>) -> Option<(Vec<usize>, Vec<i32>)> {
    /// A file's object.
    const OBJECT: usize = 24;
    let files = each(r, |r| {
        if r.i32()? == 0 {
            return None;
        }
        // Whether there is another for its errors.
        r.i32()?;
        let at = r.at();
        r.skip(OBJECT)?;
        Some(at)
    })?;
    Some((files, each(r, Reader::i32)?))
}

/// The params in `Params`, each with its number and what it says.
pub(super) fn params<'a>(r: &mut Reader<'a>) -> Option<Vec<(u32, &'a [u8])>> {
    let bytes = inside(r, Reader::bytes)?.unwrap_or_default();
    Some(split(bytes))
}

/// The params in `bytes`: each has its size, its number, and what it says, and
/// starts at a multiple of 8.
pub(super) fn split(mut bytes: &[u8]) -> Vec<(u32, &[u8])> {
    let mut all = Vec::new();
    while let (Some(size), Some(index)) = (number(bytes, 0), number(bytes, 1)) {
        let size = size as usize;
        let Some(says) = bytes.get(8..size) else {
            break;
        };
        all.push((index, says));
        bytes = bytes.get(size.next_multiple_of(8)..).unwrap_or_default();
    }
    all
}

/// The number at place `at` of what a param says.
pub(super) fn number(says: &[u8], at: usize) -> Option<u32> {
    says.as_chunks::<4>()
        .0
        .get(at)
        .map(|n| u32::from_le_bytes(*n))
}

/// Writes `index` and what it says after the params in `to`.
pub(super) fn put_param(to: &mut Vec<u8>, index: u32, says: &[u8]) {
    let size = u32::try_from(8 + says.len()).expect("a param is small");
    to.extend(size.to_le_bytes());
    to.extend(index.to_le_bytes());
    to.extend(says);
    to.resize(to.len().next_multiple_of(8), 0);
}

/// The bytes of `numbers`.
pub(super) fn numbers(numbers: &[u32]) -> Vec<u8> {
    numbers.iter().flat_map(|n| n.to_le_bytes()).collect()
}

/// Writes `Params` with `bytes`, which are whole params.
pub(super) fn put_params(p: &mut Parcel, bytes: &[u8]) {
    p.i32(1).parcelable(|p| {
        p.i32(i32::try_from(bytes.len()).expect("params are small"));
        for word in bytes.as_chunks::<4>().0 {
            p.i32(i32::from_le_bytes(*word));
        }
    });
}

/// Writes a `Status`, of the interface.
pub(super) fn put_status(p: &mut Parcel, status: i32) {
    p.i32(1).parcelable(|p| {
        p.i32(status);
    });
}

fn block_range(r: &mut Reader<'_>) -> Option<(usize, usize)> {
    let block = inside(r, |r| {
        r.i32()?;
        let meta = params(r)?;
        let range = meta.iter().find(|param| param.0 == LINEAR_RANGE)?.1;
        Some((number(range, 0)? as usize, number(range, 1)? as usize))
    });
    block?
}

impl Work {
    /// What of a `Work` a decoder needs, with where its block is among the
    /// bundle's.
    fn read(r: &mut Reader<'_>) -> Option<(Self, Option<(usize, usize)>)> {
        // Its chain, of which there is none.
        r.bytes();
        let input = inside(r, |r| {
            let flags = r.i32()?.cast_unsigned();
            let ordinal = inside(r, |r| {
                Some(Ordinal {
                    time: r.i64()?,
                    frame: r.i64()?,
                    custom: r.i64()?,
                })
            })??;
            let ranges = each(r, |r| {
                inside(r, |r| {
                    params(r)?;
                    each(r, block_range)
                })
            })?;
            let range = ranges.into_iter().flatten().flatten().next();
            Some((flags, ordinal, range))
        })?;
        let (flags, ordinal, range) = input?;
        let work = Self {
            flags,
            ordinal,
            input: None,
        };
        Some((work, range))
    }
}

/// The frames in a `WorkBundle`, each with one block at most.
pub(super) fn works(r: &mut Reader<'_>, objects: &Objects) -> Option<Vec<Work>> {
    let bundle = inside(r, |r| {
        let works = each(r, |r| {
            // Which of the blocks it has is not looked at: they are in order.
            inside(r, Work::read)
        })?;
        let blocks = each(r, |r| {
            if r.i32()? == 0 {
                return None;
            }
            match r.i32()? {
                0 => {
                    let (files, _) = inside(r, native_handle)??;
                    Some(Block::File(Arc::clone(objects.file(*files.first()?)?)))
                }
                2 => {
                    let status = inside(r, |r| {
                        Some(Status {
                            transaction: r.i64()?,
                            buffer: r.i32()?,
                            status: r.i32()?,
                            connection: r.i64()?,
                            target: r.i64()?,
                            time: r.i64()?,
                        })
                    })??;
                    Some(Block::Pooled(status))
                }
                _ => None,
            }
        })?;
        Some((works, blocks))
    });
    let (works, blocks) = bundle??;
    let mut blocks = blocks.into_iter();
    works
        .into_iter()
        .map(|work| {
            let (mut work, range) = work?;
            if let Some((offset, size)) = range {
                work.input = Some(Input {
                    block: blocks.next()?,
                    offset,
                    size,
                });
            }
            Some(work)
        })
        .collect()
}

/// A graphics buffer as a parcel has it, a `HardwareBuffer`: its words, and
/// its file.
#[derive(Debug, Clone)]
pub(super) struct Graphic {
    pub(super) words: Vec<i32>,
    pub(super) file: Arc<Description>,
}

impl Graphic {
    /// The words of one of `width` by `height`, with `stride`, number `id`.
    pub(super) fn words(
        [width, height, stride, format]: [i32; 4],
        usage: u64,
        id: u64,
        ints: &[i32],
    ) -> Vec<i32> {
        #[expect(clippy::cast_possible_truncation, reason = "each half")]
        let halves = |n: u64| [(n >> 32) as i32, n as i32];
        let [usage_high, usage_low] = halves(usage);
        let [id_high, id_low] = halves(id);
        let count = i32::try_from(ints.len()).expect("a few");
        // `GB01`, one layer, no generation, and one file.
        let mut words = vec![
            0x4742_3031,
            width,
            height,
            stride,
            format,
            1,
            usage_low,
            id_high,
            id_low,
            0,
            1,
            count,
            usage_high,
        ];
        words.extend(ints);
        words
    }

    /// Reads one.
    pub(super) fn read(r: &mut Reader<'_>, objects: &Objects) -> Option<Self> {
        // Whether there is one, the size of its words, and its files.
        if r.i32()? != 1 {
            return None;
        }
        let size = r.i32()?;
        if r.i32()? != 1 {
            return None;
        }
        let words: Option<Vec<i32>> = (0..size / 4).map(|_| r.i32()).collect();
        let file = Arc::clone(objects.file(r.at())?);
        words
            .filter(|words| words.len() > 9)
            .map(|words| Self { words, file })
    }

    pub(super) fn put(&self, p: &mut Parcel) {
        let size = i32::try_from(4 * self.words.len()).expect("a few");
        p.i32(1).i32(size).i32(1);
        for &word in &self.words {
            p.i32(word);
        }
        p.file(Arc::clone(&self.file));
    }

    /// Its number, by which Android knows it.
    pub(super) fn id(&self) -> i64 {
        i64::from(self.words[7]) << 32 | i64::from(self.words[8].cast_unsigned())
    }
}

/// A frame that is decoded.
#[derive(Debug)]
pub(super) struct Done {
    pub(super) flags: u32,
    pub(super) ordinal: Ordinal,
    /// Its picture, with what its colours are, and how much of it shows.
    pub(super) picture: Option<(Graphic, Vec<u8>, (u32, u32))>,
    /// What is as it says from this frame on.
    pub(super) updates: Vec<u8>,
}

fn put_frame(p: &mut Parcel, flags: u32, ordinal: Ordinal, rest: impl FnOnce(&mut Parcel)) {
    p.i32(1).parcelable(|p| {
        p.i32(flags.cast_signed()).i32(1).parcelable(|p| {
            p.i64(ordinal.time).i64(ordinal.frame).i64(ordinal.custom);
        });
        rest(p);
        // What else is with it: nothing.
        p.i32(0);
    });
}

/// Writes a `WorkBundle` of `all`.
pub(super) fn put_done(p: &mut Parcel, all: &[Done]) {
    let count = |n: usize| i32::try_from(n).expect("a few");
    p.i32(1).parcelable(|p| {
        p.i32(count(all.len()));
        for done in all {
            p.i32(1).parcelable(|p| done.put(p));
        }
        let pictures: Vec<_> = all
            .iter()
            .filter_map(|done| done.picture.as_ref())
            .collect();
        p.i32(count(pictures.len()));
        for (graphic, ..) in pictures {
            // A `HardwareBuffer`.
            p.i32(1).i32(1);
            graphic.put(p);
        }
    });
}

impl Done {
    fn put(&self, p: &mut Parcel) {
        p.i32(0);
        // The input, which is let go of.
        put_frame(p, self.flags, self.ordinal, |p| {
            p.i32(0);
            put_params(p, &[]);
        });
        p.i32(1).i32(1).parcelable(|p| {
            p.i32(0).i32(0).i32(0);
            put_frame(p, self.flags & END_OF_STREAM, self.ordinal, |p| {
                p.i32(self.picture.is_some().into());
                if let Some((_, colors, (width, height))) = &self.picture {
                    p.i32(1).parcelable(|p| {
                        put_params(p, colors);
                        p.i32(1).i32(1).parcelable(|p| {
                            // One picture a bundle: its block is the first.
                            p.i32(0);
                            let mut crop = Vec::new();
                            put_param(&mut crop, CROP, &numbers(&[0, 0, *width, *height]));
                            put_params(p, &crop);
                            // No fence to wait for: no files, and no numbers.
                            p.i32(1).parcelable(|p| {
                                p.i32(0).i32(0);
                            });
                        });
                    });
                }
                put_params(p, &self.updates);
            });
        });
        // Of the worklets, those done, and how it went.
        p.i32(1);
        put_status(p, 0);
    }
}

#[cfg(test)]
mod tests {
    use lx::fs::OpenFile;

    use super::*;
    use crate::testing::bytes;

    /// A `queue` as mediaserver sent it, of a frame in a buffer of its pool.
    const QUEUE: &str = "010000004801000001000000010000000001000000000000010000008c00000000000080010000001c000000\
00000000000000000100000000000000000000000000000001000000010000004c0000000100000008000000\
000000000100000001000000340000000000000001000000180000001000000010000000000000e000000000\
1e000000010000000c0000000000000000000000010000000800000000000000000000000100000001000000\
50000000000000000000000000000000010000003c00000000000000010000001c0000000000000000000000\
0000000000000000000000000000000000000000010000000800000000000000000000000600000001000000\
0800000000000000010000000100000002000000010000002c000000000000004116366b0400000000000000\
4316366b411300000000000000000000e52ad42b00000000";

    /// An `onWorkDone` as Android's own decoder sent it, of a frame's picture.
    const DONE: &str = "010000009401000001000000010000002001000000000000010000003c00000000000000010000001c000000\
0000000000000000020000000000000000000000000000000000000001000000080000000000000000000000\
0100000001000000c000000000000000000000000000000001000000ac00000000000000010000001c000000\
00000000000000000200000000000000000000000000000001000000010000006c0000000100000020000000\
1800000018000000091800d20200000000000000000000000000000001000000010000003c00000000000000\
01000000200000001800000018000000010000e000000000000000008007000038040000010000000c000000\
0000000000000000010000000800000000000000000000000100000001000000080000000000000001000000\
0100000001000000010000003800000001000000313042478007000038040000800700005956313201000000\
33090000671700001100000001584c0001000000010000000000000042574742852a64660000000038000000\
000000000100000000000000";

    #[test]
    fn frames_are_read_as_android_sends_them() {
        let data = bytes(QUEUE);
        let mut r = Reader::new(&data);
        let all = works(&mut r, &Objects::default()).unwrap();
        let [work] = &all[..] else {
            panic!("one frame: {all:?}");
        };
        assert_eq!(r.at(), data.len(), "all of it is read");
        assert_eq!(work.flags, CODEC_CONFIG);
        let ordinal = Ordinal {
            frame: 1,
            ..Ordinal::default()
        };
        assert_eq!(work.ordinal, ordinal);
        let input = work.input.as_ref().expect("bytes");
        assert_eq!((input.offset, input.size), (0, 0x1e));
        let Block::Pooled(status) = input.block else {
            panic!("a pool's: {input:?}");
        };
        let wanted = Status {
            transaction: 0x6b36_1641 << 32,
            buffer: 4,
            connection: 0x1341_6b36_1643,
            time: 0x2bd4_2ae5,
            ..Status::default()
        };
        assert_eq!(status, wanted);
        // What ends early is nothing.
        for len in (0..data.len()).step_by(4) {
            assert!(works(&mut Reader::new(&data[..len]), &Objects::default()).is_none());
        }
    }

    #[test]
    fn pictures_are_sent_as_android_sends_them() {
        let data = bytes(DONE);
        // The buffer: `1`, its size, `1`, its words and its file.
        let start = data.len() - 24 - 12 - 14 * 4;
        let file = OpenFile::memory_object(b"picture", 1).unwrap();
        let objects = Objects {
            files: vec![(data.len() - start - 24, Arc::new(file.into()))],
            ..Objects::default()
        };
        let graphic = Graphic::read(&mut Reader::new(&data[start..]), &objects).unwrap();
        assert_eq!(graphic.id(), 0x1767_0000_0011);
        let mut made = Graphic::words(
            [1920, 1080, 1920, 0x3231_5659],
            0x933,
            0x1767_0000_0011,
            &[i32::from_le_bytes(*b"BWGB")],
        );
        // Android counts how often each was made anew.
        made[9] = 0x4c_5801;
        assert_eq!(graphic.words, made);
        let mut colors = Vec::new();
        put_param(&mut colors, 0xd200_1809, &numbers(&[2, 0, 0, 0]));
        let done = Done {
            flags: 0,
            ordinal: Ordinal {
                frame: 2,
                ..Ordinal::default()
            },
            picture: Some((graphic, colors, (1920, 1080))),
            updates: Vec::new(),
        };
        let mut p = Parcel::new();
        put_done(&mut p, &[done]);
        // But for the file, whose number is the receiver's.
        let written = p.data();
        assert_eq!(written.len(), data.len());
        assert_eq!(written[..data.len() - 24], data[..data.len() - 24]);
    }

    #[test]
    fn params_are_written_as_they_are_read() {
        let mut all = Vec::new();
        put_param(&mut all, 1, &[1, 2, 3]);
        put_param(&mut all, 2, &numbers(&[7, 8]));
        assert_eq!(all.len(), 16 + 16);
        let read = split(&all);
        assert_eq!(read, [(1, &[1, 2, 3][..]), (2, &numbers(&[7, 8])[..])]);
        assert_eq!(
            (number(read[1].1, 1), number(read[1].1, 2)),
            (Some(8), None)
        );
        // One that says it is longer than there is, or shorter than its head.
        assert_eq!(split(&all[..20]).len(), 1);
        assert_eq!(split(&numbers(&[4, 1, 0, 0])), []);
        let mut p = Parcel::new();
        put_params(&mut p, &all);
        assert_eq!(params(&mut Reader::new(p.data())), Some(read));
    }
}
