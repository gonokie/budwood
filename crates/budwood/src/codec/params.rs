//! The settings of a decoder, which Codec2 calls params: what they are, what
//! they are set to, and what they may be. Programs ask for all of this before
//! they start one.

use std::collections::BTreeMap;

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, HostService, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader};
use std::sync::{Arc, Mutex, PoisonError};

use super::VERSION as SHARED_VERSION;
use super::stream::Codec;
use super::wire::{inside, number, numbers, params, put_param, put_params, put_status};

/// The params, by their numbers. The upper bits say of what they are: of the
/// input or the output, and whether of the stream.
pub(super) const OUTPUT_DELAY: u32 = 0x5000_080e;
pub(super) const POOLS: u32 = 0x5001_081a;
pub(super) const LEVEL: u32 = 0xc200_0808;
pub(super) const INPUT_SIZE: u32 = 0xc200_081e;
pub(super) const SIZE: u32 = 0xd200_1800;
pub(super) const MAX_SIZE: u32 = 0x5200_2003;
pub(super) const CODED_COLORS: u32 = 0xc200_1809;
pub(super) const DEFAULT_COLORS: u32 = 0x5200_180b;
pub(super) const COLORS: u32 = 0xd200_1809;
pub(super) const PIXELS: u32 = 0xd200_1802;

/// What programs may set, and whether it stays as it was made or a frame may
/// change it: `C2ParamDescriptor`'s attributes.
const SETTABLE: i32 = 2;
const CHANGES: i32 = 6;
const FIXED: i32 = 0x4a;

/// `C2_BAD_INDEX`: there is no such param.
const BAD_INDEX: i32 = 6;

/// `C2StoreDmaBufUsageInfo`: which of the kernel's heaps memory for a use is
/// from. It has the use, the size, the heap's flags and its name.
const HEAP: u32 = 0xe001_4019;
/// Where the flags and the name are in it.
const HEAP_FLAGS: usize = 12;

/// The least room there is for a compressed frame.
const LEAST_INPUT: u32 = 2 << 20;

/// `YCBCR_420_888`, which pictures are in.
const YCBCR_420_888: u32 = 0x23;

/// What a field of a param is: `C2FieldDescriptor`'s types.
const UINT32: i32 = 2;
const UINT64: i32 = 5;
const BYTES: i32 = 256;

struct Param {
    index: u32,
    name: &'static str,
    attributes: i32,
    /// Which one it follows, if one.
    after: &'static [u32],
}

const fn param(index: u32, name: &'static str, attributes: i32, after: &'static [u32]) -> Param {
    Param {
        index,
        name,
        attributes,
        after,
    }
}

const PARAMS: [Param; 20] = [
    param(0xa000_0801, "api.features", FIXED, &[]),
    param(0xa000_0804, "component.kind", FIXED, &[]),
    param(0xa000_0805, "component.domain", FIXED, &[]),
    param(0x8001_080c, "input.media-type", FIXED, &[]),
    param(0x9001_080c, "output.media-type", FIXED, &[]),
    param(0x8200_081b, "input.buffers.type", FIXED, &[]),
    param(0x9200_081b, "output.buffers.type", FIXED, &[]),
    param(0x4000_080e, "input.delay", FIXED, &[]),
    param(OUTPUT_DELAY, "output.delay", CHANGES, &[]),
    param(0x4001_0819, "input.buffers.allocator-ids", SETTABLE, &[]),
    param(0x5001_0819, "output.buffers.allocator-ids", SETTABLE, &[]),
    param(POOLS, "output.buffers.pool-ids", SETTABLE, &[]),
    param(LEVEL, "coded.pl", SETTABLE, &[SIZE]),
    param(SIZE, "raw.size", CHANGES, &[]),
    param(MAX_SIZE, "raw.max-size", SETTABLE, &[SIZE]),
    param(INPUT_SIZE, "input.buffers.max-size", 0xa, &[MAX_SIZE]),
    param(CODED_COLORS, "coded.vui.color", SETTABLE, &[]),
    param(DEFAULT_COLORS, "default.color", SETTABLE, &[]),
    param(
        COLORS,
        "raw.color",
        SETTABLE,
        &[DEFAULT_COLORS, CODED_COLORS],
    ),
    param(PIXELS, "raw.pixel-format", FIXED, &[]),
];

/// A field of a param: its name and type, how many there are of it (0 is any
/// number), its offset and size.
type Field = (&'static str, i32, i32, i32, i32);

/// The fields of the params with `index`.
fn fields(index: u32) -> Option<&'static [Field]> {
    const COLOR: &[Field] = &[
        ("range", UINT32, 1, 0, 4),
        ("primaries", UINT32, 1, 4, 4),
        ("transfer", UINT32, 1, 8, 4),
        ("matrix", UINT32, 1, 12, 4),
    ];
    Some(match index {
        0x801 => &[("value", UINT64, 1, 0, 8)],
        0x804 | 0x805 | 0x80e | 0x81b | 0x81e | 0x1802 => &[("value", UINT32, 1, 0, 4)],
        0x808 => &[("profile", UINT32, 1, 0, 4), ("level", UINT32, 1, 4, 4)],
        0x1800 | 0x2003 => &[("width", UINT32, 1, 0, 4), ("height", UINT32, 1, 4, 4)],
        0x1809 | 0x180b => COLOR,
        0x1_080c => &[("value", BYTES, 0, 0, 1)],
        0x1_0819 => &[("values", UINT32, 0, 0, 4)],
        0x1_081a => &[("values", UINT64, 0, 0, 8)],
        _ => return None,
    })
}

/// Writes the `StructDescriptor`s of those of `asked` that there are.
pub(super) fn put_structs(p: &mut Parcel, asked: &[u32]) {
    let known: Vec<_> = asked
        .iter()
        .filter_map(|&index| Some((index, fields(index)?)))
        .collect();
    let count = |n: usize| i32::try_from(n).expect("a few");
    p.i32(count(known.len()));
    for (index, fields) in known {
        p.i32(1).parcelable(|p| {
            p.i32(index.cast_signed()).i32(count(fields.len()));
            for &(name, kind, extent, offset, size) in fields {
                p.i32(1).parcelable(|p| {
                    p.i32(1).parcelable(|p| {
                        p.i32(offset).i32(size);
                    });
                    // No structure within, and no names for its values.
                    p.i32(kind).i32(0).i32(extent).string(Some(name)).i32(0);
                });
            }
        });
    }
}

impl Codec {
    pub(super) fn media_type(self) -> &'static str {
        match self {
            Self::Avc => "video/avc",
            Self::Hevc => "video/hevc",
        }
    }

    /// The profiles the Mac's decoder has: H.264's baseline but for what only
    /// it has, main and high, and HEVC's main, and its for still pictures.
    fn profiles(self) -> &'static [u32] {
        match self {
            Self::Avc => &[0x5001, 0x5002, 0x5004, 0x5005, 0x5006],
            Self::Hevc => &[0x6000, 0x6002],
        }
    }

    /// The levels, up to 5.2: HEVC's of both tiers.
    fn levels(self) -> Vec<u32> {
        match self {
            Self::Avc => (0x5000..=0x5010).collect(),
            Self::Hevc => (0x6000..=0x6009).chain(0x6100..=0x6104).collect(),
        }
    }
}

/// What a decoder's params are set to, by number.
#[derive(Debug, Clone)]
pub(super) struct Settings {
    codec: Codec,
    set: BTreeMap<u32, Vec<u8>>,
}

impl Settings {
    pub(super) fn new(codec: Codec) -> Self {
        let text = |text: &str| [text.as_bytes(), &[0]].concat();
        let level = [codec.profiles()[0], *codec.levels().last().expect("some")];
        let set = [
            (0xa000_0801, numbers(&[0x1000f, 0])),
            // A decoder of video, from bytes to pictures.
            (0xa000_0804, numbers(&[1])),
            (0xa000_0805, numbers(&[1])),
            (0x8001_080c, text(codec.media_type())),
            (0x9001_080c, text("video/raw")),
            (0x8200_081b, numbers(&[1])),
            (0x9200_081b, numbers(&[3])),
            (0x4000_080e, numbers(&[0])),
            (OUTPUT_DELAY, numbers(&[8])),
            // Android's own memory, and its graphics buffers.
            (0x4001_0819, numbers(&[0x10])),
            (0x5001_0819, numbers(&[0x11])),
            (POOLS, numbers(&[1, 0])),
            (LEVEL, numbers(&level)),
            (SIZE, numbers(&[320, 240])),
            (MAX_SIZE, numbers(&[320, 240])),
            (INPUT_SIZE, numbers(&[LEAST_INPUT])),
            (CODED_COLORS, numbers(&[0; 4])),
            (DEFAULT_COLORS, numbers(&[0; 4])),
            (COLORS, numbers(&[0; 4])),
            (PIXELS, numbers(&[YCBCR_420_888])),
        ];
        Self {
            codec,
            set: set.into(),
        }
    }

    pub(super) fn get(&self, index: u32) -> Option<&[u8]> {
        self.set.get(&index).map(Vec::as_slice)
    }

    /// Number `at` of param `index`, or 0.
    pub(super) fn number(&self, index: u32, at: usize) -> u32 {
        self.get(index)
            .and_then(|says| number(says, at))
            .unwrap_or(0)
    }

    /// The decoder's own: what a frame made of it.
    pub(super) fn put(&mut self, index: u32, says: Vec<u8>) {
        self.set.insert(index, says);
        self.follow();
    }

    /// Has the params that follow others do so.
    fn follow(&mut self) {
        let size = [0, 1].map(|at| self.number(SIZE, at));
        self.set.insert(MAX_SIZE, numbers(&size));
        // Half of what the picture has decoded.
        let [width, height] = size.map(u64::from);
        let input = u32::try_from(width * height * 3 / 4).unwrap_or(u32::MAX);
        let input = input.max(LEAST_INPUT);
        self.set.insert(INPUT_SIZE, numbers(&[input]));
        let coded = [0, 1, 2, 3].map(|at| match self.number(CODED_COLORS, at) {
            0 => self.number(DEFAULT_COLORS, at),
            coded => coded,
        });
        self.set.insert(COLORS, numbers(&coded));
    }

    /// Sets `index` to what `says`, as far as it may be, and gives whether there
    /// is one.
    fn ask(&mut self, index: u32, says: &[u8]) -> bool {
        let Some(old) = self.set.get(&index) else {
            return false;
        };
        let settable = PARAMS
            .iter()
            .any(|param| param.index == index && param.attributes & 0x40 == 0);
        let fits = match index {
            POOLS => says.len() >= 8 && says.len().is_multiple_of(8),
            LEVEL => {
                let [profile, level] = [0, 1].map(|at| number(says, at).unwrap_or(0));
                self.codec.profiles().contains(&profile) && self.codec.levels().contains(&level)
            }
            SIZE => (0..2).all(|at| number(says, at).is_some_and(|n| (1..=8192).contains(&n))),
            _ => says.len() == old.len(),
        };
        if settable && fits {
            self.set.insert(index, says.to_vec());
            self.follow();
        }
        true
    }

    /// What the field at `offset` of param `index` may be: these, or if none any
    /// number.
    fn may_be(&self, index: u32, offset: i32) -> Vec<u32> {
        // Offsets are from the param's head, of 8 bytes.
        match (index, offset) {
            (LEVEL, 8) => self.codec.profiles().to_vec(),
            (LEVEL, 12) => self.codec.levels(),
            (PIXELS, 8) => vec![YCBCR_420_888],
            _ => Vec::new(),
        }
    }
}

/// What settings a [`Configurable`] has.
#[derive(Debug)]
pub(super) enum Has {
    Decoder(Arc<Mutex<Settings>>),
    /// The store's: programs ask it which heap to get memory from, whichever
    /// codec that is for.
    Heap,
    Nothing,
}

/// `IConfigurable`: whose settings can be read and set.
#[derive(Debug)]
pub(super) struct Configurable {
    name: String,
    has: Has,
}

/// What [`HEAP`] is for memory as `asked`: of the only heap there is.
fn heap(asked: &[u8]) -> Option<Vec<u8>> {
    const NAME: &[u8] = b"system";
    let mut says = asked.to_vec();
    let answer = says.get_mut(HEAP_FLAGS..)?;
    if answer.len() < 4 + NAME.len() + 1 {
        return None;
    }
    answer.fill(0);
    answer[4..][..NAME.len()].copy_from_slice(NAME);
    Some(says)
}

/// `IConfigurable`'s calls.
const CONFIG: u32 = 1;
const GET_ID: u32 = 2;
const GET_NAME: u32 = 3;
const QUERY: u32 = 4;
const QUERY_SUPPORTED_PARAMS: u32 = 5;
const QUERY_SUPPORTED_VALUES: u32 = 6;

impl Configurable {
    pub(super) fn new(name: &str, has: Has) -> Self {
        Self {
            name: name.to_owned(),
            has,
        }
    }

    /// Does `with` with the settings, if there are any.
    fn with<T>(&self, with: impl FnOnce(&mut Settings) -> T) -> Option<T> {
        let Has::Decoder(settings) = &self.has else {
            return None;
        };
        Some(with(
            &mut settings.lock().unwrap_or_else(PoisonError::into_inner),
        ))
    }

    fn config(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let asked = params(r)?;
        let (mut now, mut status) = (Vec::new(), 0);
        for (index, says) in asked {
            let set = match self.has {
                Has::Heap if index == HEAP => heap(says),
                _ => self
                    .with(|settings| {
                        let known = settings.ask(index, says);
                        known.then(|| settings.get(index).unwrap_or_default().to_vec())
                    })
                    .flatten(),
            };
            match set {
                Some(says) => put_param(&mut now, index, &says),
                None => {
                    put_param(&mut now, index, says);
                    status = BAD_INDEX;
                }
            }
        }
        let mut p = Parcel::new();
        p.no_exception().i32(1).parcelable(|p| {
            put_params(p, &now);
            // What failed.
            p.i32(0);
            put_status(p, status);
        });
        Some(p)
    }

    fn query(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let count = r.i32()?.max(0);
        let (mut now, mut status) = (Vec::new(), 0);
        for _ in 0..count {
            let index = r.i32()?.cast_unsigned();
            let says = self.with(|settings| settings.get(index).map(<[u8]>::to_vec));
            match says.flatten() {
                Some(says) => put_param(&mut now, index, &says),
                None => status = BAD_INDEX,
            }
        }
        let mut p = Parcel::new();
        p.no_exception().i32(1).parcelable(|p| {
            put_params(p, &now);
            put_status(p, status);
        });
        Some(p)
    }

    fn supported(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let start = usize::try_from(r.i32()?.cast_unsigned()).ok()?;
        let count = usize::try_from(r.i32()?.cast_unsigned()).ok()?;
        let all: &[Param] = if matches!(self.has, Has::Decoder(_)) {
            &PARAMS
        } else {
            &[]
        };
        let all: Vec<_> = all.iter().skip(start).take(count).collect();
        let mut p = Parcel::new();
        p.no_exception();
        p.i32(i32::try_from(all.len()).ok()?);
        for param in all {
            p.i32(1).parcelable(|p| {
                p.i32(param.index.cast_signed()).i32(param.attributes);
                p.string(Some(param.name));
                p.i32(i32::try_from(param.after.len()).expect("a few"));
                for index in param.after {
                    p.i32(index.cast_signed());
                }
            });
        }
        Some(p)
    }

    fn values(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let mut asked = Vec::new();
        for _ in 0..r.i32()?.max(0) {
            let field = inside(r, |r| {
                inside(r, |r| {
                    let index = r.i32()?.cast_unsigned();
                    Some((index, inside(r, Reader::i32)??))
                })?
            });
            asked.push(field??);
        }
        let mut p = Parcel::new();
        p.no_exception().i32(1).parcelable(|p| {
            p.i32(i32::try_from(asked.len()).expect("no more than were read"));
            for (index, offset) in asked {
                let values = self.with(|settings| {
                    let known = settings.get(index).is_some();
                    known.then(|| settings.may_be(index, offset))
                });
                let values = values.flatten();
                p.i32(1).parcelable(|p| {
                    put_status(p, if values.is_some() { 0 } else { BAD_INDEX });
                    let values = values.unwrap_or_default();
                    if values.is_empty() {
                        // From 0 to the largest in steps of 1.
                        p.i32(1).i32(1).i32(1).parcelable(|p| {
                            p.i64(0).i64(u32::MAX.into()).i64(1).i64(1).i64(1);
                        });
                    } else {
                        p.i32(1).i32(2);
                        p.i32(i32::try_from(values.len()).expect("a few"));
                        for value in values {
                            p.i64(value.into());
                        }
                    }
                });
            }
            put_status(p, 0);
        });
        Some(p)
    }
}

impl HostService for Configurable {
    fn descriptor(&self) -> &str {
        "android.hardware.media.c2.IConfigurable"
    }

    fn version(&self) -> Option<Version> {
        Some(SHARED_VERSION)
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        let mut r = Reader::new(data);
        r.interface_token();
        let reply = match code {
            CONFIG => self.config(&mut r),
            GET_ID => return Parcel::ok(|p| _ = p.i32(0)),
            GET_NAME => return Parcel::ok(|p| _ = p.string(Some(&self.name))),
            QUERY => self.query(&mut r),
            QUERY_SUPPORTED_PARAMS => self.supported(&mut r),
            QUERY_SUPPORTED_VALUES => self.values(&mut r),
            _ => return Err(UNKNOWN_TRANSACTION),
        };
        reply.ok_or(BAD_VALUE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_param_is_set_and_described() {
        for codec in [Codec::Avc, Codec::Hevc] {
            let settings = Settings::new(codec);
            assert_eq!(settings.set.len(), PARAMS.len());
            for param in &PARAMS {
                let says = settings.get(param.index).expect(param.name);
                let fields = fields(param.index & 0x1_ffff).expect(param.name);
                let (_, _, extent, offset, size) = fields[fields.len() - 1];
                let size = usize::try_from(offset + size).unwrap();
                let whole = if extent == 0 {
                    says.len() % size
                } else {
                    says.len() - size
                };
                assert_eq!(whole, 0, "{}", param.name);
            }
        }
    }

    #[test]
    fn settings_follow_what_is_asked() {
        let mut settings = Settings::new(Codec::Avc);
        assert!(settings.ask(SIZE, &numbers(&[3840, 2160])));
        assert_eq!(settings.number(MAX_SIZE, 1), 2160);
        assert_eq!(settings.number(INPUT_SIZE, 0), 3840 * 2160 * 3 / 4);
        // What there is none of, or cannot be, changes nothing.
        assert!(settings.ask(SIZE, &numbers(&[0, 2160])));
        assert_eq!(settings.number(SIZE, 0), 3840);
        assert!(settings.ask(LEVEL, &numbers(&[0x5003, 0x5000])));
        assert_eq!(settings.number(LEVEL, 0), 0x5001);
        assert!(settings.ask(LEVEL, &numbers(&[0x5004, 0x500b])));
        assert_eq!(settings.number(LEVEL, 0), 0x5004);
        assert!(settings.ask(PIXELS, &numbers(&[0x22])));
        assert_eq!(settings.number(PIXELS, 0), YCBCR_420_888);
        assert!(!settings.ask(0x1234, &[]));
        // The stream's own colours, else those of its file.
        settings.ask(DEFAULT_COLORS, &numbers(&[2, 6, 7, 5]));
        settings.put(CODED_COLORS, numbers(&[1, 0, 0, 1]));
        assert_eq!(settings.get(COLORS), Some(&numbers(&[1, 6, 7, 1])[..]));
    }

    #[test]
    fn memory_is_of_the_only_heap() {
        let store = Configurable::new("store", Has::Heap);
        let mut call = Parcel::new();
        call.interface_token(store.descriptor());
        let mut asked = Vec::new();
        put_param(&mut asked, HEAP, &[7; 16 + 32]);
        put_params(&mut call, &asked);
        let reply = store.call(CONFIG, call.data(), crate::testing::SENDER);
        let reply = reply.unwrap();
        let mut r = Reader::new(&reply.data()[4..]);
        let (says, failed, status) = inside(&mut r, |r| {
            let says = params(r)?[0].1.to_vec();
            Some((says, r.i32()?, inside(r, Reader::i32)??))
        })
        .unwrap()
        .unwrap();
        assert_eq!((failed, status), (0, 0));
        // What it is for and its size, no flags, and the name.
        let wanted = [&[7; 12][..], &[0; 4], b"system", &[0; 26]].concat();
        assert_eq!(says, wanted);
        assert_eq!(heap(&[0; 20]), None);
    }

    #[test]
    fn settings_are_read_as_programs_ask_for_them() {
        let settings = Arc::new(Mutex::new(Settings::new(Codec::Hevc)));
        let service = Configurable::new("name", Has::Decoder(settings));
        let mut call = Parcel::new();
        call.interface_token(service.descriptor());
        call.i32(2).i32(LEVEL.cast_signed()).i32(1).i32(0);
        let sender = crate::testing::SENDER;
        let reply = service.call(QUERY, call.data(), sender).unwrap();
        let mut r = Reader::new(reply.data());
        assert_eq!(r.i32(), Some(0));
        let (found, status) = inside(&mut r, |r| {
            let found: Vec<_> = params(r)?.iter().map(|p| (p.0, p.1.to_vec())).collect();
            Some((found, inside(r, Reader::i32)?))
        })
        .unwrap()
        .unwrap();
        assert_eq!(found, [(LEVEL, numbers(&[0x6000, 0x6104]))]);
        assert_eq!(status, Some(BAD_INDEX));
        let name = service.call(GET_NAME, &[], sender).unwrap();
        assert_eq!(
            Reader::new(&name.data()[4..]).string(),
            Some(Some("name".into()))
        );
    }
}
