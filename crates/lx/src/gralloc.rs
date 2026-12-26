//! Graphics buffers, as Android's gralloc has them: how each pixel format
//! lies in memory, and what a buffer tells about itself.
//!
//! A buffer is one memory file: a [`HEADER_SIZE`] header saying what the
//! buffer is, with the metadata programs set; then the pixels, on a page of
//! the Mac's; then the bytes reserved for the client. Every process that
//! imports the buffer maps the whole file, so they share the metadata too.
//! All of it is the guest's to change: the runtime checks what it reads
//! there, and trusts it with nothing beyond that guest's own memory.

use crate::layout::HOST_PAGE_SIZE;

/// The size of the header before the pixels.
pub const HEADER_SIZE: u64 = HOST_PAGE_SIZE;

/// The longest buffer name, with its NUL.
pub const NAME_SIZE: usize = 128;

/// The largest width or height, but for a blob's width.
const MAX_SIDE: u32 = 16384;
/// The most layers.
const MAX_LAYERS: u32 = 2048;
/// The largest buffer, which a signed 32-bit size still counts.
const MAX_SIZE: u64 = 1 << 31;
/// Rows are a multiple of this many bytes, and no longer than that takes:
/// just those that Metal has in an image as wide, so that the GPU draws in
/// buffers, and from them, where they are.
const ROW_SIZE: u32 = 16;

/// The start of each header.
const MAGIC: [u8; 8] = *b"BWBUFFER";
/// Where the metadata programs set starts in the header.
const SLOTS: u64 = 256;

/// `BufferUsage` bits for reading by the CPU, and for writing.
pub const CPU_USAGE: u64 = 0xff;
/// `CAMERA_OUTPUT`, `CAMERA_INPUT`, `VIDEO_ENCODER` and `VIDEO_DECODER`.
const VIDEO_USAGE: u64 = 1 << 16 | 1 << 17 | 1 << 18 | 1 << 22;
/// Every use a buffer in ordinary memory allows: the above, `GPU_TEXTURE`,
/// `GPU_RENDER_TARGET`, `COMPOSER_OVERLAY`, `COMPOSER_CLIENT_TARGET`,
/// `COMPOSER_CURSOR`, `RENDERSCRIPT`, `SENSOR_DIRECT_DATA`,
/// `GPU_DATA_BUFFER`, `HW_IMAGE_ENCODER` and `FRONT_BUFFER`. Not
/// `PROTECTED`, cube maps or mipmaps.
const USAGES: u64 = CPU_USAGE
    | VIDEO_USAGE
    | 1 << 8
    | 1 << 9
    | 1 << 11
    | 1 << 12
    | 1 << 15
    | 1 << 20
    | 1 << 23
    | 1 << 24
    | 1 << 27
    | 1 << 32;

/// `PixelFormat`s.
pub mod format {
    #![allow(missing_docs, reason = "Android's names")]
    pub const RGBA_8888: i32 = 0x1;
    pub const RGBX_8888: i32 = 0x2;
    pub const RGB_888: i32 = 0x3;
    pub const RGB_565: i32 = 0x4;
    pub const BGRA_8888: i32 = 0x5;
    pub const YCRCB_420_SP: i32 = 0x11;
    pub const RGBA_FP16: i32 = 0x16;
    pub const BLOB: i32 = 0x21;
    pub const IMPLEMENTATION_DEFINED: i32 = 0x22;
    pub const YCBCR_420_888: i32 = 0x23;
    pub const RGBA_1010102: i32 = 0x2b;
    pub const YCBCR_P010: i32 = 0x36;
    pub const R_8: i32 = 0x38;
    pub const YV12: i32 = 0x3231_5659;
}

/// `PlaneLayoutComponentType`s.
mod component {
    pub(super) const Y: i64 = 0x1;
    pub(super) const CB: i64 = 0x2;
    pub(super) const CR: i64 = 0x4;
    pub(super) const R: i64 = 0x400;
    pub(super) const G: i64 = 0x800;
    pub(super) const B: i64 = 0x1000;
    pub(super) const RAW: i64 = 0x10_0000;
    pub(super) const A: i64 = 0x4000_0000;
}

/// `StandardMetadataType`s.
pub mod metadata {
    #![allow(missing_docs, reason = "Android's names")]
    pub const BUFFER_ID: i64 = 1;
    pub const NAME: i64 = 2;
    pub const WIDTH: i64 = 3;
    pub const HEIGHT: i64 = 4;
    pub const LAYER_COUNT: i64 = 5;
    pub const PIXEL_FORMAT_REQUESTED: i64 = 6;
    pub const PIXEL_FORMAT_FOURCC: i64 = 7;
    pub const PIXEL_FORMAT_MODIFIER: i64 = 8;
    pub const USAGE: i64 = 9;
    pub const ALLOCATION_SIZE: i64 = 10;
    pub const PROTECTED_CONTENT: i64 = 11;
    pub const COMPRESSION: i64 = 12;
    pub const INTERLACED: i64 = 13;
    pub const CHROMA_SITING: i64 = 14;
    pub const PLANE_LAYOUTS: i64 = 15;
    pub const CROP: i64 = 16;
    pub const DATASPACE: i64 = 17;
    pub const BLEND_MODE: i64 = 18;
    pub const SMPTE2086: i64 = 19;
    pub const CTA861_3: i64 = 20;
    pub const SMPTE2094_40: i64 = 21;
    pub const SMPTE2094_10: i64 = 22;
    pub const STRIDE: i64 = 23;
}

/// The name of the standard metadata types.
pub const STANDARD_METADATA: &str = "android.hardware.graphics.common.StandardMetadataType";

/// Where the pixels of one component lie in a sample: its type, first bit
/// and bits.
type Component = (i64, u32, u32);

/// One plane of a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Plane {
    components: &'static [Component],
    /// From one sample to the next, in bits.
    increment: u32,
    /// How many pixels a sample covers, across and down.
    subsampling: u32,
}

/// A pixel format, as budwood lays it out.
#[derive(Debug, PartialEq, Eq)]
struct Format {
    /// Its DRM name.
    fourcc: [u8; 4],
    planes: Vec<Plane>,
}

/// The format of buffers requested as `requested` for `usage`.
fn format_of(requested: i32, usage: u64) -> Option<Format> {
    use component::{A, B, CB, CR, G, R, RAW, Y};
    const fn whole(components: &'static [Component], increment: u32) -> Plane {
        Plane {
            components,
            increment,
            subsampling: 1,
        }
    }
    const fn half(components: &'static [Component], increment: u32) -> Plane {
        Plane {
            components,
            increment,
            subsampling: 2,
        }
    }
    const LUMA: Plane = whole(&[(Y, 0, 8)], 8);
    let requested = match requested {
        format::IMPLEMENTATION_DEFINED if usage & VIDEO_USAGE != 0 => format::YCBCR_420_888,
        format::IMPLEMENTATION_DEFINED => format::RGBA_8888,
        other => other,
    };
    let (fourcc, planes): (&[u8; 4], Vec<Plane>) = match requested {
        format::RGBA_8888 => (
            b"AB24",
            vec![whole(&[(R, 0, 8), (G, 8, 8), (B, 16, 8), (A, 24, 8)], 32)],
        ),
        format::RGBX_8888 => (
            b"XB24",
            vec![whole(&[(R, 0, 8), (G, 8, 8), (B, 16, 8)], 32)],
        ),
        format::BGRA_8888 => (
            b"AR24",
            vec![whole(&[(B, 0, 8), (G, 8, 8), (R, 16, 8), (A, 24, 8)], 32)],
        ),
        format::RGB_888 => (
            b"BG24",
            vec![whole(&[(R, 0, 8), (G, 8, 8), (B, 16, 8)], 24)],
        ),
        format::RGB_565 => (
            b"RG16",
            vec![whole(&[(B, 0, 5), (G, 5, 6), (R, 11, 5)], 16)],
        ),
        format::RGBA_FP16 => (
            b"AB4H",
            vec![whole(
                &[(R, 0, 16), (G, 16, 16), (B, 32, 16), (A, 48, 16)],
                64,
            )],
        ),
        format::RGBA_1010102 => (
            b"AB30",
            vec![whole(
                &[(R, 0, 10), (G, 10, 10), (B, 20, 10), (A, 30, 2)],
                32,
            )],
        ),
        format::R_8 => (b"R8  ", vec![whole(&[(R, 0, 8)], 8)]),
        format::BLOB => (b"R8  ", vec![whole(&[(RAW, 0, 8)], 8)]),
        format::YCBCR_420_888 => (b"NV12", vec![LUMA, half(&[(CB, 0, 8), (CR, 8, 8)], 16)]),
        format::YCRCB_420_SP => (b"NV21", vec![LUMA, half(&[(CR, 0, 8), (CB, 8, 8)], 16)]),
        format::YV12 => (
            b"YV12",
            vec![LUMA, half(&[(CR, 0, 8)], 8), half(&[(CB, 0, 8)], 8)],
        ),
        format::YCBCR_P010 => (
            b"P010",
            vec![
                whole(&[(Y, 6, 10)], 16),
                half(&[(CB, 6, 10), (CR, 22, 10)], 32),
            ],
        ),
        _ => return None,
    };
    Some(Format {
        fourcc: *fourcc,
        planes,
    })
}

/// What a client asks for (`BufferDescriptorInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Its name, for debugging: at most [`NAME_SIZE`] bytes, up to a NUL.
    pub name: Vec<u8>,
    /// Its width in pixels.
    pub width: i32,
    /// Its height in pixels.
    pub height: i32,
    /// How many images it holds.
    pub layers: i32,
    /// Its `PixelFormat`.
    pub format: i32,
    /// Its `BufferUsage` bits.
    pub usage: u64,
    /// How many bytes it reserves for the client.
    pub reserved: u64,
}

/// Why there can be no such buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No buffer is like that, such as one without pixels.
    Bad,
    /// budwood has none.
    Unsupported,
}

/// A buffer, as its header describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Buffer {
    /// Which buffer it is: no other has the number.
    pub id: u64,
    /// What was asked for.
    pub descriptor: Descriptor,
}

/// Where one plane of a buffer lies, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Placed {
    plane: Plane,
    offset: u64,
    stride: u64,
    width: u64,
    height: u64,
}

/// Where one part of each pixel's colour lies in a buffer, in bytes: the first
/// of it, and how far it is to the next row and to the next in the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Samples {
    /// From the first pixel of the buffer.
    pub offset: usize,
    /// To the next row.
    pub stride: usize,
    /// To the next in the row.
    pub step: usize,
}

impl Buffer {
    /// Where a video's picture has how bright each pixel is, and how blue and
    /// how red each two by two are: the upper 8 bits of each. None for a
    /// buffer of another format.
    pub fn video(&self) -> Option<[Samples; 3]> {
        let planes = self.planes();
        let find = |kind| {
            planes.iter().find_map(|placed| {
                let mut components = placed.plane.components.iter();
                let &(_, first, bits) = components.find(|component| component.0 == kind)?;
                Some(Samples {
                    offset: usize::try_from(placed.offset).ok()? + (first + bits - 8) as usize / 8,
                    stride: usize::try_from(placed.stride).ok()?,
                    step: placed.plane.increment as usize / 8,
                })
            })
        };
        Some([
            find(component::Y)?,
            find(component::CB)?,
            find(component::CR)?,
        ])
    }

    /// Buffer number `id`, as `descriptor` asks for it, if there can be one.
    pub fn new(id: u64, descriptor: Descriptor) -> Result<Self, Refusal> {
        let d = &descriptor;
        let side = |n: i32| u32::try_from(n).ok().filter(|&n| n > 0).ok_or(Refusal::Bad);
        let (width, height, layers) = (side(d.width)?, side(d.height)?, side(d.layers)?);
        let blob = d.format == format::BLOB;
        if blob && height != 1 {
            return Err(Refusal::Bad);
        }
        if d.usage & !USAGES != 0
            || format_of(d.format, d.usage).is_none()
            || (width > MAX_SIDE && !blob)
            || height > MAX_SIDE
            || layers > MAX_LAYERS
        {
            return Err(Refusal::Unsupported);
        }
        let buffer = Self { id, descriptor };
        let pixels = buffer.pixels_size();
        if pixels > MAX_SIZE || buffer.descriptor.reserved > MAX_SIZE {
            return Err(Refusal::Unsupported);
        }
        Ok(buffer)
    }

    fn format(&self) -> Format {
        format_of(self.descriptor.format, self.descriptor.usage).expect("checked when made")
    }

    /// From one row to the next, in pixels; a blob has one row.
    pub fn stride(&self) -> u32 {
        let width = self.descriptor.width.unsigned_abs();
        if self.descriptor.format == format::BLOB {
            return width;
        }
        // As few pixels as are whole in that many bytes. Those of other planes
        // follow from the first's.
        width.next_multiple_of(ROW_SIZE >> (self.format().planes[0].increment / 8).trailing_zeros())
    }

    /// Where the first layer's planes lie, one after the other.
    fn planes(&self) -> Vec<Placed> {
        let mut offset = 0;
        let mut placed = Vec::new();
        for plane in self.format().planes {
            let sub = u64::from(plane.subsampling);
            let stride = u64::from(self.stride()) / sub * u64::from(plane.increment) / 8;
            let plane = Placed {
                plane,
                offset,
                stride: if sub == 1 {
                    stride
                } else {
                    stride.next_multiple_of(ROW_SIZE.into())
                },
                width: u64::from(self.descriptor.width.unsigned_abs()).div_ceil(sub),
                height: u64::from(self.descriptor.height.unsigned_abs()).div_ceil(sub),
            };
            offset += plane.stride * plane.height;
            placed.push(plane);
        }
        placed
    }

    /// Of each plane, where it starts and the bytes in each of its rows.
    pub fn rows(&self) -> Vec<(u64, u64)> {
        let planes = self.planes();
        planes.iter().map(|p| (p.offset, p.stride)).collect()
    }

    /// The size of every layer's pixels.
    fn pixels_size(&self) -> u64 {
        let layer: u64 = self.planes().iter().map(|p| p.stride * p.height).sum();
        layer * u64::from(self.descriptor.layers.unsigned_abs())
    }

    /// Where the bytes reserved for the client start in its file.
    pub fn reserved_offset(&self) -> u64 {
        HEADER_SIZE + self.pixels_size().next_multiple_of(HOST_PAGE_SIZE)
    }

    /// The size of its file.
    pub fn file_size(&self) -> u64 {
        (self.reserved_offset() + self.descriptor.reserved).next_multiple_of(HOST_PAGE_SIZE)
    }

    /// The start of its header, before any metadata is set.
    pub fn header(&self) -> [u8; HEADER_LEN] {
        let d = &self.descriptor;
        let mut name = [0; NAME_SIZE];
        let len = d.name.len().min(NAME_SIZE - 1);
        name[..len].copy_from_slice(&d.name[..len]);
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend(MAGIC);
        header.extend(self.id.to_le_bytes());
        for field in [d.width, d.height, d.layers, d.format] {
            header.extend(field.to_le_bytes());
        }
        header.extend(d.usage.to_le_bytes());
        header.extend(d.reserved.to_le_bytes());
        header.extend(name);
        header.try_into().expect("the fields' size")
    }

    /// The buffer whose header starts with `header`, if it is one.
    pub fn parse(header: &[u8; HEADER_LEN]) -> Option<Self> {
        let long = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().expect("eight"));
        let int = |at: usize| i32::from_le_bytes(header[at..at + 4].try_into().expect("four"));
        if header[..8] != MAGIC {
            return None;
        }
        let name = &header[48..];
        let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let descriptor = Descriptor {
            name: name[..len].to_vec(),
            width: int(16),
            height: int(20),
            layers: int(24),
            format: int(28),
            usage: long(32),
            reserved: long(40),
        };
        Self::new(long(8), descriptor).ok()
    }

    /// What metadata of standard type `kind` says before any is set, or for
    /// what cannot be: its encoded value, empty for an optional one unset,
    /// or `None` if there is no such type.
    pub fn metadata(&self, kind: i64) -> Option<Vec<u8>> {
        let d = &self.descriptor;
        let mut value = Vec::new();
        match kind {
            metadata::BUFFER_ID => value.extend(self.id.to_le_bytes()),
            metadata::NAME => put_bytes(&mut value, &d.name),
            metadata::WIDTH => put_long(&mut value, d.width.into()),
            metadata::HEIGHT => put_long(&mut value, d.height.into()),
            metadata::LAYER_COUNT => put_long(&mut value, d.layers.into()),
            metadata::PIXEL_FORMAT_REQUESTED => value.extend(d.format.to_le_bytes()),
            metadata::PIXEL_FORMAT_FOURCC => value.extend(self.format().fourcc),
            // Linear.
            metadata::PIXEL_FORMAT_MODIFIER | metadata::PROTECTED_CONTENT => {
                put_long(&mut value, 0);
            }
            metadata::USAGE => value.extend(d.usage.to_le_bytes()),
            metadata::ALLOCATION_SIZE => value.extend(self.file_size().to_le_bytes()),
            metadata::COMPRESSION => put_extendable(&mut value, "Compression", 0),
            metadata::INTERLACED => put_extendable(&mut value, "Interlaced", 0),
            metadata::CHROMA_SITING => {
                // None, or between the pixels.
                let siting = if self.format().planes.len() > 1 { 2 } else { 0 };
                put_extendable(&mut value, "ChromaSiting", siting);
            }
            metadata::PLANE_LAYOUTS => self.put_plane_layouts(&mut value),
            metadata::CROP => {
                // All of each plane.
                let planes = self.format().planes.len();
                put_count(&mut value, planes);
                for _ in 0..planes {
                    for side in [0, 0, d.width, d.height] {
                        value.extend(side.to_le_bytes());
                    }
                }
            }
            // Unknown, and invalid.
            metadata::DATASPACE | metadata::BLEND_MODE => value.extend(0i32.to_le_bytes()),
            metadata::SMPTE2086
            | metadata::CTA861_3
            | metadata::SMPTE2094_40
            | metadata::SMPTE2094_10 => {}
            metadata::STRIDE => value.extend(self.stride().to_le_bytes()),
            _ => return None,
        }
        Some(value)
    }

    fn put_plane_layouts(&self, value: &mut Vec<u8>) {
        let planes = self.planes();
        put_count(value, planes.len());
        for p in &planes {
            put_count(value, p.plane.components.len());
            for &(kind, offset, size) in p.plane.components {
                put_extendable(value, "PlaneLayoutComponentType", kind);
                put_long(value, offset.into());
                put_long(value, size.into());
            }
            let sub = u64::from(p.plane.subsampling);
            for field in [
                p.offset,
                p.plane.increment.into(),
                p.stride,
                p.width,
                p.height,
                p.stride * p.height,
                sub,
                sub,
            ] {
                value.extend(field.to_le_bytes());
            }
        }
    }
}

/// The size of the part of the header that never changes.
pub const HEADER_LEN: usize = 48 + NAME_SIZE;

fn put_long(value: &mut Vec<u8>, long: i64) {
    value.extend(long.to_le_bytes());
}

fn put_count(value: &mut Vec<u8>, count: usize) {
    value.extend((count as u64).to_le_bytes());
}

fn put_bytes(value: &mut Vec<u8>, bytes: &[u8]) {
    put_count(value, bytes.len());
    value.extend(bytes);
}

/// An `ExtendableType` of Android's own enum `name`.
fn put_extendable(value: &mut Vec<u8>, name: &str, kind: i64) {
    let name = ["android.hardware.graphics.common.", name].concat();
    put_bytes(value, name.as_bytes());
    put_long(value, kind);
}

/// Metadata as programs pass it: its type's name and number, then `value`.
/// An optional value that is unset is nothing at all.
pub fn encode(kind: i64, value: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    if !value.is_empty() {
        put_bytes(&mut encoded, STANDARD_METADATA.as_bytes());
        put_long(&mut encoded, kind);
        encoded.extend(value);
    }
    encoded
}

/// The value in `encoded` metadata, if it is of standard type `kind`.
pub fn decode(kind: i64, encoded: &[u8]) -> Option<&[u8]> {
    if encoded.is_empty() {
        return Some(encoded);
    }
    let mut start = Vec::new();
    put_bytes(&mut start, STANDARD_METADATA.as_bytes());
    put_long(&mut start, kind);
    encoded.strip_prefix(start.as_slice())
}

/// Where the header keeps the value of a type programs can set: its length
/// in four bytes, 0 while it is unset, then its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    kind: i64,
    /// Where it starts in the header.
    pub offset: u64,
    /// The longest value.
    pub capacity: usize,
}

/// The largest dynamic HDR metadata kept.
const DYNAMIC: usize = 4096;
/// The longest encoded metadata a program can set.
pub const MAX_ENCODED: usize = 8 + STANDARD_METADATA.len() + 8 + 8 + DYNAMIC;

/// The types programs can set, and their values' longest lengths: up to
/// three planes' crops, `Smpte2086`'s ten floats, `Cta861_3`'s two, and the
/// two formats of dynamic HDR metadata.
const SETTABLE: [(i64, usize); 7] = [
    (metadata::DATASPACE, 4),
    (metadata::BLEND_MODE, 4),
    (metadata::CROP, 8 + 3 * 16),
    (metadata::SMPTE2086, 40),
    (metadata::CTA861_3, 8),
    (metadata::SMPTE2094_40, 8 + DYNAMIC),
    (metadata::SMPTE2094_10, 8 + DYNAMIC),
];

impl Slot {
    /// The slot of type `kind`, or `None` if programs cannot set it.
    pub fn of(kind: i64) -> Option<Self> {
        let mut offset = SLOTS;
        for (other, capacity) in SETTABLE {
            if other == kind {
                return Some(Self {
                    kind,
                    offset,
                    capacity,
                });
            }
            offset += 4 + capacity as u64;
        }
        None
    }

    /// Whether `value` is one of this type's.
    pub fn takes(&self, value: &[u8]) -> bool {
        let counted = |size: u64| {
            value.first_chunk::<8>().is_some_and(|&count| {
                let bytes = u64::from_le_bytes(count).checked_mul(size);
                bytes == Some(value.len() as u64 - 8)
            })
        };
        value.len() <= self.capacity
            && match self.kind {
                metadata::CROP => counted(16),
                metadata::DATASPACE | metadata::BLEND_MODE => value.len() == self.capacity,
                metadata::SMPTE2086 | metadata::CTA861_3 => {
                    value.is_empty() || value.len() == self.capacity
                }
                _ => value.is_empty() || counted(1),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(format: i32, width: i32, height: i32) -> Descriptor {
        Descriptor {
            name: b"test".to_vec(),
            width,
            height,
            layers: 1,
            format,
            usage: 0x33,
            reserved: 0,
        }
    }

    fn buffer(format: i32, width: i32, height: i32) -> Buffer {
        Buffer::new(7, descriptor(format, width, height)).unwrap()
    }

    /// The offset, stride and height of each plane.
    fn planes(format: i32, width: i32, height: i32) -> Vec<(u64, u64, u64)> {
        let planes = buffer(format, width, height).planes();
        planes
            .iter()
            .map(|p| (p.offset, p.stride, p.height))
            .collect()
    }

    #[test]
    fn planes_follow_one_another() {
        use format::*;
        assert_eq!(planes(RGBA_8888, 100, 10), [(0, 100 * 4, 10)]);
        assert_eq!(planes(RGBA_8888, 101, 10), [(0, 104 * 4, 10)]);
        assert_eq!(planes(R_8, 17, 10), [(0, 32, 10)]);
        assert_eq!(planes(RGB_888, 64, 10), [(0, 64 * 3, 10)]);
        assert_eq!(planes(RGB_888, 65, 10), [(0, 80 * 3, 10)]);
        assert_eq!(planes(RGB_565, 65, 10), [(0, 72 * 2, 10)]);
        assert_eq!(planes(RGBA_FP16, 1, 1), [(0, 2 * 8, 1)]);
        assert_eq!(planes(BLOB, 1001, 1), [(0, 1001, 1)]);
        // Half a pixel's row and column still take a sample.
        let y = 112 * 11;
        assert_eq!(planes(YCBCR_420_888, 101, 11), [(0, 112, 11), (y, 112, 6)]);
        assert_eq!(planes(YCBCR_P010, 101, 11), [(0, 208, 11), (2288, 208, 6)]);
        // As Android has it: the rows of every plane are of 16 bytes each.
        assert_eq!(
            planes(YV12, 101, 11),
            [(0, 112, 11), (y, 64, 6), (y + 64 * 6, 64, 6)]
        );
        assert_eq!(buffer(YV12, 101, 11).planes()[1].width, 51);
    }

    #[test]
    fn a_videos_parts_are_where_its_format_has_them() {
        let video = |format| {
            let asked = descriptor(format, 100, 5);
            let samples = Buffer::new(1, asked).unwrap().video()?;
            Some(samples.map(|s| (s.offset, s.stride, s.step)))
        };
        // Rows of 112 pixels, but of 104 in 16 bits: five of them, and three of
        // each two by two.
        for (format, parts) in [
            (
                format::YCBCR_420_888,
                [(0, 112, 1), (560, 112, 2), (561, 112, 2)],
            ),
            (
                format::YCRCB_420_SP,
                [(0, 112, 1), (561, 112, 2), (560, 112, 2)],
            ),
            (format::YV12, [(0, 112, 1), (752, 64, 1), (560, 64, 1)]),
            (
                format::YCBCR_P010,
                [(1, 208, 2), (1041, 208, 4), (1043, 208, 4)],
            ),
        ] {
            assert_eq!(video(format), Some(parts), "{format:x}");
        }
        for format in [format::RGBA_8888, format::RGB_565, format::R_8] {
            assert_eq!(video(format), None, "{format:x}");
        }
    }

    #[test]
    fn every_formats_components_fit_its_samples() {
        for (requested, fourcc) in [
            (format::RGBA_8888, b"AB24"),
            (format::RGBX_8888, b"XB24"),
            (format::BGRA_8888, b"AR24"),
            (format::RGB_888, b"BG24"),
            (format::RGB_565, b"RG16"),
            (format::RGBA_FP16, b"AB4H"),
            (format::RGBA_1010102, b"AB30"),
            (format::R_8, b"R8  "),
            (format::BLOB, b"R8  "),
            (format::YCBCR_420_888, b"NV12"),
            (format::YCRCB_420_SP, b"NV21"),
            (format::YV12, b"YV12"),
            (format::YCBCR_P010, b"P010"),
        ] {
            let found = format_of(requested, 0).unwrap();
            assert_eq!(&found.fourcc, fourcc);
            for plane in &found.planes {
                let mut used = 0u64;
                for &(_, offset, size) in plane.components {
                    let bits = ((1u64 << size) - 1) << offset;
                    assert_eq!(used & bits, 0, "{requested:#x} overlaps");
                    used |= bits;
                    assert!(offset + size <= plane.increment);
                }
            }
        }
        // The maker picks: what cameras and codecs use, or what others do.
        let any = |usage| format_of(format::IMPLEMENTATION_DEFINED, usage).unwrap();
        assert_eq!(&any(1 << 8).fourcc, b"AB24");
        for video in [16, 17, 18, 22] {
            assert_eq!(&any(1 << video).fourcc, b"NV12");
        }
    }

    #[test]
    fn a_file_has_its_header_then_pixels_then_the_clients() {
        let mut asked = descriptor(format::RGBA_8888, 64, 64);
        let one = Buffer::new(1, asked.clone()).unwrap();
        assert_eq!(one.reserved_offset(), 32768);
        assert_eq!(one.file_size(), 32768);
        asked.layers = 3;
        asked.reserved = 1;
        let more = Buffer::new(1, asked).unwrap();
        assert_eq!(more.reserved_offset(), 4 * 16384);
        assert_eq!(more.file_size(), 5 * 16384);
        // The slots end within the header.
        let last = Slot::of(metadata::SMPTE2094_10).unwrap();
        assert!(last.offset + 4 + last.capacity as u64 <= HEADER_SIZE);
        assert!(HEADER_LEN as u64 <= SLOTS);
        assert_eq!(Slot::of(metadata::DATASPACE).unwrap().offset, 256);
        assert_eq!(Slot::of(metadata::BLEND_MODE).unwrap().offset, 264);
        assert_eq!(Slot::of(metadata::CROP).unwrap().offset, 272);
        assert_eq!(Slot::of(metadata::WIDTH), None);
    }

    #[test]
    fn a_header_says_what_the_buffer_is() {
        let mut asked = descriptor(format::YV12, 33, 44);
        asked.layers = 2;
        asked.reserved = 5;
        asked.name = vec![b'n'; 200];
        let made = Buffer::new(99, asked.clone()).unwrap();
        let mut header = made.header();
        asked.name.truncate(127);
        let read = Buffer::parse(&header).unwrap();
        assert_eq!((read.id, &read.descriptor), (99, &asked));
        // Whatever a program writes there is no more than a buffer.
        header[16] = 0;
        assert_eq!(Buffer::parse(&header), None);
        header[16] = 1;
        assert!(Buffer::parse(&header).is_some());
        header[0] ^= 1;
        assert_eq!(Buffer::parse(&header), None);
    }

    #[test]
    fn some_buffers_cannot_be() {
        let refused = |change: fn(&mut Descriptor)| {
            let mut asked = descriptor(format::RGBA_8888, 64, 64);
            change(&mut asked);
            Buffer::new(1, asked).err()
        };
        let (bad, unsupported) = (Some(Refusal::Bad), Some(Refusal::Unsupported));
        assert_eq!(refused(|_| {}), None);
        assert_eq!(refused(|d| d.width = 0), bad);
        assert_eq!(refused(|d| d.height = -1), bad);
        assert_eq!(refused(|d| d.layers = 0), bad);
        assert_eq!(refused(|d| d.format = format::BLOB), bad, "of many rows");
        assert_eq!(refused(|d| d.width = 16384), None);
        assert_eq!(refused(|d| d.width = 16385), unsupported);
        assert_eq!(refused(|d| d.height = 16384), None);
        assert_eq!(refused(|d| d.height = 16385), unsupported);
        assert_eq!(refused(|d| d.layers = 2048), None);
        assert_eq!(refused(|d| d.layers = 2049), unsupported);
        assert_eq!(refused(|d| d.format = 0x30), unsupported, "depth");
        assert_eq!(refused(|d| d.usage |= 1 << 14), unsupported, "protected");
        assert_eq!(refused(|d| d.reserved = 1 << 31), None);
        assert_eq!(refused(|d| d.reserved = (1 << 31) + 1), unsupported);
        for usage in [8, 9, 11, 12, 15, 16, 17, 18, 20, 22, 23, 24, 27, 32] {
            let mut asked = descriptor(format::RGBA_8888, 64, 64);
            asked.usage |= 1 << usage;
            assert!(Buffer::new(1, asked).is_ok(), "bit {usage}");
        }
        let blob = |width| Buffer::new(1, descriptor(format::BLOB, width, 1)).err();
        assert_eq!(blob(1 << 20), None);
        assert_eq!(blob(i32::MAX), None);
        let large = |layers| {
            let mut asked = descriptor(format::RGBA_8888, 16384, 16384);
            asked.layers = layers;
            Buffer::new(1, asked).err()
        };
        assert_eq!((large(2), large(3)), (None, unsupported));
    }

    fn longs(value: &[u8]) -> Vec<i64> {
        let (longs, rest) = value.as_chunks::<8>();
        assert!(rest.is_empty());
        longs.iter().map(|&l| i64::from_le_bytes(l)).collect()
    }

    #[test]
    fn metadata_describes_the_buffer() {
        let mut asked = descriptor(format::RGBA_8888, 100, 50);
        asked.layers = 2;
        let b = Buffer::new(7, asked).unwrap();
        let long = |kind| longs(&b.metadata(kind).unwrap())[..].to_vec();
        let int = |kind| i32::from_le_bytes(b.metadata(kind).unwrap()[..].try_into().unwrap());
        assert_eq!(long(metadata::BUFFER_ID), [7]);
        assert_eq!(long(metadata::WIDTH), [100]);
        assert_eq!(long(metadata::HEIGHT), [50]);
        assert_eq!(long(metadata::LAYER_COUNT), [2]);
        assert_eq!(long(metadata::USAGE), [0x33]);
        assert_eq!(long(metadata::PIXEL_FORMAT_MODIFIER), [0]);
        assert_eq!(long(metadata::PROTECTED_CONTENT), [0]);
        assert_eq!(long(metadata::ALLOCATION_SIZE), [49152 + 16384]);
        assert_eq!(int(metadata::PIXEL_FORMAT_REQUESTED), format::RGBA_8888);
        assert_eq!(int(metadata::STRIDE), 100);
        assert_eq!(int(metadata::DATASPACE), 0);
        assert_eq!(int(metadata::BLEND_MODE), 0);
        assert_eq!(b.metadata(metadata::PIXEL_FORMAT_FOURCC).unwrap(), b"AB24");
        assert_eq!(
            b.metadata(metadata::NAME).unwrap(),
            b"\x04\0\0\0\0\0\0\0test"
        );
        for unset in [19, 20, 21, 22] {
            assert_eq!(b.metadata(unset).unwrap(), b"");
        }
        assert_eq!(b.metadata(0), None);
        assert_eq!(b.metadata(24), None);
        let crop = b.metadata(metadata::CROP).unwrap();
        assert_eq!(longs(&crop), [1, 0, 100 | 50 << 32]);
    }

    #[test]
    fn types_with_names_say_whose_they_are() {
        let named = |b: &Buffer, kind| {
            let value = b.metadata(kind).unwrap();
            let len = usize::from(value[0]);
            let name = String::from_utf8(value[8..8 + len].to_vec()).unwrap();
            (name, longs(&value[8 + len..])[0])
        };
        let rgba = buffer(format::RGBA_8888, 1, 1);
        let yuv = buffer(format::YV12, 1, 1);
        let common = |name: &str| ["android.hardware.graphics.common.", name].concat();
        assert_eq!(
            named(&rgba, metadata::COMPRESSION),
            (common("Compression"), 0)
        );
        assert_eq!(
            named(&rgba, metadata::INTERLACED),
            (common("Interlaced"), 0)
        );
        let siting = common("ChromaSiting");
        assert_eq!(named(&rgba, metadata::CHROMA_SITING), (siting.clone(), 0));
        assert_eq!(named(&yuv, metadata::CHROMA_SITING), (siting, 2));
    }

    #[test]
    fn plane_layouts_are_as_android_reads_them() {
        let value = buffer(format::YCBCR_420_888, 100, 50)
            .metadata(metadata::PLANE_LAYOUTS)
            .unwrap();
        let name = "android.hardware.graphics.common.PlaneLayoutComponentType";
        let mut expected = Vec::new();
        let mut plane = |components: &[[i64; 3]], fields: [i64; 8]| {
            put_count(&mut expected, components.len());
            for &[kind, offset, size] in components {
                put_bytes(&mut expected, name.as_bytes());
                for field in [kind, offset, size] {
                    put_long(&mut expected, field);
                }
            }
            for field in fields {
                put_long(&mut expected, field);
            }
        };
        plane(&[[1, 0, 8]], [0, 8, 112, 100, 50, 5600, 1, 1]);
        plane(&[[2, 0, 8], [4, 8, 8]], [5600, 16, 112, 50, 25, 2800, 2, 2]);
        assert_eq!(value[..8], 2u64.to_le_bytes());
        assert_eq!(value[8..], expected);
        // Red, green, blue, alpha and raw bytes, by Android's numbers.
        let kinds = |format| {
            let planes = buffer(format, 1, 1).planes();
            let kinds = planes[0].plane.components.iter().map(|c| c.0);
            kinds.collect::<Vec<_>>()
        };
        assert_eq!(kinds(format::RGBA_8888), [1024, 2048, 4096, 1_073_741_824]);
        assert_eq!(kinds(format::BLOB), [1_048_576]);
    }

    #[test]
    fn metadata_names_its_type() {
        let encoded = encode(metadata::DATASPACE, &[1, 2, 3, 4]);
        assert_eq!(encoded.len(), 8 + 53 + 8 + 4);
        assert_eq!(encoded[8..61], *STANDARD_METADATA.as_bytes());
        assert_eq!(
            decode(metadata::DATASPACE, &encoded),
            Some(&[1, 2, 3, 4][..])
        );
        assert_eq!(decode(metadata::BLEND_MODE, &encoded), None);
        // Unset.
        assert_eq!(encode(metadata::CTA861_3, &[]), []);
        assert_eq!(decode(metadata::CTA861_3, &[]), Some(&[][..]));
        assert_eq!(MAX_ENCODED, 8 + 53 + 8 + 8 + 4096);
    }

    #[test]
    fn a_slot_takes_its_types_values() {
        let takes = |kind, len: usize, count: u8| {
            let mut value = vec![0; len];
            if let Some(first) = value.first_mut() {
                *first = count;
            }
            Slot::of(kind).unwrap().takes(&value)
        };
        for (kind, len) in [(17, 4), (18, 4), (19, 40), (20, 8)] {
            assert!(takes(kind, len, 0), "{kind}");
            assert!(!takes(kind, len - 1, 0), "{kind}");
            assert!(!takes(kind, len + 1, 0), "{kind}");
            assert_eq!(takes(kind, 0, 0), kind > 18, "{kind} unset");
        }
        assert!(takes(16, 8, 0));
        assert!(takes(16, 8 + 3 * 16, 3));
        assert!(!takes(16, 8 + 4 * 16, 4));
        assert!(!takes(16, 8 + 2 * 16, 3));
        assert!(!takes(16, 0, 0) && !takes(16, 7, 0));
        for kind in [21, 22] {
            assert!(takes(kind, 0, 0) && takes(kind, 11, 3));
            assert!(!takes(kind, 10, 3) && !takes(kind, 7, 0));
        }
    }
}
