//! macOS's VideoToolbox, which decodes with the Mac's own video decoder.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::ptr::{NonNull, null, null_mut};
use std::sync::mpsc::Sender;

use lx::gralloc::Buffer;
use lx::shared::HostMapping;

use super::stream::Codec;

type Status = i32;
type Ref = *const c_void;

/// `CMTime`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Time {
    value: i64,
    scale: i32,
    flags: u32,
    epoch: i64,
}

type Output = unsafe extern "C" fn(*mut c_void, *mut c_void, Status, u32, Ref, Time, Time);

/// `VTDecompressionOutputCallbackRecord`.
#[repr(C)]
struct Record {
    output: Output,
    context: *mut c_void,
}

/// `CMVideoDimensions`.
#[repr(C)]
struct Dimensions {
    width: i32,
    height: i32,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    static kCFBooleanTrue: Ref;
    fn CFRetain(object: Ref) -> Ref;
    fn CFRelease(object: *mut c_void);
    fn CFNumberCreate(allocator: Ref, kind: isize, value: *const c_void) -> Ref;
    fn CFDictionaryCreate(
        allocator: Ref,
        keys: *const Ref,
        values: *const Ref,
        count: isize,
        key_calls: *const c_void,
        value_calls: *const c_void,
    ) -> Ref;
    fn CFStringGetCString(string: Ref, to: *mut c_char, size: isize, encoding: u32) -> u8;
    fn CFGetTypeID(object: Ref) -> usize;
    fn CFStringGetTypeID() -> usize;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    static kCMFormatDescriptionExtension_ColorPrimaries: Ref;
    static kCMFormatDescriptionExtension_TransferFunction: Ref;
    static kCMFormatDescriptionExtension_YCbCrMatrix: Ref;
    static kCMFormatDescriptionExtension_FullRangeVideo: Ref;
    fn CMVideoFormatDescriptionCreateFromH264ParameterSets(
        allocator: Ref,
        count: usize,
        sets: *const *const u8,
        sizes: *const usize,
        length_size: c_int,
        format: *mut Ref,
    ) -> Status;
    fn CMVideoFormatDescriptionCreateFromHEVCParameterSets(
        allocator: Ref,
        count: usize,
        sets: *const *const u8,
        sizes: *const usize,
        length_size: c_int,
        extensions: Ref,
        format: *mut Ref,
    ) -> Status;
    fn CMVideoFormatDescriptionGetDimensions(format: Ref) -> Dimensions;
    fn CMFormatDescriptionGetExtension(format: Ref, key: Ref) -> Ref;
    fn CMBlockBufferCreateWithMemoryBlock(
        allocator: Ref,
        memory: *mut c_void,
        len: usize,
        block_allocator: Ref,
        source: *const c_void,
        offset: usize,
        data_len: usize,
        flags: u32,
        block: *mut Ref,
    ) -> Status;
    fn CMBlockBufferReplaceDataBytes(
        from: *const c_void,
        block: Ref,
        offset: usize,
        len: usize,
    ) -> Status;
    fn CMSampleBufferCreateReady(
        allocator: Ref,
        block: Ref,
        format: Ref,
        samples: isize,
        timings: isize,
        timing: *const c_void,
        sizes: isize,
        size: *const usize,
        sample: *mut Ref,
    ) -> Status;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: Ref;
    fn CVPixelBufferLockBaseAddress(buffer: Ref, flags: u64) -> Status;
    fn CVPixelBufferUnlockBaseAddress(buffer: Ref, flags: u64) -> Status;
    fn CVPixelBufferGetPlaneCount(buffer: Ref) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(buffer: Ref, plane: usize) -> *const u8;
    fn CVPixelBufferGetBytesPerRowOfPlane(buffer: Ref, plane: usize) -> usize;
    fn CVPixelBufferGetWidth(buffer: Ref) -> usize;
    fn CVPixelBufferGetHeight(buffer: Ref) -> usize;
}

#[link(name = "VideoToolbox", kind = "framework")]
unsafe extern "C" {
    fn VTDecompressionSessionCreate(
        allocator: Ref,
        format: Ref,
        specification: Ref,
        attributes: Ref,
        output: *const Record,
        session: *mut Ref,
    ) -> Status;
    fn VTDecompressionSessionDecodeFrame(
        session: Ref,
        sample: Ref,
        flags: u32,
        frame: *mut c_void,
        info: *mut u32,
    ) -> Status;
    fn VTDecompressionSessionWaitForAsynchronousFrames(session: Ref) -> Status;
    fn VTDecompressionSessionCanAcceptFormatDescription(session: Ref, format: Ref) -> u8;
    fn VTDecompressionSessionInvalidate(session: Ref);
}

/// `kCFNumberSInt32Type` and `kCFStringEncodingUTF8`.
const SINT32: isize = 3;
const UTF8: u32 = 0x0800_0100;
/// `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange`, and with the full range.
const NV12: u32 = u32::from_be_bytes(*b"420v");
const NV12_FULL: u32 = u32::from_be_bytes(*b"420f");
/// `kCMBlockBufferAssureMemoryNowFlag`.
const MEMORY_NOW: u32 = 1;
/// `kVTDecodeFrame_EnableAsynchronousDecompression`.
const ASYNCHRONOUS: u32 = 1;
/// `kVTInvalidSessionErr` and `kVTVideoDecoderMalfunctionErr`.
const INVALID_SESSION: Status = -12903;
const MALFUNCTION: Status = -12911;
/// `kCVPixelBufferLock_ReadOnly`.
const READ_ONLY: u64 = 1;

/// A Core Foundation object of our own.
#[derive(Debug)]
struct Object(NonNull<c_void>);

// SAFETY: those held here may be used and let go of on any thread.
unsafe impl Send for Object {}

impl Object {
    /// Takes over `object`, one that was made or kept for us.
    fn owned(object: Ref) -> Option<Self> {
        NonNull::new(object.cast_mut()).map(Self)
    }

    fn as_ref(&self) -> Ref {
        self.0.as_ptr()
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // SAFETY: it is ours to let go of, once.
        unsafe { CFRelease(self.0.as_ptr()) };
    }
}

/// What a call that makes an object gave.
fn made(status: Status, object: Ref) -> Option<Object> {
    Object::owned(object).filter(|_| status == 0)
}

/// What a stream's parameter sets say of its pictures.
#[derive(Debug)]
pub(super) struct Format(Object);

impl Format {
    pub(super) fn new(codec: Codec, sets: &[&[u8]]) -> Option<Self> {
        let starts: Vec<_> = sets.iter().map(|set| set.as_ptr()).collect();
        let sizes: Vec<_> = sets.iter().map(|set| set.len()).collect();
        let (count, starts, sizes) = (sets.len(), starts.as_ptr(), sizes.as_ptr());
        let mut format = null();
        let status = match codec {
            // SAFETY: there are `count` sets, each as long as its size says.
            Codec::Avc => unsafe {
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    null(),
                    count,
                    starts,
                    sizes,
                    4,
                    &raw mut format,
                )
            },
            // SAFETY: as above.
            Codec::Hevc => unsafe {
                CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    null(),
                    count,
                    starts,
                    sizes,
                    4,
                    null(),
                    &raw mut format,
                )
            },
        };
        made(status, format).map(Self)
    }

    pub(super) fn size(&self) -> (u32, u32) {
        // SAFETY: it is a video's format.
        let size = unsafe { CMVideoFormatDescriptionGetDimensions(self.0.as_ref()) };
        (size.width.unsigned_abs(), size.height.unsigned_abs())
    }

    /// What it says at `key`, which is not ours to keep.
    fn extension(&self, key: Ref) -> Ref {
        // SAFETY: it is a format, and `key` one of Core Media's strings.
        unsafe { CMFormatDescriptionGetExtension(self.0.as_ref(), key) }
    }

    fn is_full_range(&self) -> bool {
        // SAFETY: Core Media's constant.
        let key = unsafe { kCMFormatDescriptionExtension_FullRangeVideo };
        // SAFETY: Core Foundation's constant.
        self.extension(key) == unsafe { kCFBooleanTrue }
    }

    fn text(&self, key: Ref) -> String {
        let text = self.extension(key);
        if text.is_null() {
            return String::new();
        }
        // SAFETY: an object.
        let kind = unsafe { CFGetTypeID(text) };
        // SAFETY: it only gives a number.
        if kind != unsafe { CFStringGetTypeID() } {
            return String::new();
        }
        let mut bytes = [0_u8; 64];
        let (to, size) = (bytes.as_mut_ptr(), bytes.len().cast_signed());
        // SAFETY: a string, and as much room as is said.
        if unsafe { CFStringGetCString(text, to.cast(), size, UTF8) } == 0 {
            return String::new();
        }
        let text = CStr::from_bytes_until_nul(&bytes).unwrap_or_default();
        text.to_string_lossy().into_owned()
    }

    /// Its colours, as Codec2 numbers their range, primaries, transfer and
    /// matrix: 0 is that it does not say.
    pub(super) fn colors(&self) -> [u32; 4] {
        // SAFETY: Core Media's constant, as the next two.
        let primaries = self.text(unsafe { kCMFormatDescriptionExtension_ColorPrimaries });
        // SAFETY: as above.
        let transfer = self.text(unsafe { kCMFormatDescriptionExtension_TransferFunction });
        // SAFETY: as above.
        let matrix = self.text(unsafe { kCMFormatDescriptionExtension_YCbCrMatrix });
        [
            if self.is_full_range() { 1 } else { 2 },
            match &*primaries {
                "ITU_R_709_2" => 1,
                "EBU_3213" => 3,
                "SMPTE_C" => 4,
                "ITU_R_2020" => 6,
                _ => 0,
            },
            match &*transfer {
                "IEC_sRGB" => 2,
                "ITU_R_709_2" | "ITU_R_2020" => 3,
                "SMPTE_ST_2084_PQ" => 6,
                "ITU_R_2100_HLG" => 7,
                "SMPTE_240M_1995" => 64,
                _ => 0,
            },
            match &*matrix {
                "ITU_R_709_2" => 1,
                "ITU_R_601_4" => 3,
                "SMPTE_240M_1995" => 4,
                "ITU_R_2020" => 5,
                _ => 0,
            },
        ]
    }
}

/// What takes a frame's picture once it is decoded, or that it has none.
pub(super) type Takes = Box<dyn Fn(u64, Option<Picture>) + Send + Sync>;

/// Decodes the frames of one format.
#[derive(Debug)]
pub(super) struct Decoder {
    session: Session,
    format: Format,
}

/// Why a frame is not decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// It cannot be.
    Frame,
    /// Nothing can be any more, but by a new decoder.
    Session,
}

/// VideoToolbox's session, and what takes its pictures.
#[derive(Debug)]
struct Session {
    object: Object,
    takes: NonNull<Takes>,
}

// SAFETY: a session may be used on any thread, one at a time, and what takes its
// pictures may be too.
unsafe impl Send for Session {}

/// Gives what was decoded to the [`Takes`] at `context`. It is on a thread of
/// VideoToolbox's.
unsafe extern "C" fn decoded(
    context: *mut c_void,
    frame: *mut c_void,
    status: Status,
    _info: u32,
    picture: Ref,
    _at: Time,
    _for: Time,
) {
    // SAFETY: the decoder's, which outlives its session.
    let takes = unsafe { &*context.cast::<Takes>() };
    let picture = (status == 0 && !picture.is_null()).then(|| {
        // SAFETY: a picture, which is kept beyond this call.
        Object::owned(unsafe { CFRetain(picture) })
    });
    takes(frame.addr() as u64, picture.flatten().map(Picture));
}

impl Decoder {
    pub(super) fn new(format: Format, takes: Takes) -> Option<Self> {
        let pixels = if format.is_full_range() {
            NV12_FULL
        } else {
            NV12
        };
        // SAFETY: a number is read, of the kind that is said.
        let number = unsafe { CFNumberCreate(null(), SINT32, (&raw const pixels).cast()) };
        let number = Object::owned(number)?;
        // SAFETY: Core Video's constant.
        let key = unsafe { kCVPixelBufferPixelFormatTypeKey };
        let value = number.as_ref();
        // SAFETY: one key and one value, and Core Foundation's own calls.
        let attributes = unsafe {
            CFDictionaryCreate(
                null(),
                &raw const key,
                &raw const value,
                1,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        };
        let attributes = Object::owned(attributes)?;
        let takes = Box::into_raw(Box::new(takes));
        let record = Record {
            output: decoded,
            context: takes.cast(),
        };
        let mut session = null();
        // SAFETY: a format, attributes, and a call that takes what `record` has
        // for it, which stays until the session is no more.
        let status = unsafe {
            VTDecompressionSessionCreate(
                null(),
                format.0.as_ref(),
                null(),
                attributes.as_ref(),
                &raw const record,
                &raw mut session,
            )
        };
        let takes = NonNull::new(takes).expect("a box");
        let Some(session) = made(status, session) else {
            // SAFETY: no session has it.
            drop(unsafe { Box::from_raw(takes.as_ptr()) });
            return None;
        };
        let session = Session {
            object: session,
            takes,
        };
        Some(Self { session, format })
    }

    /// What it decodes, for another that does.
    pub(super) fn into_format(self) -> Format {
        self.format
    }

    /// Goes on with `format`, if it can: else `format` is given back.
    pub(super) fn goes_on(&mut self, format: Format) -> Result<(), Format> {
        let (session, new) = (self.session.object.as_ref(), format.0.as_ref());
        // SAFETY: a session and a format.
        let takes = unsafe { VTDecompressionSessionCanAcceptFormatDescription(session, new) };
        if takes == 0 || format.is_full_range() != self.format.is_full_range() {
            return Err(format);
        }
        self.format = format;
        Ok(())
    }

    /// Decodes frame `tag`, whose units are in `bytes`, each after its length.
    /// Its picture, or that it has none, comes unless it is refused. One that is
    /// `fresh`, which needs no other, waits for those before it: a broken one
    /// has VideoToolbox fail what it was given meanwhile, and all that follow
    /// need this one.
    pub(super) fn decode(&self, tag: u64, bytes: &[u8], fresh: bool) -> Result<(), Refused> {
        let sample = self.sample(bytes).ok_or(Refused::Frame)?;
        if fresh {
            self.finish();
        }
        match self.start(tag, &sample) {
            0 => Ok(()),
            INVALID_SESSION | MALFUNCTION => Err(Refused::Session),
            _ => Err(Refused::Frame),
        }
    }

    fn sample(&self, bytes: &[u8]) -> Option<Object> {
        let len = bytes.len();
        let mut block = null();
        // SAFETY: it makes room for `len` bytes itself.
        let status = unsafe {
            CMBlockBufferCreateWithMemoryBlock(
                null(),
                null_mut(),
                len,
                null(),
                null(),
                0,
                len,
                MEMORY_NOW,
                &raw mut block,
            )
        };
        let block = made(status, block)?;
        let from = bytes.as_ptr().cast();
        // SAFETY: `len` bytes, for which there is room.
        if unsafe { CMBlockBufferReplaceDataBytes(from, block.as_ref(), 0, len) } != 0 {
            return None;
        }
        let mut sample = null();
        // SAFETY: one sample of `len` bytes, of no time, of our format.
        let status = unsafe {
            CMSampleBufferCreateReady(
                null(),
                block.as_ref(),
                self.format.0.as_ref(),
                1,
                0,
                null(),
                1,
                &raw const len,
                &raw mut sample,
            )
        };
        made(status, sample)
    }

    fn start(&self, tag: u64, sample: &Object) -> Status {
        let tag = usize::try_from(tag).expect("64 bits");
        let session = self.session.object.as_ref();
        // SAFETY: the session's own sample, which it keeps for as long as it
        // needs it. The tag is only a number.
        unsafe {
            VTDecompressionSessionDecodeFrame(
                session,
                sample.as_ref(),
                ASYNCHRONOUS,
                std::ptr::without_provenance_mut(tag),
                null_mut(),
            )
        }
    }

    /// Waits until every frame is decoded.
    pub(super) fn finish(&self) {
        self.session.finish();
    }
}

impl Session {
    fn finish(&self) {
        // SAFETY: a session.
        unsafe { VTDecompressionSessionWaitForAsynchronousFrames(self.object.as_ref()) };
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.finish();
        // SAFETY: a session, which decodes nothing any more.
        unsafe { VTDecompressionSessionInvalidate(self.object.as_ref()) };
        // SAFETY: made as a box, and no session calls it any more.
        drop(unsafe { Box::from_raw(self.takes.as_ptr()) });
    }
}

/// A picture that was decoded.
#[derive(Debug)]
pub(super) struct Picture(Object);

impl Picture {
    pub(super) fn size(&self) -> (u32, u32) {
        let picture = self.0.as_ref();
        // SAFETY: a picture.
        let width = unsafe { CVPixelBufferGetWidth(picture) };
        // SAFETY: as above.
        let height = unsafe { CVPixelBufferGetHeight(picture) };
        let side = |n: usize| u32::try_from(n).unwrap_or(0);
        (side(width), side(height))
    }

    /// Copies it to `to`, the pixels of `buffer`, if they have room for it and
    /// are of its format.
    pub(super) fn copy(&self, buffer: &Buffer, to: &HostMapping) -> Option<()> {
        let [bright, blue, red] = buffer.video()?;
        if (bright.step, blue.step, red.offset) != (1, 2, blue.offset + 1) {
            return None;
        }
        let (width, height) = self.size();
        let asked = &buffer.descriptor;
        if width > asked.width.unsigned_abs() || height > asked.height.unsigned_abs() {
            return None;
        }
        let (width, height) = (width as usize, height as usize);
        let planes = [
            (bright.offset, bright.stride, width, height),
            (
                blue.offset,
                blue.stride,
                2 * width.div_ceil(2),
                height.div_ceil(2),
            ),
        ];
        let fits = planes.iter().all(|&(offset, stride, width, height)| {
            let last = height.saturating_sub(1).checked_mul(stride);
            let end = last.and_then(|last| last.checked_add(offset + width));
            width <= stride && end.is_some_and(|end| end <= to.len())
        });
        if !fits || width == 0 || height == 0 {
            return None;
        }
        let picture = self.0.as_ref();
        // SAFETY: a picture, which stays where it is until it is unlocked.
        if unsafe { CVPixelBufferLockBaseAddress(picture, READ_ONLY) } != 0 {
            return None;
        }
        // SAFETY: as above.
        let two = unsafe { CVPixelBufferGetPlaneCount(picture) } == 2;
        if two {
            for (plane, (offset, stride, width, height)) in planes.into_iter().enumerate() {
                // SAFETY: a locked picture, which has the plane.
                let from = unsafe { CVPixelBufferGetBaseAddressOfPlane(picture, plane) };
                // SAFETY: as above.
                let row = unsafe { CVPixelBufferGetBytesPerRowOfPlane(picture, plane) };
                // SAFETY: `offset` is within the mapping.
                let to = unsafe { to.base().as_ptr().add(offset) };
                let len = if row == stride {
                    row * (height - 1) + width
                } else {
                    width
                };
                let copies = if row == stride { 1 } else { height };
                for at in 0..copies {
                    // SAFETY: a row of the picture's plane.
                    let from = unsafe { from.add(at * row) };
                    // SAFETY: a row of the buffer's, which was seen to fit.
                    let to = unsafe { to.add(at * stride) };
                    // SAFETY: both have `len` bytes from there: a row, or, when
                    // their rows are alike, all. They are different memory.
                    unsafe { to.copy_from_nonoverlapping(from, len) };
                }
            }
        }
        // SAFETY: it was locked above.
        unsafe { CVPixelBufferUnlockBaseAddress(picture, READ_ONLY) };
        two.then_some(())
    }
}

/// What gives pictures to who holds the other end of `to`, as `job` has them.
pub(super) fn takes<J: Send + 'static>(to: Sender<J>, job: fn(u64, Option<Picture>) -> J) -> Takes {
    // Who took them may be gone.
    Box::new(move |tag, picture| _ = to.send(job(tag, picture)))
}
