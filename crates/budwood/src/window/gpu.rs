//! Frames with a video or with wide colours in them, drawn by the Mac's GPU. It
//! reads each picture
//! where the program that drew it left it, turns a video's brightness and
//! colours into red, green and blue, and scales it smoothly. Other frames are
//! drawn by [`Frame::draw`]: little of them changes at a time.
//!
//! [`Frame::draw`]: crate::scene::Frame::draw

use std::ffi::{CStr, c_void};
use std::ptr::{null, null_mut};
use std::sync::{Once, OnceLock};

use lx::layout::HOST_PAGE_SIZE;
use lx::shared::HostMapping;

use super::{Id, class, objc_msgSend, pooled, sel_registerName, string};
use crate::priority;
use crate::scene::{Drawn, Frame, Rows};

#[link(name = "Metal", kind = "framework")]
unsafe extern "C" {
    fn MTLCreateSystemDefaultDevice() -> Id;
}

/// What the GPU runs.
const SOURCE: &CStr =
    match CStr::from_bytes_with_nul(concat!(include_str!("gpu.metal"), "\0").as_bytes()) {
        Ok(source) => source,
        Err(_) => panic!("it has no 0"),
    };

/// `MTLPixelFormatRGBA8Unorm`.
const RGBA8: u64 = 70;

/// An object that is let go of when dropped.
#[derive(Debug)]
struct Owned(Id);

impl Owned {
    /// Takes a new `object`, if it is one.
    fn new(object: Id) -> Option<Self> {
        (!object.is_null()).then_some(Self(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        send!(self.0, c"release"; ());
    }
}

// SAFETY: Metal's devices, queues, pipelines and buffers may be used from any
// thread.
unsafe impl Send for Owned {}
// SAFETY: as above.
unsafe impl Sync for Owned {}

/// A picture's memory, as the GPU has it.
#[derive(Debug)]
pub(crate) struct Memory(Owned);

#[derive(Debug)]
struct Gpu {
    device: Owned,
    queue: Owned,
    pipeline: Owned,
}

/// The GPU, or none if it cannot be used.
static GPU: OnceLock<Option<Gpu>> = OnceLock::new();

/// The GPU, once it is ready: it takes a while to compile what it runs, for
/// which no frame waits.
fn ready() -> Option<&'static Gpu> {
    static ASKED: Once = Once::new();
    ASKED.call_once(|| {
        std::thread::spawn(priority::kept(|| {
            GPU.get_or_init(Gpu::new);
        }));
    });
    GPU.get()?.as_ref()
}

/// Whether it can draw `frame`, of `size`, in Display P3, and is to.
pub(super) fn widens(frame: &Frame, size: (usize, usize)) -> bool {
    frame.is_wide(size) && ready().is_some()
}

/// Draws the rows `which` of `frame` in the `IOSurface` `surface`, which is
/// `size` large and of Display P3 if `wide`, if it is that or has a video in it.
/// Whether it did.
pub(super) fn draw(
    surface: Id,
    frame: &Frame,
    size: (usize, usize),
    which: &Rows,
    wide: bool,
) -> bool {
    (wide || frame.has_video(size))
        && ready().is_some_and(|gpu| gpu.draw(surface, frame, size, which, wide))
}

/// `Item` in `gpu.metal`, which says what each is.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct Item {
    area: [f32; 4],
    bounds: [f32; 4],
    within: [f32; 4],
    layer: [f32; 6],
    picture: [f32; 6],
    color: [f32; 4],
    colors: [f32; 6],
    alpha: f32,
    kind: u32,
    opaque: u32,
    stride: u32,
    parts: [u32; 9],
    looks: [u32; 2],
    gamut: u32,
    wide: u32,
}

impl Item {
    /// `drawn`, in a frame that is `wide` or not.
    fn new(drawn: &Drawn<'_>, wide: bool) -> Self {
        let mut item = Self {
            wide: wide.into(),
            area: drawn.area,
            bounds: drawn.bounds,
            layer: drawn.layer.parts(),
            color: drawn.color,
            alpha: drawn.alpha,
            opaque: drawn.opaque.into(),
            ..Self::default()
        };
        if let Some(shown) = &drawn.picture {
            let map = shown.map;
            // One look sees two pixels each way.
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "at most 4"
            )]
            let looks = |a: f32, b: f32| (a.hypot(b) / 2.0).ceil().clamp(1.0, 4.0) as u32;
            item.within = shown.within;
            item.picture = map.parts();
            item.colors = shown.colors;
            item.kind = shown.kind;
            item.stride = shown.stride;
            item.parts = shown.parts;
            item.gamut = shown.gamut;
            item.looks = [looks(map.a, map.c), looks(map.b, map.d)];
        }
        item
    }
}

/// `MTLScissorRect`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Scissor {
    x: usize,
    y: usize,
    width: usize,
    height: usize,
}

impl Gpu {
    /// None if the Mac has none, or it does not take what it is to run.
    fn new() -> Option<Self> {
        pooled(|| {
            // SAFETY: it takes nothing, and gives an object to let go of, or
            // null.
            let device = Owned::new(unsafe { MTLCreateSystemDefaultDevice() })?;
            let mut error: Id = null_mut();
            let library = Owned::new(send!(
                device.0,
                c"newLibraryWithSource:options:error:",
                string(SOURCE) => Id,
                null_mut() => Id,
                &raw mut error => *mut Id;
                Id
            ));
            let Some(library) = library else {
                eprintln!("budwood: warning: the GPU does not draw videos");
                return None;
            };
            let function = |name| {
                Owned::new(send!(library.0, c"newFunctionWithName:", string(name) => Id; Id))
            };
            let (vertex, fragment) = (function(c"corner")?, function(c"pixel")?);
            let asked = Owned::new(send!(class(c"MTLRenderPipelineDescriptor"), c"new"; Id))?;
            send!(asked.0, c"setVertexFunction:", vertex.0 => Id; ());
            send!(asked.0, c"setFragmentFunction:", fragment.0 => Id; ());
            let to = first(send!(asked.0, c"colorAttachments"; Id));
            send!(to, c"setPixelFormat:", RGBA8 => u64; ());
            // Over what is there: `MTLBlendFactorOne`, as colours are
            // premultiplied, and `MTLBlendFactorOneMinusSourceAlpha`.
            send!(to, c"setBlendingEnabled:", true => bool; ());
            send!(to, c"setSourceRGBBlendFactor:", 1 => u64; ());
            send!(to, c"setSourceAlphaBlendFactor:", 1 => u64; ());
            send!(to, c"setDestinationRGBBlendFactor:", 5 => u64; ());
            send!(to, c"setDestinationAlphaBlendFactor:", 5 => u64; ());
            let pipeline = Owned::new(send!(
                device.0,
                c"newRenderPipelineStateWithDescriptor:error:",
                asked.0 => Id,
                &raw mut error => *mut Id;
                Id
            ))?;
            let queue = Owned::new(send!(device.0, c"newCommandQueue"; Id))?;
            Some(Self {
                device,
                queue,
                pipeline,
            })
        })
    }

    /// `pixels`, for it to read where they are, or none if it cannot.
    fn memory(&self, pixels: &HostMapping) -> Option<Memory> {
        let (base, len) = (pixels.base().as_ptr(), pixels.len());
        let page = usize::try_from(HOST_PAGE_SIZE).ok()?;
        if !base.addr().is_multiple_of(page) || !len.is_multiple_of(page) {
            return None;
        }
        // Whose memory it stays: `Picture` lets go of this first.
        Owned::new(send!(
            self.device.0,
            c"newBufferWithBytesNoCopy:length:options:deallocator:",
            base => *mut u8,
            len => usize,
            0 => u64,
            null() => *const c_void;
            Id
        ))
        .map(Memory)
    }

    /// What it draws to, to have it in `surface`.
    fn target(&self, surface: Id, (width, height): (usize, usize)) -> Option<Owned> {
        /// `MTLTextureUsageRenderTarget`.
        const DRAWN_TO: u64 = 4;
        let asked = send!(
            class(c"MTLTextureDescriptor"),
            c"texture2DDescriptorWithPixelFormat:width:height:mipmapped:",
            RGBA8 => u64,
            width => usize,
            height => usize,
            false => bool;
            Id
        );
        send!(asked, c"setUsage:", DRAWN_TO => u64; ());
        Owned::new(send!(
            self.device.0,
            c"newTextureWithDescriptor:iosurface:plane:",
            asked => Id,
            surface => Id,
            0 => usize;
            Id
        ))
    }

    /// Does [`draw`], and waits until that is done.
    fn draw(
        &self,
        surface: Id,
        frame: &Frame,
        size: (usize, usize),
        which: &Rows,
        wide: bool,
    ) -> bool {
        /// `MTLPrimitiveTypeTriangleStrip`.
        const STRIP: u64 = 4;
        /// `MTLCommandBufferStatusCompleted`.
        const COMPLETED: u64 = 4;
        let rows = which.around(size.1);
        if rows.is_empty() {
            return true;
        }
        let all = frame.drawn(size);
        // All of them, before anything is drawn.
        let memories: Option<Vec<Id>> = all
            .iter()
            .map(|item| {
                let Some(shown) = &item.picture else {
                    return Some(null_mut());
                };
                let memory = shown.on_gpu.get_or_init(|| self.memory(shown.pixels));
                memory.as_ref().map(|memory| memory.0.0)
            })
            .collect();
        let Some(memories) = memories else {
            return false;
        };
        pooled(|| {
            let Some(target) = self.target(surface, size) else {
                return false;
            };
            let pass = send!(class(c"MTLRenderPassDescriptor"), c"renderPassDescriptor"; Id);
            let to = first(send!(pass, c"colorAttachments"; Id));
            send!(to, c"setTexture:", target.0 => Id; ());
            // `MTLLoadActionLoad`, as the other rows stay, and
            // `MTLStoreActionStore`.
            send!(to, c"setLoadAction:", 1 => u64; ());
            send!(to, c"setStoreAction:", 1 => u64; ());
            let commands = send!(self.queue.0, c"commandBuffer"; Id);
            let encoder = send!(commands, c"renderCommandEncoderWithDescriptor:", pass => Id; Id);
            if encoder.is_null() {
                return false;
            }
            send!(encoder, c"setRenderPipelineState:", self.pipeline.0 => Id; ());
            let scissor = Scissor {
                x: 0,
                y: rows.start,
                width: size.0,
                height: rows.len(),
            };
            send!(encoder, c"setScissorRect:", scissor => Scissor; ());
            #[expect(clippy::cast_precision_loss, reason = "sides are small")]
            let size = [size.0 as f32, size.1 as f32];
            send!(encoder, c"setVertexBytes:length:atIndex:", &raw const size => *const [f32; 2], size_of_val(&size) => usize, 1 => usize; ());
            for (drawn, memory) in all.iter().zip(memories) {
                let item = Item::new(drawn, wide);
                send!(encoder, c"setVertexBytes:length:atIndex:", &raw const item => *const Item, size_of::<Item>() => usize, 0 => usize; ());
                send!(encoder, c"setFragmentBytes:length:atIndex:", &raw const item => *const Item, size_of::<Item>() => usize, 0 => usize; ());
                if memory.is_null() {
                    // It reads none of it.
                    send!(encoder, c"setFragmentBytes:length:atIndex:", &raw const item => *const Item, size_of::<Item>() => usize, 1 => usize; ());
                } else {
                    send!(
                        encoder,
                        c"setFragmentBuffer:offset:atIndex:",
                        memory => Id,
                        0 => usize,
                        1 => usize;
                        ()
                    );
                }
                send!(
                    encoder,
                    c"drawPrimitives:vertexStart:vertexCount:",
                    STRIP => u64,
                    0 => usize,
                    4 => usize;
                    ()
                );
            }
            send!(encoder, c"endEncoding"; ());
            send!(commands, c"commit"; ());
            // The programs draw in the pictures again after this.
            send!(commands, c"waitUntilCompleted"; ());
            send!(commands, c"status"; u64) == COMPLETED
        })
    }
}

/// The first of `all` that is drawn to.
fn first(all: Id) -> Id {
    send!(all, c"objectAtIndexedSubscript:", 0 => usize; Id)
}

/// What the GPU makes of the rows `which` of `frame`, on a surface that was all
/// `before`. None if the Mac has no GPU to use.
#[cfg(test)]
pub(crate) fn drawn(
    frame: &Frame,
    (width, height): (usize, usize),
    which: &Rows,
    before: u32,
    wide: bool,
) -> Option<Vec<u32>> {
    use super::{IOSurfaceGetBaseAddress, IOSurfaceGetBytesPerRow, IOSurfaceLock, IOSurfaceUnlock};
    let gpu = GPU.get_or_init(Gpu::new).as_ref()?;
    let surface = pooled(|| super::Surface::new(width, height)).unwrap();
    let used = |uses: &mut dyn FnMut(&mut [u32], usize)| {
        // SAFETY: a surface.
        assert_eq!(unsafe { IOSurfaceLock(surface.0, 0, null_mut()) }, 0);
        // SAFETY: as above.
        let stride = unsafe { IOSurfaceGetBytesPerRow(surface.0) } / 4;
        // SAFETY: as above.
        let base = unsafe { IOSurfaceGetBaseAddress(surface.0) }.cast::<u32>();
        // SAFETY: it has as many, which nobody else uses.
        uses(
            unsafe { std::slice::from_raw_parts_mut(base, stride * height) },
            stride,
        );
        // SAFETY: locked above.
        unsafe { IOSurfaceUnlock(surface.0, 0, null_mut()) };
    };
    used(&mut |pixels, _| pixels.fill(before));
    assert!(gpu.draw(surface.0, frame, (width, height), which, wide));
    let mut all = Vec::new();
    used(&mut |pixels, stride| {
        for row in pixels.chunks(stride) {
            all.extend_from_slice(&row[..width]);
        }
    });
    Some(all)
}
