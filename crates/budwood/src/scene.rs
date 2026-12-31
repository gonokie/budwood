//! What is on the display: the layers' tree, and the picture it makes.
//!
//! Programs give the compositor layers in a tree. Each has a place in its
//! parent, an order among its siblings, and a buffer or a colour to show, or
//! nothing but children. `Scene::flatten` works out what of it is to be
//! seen, from the back to the front, as SurfaceFlinger does
//! (`LayerHierarchy`, `LayerSnapshotBuilder`), and `compose` draws that.
//!
//! What it leaves out: shadows, blur and round corners, colour spaces but
//! sRGB and those of video, whose brightness is taken as it is (one of a high
//! range looks pale), and displays but the one. A picture that is scaled is sampled at the
//! nearest pixel, unless the GPU draws it, as it does a video's.

use std::collections::BTreeMap;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};

use lx::fs::Description;
use lx::gralloc::Samples;
use lx::gralloc::format::IMPLEMENTATION_DEFINED;
use lx::shared::HostMapping;

use crate::displays::FIRST_STACK;
use crate::gamut::{half, tens};
use crate::priority;
use crate::turn::Turn;
use crate::video::{BLOCK, Colors};
use crate::window::gpu::Memory;
use crate::windows::{Site, WindowInfo};

/// `layer_state_t`'s changes to a layer's place, as bits of `what`.
mod change {
    pub(super) const POSITION: i64 = 0x1;
    pub(super) const LAYER: i64 = 0x2;
    pub(super) const ALPHA: i64 = 0x8;
    pub(super) const MATRIX: i64 = 0x10;
    pub(super) const FLAGS: i64 = 0x40;
    pub(super) const LAYER_STACK: i64 = 0x80;
    pub(super) const BUFFER_CROP: i64 = 0x2000;
    pub(super) const RELATIVE_LAYER: i64 = 0x4000;
    pub(super) const REPARENT: i64 = 0x8000;
    pub(super) const COLOR: i64 = 0x1_0000;
    pub(super) const BUFFER_TRANSFORM: i64 = 0x4_0000;
    pub(super) const CROP: i64 = 0x10_0000;
    pub(super) const DATASPACE: i64 = 0x80_0000;
    pub(super) const DESTINATION_FRAME: i64 = 0x1_0000_0000;
    pub(super) const TRUSTED_OVERLAY: i64 = 0x4000_0000_0000;
}

/// The layer flags `eLayerHidden`, `eLayerOpaque` and
/// `eIgnoreDestinationFrame`.
const HIDDEN: i32 = 0x1;
const OPAQUE: i32 = 0x2;
/// `eLayerSkipScreenshot` and `eLayerSecure`: in no picture of the display, and
/// black in one.
const SKIPS_PICTURES: i32 = 0x40;
const SECURE: i32 = 0x80;
const IGNORE_DESTINATION_FRAME: i32 = 0x400;

/// A buffer's transform: mirrored left to right, upside down, and then
/// turned a quarter clockwise.
const FLIP_H: i32 = 1;
const FLIP_V: i32 = 2;
const ROT_90: i32 = 4;

/// The `PixelFormat`s shown: 8 bits a channel, with alpha last or none.
pub(crate) const RGBA_8888: i32 = 1;
const RGBX_8888: i32 = 2;
const RGB_565: i32 = 4;
/// `HAL_PIXEL_FORMAT_RGBA_FP16` and `HAL_PIXEL_FORMAT_RGBA_1010102`.
const RGBA_FP16: i32 = 0x16;
const RGBA_1010102: i32 = 0x2b;

/// A layer deeper than this is not shown, nor one in a loop.
const MAX_DEPTH: u32 = 50;
/// The most layers that are visited in copies of others, for one picture: far
/// more than there are, but copies of copies can be without end.
const MAX_COPIED: u32 = 10_000;

/// Something that shows what is on the display.
pub trait Screen: std::fmt::Debug + Send + Sync {
    /// Shows `frame` from now on, which Android drew for a display of `size`,
    /// as it is upright, turned by `turn`. The memory it is in is the programs' again once this returns.
    fn show(&self, frame: Frame, size: (usize, usize), turn: Turn);

    /// Has `ask` called when the user wants the display turned.
    fn when_turned(&self, ask: Box<dyn Fn(Turn) + Send + Sync>);

    /// Turns it on or off: one that is off is dark.
    fn light(&self, on: bool);

    /// How many frames it can show in a second.
    fn hertz(&self) -> u16;
}

/// What is on the display at a refresh.
#[derive(Debug, Default, PartialEq)]
pub struct Frame(pub(crate) Vec<Item>);

/// The fewest rows that are worth drawing on another core as well, and the
/// most cores to draw on.
const ROWS_A_CORE: usize = 200;
const MAX_CORES: usize = 4;

impl Frame {
    /// The rows of a display `width` by `height` that look different in this
    /// frame than in `before`.
    pub fn changes(&self, before: &Self, (width, height): (usize, usize)) -> Rows {
        let (new, old) = (&self.0, &before.0);
        // What is the same at the back and at the front, in the same order,
        // looks the same. The rest may not.
        let same = |pairs: &mut dyn Iterator<Item = (&Item, &Item)>| {
            pairs.take_while(|(new, old)| new == old).count()
        };
        let back = same(&mut new.iter().zip(old));
        let front = same(&mut new[back..].iter().rev().zip(old[back..].iter().rev()));
        let mut rows = Rows::none(height);
        for items in [new, old] {
            for (i, item) in items[..items.len() - front].iter().enumerate().skip(back) {
                let mut seen = span(item.on_display.top, item.on_display.bottom, height);
                // Not where something opaque is in front, as an app is of the
                // launcher.
                for hidden in items[i + 1..].iter().filter_map(|item| item.covered(width)) {
                    if hidden.start <= seen.start {
                        seen.start = seen.start.max(hidden.end);
                    }
                    if hidden.end >= seen.end {
                        seen.end = seen.end.min(hidden.start);
                    }
                }
                rows.add(seen);
            }
        }
        rows
    }

    /// Whether nothing is in it.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How far what is in it is turned, in degrees to the left, by the layer
    /// that is turned the furthest; or `None`, if all is upright.
    pub(crate) fn angle(&self) -> Option<f64> {
        let turned = self.0.iter().filter_map(|item| item.map.angle());
        turned.max_by(|a, b| a.abs().total_cmp(&b.abs()))
    }

    /// What of it is seen on a display of `size`: from the last item on that
    /// covers it all.
    fn seen(&self, (width, height): (usize, usize)) -> &[Item] {
        let covers = |item: &Item| {
            let rows = item.covered(width);
            rows.is_some_and(|rows| rows.start == 0 && rows.end >= height)
        };
        &self.0[self.0.iter().rposition(covers).unwrap_or(0)..]
    }

    /// Whether a video is seen on a display of `size`.
    pub(crate) fn has_video(&self, size: (usize, usize)) -> bool {
        self.seen(size).iter().any(|item| {
            matches!(&item.paint, Paint::Picture { picture, .. }
                if matches!(picture.layout, Layout::Video(_)))
        })
    }

    /// Whether something that may have colours sRGB has not is seen on a display
    /// of `size`.
    pub(crate) fn is_wide(&self, size: (usize, usize)) -> bool {
        self.seen(size).iter().any(
            |item| matches!(&item.paint, Paint::Picture { colors, .. } if colors.gamut.is_wide()),
        )
    }

    /// What is to be drawn of it on a display of `size`, from the back to the
    /// front, for the GPU.
    pub(crate) fn drawn(&self, size: (usize, usize)) -> Vec<Drawn<'_>> {
        #[expect(clippy::cast_precision_loss, reason = "sides are small")]
        let area = [0.0, 0.0, size.0 as f32, size.1 as f32];
        let ground = Drawn {
            area,
            bounds: EVERYWHERE,
            layer: Map::IDENTITY,
            alpha: 1.0,
            opaque: true,
            color: [0.0; 4],
            picture: None,
        };
        let items = self.seen(size).iter().map(|item| item.drawn(size));
        std::iter::once(ground).chain(items).collect()
    }

    /// Draws the rows of it in `which` into `pixels`, whose rows are `stride`
    /// pixels apart and `width` long: red in the lowest byte, then green, blue
    /// and an alpha of 255. Many rows are drawn on several cores.
    pub fn draw(&self, width: usize, pixels: &mut [u32], stride: usize, which: &Rows) {
        self.draw_over(255 << 24, width, pixels, stride, which);
    }

    /// Draws them as [`Frame::draw`] does, but over nothing, not black.
    pub(crate) fn draw_clear(&self, width: usize, pixels: &mut [u32], stride: usize, which: &Rows) {
        self.draw_over(0, width, pixels, stride, which);
    }

    fn draw_over(
        &self,
        ground: u32,
        width: usize,
        pixels: &mut [u32],
        stride: usize,
        which: &Rows,
    ) {
        let rows = pixels.chunks_exact_mut(stride).enumerate();
        let mut rows: Vec<_> = rows.filter(|&(y, _)| which.has(y)).collect();
        let cores = rows.len().div_ceil(ROWS_A_CORE).clamp(1, MAX_CORES);
        let each = rows.len().div_ceil(cores).max(1);
        let mut parts = rows.chunks_mut(each);
        let first = parts.next();
        std::thread::scope(|scope| {
            for part in parts {
                scope.spawn(priority::kept(|| compose(&self.0, ground, width, part)));
            }
            if let Some(part) = first {
                compose(&self.0, ground, width, part);
            }
        });
    }
}

/// Some rows of a display, in 128 bands: a band is in it or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rows {
    bands: u128,
    /// How many rows a band has.
    band: usize,
}

const BANDS: usize = 128;

impl Rows {
    /// None of the `height` rows of a display.
    pub fn none(height: usize) -> Self {
        Self {
            bands: 0,
            band: height.div_ceil(BANDS).max(1),
        }
    }

    /// All of them.
    pub fn all(height: usize) -> Self {
        Self {
            bands: u128::MAX,
            ..Self::none(height)
        }
    }

    /// Whether it has none.
    pub fn is_empty(&self) -> bool {
        self.bands == 0
    }

    /// Whether row `y` is in it.
    fn has(&self, y: usize) -> bool {
        self.bands >> (y / self.band) & 1 == 1
    }

    /// The fewest rows next to each other, of all `height`, that has all of it.
    pub(crate) fn around(&self, height: usize) -> Range<usize> {
        if self.is_empty() {
            return 0..0;
        }
        let first = self.bands.trailing_zeros() as usize * self.band;
        let end = (BANDS - self.bands.leading_zeros() as usize) * self.band;
        first.min(height)..end.min(height)
    }

    fn add(&mut self, rows: Range<usize>) {
        if rows.is_empty() {
            return;
        }
        for band in rows.start / self.band..=(rows.end - 1) / self.band {
            self.bands |= 1 << band;
        }
    }

    /// Those of `other`, of the same display, too.
    pub fn join(&mut self, other: &Self) {
        self.bands |= other.bands;
    }
}

/// A rectangle: its left, top, right and bottom edges.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Rect {
    pub(crate) left: f32,
    pub(crate) top: f32,
    pub(crate) right: f32,
    pub(crate) bottom: f32,
}

impl Rect {
    pub(crate) fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    fn is_empty(self) -> bool {
        // Nor one with an edge that is no number.
        !(self.right > self.left && self.bottom > self.top)
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }

    fn width(self) -> f32 {
        self.right - self.left
    }

    fn height(self) -> f32 {
        self.bottom - self.top
    }
}

/// An affine map: `x' = a x + b y + tx` and `y' = c x + d y + ty`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Map {
    pub(crate) a: f32,
    pub(crate) b: f32,
    pub(crate) c: f32,
    pub(crate) d: f32,
    pub(crate) tx: f32,
    pub(crate) ty: f32,
}

impl Map {
    pub(crate) const IDENTITY: Self = Self {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        tx: 0.0,
        ty: 0.0,
    };

    fn apply(self, x: f32, y: f32) -> (f32, f32) {
        (
            self.a * x + self.b * y + self.tx,
            self.c * x + self.d * y + self.ty,
        )
    }

    /// Where in `picture` the pixels `across` of row `y` start, if this has
    /// them next to each other in one row of it, as they are.
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "sides are small, and what is below 0 is left out"
    )]
    fn start(self, across: &Range<usize>, y: usize, picture: &Picture) -> Option<(usize, usize)> {
        if (self.a, self.b, self.c, self.d) != (1.0, 0.0, 0.0, 1.0) || across.is_empty() {
            return None;
        }
        let (left, top) = self.apply(across.start as f32 + 0.5, y as f32 + 0.5);
        let inside = left >= 0.0
            && top >= 0.0
            && left as usize + across.len() <= picture.width
            && (top as usize) < picture.height;
        inside.then_some((left as usize, top as usize))
    }

    /// How far a layer to which this goes from the display is turned there,
    /// in degrees to the left, if it is, and not mirrored.
    fn angle(self) -> Option<f64> {
        let turned = self.b != 0.0 || self.c != 0.0;
        let as_is = self.a * self.d - self.b * self.c > 0.0;
        (turned && as_is).then(|| f64::from(-self.b).atan2(self.a.into()).to_degrees())
    }

    /// `inner`, and then this.
    pub(crate) fn after(self, inner: Self) -> Self {
        let (tx, ty) = self.apply(inner.tx, inner.ty);
        Self {
            a: self.a * inner.a + self.b * inner.c,
            b: self.a * inner.b + self.b * inner.d,
            c: self.c * inner.a + self.d * inner.c,
            d: self.c * inner.b + self.d * inner.d,
            tx,
            ty,
        }
    }

    /// Its numbers as Android sends them, row by row.
    pub(crate) fn parts(self) -> [f32; 6] {
        // Adding 0 makes 0 of -0.
        [self.a, self.b, self.tx, self.c, self.d, self.ty].map(|part| part + 0.0)
    }

    /// The way back, if there is one.
    pub(crate) fn inverse(self) -> Option<Self> {
        let det = self.a * self.d - self.b * self.c;
        if !det.is_normal() {
            return None;
        }
        let back = Self {
            a: self.d / det,
            b: -self.b / det,
            c: -self.c / det,
            d: self.a / det,
            tx: 0.0,
            ty: 0.0,
        };
        let (tx, ty) = back.apply(self.tx, self.ty);
        Some(Self {
            tx: -tx,
            ty: -ty,
            ..back
        })
    }

    /// The smallest rectangle around where `rect` goes.
    pub(crate) fn bounds(self, rect: Rect) -> Rect {
        let corners = [
            self.apply(rect.left, rect.top),
            self.apply(rect.right, rect.top),
            self.apply(rect.left, rect.bottom),
            self.apply(rect.right, rect.bottom),
        ];
        let least =
            |of: fn((f32, f32)) -> f32| corners.map(of).into_iter().fold(f32::MAX, f32::min);
        let most = |of: fn((f32, f32)) -> f32| corners.map(of).into_iter().fold(f32::MIN, f32::max);
        Rect::new(least(|c| c.0), least(|c| c.1), most(|c| c.0), most(|c| c.1))
    }
}

/// A buffer's pixels, as they are in the memory its programs draw in.
#[derive(Debug)]
pub(crate) struct Picture {
    pub(crate) width: usize,
    pub(crate) height: usize,
    /// Pixels from one row to the next.
    stride: usize,
    /// Whether its fourth channel is its alpha.
    alpha: bool,
    layout: Layout,
    /// Its memory as the GPU has it, or none if that cannot, once it was asked.
    /// It goes before the memory does.
    on_gpu: OnceLock<Option<Memory>>,
    pixels: HostMapping,
}

/// How a picture's pixels lie in memory.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Layout {
    /// 8 bits a channel, red first.
    Wide,
    /// Of 16 bits, `RGB_565`.
    Small,
    /// Of 16 bits a channel, `RGBA_FP16`.
    Halves,
    /// Of 10 bits a channel, `RGBA_1010102`.
    Tens,
    /// As a video decoder gives them: how bright, how blue and how red.
    Video([Samples; 3]),
}

/// The `RGBX_8888` pixel of the colour of `pixel`, which is `RGB_565`. The
/// brightest is as bright, and black is black.
fn widened(pixel: u16) -> u32 {
    let pixel = u32::from(pixel);
    let (red, green, blue) = (pixel >> 11, pixel >> 5 & 0x3f, pixel & 0x1f);
    let five = |c: u32| c << 3 | c >> 2;
    five(red) | (green << 2 | green >> 4) << 8 | five(blue) << 16 | 0xff << 24
}

impl Picture {
    /// The picture in the graphics buffer `file` holds, if budwood made the
    /// buffer and it has a format that can be shown.
    pub(crate) fn of(file: &Description) -> Option<Self> {
        let (buffer, pixels) = lx::syscall::gralloc::pixels(file)?;
        let layout = match buffer.descriptor.format {
            RGBA_8888 | RGBX_8888 => Layout::Wide,
            RGB_565 => Layout::Small,
            RGBA_FP16 => Layout::Halves,
            RGBA_1010102 => Layout::Tens,
            // As gralloc chose: `RGBA_8888` if not as a video's.
            IMPLEMENTATION_DEFINED => buffer.video().map_or(Layout::Wide, Layout::Video),
            _ => Layout::Video(buffer.video()?),
        };
        let format = buffer.descriptor.format;
        let alpha = match layout {
            Layout::Wide => format != RGBX_8888,
            Layout::Halves | Layout::Tens => true,
            Layout::Small | Layout::Video(_) => false,
        };
        let side = |n: i32| usize::try_from(n).ok();
        let picture = Self {
            width: side(buffer.descriptor.width)?,
            height: side(buffer.descriptor.height)?,
            stride: usize::try_from(buffer.stride()).ok()?,
            alpha,
            layout,
            on_gpu: OnceLock::new(),
            pixels,
        };
        // Every row is in the mapping: `row` relies on it.
        let size = picture.stride.checked_mul(picture.height)?;
        let size = match layout {
            Layout::Wide | Layout::Tens => size.checked_mul(4)?,
            Layout::Halves => size.checked_mul(8)?,
            Layout::Small => size.checked_mul(2)?,
            Layout::Video(parts) => {
                let mut end = 0;
                for (part, of) in parts.iter().zip([1, 2, 2]) {
                    let (width, height) = (picture.width.div_ceil(of), picture.height.div_ceil(of));
                    let last = part.stride.checked_mul(height - 1)?;
                    let last = last.checked_add(part.step.checked_mul(width - 1)?)?;
                    end = end.max(last.checked_add(part.offset)?.checked_add(1)?);
                }
                end
            }
        };
        (picture.width <= picture.stride && size <= picture.pixels.len()).then_some(picture)
    }

    /// It, for the GPU to draw what is `within`, where `map` has it.
    fn drawn(&self, map: Map, within: [f32; 4], colors: Colors) -> DrawnPicture<'_> {
        // All of it is in a buffer, whose size is far below that.
        let number = |n: usize| u32::try_from(n).expect("a buffer is small");
        let (kind, parts) = match self.layout {
            Layout::Wide => (1, [0; 9]),
            Layout::Small => (2, [0; 9]),
            Layout::Halves => (4, [0; 9]),
            Layout::Tens => (5, [0; 9]),
            Layout::Video(parts) => {
                let mut all = [0; 9];
                for (to, part) in all.as_chunks_mut::<3>().0.iter_mut().zip(parts) {
                    *to = [part.offset, part.stride, part.step].map(number);
                }
                (3, all)
            }
        };
        DrawnPicture {
            pixels: &self.pixels,
            on_gpu: &self.on_gpu,
            within,
            map,
            kind,
            stride: number(self.stride),
            parts,
            colors: colors.parts(),
            gamut: colors.gamut.bits(),
        }
    }

    /// Reads as many of `part`, one of a video's, as `into` has room for: in
    /// its row `y`, from its `x` on.
    fn samples(&self, part: Samples, x: usize, y: usize, into: &mut [u8]) {
        let Some(last) = into.len().checked_sub(1) else {
            return;
        };
        let from = part.offset + y * part.stride + x * part.step;
        let size = last * part.step + 1;
        assert!(from + size <= self.pixels.len());
        let mut bytes = [0; 4 * BLOCK];
        let bytes = &mut bytes[..size];
        let base: NonNull<u8> = self.pixels.base().cast();
        // SAFETY: it is in the mapping, as checked above.
        let from = unsafe { base.add(from) };
        // SAFETY: as above, `bytes` is memory of the host's alone, and has
        // room for `size`.
        unsafe { from.copy_to_nonoverlapping(NonNull::from(&mut *bytes).cast(), size) };
        if part.step == 1 {
            into.copy_from_slice(bytes);
            return;
        }
        for (to, byte) in into.iter_mut().zip(bytes.iter().step_by(part.step)) {
            *to = *byte;
        }
    }

    /// Reads row `y` of a video's picture into `row`, from its pixel `x` on.
    fn video_row(
        &self,
        parts: [Samples; 3],
        colors: Colors,
        (x, y): (usize, usize),
        row: &mut [u32],
    ) {
        let end = x + row.len();
        // From an even pixel, where a pair starts.
        let mut at = x - x % 2;
        let mut row = row;
        while !row.is_empty() {
            let count = BLOCK.min(end - at);
            let (mut bright, mut blue, mut red) = ([0; BLOCK], [0; BLOCK / 2], [0; BLOCK / 2]);
            let pairs = count.div_ceil(2);
            self.samples(parts[0], at, y, &mut bright[..count]);
            self.samples(parts[1], at / 2, y / 2, &mut blue[..pairs]);
            self.samples(parts[2], at / 2, y / 2, &mut red[..pairs]);
            let pixels = &colors.pixels(&bright, &blue, &red)[x.saturating_sub(at)..count];
            let (to, rest) = row.split_at_mut(pixels.len());
            to.copy_from_slice(pixels);
            row = rest;
            at += count;
        }
    }

    /// Reads row `y` into `row`, from its pixel `x` on, as sRGB has what it is in
    /// `colors`. A program that draws meanwhile, which none should, may tear it.
    fn row(&self, x: usize, y: usize, colors: Colors, row: &mut [u32]) {
        self.own_row(x, y, colors, row);
        // The others' pixels are made of more than 8 bits.
        if !matches!(self.layout, Layout::Halves | Layout::Tens) {
            colors.gamut.make_srgb(row);
        }
    }

    /// Reads it, with the numbers of 8 bits as they are.
    fn own_row(&self, x: usize, y: usize, colors: Colors, row: &mut [u32]) {
        assert!(y < self.height && x <= self.width && row.len() <= self.width - x);
        if let Layout::Video(parts) = self.layout {
            self.video_row(parts, colors, (x, y), row);
            return;
        }
        if self.layout == Layout::Small {
            let base: NonNull<u16> = self.pixels.base().cast();
            // SAFETY: the row is in the mapping, as `of` checked, and that is
            // aligned to a page.
            let from = unsafe { base.add(y * self.stride + x) };
            for (at, pixel) in row.iter_mut().enumerate() {
                // SAFETY: as above, for each pixel of the row.
                let from = unsafe { from.add(at) };
                // SAFETY: as above, and any bits are a `u16`. A program may
                // write there meanwhile, so it is read once, as it is.
                *pixel = widened(unsafe { from.read_volatile() });
            }
            return;
        }
        if self.layout == Layout::Halves {
            let base: NonNull<[u16; 4]> = self.pixels.base().cast();
            // SAFETY: as above.
            let from = unsafe { base.add(y * self.stride + x) };
            for (at, pixel) in row.iter_mut().enumerate() {
                // SAFETY: as above, for each pixel of the row.
                let from = unsafe { from.add(at) };
                // SAFETY: as above, and any bits are four `u16`s.
                let color = unsafe { from.read_volatile() };
                *pixel = colors.gamut.pixel(color.map(half));
            }
            return;
        }
        let base: NonNull<u32> = self.pixels.base().cast();
        // SAFETY: the row is in the mapping, as `of` checked, and that is
        // aligned to a page.
        let from = unsafe { base.add(y * self.stride + x) };
        // SAFETY: as above, `row` is memory of the host's alone, and any
        // bits are a `u32`.
        unsafe { from.copy_to_nonoverlapping(NonNull::from(&mut *row).cast(), row.len()) };
        if self.layout == Layout::Tens {
            for pixel in row {
                *pixel = colors.gamut.pixel(tens(*pixel));
            }
        }
    }
}

impl Picture {
    /// The pixel at `x`, `y`: for those that are not wanted by the row.
    fn pixel(&self, x: usize, y: usize, colors: Colors) -> u32 {
        assert!(y < self.height && x < self.width);
        if self.layout != Layout::Wide || colors.gamut.is_wide() {
            let mut one = [0];
            self.row(x, y, colors, &mut one);
            return one[0];
        }
        let base: NonNull<u32> = self.pixels.base().cast();
        // SAFETY: the pixel is in the mapping, as `of` checked, and that is
        // aligned to a page.
        let from = unsafe { base.add(y * self.stride + x) };
        // SAFETY: as above, and any bits are a `u32`. A program may write
        // there meanwhile, so it is read once, as it is.
        unsafe { from.read_volatile() }
    }
}

/// Where a layer is, and how it is shown: what transactions say of it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Place {
    pub(crate) x: f32,
    pub(crate) y: f32,
    pub(crate) z: i32,
    pub(crate) stack: i32,
    pub(crate) flags: i32,
    /// Which of the flags a change means.
    pub(crate) mask: i32,
    /// `dsdx`, `dtdx`, `dtdy` and `dsdy`.
    pub(crate) matrix: [f32; 4],
    pub(crate) crop: Rect,
    pub(crate) relative: Option<i32>,
    pub(crate) parent: Option<i32>,
    /// Red, green, blue and alpha. A layer with red below 0 has no colour.
    pub(crate) color: [f32; 4],
    pub(crate) transform: i32,
    /// The `Dataspace` of its buffer: what its colours are.
    pub(crate) dataspace: i32,
    pub(crate) buffer_crop: Rect,
    pub(crate) frame: Rect,
    /// Whether it may be over what is touched: as its parent (0), not (1), or
    /// so (2). Android drops touches through windows that may not.
    pub(crate) trusted: i32,
}

/// `TrustedOverlay.ENABLED`.
const TRUSTED: i32 = 2;

impl Default for Place {
    fn default() -> Self {
        Self {
            x: 0.0,
            y: 0.0,
            z: 0,
            stack: 0,
            flags: 0,
            mask: 0,
            matrix: [1.0, 0.0, 0.0, 1.0],
            crop: Rect::default(),
            relative: None,
            parent: None,
            color: [-1.0, -1.0, -1.0, 1.0],
            transform: 0,
            dataspace: 0,
            buffer_crop: Rect::default(),
            frame: Rect::default(),
            trusted: 0,
        }
    }
}

/// A layer, as it is now.
#[derive(Debug, Default)]
pub(crate) struct Layer {
    place: Place,
    /// Whether it is on the display with no parent: only one that never had
    /// any.
    root: bool,
    /// The layer it shows a copy of, if any.
    copies: Option<i32>,
    picture: Option<Arc<Picture>>,
    /// How many times it was given one.
    showings: u64,
}

impl Layer {
    /// The map from the layer's own coordinates to its parent's.
    fn map(&self) -> Map {
        let place = &self.place;
        let frame = place.frame;
        if place.flags & IGNORE_DESTINATION_FRAME != 0 || frame.is_empty() {
            let [a, c, b, d] = place.matrix;
            let (tx, ty) = (place.x, place.y);
            return Map { a, b, c, d, tx, ty };
        }
        // Its buffer is made to fit, from no further left or up than 0.
        let (a, d) = self.size().map_or((1.0, 1.0), |size| {
            (frame.width() / size.right, frame.height() / size.bottom)
        });
        Map {
            a,
            d,
            tx: frame.left.max(0.0),
            ty: frame.top.max(0.0),
            ..Map::IDENTITY
        }
    }

    /// The size of its buffer once turned, from 0.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn size(&self) -> Option<Rect> {
        let picture = self.picture.as_ref()?;
        let (w, h) = (picture.width as f32, picture.height as f32);
        let (w, h) = if self.place.transform & ROT_90 == 0 {
            (w, h)
        } else {
            (h, w)
        };
        Some(Rect::new(0.0, 0.0, w, h))
    }
}

/// What is drawn in a layer's place.
#[derive(Debug, Clone, PartialEq)]
enum Paint {
    /// One colour, premultiplied.
    Color(u32),
    /// A picture, with the map from the layer's coordinates to its pixels.
    /// Without `alpha`, it is opaque whatever its pixels say.
    Picture {
        picture: Arc<Picture>,
        /// Which of the layer's showings it is: a buffer comes again with
        /// something else in it.
        showing: u64,
        map: Map,
        alpha: bool,
        /// What its colours are, if it is a video's.
        colors: Colors,
    },
}

/// A picture is the same if it is the same memory.
impl PartialEq for Picture {
    fn eq(&self, other: &Self) -> bool {
        self.pixels.base() == other.pixels.base()
    }
}

/// Something to be seen on the display.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Item {
    /// The map from the display's coordinates to the layer's.
    map: Map,
    /// The part of the layer that shows, in its own coordinates.
    bounds: Rect,
    /// The part of the display it may be in.
    on_display: Rect,
    /// How opaque it is as a whole, of 255.
    alpha: u32,
    paint: Paint,
}

/// Edges around everything.
const EVERYWHERE: [f32; 4] = [f32::MIN, f32::MIN, f32::MAX, f32::MAX];

/// An item as the GPU draws it: `window/gpu.metal` says more of each.
#[derive(Debug)]
pub(crate) struct Drawn<'a> {
    pub(crate) area: [f32; 4],
    pub(crate) bounds: [f32; 4],
    pub(crate) layer: Map,
    pub(crate) alpha: f32,
    pub(crate) opaque: bool,
    pub(crate) color: [f32; 4],
    pub(crate) picture: Option<DrawnPicture<'a>>,
}

/// An item's picture as the GPU draws it.
#[derive(Debug)]
pub(crate) struct DrawnPicture<'a> {
    pub(crate) pixels: &'a HostMapping,
    pub(crate) on_gpu: &'a OnceLock<Option<Memory>>,
    pub(crate) within: [f32; 4],
    pub(crate) map: Map,
    pub(crate) kind: u32,
    pub(crate) stride: u32,
    pub(crate) parts: [u32; 9],
    pub(crate) colors: [f32; 6],
    pub(crate) gamut: u32,
}

/// Where a layer is on the display, worked out from its parents'.
#[derive(Debug, Clone, Copy)]
struct Placed {
    map: Map,
    bounds: Rect,
    alpha: f32,
    hidden: bool,
    trusted: bool,
    secure: bool,
}

/// A picture to take of the display, or of some layers.
#[derive(Debug)]
pub(crate) struct View<'a> {
    /// The layer it is of, if not the display, and whether only of those in
    /// it.
    pub(crate) layer: Option<(i32, bool)>,
    /// The part of the layer or the display that is in it.
    pub(crate) crop: Rect,
    /// How much of that a pixel of it is, across and down.
    pub(crate) scale: (f32, f32),
    /// The layers that are not, nor those in them.
    pub(crate) without: &'a [i32],
    /// Whether it shows what is secure, which is black otherwise.
    pub(crate) secure: bool,
}

/// Every layer, by ID.
#[derive(Debug, Default)]
pub(crate) struct Scene {
    layers: BTreeMap<i32, Layer>,
}

impl Scene {
    /// Adds layer `id`, made in `parent` if in any, hidden or with a colour
    /// (black, until it is given another) if it is made so.
    pub(crate) fn add(&mut self, id: i32, parent: Option<i32>, hidden: bool, color: bool) {
        let mut place = Place {
            parent,
            flags: if hidden { HIDDEN } else { 0 },
            ..Place::default()
        };
        if color {
            place.color = [0.0, 0.0, 0.0, 1.0];
        }
        let layer = Layer {
            place,
            root: parent.is_none(),
            ..Layer::default()
        };
        self.layers.insert(id, layer);
    }

    /// Adds layer `id`, which shows what layer `of` does, with those in it, once
    /// it is put in another.
    pub(crate) fn copy(&mut self, id: i32, of: i32) {
        let layer = Layer {
            copies: Some(of),
            ..Layer::default()
        };
        self.layers.insert(id, layer);
    }

    /// Whether layer `id`, or one it is in, is secure.
    fn is_secure(&self, id: i32) -> bool {
        let up = |layer: &&Layer| self.layers.get(&layer.place.parent?);
        std::iter::successors(self.layers.get(&id), up)
            .take(MAX_DEPTH as usize)
            .any(|layer| layer.place.flags & SECURE != 0)
    }

    /// Changes layer `id`: what of `new` the bits of `what` name.
    pub(crate) fn change(&mut self, id: i32, what: i64, new: &Place) {
        let Some(layer) = self.layers.get_mut(&id) else {
            return;
        };
        let place = &mut layer.place;
        let has = |bit: i64| what & bit != 0;
        if has(change::POSITION) {
            (place.x, place.y) = (new.x, new.y);
        }
        if has(change::LAYER) {
            place.z = new.z;
        }
        if has(change::ALPHA) {
            place.color[3] = new.color[3];
        }
        if has(change::MATRIX) {
            place.matrix = new.matrix;
        }
        if has(change::FLAGS) {
            place.flags = place.flags & !new.mask | new.flags & new.mask;
        }
        if has(change::LAYER_STACK) {
            place.stack = new.stack;
        }
        if has(change::BUFFER_CROP) {
            place.buffer_crop = new.buffer_crop;
        }
        if has(change::COLOR) {
            place.color[..3].copy_from_slice(&new.color[..3]);
        }
        if has(change::BUFFER_TRANSFORM) {
            place.transform = new.transform;
        }
        if has(change::DATASPACE) {
            place.dataspace = new.dataspace;
        }
        if has(change::CROP) {
            place.crop = new.crop;
        }
        if has(change::DESTINATION_FRAME) {
            place.frame = new.frame;
        }
        if has(change::TRUSTED_OVERLAY) {
            place.trusted = new.trusted;
        }
        if has(change::REPARENT) {
            place.parent = new.parent;
            layer.root = false;
        }
        if has(change::RELATIVE_LAYER) {
            (place.relative, place.z) = (new.relative, new.z);
        }
        // An order of its own again.
        if has(change::LAYER) || has(change::REPARENT) && place.parent.is_none() {
            place.relative = None;
        }
    }

    /// Whether layer `id` is in no other, or is none.
    pub(crate) fn is_alone(&self, id: i32) -> bool {
        (self.layers.get(&id)).is_none_or(|layer| layer.place.parent.is_none())
    }

    /// Takes layer `id` away. Those in it are in none then, and not shown.
    pub(crate) fn remove(&mut self, id: i32) {
        self.layers.remove(&id);
        for layer in self.layers.values_mut() {
            layer.place.parent = layer.place.parent.filter(|&parent| parent != id);
        }
    }

    /// Has layer `id` show `picture`, or none.
    pub(crate) fn show(&mut self, id: i32, picture: Option<Arc<Picture>>) {
        if let Some(layer) = self.layers.get_mut(&id) {
            layer.picture = picture;
            layer.showings += 1;
        }
    }

    /// What is to be seen on a display of `width` by `height` that shows the
    /// layers of `stack`, from the back to the front.
    pub(crate) fn flatten(&self, stack: i32, width: f32, height: f32) -> Vec<Item> {
        let mut flat = self.flat(stack, width, height);
        for &(_, id) in &flat.children.get(&None).cloned().unwrap_or_default() {
            flat.visit(id, false, 0);
        }
        flat.items
    }

    /// The windows among the layers of `stack`, which `infos` describes, as
    /// they are on a panel of `size` with the display turned by `turn`: from the front to
    /// the back, and those that are hidden too.
    pub(crate) fn windows(
        &self,
        stack: i32,
        size: (f32, f32),
        turn: Turn,
        infos: &BTreeMap<i32, WindowInfo>,
    ) -> Vec<WindowInfo> {
        let panel = turn.to_panel(size);
        let (width, height) = turn.size(size);
        let mut flat = self.flat(stack, width, height);
        let mut order = Vec::new();
        for &(_, id) in &flat.children.get(&None).cloned().unwrap_or_default() {
            flat.order(id, false, 0, &mut order);
        }
        let front_first = order.iter().rev();
        front_first
            .filter_map(|&(id, hidden)| {
                let info = infos.get(&id).filter(|info| info.takes_input())?;
                Some(info.placed(id, stack, &flat.site(id, hidden, info)?.seen_by(panel)))
            })
            .collect()
    }

    /// The size of what layer `id` shows itself, 0 if that is nothing; `None`
    /// if there is no such layer.
    pub(crate) fn size_of(&self, id: i32) -> Option<(f32, f32)> {
        let layer = self.layers.get(&id)?;
        let shown = match layer.size() {
            Some(size) if layer.place.crop.is_empty() => size,
            Some(size) => size.intersect(layer.place.crop),
            None => layer.place.crop,
        };
        Some((shown.width().max(0.0), shown.height().max(0.0)))
    }

    /// What is in the picture `view` asks for, from the back to the front, and
    /// whether any of it is secure.
    pub(crate) fn view(&self, view: &View<'_>) -> (Vec<Item>, bool) {
        /// Farther than anything is: a layer need not be on the display.
        const FAR: f32 = 1e6;
        let far = Rect::new(-FAR, -FAR, FAR, FAR);
        let mut flat = self.flat(FIRST_STACK, FAR, FAR);
        flat.picture = Some(view);
        flat.display = far;
        let mut from = Map::IDENTITY;
        match view.layer {
            Some((id, children_only)) => {
                // As it is by itself, whatever it is in: where it is only
                // counts for what is ordered in it but has another parent.
                let place = &self.layers[&id].place;
                from = flat.place(id, 0).map_or(Map::IDENTITY, |placed| placed.map);
                let own = |flag: i32| place.flags & flag != 0;
                let shown = if children_only || place.crop.is_empty() {
                    view.crop
                } else {
                    view.crop.intersect(place.crop)
                };
                let placed = Placed {
                    map: from,
                    bounds: match self.layers[&id].size() {
                        Some(size) if !children_only => shown.intersect(size),
                        _ => shown,
                    },
                    alpha: if children_only { 1.0 } else { place.color[3] },
                    hidden: !children_only && own(HIDDEN),
                    trusted: false,
                    secure: own(SECURE),
                };
                flat.placed = BTreeMap::from([(id, Some(placed))]);
                flat.visit(id, false, 0);
            }
            None => {
                for &(_, id) in &flat.children.get(&None).cloned().unwrap_or_default() {
                    flat.visit(id, false, 0);
                }
            }
        }
        let secure = flat.secure;
        let from = from.after(Map {
            a: view.scale.0,
            d: view.scale.1,
            tx: view.crop.left,
            ty: view.crop.top,
            ..Map::IDENTITY
        });
        let size = (
            view.crop.width() / view.scale.0,
            view.crop.height() / view.scale.1,
        );
        let whole = Rect::new(0.0, 0.0, size.0, size.1);
        let seen = flat.items.into_iter().filter_map(|item| {
            let map = item.map.after(from);
            let on_display = map.inverse()?.bounds(item.bounds).intersect(whole);
            (!on_display.is_empty()).then_some(Item {
                map,
                on_display,
                ..item
            })
        });
        (seen.collect(), secure)
    }

    fn flat<'a>(&'a self, stack: i32, width: f32, height: f32) -> Flat<'a> {
        // Those in each layer, or above or below it, in order.
        let mut children: BTreeMap<Option<i32>, Vec<(i32, i32)>> = BTreeMap::new();
        for (&id, layer) in &self.layers {
            let place = &layer.place;
            let of = match place.relative.or(place.parent) {
                None if !layer.root || place.stack != stack => continue,
                of => of,
            };
            children.entry(of).or_default().push((place.z, id));
        }
        for list in children.values_mut() {
            list.sort_unstable();
        }
        Flat {
            scene: self,
            children,
            display: Rect::new(0.0, 0.0, width, height),
            placed: BTreeMap::new(),
            items: Vec::new(),
            copying: Vec::new(),
            copied: 0,
            picture: None,
            secure: false,
        }
    }
}

/// A scene as it is flattened.
struct Flat<'a> {
    scene: &'a Scene,
    /// Those in each layer, with their orders.
    children: BTreeMap<Option<i32>, Vec<(i32, i32)>>,
    display: Rect,
    /// Where the layers worked out so far are.
    placed: BTreeMap<i32, Option<Placed>>,
    items: Vec<Item>,
    /// The layers whose copies are being visited, each within the one before.
    copying: Vec<i32>,
    /// How many layers were visited in copies.
    copied: u32,
    /// The picture it is for, if not the display.
    picture: Option<&'a View<'a>>,
    /// Whether any of the items is secure.
    secure: bool,
}

impl Flat<'_> {
    /// Visits layer `id` and those in it: the ones ordered below 0, itself,
    /// and the others.
    fn visit(&mut self, id: i32, hidden: bool, depth: u32) {
        self.copied += u32::from(!self.copying.is_empty());
        if depth > MAX_DEPTH || self.copied > MAX_COPIED {
            return;
        }
        let Some(placed) = self.place(id, 0) else {
            return;
        };
        let hidden = hidden || placed.hidden;
        let left_out = self.picture.is_some_and(|picture| {
            let flags = self.scene.layers[&id].place.flags;
            flags & SKIPS_PICTURES != 0 || picture.without.contains(&id)
        });
        if hidden || left_out {
            return;
        }
        let children = self.children.get(&Some(id)).cloned().unwrap_or_default();
        let (below, above) = children.split_at(children.partition_point(|&(z, _)| z < 0));
        for &(_, child) in below {
            self.visit(child, hidden, depth + 1);
        }
        if self.picture.is_none_or(|p| p.layer != Some((id, true))) {
            let item = self.item(id, placed);
            self.secure |= placed.secure && item.is_some();
            self.items.extend(item);
        }
        if let Some(of) = self.scene.layers[&id].copies {
            self.copy(of, placed, depth + 1);
        }
        for &(_, child) in above {
            self.visit(child, hidden, depth + 1);
        }
    }

    /// Visits layer `of` and those in it as if it were in one at `within`. Where
    /// it is itself does not count, and nor does what it is in, but that its
    /// copy is as secure. Copies are seen and take no input.
    fn copy(&mut self, of: i32, within: Placed, depth: u32) {
        let Some(layer) = self.scene.layers.get(&of) else {
            return;
        };
        // One in a copy of itself would have no end.
        if self.copying.contains(&of) {
            return;
        }
        let mut bounds = within.bounds;
        if !layer.place.crop.is_empty() {
            bounds = bounds.intersect(layer.place.crop);
        }
        if let Some(size) = layer.size() {
            bounds = bounds.intersect(size);
        }
        let placed = Placed {
            bounds,
            alpha: within.alpha * layer.place.color[3],
            hidden: layer.place.flags & HIDDEN != 0,
            secure: within.secure || self.scene.is_secure(of),
            ..within
        };
        let outside = std::mem::replace(&mut self.placed, BTreeMap::from([(of, Some(placed))]));
        self.copying.push(of);
        self.visit(of, false, depth);
        self.copying.pop();
        self.placed = outside;
    }

    /// Puts layer `id` and those in it in `order`, as [`Flat::visit`] visits
    /// them, but with the hidden ones, and whether each is.
    fn order(&mut self, id: i32, hidden: bool, depth: u32, order: &mut Vec<(i32, bool)>) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(placed) = self.place(id, 0) else {
            return;
        };
        let hidden = hidden || placed.hidden;
        let children = self.children.get(&Some(id)).cloned().unwrap_or_default();
        let (below, above) = children.split_at(children.partition_point(|&(z, _)| z < 0));
        for &(_, child) in below {
            self.order(child, hidden, depth + 1, order);
        }
        order.push((id, hidden));
        for &(_, child) in above {
            self.order(child, hidden, depth + 1, order);
        }
    }

    /// Where the window that layer `id` is, which `info` describes, takes
    /// input. One with a picture takes it in its parent's coordinates, as its
    /// own only make the picture fit.
    fn site(&mut self, id: i32, hidden: bool, info: &WindowInfo) -> Option<Site> {
        let placed = self.place(id, 0)?;
        let crop = info.crop.and_then(|crop| self.place(crop, 0));
        let crop = crop.map(|crop| crop.map.bounds(crop.bounds));
        let layer = &self.scene.layers[&id];
        let place = &layer.place;
        let cropped = |size: Rect| {
            if place.crop.is_empty() {
                size
            } else {
                size.intersect(place.crop)
            }
        };
        let size = layer.size().map(cropped);
        let size = size.or((!place.crop.is_empty()).then_some(place.crop));
        let (mut outer, mut bounds, mut shown) = (placed.map, size, placed.bounds);
        if layer.picture.is_some() {
            let own = layer.map();
            outer = placed.map.after(own.inverse()?);
            bounds = bounds.map(|bounds| own.bounds(bounds));
            shown = own.bounds(shown);
        }
        #[expect(clippy::cast_precision_loss, reason = "a small margin")]
        let inset = info.inset as f32;
        let within = |bounds: Rect| {
            let across = inset.clamp(0.0, bounds.width().max(0.0) / 2.0);
            let down = inset.clamp(0.0, bounds.height().max(0.0) / 2.0);
            Rect::new(
                bounds.left + across,
                bounds.top + down,
                bounds.right - across,
                bounds.bottom - down,
            )
        };
        let on_display = |bounds: Rect| outer.bounds(shown.intersect(bounds));
        // One with no size of its own is touched as far as what it is in lets
        // it, if it is touched all over, but counts from where it is.
        let whole = on_display(within(bounds.unwrap_or(shown)));
        let within = within(bounds.unwrap_or_default());
        let start = Map {
            tx: within.left,
            ty: within.top,
            ..Map::IDENTITY
        };
        Some(Site {
            map: outer.after(start),
            frame: bounds.map_or(outer.bounds(within), |_| whole),
            whole,
            size: size.map(|size| (size.width(), size.height())),
            alpha: placed.alpha,
            trusted: placed.trusted,
            visible: !hidden && (layer.picture.is_none() || placed.alpha > 0.0),
            crop,
        })
    }

    /// Where layer `id` is, `depth` parents down from the one asked for;
    /// `None` if it is not on the display.
    fn place(&mut self, id: i32, depth: u32) -> Option<Placed> {
        if let Some(&placed) = self.placed.get(&id) {
            return placed;
        }
        if depth > MAX_DEPTH {
            return None;
        }
        let layer = self.scene.layers.get(&id)?;
        let parent = match layer.place.parent {
            Some(parent) => self.place(parent, depth + 1),
            // One that is only ordered in what is copied is not in the copy.
            None => (layer.root && self.copying.is_empty()).then_some(Placed {
                map: Map::IDENTITY,
                bounds: self.display,
                alpha: 1.0,
                hidden: false,
                trusted: false,
                secure: false,
            }),
        };
        let placed = parent.and_then(|parent| {
            let map = layer.map();
            let mut bounds = map.inverse()?.bounds(parent.bounds);
            if !layer.place.crop.is_empty() {
                bounds = bounds.intersect(layer.place.crop);
            }
            if let Some(size) = layer.size() {
                bounds = bounds.intersect(size);
            }
            Some(Placed {
                map: parent.map.after(map),
                bounds,
                alpha: parent.alpha * layer.place.color[3],
                hidden: parent.hidden || layer.place.flags & HIDDEN != 0,
                trusted: match layer.place.trusted {
                    0 => parent.trusted,
                    own => own == TRUSTED,
                },
                secure: parent.secure || layer.place.flags & SECURE != 0,
            })
        });
        self.placed.insert(id, placed);
        placed
    }

    /// What is to be seen of layer `id` itself, at `placed`.
    fn item(&self, id: i32, placed: Placed) -> Option<Item> {
        let layer = &self.scene.layers[&id];
        let place = &layer.place;
        let alpha = channel(placed.alpha);
        let on_display = placed.map.bounds(placed.bounds).intersect(self.display);
        if alpha == 0 || placed.bounds.is_empty() || on_display.is_empty() {
            return None;
        }
        let black = placed.secure && self.picture.is_some_and(|picture| !picture.secure);
        let paint = match &layer.picture {
            Some(picture) => Paint::Picture {
                picture: Arc::clone(picture),
                showing: layer.showings,
                map: pixels(picture, place.transform, place.buffer_crop)?,
                alpha: picture.alpha && place.flags & OPAQUE == 0,
                colors: Colors::of(place.dataspace),
            },
            None if place.color[..3].iter().all(|&c| c >= 0.0) => {
                let [r, g, b, _] = place.color.map(channel);
                Paint::Color(255 << 24 | b << 16 | g << 8 | r)
            }
            None => return None,
        };
        let paint = if black {
            Paint::Color(255 << 24)
        } else {
            paint
        };
        Some(Item {
            map: placed.map.inverse()?,
            bounds: placed.bounds,
            on_display,
            alpha,
            paint,
        })
    }
}

/// A part of 1, of 255.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "from 0 to 255, and no number is 0"
)]
fn channel(part: f32) -> u32 {
    (part.clamp(0.0, 1.0) * 255.0).round() as u32
}

/// The map from the coordinates of a layer with `picture`, turned by
/// `transform`, to the picture's pixels: all of them, or those in `crop`.
#[expect(clippy::cast_precision_loss, reason = "sides are small")]
fn pixels(picture: &Picture, transform: i32, crop: Rect) -> Option<Map> {
    let (w, h) = (picture.width as f32, picture.height as f32);
    // From the picture to the layer: mirrored, and then turned.
    let mut map = Map::IDENTITY;
    if transform & FLIP_H != 0 {
        (map.a, map.tx) = (-1.0, w);
    }
    if transform & FLIP_V != 0 {
        (map.d, map.ty) = (-1.0, h);
    }
    if transform & ROT_90 != 0 {
        let turn = Map {
            a: 0.0,
            b: -1.0,
            c: 1.0,
            d: 0.0,
            tx: h,
            ty: 0.0,
        };
        map = turn.after(map);
    }
    let whole = Rect::new(0.0, 0.0, w, h);
    let crop = if crop.is_empty() {
        whole
    } else {
        crop.intersect(whole)
    };
    // Nothing of the picture is asked for.
    if crop.is_empty() {
        return None;
    }
    let part = Map {
        a: crop.width() / w,
        d: crop.height() / h,
        tx: crop.left,
        ty: crop.top,
        ..Map::IDENTITY
    };
    Some(part.after(map.inverse()?))
}

/// `color`, premultiplied, over `under`, with `alpha` of 255 of it. Both have
/// red lowest.
fn over(color: u32, alpha: u32, under: u32) -> u32 {
    // Two channels at a time, each with room for a product, over 255 and
    // rounded.
    let scale = |pair: u32, by: u32| {
        let product = pair * by + 0x80_0080;
        (product + (product >> 8 & 0xff_00ff)) >> 8 & 0xff_00ff
    };
    let (low, high) = (color & 0xff_00ff, color >> 8 & 0xff_00ff);
    let (low, high) = (scale(low, alpha), scale(high, alpha));
    let rest = 255 - (high >> 16);
    let under_low = scale(under & 0xff_00ff, rest);
    let under_high = scale(under >> 8 & 0xff_00ff, rest);
    // A colour brighter than its alpha allows must not spill over.
    let add = |a: u32, b: u32| {
        let sum = a + b;
        let full = (sum >> 8 & 0x1_0001) * 0xff;
        (sum | full) & 0xff_00ff
    };
    add(low, under_low) | add(high, under_high) << 8
}

/// Draws `items`, from the back to the front, over `ground`: into `rows`, each
/// with where it is on the display, of `width` pixels, red lowest.
fn compose(items: &[Item], ground: u32, width: usize, rows: &mut [(usize, &mut [u32])]) {
    // The row of each item's picture read last: rows next to each other
    // often want the same.
    let mut read: Vec<(Option<usize>, Vec<u32>)> = vec![(None, Vec::new()); items.len()];
    // Each row is drawn aside, so that wherever it goes only ever has it
    // finished: never an app without the bar in front of it.
    let mut drawn = vec![0; width];
    for (y, to) in rows {
        let row = &mut drawn[..];
        // What an opaque item covers from side to side is not seen.
        let covers = |item: &Item| item.covered(width).is_some_and(|rows| rows.contains(y));
        let seen = items.iter().rposition(covers);
        if seen.is_none() {
            row.fill(ground);
        }
        let seen = seen.unwrap_or(0);
        for (item, read) in items[seen..].iter().zip(&mut read[seen..]) {
            item.draw(*y, row, read);
        }
        to[..width].copy_from_slice(row);
    }
}

/// The whole pixels whose middles are from `from` to `to`, up to `size`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "what is below 0 is 0, and what is too much the size"
)]
fn span(from: f32, to: f32, size: usize) -> Range<usize> {
    let pixel = |edge: f32| ((edge - 0.5).ceil().max(0.0) as usize).min(size);
    pixel(from)..pixel(to)
}

impl Item {
    /// The rows of a display of `width` in which nothing behind it is seen,
    /// if there may be any.
    fn covered(&self, width: usize) -> Option<Range<usize>> {
        let opaque = match self.paint {
            Paint::Color(_) => true,
            Paint::Picture { alpha, .. } => !alpha,
        };
        let on = self.on_display;
        let whole = opaque
            && self.alpha == 255
            && self.is_straight()
            && span(on.left, on.right, width) == (0..width);
        whole.then(|| span(on.top, on.bottom, usize::MAX))
    }

    /// It, for the GPU to draw on a display of `size`.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn drawn(&self, (width, height): (usize, usize)) -> Drawn<'_> {
        let on = self.on_display;
        let (across, down) = (
            span(on.left, on.right, width),
            span(on.top, on.bottom, height),
        );
        let edges = |rect: Rect| [rect.left, rect.top, rect.right, rect.bottom];
        let (opaque, color, picture) = match &self.paint {
            Paint::Color(color) => (
                true,
                color.to_le_bytes().map(|c| f32::from(c) / 255.0),
                None,
            ),
            Paint::Picture {
                picture,
                map,
                alpha,
                colors,
                ..
            } => {
                // Not what is next to the part that is asked for: a decoder
                // may leave anything there.
                let whole = Rect::new(0.0, 0.0, picture.width as f32, picture.height as f32);
                let within = map.bounds(self.bounds).intersect(whole);
                let left = within.left.floor().min(whole.right - 1.0);
                let top = within.top.floor().min(whole.bottom - 1.0);
                let within = Rect {
                    left,
                    top,
                    right: within.right.ceil().max(left + 1.0),
                    bottom: within.bottom.ceil().max(top + 1.0),
                };
                (
                    !alpha,
                    [0.0; 4],
                    Some(picture.drawn(map.after(self.map), edges(within), *colors)),
                )
            }
        };
        Drawn {
            area: [across.start, down.start, across.end, down.end].map(|edge| edge as f32),
            // Straight on, all of that shows.
            bounds: if self.is_straight() {
                EVERYWHERE
            } else {
                edges(self.bounds)
            },
            layer: self.map,
            alpha: self.alpha as f32 / 255.0,
            opaque,
            color,
            picture,
        }
    }

    /// Whether its sides are along the display's, so that all of the part of
    /// the display it may be in is its.
    fn is_straight(&self) -> bool {
        self.map.b == 0.0 && self.map.c == 0.0
    }

    /// Draws what of it is in row `y`.
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "sides are small, and what is below 0 is 0"
    )]
    fn draw(&self, y: usize, row: &mut [u32], read: &mut (Option<usize>, Vec<u32>)) {
        let on = self.on_display;
        if !span(on.top, on.bottom, usize::MAX).contains(&y) {
            return;
        }
        let across = span(on.left, on.right, row.len());
        let middle = y as f32 + 0.5;
        // Straight on, the whole of the row that is on the display shows.
        let straight = self.is_straight();
        let shows = |x: f32, y: f32| {
            let b = self.bounds;
            straight || x >= b.left && x < b.right && y >= b.top && y < b.bottom
        };
        let (picture, map, alpha, colors) = match &self.paint {
            Paint::Color(color) if straight => {
                for under in &mut row[across] {
                    *under = over(*color, self.alpha, *under);
                }
                return;
            }
            Paint::Color(color) => {
                for x in across {
                    let (lx, ly) = self.map.apply(x as f32 + 0.5, middle);
                    if shows(lx, ly) {
                        row[x] = over(*color, self.alpha, row[x]);
                    }
                }
                return;
            }
            Paint::Picture {
                picture,
                map,
                alpha,
                colors,
                ..
            } => (picture, map.after(self.map), *alpha, *colors),
        };
        let opaque = if alpha { 0 } else { 255 << 24 };
        // Most are shown as large as they are: no pixel has to be looked for.
        if straight && let Some((x, y)) = map.start(&across, y, picture) {
            let row = &mut row[across];
            if !alpha && self.alpha == 255 {
                picture.row(x, y, colors, row);
                row.iter_mut().for_each(|pixel| *pixel |= opaque);
                return;
            }
            read.0 = None;
            read.1.resize(row.len(), 0);
            picture.row(x, y, colors, &mut read.1);
            for (under, color) in row.iter_mut().zip(&read.1) {
                *under = over(color | opaque, self.alpha, *under);
            }
            return;
        }
        let (last_x, last_y) = (picture.width - 1, picture.height - 1);
        for x in across {
            let at = x as f32 + 0.5;
            if !straight {
                let (lx, ly) = self.map.apply(at, middle);
                if !shows(lx, ly) {
                    continue;
                }
            }
            let (px, py) = map.apply(at, middle);
            let (px, py) = ((px as usize).min(last_x), (py as usize).min(last_y));
            // A row on the display goes over many of a turned picture.
            let color = if map.c == 0.0 {
                if read.0 != Some(py) {
                    read.1.resize(picture.width, 0);
                    picture.row(0, py, colors, &mut read.1);
                    read.0 = Some(py);
                }
                read.1[px]
            } else {
                picture.pixel(px, py, colors)
            } | opaque;
            row[x] = if color >> 24 == 255 && self.alpha == 255 {
                color
            } else {
                over(color, self.alpha, row[x])
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use lx::gralloc::{Buffer, Descriptor};
    use lx::syscall::gralloc::buffer_file;

    use super::*;
    use crate::window::gpu;

    #[test]
    fn pictures_in_16_bits_have_their_colours() {
        for (small, wide) in [
            (0x0000, 0xff00_0000),
            (0xffff, 0xffff_ffff),
            (0xf800, 0xff00_00ff),
            (0x07e0, 0xff00_ff00),
            (0x001f, 0xffff_0000),
            (0x8410, 0xff84_8284),
        ] {
            assert_eq!(widened(small), wide, "{small:x}");
        }
        // Two pixels are in each word.
        let picture = Picture::of(&file(2, 1, RGB_565, &[0x07e0_f800])).unwrap();
        let mut row = [0; 2];
        picture.row(0, 0, Colors::of(0), &mut row);
        assert_eq!(row, [0xff00_00ff, 0xff00_ff00]);
        assert_eq!(picture.pixel(1, 0, Colors::of(0)), 0xff00_ff00);
        assert!(!picture.alpha);
    }

    #[test]
    fn a_picture_in_a_format_left_to_gralloc_has_the_one_it_chose() {
        let picture = Picture::of(&file(2, 1, IMPLEMENTATION_DEFINED, &[0x8000_0080, RED]));
        let picture = picture.unwrap();
        assert_eq!((picture.layout, picture.alpha), (Layout::Wide, true));
        assert_eq!(picture.pixel(0, 0, Colors::of(0)), 0x8000_0080);
        assert_eq!(picture.pixel(1, 0, Colors::of(0)), RED);
        // `VIDEO_ENCODER`.
        let video = file_for(0x33 | 1 << 16, 2, 2, IMPLEMENTATION_DEFINED, &[]);
        let picture = Picture::of(&video).unwrap();
        assert!(matches!(picture.layout, Layout::Video(_)));
        assert!(!picture.alpha);
    }

    /// A video's picture of `width` by `height`, in which each pixel's
    /// brightness is told by `bright`, and each pair's colours by `color`.
    fn video(
        (width, height): (usize, usize),
        format: i32,
        bright: impl Fn(usize, usize) -> u8,
        color: impl Fn(usize, usize) -> [u8; 2],
    ) -> Picture {
        let description = file(width, height, format, &[]);
        let picture = Picture::of(&description).unwrap();
        let Layout::Video([y_part, blue, red]) = picture.layout else {
            panic!("{:?}", picture.layout);
        };
        let write = |part: Samples, x: usize, y: usize, byte: u8| {
            let at = part.offset + y * part.stride + x * part.step;
            let at = lx::gralloc::HEADER_SIZE + at as u64;
            assert_eq!(description.host().unwrap().pwrite(&[byte], at), Ok(1));
        };
        for (x, y) in (0..height).flat_map(|y| (0..width).map(move |x| (x, y))) {
            write(y_part, x, y, bright(x, y));
            let [b, r] = color(x / 2, y / 2);
            write(blue, x / 2, y / 2, b);
            write(red, x / 2, y / 2, r);
        }
        picture
    }

    #[test]
    fn a_videos_picture_has_its_colours_wherever_it_is_read() {
        // Wider than a block, and of odd sides.
        let (width, height) = (151, 5);
        let bright = |x: usize, y: usize| u8::try_from((x * 7 + y * 31) % 256).unwrap();
        let color = |x: usize, y: usize| {
            [x * 11 + y * 3, 255 - x * 5 % 256 + y].map(|c| u8::try_from(c % 256).unwrap())
        };
        let colors = Colors::of(2 << 16);
        let wanted = |x: usize, y: usize| {
            let [blue, red] = color(x / 2, y / 2);
            colors.pixels(&[bright(x, y); 64], &[blue; 32], &[red; 32])[0]
        };
        // NV12, NV21, YV12 and P010.
        for format in [0x23, 0x11, 0x3231_5659, 0x36] {
            let picture = video((width, height), format, bright, color);
            assert!(!picture.alpha);
            for y in 0..height {
                for (from, to) in [(0, width), (1, width), (3, 4), (63, 131), (64, 128), (9, 9)] {
                    let mut row = vec![0; to - from];
                    picture.row(from, y, colors, &mut row);
                    let all: Vec<u32> = (from..to).map(|x| wanted(x, y)).collect();
                    assert_eq!(row, all, "{format:x} {y} {from}..{to}");
                }
                assert_eq!(picture.pixel(150, y, colors), wanted(150, y));
            }
        }
    }

    #[test]
    fn a_layer_shows_a_video_in_the_colours_it_says() {
        let mut scene = scene();
        picture(&mut scene, 2, (2, 2), &[0; 4]);
        // Red, in the standard of high definition.
        let red = video((2, 2), 0x23, |_, _| 63, |_, _| [102, 240]);
        scene.show(2, Some(Arc::new(red)));
        let say = |scene: &mut Scene, what, dataspace| {
            let place = Place {
                dataspace,
                ..Place::default()
            };
            set(scene, 2, what, place);
            draw(scene, 2, 2)[0]
        };
        let high = say(&mut scene, change::DATASPACE, 1 << 16);
        assert_eq!(
            high,
            Colors::of(0).pixels(&[63; 64], &[102; 32], &[240; 32])[0]
        );
        // Not said, it stays.
        assert_eq!(say(&mut scene, change::ALPHA, 2 << 16), high);
        assert_ne!(say(&mut scene, change::DATASPACE, 2 << 16), high);
    }

    /// A video's picture of one colour, a light red.
    fn plain_video(size: (usize, usize), format: i32) -> Arc<Picture> {
        Arc::new(video(size, format, |_, _| 120, |_, _| [110, 180]))
    }

    fn placed(map: [f32; 4], x: f32, y: f32) -> Place {
        Place {
            matrix: map,
            x,
            y,
            ..Place::default()
        }
    }

    /// Whether no channel of any pixel differs by more than 2.
    fn is_alike(one: &[u32], other: &[u32]) -> bool {
        let channels = |pixels: &[u32]| -> Vec<u8> {
            pixels
                .iter()
                .flat_map(|pixel| pixel.to_le_bytes())
                .collect()
        };
        let pairs = channels(one).into_iter().zip(channels(other));
        one.len() == other.len() && pairs.into_iter().all(|(a, b)| a.abs_diff(b) <= 2)
    }

    #[test]
    fn the_gpu_draws_what_the_cpu_does() {
        // With each kind of layer: seen through, turned, and larger than it is.
        for format in [0x23, 0x11, 0x3231_5659, 0x36] {
            let mut scene = scene();
            color(
                &mut scene,
                2,
                1,
                [0.2, 0.4, 0.6],
                0,
                Rect::new(0.0, 0.0, 40.0, 30.0),
            );
            picture(&mut scene, 3, (8, 6), &[0; 48]);
            scene.show(3, Some(plain_video((8, 6), format)));
            set(
                &mut scene,
                3,
                change::POSITION | change::MATRIX,
                placed([2.0, 0.0, 0.0, 3.0], 3.0, 4.0),
            );
            let mixed: Vec<u32> = (0..64).map(|i| 0x8000_0000 + i * 0x01_0201).collect();
            picture(&mut scene, 4, (8, 8), &mixed);
            set(
                &mut scene,
                4,
                change::POSITION,
                placed([1.0, 0.0, 0.0, 1.0], 6.0, 7.0),
            );
            picture(&mut scene, 5, (4, 4), &[GREEN; 16]);
            set(
                &mut scene,
                5,
                change::POSITION | change::MATRIX,
                placed([0.8, 0.6, -0.6, 0.8], 30.0, 9.0),
            );
            let frame = Frame(scene.flatten(0, 40.0, 30.0));
            assert!(frame.has_video((40, 30)));
            let mut wanted = vec![0; 1200];
            frame.draw(40, &mut wanted, 40, &Rows::all(30));
            let Some(drawn) = gpu::drawn(&frame, (40, 30), &Rows::all(30), WHITE, false) else {
                return;
            };
            assert!(is_alike(&drawn, &wanted), "{format:x}");
            // The other rows stay as they were.
            let drawn = gpu::drawn(&frame, (40, 30), &rows(30, &[(5, 9)]), WHITE, false).unwrap();
            assert!(is_alike(&drawn[5 * 40..9 * 40], &wanted[5 * 40..9 * 40]));
            assert!(
                drawn[..5 * 40]
                    .iter()
                    .chain(&drawn[9 * 40..])
                    .all(|&p| p == WHITE)
            );
        }
    }

    /// `HAL_DATASPACE_DISPLAY_P3`, and `HAL_DATASPACE_V0_SCRGB_LINEAR`.
    const P3: i32 = 143_261_696;
    const SCRGB_LINEAR: i32 = 406_913_024;

    #[test]
    fn a_picture_may_have_wide_colors() {
        // Red of each kind of picture, and half as much of white.
        let halves = file(
            4,
            2,
            RGBA_FP16,
            &[0x3c00, 0x3c00_0000, 0x3800_3800, 0x3800_3800],
        );
        let tens = file(4, 1, RGBA_1010102, &[0xc000_03ff, 0xaaaa_aaaa]);
        let bytes = file(4, 1, RGBA_8888, &[RED, 0x8080_8080]);
        for (buffer, linear) in [(bytes, false), (tens, false), (halves, true)] {
            let mut scene = scene();
            picture(&mut scene, 2, (1, 1), &[0]);
            scene.show(2, Some(Arc::new(Picture::of(&buffer).unwrap())));
            color(
                &mut scene,
                3,
                1,
                [1.0, 0.0, 0.0],
                -1,
                Rect::new(3.0, 0.0, 4.0, 1.0),
            );
            let frame = |scene: &Scene| Frame(scene.flatten(0, 4.0, 1.0));
            assert!(!frame(&scene).is_wide((4, 1)), "nothing says so");
            let space = Place {
                dataspace: if linear { SCRGB_LINEAR } else { P3 },
                ..Place::default()
            };
            set(&mut scene, 2, change::DATASPACE, space);
            let frame = frame(&scene);
            assert!(frame.is_wide((4, 1)) && !frame.has_video((4, 1)));
            let mut srgb = vec![0; 4];
            frame.draw(4, &mut srgb, 4, &Rows::all(1));
            assert_eq!(srgb[0], RED, "the most there is");
            let all = Rows::all(1);
            let Some(narrow) = gpu::drawn(&frame, (4, 1), &all, 0, false) else {
                return;
            };
            assert!(is_alike(&narrow, &srgb), "{narrow:x?} {srgb:x?}");
            // In Display P3, its own red stays, and that of sRGB is weaker.
            let wide = gpu::drawn(&frame, (4, 1), &all, 0, true).unwrap();
            let weaker = 0xff23_33ea;
            let first = if linear { weaker } else { RED };
            assert!(is_alike(&[wide[0], wide[3]], &[first, weaker]), "{wide:x?}");
            assert!(is_alike(&wide[1..2], &srgb[1..2]), "greys are the same");
        }
    }

    #[test]
    fn the_gpu_scales_a_video_smoothly_and_reads_no_more_than_its_crop() {
        // Black, white, and then what a decoder left there.
        let bright = |x: usize, _| [16, 235, 126][x / 4];
        let color = |x: usize, _| [[128, 128], [255, 0]][x / 4];
        let picture_ = video((12, 4), 0x23, bright, color);
        let mut scene = scene();
        picture(&mut scene, 2, (12, 4), &[0; 48]);
        scene.show(2, Some(Arc::new(picture_)));
        let place = Place {
            buffer_crop: Rect::new(0.0, 0.0, 8.0, 4.0),
            frame: Rect::new(0.0, 0.0, 32.0, 16.0),
            ..Place::default()
        };
        set(
            &mut scene,
            2,
            change::BUFFER_CROP | change::DESTINATION_FRAME,
            place,
        );
        let frame = Frame(scene.flatten(0, 32.0, 16.0));
        let Some(drawn) = gpu::drawn(&frame, (32, 16), &Rows::all(16), 0, false) else {
            return;
        };
        let row: Vec<u8> = drawn[32 * 8..][..32]
            .iter()
            .map(|p| p.to_le_bytes()[1])
            .collect();
        assert!(row.is_sorted(), "{row:?}");
        assert_eq!((row[0], row[31]), (0, 255), "{row:?}");
        let between = row.iter().filter(|&&p| p > 5 && p < 250).count();
        assert_eq!(between, 4, "{row:?}");
        assert!(is_alike(&drawn[31..32], &[WHITE]), "{:x}", drawn[31]);
    }

    #[test]
    fn a_video_behind_an_app_is_not_seen() {
        let mut scene = scene();
        picture(&mut scene, 2, (4, 4), &[0; 16]);
        scene.show(2, Some(plain_video((4, 4), 0x23)));
        let has = |scene: &Scene| Frame(scene.flatten(0, 4.0, 4.0)).has_video((4, 4));
        assert!(has(&scene));
        color(&mut scene, 3, 1, [0.0; 3], 1, Rect::new(0.0, 0.0, 4.0, 3.0));
        assert!(has(&scene));
        color(&mut scene, 4, 1, [0.0; 3], 2, Rect::new(0.0, 0.0, 4.0, 4.0));
        assert!(!has(&scene));
    }

    #[test]
    fn rows_have_others_around_them() {
        let around = |ranges| rows(300, ranges).around(300);
        assert_eq!(around(&[]), 0..0);
        assert_eq!(around(&[(6, 7), (30, 33)]), 6..33);
        assert_eq!(around(&[(299, 300)]), 297..300);
        assert_eq!(Rows::all(300).around(300), 0..300);
    }

    /// A graphics buffer's file, with `pixels` in it.
    fn file(width: usize, height: usize, format: i32, pixels: &[u32]) -> Description {
        file_for(0x33, width, height, format, pixels)
    }

    /// As [`file`], of a buffer for `usage`.
    fn file_for(
        usage: u64,
        width: usize,
        height: usize,
        format: i32,
        pixels: &[u32],
    ) -> Description {
        let descriptor = Descriptor {
            name: b"test".to_vec(),
            width: i32::try_from(width).unwrap(),
            height: i32::try_from(height).unwrap(),
            layers: 1,
            format,
            usage,
            reserved: 0,
        };
        let buffer = Buffer::new(1, descriptor).unwrap();
        let file = buffer_file(&buffer).unwrap();
        let stride = usize::try_from(buffer.stride()).unwrap();
        for (y, row) in pixels.chunks(width).enumerate() {
            let row: Vec<u8> = row.iter().flat_map(|p| p.to_le_bytes()).collect();
            let at = lx::gralloc::HEADER_SIZE + 4 * (y * stride) as u64;
            assert_eq!(file.pwrite(&row, at), Ok(row.len()));
        }
        Description::Host(Arc::new(file))
    }

    impl Picture {
        /// A picture of `pixels`, with alpha.
        pub(crate) fn test(width: usize, height: usize, pixels: &[u32]) -> Self {
            Self::of(&file(width, height, RGBA_8888, pixels)).expect("a picture")
        }
    }

    const RED: u32 = 0xff00_00ff;
    const GREEN: u32 = 0xff00_ff00;
    const BLUE: u32 = 0xffff_0000;
    const WHITE: u32 = 0xffff_ffff;
    const BLACK: u32 = 0xff00_0000;
    /// Every change.
    const ALL: i64 = -1;

    /// A scene with a root, layer 1, as large as the display.
    fn scene() -> Scene {
        let mut scene = Scene::default();
        scene.add(1, None, false, false);
        scene
    }

    /// Adds layer `id` in `parent`, of colour `color`, changed by `place`.
    fn color(scene: &mut Scene, id: i32, parent: i32, rgb: [f32; 3], z: i32, crop: Rect) {
        scene.add(id, Some(parent), false, true);
        let place = Place {
            color: [rgb[0], rgb[1], rgb[2], 1.0],
            z,
            crop,
            ..Place::default()
        };
        scene.change(id, change::COLOR | change::LAYER | change::CROP, &place);
    }

    /// Adds layer `id` in the root, which shows `pixels`.
    fn picture(scene: &mut Scene, id: i32, (w, h): (usize, usize), pixels: &[u32]) {
        scene.add(id, Some(1), false, false);
        scene.show(id, Some(Arc::new(Picture::test(w, h, pixels))));
    }

    #[expect(clippy::cast_precision_loss, reason = "small")]
    fn draw(scene: &Scene, width: usize, height: usize) -> Vec<u32> {
        let items = scene.flatten(0, width as f32, height as f32);
        // Rows longer than they need to be, as a surface has them.
        let row = width + 3;
        let mut pixels = vec![7; row * height];
        Frame(items).draw(width, &mut pixels, row, &Rows::all(height));
        let rows = pixels.chunks_exact(row);
        assert!(rows.clone().all(|row| row[width..] == [7; 3]), "no further");
        rows.flat_map(|row| row[..width].to_vec()).collect()
    }

    fn set(scene: &mut Scene, id: i32, what: i64, place: Place) {
        scene.change(id, what, &place);
    }

    #[test]
    fn maps_go_there_and_back() {
        let map = Map {
            a: 2.0,
            b: 1.0,
            c: -1.0,
            d: 3.0,
            tx: 5.0,
            ty: -7.0,
        };
        assert_eq!(map.apply(1.0, 2.0), (9.0, -2.0));
        let back = map.inverse().unwrap();
        for (x, y) in [(0.0, 0.0), (3.0, -4.0)] {
            let (x2, y2) = map.apply(x, y);
            let (x3, y3) = back.apply(x2, y2);
            assert!((x3 - x).abs() < 1e-5 && (y3 - y).abs() < 1e-5);
            // One after the other is both at once.
            let both = map.after(back).apply(x, y);
            assert!((both.0 - x).abs() < 1e-5 && (both.1 - y).abs() < 1e-5);
        }
        let flat = Map {
            c: 2.0,
            d: 1.0,
            ..map
        };
        assert_eq!(flat.inverse(), None);
        let bounds = map.bounds(Rect::new(0.0, 0.0, 1.0, 1.0));
        assert_eq!(bounds, Rect::new(5.0, -8.0, 8.0, -4.0));
    }

    #[test]
    fn colors_blend_as_premultiplied() {
        assert_eq!(over(RED, 255, BLUE), RED);
        assert_eq!(over(0, 255, BLUE), BLUE);
        assert_eq!(over(RED, 0, BLUE), BLUE);
        // Half of red over blue, either way.
        assert_eq!(over(RED, 128, BLUE), 0xff7f_0080);
        assert_eq!(over(0x8000_0080, 255, BLUE), 0xff7f_0080);
        assert_eq!(over(0x8000_0080, 128, WHITE), 0xffbf_bfff);
        // Brighter than its alpha allows, it does not spill over.
        assert_eq!(over(0x00ff_ffff, 255, WHITE), WHITE);
    }

    #[test]
    fn layers_are_ordered_by_z_and_then_as_made() {
        let all = Rect::default();
        let mut scene = scene();
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, all);
        assert_eq!(draw(&scene, 1, 1), [RED]);
        color(&mut scene, 3, 1, [0.0, 1.0, 0.0], 0, all);
        assert_eq!(draw(&scene, 1, 1), [GREEN], "made later");
        set(
            &mut scene,
            2,
            change::LAYER,
            Place {
                z: 1,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 1, 1), [RED], "ordered higher");
        // One in red is over it, unless ordered below 0.
        color(&mut scene, 4, 2, [0.0, 0.0, 1.0], 0, all);
        assert_eq!(draw(&scene, 1, 1), [BLUE]);
        set(
            &mut scene,
            4,
            change::LAYER,
            Place {
                z: -1,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 1, 1), [RED]);
        // Relative to green, it is over that, and yet under red.
        let relative = Place {
            z: 9,
            relative: Some(3),
            ..Place::default()
        };
        set(&mut scene, 4, change::LAYER, relative);
        set(&mut scene, 4, change::RELATIVE_LAYER, relative);
        assert_eq!(draw(&scene, 1, 1), [RED]);
        scene.show(2, None);
        set(&mut scene, 2, change::COLOR, Place::default());
        assert_eq!(draw(&scene, 1, 1), [BLUE]);
        // An order of its own ends that.
        set(
            &mut scene,
            4,
            change::LAYER,
            Place {
                z: -1,
                ..Place::default()
            },
        );
        set(
            &mut scene,
            3,
            change::LAYER,
            Place {
                z: 5,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 1, 1), [GREEN]);
    }

    #[test]
    fn a_copy_shows_what_a_layer_does_as_it_changes() {
        let mut scene = scene();
        // Red beyond the display, with green in its second pixel, and a blue
        // one that is only ordered in it.
        color(
            &mut scene,
            2,
            1,
            [1.0, 0.0, 0.0],
            0,
            Rect::new(0.0, 0.0, 2.0, 1.0),
        );
        color(
            &mut scene,
            3,
            2,
            [0.0, 1.0, 0.0],
            0,
            Rect::new(1.0, 0.0, 9.0, 1.0),
        );
        color(
            &mut scene,
            4,
            1,
            [0.0, 0.0, 1.0],
            0,
            Rect::new(4.0, 0.0, 5.0, 1.0),
        );
        let at = |x| Place {
            x,
            ..Place::default()
        };
        set(&mut scene, 2, change::POSITION, at(9.0));
        let relative = Place {
            z: 1,
            relative: Some(2),
            ..Place::default()
        };
        set(&mut scene, 4, change::RELATIVE_LAYER, relative);
        assert_eq!(draw(&scene, 5, 1), [BLACK, BLACK, BLACK, BLACK, BLUE]);
        // A copy is nowhere until it is put somewhere.
        scene.copy(5, 2);
        assert_eq!(draw(&scene, 5, 1), [BLACK, BLACK, BLACK, BLACK, BLUE]);
        let parent = Place {
            parent: Some(1),
            ..Place::default()
        };
        set(&mut scene, 5, change::REPARENT, parent);
        assert_eq!(draw(&scene, 5, 1), [RED, GREEN, BLACK, BLACK, BLUE]);
        // Moved, and made larger; and both at once, with what it is of.
        let twice = Place {
            matrix: [2.0, 0.0, 0.0, 1.0],
            ..at(1.0)
        };
        set(&mut scene, 5, change::POSITION | change::MATRIX, twice);
        assert_eq!(draw(&scene, 5, 1), [BLACK, RED, RED, GREEN, GREEN]);
        set(&mut scene, 2, change::POSITION, at(0.0));
        set(&mut scene, 3, change::COLOR, Place::default());
        assert_eq!(draw(&scene, 5, 1), [RED, RED, RED, RED, RED]);
        // It is hidden as that is, and as see-through as both are.
        let place = |flags| Place {
            flags,
            mask: HIDDEN | SECURE,
            color: [1.0, 1.0, 1.0, 0.5],
            ..Place::default()
        };
        for id in [2, 5] {
            set(&mut scene, id, change::ALPHA, place(0));
        }
        let shown = scene.flatten(0, 5.0, 1.0);
        assert_eq!(
            shown.iter().map(|i| i.alpha).collect::<Vec<_>>(),
            [128, 255, 64]
        );
        set(&mut scene, 2, change::FLAGS, place(HIDDEN));
        assert!(scene.flatten(0, 5.0, 1.0).is_empty());
        // One that is gone shows nothing, and nor does one of none.
        scene.remove(2);
        scene.copy(6, 0);
        set(&mut scene, 6, change::REPARENT, parent);
        assert!(scene.flatten(0, 5.0, 1.0).is_empty());
    }

    #[test]
    fn a_copy_is_as_secure_and_as_cropped_as_what_it_is_of() {
        let mut scene = scene();
        let parent = |id| Place {
            parent: Some(id),
            ..Place::default()
        };
        // A picture in a secure layer, of which one pixel is to be seen.
        scene.add(2, None, false, false);
        picture(&mut scene, 3, (3, 1), &[RED, GREEN, BLUE]);
        set(&mut scene, 3, change::REPARENT, parent(2));
        let part = Place {
            crop: Rect::new(1.0, 0.0, 2.0, 1.0),
            ..Place::default()
        };
        set(&mut scene, 3, change::CROP, part);
        scene.copy(4, 3);
        set(&mut scene, 4, change::REPARENT, parent(1));
        let view = View {
            layer: Some((1, true)),
            crop: Rect::new(0.0, 0.0, 4.0, 1.0),
            scale: (1.0, 1.0),
            without: &[],
            secure: false,
        };
        let seen = |scene: &Scene| {
            let (items, secure) = scene.view(&view);
            let mut pixels = vec![0; 4];
            Frame(items).draw(4, &mut pixels, 4, &Rows::all(1));
            (pixels, secure)
        };
        assert_eq!(seen(&scene), (vec![BLACK, GREEN, BLACK, BLACK], false));
        let secure = Place {
            flags: SECURE,
            mask: SECURE,
            ..Place::default()
        };
        set(&mut scene, 2, change::FLAGS, secure);
        assert_eq!(seen(&scene), (vec![BLACK; 4], true));
        // Without what it is cropped to, all of the picture and no more.
        set(&mut scene, 3, change::CROP, Place::default());
        set(&mut scene, 2, change::FLAGS, Place { flags: 0, ..secure });
        assert_eq!(seen(&scene), (vec![RED, GREEN, BLUE, BLACK], false));
    }

    #[test]
    fn copies_of_copies_have_an_end() {
        let mut scene = scene();
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, Rect::default());
        let parent = |id| Place {
            parent: Some(id),
            ..Place::default()
        };
        // One of the layer it is in.
        scene.copy(3, 1);
        set(&mut scene, 3, change::REPARENT, parent(1));
        assert_eq!(scene.flatten(0, 1.0, 1.0).len(), 2, "itself and its copy");
        // Each has two of the one before, and the last would show 2^40.
        scene.add(10, None, false, true);
        for step in 1..=40 {
            let id = 10 * (step + 1);
            scene.add(id, None, false, false);
            for copy in [id + 1, id + 2] {
                scene.copy(copy, 10 * step);
                set(&mut scene, copy, change::REPARENT, parent(id));
            }
        }
        let shown = scene.flatten(0, 1.0, 1.0).len();
        assert!((3..=MAX_COPIED as usize).contains(&shown), "{shown}");
    }

    #[test]
    fn a_relative_order_says_how_far_above_or_below() {
        // As an app's `SurfaceView` has them: a window with a hole in it,
        // the picture behind it, and a black backdrop behind that.
        let mut scene = scene();
        picture(&mut scene, 2, (2, 1), &[0, GREEN]);
        picture(&mut scene, 3, (2, 1), &[RED, RED]);
        color(&mut scene, 4, 1, [0.0; 3], 0, Rect::default());
        for (id, z) in [(3, -2), (4, i32::MIN)] {
            let behind = Place {
                relative: Some(2),
                z,
                ..Place::default()
            };
            set(&mut scene, id, change::RELATIVE_LAYER, behind);
        }
        assert_eq!(draw(&scene, 2, 1), [RED, GREEN]);
    }

    #[test]
    fn what_a_layer_is_in_hides_fades_and_crops_it() {
        let mut scene = scene();
        scene.add(2, Some(1), false, false);
        color(
            &mut scene,
            3,
            2,
            [1.0, 1.0, 1.0],
            0,
            Rect::new(1.0, 0.0, 4.0, 1.0),
        );
        assert_eq!(draw(&scene, 4, 1), [BLACK, WHITE, WHITE, WHITE]);
        let crop = Rect::new(0.0, 0.0, 3.0, 9.0);
        set(
            &mut scene,
            2,
            change::CROP,
            Place {
                crop,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 4, 1), [BLACK, WHITE, WHITE, BLACK]);
        // It moves with what it is in.
        set(
            &mut scene,
            2,
            change::POSITION,
            Place {
                x: 1.0,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 4, 1), [BLACK, BLACK, WHITE, WHITE]);
        for id in [2, 3] {
            let color = [0.0, 0.0, 0.0, 0.5];
            set(
                &mut scene,
                id,
                change::ALPHA,
                Place {
                    color,
                    ..Place::default()
                },
            );
        }
        assert_eq!(draw(&scene, 4, 1)[2], 0xff40_4040, "a quarter");
        let flags = |flags| Place {
            flags,
            mask: HIDDEN,
            ..Place::default()
        };
        set(&mut scene, 2, change::FLAGS, flags(-1));
        assert_eq!(scene.layers[&2].place.flags, HIDDEN, "only what is meant");
        assert_eq!(draw(&scene, 4, 1), [BLACK; 4]);
        set(&mut scene, 2, change::FLAGS, flags(0));
        assert_ne!(draw(&scene, 4, 1), [BLACK; 4]);
        // One relative to a hidden layer is hidden with it.
        scene.add(4, Some(1), true, false);
        let relative = Place {
            relative: Some(4),
            ..Place::default()
        };
        set(&mut scene, 3, change::RELATIVE_LAYER, relative);
        assert_eq!(draw(&scene, 4, 1), [BLACK; 4]);
    }

    #[test]
    fn a_layer_taken_out_is_not_on_the_display() {
        let mut scene = scene();
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, Rect::default());
        // A root, on this display and on another.
        scene.add(3, None, false, true);
        assert_eq!(draw(&scene, 1, 1), [BLACK], "black, over red");
        set(
            &mut scene,
            3,
            change::LAYER_STACK,
            Place {
                stack: 1,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 1, 1), [RED]);
        for id in [2, 1] {
            // Never a root again, not even one that was.
            set(&mut scene, id, change::REPARENT, Place::default());
            assert_eq!(draw(&scene, 1, 1), [BLACK]);
        }
        let parent = |id| Place {
            parent: Some(id),
            ..Place::default()
        };
        set(&mut scene, 3, change::LAYER_STACK, Place::default());
        set(&mut scene, 2, change::REPARENT, parent(3));
        assert_eq!(draw(&scene, 1, 1), [RED], "in another");
        // Loops, and parents nobody made, end.
        set(&mut scene, 3, change::REPARENT, parent(2));
        assert_eq!(draw(&scene, 1, 1), [BLACK]);
        set(&mut scene, 2, change::REPARENT, parent(99));
        assert_eq!(draw(&scene, 1, 1), [BLACK]);
        scene.add(5, None, false, true);
        let itself = Place {
            relative: Some(5),
            ..Place::default()
        };
        set(&mut scene, 5, change::RELATIVE_LAYER, itself);
        assert_eq!(draw(&scene, 1, 1), [BLACK]);
        // What is said of a layer nobody made is nothing.
        set(&mut scene, 98, ALL, Place::default());
        scene.show(98, None);
        assert!(!scene.layers.contains_key(&98));
    }

    #[test]
    fn a_picture_is_placed_and_scaled() {
        let mut scene = scene();
        picture(&mut scene, 2, (2, 2), &[RED, GREEN, BLUE, WHITE]);
        let k = BLACK;
        assert_eq!(draw(&scene, 3, 2), [RED, GREEN, k, BLUE, WHITE, k]);
        set(
            &mut scene,
            2,
            change::POSITION,
            Place {
                x: 1.0,
                y: -1.0,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 3, 2), [k, BLUE, WHITE, k, k, k]);
        // Twice as wide; and in a frame, which takes the place of both.
        let matrix = Place {
            matrix: [2.0, 0.0, 0.0, 1.0],
            ..Place::default()
        };
        set(&mut scene, 2, change::POSITION | change::MATRIX, matrix);
        assert_eq!(draw(&scene, 4, 1), [RED, RED, GREEN, GREEN]);
        let frame = Rect::new(1.0, -5.0, 2.0, -3.0);
        set(
            &mut scene,
            2,
            change::DESTINATION_FRAME,
            Place {
                frame,
                ..Place::default()
            },
        );
        let narrow = draw(&scene, 3, 2);
        assert_eq!([narrow[0], narrow[2], narrow[3], narrow[5]], [k; 4]);
        assert_eq!(
            [narrow[1], narrow[4]],
            [GREEN, WHITE],
            "from no higher than 0"
        );
        let ignore = Place {
            flags: -1,
            mask: IGNORE_DESTINATION_FRAME,
            ..Place::default()
        };
        set(&mut scene, 2, change::FLAGS, ignore);
        assert_eq!(draw(&scene, 4, 1), [RED, RED, GREEN, GREEN]);
        // A quarter turn: down is left, and right is down.
        let turned = Place {
            matrix: [0.0, 1.0, -1.0, 0.0],
            x: 2.0,
            ..Place::default()
        };
        set(&mut scene, 2, change::POSITION | change::MATRIX, turned);
        assert_eq!(draw(&scene, 3, 2), [BLUE, RED, k, WHITE, GREEN, k]);
        // Flat, it cannot be seen.
        let flat = Place {
            matrix: [0.0; 4],
            ..Place::default()
        };
        set(&mut scene, 2, change::MATRIX, flat);
        assert_eq!(draw(&scene, 3, 2), [k; 6]);
    }

    #[test]
    fn a_turned_layer_shows_no_further_than_its_edges() {
        // An eighth of a turn, and larger: a square of 2 is a diamond.
        let place = Place {
            matrix: [1.0, 1.0, -1.0, 1.0],
            x: 2.0,
            crop: Rect::new(0.0, 0.0, 2.0, 2.0),
            ..Place::default()
        };
        let what = change::MATRIX | change::POSITION | change::CROP;
        let mut scene = scene();
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, Rect::default());
        set(&mut scene, 2, what, place);
        let (k, r) = (BLACK, RED);
        let diamond = [
            [k, r, r, k], //
            [r, r, r, r],
            [k, r, r, k],
            [k, k, k, k],
        ];
        assert_eq!(draw(&scene, 4, 4), diamond.concat());
        picture(&mut scene, 3, (2, 2), &[RED, GREEN, BLUE, WHITE]);
        set(&mut scene, 3, what, place);
        let (g, b, w) = (GREEN, BLUE, WHITE);
        let diamond = [
            [k, r, r, k], //
            [b, b, g, g],
            [k, w, w, k],
            [k, k, k, k],
        ];
        assert_eq!(draw(&scene, 4, 4), diamond.concat());
    }

    #[test]
    fn a_frame_says_how_far_its_picture_is_turned() {
        // From a layer to the display, which counts down: to the left.
        let turned = |degrees: f32, scale: f32| {
            let (sin, cos) = degrees.to_radians().sin_cos();
            Map {
                a: scale * cos,
                b: scale * sin,
                c: -scale * sin,
                d: scale * cos,
                tx: 500.0,
                ty: 300.0,
            }
            .inverse()
            .unwrap()
        };
        for degrees in [90.0, 30.0, -45.0, -90.0, 179.0] {
            let angle = turned(degrees, 2.0).angle().unwrap();
            assert!((angle - f64::from(degrees)).abs() < 0.001, "{angle}");
        }
        assert_eq!(turned(0.0, 0.5).angle(), None);
        let mirrored = Map {
            a: -1.0,
            b: 0.1,
            ..Map::IDENTITY
        };
        assert_eq!(mirrored.angle(), None);
        // Of several, the furthest.
        let item = |map| Item {
            on_display: Rect::new(0.0, 0.0, 1.0, 1.0),
            bounds: Rect::new(0.0, 0.0, 1.0, 1.0),
            map,
            alpha: 255,
            paint: Paint::Color(0),
        };
        assert_eq!(Frame(vec![item(Map::IDENTITY)]).angle(), None);
        let maps = [Map::IDENTITY, turned(10.0, 1.0), turned(-50.0, 1.0)];
        let angle = Frame(maps.map(item).into()).angle().unwrap();
        assert!((angle + 50.0).abs() < 0.001, "{angle}");
    }

    #[test]
    fn a_frame_and_a_crop_scale_down_as_well_as_across() {
        let mut scene = scene();
        picture(&mut scene, 2, (1, 2), &[RED, GREEN]);
        let frame = Rect::new(0.0, 1.0, 1.0, 5.0);
        let framed = Place {
            frame,
            ..Place::default()
        };
        set(&mut scene, 2, change::DESTINATION_FRAME, framed);
        assert_eq!(draw(&scene, 1, 6), [BLACK, RED, RED, GREEN, GREEN, BLACK]);
        // With no picture, the frame only moves what is in it.
        scene.show(2, None);
        color(
            &mut scene,
            3,
            2,
            [0.0, 0.0, 1.0],
            0,
            Rect::new(0.0, 0.0, 1.0, 1.0),
        );
        assert_eq!(draw(&scene, 1, 3), [BLACK, BLUE, BLACK]);
        let mut scene = self::scene();
        picture(&mut scene, 2, (1, 4), &[RED, GREEN, BLUE, WHITE]);
        let buffer_crop = Rect::new(0.0, 1.0, 1.0, 3.0);
        let cropped = Place {
            buffer_crop,
            ..Place::default()
        };
        set(&mut scene, 2, change::BUFFER_CROP, cropped);
        assert_eq!(draw(&scene, 1, 4), [GREEN, GREEN, BLUE, BLUE]);
    }

    #[test]
    fn deep_layers_show_and_bottomless_ones_do_not() {
        for above in [true, false] {
            let mut scene = scene();
            for id in 2..=60 {
                scene.add(id, Some(id - 1), false, false);
                let z = if above { 0 } else { -1 };
                set(
                    &mut scene,
                    id,
                    change::LAYER,
                    Place {
                        z,
                        ..Place::default()
                    },
                );
            }
            for (parent, shows) in [(40, RED), (59, BLACK)] {
                color(&mut scene, 99, parent, [1.0, 0.0, 0.0], 0, Rect::default());
                assert_eq!(draw(&scene, 1, 1), [shows], "in {parent}");
            }
        }
    }

    #[test]
    fn what_cannot_be_seen_is_not_drawn() {
        let mut scene = scene();
        let red = [1.0, 0.0, 0.0];
        color(&mut scene, 2, 1, red, 0, Rect::new(0.0, 0.0, 1.0, 1.0));
        let count = |scene: &Scene| scene.flatten(0, 2.0, 2.0).len();
        assert_eq!(count(&scene), 1);
        // Off the display, clear, and with nothing left of it.
        set(
            &mut scene,
            2,
            change::POSITION,
            Place {
                x: 2.0,
                ..Place::default()
            },
        );
        assert_eq!(count(&scene), 0);
        set(&mut scene, 2, change::POSITION, Place::default());
        set(
            &mut scene,
            2,
            change::ALPHA,
            Place {
                color: [0.0; 4],
                ..Place::default()
            },
        );
        assert_eq!(count(&scene), 0);
        set(&mut scene, 2, change::ALPHA, Place::default());
        assert_eq!(count(&scene), 1);
        let crop = Rect::new(1.0, 0.0, 2.0, 1.0);
        set(
            &mut scene,
            1,
            change::CROP,
            Place {
                crop,
                ..Place::default()
            },
        );
        assert_eq!(count(&scene), 0);
    }

    #[test]
    fn each_display_shows_the_layers_of_its_stack() {
        let mut scene = Scene::default();
        for (id, stack, color) in [(1, 0, RED), (2, 5, BLUE)] {
            scene.add(id, None, false, false);
            let place = Place {
                stack,
                ..Place::default()
            };
            set(&mut scene, id, change::LAYER_STACK, place);
            scene.show(id, Some(Arc::new(Picture::test(1, 1, &[color]))));
        }
        let shown = |stack| {
            let mut pixels = [0];
            let frame = Frame(scene.flatten(stack, 1.0, 1.0));
            frame.draw(1, &mut pixels, 1, &Rows::all(1));
            pixels[0]
        };
        assert_eq!((shown(0), shown(5)), (RED, BLUE));
        assert_eq!(scene.flatten(7, 1.0, 1.0), []);
    }

    #[test]
    fn an_order_ends_with_another_or_with_leaving() {
        let mut scene = scene();
        scene.add(2, Some(1), false, false);
        let relative = Place {
            relative: Some(1),
            ..Place::default()
        };
        let of = |scene: &Scene| scene.layers[&2].place.relative;
        set(&mut scene, 2, change::RELATIVE_LAYER, relative);
        set(&mut scene, 2, change::POSITION, Place::default());
        assert_eq!(of(&scene), Some(1));
        let parent = Place {
            parent: Some(1),
            ..Place::default()
        };
        set(&mut scene, 2, change::REPARENT, parent);
        assert_eq!(of(&scene), Some(1), "in another, it is kept");
        set(&mut scene, 2, change::REPARENT, Place::default());
        assert_eq!(of(&scene), None);
        set(&mut scene, 2, change::RELATIVE_LAYER, relative);
        set(&mut scene, 2, change::LAYER, parent);
        assert_eq!(of(&scene), None);
    }

    #[test]
    fn a_picture_can_be_mirrored_turned_and_cropped() {
        let mut scene = scene();
        picture(&mut scene, 2, (3, 1), &[RED, GREEN, BLUE]);
        let mut turn = |transform| {
            let place = Place {
                transform,
                ..Place::default()
            };
            scene.change(2, change::BUFFER_TRANSFORM, &place);
            (draw(&scene, 3, 1), draw(&scene, 1, 3))
        };
        assert_eq!(turn(0).0, [RED, GREEN, BLUE]);
        assert_eq!(turn(FLIP_H).0, [BLUE, GREEN, RED]);
        assert_eq!(turn(FLIP_V).0, [RED, GREEN, BLUE]);
        assert_eq!(turn(ROT_90).1, [RED, GREEN, BLUE]);
        assert_eq!(turn(ROT_90 | FLIP_H).1, [BLUE, GREEN, RED]);
        picture(&mut scene, 3, (1, 3), &[RED, GREEN, BLUE]);
        let mut turn = |transform| {
            let place = Place {
                transform,
                ..Place::default()
            };
            scene.change(3, change::BUFFER_TRANSFORM, &place);
            (draw(&scene, 3, 1), draw(&scene, 1, 3))
        };
        assert_eq!(turn(FLIP_V).1, [BLUE, GREEN, RED]);
        // Clockwise, the top goes right.
        assert_eq!(turn(ROT_90).0, [BLUE, GREEN, RED]);
        assert_eq!(turn(ROT_90 | FLIP_V).0, [RED, GREEN, BLUE]);
        // A part of it fills the layer; one too large is as much as there is.
        let mut scene = self::scene();
        picture(&mut scene, 2, (4, 1), &[RED, GREEN, BLUE, WHITE]);
        let mut crop = |left, right| {
            let buffer_crop = Rect::new(left, 0.0, right, 9.0);
            let place = Place {
                buffer_crop,
                ..Place::default()
            };
            scene.change(2, change::BUFFER_CROP, &place);
            draw(&scene, 4, 1)
        };
        assert_eq!(crop(1.0, 3.0), [GREEN, GREEN, BLUE, BLUE]);
        assert_eq!(crop(0.0, 9.0), [RED, GREEN, BLUE, WHITE]);
        assert_eq!(crop(0.0, 0.0), [RED, GREEN, BLUE, WHITE]);
        // One beside it has nothing, mirrored or not.
        assert_eq!(crop(5.0, 9.0), [BLACK; 4]);
        assert_eq!(crop(-3.0, -1.0), [BLACK; 4]);
    }

    #[test]
    fn only_a_picture_with_alpha_is_seen_through() {
        let mut scene = scene();
        color(&mut scene, 2, 1, [0.0, 0.0, 1.0], 0, Rect::default());
        picture(&mut scene, 3, (2, 1), &[0x8000_0080, 0]);
        assert_eq!(draw(&scene, 2, 1), [0xff7f_0080, BLUE]);
        let opaque = Place {
            flags: OPAQUE,
            mask: OPAQUE,
            ..Place::default()
        };
        set(&mut scene, 3, change::FLAGS, opaque);
        assert_eq!(draw(&scene, 2, 1), [0xff00_0080, BLACK]);
        // Nor one in a format without.
        let picture = Picture::of(&file(2, 1, RGBX_8888, &[0x8000_0080, 0])).unwrap();
        set(
            &mut scene,
            3,
            change::FLAGS,
            Place {
                mask: OPAQUE,
                ..Place::default()
            },
        );
        scene.show(3, Some(Arc::new(picture)));
        assert_eq!(draw(&scene, 2, 1), [0xff00_0080, BLACK]);
        let color = [0.0, 0.0, 0.0, 0.5];
        set(
            &mut scene,
            3,
            change::ALPHA,
            Place {
                color,
                ..Place::default()
            },
        );
        assert_eq!(draw(&scene, 2, 1), [0xff7f_0040, 0xff7f_0000]);
        // No longer shown, it leaves what is behind.
        scene.show(3, None);
        assert_eq!(draw(&scene, 2, 1), [BLUE; 2]);
        // Other formats, and files that are no buffers, are no pictures.
        assert!(Picture::of(&file(2, 1, 3, &[])).is_none());
        let (end, _) = lx::fs::UnixSocket::pair(lx::fs::SocketType::Stream, Default::default());
        assert!(Picture::of(&Description::socket(end, 0)).is_none());
    }

    #[test]
    fn rows_are_found_past_their_padding() {
        // Wider than a row's alignment, and more than one row.
        let (w, h) = (70, 3);
        let pixels: Vec<u32> = (0..w * h)
            .map(|i| BLACK | u32::try_from(i).unwrap())
            .collect();
        let mut scene = scene();
        picture(&mut scene, 2, (w, h), &pixels);
        assert_eq!(draw(&scene, w, h), pixels);
    }

    #[test]
    fn pixels_next_to_each_other_are_found_in_a_picture() {
        let picture = Picture::test(7, 5, &[0; 35]);
        let of = |map: Map, across: Range<usize>, y: usize| map.start(&across, y, &picture);
        let moved = |tx: f32, ty: f32| Map {
            tx,
            ty,
            ..Map::IDENTITY
        };
        assert_eq!(of(moved(0.0, 0.0), 0..7, 4), Some((0, 4)));
        assert_eq!(of(moved(-2.0, 1.0), 3..9, 0), Some((1, 1)));
        // Past its right side, below it, and before its start.
        assert_eq!(of(moved(1.0, 0.0), 0..7, 0), None);
        assert_eq!(of(moved(0.0, 0.0), 0..7, 5), None);
        assert_eq!(of(moved(-2.0, 0.0), 0..2, 0), None);
        assert_eq!(of(moved(0.0, -1.0), 0..2, 0), None);
        // Nothing, larger, and turned.
        assert_eq!(of(moved(0.0, 0.0), 2..2, 0), None);
        for map in [
            Map {
                a: 2.0,
                ..moved(0.0, 0.0)
            },
            Map {
                b: 1.0,
                ..moved(0.0, 0.0)
            },
            Map {
                c: 1.0,
                ..moved(0.0, 0.0)
            },
            Map {
                d: -1.0,
                ..moved(0.0, 4.0)
            },
        ] {
            assert_eq!(of(map, 0..2, 0), None, "{map:?}");
        }
    }

    #[test]
    fn a_picture_as_large_as_it_is_looks_the_same_drawn_either_way() {
        // Premultiplied, each unlike the others, some of them opaque.
        let (w, h) = (7, 5);
        let pixel = |i: usize| {
            let i = u32::try_from(i).unwrap();
            let alpha = if i.is_multiple_of(3) { 255 } else { 100 + i };
            alpha << 24 | (i + 40) << 16 | (2 * i) << 8 | (99 - i)
        };
        let plain: Vec<u32> = (0..w * h).map(pixel).collect();
        let mirrored: Vec<u32> = plain
            .chunks(w)
            .flat_map(|r| r.iter().rev().copied())
            .collect();
        // Whole, over each edge, between pixels, and cropped.
        let crop = Rect::new(1.0, 1.0, 4.0, 3.0);
        for (x, y, crop) in [
            (0.0, 0.0, Rect::default()),
            (-3.0, -2.0, Rect::default()),
            (4.0, 3.0, Rect::default()),
            (1.25, 0.75, Rect::default()),
            (-0.75, 1.25, Rect::default()),
            (2.0, 1.0, crop),
        ] {
            for (alpha, flags) in [(1.0, 0), (0.5, 0), (1.0, OPAQUE), (0.5, OPAQUE)] {
                let draw = |pixels: &[u32], transform: i32| {
                    let mut scene = scene();
                    color(&mut scene, 2, 1, [0.0, 0.5, 1.0], 0, Rect::default());
                    picture(&mut scene, 3, (w, h), pixels);
                    let place = Place {
                        x,
                        y,
                        z: 1,
                        crop,
                        transform,
                        flags,
                        mask: OPAQUE,
                        color: [0.0, 0.0, 0.0, alpha],
                        ..Place::default()
                    };
                    for what in [
                        change::POSITION,
                        change::LAYER,
                        change::CROP,
                        change::BUFFER_TRANSFORM,
                        change::FLAGS,
                        change::ALPHA,
                    ] {
                        set(&mut scene, 3, what, place);
                    }
                    draw(&scene, 9, 6)
                };
                let direct = draw(&plain, 0);
                assert_eq!(
                    direct,
                    draw(&mirrored, FLIP_H),
                    "{x} {y} {crop:?} {alpha} {flags}"
                );
                assert!(direct.iter().any(|&p| p != direct[0]), "it is seen");
            }
        }
    }

    fn rows(height: usize, ranges: &[(usize, usize)]) -> Rows {
        let mut rows = Rows::none(height);
        for &(from, to) in ranges {
            rows.add(from..to);
        }
        rows
    }

    #[test]
    fn rows_are_kept_in_bands() {
        // 256 rows are bands of 2.
        let some = rows(256, &[(3, 5), (9, 9), (255, 256)]);
        let has: Vec<usize> = (0..256).filter(|&y| some.has(y)).collect();
        assert_eq!(has, [2, 3, 4, 5, 254, 255]);
        assert!(!some.is_empty() && rows(256, &[]).is_empty());
        assert!((0..256).all(|y| Rows::all(256).has(y)));
        let mut both = rows(256, &[(0, 1)]);
        both.join(&some);
        assert_eq!(both, rows(256, &[(0, 6), (254, 256)]));
        // One more row needs bands of 3; a few rows have a band each.
        assert!(rows(257, &[(0, 1)]).has(2) && !rows(257, &[(0, 1)]).has(3));
        assert!(!rows(5, &[(0, 1)]).has(1));
    }

    #[test]
    fn only_what_looks_different_has_changed() {
        let mut scene = scene();
        let strip = |top: u8| Rect::new(0.0, top.into(), 4.0, f32::from(top) + 1.0);
        for (id, top) in [(2, 0), (3, 10), (4, 20)] {
            color(&mut scene, id, 1, [1.0, 0.0, 0.0], 0, strip(top));
        }
        picture(&mut scene, 5, (4, 1), &[RED; 4]);
        let at = Place {
            y: 30.0,
            ..Place::default()
        };
        set(&mut scene, 5, change::POSITION, at);
        let frame = |scene: &Scene| Frame(scene.flatten(0, 4.0, 40.0));
        let mut last = frame(&scene);
        let mut changed = |scene: &Scene, expected: &[(usize, usize)]| {
            let new = frame(scene);
            assert_eq!(new.changes(&last, (4, 40)), rows(40, expected));
            assert_eq!(last.changes(&new, (4, 40)), rows(40, expected), "nor back");
            last = new;
        };
        changed(&scene, &[]);
        // What moves changes where it was and where it is.
        let to = Place {
            y: 5.0,
            ..Place::default()
        };
        set(&mut scene, 3, change::POSITION, to);
        changed(&scene, &[(10, 11), (15, 16)]);
        // A picture shown anew may have something else in it.
        let same = scene.layers[&5].picture.clone();
        scene.show(5, same);
        changed(&scene, &[(30, 31)]);
        // One that goes, and one that comes at the front.
        set(&mut scene, 2, change::REPARENT, Place::default());
        changed(&scene, &[(0, 1)]);
        color(&mut scene, 6, 1, [0.0, 0.0, 1.0], 9, strip(35));
        changed(&scene, &[(35, 36)]);
        // An order that changes may change all that are in between.
        set(
            &mut scene,
            4,
            change::LAYER,
            Place {
                z: 5,
                ..Place::default()
            },
        );
        changed(&scene, &[(20, 21), (30, 31)]);
        assert_eq!(
            frame(&scene)
                .changes(&Frame::default(), (4, 40))
                .bands
                .count_ones(),
            4
        );
    }

    #[test]
    fn rows_that_did_not_change_are_left_alone() {
        let mut scene = scene();
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, Rect::default());
        let frame = Frame(scene.flatten(0, 2.0, 4.0));
        let mut pixels = vec![7; 12];
        frame.draw(2, &mut pixels, 3, &rows(4, &[(1, 2), (3, 4)]));
        assert_eq!(pixels, [7, 7, 7, RED, RED, 7, 7, 7, 7, RED, RED, 7]);
        frame.draw(2, &mut pixels, 3, &Rows::none(4));
        assert_eq!(pixels[..3], [7; 3]);
    }

    #[test]
    fn a_large_display_is_drawn_whole_on_several_cores() {
        let (w, h) = (3, MAX_CORES * ROWS_A_CORE + 7);
        let pixels: Vec<u32> = (0..w * h)
            .map(|i| BLACK | u32::try_from(i).unwrap())
            .collect();
        let mut scene = scene();
        picture(&mut scene, 2, (w, h), &pixels);
        assert_eq!(draw(&scene, w, h), pixels);
    }

    #[test]
    fn what_is_covered_is_not_drawn() {
        let mut scene = scene();
        let covers = |scene: &Scene| {
            let items = scene.flatten(0, 4.0, 2.0);
            items
                .last()
                .unwrap()
                .covered(4)
                .is_some_and(|rows| rows.contains(&0))
        };
        color(
            &mut scene,
            2,
            1,
            [1.0, 0.0, 0.0],
            0,
            Rect::new(0.0, 0.0, 4.0, 1.0),
        );
        assert!(covers(&scene));
        let row = |scene: &Scene| draw(scene, 4, 2);
        assert_eq!(row(&scene)[..5], [RED, RED, RED, RED, BLACK]);
        assert_eq!(
            scene.flatten(0, 4.0, 2.0)[0].covered(4),
            Some(0..1),
            "not below it"
        );
        let half = Place {
            color: [0.0, 0.0, 0.0, 0.5],
            ..Place::default()
        };
        set(&mut scene, 2, change::ALPHA, half);
        assert!(!covers(&scene), "seen through");
        set(&mut scene, 2, change::ALPHA, Place::default());
        for crop in [Rect::new(1.0, 0.0, 4.0, 1.0), Rect::new(0.0, 0.0, 3.0, 1.0)] {
            set(
                &mut scene,
                2,
                change::CROP,
                Place {
                    crop,
                    ..Place::default()
                },
            );
            assert!(!covers(&scene), "beside it");
        }
        picture(&mut scene, 3, (4, 2), &[GREEN; 8]);
        assert!(!covers(&scene), "a picture may have holes");
        let opaque = Place {
            flags: OPAQUE,
            mask: OPAQUE,
            ..Place::default()
        };
        set(&mut scene, 3, change::FLAGS, opaque);
        assert!(covers(&scene));
        let turned = Place {
            matrix: [1.0, 0.001, -0.001, 1.0],
            ..Place::default()
        };
        set(&mut scene, 3, change::MATRIX, turned);
        assert!(!covers(&scene), "nor straight");
    }

    /// Where layer `id` is a window, `inset` from its edges and touched no
    /// further than `crop`, on a display of 100 by 100.
    fn site(scene: &Scene, id: i32, inset: i32, crop: Option<i32>) -> Option<Site> {
        let mut info = WindowInfo::with_token(1);
        (info.inset, info.crop) = (inset, crop);
        scene.flat(0, 100.0, 100.0).site(id, false, &info)
    }

    #[test]
    fn a_window_is_where_its_layer_is() {
        let mut scene = scene();
        scene.add(2, Some(1), false, false);
        let at = Place {
            x: 10.0,
            y: 20.0,
            ..Place::default()
        };
        set(&mut scene, 2, change::POSITION, at);
        // With no size of its own, all of what it is in is its to be touched,
        // but it is where it is, and has no size there.
        let there = site(&scene, 2, 0, None).unwrap();
        assert_eq!((there.size, there.visible), (None, true));
        assert_eq!(there.whole, Rect::new(0.0, 0.0, 100.0, 100.0));
        assert_eq!(there.frame, Rect::new(10.0, 20.0, 10.0, 20.0));
        assert_eq!(there.map.apply(0.0, 0.0), (10.0, 20.0));
        let there = site(&scene, 2, 2, None).unwrap();
        assert_eq!(there.whole, Rect::new(2.0, 2.0, 98.0, 98.0));
        assert_eq!(there.map.apply(0.0, 0.0), (10.0, 20.0));
        // One with a crop is that large, and starts there.
        let crop = Rect::new(5.0, 6.0, 25.0, 46.0);
        set(
            &mut scene,
            2,
            change::CROP,
            Place {
                crop,
                ..Place::default()
            },
        );
        let there = site(&scene, 2, 0, None).unwrap();
        assert_eq!(there.size, Some((20.0, 40.0)));
        assert_eq!(there.frame, Rect::new(15.0, 26.0, 35.0, 66.0));
        assert_eq!(there.whole, there.frame);
        assert_eq!(there.map.apply(0.0, 0.0), (15.0, 26.0));
        // Its shadow is not touched; one all shadow is no larger than nothing.
        let there = site(&scene, 2, 3, None).unwrap();
        assert_eq!(there.frame, Rect::new(18.0, 29.0, 32.0, 63.0));
        assert_eq!(there.map.apply(0.0, 0.0), (18.0, 29.0));
        let there = site(&scene, 2, 90, None).unwrap();
        assert_eq!(there.frame, Rect::new(25.0, 46.0, 25.0, 46.0));
        let there = site(&scene, 2, -4, None).unwrap();
        assert_eq!(there.frame, Rect::new(15.0, 26.0, 35.0, 66.0));
        // It is cropped to another layer, wherever that is.
        color(&mut scene, 3, 1, [0.0; 3], 0, Rect::new(1.0, 2.0, 3.0, 4.0));
        let there = site(&scene, 2, 0, Some(3)).unwrap();
        assert_eq!(there.crop, Some(Rect::new(1.0, 2.0, 3.0, 4.0)));
        assert_eq!(site(&scene, 2, 0, Some(99)).unwrap().crop, None);
        assert!(site(&scene, 99, 0, None).is_none());
    }

    #[test]
    fn a_window_with_a_picture_is_as_large_as_it_is_shown() {
        let mut scene = scene();
        picture(&mut scene, 2, (4, 2), &[RED; 8]);
        let frame = Rect::new(10.0, 20.0, 18.0, 26.0);
        set(
            &mut scene,
            2,
            change::DESTINATION_FRAME,
            Place {
                frame,
                ..Place::default()
            },
        );
        // Its picture is twice and three times as large on the display, and a
        // pixel there is a pixel to the window.
        let there = site(&scene, 2, 1, None).unwrap();
        assert_eq!(there.frame, Rect::new(11.0, 21.0, 17.0, 25.0));
        assert_eq!(there.map.apply(1.0, 1.0), (12.0, 22.0));
        assert_eq!(there.size, Some((4.0, 2.0)));
        let crop = Rect::new(0.0, 0.0, 2.0, 2.0);
        set(
            &mut scene,
            2,
            change::CROP,
            Place {
                crop,
                ..Place::default()
            },
        );
        let there = site(&scene, 2, 0, None).unwrap();
        assert_eq!(there.frame, Rect::new(10.0, 20.0, 14.0, 26.0));
        // A picture seen through takes no touches; no picture does.
        assert!(there.visible);
        let clear = Place {
            color: [0.0; 4],
            ..Place::default()
        };
        set(&mut scene, 2, change::ALPHA, clear);
        let there = site(&scene, 2, 0, None).unwrap();
        assert_eq!((there.visible, there.alpha), (false, 0.0));
        scene.show(2, None);
        assert!(site(&scene, 2, 0, None).unwrap().visible);
    }

    #[test]
    fn trust_is_inherited_until_a_layer_says_otherwise() {
        let mut scene = scene();
        scene.add(2, Some(1), false, false);
        scene.add(3, Some(2), false, false);
        let trusted = |scene: &Scene| [1, 2, 3].map(|id| site(scene, id, 0, None).unwrap().trusted);
        assert_eq!(trusted(&scene), [false; 3]);
        let trust = |trusted| Place {
            trusted,
            ..Place::default()
        };
        set(&mut scene, 1, change::TRUSTED_OVERLAY, trust(2));
        assert_eq!(trusted(&scene), [true; 3]);
        set(&mut scene, 2, change::TRUSTED_OVERLAY, trust(1));
        assert_eq!(trusted(&scene), [true, false, false]);
        set(&mut scene, 3, change::TRUSTED_OVERLAY, trust(2));
        assert_eq!(trusted(&scene), [true, false, true]);
    }

    #[test]
    fn windows_are_listed_from_the_front_with_the_hidden_ones() {
        let mut scene = scene();
        for (id, parent) in [(2, 1), (3, 1), (4, 3), (5, 3), (6, 1)] {
            scene.add(id, Some(parent), false, false);
        }
        set(
            &mut scene,
            5,
            change::LAYER,
            Place {
                z: -1,
                ..Place::default()
            },
        );
        let hidden = Place {
            flags: HIDDEN,
            mask: HIDDEN,
            ..Place::default()
        };
        set(&mut scene, 3, change::FLAGS, hidden);
        let window = WindowInfo::with_token(1);
        // Layer 6 is no window, and 99 no layer.
        let mut infos = BTreeMap::new();
        for id in [2, 3, 4, 5, 99] {
            infos.insert(id, window.clone());
        }
        infos.insert(6, WindowInfo::default());
        let list = |scene: &Scene| {
            let windows = scene.windows(0, (100.0, 100.0), Turn::default(), &infos);
            let seen = |window: &WindowInfo| (window.id, window.is_visible());
            windows.iter().map(seen).collect::<Vec<_>>()
        };
        let all = [(4, false), (3, false), (5, false), (2, true)];
        assert_eq!(list(&scene), all);
        // One taken out is in it no more.
        set(&mut scene, 2, change::REPARENT, Place::default());
        assert_eq!(list(&scene), all[..3]);
        // Nor what is without a bottom.
        for id in 100..160 {
            let parent = if id == 100 { 1 } else { id - 1 };
            scene.add(id, Some(parent), false, false);
        }
        let deep: BTreeMap<i32, WindowInfo> = [(120, window.clone()), (159, window)].into();
        let windows = scene.windows(0, (100.0, 100.0), Turn::default(), &deep);
        assert_eq!(windows.iter().map(|w| w.id).collect::<Vec<_>>(), [120]);
    }

    #[test]
    fn what_changes_behind_something_opaque_is_no_change() {
        let red = [1.0, 0.0, 0.0];
        // A colour behind, and one from side to side in front of rows 10-29.
        let frame = |behind: [f32; 3], back: Rect, front: Rect| {
            let mut scene = scene();
            color(&mut scene, 2, 1, behind, 0, back);
            color(&mut scene, 3, 1, [0.0; 3], 1, front);
            Frame(scene.flatten(0, 4.0, 40.0))
        };
        let app = Rect::new(0.0, 10.0, 4.0, 30.0);
        let changes = |back, front| {
            let (new, old) = (frame(red, back, front), frame([0.0, 1.0, 0.0], back, front));
            let changes = new.changes(&old, (4, 40));
            (0..40).filter(|&y| changes.has(y)).collect::<Vec<_>>()
        };
        let rows = |top: f32, bottom: f32| Rect::new(0.0, top, 4.0, bottom);
        let expected = |rows: Range<usize>| rows.collect::<Vec<_>>();
        assert_eq!(changes(rows(10.0, 30.0), app), expected(0..0));
        assert_eq!(changes(rows(12.0, 20.0), app), expected(0..0));
        assert_eq!(changes(rows(5.0, 20.0), app), expected(5..10));
        assert_eq!(changes(rows(20.0, 35.0), app), expected(30..35));
        // On both sides of it, all of them are drawn.
        assert_eq!(changes(rows(5.0, 35.0), app), expected(5..35));
        assert_eq!(changes(rows(0.0, 5.0), app), expected(0..5));
        assert_eq!(changes(rows(32.0, 40.0), app), expected(32..40));
        // Not from side to side, it hides nothing.
        let narrow = Rect::new(1.0, 10.0, 4.0, 30.0);
        assert_eq!(changes(rows(10.0, 30.0), narrow), expected(10..30));
        // What goes away in front shows what is behind.
        let bare = Frame(frame(red, app, app).0[..1].to_vec());
        let gone = bare.changes(&frame(red, app, app), (4, 40));
        assert!((0..40).all(|y| gone.has(y) == (10..30).contains(&y)));
    }

    /// The pixels of the picture `view` asks for, and whether any of it is
    /// secure.
    fn view(scene: &Scene, view: &View<'_>, width: usize, height: usize) -> (Vec<u32>, bool) {
        let (items, secure) = scene.view(view);
        let mut pixels = vec![9; width * height];
        Frame(items).draw_clear(width, &mut pixels, width, &Rows::all(height));
        (pixels, secure)
    }

    /// Layer 1 is hidden, at (10, 0), and has 2, all red but its last column;
    /// and 3 in it, green, in its second column.
    fn hidden() -> Scene {
        let mut scene = Scene::default();
        scene.add(1, None, true, false);
        let place = Place {
            x: 10.0,
            ..Place::default()
        };
        set(&mut scene, 1, change::POSITION, place);
        color(
            &mut scene,
            2,
            1,
            [1.0, 0.0, 0.0],
            0,
            Rect::new(0.0, 0.0, 3.0, 1.0),
        );
        color(
            &mut scene,
            3,
            2,
            [0.0, 1.0, 0.0],
            1,
            Rect::new(1.0, 0.0, 2.0, 1.0),
        );
        scene
    }

    #[test]
    fn a_layers_picture_is_of_it_alone_wherever_it_is() {
        let scene = hidden();
        let of = |layer, without: &[i32], crop, scale| {
            let asked = View {
                layer: Some(layer),
                crop,
                scale,
                without,
                secure: true,
            };
            view(&scene, &asked, 4, 1)
        };
        let (crop, one) = (Rect::new(0.0, 0.0, 4.0, 1.0), (1.0, 1.0));
        // Nothing is behind it.
        let all = vec![RED, GREEN, RED, 0];
        assert_eq!(of((1, true), &[], crop, one), (all.clone(), false));
        assert_eq!(of((2, false), &[], crop, one).0, all);
        assert_eq!(of((2, true), &[], crop, one).0, [0, GREEN, 0, 0]);
        assert_eq!(of((1, true), &[3], crop, one).0, [RED, RED, RED, 0]);
        assert_eq!(of((1, true), &[2], crop, one).0, [0; 4]);
        assert_eq!(of((1, false), &[], crop, one).0, [0; 4], "hidden itself");
        // A part of it, twice as large.
        let part = Rect::new(1.0, 0.0, 3.0, 1.0);
        let twice = of((1, true), &[], part, (0.5, 1.0)).0;
        assert_eq!(twice, [GREEN, GREEN, RED, RED]);
        assert_eq!(scene.size_of(2), Some((3.0, 1.0)));
        assert_eq!(
            (scene.size_of(1), scene.size_of(9)),
            (Some((0.0, 0.0)), None)
        );
    }

    #[test]
    fn what_is_ordered_in_a_layer_is_in_its_picture_where_it_is() {
        let mut scene = hidden();
        // Layer 4 is at the top, over the third column of layer 1.
        color(
            &mut scene,
            4,
            1,
            [0.0; 3],
            0,
            Rect::new(12.0, 0.0, 13.0, 1.0),
        );
        let place = Place {
            relative: Some(2),
            z: 5,
            ..Place::default()
        };
        set(
            &mut scene,
            4,
            change::RELATIVE_LAYER | change::REPARENT,
            place,
        );
        let asked = View {
            layer: Some((1, true)),
            crop: Rect::new(0.0, 0.0, 4.0, 1.0),
            scale: (1.0, 1.0),
            without: &[],
            secure: true,
        };
        // With no parent it is nowhere.
        assert_eq!(view(&scene, &asked, 4, 1).0, [RED, GREEN, RED, 0]);
        scene.add(5, None, false, false);
        let place = Place {
            parent: Some(5),
            relative: Some(2),
            z: 5,
            ..Place::default()
        };
        set(
            &mut scene,
            4,
            change::RELATIVE_LAYER | change::REPARENT,
            place,
        );
        assert_eq!(view(&scene, &asked, 4, 1).0, [RED, GREEN, BLACK, 0]);
    }

    #[test]
    fn what_is_secure_is_black_in_a_picture_but_not_on_the_display() {
        let mut scene = scene();
        let all = Rect::new(0.0, 0.0, 2.0, 1.0);
        color(&mut scene, 2, 1, [1.0, 0.0, 0.0], 0, all);
        color(
            &mut scene,
            3,
            2,
            [0.0, 1.0, 0.0],
            1,
            Rect::new(1.0, 0.0, 2.0, 1.0),
        );
        let flags = |flags| Place {
            flags,
            mask: flags,
            ..Place::default()
        };
        let asked = |secure| View {
            layer: None,
            crop: all,
            scale: (1.0, 1.0),
            without: &[],
            secure,
        };
        assert_eq!(view(&scene, &asked(false), 2, 1), (vec![RED, GREEN], false));
        // So is what is in it.
        set(&mut scene, 2, change::FLAGS, flags(SECURE));
        assert_eq!(view(&scene, &asked(false), 2, 1), (vec![BLACK; 2], true));
        assert_eq!(view(&scene, &asked(true), 2, 1), (vec![RED, GREEN], true));
        assert_eq!(draw(&scene, 2, 1), [RED, GREEN]);
        set(&mut scene, 3, change::FLAGS, flags(SKIPS_PICTURES));
        assert_eq!(view(&scene, &asked(true), 2, 1).0, [RED, RED]);
        assert_eq!(draw(&scene, 2, 1), [RED, GREEN]);
    }
}
