//! The macOS window the display is shown in.
//!
//! AppKit wants the process's first thread, so [`run`] takes it for the
//! window and has the guest run on another. The compositor's thread draws
//! each frame into an `IOSurface`, memory the Mac's GPU reads where it is,
//! and gives it to the window's layer. macOS does the rest.
//!
//! The window's mouse and keys go to Android's input devices
//! ([`crate::input`]).
//!
//! AppKit is Objective-C, called here through its runtime: budwood needs
//! little of it, and no other crate.

use std::ffi::{CStr, CString, OsString, c_char, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use lx::clock;

use crate::bundle::Setup;
use crate::compositor::HEADLESS;
use crate::gestures::{Act, Gestures, Phase};
use crate::input::{self, Button, CAPS_LOCK, Input, Inputs};
use crate::layout::Layout;
use crate::mac::Looks;
use crate::mouse::Mouse;
use crate::port::Right;
use crate::priority;
use crate::scene::{Frame, Rows, Screen};
use crate::turn::Turn;

/// An Objective-C object, class or selector, or a Core Foundation object.
type Id = *mut c_void;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct Rect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Point {
    x: f64,
    y: f64,
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Id;
    fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> Id;
    fn objc_autoreleasePoolPop(pool: Id);
}

unsafe extern "C" {
    /// The main thread's queue, which its event loop runs.
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: *const c_void, context: *mut c_void, work: Work);
    fn dispatch_after_f(when: u64, queue: *const c_void, context: *mut c_void, work: Work);
    fn dispatch_time(from: u64, nanoseconds: i64) -> u64;
    fn dispatch_sync_f(
        queue: *const c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {
    static NSDefaultRunLoopMode: Id;
}

#[link(name = "QuartzCore", kind = "framework")]
unsafe extern "C" {
    static kCAGravityResizeAspect: Id;
}

#[link(name = "IOSurface", kind = "framework")]
unsafe extern "C" {
    static kIOSurfaceWidth: Id;
    static kIOSurfaceHeight: Id;
    static kIOSurfaceBytesPerElement: Id;
    static kIOSurfacePixelFormat: Id;
    static kIOSurfaceColorSpace: Id;
    fn IOSurfaceSetValue(surface: Id, key: Id, value: Id);
    fn IOSurfaceCreate(properties: Id) -> Id;
    fn IOSurfaceLock(surface: Id, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceUnlock(surface: Id, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceGetBaseAddress(surface: Id) -> *mut c_void;
    fn IOSurfaceGetWidth(surface: Id) -> usize;
    fn IOSurfaceGetHeight(surface: Id) -> usize;
    fn IOSurfaceGetBytesPerRow(surface: Id) -> usize;
    fn IOSurfaceIsInUse(surface: Id) -> bool;
    fn IOSurfaceCreateMachPort(surface: Id) -> u32;
    fn IOSurfaceLookupFromMachPort(port: u32) -> Id;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGColorSpaceSRGB: Id;
    static kCGColorSpaceDisplayP3: Id;
    fn CGColorSpaceCreateWithName(name: Id) -> Id;
    fn CGColorSpaceCopyPropertyList(space: Id) -> Id;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: Id);
}

/// `kCVPixelFormatType_32RGBA`: a byte each for red, green, blue and alpha.
const RGBA: i64 = i64::from_be_bytes(*b"\0\0\0\0RGBA");
/// How many frames there are to draw in: one shown, one about to be, and one
/// more.
const FRAMES: usize = 3;
/// The most there may be, if the Mac is slow to let go of them.
const MOST_FRAMES: usize = 6;
/// `NSWindowStyleMask`: titled, closable and miniaturizable.
const STYLE: u64 = 1 | 2 | 4;
/// `NSWindowStyleMaskFullSizeContentView`: the content is behind the title
/// bar too, where it may have to draw the bar's ground.
const FULL_SIZE: u64 = 1 << 15;
/// `NSBackingStoreBuffered`.
const BUFFERED: u64 = 2;
/// `NSApplicationActivationPolicyRegular`: with a menu bar and in the Dock.
const REGULAR: i64 = 0;
/// The window's title.
const TITLE: &CStr = c"Android";
/// The most frames a second Android is to draw: what the fastest screens of
/// Macs show.
const FASTEST: u16 = 120;
/// How much of the screen's height a new window takes at most.
const TALLEST: f64 = 0.85;

fn class(name: &CStr) -> Id {
    // SAFETY: `name` is a C string.
    let class = unsafe { objc_getClass(name.as_ptr()) };
    assert!(!class.is_null(), "macOS has {name:?}");
    class
}

/// Sends a message: `send!(to, "selector:", argument: Type => Returned)`.
macro_rules! send {
    ($to:expr, $selector:literal $(, $argument:expr => $kind:ty)* ; $returned:ty) => {{
        let to: Id = $to;
        // SAFETY: the selector is a C string.
        let selector = unsafe { sel_registerName($selector.as_ptr()) };
        // SAFETY: on AArch64 every method is called as a function of its own
        // type, which the caller gives as AppKit declares it.
        let method = unsafe {
            std::mem::transmute::<
                unsafe extern "C" fn(),
                unsafe extern "C" fn(Id, Id $(, $kind)*) -> $returned,
            >(objc_msgSend)
        };
        // SAFETY: `to` is an object with this method, or null, which answers
        // every message with 0.
        unsafe { method(to, selector $(, $argument)*) }
    }};
}

pub mod app;
mod block;
mod board;
mod case;
mod controls;
mod drops;
pub(crate) mod far;
pub(crate) mod film;
mod frame;
pub(crate) mod gpu;
mod lender;
mod listen;
mod notify;
mod pads;
pub(crate) mod photo;
mod place;
mod signs;
mod spin;
mod writing;

pub(crate) use board::put;
use frame::Stage;
pub(crate) use lender::Lender;

/// Runs `body` with a pool for the objects it makes for a moment.
fn pooled<T>(body: impl FnOnce() -> T) -> T {
    // SAFETY: popped below, on the same thread.
    let pool = unsafe { objc_autoreleasePoolPush() };
    let done = body();
    // SAFETY: the pool pushed above.
    unsafe { objc_autoreleasePoolPop(pool) };
    done
}

/// A frame's memory, which the GPU reads too.
#[derive(Debug)]
struct Surface(Id);

/// A surface, and the rows of it that are not as they are to be.
#[derive(Debug)]
struct Buffer {
    surface: Surface,
    /// Whether it is of Display P3, and not of sRGB.
    wide: bool,
    stale: Rows,
    /// The number another process knows it by, and whether that has it now, if
    /// such a one shows it.
    lent: Option<(u32, bool)>,
}

impl Buffer {
    /// One for a display of `width` by `height`, with nothing drawn yet.
    fn new((width, height): (usize, usize)) -> Option<Self> {
        Some(Self {
            surface: Surface::new(width, height)?,
            wide: false,
            stale: Rows::all(height),
            lent: None,
        })
    }

    /// One for another process to show.
    fn to_lend(size: (usize, usize)) -> Option<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        let mut buffer = Self::new(size)?;
        buffer.lent = Some((NEXT.fetch_add(1, Ordering::Relaxed), false));
        Some(buffer)
    }

    /// Has it be of Display P3, or of sRGB, for a display of `height`.
    fn widen(&mut self, wide: bool, height: usize) {
        if wide != self.wide {
            self.surface.color(wide);
            self.wide = wide;
            // What is there is of the other.
            self.stale = Rows::all(height);
        }
    }

    /// Draws what of `frame` it does not have yet, on a display of `size`.
    /// Whether it could.
    fn draw(&mut self, frame: &Frame, size: (usize, usize)) -> bool {
        self.widen(gpu::widens(frame, size), size.1);
        let drawn = gpu::draw(self.surface.0, frame, size, &self.stale, self.wide) || {
            self.widen(false, size.1);
            self.surface.draw(frame, size, &self.stale)
        };
        if drawn {
            self.stale = Rows::none(size.1);
        }
        drawn
    }

    /// Whether what it shows may still be read.
    fn is_in_use(&self) -> bool {
        match self.lent {
            // macOS says it is, for as long as the other can.
            Some((_, away)) => away,
            None => self.surface.is_in_use(),
        }
    }
}

impl Surface {
    fn new(width: usize, height: usize) -> Option<Self> {
        let surface = Self::of((width, height), 4, RGBA)?;
        surface.color(false);
        Some(surface)
    }

    /// One whose pixels have `element` bytes, of `format`.
    fn of((width, height): (usize, usize), element: i64, format: i64) -> Option<Self> {
        let number =
            |value: i64| send!(class(c"NSNumber"), c"numberWithLongLong:", value => i64; Id);
        let side = |side: usize| i64::try_from(side).ok().map(number);
        let values = [side(width)?, side(height)?, number(element), number(format)];
        // SAFETY: constants of the framework's, set when it is loaded.
        let width = unsafe { kIOSurfaceWidth };
        // SAFETY: as above.
        let height = unsafe { kIOSurfaceHeight };
        // SAFETY: as above.
        let element = unsafe { kIOSurfaceBytesPerElement };
        // SAFETY: as above.
        let format = unsafe { kIOSurfacePixelFormat };
        let keys = [width, height, element, format];
        let properties = send!(
            class(c"NSDictionary"),
            c"dictionaryWithObjects:forKeys:count:",
            values.as_ptr() => *const Id,
            keys.as_ptr() => *const Id,
            keys.len() => usize;
            Id
        );
        // SAFETY: a dictionary is a `CFDictionaryRef` too.
        let surface = unsafe { IOSurfaceCreate(properties) };
        (!surface.is_null()).then_some(Self(surface))
    }

    /// Says that its colours are Display P3's, if `wide`, or sRGB's. Otherwise
    /// macOS takes them for the screen's own, which are stronger.
    fn color(&self, wide: bool) {
        let name = if wide {
            // SAFETY: a constant of the framework's, set when it is loaded.
            unsafe { kCGColorSpaceDisplayP3 }
        } else {
            // SAFETY: as above.
            unsafe { kCGColorSpaceSRGB }
        };
        // SAFETY: as above.
        let key = unsafe { kIOSurfaceColorSpace };
        // SAFETY: the name of one there is.
        let space = unsafe { CGColorSpaceCreateWithName(name) };
        // SAFETY: a colour space, made above.
        let list = unsafe { CGColorSpaceCopyPropertyList(space) };
        // SAFETY: a surface, one of its keys, and what goes there.
        unsafe { IOSurfaceSetValue(self.0, key, list) };
        for made in [list, space] {
            // SAFETY: made above, and not used again.
            unsafe { CFRelease(made) };
        }
    }

    /// The one that `right` stands for.
    fn from_right(right: &Right) -> Option<Self> {
        // SAFETY: it takes any port, and gives null if it is not a surface's.
        let surface = unsafe { IOSurfaceLookupFromMachPort(right.port()) };
        (!surface.is_null()).then_some(Self(surface))
    }

    /// What gives another process this one.
    fn right(&self) -> Option<Right> {
        // SAFETY: a surface.
        Right::from_port(unsafe { IOSurfaceCreateMachPort(self.0) })
    }

    /// Whether the window server still reads it.
    fn is_in_use(&self) -> bool {
        // SAFETY: a surface.
        unsafe { IOSurfaceIsInUse(self.0) }
    }

    /// Shows it on `layer`.
    fn show(&self, layer: Id) {
        pooled(|| {
            at_once(|| send!(layer, c"setContents:", self.0 => Id; ()));
            // No event loop runs on this thread to do it.
            send!(class(c"CATransaction"), c"flush"; ());
        });
    }

    /// Draws the rows `which` of `frame` in it, `width` by `height`. Whether
    /// it could.
    fn draw(&self, frame: &Frame, (width, height): (usize, usize), which: &Rows) -> bool {
        // SAFETY: a surface; the CPU has it until it is unlocked.
        if unsafe { IOSurfaceLock(self.0, 0, null_mut()) } != 0 {
            return false;
        }
        // SAFETY: as above.
        let row = unsafe { IOSurfaceGetBytesPerRow(self.0) } / 4;
        // SAFETY: as above.
        let base = unsafe { IOSurfaceGetBaseAddress(self.0) }.cast::<u32>();
        // SAFETY: the surface has `height` rows of `row` pixels, which nobody
        // else touches while it is locked and not shown.
        let pixels = unsafe { std::slice::from_raw_parts_mut(base, row * height) };
        frame.draw(width, pixels, row, which);
        // SAFETY: locked above.
        unsafe { IOSurfaceUnlock(self.0, 0, null_mut()) };
        true
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        // A layer that shows it has it still.
        // SAFETY: made or looked up for this, and not used again.
        unsafe { CFRelease(self.0) };
    }
}

// SAFETY: an `IOSurface` may be used from any thread.
unsafe impl Send for Surface {}

/// What the phone shows.
#[derive(Debug)]
struct Shown {
    /// How far the display is turned.
    turn: Turn,
    frames: Frames,
    /// Whether the display is on.
    lit: bool,
}

/// The frames a layer shows in turn.
#[derive(Debug, Default)]
struct Frames {
    size: (usize, usize),
    buffers: Vec<Buffer>,
    next: usize,
    /// The frame shown last.
    last: Frame,
    /// Whether another process shows them.
    lends: bool,
    /// Whether that did not get the last one.
    missed: bool,
}

impl Frames {
    /// None yet, for another process to show.
    fn lent() -> Self {
        Self {
            lends: true,
            ..Self::default()
        }
    }

    /// Lends the picture at `i`, and gives its number.
    fn lend(&mut self, i: usize) -> u32 {
        let (number, away) = self.buffers[i].lent.as_mut().expect("one to lend");
        *away = true;
        *number
    }

    /// What gives the other process the memory of the picture at `i`. If there
    /// is none it is not lent, and the next frame is to be shown even if it
    /// looks the same.
    fn right(&mut self, i: usize) -> Option<Right> {
        let right = self.buffers[i].surface.right();
        if right.is_none() {
            self.not_lent(i);
        }
        right
    }

    /// The other process did not get the picture at `i`.
    fn not_lent(&mut self, i: usize) {
        if let Some((_, away)) = &mut self.buffers[i].lent {
            *away = false;
        }
        self.missed = true;
    }

    fn has(&self, number: u32) -> bool {
        let numbers = self.buffers.iter().filter_map(|buffer| buffer.lent);
        numbers.into_iter().any(|(other, _)| other == number)
    }

    /// The other process shows picture `number` no longer.
    fn take_back(&mut self, number: u32) {
        let lent = self.buffers.iter_mut().filter_map(|b| b.lent.as_mut());
        for (_, away) in lent.filter(|lent| lent.0 == number) {
            *away = false;
        }
    }

    fn buffer(size: (usize, usize), lends: bool) -> Option<Buffer> {
        pooled(|| {
            if lends {
                Buffer::to_lend(size)
            } else {
                Buffer::new(size)
            }
        })
    }

    /// Those of a display of `size`.
    fn new(size: (usize, usize), lends: bool) -> Option<Self> {
        let buffers = (0..FRAMES).map(|_| Self::buffer(size, lends));
        Some(Self {
            size,
            buffers: buffers.collect::<Option<_>>()?,
            lends,
            ..Self::default()
        })
    }

    /// Draws `frame` for a display of `size`, and gives which picture to
    /// show. None if it looks as the last one does, unless it is wanted `anyway`, or
    /// if it cannot.
    fn draw(&mut self, frame: Frame, size: (usize, usize), anyway: bool) -> Option<usize> {
        if size != self.size {
            *self = Self::new(size, self.lends)?;
        }
        let changes = frame.changes(&self.last, size);
        if changes.is_empty() && !anyway && !self.missed {
            return None;
        }
        for buffer in &mut self.buffers {
            buffer.stale.join(&changes);
        }
        self.last = frame;
        let count = self.buffers.len();
        let free = (0..count)
            .map(|i| (self.next + i) % count)
            .find(|&i| !self.buffers[i].is_in_use());
        // One on the display is left alone while another can be had.
        if free.is_none()
            && count < MOST_FRAMES
            && let Some(new) = Self::buffer(size, self.lends)
        {
            self.buffers.insert(self.next, new);
        }
        let i = free.unwrap_or(self.next);
        let buffer = &mut self.buffers[i];
        if !buffer.draw(&self.last, size) {
            return None;
        }
        self.missed = false;
        self.next = (i + 1) % self.buffers.len();
        Some(i)
    }

    /// Shows `frame` of a display of `size` on `layer`.
    fn show(&mut self, frame: Frame, size: (usize, usize), layer: Id) {
        if let Some(i) = self.draw(frame, size, false) {
            self.buffers[i].surface.show(layer);
        }
    }

    /// The surface shown last.
    fn shown(&self) -> Id {
        let count = self.buffers.len();
        self.buffers[(self.next + count - 1) % count].surface.0
    }
}

// SAFETY: a `CALayer` may be changed from any thread within a transaction,
// and an `IOSurface` used from any.
unsafe impl Send for Frames {}

/// How far the display is turned in the window's shape as it is now, which
/// where the mouse is counts from. There is one window.
static TURNED: AtomicI32 = AtomicI32::new(0);

/// What asks Android to turn the display.
type Ask = Box<dyn Fn(Turn) + Send + Sync>;
static ASK: OnceLock<Ask> = OnceLock::new();

/// The exit status for an app that cannot be shown.
const FAILED: i32 = 125;

/// What the main thread is asked to do, with a context.
type Work = unsafe extern "C" fn(*mut c_void);

/// Has the main thread do `work` with `context`, which it takes, soon.
fn soon(work: Work, context: *mut c_void) {
    // SAFETY: the queue is there from the start.
    unsafe { dispatch_async_f(&raw const _dispatch_main_q, context, work) };
}

/// Has the main thread do `work` with `context`, which it takes, after
/// `seconds`.
fn after(seconds: f64, work: Work, context: *mut c_void) {
    let after = i64::try_from(Duration::from_secs_f64(seconds).as_nanos()).expect("a moment");
    // SAFETY: a time from now (0).
    let when = unsafe { dispatch_time(0, after) };
    // SAFETY: the queue is there from the start.
    unsafe { dispatch_after_f(when, &raw const _dispatch_main_q, context, work) };
}

/// Whether two windows are of one size, but for what macOS rounds.
fn is_as_large(one: Rect, other: Rect) -> bool {
    (one.width - other.width).abs() <= 1.0 && (one.height - other.height).abs() <= 1.0
}

/// A view that shows a display, as it is touched.
#[derive(Debug, Clone, Copy)]
struct Face {
    view: Id,
    /// The display it shows, once Android has it.
    display: Option<i64>,
    /// The panel's size.
    size: (u16, u16),
    /// How far what it shows is turned on that.
    turn: Turn,
    /// Whether things are where they are seen: not while the phone turns.
    still: bool,
}

fn turned() -> Turn {
    Turn::from_rotation(TURNED.load(Ordering::Relaxed)).unwrap_or_default()
}

/// The window, as the compositor shows frames on it.
#[derive(Debug)]
struct Window {
    /// The display's size, as it is upright.
    size: (usize, usize),
    /// The refresh rate of the Mac's screen it opened on.
    hertz: u16,
    stage: Stage,
    shown: Mutex<Shown>,
}

/// The refresh rate to give Android on a screen that shows at most `frames`
/// a second: as many, up to [`FASTEST`]. A screen that does not say has 60.
fn rate(frames: i64) -> u16 {
    if frames < 1 {
        return 60;
    }
    u16::try_from(frames).map_or(FASTEST, |frames| frames.min(FASTEST))
}

/// The refresh rate to give Android for the Mac's screen, without a window.
pub(crate) fn hertz() -> u16 {
    pooled(|| {
        let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
        rate(send!(screen, c"maximumFramesPerSecond"; i64))
    })
}

impl Window {
    /// What it shows, pixel by pixel, and its size. `None` before Android has
    /// drawn, and while the display is off. Not for the main thread, which the one that shows frames may
    /// wait for while it holds them.
    fn picture(&self) -> Option<Pixels> {
        let shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if !shown.lit || shown.frames.last.is_empty() {
            return None;
        }
        // Nothing draws in it while `shown` is locked.
        copy(shown.frames.shown())
    }
}

/// A picture's pixels, row by row, and its size.
type Pixels = (Vec<u32>, (usize, usize));

/// What `surface`, an `IOSurface`, has in it.
fn copy(surface: Id) -> Option<Pixels> {
    /// `kIOSurfaceLockReadOnly`.
    const TO_READ: u32 = 1;
    // SAFETY: a surface.
    let width = unsafe { IOSurfaceGetWidth(surface) };
    // SAFETY: as above.
    let height = unsafe { IOSurfaceGetHeight(surface) };
    // SAFETY: as above; it is unlocked below.
    if unsafe { IOSurfaceLock(surface, TO_READ, null_mut()) } != 0 {
        return None;
    }
    // SAFETY: as above.
    let row = unsafe { IOSurfaceGetBytesPerRow(surface) } / 4;
    // SAFETY: as above.
    let base = unsafe { IOSurfaceGetBaseAddress(surface) }.cast::<u32>();
    // SAFETY: it has `height` rows of `row` pixels.
    let pixels = unsafe { std::slice::from_raw_parts(base, row * height) };
    let rows = pixels.chunks(row).flat_map(|row| &row[..width]);
    let copy = rows.copied().collect();
    // SAFETY: locked above.
    unsafe { IOSurfaceUnlock(surface, TO_READ, null_mut()) };
    Some((copy, (width, height)))
}

/// Fades in what `layer` shows, as when a picture is taken of it.
fn blink(layer: Id) {
    pooled(|| {
        let path = string(c"opacity");
        let fade = send!(class(c"CABasicAnimation"), c"animationWithKeyPath:", path => Id; Id);
        let from = send!(class(c"NSNumber"), c"numberWithDouble:", 0.2 => f64; Id);
        send!(fade, c"setFromValue:", from => Id; ());
        send!(layer, c"addAnimation:forKey:", fade => Id, path => Id; ());
        // No event loop runs on this thread to do it.
        send!(class(c"CATransaction"), c"flush"; ());
    });
}

impl Screen for Window {
    fn hertz(&self) -> u16 {
        self.hertz
    }

    fn light(&self, on: bool) {
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        shown.lit = on;
        LIT.store(on, Ordering::Relaxed);
        pooled(|| {
            // What is behind it is black.
            send!(self.stage.layer, c"setHidden:", !on => bool; ());
            // No event loop runs on this thread to do it.
            send!(class(c"CATransaction"), c"flush"; ());
        });
    }

    fn when_turned(&self, ask: Ask) {
        // There is one compositor, which says so once.
        let _ = ASK.set(ask);
    }

    fn show(&self, frame: Frame, _: (usize, usize), turn: Turn) {
        // Nothing is drawn that is not seen.
        if app::is_alone() {
            return;
        }
        // Every update leaves the frames consistent.
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        // Until the window has its shape, should it fail once.
        let turns = turn != turned();
        shown.turn = turn;
        let picture = shown.frames.draw(frame, turn.size(self.size), turns);
        let Some(i) = picture else {
            return;
        };
        let picture = shown.frames.buffers[i].surface.0;
        let angle = shown.frames.last.angle();
        pooled(|| {
            if turns {
                Reshape {
                    stage: self.stage,
                    picture,
                    turn,
                    angle,
                }
                .wait();
            } else {
                let _step = spin::step();
                at_once(|| {
                    send!(self.stage.layer, c"setContents:", picture => Id; ());
                    self.stage.follow(angle);
                });
                // No event loop runs on this thread to do it.
                send!(class(c"CATransaction"), c"flush"; ());
            }
        });
    }
}

/// Changes layers together, and at once, not faded in.
fn at_once(change: impl FnOnce()) {
    let transaction = class(c"CATransaction");
    send!(transaction, c"begin"; ());
    send!(transaction, c"setDisableActions:", true => bool; ());
    change();
    send!(transaction, c"commit"; ());
}

/// The window's shape for a display that was turned, and what is on it.
struct Reshape {
    stage: Stage,
    picture: Id,
    turn: Turn,
    /// How far Android's own picture is turned in that.
    angle: Option<f64>,
}

impl Reshape {
    /// Gives the window its shape on the main thread, where AppKit is, and
    /// waits until it has it: a frame shown before would not fit. The main
    /// thread never waits for the one that shows frames.
    fn wait(mut self) {
        let this = (&raw mut self).cast();
        // SAFETY: the queue is there from the start, and `reshape` is done
        // with `self` when this returns.
        unsafe { dispatch_sync_f(&raw const _dispatch_main_q, this, reshape) };
    }
}

unsafe extern "C" fn reshape(this: *mut c_void) {
    // SAFETY: from `Reshape::wait`, which waits for this.
    let this = unsafe { &*this.cast::<Reshape>() };
    pooled(|| this.stage.turn(this.turn, this.picture, this.angle));
}

/// The size of a window's content for a display of `size` pixels on a screen
/// with `scale` pixels to a point, of which it may take `visible`: as large
/// as its pixels, or as fits the screen whichever way the display is turned,
/// with `margin` on each side.
#[expect(clippy::cast_precision_loss, reason = "sides are small")]
fn fit((width, height): (usize, usize), scale: f64, visible: Rect, margin: f64) -> Rect {
    let (width, height) = (width as f64, height as f64);
    let mut points = 1.0 / scale.max(1.0);
    if visible.height > 0.0 {
        points = points.min((visible.height * TALLEST - 2.0 * margin) / width.max(height));
        points = points.min((visible.width - 2.0 * margin) / width);
    }
    Rect {
        x: 0.0,
        y: 0.0,
        width: (points * width).round(),
        height: (points * height).round(),
    }
}

/// A window of `frame`'s size with its middle where `old`'s is, or as near as
/// it fits in `visible`.
fn around(frame: Rect, old: Rect, visible: Rect) -> Rect {
    let along = |old: f64, was: f64, is: f64, start: f64, room: f64| {
        let most = (start + room - is).max(start);
        (old + (was - is) / 2.0).round().clamp(start, most)
    };
    Rect {
        x: along(old.x, old.width, frame.width, visible.x, visible.width),
        y: along(old.y, old.height, frame.height, visible.y, visible.height),
        ..frame
    }
}

fn string(text: &CStr) -> Id {
    send!(class(c"NSString"), c"stringWithUTF8String:", text.as_ptr() => *const c_char; Id)
}

/// The picture that `bytes` are, of a kind macOS knows, if they are one.
fn image(bytes: &[u8]) -> Option<Id> {
    if bytes.is_empty() {
        return None;
    }
    let data = send!(
        class(c"NSData"),
        c"dataWithBytes:length:",
        bytes.as_ptr().cast() => *const c_void,
        bytes.len() => usize;
        Id
    );
    let image = send!(class(c"NSImage"), c"alloc"; Id);
    let image = send!(image, c"initWithData:", data => Id; Id);
    (!image.is_null()).then(|| send!(image, c"autorelease"; Id))
}

/// How much of a picture's side is the space Android's launcher leaves around
/// an icon.
const ICON_EDGE: f64 = 0.046;

/// The icon in `picture`, as Android's launcher has it, in the shape macOS has
/// its own in, as a PNG picture: others get a grey tile around them.
pub(crate) fn mac_icon(picture: &[u8]) -> Option<Vec<u8>> {
    /// The picture's side, the shape's in it, the space beside that, and how
    /// round it is, as Apple's template has them.
    const WHOLE: i64 = 1024;
    const SIDE: f64 = 824.0;
    const SPACE: f64 = 100.0;
    const ROUND: f64 = 185.0;
    /// `NSCompositingOperationCopy`, and `NSBitmapImageFileTypePNG`.
    const COPY: u64 = 1;
    const PNG: u64 = 4;
    pooled(|| {
        let icon = image(picture)?;
        let bitmap = send!(class(c"NSBitmapImageRep"), c"alloc"; Id);
        let bitmap = send!(
            bitmap,
            c"initWithBitmapDataPlanes:pixelsWide:pixelsHigh:bitsPerSample:samplesPerPixel:hasAlpha:isPlanar:colorSpaceName:bytesPerRow:bitsPerPixel:",
            null_mut() => Id,
            WHOLE => i64,
            WHOLE => i64,
            8 => i64,
            4 => i64,
            true => bool,
            false => bool,
            string(c"NSDeviceRGBColorSpace") => Id,
            0 => i64,
            0 => i64;
            Id
        );
        let bitmap = send!(bitmap, c"autorelease"; Id);
        let contexts = class(c"NSGraphicsContext");
        let context = send!(contexts, c"graphicsContextWithBitmapImageRep:", bitmap => Id; Id);
        if context.is_null() {
            return None;
        }
        let shape = Rect {
            x: SPACE,
            y: SPACE,
            width: SIDE,
            height: SIDE,
        };
        // An `NSSize` is as an `NSPoint`.
        let size = send!(icon, c"size"; Point);
        let inner = Rect {
            x: size.x * ICON_EDGE,
            y: size.y * ICON_EDGE,
            width: size.x * (1.0 - 2.0 * ICON_EDGE),
            height: size.y * (1.0 - 2.0 * ICON_EDGE),
        };
        send!(contexts, c"saveGraphicsState"; ());
        send!(contexts, c"setCurrentContext:", context => Id; ());
        let path = send!(
            class(c"NSBezierPath"),
            c"bezierPathWithRoundedRect:xRadius:yRadius:",
            shape => Rect,
            ROUND => f64,
            ROUND => f64;
            Id
        );
        send!(path, c"addClip"; ());
        send!(
            icon,
            c"drawInRect:fromRect:operation:fraction:",
            shape => Rect,
            inner => Rect,
            COPY => u64,
            1.0 => f64;
            ()
        );
        send!(contexts, c"restoreGraphicsState"; ());
        let nothing = send!(class(c"NSDictionary"), c"dictionary"; Id);
        let png = send!(
            bitmap,
            c"representationUsingType:properties:",
            PNG => u64,
            nothing => Id;
            Id
        );
        let (from, len) = (
            send!(png, c"bytes"; *const u8),
            send!(png, c"length"; usize),
        );
        // SAFETY: the data has so many bytes there, until the pool is drained.
        (!from.is_null()).then(|| unsafe { std::slice::from_raw_parts(from, len) }.to_vec())
    })
}

/// A method that takes one object.
type Method = unsafe extern "C" fn(Id, Id, Id);

/// An object of a new class with `name`, which there is one of, that has
/// `methods`.
fn listener(name: &CStr, methods: &[(&CStr, Method)]) -> Id {
    send!(new_class(c"NSObject", name, methods), c"new"; Id)
}

/// A new class with `name`, as `parent` is but for `methods`.
fn new_class(parent: &CStr, name: &CStr, methods: &[(&CStr, Method)]) -> Id {
    let parent = class(parent);
    // SAFETY: a new class of a name of budwood's own, made once.
    let made = unsafe { app::objc_allocateClassPair(parent, name.as_ptr(), 0) };
    for one in methods {
        let name = selector(one.0);
        let method = one.1 as *const c_void;
        // SAFETY: the class is not registered yet, and the method takes one
        // object and returns nothing, as its type says.
        unsafe { app::class_addMethod(made, name, method, c"v@:@".as_ptr()) };
    }
    // SAFETY: made above.
    unsafe { app::objc_registerClassPair(made) };
    made
}

/// Has the method `name` of `listener` called when `window` says `what`.
fn observe(listener: Id, window: Id, name: &CStr, what: &CStr) {
    let center = send!(class(c"NSNotificationCenter"), c"defaultCenter"; Id);
    observe_at(center, listener, window, name, what);
}

/// Does [`observe`] at the notification center `center`.
fn observe_at(center: Id, listener: Id, window: Id, name: &CStr, what: &CStr) {
    send!(
        center,
        c"addObserver:selector:name:object:",
        listener => Id,
        selector(name) => Id,
        string(what) => Id,
        window => Id;
        ()
    );
}

/// Tells `inputs` what the keys type, if that has changed.
fn say_layout(inputs: &dyn Input) {
    if let Some(layout) = Layout::changed() {
        inputs.types(layout);
    }
}

/// Tells `inputs` what the keys type, and has the controls' be told when the
/// user has them type something else. That is said to an app as it is used
/// again, if it is not.
fn follow_layout(inputs: &dyn Input) {
    unsafe extern "C" fn changes(_: Id, _: Id, _: Id) {
        if let Some(inputs) = controls::inputs() {
            say_layout(inputs);
        }
    }
    say_layout(inputs);
    let center = c"NSDistributedNotificationCenter";
    let center = send!(class(center), c"defaultCenter"; Id);
    observe_at(
        center,
        listener(c"BudwoodLayout", &[(c"changes:", changes)]),
        null_mut(),
        c"changes:",
        c"com.apple.Carbon.TISNotifySelectedKeyboardInputSourceChanged",
    );
}

/// Has the controls' inputs be told when the Mac's time zone changes, or it gets
/// light or dark. What starts Android knows how it is then.
fn follow_looks() {
    unsafe extern "C" fn changes(_: Id, _: Id, _: Id) {
        if let Some(inputs) = controls::inputs() {
            inputs.looks(Looks::now());
        }
    }
    let to = listener(c"BudwoodLooks", &[(c"changes:", changes)]);
    let theme = c"AppleInterfaceThemeChangedNotification";
    let zone = c"NSSystemTimeZoneDidChangeNotification";
    for (center, what) in [
        (c"NSDistributedNotificationCenter", theme),
        (c"NSNotificationCenter", zone),
    ] {
        let center = send!(class(center), c"defaultCenter"; Id);
        observe_at(center, to, null_mut(), c"changes:", what);
    }
}

/// The refresh rate of the Mac's screen, once a window knows.
static HERTZ: AtomicU16 = AtomicU16::new(HEADLESS.hertz);

fn selector(name: &CStr) -> Id {
    // SAFETY: `name` is a C string.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Says `why` something cannot be done, and waits for the user to have read it.
pub fn alert(why: &str) {
    unsafe extern "C" fn show(why: *mut c_void) {
        // SAFETY: from below, where it stays until this returns.
        let why = unsafe { &*why.cast::<CString>() };
        pooled(|| {
            let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(app, c"setActivationPolicy:", REGULAR => i64; bool);
            send!(app, c"activateIgnoringOtherApps:", true => bool; ());
            let alert = send!(class(c"NSAlert"), c"new"; Id);
            send!(alert, c"setMessageText:", string(why) => Id; ());
            send!(alert, c"runModal"; i64);
            send!(alert, c"release"; ());
        });
    }
    let mut start = why.chars();
    let first = start.next().map(char::to_uppercase);
    let why: String = first.into_iter().flatten().chain(start).collect();
    let mut why = CString::new(why).unwrap_or_default();
    let why = (&raw mut why).cast();
    // SAFETY: it takes nothing.
    if unsafe { libc::pthread_main_np() } != 0 {
        // SAFETY: `show` takes a string, on the main thread, which this is.
        unsafe { show(why) };
    } else {
        // SAFETY: as above; the main thread runs what is in its queue.
        unsafe { dispatch_sync_f(&raw const _dispatch_main_q, why, show) };
    }
}

/// Opens a window for a display of `width` by `height`, and runs `guest` on
/// another thread with what shows frames in it. The process exits with the
/// status `guest` gives, or with 0 once the window is closed. It returns only
/// if there can be no window, with why.
pub fn run(
    size: (u16, u16),
    setup: Setup,
    guest: impl FnOnce(Arc<dyn Screen>, Arc<Inputs>) -> u8 + Send + 'static,
) -> String {
    let inputs = Arc::new(Inputs::new(size.0, size.1));
    input::prepare(&inputs);
    let heard: Arc<dyn Input> = Arc::<Inputs>::clone(&inputs);
    show(size, setup, None, &heard, |window| guest(window, inputs))
}

/// Opens a window for the app `package`, on the Android of `setup` that all
/// such apps share. Another budwood runs that, started with `arguments` if there
/// is none. It ends and returns as [`run`] does.
pub fn run_app(setup: Setup, package: String, arguments: Vec<OsString>) -> String {
    let side = |side: i32| u16::try_from(side).expect("a small display");
    let size = (side(HEADLESS.width), side(HEADLESS.height));
    let joins = setup.clone();
    let inputs: Arc<dyn Input> = Arc::<far::Far>::clone(far::far());
    show(size, setup, Some(package), &inputs, move |_| {
        let why = match std::env::current_exe() {
            Ok(program) => {
                let hertz = app::hertz();
                far::join(&joins, &program, hertz, &arguments, app::android_is_up)
            }
            Err(e) => format!("cannot find budwood: {e}"),
        };
        app::fail(&why)
    })
}

/// Opens a window for a display, or an app `alone`, that `inputs` hears, and
/// runs `guest` on another thread.
fn show(
    (width, height): (u16, u16),
    setup: Setup,
    alone: Option<String>,
    inputs: &Arc<dyn Input>,
    guest: impl FnOnce(Arc<Window>) -> u8 + Send + 'static,
) -> String {
    let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    app::show_only(alone, setup);
    let opened = pooled(|| open(app, width, height));
    let Some(window) = opened else {
        return "cannot make a window".into();
    };
    let stage = window.stage;
    let window = Arc::new(window);
    controls::act_on(Arc::clone(&window), Arc::clone(inputs));
    follow_layout(&**inputs);
    follow_looks();
    notify::prepare();
    pads::follow();
    let shown = pooled(|| {
        app::prepare(stage.window);
        app::open_alone()
    });
    if !shown {
        return "cannot make the app's window".into();
    }
    let spawned = std::thread::Builder::new()
        .name("budwood-guest".into())
        // As much as a process's first thread has.
        .stack_size(8 << 20)
        .spawn(move || {
            priority::user_waits();
            let status = guest(window);
            std::process::exit(status.into());
        });
    if let Err(e) = spawned {
        return format!("cannot start a thread for the program: {e}");
    }
    send!(app, c"finishLaunching"; ());
    // Ends the process itself, when the window is closed or the app quit.
    // SAFETY: a constant of the framework's, set when it is loaded.
    let mode = unsafe { NSDefaultRunLoopMode };
    let (mut gestures, mut held) = (Gestures::default(), None);
    loop {
        pooled(|| {
            let date = class(c"NSDate");
            let rests = app::rest();
            let until = match gestures.until().into_iter().chain(rests).min() {
                Some(until) => {
                    let wait = until.saturating_sub(now()).as_secs_f64();
                    send!(date, c"dateWithTimeIntervalSinceNow:", wait => f64; Id)
                }
                None => send!(date, c"distantFuture"; Id),
            };
            let event = send!(
                app,
                c"nextEventMatchingMask:untilDate:inMode:dequeue:",
                u64::MAX => u64,
                until => Id,
                mode => Id,
                true => bool;
                Id
            );
            let face = Face {
                view: stage.screen,
                display: Some(input::FIRST - 1),
                size: (width, height),
                turn: turned(),
                still: !spin::goes_on(),
            };
            act(gestures.rest(now()), &gestures, face, &**inputs);
            if event.is_null() {
                return;
            }
            let taken = app::heard(event).unwrap_or_else(|| {
                stage.hear(event, &**inputs, &mut held);
                hear(face, event, &**inputs, &mut gestures)
            });
            if !taken {
                send!(app, c"sendEvent:", event => Id; ());
            }
        });
    }
}

/// `NSEventType`s.
mod event {
    pub(super) const MOUSE_DOWN: u64 = 1;
    pub(super) const MOUSE_UP: u64 = 2;
    pub(super) const RIGHT_DOWN: u64 = 3;
    pub(super) const RIGHT_UP: u64 = 4;
    pub(super) const MOUSE_MOVED: u64 = 5;
    pub(super) const MOUSE_DRAGGED: u64 = 6;
    pub(super) const RIGHT_DRAGGED: u64 = 7;
    pub(super) const MOUSE_EXITED: u64 = 9;
    pub(super) const KEY_DOWN: u64 = 10;
    pub(super) const KEY_UP: u64 = 11;
    pub(super) const FLAGS_CHANGED: u64 = 12;
    pub(super) const APP_KIT: u64 = 13;
    pub(super) const SCROLL_WHEEL: u64 = 22;
    pub(super) const MAGNIFY: u64 = 30;
    /// Two fingers tap twice.
    pub(super) const SMART_MAGNIFY: u64 = 32;
}
/// `NSEventSubtypeApplicationDeactivated`.
const DEACTIVATED: i16 = 2;
/// `NSEventModifierFlagCommand`, and those of the other keys that change the
/// flags: Shift, Control and Option, by the keys' codes; and that of Caps Lock,
/// which is set while it is on.
const COMMAND: u64 = 1 << 20;
const CONTROL: u64 = 1 << 18;
const CAPS: u64 = 1 << 16;
const FLAG_KEYS: [(u16, u64); 6] = [
    (56, 1 << 17),
    (60, 1 << 17),
    (59, 1 << 18),
    (62, 1 << 18),
    (58, 1 << 19),
    (61, 1 << 19),
];

/// Whether `event` is that another Mac app is used now.
fn is_deactivated(event: Id) -> bool {
    // Only these events have a subtype, and AppKit throws for others.
    send!(event, c"type"; u64) == event::APP_KIT && send!(event, c"subtype"; i16) == DEACTIVATED
}

/// Tells `inputs` of `event`, if it happened to `face`. Whether AppKit is not to
/// have it too.
fn hear(face: Face, event: Id, inputs: &dyn Input, gestures: &mut Gestures) -> bool {
    let view = face.view;
    let kind = send!(event, c"type"; u64);
    let flags = send!(event, c"modifierFlags"; u64);
    if point(face, event, inputs, gestures) {
        return false;
    }
    match kind {
        event::MOUSE_DOWN | event::MOUSE_DRAGGED => {
            let at = frame::place(view, event);
            let bounds = send!(view, c"bounds"; Rect);
            let inside = is_inside(view, event, at, bounds);
            if kind == event::MOUSE_DOWN && inside && wake(inputs) {
                return false;
            }
            if kind == event::MOUSE_DOWN {
                writing::press(view, at);
                // The mouse has the finger now.
                act(gestures.end(now()), gestures, face, inputs);
            }
            // One that starts inside is followed outside, along the edge.
            let inside = inside && face.still;
            if kind == event::MOUSE_DOWN && inside || kind == event::MOUSE_DRAGGED {
                let (x, y) = on_panel(at, bounds, face.size, face.turn);
                if kind == event::MOUSE_DOWN || inputs.is_touched() {
                    // The finger is in the mouse's place.
                    if kind == event::MOUSE_DOWN {
                        leave(face);
                    }
                    inputs.touch(x, y);
                }
            }
            false
        }
        event::MOUSE_UP => {
            inputs.lift();
            false
        }
        // The menus' keys.
        event::KEY_DOWN if flags & COMMAND != 0 => false,
        // Those of no window, as when it is in the Dock, or of another. One that
        // is down may still be let go.
        event::KEY_DOWN | event::KEY_UP | event::FLAGS_CHANGED if !is_of(view, event) => {
            let code = send!(event, c"keyCode"; u16);
            if kind != event::KEY_DOWN && inputs.is_down(code) {
                inputs.key(code, false);
            }
            // AppKit would beep, as no window takes them.
            kind != event::FLAGS_CHANGED && send!(event, c"window"; Id).is_null()
        }
        event::KEY_DOWN | event::KEY_UP => {
            let code = send!(event, c"keyCode"; u16);
            let down = kind == event::KEY_DOWN;
            // Nor does the key that woke Android do more while it is held.
            let held = down && !inputs.is_down(code) && send!(event, c"isARepeat"; bool);
            let lit = LIT.load(Ordering::Relaxed);
            if down && lit && writing::takes(view, event) {
                return true;
            }
            if !(held || down && wake(inputs)) {
                if down {
                    // Should macOS not have said yet that it is another.
                    say_layout(inputs);
                    // It may have changed while another Mac app was used.
                    inputs.key(CAPS_LOCK, flags & CAPS != 0);
                }
                inputs.key(code, down);
            }
            // AppKit would beep, as nothing in the window takes keys.
            true
        }
        event::FLAGS_CHANGED => {
            let code = send!(event, c"keyCode"; u16);
            if code == CAPS_LOCK {
                inputs.key(code, flags & CAPS != 0);
            }
            if let Some(&(_, flag)) = FLAG_KEYS.iter().find(|&&(key, _)| key == code) {
                // The flag stays while the other key of a pair is down.
                inputs.key(code, flags & flag != 0 && !inputs.is_down(code));
            }
            false
        }
        event::SCROLL_WHEEL | event::MAGNIFY | event::SMART_MAGNIFY => {
            gesture(face, event, inputs, gestures);
            false
        }
        _ if is_deactivated(event) => {
            gestures.end(now());
            HELD.store(0, Ordering::Relaxed);
            leave(face);
            writing::end(view);
            inputs.release();
            app::release();
            false
        }
        _ => false,
    }
}

/// Which event ends the hold of the mouse's second button, while it is held
/// since it was pressed on a window, or 0.
static HELD: AtomicU64 = AtomicU64::new(0);
/// Whether Android has the mouse on a display.
static OVER: AtomicBool = AtomicBool::new(false);

/// Has the mouse leave the display it is on, if it is on one. There is one
/// mouse, whichever display `face` shows.
fn leave(face: Face) {
    if let Some(display) = face.display
        && OVER.swap(false, Ordering::Relaxed)
    {
        app::mouse(display, Mouse::Gone);
    }
}

/// What an event of the mouse's is, if it is not a finger's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Points {
    /// Its second button is pressed, until this event.
    Presses(u64),
    /// That is let go.
    Releases,
    /// It moves.
    Moves,
    /// It leaves the view.
    Leaves,
    /// Another button is used while that is held, which does nothing.
    Nothing,
}

impl Points {
    /// What an event of `kind` is, with Control or not, while the second button
    /// is `held` until an event, or 0. The first button is a finger's, and gives
    /// `None`, unless it is pressed with Control: then it is the second.
    fn of(kind: u64, control: bool, held: u64) -> Option<Self> {
        Some(match kind {
            event::MOUSE_MOVED => Self::Moves,
            event::MOUSE_EXITED if held == 0 => Self::Leaves,
            // A button that is held keeps it.
            event::MOUSE_EXITED => Self::Nothing,
            event::RIGHT_DOWN if held == 0 => Self::Presses(event::RIGHT_UP),
            event::MOUSE_DOWN if held == 0 && control => Self::Presses(event::MOUSE_UP),
            event::MOUSE_UP | event::RIGHT_UP if kind == held => Self::Releases,
            event::MOUSE_DRAGGED | event::RIGHT_DRAGGED if held != 0 => Self::Moves,
            event::MOUSE_DOWN | event::MOUSE_UP | event::RIGHT_DOWN | event::RIGHT_UP
                if held != 0 =>
            {
                Self::Nothing
            }
            _ => return None,
        })
    }
}

/// Does [`hear`] if `event` is of the mouse, but not of a finger ([`Points`]).
/// Whether it was.
fn point(face: Face, event: Id, inputs: &dyn Input, gestures: &mut Gestures) -> bool {
    let kind = send!(event, c"type"; u64);
    let control = send!(event, c"modifierFlags"; u64) & CONTROL != 0;
    let held = HELD.load(Ordering::Relaxed);
    let Some(points) = Points::of(kind, control, held) else {
        return false;
    };
    let does = |what| {
        if let Some(display) = face.display {
            OVER.store(true, Ordering::Relaxed);
            app::mouse(display, what);
        }
    };
    let at = frame::place(face.view, event);
    let bounds = send!(face.view, c"bounds"; Rect);
    let inside = is_inside(face.view, event, at, bounds) && face.still;
    let (x, y) = on_display(at, bounds, face.turn.size(face.size));
    match points {
        // Not while a finger touches, nor to wake Android.
        Points::Presses(until) if inside && !inputs.is_touched() && !wake(inputs) => {
            act(gestures.end(now()), gestures, face, inputs);
            HELD.store(until, Ordering::Relaxed);
            does(Mouse::Pressed(x, y));
        }
        Points::Releases => {
            HELD.store(0, Ordering::Relaxed);
            does(Mouse::Released);
        }
        Points::Moves if held != 0 || inside && !inputs.is_touched() => does(Mouse::At(x, y)),
        Points::Moves | Points::Leaves => leave(face),
        Points::Presses(_) | Points::Nothing => {}
    }
    true
}

/// Whether Android has its display on.
static LIT: AtomicBool = AtomicBool::new(true);

/// Has Android turn its display on if it is off. Whether it was.
fn wake(inputs: &dyn Input) -> bool {
    let off = !LIT.load(Ordering::Relaxed);
    if off {
        inputs.button(Button::Wake, true);
        inputs.button(Button::Wake, false);
    }
    off
}

/// How many points a line is, which a mouse's wheel counts in.
const LINE: f64 = 16.0;

fn now() -> Duration {
    clock::now(clock::CLOCK_MONOTONIC)
}

/// Takes `event`, a gesture on the trackpad or a turn of a mouse's wheel, for
/// `face`.
fn gesture(face: Face, event: Id, inputs: &dyn Input, gestures: &mut Gestures) {
    let view = face.view;
    let at = frame::place(view, event);
    let bounds = send!(view, c"bounds"; Rect);
    let inside = is_inside(view, event, at, bounds);
    let goes_on = gestures.start().is_some() || gestures.touches();
    // The mouse's finger stays the mouse's.
    if !goes_on && (!inside || inputs.is_touched()) {
        return;
    }
    let shown = face.turn.size(face.size);
    let (x, y) = on_display(at, bounds, shown);
    let at = (f64::from(x), f64::from(y));
    let kind = send!(event, c"type"; u64);
    if kind == event::SMART_MAGNIFY {
        // It has no phase, which AppKit would throw an exception for.
        act(gestures.double_tap(at, now()), gestures, face, inputs);
        return;
    }
    let phase = Phase::of(send!(event, c"phase"; u64));
    let done = if kind == event::MAGNIFY {
        let by = send!(event, c"magnification"; f64);
        let shown = (f64::from(shown.0), f64::from(shown.1));
        gestures.pinch(phase, at, by, shown)
    } else {
        // Android glides by itself.
        if send!(event, c"momentumPhase"; u64) != 0 {
            return;
        }
        let mut pixels = f64::from(shown.0) / bounds.width.max(1.0);
        if !send!(event, c"hasPreciseScrollingDeltas"; bool) {
            pixels *= LINE;
        }
        let (x, y) = (
            send!(event, c"scrollingDeltaX"; f64),
            send!(event, c"scrollingDeltaY"; f64),
        );
        gestures.scroll(phase, at, (x * pixels, y * pixels), now())
    };
    act(done, gestures, face, inputs);
}

/// Has the touchscreen of `face` do what `gestures` did.
fn act(done: Option<Act>, gestures: &Gestures, face: Face, inputs: &dyn Input) {
    #[expect(clippy::cast_possible_truncation, reason = "near the display")]
    let on_panel = |at: (f64, f64)| {
        let at = (at.0.round() as i32, at.1.round() as i32);
        face.turn.pixel(at, face.size)
    };
    match done {
        Some(Act::Touch(fingers)) => {
            if fingers != [None; 2]
                && !inputs.is_touched()
                && let Some(start) = gestures.start()
            {
                let (x, y) = on_panel(start);
                inputs.touch(x, y);
            }
            inputs.fingers(fingers.map(|finger| finger.map(on_panel)));
        }
        Some(Act::TakeBack) => inputs.take_back(),
        Some(Act::Stop(at)) => {
            let (x, y) = on_panel(at);
            inputs.touch(x, y);
            inputs.take_back();
        }
        None => {}
    }
}

/// Whether `event`, at `at` as `view` counts, is in it, which has `bounds`.
fn is_inside(view: Id, event: Id, at: Point, bounds: Rect) -> bool {
    at.x >= 0.0 && at.y >= 0.0 && at.x < bounds.width && at.y < bounds.height && is_of(view, event)
}

/// Whether `event` is of the window that `view` is in.
fn is_of(view: Id, event: Id) -> bool {
    let window = send!(event, c"window"; Id);
    !window.is_null() && window == send!(view, c"window"; Id)
}

/// Where the touchscreen, as large as a panel of `size`, is touched by `at`, a
/// point in a view with `bounds` that shows the display turned by `turn`.
fn on_panel(at: Point, bounds: Rect, size: (u16, u16), turn: Turn) -> (i32, i32) {
    turn.pixel(on_display(at, bounds, turn.size(size)), size)
}

/// Where `at`, a point in a view with `bounds`, is on a display of `size`:
/// the view counts up from the bottom.
#[expect(clippy::cast_possible_truncation, reason = "within the display")]
fn on_display(at: Point, bounds: Rect, size: (u16, u16)) -> (i32, i32) {
    let scale = |part: f64, whole: f64, side: u16| {
        let side = f64::from(side);
        (part / whole * side).floor().clamp(0.0, side - 1.0) as i32
    };
    (
        scale(at.x, bounds.width, size.0),
        scale(bounds.height - at.y, bounds.height, size.1),
    )
}

/// A new window with room for `content`, if there can be one.
fn new_window(content: Rect, style: u64) -> Option<Id> {
    let window = send!(class(c"NSWindow"), c"alloc"; Id);
    let window = send!(
        window,
        c"initWithContentRect:styleMask:backing:defer:",
        content => Rect,
        style => u64,
        BUFFERED => u64,
        false => bool;
        Id
    );
    (!window.is_null()).then_some(window)
}

/// Makes the app and its window.
fn open(app: Id, width: u16, height: u16) -> Option<Window> {
    send!(app, c"setActivationPolicy:", REGULAR => i64; bool);
    let size = (usize::from(width), usize::from(height));
    // An app's window has its own.
    let frames = if app::is_alone() {
        Some(Frames::default())
    } else {
        Frames::new(size, false)
    };
    let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
    let scale = send!(screen, c"backingScaleFactor"; f64);
    let visible = send!(screen, c"visibleFrame"; Rect);
    frame::recall();
    let content = frame::content(size, scale, visible);
    let window = new_window(content, STYLE | FULL_SIZE)?;
    send!(window, c"setTitle:", string(TITLE) => Id; ());
    // A layer of our own: AppKit draws in the view's.
    let layer = send!(class(c"CALayer"), c"alloc"; Id);
    let layer = send!(layer, c"init"; Id);
    // SAFETY: a constant of the framework's, set when it is loaded.
    let gravity = unsafe { kCAGravityResizeAspect };
    send!(layer, c"setContentsGravity:", gravity => Id; ());
    send!(layer, c"setOpaque:", true => bool; ());
    let stage = Stage::new(window, layer, size);
    // Closing the window ends the app, as `terminate:` does.
    let close = send!(window, c"standardWindowButton:", 0 => u64; Id);
    send!(close, c"setTarget:", app => Id; ());
    send!(close, c"setAction:", selector(c"terminate:") => Id; ());
    controls::add(app, window);
    send!(window, c"center"; ());
    if !app::is_alone() {
        send!(window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
    }
    // Where the user is, even if another app fills the screen.
    send!(app, c"activateIgnoringOtherApps:", true => bool; ());
    Some(Window {
        size,
        hertz: rate(send!(screen, c"maximumFramesPerSecond"; i64)),
        stage,
        shown: Mutex::new(Shown {
            turn: Turn::default(),
            frames: frames?,
            lit: true,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_macos_rounds_is_as_large() {
        let size = |width, height| Rect {
            width,
            height,
            ..Rect::default()
        };
        assert!(is_as_large(size(333.0, 746.0), size(333.5, 745.0)));
        assert!(!is_as_large(size(333.0, 746.0), size(330.0, 746.0)));
        assert!(!is_as_large(size(333.0, 746.0), size(333.0, 740.0)));
    }

    #[test]
    fn an_icon_is_drawn_in_the_macs_shape() {
        let logo = include_bytes!("../../../docs/assets/budwood.png");
        let icon = mac_icon(logo).unwrap();
        assert!(icon.starts_with(b"\x89PNG"));
        // Its width, after the first part's length and name.
        assert_eq!(icon[16..20], 1024_u32.to_be_bytes());
        assert_eq!(mac_icon(b"no picture"), None);
    }

    #[test]
    fn the_first_button_is_a_finger_and_the_second_is_not() {
        let of = |kind, held| Points::of(kind, false, held);
        // A click and a drag, which are not the mouse's.
        for kind in [event::MOUSE_DOWN, event::MOUSE_DRAGGED, event::MOUSE_UP] {
            assert_eq!(of(kind, 0), None);
        }
        assert_eq!(of(event::SCROLL_WHEEL, 0), None);
        assert_eq!(of(event::KEY_DOWN, event::RIGHT_UP), None);
        assert_eq!(of(event::MOUSE_MOVED, 0), Some(Points::Moves));
        assert_eq!(of(event::MOUSE_EXITED, 0), Some(Points::Leaves));

        let until = event::RIGHT_UP;
        assert_eq!(of(event::RIGHT_DOWN, 0), Some(Points::Presses(until)));
        assert_eq!(of(event::RIGHT_DRAGGED, until), Some(Points::Moves));
        assert_eq!(of(event::MOUSE_EXITED, until), Some(Points::Nothing));
        assert_eq!(of(event::MOUSE_DOWN, until), Some(Points::Nothing));
        assert_eq!(of(event::MOUSE_UP, until), Some(Points::Nothing));
        assert_eq!(of(until, until), Some(Points::Releases));
        assert_eq!(of(until, 0), None);

        // With Control, until the first button is let go, or Control before it.
        let until = event::MOUSE_UP;
        let press = Points::of(event::MOUSE_DOWN, true, 0);
        assert_eq!(press, Some(Points::Presses(until)));
        assert_eq!(of(event::MOUSE_DRAGGED, until), Some(Points::Moves));
        assert_eq!(of(until, until), Some(Points::Releases));
    }

    #[test]
    fn a_click_touches_the_panel_where_it_is_seen() {
        let turn = |rotation| Turn::from_rotation(rotation).unwrap();
        let size = (1080, 2400);
        let click = |x, y, width, height, turn| {
            let bounds = Rect {
                x: 0.0,
                y: 0.0,
                width,
                height,
            };
            on_panel(Point { x, y }, bounds, size, turn)
        };
        // 10 to the right and 20 down in a view of half the size.
        assert_eq!(click(10.0, 1180.0, 540.0, 1200.0, turn(0)), (20, 40));
        assert_eq!(click(10.0, 520.0, 1200.0, 540.0, turn(1)), (1039, 20));
        assert_eq!(click(10.0, 520.0, 1200.0, 540.0, turn(3)), (40, 2379));
    }

    #[test]
    fn a_window_keeps_its_scale_and_place_when_it_is_turned() {
        let area = |x, y, width, height| Rect {
            x,
            y,
            width,
            height,
        };
        let sides = |rect: Rect| (rect.width, rect.height);
        let screen = area(0.0, 50.0, 1800.0, 1000.0);
        let (upright, turned) = ((1080, 2400), (2400, 1080));
        // 850 points of the screen's height, for 2400 pixels.
        assert_eq!(sides(fit(upright, 2.0, screen, 0.0)), (383.0, 850.0));
        assert_eq!(sides(fit(turned, 2.0, screen, 0.0)), (850.0, 383.0));
        // A large screen shows every pixel, a narrow one what fits.
        let large = area(0.0, 0.0, 5000.0, 4000.0);
        assert_eq!(sides(fit(turned, 2.0, large, 0.0)), (1200.0, 540.0));
        let narrow = area(0.0, 0.0, 600.0, 1000.0);
        assert_eq!(sides(fit(turned, 2.0, narrow, 0.0)), (600.0, 270.0));
        assert_eq!(
            sides(fit(upright, 0.0, Rect::default(), 0.0)),
            (1080.0, 2400.0)
        );

        // With 25 points around it, less of it.
        assert_eq!(sides(fit(upright, 2.0, screen, 25.0)), (360.0, 800.0));
        assert_eq!(sides(fit(turned, 2.0, narrow, 25.0)), (550.0, 248.0));

        let place = |old: Rect| {
            let new = around(area(0.0, 0.0, 800.0, 400.0), old, screen);
            assert_eq!(sides(new), (800.0, 400.0));
            (new.x, new.y)
        };
        assert_eq!(place(area(700.0, 100.0, 400.0, 800.0)), (500.0, 300.0));
        assert_eq!(place(area(0.0, 100.0, 400.0, 800.0)), (0.0, 300.0));
        assert_eq!(place(area(1400.0, -500.0, 400.0, 800.0)), (1000.0, 50.0));
    }

    #[test]
    fn a_picture_lent_is_left_alone_until_it_is_back() {
        let mut frames = Frames::lent();
        let size = (4, 2);
        let lend = |frames: &mut Frames, size| {
            let i = frames.draw(Frame::default(), size, true).unwrap();
            frames.lend(i)
        };
        let all: Vec<u32> = (0..MOST_FRAMES).map(|_| lend(&mut frames, size)).collect();
        let unlike: std::collections::BTreeSet<_> = all.iter().collect();
        assert_eq!(unlike.len(), MOST_FRAMES, "each is another");
        frames.take_back(all[4]);
        frames.take_back(0);
        assert_eq!(lend(&mut frames, size), all[4]);
        // None is back, and there are no more to be had.
        assert!(all.contains(&lend(&mut frames, size)));
        let other = lend(&mut frames, (2, 2));
        assert!(frames.has(other) && !all.iter().any(|&old| frames.has(old)));
        // One that did not get there may be drawn in, and what it shows is
        // shown the next time, once.
        let draw = |frames: &mut Frames| frames.draw(Frame::default(), (2, 2), false);
        assert_eq!(draw(&mut frames), None, "as it was");
        let i = frames.draw(Frame::default(), (2, 2), true).unwrap();
        frames.lend(i);
        assert!(frames.buffers[i].is_in_use());
        frames.not_lent(i);
        assert!(!frames.buffers[i].is_in_use());
        assert!(draw(&mut frames).is_some());
        assert_eq!(draw(&mut frames), None);
    }

    #[test]
    fn a_surface_says_which_colors_it_has() {
        // SAFETY: as declared in IOSurface's headers.
        unsafe extern "C" {
            fn IOSurfaceCopyValue(surface: Id, key: Id) -> Id;
        }
        let said = |surface: &Surface| {
            // SAFETY: a constant of the framework's.
            let key = unsafe { kIOSurfaceColorSpace };
            // SAFETY: a surface and one of its keys.
            let list = unsafe { IOSurfaceCopyValue(surface.0, key) };
            assert!(!list.is_null());
            let said = send!(list, c"hash"; u64);
            // SAFETY: a copy made above.
            unsafe { CFRelease(list) };
            said
        };
        let size = (2, 200);
        let mut buffer = pooled(|| Buffer::new(size)).unwrap();
        let srgb = said(&buffer.surface);
        assert!(buffer.draw(&Frame::default(), size));
        assert_eq!((buffer.wide, buffer.stale.is_empty()), (false, true));
        buffer.widen(false, size.1);
        assert!(buffer.stale.is_empty(), "as it was");
        buffer.widen(true, size.1);
        assert_eq!(buffer.stale, Rows::all(size.1));
        assert_ne!(said(&buffer.surface), srgb);
        // The process it is lent to is told too.
        let other = Surface::from_right(&buffer.surface.right().unwrap()).unwrap();
        assert_eq!(said(&other), said(&buffer.surface));
        // Nothing in the next is wide.
        assert!(buffer.draw(&Frame::default(), size));
        assert_eq!((buffer.wide, said(&buffer.surface)), (false, srgb));
    }

    #[test]
    fn a_surface_is_the_same_memory_for_who_is_given_it() {
        let surface = pooled(|| Surface::new(4, 2)).unwrap();
        let other = Surface::from_right(&surface.right().unwrap()).unwrap();
        let first = |surface: &Surface| {
            // SAFETY: a surface, whose memory is there while it is.
            unsafe { IOSurfaceGetBaseAddress(surface.0) }.cast::<u32>()
        };
        // SAFETY: its first pixel.
        unsafe { first(&surface).write_volatile(7) };
        drop(surface);
        // SAFETY: as above.
        assert_eq!(unsafe { first(&other).read_volatile() }, 7);
    }

    #[test]
    fn android_draws_as_often_as_the_screen_shows() {
        for (screen, android) in [(60, 60), (120, 120), (30, 30), (1, 1), (240, 120)] {
            assert_eq!(rate(screen), android);
        }
        assert_eq!(rate(i64::MAX), 120);
        for unknown in [0, -1] {
            assert_eq!(rate(unknown), 60);
        }
    }
}
