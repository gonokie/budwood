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

use std::ffi::{CStr, c_char, c_void};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use lx::clock;

use crate::gestures::{Act, Gestures, Phase};
use crate::input::Inputs;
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
    fn IOSurfaceCreate(properties: Id) -> Id;
    fn IOSurfaceLock(surface: Id, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceUnlock(surface: Id, options: u32, seed: *mut u32) -> i32;
    fn IOSurfaceGetBaseAddress(surface: Id) -> *mut c_void;
    fn IOSurfaceGetBytesPerRow(surface: Id) -> usize;
    fn IOSurfaceIsInUse(surface: Id) -> bool;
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

mod controls;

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
    stale: Rows,
}

impl Buffer {
    /// One for a display of `width` by `height`, with nothing drawn yet.
    fn new((width, height): (usize, usize)) -> Option<Self> {
        Some(Self {
            surface: Surface::new(width, height)?,
            stale: Rows::all(height),
        })
    }
}

impl Surface {
    fn new(width: usize, height: usize) -> Option<Self> {
        let number =
            |value: i64| send!(class(c"NSNumber"), c"numberWithLongLong:", value => i64; Id);
        let side = |side: usize| i64::try_from(side).ok().map(number);
        let values = [side(width)?, side(height)?, number(4), number(RGBA)];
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

    /// Whether the window server still reads it.
    fn is_in_use(&self) -> bool {
        // SAFETY: a surface.
        unsafe { IOSurfaceIsInUse(self.0) }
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

/// The window's layer, and the frames it shows in turn.
#[derive(Debug)]
struct Shown {
    window: Id,
    layer: Id,
    /// How far the display is turned in them.
    turn: Turn,
    frames: Vec<Buffer>,
    next: usize,
    /// The frame shown last.
    last: Frame,
    /// Whether the display is on.
    lit: bool,
}

// SAFETY: a `CALayer` may be changed from any thread within a transaction,
// and an `IOSurface` used from any.
unsafe impl Send for Shown {}

/// How far the display is turned in the window's shape as it is now, which
/// where the mouse is counts from. There is one window.
static TURNED: AtomicI32 = AtomicI32::new(0);

/// What asks Android to turn the display.
type Ask = Box<dyn Fn(Turn) + Send + Sync>;
static ASK: OnceLock<Ask> = OnceLock::new();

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

impl Window {
    /// What it shows, pixel by pixel, and its size. `None` before Android has
    /// drawn, and while the display is off. Not for the main thread, which the one that shows frames may
    /// wait for while it holds them.
    fn picture(&self) -> Option<(Vec<u32>, (usize, usize))> {
        /// `kIOSurfaceLockReadOnly`.
        const TO_READ: u32 = 1;
        let shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        if !shown.lit || shown.last == Frame::default() {
            return None;
        }
        let (width, height) = shown.turn.size(self.size);
        let count = shown.frames.len();
        let surface = shown.frames[(shown.next + count - 1) % count].surface.0;
        // SAFETY: a surface; nothing draws in it while `shown` is locked.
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

    /// Fades in what it shows, as when a picture is taken of it.
    fn blink(&self) {
        let shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        pooled(|| {
            let path = string(c"opacity");
            let fade = send!(class(c"CABasicAnimation"), c"animationWithKeyPath:", path => Id; Id);
            let from = send!(class(c"NSNumber"), c"numberWithDouble:", 0.2 => f64; Id);
            send!(fade, c"setFromValue:", from => Id; ());
            send!(shown.layer, c"addAnimation:forKey:", fade => Id, path => Id; ());
            // No event loop runs on this thread to do it.
            send!(class(c"CATransaction"), c"flush"; ());
        });
    }
}

impl Screen for Window {
    fn hertz(&self) -> u16 {
        self.hertz
    }

    fn light(&self, on: bool) {
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        shown.lit = on;
        pooled(|| {
            // What is behind it is black.
            send!(shown.layer, c"setHidden:", !on => bool; ());
            // No event loop runs on this thread to do it.
            send!(class(c"CATransaction"), c"flush"; ());
        });
    }

    fn when_turned(&self, ask: Ask) {
        // There is one compositor, which says so once.
        let _ = ASK.set(ask);
    }

    fn show(&self, frame: Frame, turn: Turn) {
        // Every update leaves the frames consistent.
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        let size = turn.size(self.size);
        // Until the window has its shape, should it fail once.
        let turns = turn != turned();
        if size != shown.turn.size(self.size) {
            let frames = (0..FRAMES).map(|_| pooled(|| Buffer::new(size)));
            let Some(frames) = frames.collect() else {
                return;
            };
            shown.frames = frames;
            shown.next = 0;
            shown.last = Frame::default();
        }
        shown.turn = turn;
        let changes = frame.changes(&shown.last, size);
        if changes.is_empty() && !turns {
            return;
        }
        for buffer in &mut shown.frames {
            buffer.stale.join(&changes);
        }
        shown.last = frame;
        let shown = &mut *shown;
        pooled(|| {
            let count = shown.frames.len();
            let free = (0..count)
                .map(|i| (shown.next + i) % count)
                .find(|&i| !shown.frames[i].surface.is_in_use());
            // One on the display is left alone while another can be had.
            if free.is_none()
                && count < MOST_FRAMES
                && let Some(new) = Buffer::new(size)
            {
                shown.frames.insert(shown.next, new);
            }
            let count = shown.frames.len();
            let i = free.unwrap_or(shown.next);
            let buffer = &mut shown.frames[i];
            if !buffer.surface.draw(&shown.last, size, &buffer.stale) {
                return;
            }
            buffer.stale = Rows::none(size.1);
            let picture = buffer.surface.0;
            if turns {
                Reshape {
                    window: shown.window,
                    layer: shown.layer,
                    picture,
                    size: self.size,
                    turn,
                }
                .wait();
            } else {
                at_once(|| send!(shown.layer, c"setContents:", picture => Id; ()));
                // No event loop runs on this thread to do it.
                send!(class(c"CATransaction"), c"flush"; ());
            }
            shown.next = (i + 1) % count;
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
    window: Id,
    layer: Id,
    picture: Id,
    size: (usize, usize),
    turn: Turn,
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
    pooled(|| this.apply());
}

impl Reshape {
    fn apply(&self) {
        let screen = send!(self.window, c"screen"; Id);
        let main = || send!(class(c"NSScreen"), c"mainScreen"; Id);
        let screen = if screen.is_null() { main() } else { screen };
        let visible = send!(screen, c"visibleFrame"; Rect);
        let scale = send!(screen, c"backingScaleFactor"; f64);
        let content = fit(self.turn.size(self.size), scale, visible);
        let frame = send!(self.window, c"frameRectForContentRect:", content => Rect; Rect);
        let old = send!(self.window, c"frame"; Rect);
        let frame = around(frame, old, visible);
        at_once(|| {
            send!(self.window, c"setFrame:display:", frame => Rect, true => bool; ());
            send!(self.layer, c"setFrame:", content => Rect; ());
            send!(self.layer, c"setContents:", self.picture => Id; ());
        });
        TURNED.store(self.turn.rotation(), Ordering::Relaxed);
    }
}

/// The size of a window's content for a display of `size` pixels on a screen
/// with `scale` pixels to a point, of which it may take `visible`: as large
/// as its pixels, or as fits the screen whichever way the display is turned.
#[expect(clippy::cast_precision_loss, reason = "sides are small")]
fn fit((width, height): (usize, usize), scale: f64, visible: Rect) -> Rect {
    let (width, height) = (width as f64, height as f64);
    let mut points = 1.0 / scale.max(1.0);
    if visible.height > 0.0 {
        points = points.min(visible.height * TALLEST / width.max(height));
        points = points.min(visible.width / width);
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

fn selector(name: &CStr) -> Id {
    // SAFETY: `name` is a C string.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Opens a window for a display of `width` by `height`, and runs `guest` on
/// another thread with what shows frames in it. The process exits with the
/// status `guest` gives, or with 0 once the window is closed. It returns only
/// if there can be no window, with why.
pub fn run(
    (width, height): (u16, u16),
    guest: impl FnOnce(Arc<dyn Screen>, Arc<Inputs>) -> u8 + Send + 'static,
) -> String {
    let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let opened = pooled(|| open(app, width, height));
    let Some((window, view)) = opened else {
        return "cannot make a window".into();
    };
    let window = Arc::new(window);
    let inputs = Arc::new(Inputs::new(width, height));
    controls::act_on(Arc::clone(&window), Arc::clone(&inputs));
    let heard = Arc::clone(&inputs);
    let spawned = std::thread::Builder::new()
        .name("budwood-guest".into())
        // As much as a process's first thread has.
        .stack_size(8 << 20)
        .spawn(move || {
            priority::user_waits();
            let status = guest(window, inputs);
            std::process::exit(status.into());
        });
    if let Err(e) = spawned {
        return format!("cannot start a thread for the program: {e}");
    }
    send!(app, c"finishLaunching"; ());
    // Ends the process itself, when the window is closed or the app quit.
    // SAFETY: a constant of the framework's, set when it is loaded.
    let mode = unsafe { NSDefaultRunLoopMode };
    let mut gestures = Gestures::default();
    loop {
        pooled(|| {
            let date = class(c"NSDate");
            let until = match gestures.until() {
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
            act(gestures.rest(now()), &gestures, (width, height), &heard);
            if event.is_null() {
                return;
            }
            if !hear(view, (width, height), event, &heard, &mut gestures) {
                send!(app, c"sendEvent:", event => Id; ());
            }
        });
    }
}

/// `NSEventType`s.
mod event {
    pub(super) const MOUSE_DOWN: u64 = 1;
    pub(super) const MOUSE_UP: u64 = 2;
    pub(super) const MOUSE_DRAGGED: u64 = 6;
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
/// flags: Caps Lock, Shift, Control and Option, by the keys' codes.
const COMMAND: u64 = 1 << 20;
const FLAG_KEYS: [(u16, u64); 7] = [
    (57, 1 << 16),
    (56, 1 << 17),
    (60, 1 << 17),
    (59, 1 << 18),
    (62, 1 << 18),
    (58, 1 << 19),
    (61, 1 << 19),
];

/// Tells `inputs` of `event`, which happened to `view`, the content of the
/// window for a display of `size`. Whether AppKit is not to have it too.
fn hear(view: Id, size: (u16, u16), event: Id, inputs: &Inputs, gestures: &mut Gestures) -> bool {
    let kind = send!(event, c"type"; u64);
    let flags = send!(event, c"modifierFlags"; u64);
    match kind {
        event::MOUSE_DOWN | event::MOUSE_DRAGGED => {
            let at = send!(event, c"locationInWindow"; Point);
            let bounds = send!(view, c"bounds"; Rect);
            let inside = is_inside(view, event, at, bounds);
            if kind == event::MOUSE_DOWN {
                // The mouse has the finger now.
                act(gestures.end(now()), gestures, size, inputs);
            }
            // One that starts inside is followed outside, along the edge.
            if kind == event::MOUSE_DOWN && inside || kind == event::MOUSE_DRAGGED {
                let (x, y) = on_panel(at, bounds, size, turned());
                if kind == event::MOUSE_DOWN || inputs.is_touched() {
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
        event::KEY_DOWN | event::KEY_UP => {
            let code = send!(event, c"keyCode"; u16);
            inputs.key(code, kind == event::KEY_DOWN);
            // AppKit would beep, as nothing in the window takes keys.
            true
        }
        event::FLAGS_CHANGED => {
            let code = send!(event, c"keyCode"; u16);
            if let Some(&(_, flag)) = FLAG_KEYS.iter().find(|&&(key, _)| key == code) {
                // The flag stays while the other key of a pair is down.
                inputs.key(code, flags & flag != 0 && !inputs.is_down(code));
            }
            false
        }
        event::SCROLL_WHEEL | event::MAGNIFY | event::SMART_MAGNIFY => {
            gesture(view, size, event, inputs, gestures);
            false
        }
        event::APP_KIT if send!(event, c"subtype"; i16) == DEACTIVATED => {
            gestures.end(now());
            inputs.release();
            false
        }
        _ => false,
    }
}

/// How many points a line is, which a mouse's wheel counts in.
const LINE: f64 = 16.0;

fn now() -> Duration {
    clock::now(clock::CLOCK_MONOTONIC)
}

/// Takes `event`, a gesture on the trackpad or a turn of a mouse's wheel, for
/// `view`, which shows a display of `size`.
fn gesture(view: Id, size: (u16, u16), event: Id, inputs: &Inputs, gestures: &mut Gestures) {
    let at = send!(event, c"locationInWindow"; Point);
    let bounds = send!(view, c"bounds"; Rect);
    let inside = is_inside(view, event, at, bounds);
    let goes_on = gestures.start().is_some() || gestures.touches();
    // The mouse's finger stays the mouse's.
    if !goes_on && (!inside || inputs.is_touched()) {
        return;
    }
    let shown = turned().size(size);
    let (x, y) = on_display(at, bounds, shown);
    let at = (f64::from(x), f64::from(y));
    let kind = send!(event, c"type"; u64);
    if kind == event::SMART_MAGNIFY {
        // It has no phase, which AppKit would throw an exception for.
        act(gestures.double_tap(at, now()), gestures, size, inputs);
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
    act(done, gestures, size, inputs);
}

/// Has the touchscreen, as large as a panel of `size`, do what `gestures`
/// did.
fn act(done: Option<Act>, gestures: &Gestures, size: (u16, u16), inputs: &Inputs) {
    #[expect(clippy::cast_possible_truncation, reason = "near the display")]
    let on_panel =
        |at: (f64, f64)| turned().pixel((at.0.round() as i32, at.1.round() as i32), size);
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

/// Whether `event`, at `at` in its window, is in `view`, which has `bounds`.
fn is_inside(view: Id, event: Id, at: Point, bounds: Rect) -> bool {
    at.x >= 0.0
        && at.y >= 0.0
        && at.x < bounds.width
        && at.y < bounds.height
        && send!(event, c"window"; Id) == send!(view, c"window"; Id)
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

/// Makes the app and its window, and gives the window's content too.
fn open(app: Id, width: u16, height: u16) -> Option<(Window, Id)> {
    send!(app, c"setActivationPolicy:", REGULAR => i64; bool);
    let size = (usize::from(width), usize::from(height));
    let frames: Option<Vec<_>> = (0..FRAMES).map(|_| Buffer::new(size)).collect();
    let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
    let scale = send!(screen, c"backingScaleFactor"; f64);
    let visible = send!(screen, c"visibleFrame"; Rect);
    let content = fit(size, scale, visible);
    let window = send!(class(c"NSWindow"), c"alloc"; Id);
    let window = send!(
        window,
        c"initWithContentRect:styleMask:backing:defer:",
        content => Rect,
        STYLE => u64,
        BUFFERED => u64,
        false => bool;
        Id
    );
    if window.is_null() {
        return None;
    }
    send!(window, c"setTitle:", string(TITLE) => Id; ());
    let view = send!(window, c"contentView"; Id);
    send!(view, c"setWantsLayer:", true => bool; ());
    // A layer of our own: AppKit draws in the view's.
    let layer = send!(class(c"CALayer"), c"alloc"; Id);
    let layer = send!(layer, c"init"; Id);
    send!(layer, c"setFrame:", content => Rect; ());
    // SAFETY: a constant of the framework's, set when it is loaded.
    let gravity = unsafe { kCAGravityResizeAspect };
    send!(layer, c"setContentsGravity:", gravity => Id; ());
    send!(layer, c"setOpaque:", true => bool; ());
    let backing = send!(view, c"layer"; Id);
    let black = send!(class(c"NSColor"), c"blackColor"; Id);
    let black = send!(black, c"CGColor"; Id);
    send!(backing, c"setBackgroundColor:", black => Id; ());
    send!(backing, c"addSublayer:", layer => Id; ());
    // Closing the window ends the app, as `terminate:` does.
    let close = send!(window, c"standardWindowButton:", 0 => u64; Id);
    send!(close, c"setTarget:", app => Id; ());
    send!(close, c"setAction:", selector(c"terminate:") => Id; ());
    controls::add(app, window);
    send!(window, c"center"; ());
    send!(window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
    // Where the user is, even if another app fills the screen.
    send!(app, c"activateIgnoringOtherApps:", true => bool; ());
    let window = Window {
        size,
        hertz: rate(send!(screen, c"maximumFramesPerSecond"; i64)),
        shown: Mutex::new(Shown {
            window,
            layer,
            turn: Turn::default(),
            frames: frames?,
            next: 0,
            last: Frame::default(),
            lit: true,
        }),
    };
    Some((window, view))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(sides(fit(upright, 2.0, screen)), (383.0, 850.0));
        assert_eq!(sides(fit(turned, 2.0, screen)), (850.0, 383.0));
        // A large screen shows every pixel, a narrow one what fits.
        let large = area(0.0, 0.0, 5000.0, 4000.0);
        assert_eq!(sides(fit(turned, 2.0, large)), (1200.0, 540.0));
        let narrow = area(0.0, 0.0, 600.0, 1000.0);
        assert_eq!(sides(fit(turned, 2.0, narrow)), (600.0, 270.0));
        assert_eq!(sides(fit(upright, 0.0, Rect::default())), (1080.0, 2400.0));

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
