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
use std::sync::{Arc, Mutex, PoisonError};

use crate::input::Inputs;
use crate::priority;
use crate::scene::{Frame, Rows, Screen};

/// An Objective-C object, class or selector, or a Core Foundation object.
type Id = *mut c_void;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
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
    layer: Id,
    frames: Vec<Buffer>,
    next: usize,
    /// The frame shown last.
    last: Frame,
}

// SAFETY: a `CALayer` may be changed from any thread within a transaction,
// and an `IOSurface` used from any.
unsafe impl Send for Shown {}

/// The window, as the compositor shows frames on it.
#[derive(Debug)]
struct Window {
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

impl Screen for Window {
    fn hertz(&self) -> u16 {
        self.hertz
    }

    fn show(&self, frame: Frame) {
        // Every update leaves the frames consistent.
        let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        let changes = frame.changes(&shown.last, self.size);
        if changes.is_empty() {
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
                && let Some(new) = Buffer::new(self.size)
            {
                shown.frames.insert(shown.next, new);
            }
            let count = shown.frames.len();
            let i = free.unwrap_or(shown.next);
            let buffer = &mut shown.frames[i];
            if !buffer.surface.draw(&shown.last, self.size, &buffer.stale) {
                return;
            }
            buffer.stale = Rows::none(self.size.1);
            let transaction = class(c"CATransaction");
            send!(transaction, c"begin"; ());
            // At once, not faded in.
            send!(transaction, c"setDisableActions:", true => bool; ());
            send!(shown.layer, c"setContents:", buffer.surface.0 => Id; ());
            send!(transaction, c"commit"; ());
            // No event loop runs on this thread to do it.
            send!(transaction, c"flush"; ());
            shown.next = (i + 1) % count;
        });
    }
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
    let window: Arc<dyn Screen> = Arc::new(window);
    let inputs = Arc::new(Inputs::new(width, height));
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
    loop {
        pooled(|| {
            let forever = send!(class(c"NSDate"), c"distantFuture"; Id);
            let event = send!(
                app,
                c"nextEventMatchingMask:untilDate:inMode:dequeue:",
                u64::MAX => u64,
                forever => Id,
                mode => Id,
                true => bool;
                Id
            );
            if !hear(app, view, (width, height), event, &heard) {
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
/// The Q key's code: with Command it quits, as in every app.
const Q: u16 = 12;

/// Tells `inputs` of `event`, which happened to `view`, the content of the
/// window for a display of `size`. Whether AppKit is not to have it too.
fn hear(app: Id, view: Id, size: (u16, u16), event: Id, inputs: &Inputs) -> bool {
    let kind = send!(event, c"type"; u64);
    let flags = send!(event, c"modifierFlags"; u64);
    match kind {
        event::MOUSE_DOWN | event::MOUSE_DRAGGED => {
            let at = send!(event, c"locationInWindow"; Point);
            let bounds = send!(view, c"bounds"; Rect);
            let inside = at.x >= 0.0
                && at.y >= 0.0
                && at.x < bounds.width
                && at.y < bounds.height
                && send!(event, c"window"; Id) == send!(view, c"window"; Id);
            // One that starts inside is followed outside, along the edge.
            if kind == event::MOUSE_DOWN && inside || kind == event::MOUSE_DRAGGED {
                let (x, y) = on_display(at, bounds, size);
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
        event::KEY_DOWN if flags & COMMAND != 0 => {
            if send!(event, c"keyCode"; u16) == Q {
                send!(app, c"terminate:", null_mut() => Id; ());
            }
            false
        }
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
        event::APP_KIT if send!(event, c"subtype"; i16) == DEACTIVATED => {
            inputs.release();
            false
        }
        _ => false,
    }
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
    // As large as its pixels, or as fits the screen.
    let (width, height) = (f64::from(width), f64::from(height));
    let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
    let scale = send!(screen, c"backingScaleFactor"; f64).max(1.0);
    let visible = send!(screen, c"visibleFrame"; Rect);
    let mut points = height / scale;
    if visible.height > 0.0 {
        points = points.min(visible.height * TALLEST);
    }
    let content = Rect {
        x: 0.0,
        y: 0.0,
        width: (points * width / height).round(),
        height: points.round(),
    };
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
    let title = send!(
        class(c"NSString"),
        c"stringWithUTF8String:",
        TITLE.as_ptr() => *const c_char;
        Id
    );
    send!(window, c"setTitle:", title => Id; ());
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
    send!(backing, c"addSublayer:", layer => Id; ());
    // Closing the window ends the app, as `terminate:` does.
    let close = send!(window, c"standardWindowButton:", 0 => u64; Id);
    send!(close, c"setTarget:", app => Id; ());
    // SAFETY: a C string.
    let terminate = unsafe { sel_registerName(c"terminate:".as_ptr()) };
    send!(close, c"setAction:", terminate => Id; ());
    send!(window, c"center"; ());
    send!(window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
    // Where the user is, even if another app fills the screen.
    send!(app, c"activateIgnoringOtherApps:", true => bool; ());
    let window = Window {
        size,
        hertz: rate(send!(screen, c"maximumFramesPerSecond"; i64)),
        shown: Mutex::new(Shown {
            layer,
            frames: frames?,
            next: 0,
            last: Frame::default(),
        }),
    };
    Some((window, view))
}

#[cfg(test)]
mod tests {
    use super::*;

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
