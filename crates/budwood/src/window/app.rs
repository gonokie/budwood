//! The windows that apps have to themselves.
//!
//! Each shows a display Android has for one app ([`crate::apps`]), as large as
//! the window: the app is laid out again as that is resized. Closing it ends
//! the app, and once the app is over the window closes.
//!
//! An app may be all there is to see (`--app`): its window is there from the
//! start, the phone's is never shown, and budwood ends with the last window.
//! Another budwood runs Android then (`far.rs`).

use std::ffi::{CString, c_char, c_void};
use std::ptr::{null_mut, without_provenance_mut};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::controls::beep;
use super::{
    Ask, Face, Frames, Id, Point, Rect, STYLE, Surface, after, class, hear, image,
    kCAGravityTopLeft, listener, new_window, now, objc_msgSend, observe, pooled, rate,
    sel_registerName, soon, string,
};
use crate::apps::{Launcher, Manage, Task};
use crate::bundle::{self, Setup};
use crate::compositor::Display;
use crate::gestures::Gestures;
use crate::input::{self, FIRST, Input, MOST};
use crate::labels::{self, Label};
use crate::scene::{Frame, Screen};
use crate::turn::Turn;

#[link(name = "objc")]
unsafe extern "C" {
    pub(super) fn objc_allocateClassPair(parent: Id, name: *const c_char, extra: usize) -> Id;
    pub(super) fn objc_registerClassPair(class: Id);
    pub(super) fn class_addMethod(
        class: Id,
        selector: Id,
        method: *const c_void,
        types: *const c_char,
    ) -> bool;
}

/// The first display's ID.
const PHONE: i64 = FIRST - 1;
/// `NSWindowStyleMaskResizable`.
const RESIZABLE: u64 = 8;
/// The smaller side of a tablet's display, in points: Android's are as large
/// as the Mac's here ([`POINTS`]). For an app on
/// one as large, Android may not turn the display
/// (`WindowManager.LARGE_SCREEN_SMALLEST_SCREEN_WIDTH_DP`).
const LARGE: f64 = 600.0;
/// `NSWindowStyleMaskFullScreen`.
const FILLS: u64 = 1 << 14;
/// A new window's size, and the smallest one may have, in points: about a
/// phone's, which every app has a layout for.
const SIZE: (f64, f64) = (420.0, 760.0);
const SMALLEST: (f64, f64) = (240.0, 240.0);
/// Pixels to an inch where a point has one: Android's `DENSITY_MEDIUM`.
const POINTS: f64 = 160.0;
/// How long until Android hears of another size: it lays the app out anew for
/// each.
const PACE: f64 = 0.1;
/// How long until Android has surely turned a display for that.
const TURNS: f64 = 1.0;
/// How long an app may take to show something, and to go from one of its
/// screens to the next.
const STARTS: f64 = 5.0;
const PAUSES: f64 = 2.0;

/// How long the phone has the keyboard before a new window does: Android's
/// input service has to have heard of the one before the other.
const AGAIN: f64 = 0.2;

/// How often to ask Android again, or the launcher for a name, and how many
/// times: an app cannot start before the home screen has.
const RETRY: f64 = 0.5;
const TRIES: u32 = 60;

/// An app's window.
#[derive(Debug)]
struct App {
    /// The app's package, and how it is shown.
    package: String,
    label: Mutex<Label>,
    window: Id,
    /// What turns until the app shows something.
    spinner: Id,
    view: Id,
    layer: Id,
    /// The Back button, which is there while something covers the app.
    back: Id,
    /// Pixels to a point.
    scale: f64,
    hertz: u16,
    id: OnceLock<i64>,
    frames: Mutex<Frames>,
    /// How far Android turned the display.
    turn: AtomicI32,
    /// How far it was turned for the shape that the window has. Used on the
    /// main thread only.
    shaped: AtomicI32,
    /// Whether the display is on its side when the app is as usual: as it was
    /// soon after the start, or after the user gave the window another shape.
    /// None until then.
    usual: Mutex<Option<bool>>,
    /// The sides it had before it was last made wide or tall, and has since.
    sides: Mutex<Option<[(f64, f64); 2]>>,
    /// Whether the user has just rotated it, which the app may not take.
    rotated: AtomicBool,
    /// Whether its display stays as it is, whatever the app wants: the window
    /// fills the screen, or is as large as a tablet.
    stays: AtomicBool,
    /// Whether Android is to hear of a new size soon.
    resizing: AtomicBool,
    /// Whether it shows anything, and how often that changed.
    filled: AtomicBool,
    changes: AtomicU32,
    /// The gestures on the trackpad there.
    gestures: Mutex<Gestures>,
}

// SAFETY: the view and the window are used on the main thread only; a
// `CALayer` may be changed from any within a transaction.
unsafe impl Send for App {}
// SAFETY: as above.
unsafe impl Sync for App {}

/// The windows there are.
static OPEN: Mutex<Vec<Arc<App>>> = Mutex::new(Vec::new());
/// What puts apps on their displays, once Android runs.
static APPS: OnceLock<Box<dyn Manage>> = OnceLock::new();
/// The app that is all there is to see, if one is.
static ALONE: OnceLock<String> = OnceLock::new();
/// What budwood was started with, as Android's root, where apps' names are.
static SETUP: OnceLock<Setup> = OnceLock::new();
/// What hears of the windows, an Objective-C object by its address.
static OBSERVER: AtomicUsize = AtomicUsize::new(0);

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has the windows be `apps`'s.
pub fn serve(apps: impl Manage + 'static) {
    // There is one compositor, which says so once.
    let _ = APPS.set(Box::new(apps));
}

/// Shows only the app `package`, if there is one, of those `setup` has.
pub(super) fn show_only(package: Option<String>, setup: Setup) {
    // `window::run` is called once.
    let _ = SETUP.set(setup);
    if let Some(package) = package {
        let _ = ALONE.set(package);
    }
}

/// Whether an app is all there is to see, and no phone.
pub(super) fn is_alone() -> bool {
    ALONE.get().is_some()
}

/// Opens the window of the app that is alone, if one is. Whether that worked.
pub(super) fn open_alone() -> bool {
    let Some(package) = ALONE.get() else {
        return true;
    };
    App::make(package).is_some_and(|app| {
        send!(app.window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
        true
    })
}

/// Android has started: so may the app that is alone.
pub fn android_is_up() {
    soon(begin, null_mut());
}

unsafe extern "C" fn begin(_: *mut c_void) {
    if is_alone()
        && let Some(app) = open_ones().first()
    {
        app.ask(0);
    }
}

/// What an app's window waits for: Android's answer, for the window at an
/// address, after so many before.
struct Answer<T> {
    window: usize,
    tries: u32,
    what: T,
}

impl<T> Answer<T> {
    /// Has the main thread do `work` with it soon, or after `seconds`.
    fn send(self, seconds: Option<f64>, work: super::Work) {
        let answer = Box::into_raw(Box::new(self)).cast();
        match seconds {
            Some(seconds) => after(seconds, work, answer),
            None => soon(work, answer),
        }
    }

    /// Takes one that was sent, and the app, unless its window was closed.
    ///
    /// # Safety
    ///
    /// `answer` is from [`Answer::send`] of the same type, and taken once.
    unsafe fn take(answer: *mut c_void) -> Option<(Arc<App>, Self)> {
        // SAFETY: as the caller says.
        let answer = *unsafe { Box::from_raw(answer.cast::<Self>()) };
        let mut open = open_ones().into_iter();
        let app = open.find(|app| app.window.addr() == answer.window)?;
        Some((app, answer))
    }
}

unsafe extern "C" fn ask_again(answer: *mut c_void) {
    // SAFETY: from `App::ask_later`, which sends this.
    if let Some((app, answer)) = unsafe { Answer::<()>::take(answer) } {
        app.ask(answer.tries);
    }
}

/// Android has said what opens an app.
unsafe extern "C" fn found(answer: *mut c_void) {
    type Found = Option<Option<Launcher>>;
    // SAFETY: from `App::ask`, which sends this.
    let Some((app, answer)) = (unsafe { Answer::<Found>::take(answer) }) else {
        return;
    };
    let waits = is_alone() && app.id.get().is_none();
    let launcher = match answer.what {
        Some(Some(launcher)) => launcher,
        Some(None) if waits => cannot_open(&app.package, "Android has no such app that opens"),
        Some(None) => return,
        None => return app.ask_later(answer.tries, waits),
    };
    let label = SETUP
        .get()
        .and_then(|setup| labels::find(&setup.root, &app.package, Some(&launcher)));
    match label {
        Some(label) => pooled(|| app.describe(&label)),
        // The launcher has not come to it.
        None => app.ask_later(answer.tries, false),
    }
    if waits && let Some(apps) = APPS.get() {
        pooled(|| app.plug(apps.as_ref(), None));
        app.start(&launcher, 0);
    }
}

unsafe extern "C" fn start_again(answer: *mut c_void) {
    // SAFETY: from `started`, which sends this.
    if let Some((app, answer)) = unsafe { Answer::<Launcher>::take(answer) } {
        app.start(&answer.what, answer.tries);
    }
}

/// Android has said whether an app started: if not, what to start again.
unsafe extern "C" fn started(answer: *mut c_void) {
    // SAFETY: from `App::start`, which sends this.
    let Some((app, answer)) = (unsafe { Answer::<Option<Launcher>>::take(answer) }) else {
        return;
    };
    let Answer {
        window,
        tries,
        what,
    } = answer;
    match what {
        None => app.watch(STARTS),
        Some(_) if tries >= TRIES => cannot_open(&app.package, "Android does not start it"),
        Some(what) => {
            let tries = tries + 1;
            let again = Answer {
                window,
                tries,
                what,
            };
            again.send(Some(RETRY), start_again);
        }
    }
}

/// The refresh rate of the Mac's screen that the app alone is on.
pub(super) fn hertz() -> u16 {
    open_ones()
        .first()
        .map_or_else(|| super::HERTZ.load(Ordering::Relaxed), |app| app.hertz)
}

/// Shows `picture`, if it is another one, in the window of the app that is
/// alone: turned by `turn`, and of anything if it is `filled`.
pub(super) fn present(picture: Option<&Surface>, turn: Turn, filled: bool) {
    if let Some(app) = open_ones().first() {
        if let Some(picture) = picture {
            picture.show(app.layer);
        }
        app.showed(turn, filled);
    }
}

/// Something covers the app that is all there is to see, or no longer.
pub(super) fn cover(is: bool) {
    unsafe extern "C" fn show(is: *mut c_void) {
        if let Some(app) = open_ones().first() {
            pooled(|| send!(app.back, c"setHidden:", is.is_null() => bool; ()));
        }
    }
    soon(show, without_provenance_mut(usize::from(is)));
}

/// Ends budwood, as the app that is all there is to see cannot be shown.
fn cannot_open(package: &str, why: &str) -> ! {
    fail(&format!("cannot open {package}: {why}"))
}

/// Ends budwood, saying `why`.
pub(super) fn fail(why: &str) -> ! {
    eprintln!("budwood: {why}");
    if bundle::is_own() {
        super::alert(why);
    }
    std::process::exit(super::FAILED);
}

/// What display `id` is touched with.
fn inputs(id: i64) -> Option<&'static dyn Input> {
    if is_alone() {
        return Some(&**super::far::far());
    }
    input::beside(id).map(|inputs| inputs as &dyn Input)
}

fn open_ones() -> Vec<Arc<App>> {
    lock(&OPEN).clone()
}

/// The app with `window`.
fn of(window: Id) -> Option<Arc<App>> {
    open_ones().into_iter().find(|app| app.window == window)
}

/// Prepares for windows beside `phone`.
pub(super) fn prepare(phone: Id) {
    let observer = listener(
        c"BudwoodApps",
        &[
            (c"resized:", resized),
            (c"rests:", rests),
            (c"formed:", formed),
            (c"fills:", fills),
            (c"unfills:", unfills),
            (c"used:", used),
            (c"closes:", closes),
        ],
    );
    OBSERVER.store(observer.expose_provenance(), Ordering::Relaxed);
    observe(
        observer,
        phone,
        c"used:",
        c"NSWindowDidBecomeKeyNotification",
    );
}

fn observer() -> Id {
    std::ptr::with_exposed_provenance_mut(OBSERVER.load(Ordering::Relaxed))
}

/// The app whose window `notification` is of.
fn said_by(notification: Id) -> Option<Arc<App>> {
    of(send!(notification, c"object"; Id))
}

unsafe extern "C" fn resized(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification)
        && let Some(&id) = app.id.get()
        && !app.resizing.swap(true, Ordering::Relaxed)
    {
        after(PACE, resize, without_provenance_mut(number(id)));
    }
}

/// A window has moved.
unsafe extern "C" fn rests(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.remember();
    }
}

/// The user let go of a window's edge.
unsafe extern "C" fn formed(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.reshape();
        app.has_new_shape();
    }
}

unsafe extern "C" fn usual(id: *mut c_void) {
    if let Some(app) = on(id) {
        app.rotated.store(false, Ordering::Relaxed);
        let turn = Turn::from_rotation(app.shaped.load(Ordering::Relaxed)).unwrap_or_default();
        *lock(&app.usual) = Some(turn.is_sideways());
        pooled(|| app.remember());
    }
}

/// A window is about to fill the screen, whose shape it has to take.
unsafe extern "C" fn fills(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.stay(true);
    }
}

unsafe extern "C" fn unfills(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.stay(app.is_large());
    }
}

/// Whether a display with these sides, in points, is as large as a tablet's.
fn is_large((width, height): (f64, f64)) -> bool {
    width.min(height) >= LARGE
}

/// Android turned a display.
unsafe extern "C" fn reshape(id: *mut c_void) {
    if let Some(app) = on(id) {
        pooled(|| app.reshape());
    }
}

unsafe extern "C" fn used(_: Id, _: Id, notification: Id) {
    let app = said_by(notification);
    let id = app.map_or(Some(PHONE), |app| app.id.get().copied());
    if let Some((apps, id)) = APPS.get().zip(id) {
        apps.focus(id);
    }
}

unsafe extern "C" fn closes(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.end();
    }
}

/// What macOS keeps the place of `package`'s window as.
fn place_name(package: &str) -> CString {
    CString::new(format!("app {package}")).unwrap_or_default()
}

/// The sides that a window of these has once it is turned, in `room`.
fn across((width, height): (f64, f64), room: (f64, f64)) -> (f64, f64) {
    let scale = (room.0 / height).min(room.1 / width).min(1.0);
    ((height * scale).round(), (width * scale).round())
}

fn number(id: i64) -> usize {
    usize::try_from(id).expect("few displays")
}

/// The app on the display with the ID that is `context`.
fn on(context: *mut c_void) -> Option<Arc<App>> {
    let id = i64::try_from(context.addr()).ok()?;
    open_ones()
        .into_iter()
        .find(|app| app.id.get() == Some(&id))
}

unsafe extern "C" fn resize(id: *mut c_void) {
    if let Some(app) = on(id) {
        app.resizing.store(false, Ordering::Relaxed);
        pooled(|| app.fit());
    }
}

unsafe extern "C" fn appear(id: *mut c_void) {
    if let Some(app) = on(id) {
        pooled(|| {
            send!(app.spinner, c"removeFromSuperview"; ());
            // It may open as large as it was.
            app.stay(app.is_full() || app.is_large());
            app.has_new_shape();
            // It is there already if it is alone, and may be behind others.
            if !is_alone() {
                send!(app.window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
            }
        });
        // Another Mac app, which may show an app of the same Android, keeps
        // the keyboard. This one gets it once it is used.
        let is_used = pooled(|| {
            let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(mac, c"isActive"; bool)
        });
        if is_alone() && !is_used {
            return;
        }
        // The app may have heard that it lost the keyboard on the display it
        // left after it got it on this one. So it gets it again.
        if let Some(apps) = APPS.get() {
            apps.focus(PHONE);
            after(AGAIN, refocus, id);
        }
    }
}

unsafe extern "C" fn refocus(id: *mut c_void) {
    let Some((app, apps)) = on(id).zip(APPS.get()) else {
        return;
    };
    let used = pooled(|| {
        let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
        send!(mac, c"keyWindow"; Id)
    });
    // Unless another is used by now, which has the keyboard.
    if (used.is_null() || used == app.window)
        && let Some(&id) = app.id.get()
    {
        apps.focus(id);
    }
}

/// An empty window: its address, and how often what it shows had changed.
#[derive(Clone, Copy)]
struct Empty {
    window: usize,
    changes: u32,
}

impl Empty {
    /// The app, if it has shown nothing since.
    fn still(self) -> Option<Arc<App>> {
        let app = open_ones()
            .into_iter()
            .find(|app| app.window.addr() == self.window)?;
        let same = app.changes.load(Ordering::Relaxed) == self.changes;
        (same && !app.filled.load(Ordering::Relaxed)).then_some(app)
    }
}

/// Asks Android whether the app of an [`Empty`] is over.
unsafe extern "C" fn over(empty: *mut c_void) {
    // SAFETY: from `App::watch`, which made it for this.
    let empty = *unsafe { Box::from_raw(empty.cast::<Empty>()) };
    let app = empty.still();
    let id = app.and_then(|app| app.id.get().copied());
    if let Some((apps, id)) = APPS.get().zip(id) {
        let on_use = move |used| {
            // On the main thread, with Binder free.
            let known = Box::into_raw(Box::new((empty, used)));
            soon(leave, known.cast());
        };
        apps.is_used(id, Box::new(on_use));
    }
}

/// Closes the window of an [`Empty`] if Android knows of no app there.
unsafe extern "C" fn leave(known: *mut c_void) {
    // SAFETY: from `over`, which made it for this.
    let (empty, used) = *unsafe { Box::from_raw(known.cast::<(Empty, Option<bool>)>()) };
    let Some(app) = empty.still() else {
        return;
    };
    if used != Some(false) {
        // It may end without being seen again.
        app.watch(PAUSES);
        return;
    }
    if empty.changes == 0 {
        // Nothing came, as of the home screen, which cannot be moved.
        beep();
    }
    pooled(|| send!(app.window, c"close"; ()));
}

/// Opens a window for the app in front, if one is.
pub(super) fn open_front() {
    let Some(apps) = APPS.get() else {
        return beep();
    };
    apps.front(Box::new(|task| {
        // On the main thread, where AppKit is, and with Binder free.
        let task = Box::into_raw(Box::new(task));
        soon(open, task.cast());
    }));
}

unsafe extern "C" fn open(task: *mut c_void) {
    // SAFETY: from `open_front`, which made it for this.
    let task = *unsafe { Box::from_raw(task.cast::<Option<Task>>()) };
    let opened = pooled(|| {
        let (apps, task) = (APPS.get()?, task?);
        let app = App::make(&task.package)?;
        app.plug(apps.as_ref(), Some(&task));
        app.watch(STARTS);
        app.ask(0);
        Some(())
    });
    if opened.is_none() {
        beep();
    }
}

/// Makes a Mac app of the app whose window is used, and shows it in Finder.
pub(super) fn make_mac_app() {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    match of(send!(mac, c"keyWindow"; Id)) {
        Some(app) => app.make_mac_app(),
        None => beep(),
    }
}

/// Makes the window that is used wide if it is tall, and tall if it is wide.
/// Whether it is an app's.
pub(super) fn rotate() -> bool {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let used = of(send!(mac, c"keyWindow"; Id));
    // None is while another Mac app is in front.
    let app = used.or_else(|| open_ones().first().filter(|_| is_alone()).cloned());
    if let Some(app) = &app {
        app.rotate();
    }
    app.is_some() || is_alone()
}

/// Tells the app whose window `event` is in of it. Whether it is in any, and
/// if so whether AppKit is not to have it too.
pub(super) fn heard(event: Id) -> Option<bool> {
    let app = of(send!(event, c"window"; Id))?;
    let Some(inputs) = app.id.get().and_then(|&id| inputs(id)) else {
        // Android has not come to it.
        return Some(false);
    };
    let mut gestures = lock(&app.gestures);
    Some(hear(app.face(), event, inputs, &mut gestures))
}

/// Has the gestures that are over by now end, and gives when the next may be.
pub(super) fn rest() -> Option<std::time::Duration> {
    let mut next = None;
    for app in open_ones() {
        let mut gestures = lock(&app.gestures);
        if let Some(inputs) = app.id.get().and_then(|&id| inputs(id)) {
            super::act(gestures.rest(now()), &gestures, app.face(), inputs);
        }
        next = match (next, gestures.until()) {
            (Some(a), Some(b)) => Some(std::cmp::min(a, b)),
            (a, b) => a.or(b),
        };
    }
    next
}

/// Lets go of everything, as when another Mac app is used.
pub(super) fn release() {
    for app in open_ones() {
        lock(&app.gestures).end(now());
        if let Some(inputs) = app.id.get().and_then(|&id| inputs(id)) {
            inputs.release();
        }
    }
}

impl App {
    /// Makes a window for the app `package`. None if there are as many as there
    /// may be.
    fn make(package: &str) -> Option<Arc<Self>> {
        if lock(&OPEN).len() >= MOST {
            return None;
        }
        let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
        let area = Rect {
            x: 0.0,
            y: 0.0,
            width: SIZE.0,
            height: SIZE.1,
        };
        let window = new_window(area, STYLE | RESIZABLE)?;
        // It is let go of with the app.
        send!(window, c"setReleasedWhenClosed:", false => bool; ());
        let smallest = Point {
            x: SMALLEST.0,
            y: SMALLEST.1,
        };
        // An `NSSize` is as an `NSPoint`.
        send!(window, c"setContentMinSize:", smallest => Point; ());
        // As it was left.
        let name = place_name(package);
        if !send!(window, c"setFrameUsingName:", string(&name) => Id; bool) {
            send!(window, c"center"; ());
        }
        let view = send!(window, c"contentView"; Id);
        send!(view, c"setWantsLayer:", true => bool; ());
        let scale = send!(screen, c"backingScaleFactor"; f64);
        let layer = send!(class(c"CALayer"), c"new"; Id);
        // SAFETY: a constant of the framework's, set when it is loaded.
        let gravity = unsafe { kCAGravityTopLeft };
        // Not stretched while it is of another size than the window.
        send!(layer, c"setContentsGravity:", gravity => Id; ());
        send!(layer, c"setContentsScale:", scale => f64; ());
        send!(layer, c"setMasksToBounds:", true => bool; ());
        let bounds = send!(view, c"bounds"; Rect);
        send!(layer, c"setFrame:", bounds => Rect; ());
        // `kCALayerWidthSizable` and `kCALayerHeightSizable`.
        send!(layer, c"setAutoresizingMask:", 2 | 16 => u32; ());
        send!(send!(view, c"layer"; Id), c"addSublayer:", layer => Id; ());
        // As far as is known before Android runs.
        let label = match bundle::name().filter(|_| is_alone()) {
            Some(name) => Some(Label {
                name,
                icon: Vec::new(),
            }),
            None => SETUP
                .get()
                .and_then(|setup| labels::find(&setup.root, package, None)),
        };
        let label = label.unwrap_or_else(|| Label {
            name: package.to_owned(),
            icon: Vec::new(),
        });
        let app = Arc::new(Self {
            back: super::controls::add_to_app(window),
            package: package.to_owned(),
            label: Mutex::new(label.clone()),
            window,
            spinner: add_spinner(view),
            view,
            layer,
            scale,
            hertz: rate(send!(screen, c"maximumFramesPerSecond"; i64)),
            id: OnceLock::new(),
            frames: Mutex::default(),
            turn: AtomicI32::new(0),
            shaped: AtomicI32::new(0),
            usual: Mutex::default(),
            sides: Mutex::default(),
            rotated: AtomicBool::new(false),
            stays: AtomicBool::new(false),
            resizing: AtomicBool::new(false),
            filled: AtomicBool::new(false),
            changes: AtomicU32::new(0),
            gestures: Mutex::default(),
        });
        for (method, what) in [
            (c"resized:", c"NSWindowDidResizeNotification"),
            (c"rests:", c"NSWindowDidMoveNotification"),
            (c"formed:", c"NSWindowDidEndLiveResizeNotification"),
            (c"fills:", c"NSWindowWillEnterFullScreenNotification"),
            (c"unfills:", c"NSWindowDidExitFullScreenNotification"),
            (c"used:", c"NSWindowDidBecomeKeyNotification"),
            (c"closes:", c"NSWindowWillCloseNotification"),
        ] {
            observe(observer(), window, method, what);
        }
        lock(&OPEN).push(Arc::clone(&app));
        app.describe(&label);
        Some(app)
    }

    /// Makes a Mac app of it, and shows that in Finder.
    fn make_mac_app(&self) {
        let Some(setup) = SETUP.get() else {
            return beep();
        };
        let label = lock(&self.label).clone();
        let package = self.package.clone();
        // It copies files and runs programs.
        std::thread::spawn(move || {
            let made = std::env::current_exe()
                .map_err(|e| e.to_string())
                .and_then(|program| bundle::made(&program, setup, &package, &label));
            match made {
                Ok(path) => {
                    let show = std::process::Command::new("/usr/bin/open")
                        .arg("-R")
                        .arg(path)
                        .status();
                    // It is there all the same.
                    let _ = show;
                }
                Err(why) => super::alert(&format!("cannot make a Mac app: {why}")),
            }
        });
    }

    /// Shows it as `label` says: the window, and in the Dock if it is alone.
    fn describe(&self, label: &Label) {
        let name = CString::new(label.name.as_str()).unwrap_or_default();
        send!(self.window, c"setTitle:", string(&name) => Id; ());
        *lock(&self.label) = label.clone();
        // A Mac app has its icon already.
        if is_alone() && bundle::is_own() {
            return;
        }
        let Some(image) = image(&label.icon) else {
            return;
        };
        if is_alone() {
            let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(mac, c"setApplicationIconImage:", image => Id; ());
        } else {
            send!(self.window, c"setMiniwindowImage:", image => Id; ());
        }
    }

    /// Asks Android what opens the app, which also has its name.
    fn ask(&self, tries: u32) {
        let Some(apps) = APPS.get() else {
            return;
        };
        let window = self.window.addr();
        let on_launcher = move |what| {
            let answer = Answer {
                window,
                tries,
                what,
            };
            // On the main thread, with Binder free.
            answer.send(None, found);
        };
        apps.launcher(&self.package, Box::new(on_launcher));
    }

    /// Asks that again in a while, unless it was asked often. The app cannot be
    /// shown without if it `waits`.
    fn ask_later(&self, tries: u32, waits: bool) {
        if tries < TRIES {
            let again = Answer {
                window: self.window.addr(),
                tries: tries + 1,
                what: (),
            };
            again.send(Some(RETRY), ask_again);
        } else if waits {
            cannot_open(&self.package, "Android does not say what opens it");
        }
    }

    /// Starts the app on its display.
    fn start(&self, launcher: &Launcher, tries: u32) {
        let Some((apps, &id)) = APPS.get().zip(self.id.get()) else {
            return;
        };
        let window = self.window.addr();
        let what = launcher.clone();
        let on_start = move |has: bool| {
            let answer = Answer {
                window,
                tries,
                what: (!has).then_some(what),
            };
            answer.send(None, started);
        };
        apps.start(id, launcher, Box::new(on_start));
    }

    /// Has `apps` show it on a display, with `task` if there is one yet.
    fn plug(self: &Arc<Self>, apps: &dyn Manage, task: Option<&Task>) {
        let (width, height) = self.size();
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a few pixels to a point"
        )]
        let display = Display {
            width,
            height,
            dpi: (POINTS * self.scale) as u16,
            hertz: self.hertz,
        };
        let id = apps.open(display, self.clone(), task);
        // It is not shown anything before Android heard of it.
        let _ = self.id.set(id);
        if let Some(inputs) = input::beside(id) {
            inputs.resize((width, height));
        }
    }

    /// Its size in pixels.
    #[expect(clippy::cast_possible_truncation, reason = "sides are small")]
    fn size(&self) -> (i32, i32) {
        let bounds = send!(self.view, c"bounds"; Rect);
        let side = |points: f64| (points * self.scale).round().max(1.0) as i32;
        (side(bounds.width), side(bounds.height))
    }

    /// How it is touched now.
    fn face(&self) -> Face {
        let (width, height) = self.size();
        let side = |side: i32| u16::try_from(side).unwrap_or(u16::MAX);
        let turn = Turn::from_rotation(self.turn.load(Ordering::Relaxed)).unwrap_or_default();
        Face {
            view: self.view,
            // As the panel is, which Android turned.
            size: turn.size((side(width), side(height))),
            turn,
            still: true,
        }
    }

    /// Whether it fills the screen, as macOS has windows do.
    fn is_full(&self) -> bool {
        send!(self.window, c"styleMask"; u64) & FILLS != 0
    }

    /// Whether its display is as large as a tablet's.
    fn is_large(&self) -> bool {
        let bounds = send!(self.view, c"bounds"; Rect);
        is_large((bounds.width, bounds.height))
    }

    /// Has Android turn the display for the app, unless it `stays`.
    fn stay(&self, stays: bool) {
        if self.stays.swap(stays, Ordering::Relaxed) == stays {
            return;
        }
        if let Some((apps, &id)) = APPS.get().zip(self.id.get()) {
            apps.turns(id, !stays);
        }
    }

    /// Has the window be wide or tall, as the display was turned to be.
    fn reshape(&self) {
        let turn = self.turn.load(Ordering::Relaxed);
        let is_sideways = |turn| Turn::from_rotation(turn).unwrap_or_default().is_sideways();
        let is_shaped = is_sideways(self.shaped.load(Ordering::Relaxed)) == is_sideways(turn);
        // What has hold of its edge does not let go of that.
        if is_shaped || send!(self.window, c"inLiveResize"; bool) {
            return;
        }
        self.shaped.store(turn, Ordering::Relaxed);
        if self.stays.load(Ordering::Relaxed) {
            // It is not to be: the display takes its shape again.
            self.fit();
            self.has_new_shape();
            return;
        }
        self.swap_sides();
        self.remember();
        if self.rotated.swap(false, Ordering::Relaxed) {
            // The app does not take what the user asked for.
            beep();
        }
    }

    /// Has the window be the other of wide and tall, if the app takes that.
    fn rotate(&self) {
        let turn = Turn::from_rotation(self.turn.load(Ordering::Relaxed)).unwrap_or_default();
        // The app has it turned already, and would again.
        if turn.is_sideways() || self.is_full() || !self.filled.load(Ordering::Relaxed) {
            return beep();
        }
        self.rotated.store(true, Ordering::Relaxed);
        self.swap_sides();
        self.has_new_shape();
    }

    /// It has its first shape, or another from the user. What Android makes of
    /// that is as usual from then on.
    fn has_new_shape(&self) {
        // Android may yet turn the display for this shape.
        *lock(&self.usual) = None;
        if let Some(&id) = self.id.get() {
            after(TURNS, usual, without_provenance_mut(number(id)));
        }
    }

    /// Makes the window as wide as it is tall, and as tall as it is wide, on
    /// the screen.
    fn swap_sides(&self) {
        let screen = send!(self.window, c"screen"; Id);
        let screen = if screen.is_null() {
            send!(class(c"NSScreen"), c"mainScreen"; Id)
        } else {
            screen
        };
        let visible = send!(screen, c"visibleFrame"; Rect);
        let old = send!(self.window, c"frame"; Rect);
        let bounds = send!(self.view, c"bounds"; Rect);
        let bar = old.height - bounds.height;
        let is = (bounds.width, bounds.height);
        let mut sides = lock(&self.sides);
        let (width, height) = match *sides {
            // It may have been larger than the screen lets it be this way.
            Some([before, since]) if since == is => before,
            _ => across(is, (visible.width, visible.height - bar)),
        };
        *sides = Some([is, (width, height)]);
        drop(sides);
        let new = Rect {
            width,
            height: height + bar,
            ..old
        };
        let new = super::around(new, old, visible);
        // Android hears of the size that this makes.
        send!(self.window, c"setFrame:display:", new => Rect, true => bool; ());
    }

    /// Keeps the window's size and place for the next time, unless it is only
    /// turned for a while, as for a film.
    fn remember(&self) {
        let turn = Turn::from_rotation(self.shaped.load(Ordering::Relaxed)).unwrap_or_default();
        if !self.filled.load(Ordering::Relaxed) || self.is_full() {
            return;
        }
        let usual = *lock(&self.usual);
        if usual.is_none_or(|usual| usual == turn.is_sideways()) {
            let name = place_name(&self.package);
            send!(self.window, c"saveFrameUsingName:", string(&name) => Id; ());
        }
    }

    /// Has the display be as large as the window is.
    fn fit(&self) {
        self.stay(self.is_full() || self.is_large());
        let turn = Turn::from_rotation(self.shaped.load(Ordering::Relaxed)).unwrap_or_default();
        // As it is before it is turned.
        let size = turn.size(self.size());
        let Some((apps, &id)) = APPS.get().zip(self.id.get()) else {
            return;
        };
        if let Some(inputs) = input::beside(id) {
            inputs.resize(size);
        }
        apps.resize(id, size);
    }

    /// Has it close if it shows nothing for `seconds` from now on, and the app
    /// is over.
    fn watch(&self, seconds: f64) {
        let empty = Empty {
            window: self.window.addr(),
            changes: self.changes.load(Ordering::Relaxed),
        };
        after(seconds, over, Box::into_raw(Box::new(empty)).cast());
    }

    /// Its window closes: so does what is on it.
    fn end(self: &Arc<Self>) {
        let center = send!(class(c"NSNotificationCenter"), c"defaultCenter"; Id);
        let observer = observer();
        let any: Id = null_mut();
        send!(
            center,
            c"removeObserver:name:object:",
            observer => Id,
            any => Id,
            self.window => Id;
            ()
        );
        if let Some((apps, &id)) = APPS.get().zip(self.id.get()) {
            if let Some(inputs) = inputs(id) {
                inputs.release();
            }
            apps.close(id);
        }
        let mut open = lock(&OPEN);
        open.retain(|app| !Arc::ptr_eq(app, self));
        if is_alone() && open.is_empty() {
            // Once the window has closed.
            soon(quit, null_mut());
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // The compositor's thread may be the last to let go of it.
        soon(let_go, self.spinner);
        soon(let_go, self.layer);
        soon(let_go, self.window);
    }
}

unsafe extern "C" fn quit(_: *mut c_void) {
    pooled(|| {
        let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
        send!(mac, c"terminate:", null_mut() => Id; ());
    });
}

/// Adds what turns while `view` has nothing to show, in its middle.
fn add_spinner(view: Id) -> Id {
    /// Its side, in points.
    const SIDE: f64 = 32.0;
    let bounds = send!(view, c"bounds"; Rect);
    let area = Rect {
        x: (bounds.width - SIDE) / 2.0,
        y: (bounds.height - SIDE) / 2.0,
        width: SIDE,
        height: SIDE,
    };
    let spinner = send!(class(c"NSProgressIndicator"), c"alloc"; Id);
    let spinner = send!(spinner, c"initWithFrame:", area => Rect; Id);
    // `NSProgressIndicatorStyleSpinning`.
    send!(spinner, c"setStyle:", 1 => u64; ());
    // As far from each edge: `NSViewMinXMargin`, `MaxX`, `MinY` and `MaxY`.
    send!(spinner, c"setAutoresizingMask:", 1 | 4 | 8 | 32 => u64; ());
    send!(spinner, c"startAnimation:", null_mut() => Id; ());
    send!(view, c"addSubview:", spinner => Id; ());
    spinner
}

unsafe extern "C" fn let_go(object: *mut c_void) {
    pooled(|| send!(object, c"release"; ()));
}

impl Screen for App {
    fn show(&self, frame: Frame, size: (usize, usize), turn: Turn) {
        let fills = !frame.is_empty();
        lock(&self.frames).show(frame, turn.size(size), self.layer);
        self.showed(turn, fills);
    }

    fn when_turned(&self, _: Ask) {}

    fn light(&self, _: bool) {}

    fn hertz(&self) -> u16 {
        self.hertz
    }
}

impl App {
    /// It shows something else, turned by `turn`: anything, if it `fills`.
    fn showed(&self, turn: Turn, fills: bool) {
        let before = self.turn.swap(turn.rotation(), Ordering::Relaxed);
        if before != turn.rotation()
            && let Some(&id) = self.id.get()
        {
            soon(reshape, without_provenance_mut(number(id)));
        }
        if self.filled.swap(fills, Ordering::Relaxed) == fills {
            return;
        }
        let changes = self.changes.fetch_add(1, Ordering::Relaxed);
        if !fills {
            self.watch(PAUSES);
        } else if changes == 0
            && let Some(&id) = self.id.get()
        {
            soon(appear, without_provenance_mut(number(id)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_that_fills_the_screen_is_large() {
        // A Mac's screen, filled, and what a wide app's window would be made
        // there if its display turned.
        assert!(is_large((1512.0, 918.0)));
        assert!(!is_large(across((1512.0, 918.0), (1512.0, 918.0))));
        assert!(is_large((600.0, 1000.0)));
        assert!(!is_large(SIZE));
    }

    #[test]
    fn a_turned_window_stays_on_the_screen() {
        assert_eq!(across((420.0, 760.0), (1500.0, 900.0)), (760.0, 420.0));
        assert_eq!(across((1400.0, 700.0), (1500.0, 700.0)), (350.0, 700.0));
        assert_eq!(across((400.0, 1000.0), (800.0, 900.0)), (800.0, 320.0));
    }
}
