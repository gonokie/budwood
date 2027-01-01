//! The windows that apps have to themselves.
//!
//! Each shows a display Android has for one app ([`crate::apps`]) as a phone
//! (`case.rs`), upright or on its side, in one of a few sizes. The app has the
//! same display in all of them. Closing the window ends the app, and once the app is
//! over the window closes.
//!
//! An app may be all there is to see (`--app`): its window is there from the
//! start, the phone's is never shown, and budwood ends with the last window.
//! Another budwood runs Android then (`far.rs`).

use std::ffi::{CString, c_char, c_void};
use std::path::PathBuf;
use std::ptr::{null_mut, without_provenance_mut};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::case::{self, Case, Size};
use super::controls::beep;
use super::frame;
use super::{
    Ask, FULL_SIZE, Face, Frames, Id, Pixels, Rect, STYLE, Surface, after, class, copy, event,
    hear, image, is_deactivated, kCAGravityResizeAspect, listener, new_window, now, objc_msgSend,
    observe, pooled, rate, sel_registerName, soon, string,
};
use crate::apps::{Launcher, Manage, Task, Watch};
use crate::bundle::{self, Setup};
use crate::compositor::Display;
use crate::dropped;
use crate::gestures::Gestures;
use crate::input::{self, FIRST, Input, MOST};
use crate::labels::{self, Label};
use crate::mouse::Mouse;
use crate::scene::{Frame, Screen};
use crate::turn::Turn;
use crate::web;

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
/// `NSWindowCollectionBehaviorFullScreenNone`: it cannot fill the screen, where
/// the app would be laid out as on no phone.
const NOT_FULL: u64 = 1 << 9;
/// Pixels to an inch where a point has one: Android's `DENSITY_MEDIUM`.
const POINTS: f64 = 160.0;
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

/// How long a window waits before it says for what, in seconds.
const SAYS: f64 = 0.7;

/// An app's window.
#[derive(Debug)]
struct App {
    /// The app's package, and how it is shown.
    package: String,
    label: Mutex<Label>,
    window: Id,
    /// What turns until the app shows something.
    spinner: Id,
    /// What says under it what it waits for.
    says: Id,
    view: Id,
    layer: Id,
    case: Case,
    /// The Back button, which is there while something covers the app.
    back: Id,
    /// Pixels to a point of Android's.
    dots: f64,
    hertz: u16,
    id: OnceLock<i64>,
    /// Locked while the layer gets another picture, whoever draws them.
    frames: Mutex<Frames>,
    /// How far Android turned the display.
    turn: AtomicI32,
    /// How far it was turned for the shape that the window has. Used on the
    /// main thread only.
    shaped: AtomicI32,
    /// Whether the display is on its side when the app is as usual: as it was
    /// soon after the start, or after the user rotated it. None until then.
    usual: Mutex<Option<bool>>,
    /// Whether the window has the phone on its side.
    wide: AtomicBool,
    /// Whether the user has just rotated it, which the app may not take.
    rotated: AtomicBool,
    /// How many of its new shapes are not as usual yet.
    settling: AtomicU32,
    /// Whether it shows anything, and how often that changed.
    filled: AtomicBool,
    changes: AtomicU32,
    /// Whether something covers what it opened with.
    covered: AtomicBool,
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

/// Copies `files` to Android, and has its apps find them. Why some are not
/// there.
pub(super) fn add_files(files: &[PathBuf]) -> Vec<String> {
    let Some(setup) = SETUP.get() else {
        return Vec::new();
    };
    let (names, whys) = dropped::copy(&setup.root, files);
    if let Some(apps) = APPS.get().filter(|_| !names.is_empty()) {
        apps.added(names);
    }
    whys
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

/// The window of the app that is alone, or null.
pub(super) fn first_window() -> Id {
    open_ones().first().map_or(null_mut(), |app| app.window)
}

/// Brings the window of the app that is alone to the front, wherever it is.
pub(super) fn to_front() {
    if let Some(app) = open_ones().first() {
        send!(app.window, c"deminiaturize:", null_mut() => Id; ());
        send!(app.window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
    }
    let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    send!(app, c"activateIgnoringOtherApps:", true => bool; ());
}

/// Does [`to_front`], from any thread.
pub(super) fn come_to_front() {
    unsafe extern "C" fn come(_: *mut c_void) {
        pooled(to_front);
    }
    soon(come, null_mut());
}

/// Ends this process, as the one with `pid` shows the app that is alone, and
/// is used in its place.
pub(super) fn give_way(pid: u32) {
    unsafe extern "C" fn give(pid: *mut c_void) {
        let pid = i32::try_from(pid.addr()).unwrap_or(0);
        pooled(|| {
            for app in open_ones() {
                send!(app.window, c"orderOut:", null_mut() => Id; ());
            }
            let other = send!(
                class(c"NSRunningApplication"),
                c"runningApplicationWithProcessIdentifier:",
                pid => i32;
                Id
            );
            // Only the Mac app that is used may say which is next.
            send!(other, c"activateWithOptions:", 0 => u64; bool);
        });
        after(GIVES, end, null_mut());
    }
    unsafe extern "C" fn end(_: *mut c_void) {
        std::process::exit(0);
    }
    /// How long macOS has to change to the other, in seconds.
    const GIVES: f64 = 0.3;
    soon(give, without_provenance_mut(pid as usize));
}

/// Android has started: so may the app that is alone.
pub fn android_is_up() {
    soon(begin, null_mut());
}

unsafe extern "C" fn begin(_: *mut c_void) {
    if is_alone()
        && let Some(app) = open_ones().first()
    {
        pooled(|| app.say_opening());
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
            let _frames = lock(&app.frames);
            picture.show(app.layer);
        }
        app.showed(turn, filled);
    }
}

/// Something covers the app that is all there is to see, or no longer.
pub(super) fn cover(is: bool) {
    if let Some(app) = open_ones().first() {
        app.cover(is);
    }
}

/// Android's tasks are not as they were, for windows beside the phone's. This
/// does not wait.
pub(crate) fn tasks_changed() {
    static WATCH: Watch = Watch::new();
    WATCH.start(|| {
        for app in open_ones() {
            if let Some((apps, &id)) = APPS.get().zip(app.id.get()) {
                let on_use = move |known| {
                    if let Some(is) = known {
                        app.cover(is);
                    }
                };
                apps.is_covered(id, Box::new(on_use));
            }
        }
    });
}

/// Has each window fit the screen it is on by now, once it is no longer
/// dragged.
pub(super) fn refit() {
    /// How long it waits, in seconds, as macOS tells of one change more than
    /// once.
    const WAITS: f64 = 0.2;
    static IS_TO: AtomicBool = AtomicBool::new(false);
    unsafe extern "C" fn fit(_: *mut c_void) {
        IS_TO.store(false, Ordering::Relaxed);
        pooled(|| {
            if send!(class(c"NSEvent"), c"pressedMouseButtons"; u64) != 0 {
                return refit();
            }
            for app in open_ones() {
                app.refit();
            }
            if !is_alone() {
                super::controls::refit();
            }
        });
    }
    if !IS_TO.swap(true, Ordering::Relaxed) {
        after(WAITS, fit, null_mut());
    }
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

/// The app whose window is at `address`, if it is still open.
fn at(address: *mut c_void) -> Option<Arc<App>> {
    let mut all = open_ones().into_iter();
    all.find(|app| app.window.addr() == address.addr())
}

/// Prepares for windows beside `phone`.
pub(super) fn prepare(phone: Id) {
    let observer = listener(
        c"BudwoodApps",
        &[
            (c"rests:", rests),
            (c"used:", used),
            (c"closes:", closes),
            (c"refits:", refits),
        ],
    );
    OBSERVER.store(observer.expose_provenance(), Ordering::Relaxed);
    // Any window is on another screen, or the screens are not as they were.
    for what in [
        c"NSWindowDidChangeScreenNotification",
        c"NSApplicationDidChangeScreenParametersNotification",
    ] {
        observe(observer, null_mut(), c"refits:", what);
    }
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

unsafe extern "C" fn refits(_: Id, _: Id, _: Id) {
    refit();
}

/// A window has moved.
unsafe extern "C" fn rests(_: Id, _: Id, notification: Id) {
    if let Some(app) = said_by(notification) {
        app.remember();
    }
}

unsafe extern "C" fn usual(id: *mut c_void) {
    // Unless it has had another shape since.
    if let Some(app) = on(id)
        && app.settling.fetch_sub(1, Ordering::Relaxed) == 1
    {
        app.rotated.store(false, Ordering::Relaxed);
        let turn = Turn::from_rotation(app.shaped.load(Ordering::Relaxed)).unwrap_or_default();
        *lock(&app.usual) = Some(turn.is_sideways());
        pooled(|| app.remember());
    }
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
    CString::new(format!("phone {package}")).unwrap_or_default()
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

unsafe extern "C" fn appear(id: *mut c_void) {
    if let Some(app) = on(id) {
        pooled(|| {
            send!(app.spinner, c"removeFromSuperview"; ());
            let strip = send!(app.says, c"superview"; Id);
            send!(strip, c"removeFromSuperview"; ());
            app.has_new_shape();
            // It is there already if it is alone, and may be behind others.
            if !is_alone() {
                send!(app.window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
            }
        });
        // Another Mac app, which may show an app of the same Android, keeps
        // the keyboard. This one gets it once it is used.
        if is_behind() {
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

/// Whether this is the Mac app of one Android app, and another Mac app is used.
fn is_behind() -> bool {
    is_alone()
        && !pooled(|| {
            let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(mac, c"isActive"; bool)
        })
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
    if (used == app.window || used.is_null() && !is_behind())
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

/// The app whose window is used, or the one that is alone: none is used while
/// another Mac app is in front.
fn in_use() -> Option<Arc<App>> {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let used = of(send!(mac, c"keyWindow"; Id));
    used.or_else(|| open_ones().first().filter(|_| is_alone()).cloned())
}

/// Whether an app's window is used, and if so whether it shows the app.
pub(super) fn is_shown() -> Option<bool> {
    in_use().map(|app| app.filled.load(Ordering::Relaxed))
}

/// Whether an app's window is used, and if so whether it can be rotated.
pub(super) fn can_rotate() -> Option<bool> {
    in_use().map(|app| app.can_rotate())
}

/// Whether Android runs.
pub(crate) fn is_served() -> bool {
    APPS.get().is_some()
}

/// Makes a Mac app of the app whose window is used, and shows it in Finder.
pub(super) fn make_mac_app() {
    match in_use() {
        Some(app) => app.make_mac_app(),
        None => beep(),
    }
}

/// Makes the window that is used wide if it is tall, and tall if it is wide.
/// Whether it is an app's.
pub(super) fn rotate() -> bool {
    let app = in_use();
    if let Some(app) = &app {
        app.rotate();
    }
    app.is_some() || is_alone()
}

/// The name of the app whose window is used, and what copies what it shows,
/// unless it shows nothing, and its layer. None if no app's is used. The copy is
/// not for the main thread, which the one that shows frames may wait for.
pub(super) fn picture() -> Option<(String, impl FnOnce() -> (Option<Pixels>, Id) + Send)> {
    let app = in_use()?;
    let name = lock(&app.label).name.clone();
    Some((name, move || (app.picture(), app.layer)))
}

/// Has all windows be of `size`, now and from now on.
pub(super) fn scale(size: Size) {
    size.choose();
    for app in open_ones() {
        app.shape();
    }
}

/// Tells the app whose window `event` is in of it. Whether it is in any, and
/// if so whether AppKit is not to have it too.
pub(super) fn heard(event: Id) -> Option<bool> {
    if is_deactivated(event) {
        // That is of all windows, wherever AppKit says it is.
        return None;
    }
    let kind = send!(event, c"type"; u64);
    let is_press = matches!(kind, event::MOUSE_DOWN | event::KEY_DOWN);
    let Some(app) = of(send!(event, c"window"; Id)) else {
        if is_press {
            web::pressed_elsewhere();
        }
        return None;
    };
    if is_press {
        web::pressed();
    }
    if kind == event::MOUSE_DOWN {
        frame::carry(app.window, app.view, 0.0, event);
    }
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

/// The mouse does `what` on display `id`, if Android runs.
pub(super) fn mouse(id: i64, what: Mouse) {
    if let Some(apps) = APPS.get() {
        apps.mouse(id, what);
    }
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
        let backing = send!(screen, c"backingScaleFactor"; f64);
        let dots = case::dots(case::scale(send!(screen, c"visibleFrame"; Rect)), backing);
        let window = new_window(Rect::default(), STYLE | FULL_SIZE)?;
        // It is let go of with the app.
        send!(window, c"setReleasedWhenClosed:", false => bool; ());
        send!(window, c"setCollectionBehavior:", NOT_FULL => u64; ());
        let layer = send!(class(c"CALayer"), c"new"; Id);
        // SAFETY: a constant of the framework's, set when it is loaded.
        let gravity = unsafe { kCAGravityResizeAspect };
        send!(layer, c"setContentsGravity:", gravity => Id; ());
        let case = Case::new(window, layer);
        let view = case.screen;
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
            says: add_text(view),
            view,
            layer,
            case,
            dots,
            hertz: rate(send!(screen, c"maximumFramesPerSecond"; i64)),
            id: OnceLock::new(),
            frames: Mutex::default(),
            turn: AtomicI32::new(0),
            shaped: AtomicI32::new(0),
            usual: Mutex::default(),
            wide: AtomicBool::new(false),
            rotated: AtomicBool::new(false),
            settling: AtomicU32::new(0),
            filled: AtomicBool::new(false),
            changes: AtomicU32::new(0),
            covered: AtomicBool::new(false),
            gestures: Mutex::default(),
        });
        for (method, what) in [
            (c"rests:", c"NSWindowDidMoveNotification"),
            (c"used:", c"NSWindowDidBecomeKeyNotification"),
            (c"closes:", c"NSWindowWillCloseNotification"),
        ] {
            observe(observer(), window, method, what);
        }
        app.open(package);
        lock(&OPEN).push(Arc::clone(&app));
        app.describe(&label);
        if APPS.get().is_some() {
            app.say_opening();
        } else {
            app.say("Starting Android…");
        }
        after(SAYS, say_now, without_provenance_mut(window.addr()));
        Some(app)
    }

    /// Says `what` it waits for.
    fn say(&self, what: &str) {
        let what = CString::new(what).unwrap_or_default();
        send!(self.says, c"setStringValue:", string(&what) => Id; ());
    }

    /// Says that Android opens it.
    fn say_opening(&self) {
        let name = lock(&self.label).name.clone();
        self.say(&format!("Opening {name}…"));
    }

    /// Gives its window a size, where the one of `package` was left.
    fn open(&self, package: &str) {
        let name = place_name(package);
        let known = send!(self.window, c"setFrameUsingName:", string(&name) => Id; bool);
        if known {
            let left = send!(self.window, c"frame"; Rect);
            self.wide.store(left.width > left.height, Ordering::Relaxed);
        }
        self.shape();
        if !known {
            send!(self.window, c"center"; ());
        }
    }

    /// The part of its screen that windows may take.
    fn visible(&self) -> Rect {
        let screen = send!(self.window, c"screen"; Id);
        let screen = if screen.is_null() {
            send!(class(c"NSScreen"), c"mainScreen"; Id)
        } else {
            screen
        };
        send!(screen, c"visibleFrame"; Rect)
    }

    /// Something covers what it opened with, or no longer: there is a button to
    /// go back then.
    fn cover(&self, is: bool) {
        if self.covered.swap(is, Ordering::Relaxed) == is {
            return;
        }
        unsafe extern "C" fn show(address: *mut c_void) {
            if let Some(app) = at(address) {
                let is = app.covered.load(Ordering::Relaxed);
                pooled(|| send!(app.back, c"setHidden:", !is => bool; ()));
            }
        }
        soon(show, without_provenance_mut(self.window.addr()));
    }

    /// Gives the window its size again if it is on a screen where that is
    /// another. It stays where it is otherwise, even in part outside.
    fn refit(&self) {
        let visible = self.visible();
        let wide = self.wide.load(Ordering::Relaxed);
        if !self.case.is_shaped(case::scale(visible), wide) {
            self.shape();
        }
    }

    /// Gives the window the size and shape it is to have, and the display.
    fn shape(&self) {
        let visible = self.visible();
        let wide = self.wide.load(Ordering::Relaxed);
        let scale = case::scale(visible);
        self.case.shape(scale, wide, visible);
        self.fit();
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
            dpi: (POINTS * self.dots) as u16,
            hertz: self.hertz,
        };
        let id = apps.open(display, self.clone(), task);
        // It is not shown anything before Android heard of it.
        let _ = self.id.set(id);
        if let Some(inputs) = input::beside(id) {
            inputs.resize((width, height));
        }
    }

    /// Its display's size in pixels, as that is seen.
    #[expect(clippy::cast_possible_truncation, reason = "sides are small")]
    fn size(&self) -> (i32, i32) {
        let side = |points: f64, pixels: f64| (points * pixels).round().max(1.0) as i32;
        let (short, long) = case::SIDES;
        let (short, long) = (side(short, self.dots), side(long, self.dots));
        if self.wide.load(Ordering::Relaxed) {
            (long, short)
        } else {
            (short, long)
        }
    }

    /// How it is touched now.
    fn face(&self) -> Face {
        let (width, height) = self.size();
        let side = |side: i32| u16::try_from(side).unwrap_or(u16::MAX);
        let turn = Turn::from_rotation(self.turn.load(Ordering::Relaxed)).unwrap_or_default();
        Face {
            view: self.view,
            display: self.id.get().copied(),
            // As the panel is, which Android turned.
            size: turn.size((side(width), side(height))),
            turn,
            still: true,
        }
    }

    /// Has the window be wide or tall, as the display was turned to be.
    fn reshape(&self) {
        let turn = self.turn.load(Ordering::Relaxed);
        let is_sideways = |turn| Turn::from_rotation(turn).unwrap_or_default().is_sideways();
        let is_shaped = is_sideways(self.shaped.load(Ordering::Relaxed)) == is_sideways(turn);
        if is_shaped {
            return;
        }
        self.shaped.store(turn, Ordering::Relaxed);
        self.swap_sides();
        self.remember();
        if self.rotated.swap(false, Ordering::Relaxed) {
            // The app does not take what the user asked for.
            beep();
        }
    }

    /// Whether the window may be the other of wide and tall: not if the app has
    /// it turned already, as it would again.
    fn can_rotate(&self) -> bool {
        let turn = Turn::from_rotation(self.turn.load(Ordering::Relaxed)).unwrap_or_default();
        !turn.is_sideways() && self.filled.load(Ordering::Relaxed)
    }

    /// Has the window be the other of wide and tall, if the app takes that.
    fn rotate(&self) {
        if !self.can_rotate() {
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
            self.settling.fetch_add(1, Ordering::Relaxed);
            after(TURNS, usual, without_provenance_mut(number(id)));
        }
    }

    /// Turns the phone onto its side, or upright.
    fn swap_sides(&self) {
        self.wide.fetch_xor(true, Ordering::Relaxed);
        self.shape();
    }

    /// Keeps the window's shape and place for the next time, unless it is only
    /// turned for a while, as for a film.
    fn remember(&self) {
        let turn = Turn::from_rotation(self.shaped.load(Ordering::Relaxed)).unwrap_or_default();
        if !self.filled.load(Ordering::Relaxed) {
            return;
        }
        let usual = *lock(&self.usual);
        if usual.is_none_or(|usual| usual == turn.is_sideways()) {
            let name = place_name(&self.package);
            send!(self.window, c"saveFrameUsingName:", string(&name) => Id; ());
        }
    }

    /// Has the display be as the window is.
    fn fit(&self) {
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
        soon(let_go, self.says);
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
    // It is seen on the dark glass.
    let dark = string(c"NSAppearanceNameDarkAqua");
    let dark = send!(class(c"NSAppearance"), c"appearanceNamed:", dark => Id; Id);
    send!(spinner, c"setAppearance:", dark => Id; ());
    send!(spinner, c"startAnimation:", null_mut() => Id; ());
    send!(view, c"addSubview:", spinner => Id; ());
    spinner
}

/// Has `view` say what is waited for, under what turns there: not yet, as it is
/// soon over most times. The text is in a strip over the middle, as the view has
/// no size before the window has.
fn add_text(view: Id) -> Id {
    /// The text's height, and how far its top is under the middle, in points.
    const HEIGHT: f64 = 18.0;
    const UNDER: f64 = 28.0;
    let width = send!(view, c"bounds"; Rect).width;
    let half = UNDER + HEIGHT;
    let area = |y, height| Rect {
        x: 0.0,
        y,
        width,
        height,
    };
    let middle = send!(view, c"bounds"; Rect).height / 2.0;
    let strip = send!(class(c"NSView"), c"alloc"; Id);
    let strip = send!(strip, c"initWithFrame:", area(middle - half, 2.0 * half) => Rect; Id);
    // As wide as the view, and as far from both ends: `NSViewWidthSizable`,
    // `MinYMargin` and `MaxY`.
    send!(strip, c"setAutoresizingMask:", 2 | 8 | 32 => u64; ());
    let text = send!(class(c"NSTextField"), c"labelWithString:", string(c"") => Id; Id);
    send!(text, c"retain"; Id);
    send!(text, c"setFrame:", area(0.0, HEIGHT) => Rect; ());
    // `NSTextAlignmentCenter`, and dots for what has no room.
    send!(text, c"setAlignment:", 1 => i64; ());
    send!(text, c"setLineBreakMode:", 4 => u64; ());
    send!(text, c"setAutoresizingMask:", 2 => u64; ());
    let dark = string(c"NSAppearanceNameDarkAqua");
    let dark = send!(class(c"NSAppearance"), c"appearanceNamed:", dark => Id; Id);
    send!(text, c"setAppearance:", dark => Id; ());
    let quiet = send!(class(c"NSColor"), c"secondaryLabelColor"; Id);
    send!(text, c"setTextColor:", quiet => Id; ());
    send!(text, c"setHidden:", true => bool; ());
    send!(strip, c"addSubview:", text => Id; ());
    send!(view, c"addSubview:", strip => Id; ());
    // The view has it now.
    send!(strip, c"release"; ());
    text
}

/// The app in the window at `address` was waited for long enough to say so.
unsafe extern "C" fn say_now(address: *mut c_void) {
    if let Some(app) = at(address) {
        pooled(|| send!(app.says, c"setHidden:", false => bool; ()));
    }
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
    /// The pixels and the size of what it shows, if that is anything. It blinks
    /// as a camera does.
    fn picture(&self) -> Option<Pixels> {
        pooled(|| {
            // The layer keeps what it shows, and nothing draws in that, until
            // it gets another.
            let _frames = lock(&self.frames);
            let shown = send!(self.layer, c"contents"; Id);
            let shows = !shown.is_null() && self.filled.load(Ordering::Relaxed);
            shows.then(|| copy(shown)).flatten()
        })
    }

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
