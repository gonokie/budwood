//! The budwood app: the Android apps there are, to open with a double-click.
//!
//! Each is opened as a Mac app of its own, which is made when it is first
//! ([`crate::bundle`]). This window shows none itself. It asks the Android that
//! they share which there are (`far.rs`), and keeps the answer for the next
//! time, when Android may have to start first. An APK that is dropped on it, or
//! chosen in the File menu, is installed ([`crate::installs`]).

use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::mpsc::channel;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use super::{
    HERTZ, Id, Point, REGULAR, Rect, STYLE, alert, class, far, image, listener, new_window,
    objc_msgSend, observe, pooled, rate, sel_registerName, selector, soon, string,
};
use crate::apps::{Launcher, Manage};
use crate::bundle::{self, Setup};
use crate::installs::Staged;
use crate::labels::{self, Label};
use crate::serving;

/// The window's size at first, and the smallest it may have, in points.
const SIZE: (f64, f64) = (640.0, 460.0);
const SMALLEST: (f64, f64) = (300.0, 240.0);
/// The room each app has, the space around them all, and an icon's side.
const CELL: (f64, f64) = (120.0, 116.0);
const MARGIN: f64 = 16.0;
const ICON: f64 = 64.0;
/// `NSWindowStyleMaskResizable`.
const RESIZABLE: u64 = 8;
/// How often to look whether other apps are installed, and to ask an Android
/// again that is not ready.
const LOOKS: Duration = Duration::from_secs(2);
/// `NSEventTypeLeftMouseUp`.
const MOUSE_UP: u64 = 2;

/// An app, and how it is shown.
type Shown = (Launcher, Label);
/// A method that takes one object, and gives a number.
type Answer = unsafe extern "C" fn(Id, Id, Id) -> u64;

/// What the window is made of, for the main thread only.
#[derive(Debug, Clone, Copy)]
struct Parts {
    window: Id,
    scroll: Id,
    content: Id,
    /// What is told of clicks.
    listener: Id,
}

// SAFETY: these are only used on the main thread.
unsafe impl Send for Parts {}
// SAFETY: as above.
unsafe impl Sync for Parts {}

static PARTS: OnceLock<Parts> = OnceLock::new();
static SETUP: OnceLock<Setup> = OnceLock::new();
/// Set once Android has started.
static UP: OnceLock<()> = OnceLock::new();
/// The files of the apps that wait to be installed, the one that is first.
static INSTALLS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// The apps in the window, in order.
static SHOWN: Mutex<Vec<Shown>> = Mutex::new(Vec::new());

fn shown() -> std::sync::MutexGuard<'static, Vec<Shown>> {
    // Every update leaves it consistent.
    SHOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Shows the apps of the Android of `setup`, which is started with `arguments`
/// if it does not run. The process exits once the window is closed. This
/// returns only if there can be no window, with why.
pub fn run_library(setup: Setup, arguments: Vec<OsString>) -> String {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let joins = setup.clone();
    let _ = SETUP.set(setup);
    if !pooled(|| open(mac)) {
        return "cannot make a window".into();
    }
    *shown() = remembered(&joins.root);
    pooled(lay_out);
    let spawned = std::thread::Builder::new()
        .name("budwood-link".into())
        .spawn(move || super::app::fail(&far::join(&joins, &arguments, is_up)));
    if let Err(e) = spawned {
        return format!("cannot start a thread: {e}");
    }
    // It ends the process itself.
    send!(mac, c"run"; ());
    "the window has ended".into()
}

/// Makes the window. Whether it could.
fn open(mac: Id) -> bool {
    send!(mac, c"setActivationPolicy:", REGULAR => i64; bool);
    let screen = send!(class(c"NSScreen"), c"mainScreen"; Id);
    let hertz = rate(send!(screen, c"maximumFramesPerSecond"; i64));
    HERTZ.store(hertz, std::sync::atomic::Ordering::Relaxed);
    let area = Rect {
        x: 0.0,
        y: 0.0,
        width: SIZE.0,
        height: SIZE.1,
    };
    let Some(window) = new_window(area, STYLE | RESIZABLE) else {
        return false;
    };
    send!(window, c"setTitle:", string(c"budwood") => Id; ());
    let smallest = Point {
        x: SMALLEST.0,
        y: SMALLEST.1,
    };
    // An `NSSize` is as an `NSPoint`.
    send!(window, c"setContentMinSize:", smallest => Point; ());
    let view = |name| {
        let view = send!(class(name), c"alloc"; Id);
        send!(view, c"initWithFrame:", area => Rect; Id)
    };
    let (scroll, content) = (view(c"NSScrollView"), view(c"NSView"));
    send!(scroll, c"setHasVerticalScroller:", true => bool; ());
    send!(scroll, c"setDrawsBackground:", false => bool; ());
    send!(scroll, c"setDocumentView:", content => Id; ());
    send!(window, c"setContentView:", scroll => Id; ());
    let listener = listener(
        c"BudwoodLibrary",
        &[
            (c"opens:", opens),
            (c"resized:", resized),
            (c"chooses:", chooses),
        ],
    );
    take_drops(window, listener);
    let parts = Parts {
        window,
        scroll,
        content,
        listener,
    };
    // This runs once.
    let _ = PARTS.set(parts);
    observe(
        listener,
        window,
        c"resized:",
        c"NSWindowDidResizeNotification",
    );
    // Closing the window ends the app, as `terminate:` does.
    let close = send!(window, c"standardWindowButton:", 0 => u64; Id);
    send!(close, c"setTarget:", mac => Id; ());
    send!(close, c"setAction:", selector(c"terminate:") => Id; ());
    add_menus(mac, listener);
    send!(window, c"center"; ());
    send!(window, c"makeKeyAndOrderFront:", null_mut() => Id; ());
    send!(mac, c"activateIgnoringOtherApps:", true => bool; ());
    true
}

/// Gives the app its menus: what ends it, and what installs an app.
fn add_menus(mac: Id, listener: Id) {
    let new = |name| send!(class(name), c"new"; Id);
    let bar = new(c"NSMenu");
    let items = [
        (c"budwood", c"Quit budwood", c"q", mac, c"terminate:"),
        (c"File", c"Install App\u{2026}", c"o", listener, c"chooses:"),
    ];
    for (title, name, key, target, action) in items {
        let menu = send!(class(c"NSMenu"), c"alloc"; Id);
        let menu = send!(menu, c"initWithTitle:", string(title) => Id; Id);
        let item = send!(
            menu,
            c"addItemWithTitle:action:keyEquivalent:",
            string(name) => Id,
            selector(action) => Id,
            string(key) => Id;
            Id
        );
        send!(item, c"setTarget:", target => Id; ());
        let item = new(c"NSMenuItem");
        send!(item, c"setSubmenu:", menu => Id; ());
        send!(bar, c"addItem:", item => Id; ());
    }
    send!(mac, c"setMainMenu:", bar => Id; ());
}

/// Has `window` take files that are dropped on it, for `listener`, whose class
/// is given what AppKit asks its delegate.
fn take_drops(window: Id, listener: Id) {
    // `NSPasteboardTypeFileURL`.
    let kinds = send!(class(c"NSArray"), c"arrayWithObject:", string(c"public.file-url") => Id; Id);
    let has = send!(listener, c"class"; Id);
    let answer = [
        (c"draggingEntered:", enters as Answer, c"Q@:@"),
        (c"performDragOperation:", drops as Answer, c"B@:@"),
    ];
    for (name, method, kind) in answer {
        // SAFETY: the method takes one object, and gives a number in the
        // register for it, whose first byte is a Boolean too.
        unsafe {
            super::app::class_addMethod(has, selector(name), method as *const c_void, kind.as_ptr())
        };
    }
    send!(window, c"setDelegate:", listener => Id; ());
    send!(window, c"registerForDraggedTypes:", kinds => Id; ());
}

/// Files are over the window: they would be copied.
unsafe extern "C" fn enters(_: Id, _: Id, _: Id) -> u64 {
    /// `NSDragOperationCopy`.
    const COPY: u64 = 1;
    COPY
}

/// They are let go of there.
unsafe extern "C" fn drops(_: Id, _: Id, dragging: Id) -> u64 {
    pooled(|| {
        let board = send!(dragging, c"draggingPasteboard"; Id);
        let kinds = send!(class(c"NSArray"), c"arrayWithObject:", class(c"NSURL") => Id; Id);
        let files = send!(
            board,
            c"readObjectsForClasses:options:",
            kinds => Id,
            null_mut() => Id;
            Id
        );
        install(paths(files));
    });
    1
}

/// Install App was chosen.
unsafe extern "C" fn chooses(_: Id, _: Id, _: Id) {
    /// `NSModalResponseOK`.
    const OK: i64 = 1;
    pooled(|| {
        let panel = send!(class(c"NSOpenPanel"), c"openPanel"; Id);
        send!(panel, c"setAllowsMultipleSelection:", true => bool; ());
        send!(panel, c"setMessage:", string(c"Choose an APK, or a bundle of them") => Id; ());
        if send!(panel, c"runModal"; i64) == OK {
            install(paths(send!(panel, c"URLs"; Id)));
        }
    });
}

/// Where the files are that the array `urls` has.
fn paths(urls: Id) -> Vec<PathBuf> {
    let path = |at| {
        let url = send!(urls, c"objectAtIndex:", at => usize; Id);
        let path = send!(url, c"fileSystemRepresentation"; *const c_char);
        // SAFETY: a string that is there as long as the URL.
        let path = (!path.is_null()).then(|| unsafe { CStr::from_ptr(path) })?;
        Some(PathBuf::from(OsStr::from_bytes(path.to_bytes())))
    };
    (0..send!(urls, c"count"; usize)).filter_map(path).collect()
}

/// Installs the apps in `files`, one after another.
fn install(files: Vec<PathBuf>) {
    let mut installs = installs();
    let idle = installs.is_empty();
    installs.extend(files);
    if idle && !installs.is_empty() {
        std::thread::spawn(install_all);
    }
    drop(installs);
    soon(say_installs, null_mut());
}

fn installs() -> std::sync::MutexGuard<'static, Vec<PathBuf>> {
    // Every update leaves it consistent.
    INSTALLS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn install_all() {
    loop {
        // It stays there until it is installed, for the window to say so.
        let Some(file) = installs().first().cloned() else {
            return;
        };
        if let Err(why) = install_one(&file) {
            alert(&format!("{} is not installed: {why}", file_name(&file)));
        }
        installs().remove(0);
        soon(say_installs, null_mut());
    }
}

fn install_one(file: &Path) -> Result<(), String> {
    let staged = Staged::new(file)?;
    UP.wait();
    let (tell, told) = channel();
    let on_install = move |done| {
        let _ = tell.send(done);
    };
    far::far().install(staged.paths(), Box::new(on_install));
    told.recv()
        .unwrap_or_else(|_| Err("Android has ended".into()))
}

fn file_name(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// Says in the window's title what is being installed.
unsafe extern "C" fn say_installs(_: *mut c_void) {
    let text = match installs().as_slice() {
        [] => String::new(),
        [one] => format!("Installing {}\u{2026}", file_name(one)),
        [one, rest @ ..] => {
            format!(
                "Installing {}, then {} more\u{2026}",
                file_name(one),
                rest.len()
            )
        }
    };
    pooled(|| {
        if let Some(parts) = PARTS.get() {
            let text = CString::new(text).unwrap_or_default();
            send!(parts.window, c"setSubtitle:", string(&text) => Id; ());
        }
    });
}

unsafe extern "C" fn resized(_: Id, _: Id, _: Id) {
    pooled(lay_out);
}

/// Where the app at `place` is, from the top left, in a window `width` wide.
/// Also how many there are in a row.
fn cell(place: usize, width: f64) -> ((f64, f64), usize) {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a few apps"
    )]
    let across = (((width - 2.0 * MARGIN) / CELL.0) as usize).max(1);
    let times = |count: usize, step: f64| f64::from(u32::try_from(count).unwrap_or(0)) * step;
    // As much space on either side.
    let left = ((width - times(across, CELL.0)) / 2.0).max(0.0).floor();
    let x = left + times(place % across, CELL.0);
    ((x, MARGIN + times(place / across, CELL.1)), across)
}

/// Puts the apps in the window, as wide as that is.
fn lay_out() {
    let Some(&parts) = PARTS.get() else {
        return;
    };
    let old = send!(send!(parts.content, c"subviews"; Id), c"copy"; Id);
    send!(old, c"makeObjectsPerformSelector:", selector(c"removeFromSuperview") => Id; ());
    send!(old, c"release"; ());
    let visible = send!(parts.scroll, c"contentSize"; Point);
    let shown = shown();
    if shown.is_empty() {
        send!(parts.content, c"setFrameSize:", visible => Point; ());
        let text = string(c"Android is starting for the first time\u{2026}");
        let label = send!(class(c"NSTextField"), c"labelWithString:", text => Id; Id);
        let size = send!(label, c"fittingSize"; Point);
        let at = Point {
            x: (visible.x - size.x) / 2.0,
            y: (visible.y - size.y) / 2.0,
        };
        send!(label, c"setFrameOrigin:", at => Point; ());
        send!(parts.content, c"addSubview:", label => Id; ());
        return;
    }
    let ((_, last), _) = cell(shown.len() - 1, visible.x);
    let height = (last + CELL.1 + MARGIN).max(visible.y);
    let size = Point {
        x: visible.x,
        y: height,
    };
    send!(parts.content, c"setFrameSize:", size => Point; ());
    for (place, (_, label)) in shown.iter().enumerate() {
        let ((x, y), _) = cell(place, visible.x);
        // The view counts up from the bottom.
        let frame = Rect {
            x,
            y: height - y - CELL.1,
            width: CELL.0,
            height: CELL.1,
        };
        let button = button(place, label, parts.listener);
        send!(button, c"setFrame:", frame => Rect; ());
        send!(parts.content, c"addSubview:", button => Id; ());
    }
    // From the top.
    let top = Point { x: 0.0, y: height };
    send!(parts.content, c"scrollPoint:", top => Point; ());
}

/// The button of the app at `place`: its icon, and its name below.
fn button(place: usize, label: &Label, listener: Id) -> Id {
    let name = CString::new(label.name.as_str()).unwrap_or_default();
    let button = send!(
        class(c"NSButton"),
        c"buttonWithTitle:target:action:",
        string(&name) => Id,
        listener => Id,
        selector(c"opens:") => Id;
        Id
    );
    send!(button, c"setTag:", i64::try_from(place).expect("a few apps") => i64; ());
    send!(button, c"setBordered:", false => bool; ());
    send!(button, c"setToolTip:", string(&name) => Id; ());
    // `NSLineBreakByTruncatingTail`.
    send!(button, c"setLineBreakMode:", 4 => u64; ());
    if let Some(image) = image(&label.icon) {
        let side = Point { x: ICON, y: ICON };
        send!(image, c"setSize:", side => Point; ());
        send!(button, c"setImage:", image => Id; ());
        // `NSImageAbove`.
        send!(button, c"setImagePosition:", 5 => u64; ());
    }
    button
}

/// An app was clicked, or chosen without a mouse.
unsafe extern "C" fn opens(_: Id, _: Id, button: Id) {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let event = send!(mac, c"currentEvent"; Id);
    // Only a mouse's event has a count, and AppKit throws for others.
    if send!(event, c"type"; u64) == MOUSE_UP && send!(event, c"clickCount"; i64) != 2 {
        return;
    }
    let place = usize::try_from(send!(button, c"tag"; i64)).ok();
    let app = place.and_then(|place| shown().get(place).cloned());
    let Some(((launcher, label), setup)) = app.zip(SETUP.get()) else {
        return;
    };
    // It may copy files and run programs.
    std::thread::spawn(move || {
        if let Err(why) = open_app(setup, &launcher.package, &label) {
            alert(&format!("cannot open {}: {why}", label.name));
        }
    });
}

/// Opens the Mac app of `package`, making it if there is none as this budwood
/// makes them.
fn open_app(setup: &Setup, package: &str, label: &Label) -> Result<(), String> {
    /// Two clicks do not make it twice at a time.
    static MAKES: Mutex<()> = Mutex::new(());
    let path = {
        let _one = MAKES.lock().unwrap_or_else(PoisonError::into_inner);
        bundle::made(setup, package, label)?
    };
    open_path(&path)
}

/// Has macOS open what is at `path`.
pub fn open_path(path: &Path) -> Result<(), String> {
    let status = std::process::Command::new("/usr/bin/open")
        .arg(path)
        .status()
        .map_err(|e| e.to_string())?;
    let failed = || format!("macOS does not open {}", path.display());
    status.success().then_some(()).ok_or_else(failed)
}

/// Android has started.
fn is_up() {
    let _ = UP.set(());
    // Who says so hears its answers too, and is not to wait for them.
    std::thread::spawn(|| {
        if let Some(setup) = SETUP.get() {
            look(&setup.root);
        }
    });
}

/// Keeps the window as the apps under `root` are.
fn look(root: &Path) {
    let mut before = None;
    loop {
        let packages = std::fs::read_to_string(root.join("data/system/packages.list"));
        let packages = packages.unwrap_or_default();
        // The launcher may not have come to all their names yet.
        let named = shown().iter().all(|(_, label)| !label.icon.is_empty());
        if (before.as_ref() != Some(&packages) || !named)
            && let Some(apps) = ask(&packages)
        {
            remember(root, &apps);
            show(with_labels(root, apps));
            before = Some(packages);
        }
        std::thread::sleep(LOOKS);
    }
}

/// Asks Android which of `packages`, a line each, have something to open.
/// None if it does not say.
fn ask(packages: &str) -> Option<Vec<Launcher>> {
    let names = packages.lines().filter_map(|line| line.split(' ').next());
    let (tell, told) = channel();
    let mut asked = 0;
    for name in names {
        let tell = tell.clone();
        let on_launcher = move |launcher| {
            // Nobody waits any more if another was not answered.
            let _ = tell.send(launcher);
        };
        far::far().launcher(name, Box::new(on_launcher));
        asked += 1;
    }
    // Over once each was answered, or forgotten.
    drop(tell);
    let apps: Vec<_> = told.iter().collect::<Option<_>>()?;
    if apps.len() < asked {
        return None;
    }
    let apps: Vec<_> = apps.into_iter().flatten().collect();
    (!apps.is_empty()).then_some(apps)
}

/// How each of `apps` is shown, by name.
fn with_labels(root: &Path, apps: Vec<Launcher>) -> Vec<Shown> {
    let mut apps: Vec<_> = apps
        .into_iter()
        .map(|app| {
            let label = labels::find(root, &app.package, Some(&app));
            let label = label.unwrap_or_else(|| Label {
                name: app.package.clone(),
                icon: Vec::new(),
            });
            (app, label)
        })
        .collect();
    apps.sort_by_cached_key(|(app, label)| (label.name.to_lowercase(), app.package.clone()));
    apps
}

/// Shows `apps`, if they are not what is there.
fn show(apps: Vec<Shown>) {
    unsafe extern "C" fn changed(_: *mut c_void) {
        pooled(lay_out);
    }
    let mut shown = shown();
    if *shown != apps {
        *shown = apps;
        soon(changed, null_mut());
    }
}

/// Where the apps under `root` are kept for the next time.
fn memory(root: &Path) -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    let name = serving::name(root)?;
    Some(home.join(format!("Library/Application Support/budwood/apps-{name}")))
}

fn remember(root: &Path, apps: &[Launcher]) {
    let line = |app: &Launcher| format!("{}/{}\n", app.package, app.class);
    let lines: String = apps.iter().map(line).collect();
    if let Some(path) = memory(root) {
        // Without it, the window is empty until Android has started.
        let _ = std::fs::create_dir_all(path.parent().expect("in a directory"));
        let _ = std::fs::write(path, lines);
    }
}

fn remembered(root: &Path) -> Vec<Shown> {
    let lines = memory(root).and_then(|path| std::fs::read_to_string(path).ok());
    with_labels(root, recall(&lines.unwrap_or_default()))
}

/// The apps that `lines` are of.
fn recall(lines: &str) -> Vec<Launcher> {
    let app = |line: &str| {
        let (package, class) = line.split_once('/')?;
        Some(Launcher {
            package: package.into(),
            class: class.into(),
        })
    };
    lines.lines().filter_map(app).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_are_in_rows_as_wide_as_the_window() {
        let ((x, y), across) = cell(0, 640.0);
        assert_eq!((x, y, across), (20.0, MARGIN, 5));
        assert_eq!(cell(6, 640.0).0, (20.0 + CELL.0, MARGIN + CELL.1));
        // One, however narrow.
        assert_eq!(cell(2, 50.0), ((0.0, MARGIN + 2.0 * CELL.1), 1));
    }

    #[test]
    fn apps_are_recalled_and_sorted_by_name() {
        let apps = recall("a.b/a.b.Main\nnothing\na.a/x.Y\n");
        let names: Vec<_> = apps.iter().map(|app| app.class.as_str()).collect();
        assert_eq!(names, ["a.b.Main", "x.Y"]);
        let shown = with_labels(Path::new("/nowhere"), apps);
        let names: Vec<_> = shown.iter().map(|(_, label)| &label.name).collect();
        assert_eq!(names, ["a.a", "a.b"], "by what is known of them");
    }
}
