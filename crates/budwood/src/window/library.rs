//! The budwood app: the Android apps there are, to open with a double-click.
//!
//! Each is opened as a Mac app of its own, which is made when it is first
//! ([`crate::bundle`]). This window shows none itself. It asks the Android that
//! they share which there are (`far.rs`), and keeps the answer for the next
//! time, when Android may have to start first. An APK that is dropped on it, or
//! chosen in the File menu, is installed ([`crate::installs`]).

use std::ffi::{CStr, OsStr, OsString, c_char, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::mpsc::channel;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use super::shelf::{Shelf, Tile};
use super::{
    FULL_SIZE, HERTZ, Id, Point, REGULAR, Rect, STYLE, alert, class, far, listener, new_window,
    objc_msgSend, observe, pooled, rate, sel_registerName, selector, soon, string,
};
use crate::apps::{Launcher, Manage};
use crate::bundle::{self, Setup};
use crate::installs::Staged;
use crate::labels::{self, Label};
use crate::serving;

/// The window's size at first, and the smallest it may have, in points.
const SIZE: (f64, f64) = (760.0, 540.0);
const SMALLEST: (f64, f64) = (420.0, 360.0);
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

/// What the window is made of.
static SHELF: OnceLock<Shelf> = OnceLock::new();
static SETUP: OnceLock<Setup> = OnceLock::new();
/// Set once Android has started.
static UP: OnceLock<()> = OnceLock::new();
/// The files of the apps that wait to be installed, the one that is first.
static INSTALLS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// The apps in the window, in order.
static SHOWN: Mutex<Vec<Shown>> = Mutex::new(Vec::new());
/// The one that was clicked last, and the names of those being opened.
static CHOSEN: Mutex<Option<Launcher>> = Mutex::new(None);
static OPENING: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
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
    *lock(&SHOWN) = remembered(&joins.root);
    pooled(refresh);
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
    let Some(window) = new_window(area, STYLE | RESIZABLE | FULL_SIZE) else {
        return false;
    };
    send!(window, c"setTitle:", string(c"budwood") => Id; ());
    let smallest = Point {
        x: SMALLEST.0,
        y: SMALLEST.1,
    };
    // An `NSSize` is as an `NSPoint`.
    send!(window, c"setContentMinSize:", smallest => Point; ());
    let listener = listener(
        c"BudwoodLibrary",
        &[
            (c"opens:", opens),
            (c"resized:", resized),
            (c"chooses:", chooses),
            (c"searches:", searches),
            (c"finds:", finds),
            (c"opensChosen:", opens_chosen),
            (c"draggingExited:", drags_away),
        ],
    );
    take_drops(window, listener);
    // This runs once.
    let _ = SHELF.set(Shelf::new(window, listener));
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
    // Not in the search field, until that is asked for.
    send!(window, c"makeFirstResponder:", null_mut() => Id; bool);
    send!(mac, c"activateIgnoringOtherApps:", true => bool; ());
    true
}

/// Gives the app its menus, whose items tell `listener`, or whoever has the
/// keyboard.
fn add_menus(mac: Id, listener: Id) {
    /// `NSEventModifierFlagCommand`.
    const COMMAND: u64 = 1 << 20;
    let new = |name| send!(class(name), c"new"; Id);
    let bar = new(c"NSMenu");
    let nobody = null_mut();
    let menus: [(_, &[_]); 3] = [
        (
            c"budwood",
            &[(c"Quit budwood", c"q", COMMAND, mac, c"terminate:")],
        ),
        (
            c"File",
            &[
                (c"Open", c"\r", 0, listener, c"opensChosen:"),
                (c"Install App\u{2026}", c"o", COMMAND, listener, c"chooses:"),
            ],
        ),
        (
            c"Edit",
            &[
                (c"Cut", c"x", COMMAND, nobody, c"cut:"),
                (c"Copy", c"c", COMMAND, nobody, c"copy:"),
                (c"Paste", c"v", COMMAND, nobody, c"paste:"),
                (c"Select All", c"a", COMMAND, nobody, c"selectAll:"),
                (c"Find", c"f", COMMAND, listener, c"finds:"),
            ],
        ),
    ];
    for (title, items) in menus {
        let menu = send!(class(c"NSMenu"), c"alloc"; Id);
        let menu = send!(menu, c"initWithTitle:", string(title) => Id; Id);
        for &(name, key, with, target, action) in items {
            let item = send!(
                menu,
                c"addItemWithTitle:action:keyEquivalent:",
                string(name) => Id,
                selector(action) => Id,
                string(key) => Id;
                Id
            );
            send!(item, c"setKeyEquivalentModifierMask:", with => u64; ());
            send!(item, c"setTarget:", target => Id; ());
        }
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
    pooled(|| offer(true));
    COPY
}

/// They are no longer.
unsafe extern "C" fn drags_away(_: Id, _: Id, _: Id) {
    pooled(|| offer(false));
}

fn offer(offers: bool) {
    if let Some(shelf) = SHELF.get() {
        shelf.offer(offers);
    }
}

/// They are let go of there.
unsafe extern "C" fn drops(_: Id, _: Id, dragging: Id) -> u64 {
    pooled(|| {
        offer(false);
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
    let mut installs = lock(&INSTALLS);
    let idle = installs.is_empty();
    installs.extend(files);
    if idle && !installs.is_empty() {
        std::thread::spawn(install_all);
    }
    drop(installs);
    soon(changed, null_mut());
}

fn install_all() {
    loop {
        // It stays there until it is installed, for the window to say so.
        let Some(file) = lock(&INSTALLS).first().cloned() else {
            return;
        };
        if let Err(why) = install_one(&file) {
            alert(&format!("{} is not installed: {why}", file_name(&file)));
        }
        lock(&INSTALLS).remove(0);
        soon(changed, null_mut());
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
    let name = path.file_stem().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// Something is to be shown otherwise.
unsafe extern "C" fn changed(_: *mut c_void) {
    pooled(refresh);
}

unsafe extern "C" fn resized(_: Id, _: Id, _: Id) {
    pooled(|| {
        if let Some(shelf) = SHELF.get() {
            shelf.arrange();
        }
    });
}

unsafe extern "C" fn searches(_: Id, _: Id, _: Id) {
    pooled(refresh);
}

/// Find was chosen.
unsafe extern "C" fn finds(_: Id, _: Id, _: Id) {
    if let Some(shelf) = SHELF.get() {
        let window = send!(shelf.search, c"window"; Id);
        send!(window, c"makeFirstResponder:", shelf.search => Id; bool);
    }
}

/// What is in the search field.
fn sought(shelf: &Shelf) -> String {
    let text = send!(shelf.search, c"stringValue"; Id);
    let text = send!(text, c"UTF8String"; *const c_char);
    if text.is_null() {
        return String::new();
    }
    // SAFETY: a string that is there as long as the text it is of.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_string_lossy().trim().to_lowercase()
}

/// The places in `apps` of those whose names have `sought` in them. Those that
/// start with it are first.
fn matches(apps: &[Shown], sought: &str) -> Vec<usize> {
    let name = |&place: &usize| apps[place].1.name.to_lowercase();
    let mut found: Vec<_> = (0..apps.len())
        .filter(|place| name(place).contains(sought))
        .collect();
    found.sort_by_key(|place| !name(place).starts_with(sought));
    found
}

/// Shows everything as it is now.
fn refresh() {
    let Some(shelf) = SHELF.get() else {
        return;
    };
    let sought = sought(shelf);
    let shown = lock(&SHOWN);
    let chosen = lock(&CHOSEN);
    let installs: Vec<_> = lock(&INSTALLS).iter().map(|file| file_name(file)).collect();
    let found = matches(&shown, &sought);
    let apps = found.iter().map(|&place| {
        let (launcher, label) = &shown[place];
        Tile {
            name: &label.name,
            icon: &label.icon,
            tag: i64::try_from(place).ok(),
            is_chosen: chosen.as_ref() == Some(launcher),
        }
    });
    let coming = installs.iter().map(|name| Tile {
        name,
        icon: &[],
        tag: None,
        is_chosen: false,
    });
    let tiles: Vec<_> = apps.chain(coming).collect();
    shelf.fill(&tiles);
    let none = format!("No app has \u{201c}{sought}\u{201d} in its name");
    let notice = if !tiles.is_empty() {
        None
    } else if shown.is_empty() {
        Some((
            "Getting Android ready",
            "The first start takes a little longer",
        ))
    } else {
        Some(("Nothing found", none.as_str()))
    };
    shelf.notice(notice, shown.is_empty());
    let is_up = UP.get().is_some();
    let (says, busy) = status(
        &lock(&OPENING),
        &installs,
        is_up,
        (found.len(), shown.len()),
    );
    shelf.say(&says, busy, is_up);
}

/// What the window says of all this, and whether something is being done.
fn status(
    opening: &[String],
    installs: &[String],
    is_up: bool,
    (found, apps): (usize, usize),
) -> (String, bool) {
    if let Some(name) = opening.last() {
        return (format!("Opening {name}\u{2026}"), true);
    }
    match installs {
        [] if !is_up => ("Starting Android\u{2026}".into(), true),
        [] if found < apps => (format!("{found} of {apps} apps"), false),
        [] if apps == 1 => ("1 app".into(), false),
        [] => (format!("{apps} apps"), false),
        [one] => (format!("Installing {one}\u{2026}"), true),
        [one, rest @ ..] => {
            let more = rest.len();
            (format!("Installing {one}, then {more} more\u{2026}"), true)
        }
    }
}

/// An app was clicked, or pressed without a mouse. One click chooses it.
unsafe extern "C" fn opens(_: Id, _: Id, button: Id) {
    let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let event = send!(mac, c"currentEvent"; Id);
    let place = usize::try_from(send!(button, c"tag"; i64)).ok();
    let app = place.and_then(|place| lock(&SHOWN).get(place).cloned());
    let Some((launcher, label)) = app else {
        return;
    };
    // Only a mouse's event has a count, and AppKit throws for others.
    let clicks = (send!(event, c"type"; u64) == MOUSE_UP).then(|| send!(event, c"clickCount"; i64));
    if clicks.is_none_or(|clicks| clicks == 2) {
        start(launcher.clone(), label);
    }
    let before = lock(&CHOSEN).replace(launcher.clone());
    if before.as_ref() != Some(&launcher) {
        // Not now: the button that was clicked would go.
        soon(changed, null_mut());
    }
}

/// Return was pressed: opens the app that was chosen, or the first found.
unsafe extern "C" fn opens_chosen(_: Id, _: Id, _: Id) {
    pooled(|| {
        let Some(shelf) = SHELF.get() else {
            return;
        };
        let sought = sought(shelf);
        let app = {
            let shown = lock(&SHOWN);
            let chosen = lock(&CHOSEN);
            let found = matches(&shown, &sought);
            let is_chosen = |&&place: &&usize| chosen.as_ref() == Some(&shown[place].0);
            let first = || found.first().filter(|_| !sought.is_empty());
            let place = found.iter().find(is_chosen).or_else(first);
            place.map(|&place| shown[place].clone())
        };
        if let Some((launcher, label)) = app {
            start(launcher, label);
        }
    });
}

/// Opens an app, and says so until it is.
fn start(launcher: Launcher, label: Label) {
    let Some(setup) = SETUP.get() else {
        return;
    };
    {
        let mut opening = lock(&OPENING);
        if opening.contains(&label.name) {
            return;
        }
        opening.push(label.name.clone());
    }
    soon(changed, null_mut());
    // It may copy files and run programs.
    std::thread::spawn(move || {
        let opened = open_app(setup, &launcher.package, &label);
        lock(&OPENING).retain(|name| *name != label.name);
        soon(changed, null_mut());
        if let Err(why) = opened {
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
    soon(changed, null_mut());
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
        let named = lock(&SHOWN).iter().all(|(_, label)| !label.icon.is_empty());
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
    let mut shown = lock(&SHOWN);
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
    fn a_search_finds_names_that_start_with_it_first() {
        let app = |name: &str| {
            let label = Label {
                name: name.into(),
                icon: Vec::new(),
            };
            (recall(&format!("{name}/Main")).remove(0), label)
        };
        let apps = [app("Alarm Clock"), app("Clock"), app("Files")];
        assert_eq!(matches(&apps, "clo"), [1, 0]);
        assert_eq!(matches(&apps, ""), [0, 1, 2]);
        assert!(matches(&apps, "x").is_empty());
    }

    #[test]
    fn the_status_is_what_matters_most() {
        let names = |names: &[&str]| {
            names
                .iter()
                .map(|&name| name.to_owned())
                .collect::<Vec<_>>()
        };
        let says = |opening: &[&str], installs: &[&str], up, apps: usize| {
            status(&names(opening), &names(installs), up, (apps.min(3), apps)).0
        };
        assert_eq!(says(&["A"], &["B"], true, 3), "Opening A\u{2026}");
        assert_eq!(says(&[], &["B"], true, 3), "Installing B\u{2026}");
        assert_eq!(
            says(&[], &["B", "C"], true, 3),
            "Installing B, then 1 more\u{2026}"
        );
        assert_eq!(says(&[], &[], false, 3), "Starting Android\u{2026}");
        assert_eq!(says(&[], &[], true, 1), "1 app");
        assert_eq!(says(&[], &[], true, 3), "3 apps");
        assert_eq!(says(&[], &[], true, 9), "3 of 9 apps");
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
