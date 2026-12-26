//! The controls around Android's screen: the menus and their shortcuts, and
//! the buttons in the window's title bar, much as Xcode's Simulator has them.
//!
//! What a phone has a button for reaches Android as that button
//! ([`Button`]), and Android decides what it does.

use std::ffi::{CStr, c_void};
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use super::case::Size;
use super::{
    ASK, Id, Rect, TITLE, Window, app, class, frame, listener, objc_msgSend, pooled,
    sel_registerName, selector, string, turned,
};
use crate::bundle;
use crate::input::{Button, Input};

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    static kCGColorSpaceSRGB: Id;
    fn CGColorSpaceCreateWithName(name: Id) -> Id;
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits: usize,
        row: usize,
        space: Id,
        info: u32,
    ) -> Id;
    fn CGBitmapContextCreateImage(context: Id) -> Id;
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    fn CGImageDestinationCreateWithURL(
        url: Id,
        kind: Id,
        count: usize,
        options: *const c_void,
    ) -> Id;
    fn CGImageDestinationAddImage(destination: Id, image: Id, properties: *const c_void);
    fn CGImageDestinationFinalize(destination: Id) -> bool;
}

#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {
    fn NSBeep();
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {}

/// What a control does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Quit,
    Press(Button),
    TurnLeft,
    TurnRight,
    SaveScreen,
    ShowFrame,
    Size(Size),
    OpenFront,
    MakeMacApp,
}

/// The keys that go with Command: `NSEventModifierFlagShift` and
/// `NSEventModifierFlagControl`.
const SHIFT: u64 = 1 << 17;
const CONTROL: u64 = 1 << 18;

/// A control: what it does, its name in the menu, and its key there, with
/// Command and others.
struct Control {
    does: Command,
    name: &'static CStr,
    key: &'static CStr,
    with: u64,
}

const fn control(does: Command, name: &'static CStr, key: &'static CStr, with: u64) -> Control {
    Control {
        does,
        name,
        key,
        with,
    }
}

/// The menus' controls. The arrow keys are `NSUpArrowFunctionKey` and those
/// after it. Those the Simulator has too have its keys.
const CONTROLS: [Control; 17] = [
    control(Command::Quit, c"Quit", c"q", 0),
    control(Command::OpenFront, c"Open App in New Window", c"n", 0),
    control(Command::MakeMacApp, c"Make Mac App", c"", 0),
    control(Command::SaveScreen, c"Save Screen", c"s", 0),
    control(Command::TurnLeft, c"Rotate Left", c"\u{f702}", 0),
    control(Command::TurnRight, c"Rotate Right", c"\u{f703}", 0),
    control(Command::Press(Button::Home), c"Home", c"h", SHIFT),
    control(Command::Press(Button::Back), c"Back", c"[", 0),
    control(
        Command::Press(Button::Recents),
        c"Recent Apps",
        c"h",
        SHIFT | CONTROL,
    ),
    control(Command::Press(Button::Power), c"Power", c"l", 0),
    control(
        Command::Press(Button::VolumeUp),
        c"Volume Up",
        c"\u{f700}",
        0,
    ),
    control(
        Command::Press(Button::VolumeDown),
        c"Volume Down",
        c"\u{f701}",
        0,
    ),
    control(Command::Press(Button::Mute), c"Mute", c"", 0),
    control(Command::ShowFrame, c"Show Frame", c"b", 0),
    control(Command::Size(Size::Small), c"Small", c"1", 0),
    control(Command::Size(Size::Medium), c"Medium", c"2", 0),
    control(Command::Size(Size::Large), c"Large", c"3", 0),
];
impl Command {
    /// Whether it is for an app too, and not only for the phone.
    fn is_for_apps(self) -> bool {
        use Button::{Back, Mute, VolumeDown, VolumeUp};
        matches!(
            self,
            Self::Quit
                | Self::MakeMacApp
                | Self::TurnRight
                | Self::Size(_)
                | Self::Press(Back | VolumeUp | VolumeDown | Mute)
        )
    }
}

/// The menus: their titles, and where in [`CONTROLS`] each ends. macOS gives
/// the first the app's name.
const MENUS: [(&CStr, usize); 4] = [
    (TITLE, 1),
    (c"File", 4),
    (c"Device", CONTROLS.len() - 4),
    (c"View", CONTROLS.len()),
];

/// The buttons in the title bar: what each does, its picture's name, and what
/// it says of itself.
const BUTTONS: [(Command, &CStr, &CStr); 3] = [
    (Command::Press(Button::Home), c"house", c"Home"),
    (Command::SaveScreen, c"camera", c"Save Screen"),
    (Command::TurnRight, c"rotate.right", c"Rotate Right"),
];

/// Those of an app's window, which is not held any way: it is wide or tall.
const APP_BUTTONS: [(Command, &CStr, &CStr); 2] = [
    (Command::Press(Button::Back), c"chevron.backward", c"Back"),
    (Command::TurnRight, c"rotate.right", ROTATE),
];
const ROTATE: &CStr = c"Rotate";

/// What hears of the controls, an Objective-C object by its address.
static TARGET: AtomicUsize = AtomicUsize::new(0);

/// What the controls act on. There is one window.
static ACTS_ON: OnceLock<(Arc<Window>, Arc<dyn Input>)> = OnceLock::new();

/// Has the controls act on `window` and `inputs`, from now on.
pub(super) fn act_on(window: Arc<Window>, inputs: Arc<dyn Input>) {
    // Once: `window::run` does not return if there is a window.
    let _ = ACTS_ON.set((window, inputs));
}

/// A control's action: `sender` has its place in [`CONTROLS`] for its tag.
unsafe extern "C" fn acts(_: Id, _: Id, sender: Id) {
    let tag = usize::try_from(send!(sender, c"tag"; i64)).ok();
    if let Some(control) = tag.and_then(|tag| CONTROLS.get(tag)) {
        act(control.does, sender);
    }
}

fn act(command: Command, sender: Id) {
    let Some((window, inputs)) = ACTS_ON.get() else {
        return;
    };
    let turn = |left| {
        if app::rotate() {
            return;
        }
        // Android may not have come so far.
        if let Some(ask) = ASK.get() {
            ask(turned().next(left));
        }
    };
    match command {
        Command::Quit => {
            let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(app, c"terminate:", std::ptr::null_mut() => Id; ());
        }
        Command::Press(button) => {
            inputs.button(button, true);
            inputs.button(button, false);
        }
        Command::ShowFrame => tick(sender, window.stage.toggle()),
        Command::Size(size) => {
            app::scale(size);
            let menu = send!(sender, c"menu"; Id);
            for other in [Size::Small, Size::Medium, Size::Large] {
                let tag = tag_of(Command::Size(other));
                let item = send!(menu, c"itemWithTag:", tag => i64; Id);
                tick(item, other == size);
            }
        }
        Command::OpenFront => app::open_front(),
        Command::MakeMacApp => app::make_mac_app(),
        Command::TurnLeft => turn(true),
        Command::TurnRight => turn(false),
        Command::SaveScreen => {
            let window = Arc::clone(window);
            // The thread that shows frames may wait for this one.
            std::thread::spawn(move || save_screen(&window));
        }
    }
}

/// Marks a menu's `item` as on or off.
fn tick(item: Id, on: bool) {
    send!(item, c"setState:", on.into() => i64; ());
}

fn tag_of(command: Command) -> i64 {
    let at = CONTROLS.iter().position(|control| control.does == command);
    i64::try_from(at.expect("in a menu too")).expect("few")
}

/// Gives the app its menus, and `window` its buttons.
pub(super) fn add(app: Id, window: Id) {
    let target = listener(c"BudwoodControls", &[(c"acts:", acts)]);
    let acts_on = selector(c"acts:");
    TARGET.store(target.expose_provenance(), Ordering::Relaxed);
    add_menus(app, target, acts_on);
    add_buttons(window, &BUTTONS);
}

/// Gives the `window` of an app its buttons. Gives the one for Back, which is
/// hidden: many apps quit if there is nothing to go back from.
pub(super) fn add_to_app(window: Id) -> Id {
    let back = add_buttons(window, &APP_BUTTONS)[0];
    send!(back, c"setHidden:", true => bool; ());
    back
}

fn add_menus(app: Id, target: Id, action: Id) {
    /// `NSEventModifierFlagCommand`.
    const COMMAND: u64 = 1 << 20;
    let bar = send!(class(c"NSMenu"), c"new"; Id);
    let mut from = 0;
    for (title, to) in MENUS {
        let menu = send!(class(c"NSMenu"), c"alloc"; Id);
        let menu = send!(menu, c"initWithTitle:", string(title) => Id; Id);
        let mut empty = true;
        for control in &CONTROLS[from..to] {
            let made = control.does == Command::MakeMacApp && bundle::is_own();
            if made || app::is_alone() && !control.does.is_for_apps() {
                continue;
            }
            empty = false;
            let name = match control.does {
                Command::TurnRight if app::is_alone() => ROTATE,
                _ => control.name,
            };
            let item = send!(
                menu,
                c"addItemWithTitle:action:keyEquivalent:",
                string(name) => Id,
                action => Id,
                string(control.key) => Id;
                Id
            );
            let keys = COMMAND | control.with;
            send!(item, c"setKeyEquivalentModifierMask:", keys => u64; ());
            send!(item, c"setTarget:", target => Id; ());
            send!(item, c"setTag:", tag_of(control.does) => i64; ());
            let on = match control.does {
                Command::ShowFrame => frame::is_shown(),
                Command::Size(size) => size == Size::chosen(),
                _ => false,
            };
            tick(item, on);
        }
        from = to;
        if empty {
            continue;
        }
        let item = send!(class(c"NSMenuItem"), c"new"; Id);
        send!(item, c"setSubmenu:", menu => Id; ());
        send!(bar, c"addItem:", item => Id; ());
    }
    send!(app, c"setMainMenu:", bar => Id; ());
}

fn add_buttons(window: Id, all: &[(Command, &CStr, &CStr)]) -> Vec<Id> {
    /// `NSLayoutAttributeRight`: beside the title, on that side.
    const RIGHT: i64 = 2;
    /// A button's side, in points.
    const SIDE: f64 = 28.0;
    let target: Id = std::ptr::with_exposed_provenance_mut(TARGET.load(Ordering::Relaxed));
    let action = selector(c"acts:");
    let area = |x: f64, width: f64| Rect {
        x,
        y: 0.0,
        width,
        height: SIDE,
    };
    let row = send!(class(c"NSView"), c"alloc"; Id);
    let mut right = 0.0;
    let mut buttons = Vec::new();
    for &(command, picture, says) in all {
        let image = send!(
            class(c"NSImage"),
            c"imageWithSystemSymbolName:accessibilityDescription:",
            string(picture) => Id,
            string(says) => Id;
            Id
        );
        let button = send!(
            class(c"NSButton"),
            c"buttonWithImage:target:action:",
            image => Id,
            target => Id,
            action => Id;
            Id
        );
        send!(button, c"setBordered:", false => bool; ());
        send!(button, c"setToolTip:", string(says) => Id; ());
        send!(button, c"setTag:", tag_of(command) => i64; ());
        send!(button, c"setFrame:", area(right, SIDE) => Rect; ());
        buttons.push(button);
        right += SIDE;
    }
    let row = send!(row, c"initWithFrame:", area(0.0, right + SIDE / 4.0) => Rect; Id);
    for &button in &buttons {
        send!(row, c"addSubview:", button => Id; ());
    }
    let bar = send!(class(c"NSTitlebarAccessoryViewController"), c"new"; Id);
    send!(bar, c"setView:", row => Id; ());
    send!(bar, c"setLayoutAttribute:", RIGHT => i64; ());
    send!(window, c"addTitlebarAccessoryViewController:", bar => Id; ());
    buttons
}

/// Saves what `window` shows on the desktop, and blinks as a camera does. It
/// beeps if it cannot.
fn save_screen(window: &Window) {
    let saved = window.picture().zip(std::env::home_dir());
    let saved = saved.is_some_and(|((pixels, size), home)| {
        let path = free_name(&home.join("Desktop"), &time());
        pooled(|| write_png(pixels, size, &path))
    });
    if saved {
        window.blink();
    } else {
        eprintln!("budwood: warning: cannot save the screen on the desktop");
        beep();
    }
}

/// Says that something cannot be done.
pub(super) fn beep() {
    // SAFETY: it takes nothing.
    unsafe { NSBeep() };
}

/// A name for a picture taken at `time` that nothing in `directory` has.
fn free_name(directory: &Path, time: &str) -> PathBuf {
    let name = |n: u32| match n {
        1 => directory.join(format!("Android {time}.png")),
        n => directory.join(format!("Android {time} ({n}).png")),
    };
    (1..)
        .map(name)
        .find(|path| !path.exists())
        .expect("one is free")
}

/// The time here, as macOS writes it in its screenshots' names.
fn time() -> String {
    // SAFETY: a `tm` is numbers and a pointer nothing here reads.
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: it takes nothing but a place that may be null.
    let now = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: both are valid.
    unsafe { libc::localtime_r(&raw const now, &raw mut local) };
    format!(
        "{}-{:02}-{:02} at {:02}.{:02}.{:02}",
        local.tm_year + 1900,
        local.tm_mon + 1,
        local.tm_mday,
        local.tm_hour,
        local.tm_min,
        local.tm_sec
    )
}

/// Writes `pixels`, red lowest, of a picture of `width` by `height` to a PNG
/// at `path`. Whether it could.
fn write_png(mut pixels: Vec<u32>, (width, height): (usize, usize), path: &Path) -> bool {
    /// `kCGImageAlphaNoneSkipLast`: the fourth byte means nothing.
    const NO_ALPHA: u32 = 5;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return false;
    };
    assert_eq!(pixels.len(), width * height);
    let url = send!(class(c"NSURL"), c"fileURLWithPath:", string(&path) => Id; Id);
    // SAFETY: a constant of the framework's.
    let space = unsafe { CGColorSpaceCreateWithName(kCGColorSpaceSRGB) };
    let data = pixels.as_mut_ptr().cast();
    // SAFETY: there are `height` rows of `width` pixels of 4 bytes, which
    // outlive the context.
    let context =
        unsafe { CGBitmapContextCreate(data, width, height, 8, 4 * width, space, NO_ALPHA) };
    // SAFETY: a context, or null, which makes no image.
    let image = unsafe { CGBitmapContextCreateImage(context) };
    // SAFETY: a URL, a type's name and no options.
    let file = unsafe { CGImageDestinationCreateWithURL(url, string(c"public.png"), 1, null()) };
    let written = !image.is_null() && !file.is_null() && {
        // SAFETY: both are there.
        unsafe { CGImageDestinationAddImage(file, image, null()) };
        // SAFETY: as above.
        unsafe { CGImageDestinationFinalize(file) }
    };
    for object in [file, image, context, space] {
        if !object.is_null() {
            // SAFETY: made above, and not used again.
            unsafe { super::CFRelease(object) };
        }
    }
    written
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn each_control_is_in_one_menu_and_no_two_share_a_key() {
        let keyed = CONTROLS.iter().filter(|c| !c.key.is_empty());
        let keys: BTreeSet<_> = keyed.clone().map(|c| (c.key, c.with)).collect();
        assert_eq!(keys.len(), keyed.count());
        for (at, control) in CONTROLS.iter().enumerate() {
            assert_eq!(usize::try_from(tag_of(control.does)), Ok(at));
        }
        assert!(MENUS.is_sorted_by_key(|menu| menu.1));
        for (command, ..) in BUTTONS.into_iter().chain(APP_BUTTONS) {
            tag_of(command);
        }
    }

    #[test]
    fn a_picture_is_saved_under_a_name_of_its_own() {
        let directory = std::env::temp_dir().join(format!("budwood-png-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let time = time();
        assert_eq!(time.len(), "2026-12-25 at 11.36.01".len());
        let first = free_name(&directory, &time);
        assert!(first.ends_with(format!("Android {time}.png")));
        assert!(pooled(|| write_png(vec![0xff_00_00_ff; 6], (3, 2), &first)));
        let png = std::fs::read(&first).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        // Its size.
        assert_eq!(png[16..24], [0, 0, 0, 3, 0, 0, 0, 2]);
        let second = free_name(&directory, &time);
        assert!(second.ends_with(format!("Android {time} (2).png")));
        let nowhere = directory.join("none/a.png");
        assert!(!pooled(|| write_png(vec![0], (1, 1), &nowhere)));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
