//! The controls around Android's screen: the menus and their shortcuts, and
//! the buttons in the window's title bar, much as Xcode's Simulator has them.
//!
//! What a phone has a button for reaches Android as that button
//! ([`Button`]), and Android decides what it does.

use std::ffi::{CStr, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use super::case::Size;
use super::{
    ASK, Id, Pixels, Point, Rect, TITLE, Window, app, blink, board, class, frame, listener,
    objc_msgSend, photo, pooled, sel_registerName, selector, soon, string, turned, writing,
};
use crate::bundle;
use crate::input::{Button, Input};
use crate::text::Edit;
use crate::{mac, text};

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
    Hide,
    HideOthers,
    ShowAll,
    /// Closes the window that is used.
    Close,
    Press(Button),
    TurnLeft,
    TurnRight,
    SaveScreen,
    /// Copies a picture of the screen, for other Mac apps.
    CopyScreen,
    ShowFrame,
    Size(Size),
    /// Has a menu of the sizes at the button.
    Sizes,
    OpenFront,
    MakeMacApp,
    /// Edits the text field that has the keyboard.
    Edit(Edit),
    /// Writes the text the Mac has copied into it.
    Paste,
    /// Has macOS show its emoji.
    Emoji,
    Minimize,
    /// Keeps the window over those of other Mac apps, or no longer.
    Float,
}

/// The keys that go with Command: `NSEventModifierFlagShift` and
/// `NSEventModifierFlagControl`.
const SHIFT: u64 = 1 << 17;
const CONTROL: u64 = 1 << 18;
/// `NSEventModifierFlagOption`.
const OPTION: u64 = 1 << 19;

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
const CONTROLS: [Control; 29] = [
    control(Command::Hide, c"Hide", c"h", 0),
    control(Command::HideOthers, c"Hide Others", c"h", OPTION),
    control(Command::ShowAll, c"Show All", c"", 0),
    control(Command::Quit, c"Quit", c"q", 0),
    control(Command::OpenFront, c"Open App in New Window", c"n", 0),
    control(Command::MakeMacApp, c"Make Mac App", c"", 0),
    control(Command::SaveScreen, c"Save Screen", c"s", 0),
    control(Command::Close, c"Close Window", c"w", 0),
    control(Command::Edit(Edit::Cut), c"Cut", c"x", 0),
    control(Command::Edit(Edit::Copy), c"Copy", c"c", 0),
    control(Command::Paste, c"Paste", c"v", 0),
    control(Command::Edit(Edit::SelectAll), c"Select All", c"a", 0),
    control(Command::CopyScreen, c"Copy Screen", c"c", SHIFT),
    control(Command::Emoji, c"Emoji & Symbols", c" ", CONTROL),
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
    control(Command::Minimize, c"Minimize", c"m", 0),
    control(Command::Float, c"Float on Top", c"", 0),
];

impl Command {
    /// Whether it would do something now.
    fn is_of_use(self) -> bool {
        match self {
            // It is of the phone's screen.
            Self::OpenFront => app::is_served() && app::is_shown().is_none(),
            Self::MakeMacApp => app::is_shown().is_some(),
            Self::SaveScreen | Self::CopyScreen => app::is_shown().unwrap_or(true),
            // Without a text field there is nothing to write them in.
            Self::Emoji | Self::Paste | Self::Edit(Edit::Cut) => text::is_wanted(),
            Self::TurnLeft | Self::TurnRight => {
                app::can_rotate().unwrap_or_else(|| ASK.get().is_some())
            }
            Self::Minimize | Self::Float | Self::Close => !key_window().is_null(),
            _ => true,
        }
    }

    /// Whether it is for an app too, and not only for the phone.
    fn is_for_apps(self) -> bool {
        use Button::{Back, Mute, VolumeDown, VolumeUp};
        matches!(
            self,
            Self::Quit
                | Self::Hide
                | Self::HideOthers
                | Self::ShowAll
                | Self::Close
                | Self::MakeMacApp
                | Self::Edit(_)
                | Self::Paste
                | Self::Emoji
                | Self::Minimize
                | Self::Float
                | Self::TurnRight
                | Self::SaveScreen
                | Self::CopyScreen
                | Self::Size(_)
                | Self::Press(Back | VolumeUp | VolumeDown | Mute)
        )
    }
}

const SIZE_ORDER: [Size; 3] = [Size::Small, Size::Medium, Size::Large];

/// The menus: their titles, and where in [`CONTROLS`] each ends. macOS gives
/// the first the app's name.
const MENUS: [(&CStr, usize); 6] = [
    (TITLE, 4),
    (c"File", 8),
    (c"Edit", 14),
    (c"Device", CONTROLS.len() - 6),
    (c"View", CONTROLS.len() - 2),
    (WINDOW, CONTROLS.len()),
];
/// The menu to which macOS adds the windows there are.
const WINDOW: &CStr = c"Window";

/// The buttons in the title bar: what each does, its picture's name, and what
/// it says of itself.
const BUTTONS: [(Command, &CStr, &CStr); 3] = [
    (Command::Press(Button::Home), c"house", c"Home"),
    (Command::SaveScreen, c"camera", c"Save Screen"),
    (Command::TurnRight, c"rotate.right", c"Rotate Right"),
];

/// Those of an app's window, which is not held any way: it is wide or tall.
const APP_BUTTONS: [(Command, &CStr, &CStr); 4] = [
    (Command::Press(Button::Back), c"chevron.backward", c"Back"),
    (Command::SaveScreen, c"camera", c"Save Screen"),
    (
        Command::Sizes,
        c"arrow.up.left.and.arrow.down.right",
        c"Size",
    ),
    (Command::TurnRight, c"rotate.right", ROTATE),
];
const ROTATE: &CStr = c"Rotate";
/// The tag of [`Command::Sizes`], which is in no menu.
const SIZES: i64 = -1;

/// What hears of the controls, an Objective-C object by its address.
static TARGET: AtomicUsize = AtomicUsize::new(0);

/// What the controls act on. There is one window.
static ACTS_ON: OnceLock<(Arc<Window>, Arc<dyn Input>)> = OnceLock::new();

/// Has the controls act on `window` and `inputs`, from now on.
pub(super) fn act_on(window: Arc<Window>, inputs: Arc<dyn Input>) {
    // Once: `window::run` does not return if there is a window.
    let _ = ACTS_ON.set((window, inputs));
}

/// Has the phone's window fit the screen it is on.
pub(super) fn refit() {
    if let Some((window, _)) = ACTS_ON.get() {
        window.stage.refit();
    }
}

/// What the controls' keys and buttons go to, once there is a window.
pub(super) fn inputs() -> Option<&'static dyn Input> {
    ACTS_ON.get().map(|(_, inputs)| &**inputs)
}

/// A control's action: `sender` has its place in [`CONTROLS`] for its tag.
unsafe extern "C" fn acts(_: Id, _: Id, sender: Id) {
    let tag = send!(sender, c"tag"; i64);
    if tag == SIZES {
        return act(Command::Sizes, sender);
    }
    let tag = usize::try_from(tag).ok();
    if let Some(control) = tag.and_then(|tag| CONTROLS.get(tag)) {
        act(control.does, sender);
    }
}

/// Whether the menus offer `item` now, which they ask as they open, and before
/// its key does anything.
unsafe extern "C" fn offers(_: Id, _: Id, item: Id) -> bool {
    let tag = usize::try_from(send!(item, c"tag"; i64)).ok();
    let Some(control) = tag.and_then(|tag| CONTROLS.get(tag)) else {
        return true;
    };
    if control.does == Command::Float {
        tick(item, floats(key_window()));
    }
    control.does.is_of_use()
}

/// The window that has the keyboard, or null.
fn key_window() -> Id {
    let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    send!(app, c"keyWindow"; Id)
}

/// `NSNormalWindowLevel` and `NSFloatingWindowLevel`.
const NORMAL: i64 = 0;
const FLOATING: i64 = 3;

/// Whether `window` is over those of other Mac apps.
fn floats(window: Id) -> bool {
    send!(window, c"level"; i64) == FLOATING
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
    let tell = |what: &CStr| {
        let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
        let none: Id = std::ptr::null_mut();
        send!(app, c"performSelector:withObject:", selector(what) => Id, none => Id; Id);
    };
    match command {
        Command::Quit => tell(c"terminate:"),
        Command::Hide => tell(c"hide:"),
        Command::HideOthers => tell(c"hideOtherApplications:"),
        Command::ShowAll => tell(c"unhideAllApplications:"),
        Command::Close => {
            // As if its button was clicked: that of the phone's quits.
            let close = send!(key_window(), c"standardWindowButton:", 0 => u64; Id);
            send!(close, c"performClick:", std::ptr::null_mut() => Id; ());
        }
        Command::Press(button) => {
            inputs.button(button, true);
            inputs.button(button, false);
        }
        Command::ShowFrame => tick(sender, window.stage.toggle()),
        Command::Size(size) => {
            app::scale(size);
            tick_sizes(size);
        }
        Command::Sizes => offer_sizes(sender),
        Command::OpenFront => app::open_front(),
        Command::MakeMacApp => app::make_mac_app(),
        Command::Edit(edit) => inputs.edit(edit),
        Command::Paste => match board::text_to_paste() {
            Ok(text) => {
                let view = send!(key_window(), c"firstResponder"; Id);
                writing::paste(view, text);
            }
            Err(why) => {
                eprintln!("budwood: cannot paste: {why}");
                beep();
            }
        },
        Command::Emoji => {
            let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            send!(app, c"orderFrontCharacterPalette:", sender => Id; ());
        }
        Command::Minimize => {
            send!(key_window(), c"performMiniaturize:", sender => Id; ());
        }
        Command::Float => {
            let window = key_window();
            let level = if floats(window) { NORMAL } else { FLOATING };
            send!(window, c"setLevel:", level => i64; ());
        }
        Command::TurnLeft => turn(true),
        Command::TurnRight => turn(false),
        Command::SaveScreen => take(window, save),
        Command::CopyScreen => take(window, |pixels, _| copy(pixels)),
    }
}

/// Marks a menu's `item` as on or off.
fn tick(item: Id, on: bool) {
    send!(item, c"setState:", on.into() => i64; ());
}

/// The sizes' items in the menu bar say which is chosen.
fn tick_sizes(chosen: Size) {
    let app = send!(class(c"NSApplication"), c"sharedApplication"; Id);
    let bar = send!(app, c"mainMenu"; Id);
    for i in 0..send!(bar, c"numberOfItems"; i64) {
        let item = send!(bar, c"itemAtIndex:", i => i64; Id);
        let menu = send!(item, c"submenu"; Id);
        for size in SIZE_ORDER {
            let tag = tag_of(Command::Size(size));
            let item = send!(menu, c"itemWithTag:", tag => i64; Id);
            tick(item, size == chosen);
        }
    }
}

/// Lets the user choose a size, in a menu under `button`.
fn offer_sizes(button: Id) {
    let menu = send!(send!(class(c"NSMenu"), c"new"; Id), c"autorelease"; Id);
    let target = std::ptr::with_exposed_provenance_mut(TARGET.load(Ordering::Relaxed));
    for size in SIZE_ORDER {
        let does = Command::Size(size);
        let control = CONTROLS.iter().find(|control| control.does == does);
        add_item(
            menu,
            control.expect("in a menu too"),
            target,
            selector(c"acts:"),
        );
    }
    // Below it: a button counts down from its top.
    let at = Point {
        x: 0.0,
        y: send!(button, c"bounds"; Rect).height + 4.0,
    };
    send!(
        menu,
        c"popUpMenuPositioningItem:atLocation:inView:",
        std::ptr::null_mut() => Id,
        at => Point,
        button => Id;
        bool
    );
}

fn tag_of(command: Command) -> i64 {
    if command == Command::Sizes {
        return SIZES;
    }
    let at = CONTROLS.iter().position(|control| control.does == command);
    i64::try_from(at.expect("in a menu too")).expect("few")
}

/// Gives the app its menus, and `window` its buttons.
pub(super) fn add(app: Id, window: Id) {
    let target = listener(
        c"BudwoodControls",
        &[
            (c"acts:", acts),
            (c"cut:", acts),
            (c"copy:", acts),
            (c"paste:", acts),
            (c"selectAll:", acts),
        ],
    );
    let asks = selector(c"validateMenuItem:");
    let offers = offers as *const c_void;
    // SAFETY: the method takes an object and returns whether, as its type says.
    unsafe { app::class_addMethod(class(c"BudwoodControls"), asks, offers, c"B@:@".as_ptr()) };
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

/// Adds `control` to `menu`.
fn add_item(menu: Id, control: &Control, target: Id, action: Id) {
    /// `NSEventModifierFlagCommand`.
    const COMMAND: u64 = 1 << 20;
    let name = match control.does {
        Command::TurnRight if app::is_alone() => ROTATE,
        _ => control.name,
    };
    // macOS knows these by their actions: only what it knows for pasting may read
    // the clipboard without a question.
    let action = match control.does {
        Command::Edit(Edit::Cut) => selector(c"cut:"),
        Command::Edit(Edit::Copy) => selector(c"copy:"),
        Command::Edit(Edit::SelectAll) => selector(c"selectAll:"),
        Command::Paste => selector(c"paste:"),
        _ => action,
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

fn add_menus(app: Id, target: Id, action: Id) {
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
            add_item(menu, control, target, action);
        }
        from = to;
        if empty {
            continue;
        }
        let item = send!(class(c"NSMenuItem"), c"new"; Id);
        send!(item, c"setSubmenu:", menu => Id; ());
        send!(bar, c"addItem:", item => Id; ());
        if title == WINDOW {
            send!(app, c"setWindowsMenu:", menu => Id; ());
        }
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
    // The window has the one now, which has the other.
    send!(row, c"release"; ());
    send!(bar, c"release"; ());
    buttons
}

/// Has `uses` do something with a picture of what is shown in the window that is
/// used, and with what that is called. It blinks then as a camera does, or beeps
/// if that cannot be done.
fn take(window: &Arc<Window>, uses: fn(Pixels, &str) -> bool) {
    let done = move |pixels: Option<Pixels>, name: &str, layer| {
        if pixels.is_some_and(|pixels| uses(pixels, name)) {
            blink(layer);
        } else {
            eprintln!("budwood: warning: cannot take a picture of the screen");
            beep();
        }
    };
    // The thread that shows frames may wait for this one. And for a file macOS
    // may ask the user.
    if let Some((name, picture)) = app::picture() {
        std::thread::spawn(move || {
            let (pixels, layer) = picture();
            done(pixels, &name, layer);
        });
    } else {
        let window = Arc::clone(window);
        std::thread::spawn(move || done(window.picture(), "Android", window.stage.layer));
    }
}

/// Saves a picture of what `name` shows where macOS saves its own, which is on
/// the desktop unless the user chose another place. Whether it could.
fn save((pixels, size): Pixels, name: &str) -> bool {
    let desktop = || Some(std::env::home_dir()?.join("Desktop"));
    let Some(directory) = mac::screenshots().or_else(desktop) else {
        return false;
    };
    let path = free_name(&directory, name, &time());
    photo::png(pixels, size).is_some_and(|png| std::fs::write(path, png).is_ok())
}

/// Copies a picture, for other Mac apps to paste. Whether it could.
fn copy((pixels, size): Pixels) -> bool {
    unsafe extern "C" fn put(png: *mut c_void) {
        // SAFETY: `copy` made it for this alone.
        let png = unsafe { Box::from_raw(png.cast::<Vec<u8>>()) };
        pooled(|| {
            let data = send!(
                class(c"NSData"),
                c"dataWithBytes:length:",
                png.as_ptr() => *const u8,
                png.len() => usize;
                Id
            );
            let board = send!(class(c"NSPasteboard"), c"generalPasteboard"; Id);
            send!(board, c"clearContents"; i64);
            send!(board, c"setData:forType:", data => Id, string(photo::PNG) => Id; bool);
        });
    }
    let png = photo::png(pixels, size);
    // The main thread has what is copied.
    png.map(|png| soon(put, Box::into_raw(Box::new(png)).cast()))
        .is_some()
}

/// Says that something cannot be done.
pub(super) fn beep() {
    // SAFETY: it takes nothing.
    unsafe { NSBeep() };
}

/// A name for a picture of what `of` showed at `time` that nothing in
/// `directory` has.
fn free_name(directory: &Path, of: &str, time: &str) -> PathBuf {
    // An app may have any name, and a file not.
    let of = of.replace(['/', ':', '\0'], "-");
    let of = of.trim_start_matches('.');
    let name = |n: u32| match n {
        1 => directory.join(format!("{of} {time}.png")),
        n => directory.join(format!("{of} {time} ({n}).png")),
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
    fn any_apps_name_can_be_a_pictures() {
        let nowhere = Path::new("/nowhere");
        let name = |of| free_name(nowhere, of, "now");
        assert_eq!(name("Clock"), nowhere.join("Clock now.png"));
        assert_eq!(name("../a/b: c"), nowhere.join("-a-b- c now.png"));
    }

    #[test]
    fn a_picture_is_saved_under_a_name_of_its_own() {
        let directory = std::env::temp_dir().join(format!("budwood-png-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let time = time();
        assert_eq!(time.len(), "2026-12-25 at 11.36.01".len());
        let first = free_name(&directory, "Android", &time);
        assert!(first.ends_with(format!("Android {time}.png")));
        let png = photo::png(vec![0xff_00_00_ff; 6], (3, 2)).unwrap();
        std::fs::write(&first, &png).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        // Its size.
        assert_eq!(png[16..24], [0, 0, 0, 3, 0, 0, 0, 2]);
        let second = free_name(&directory, "Android", &time);
        assert!(second.ends_with(format!("Android {time} (2).png")));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
