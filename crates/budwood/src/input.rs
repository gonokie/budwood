//! The touchscreen and keyboard Android has: the macOS window's mouse and
//! the Mac's keyboard.
//!
//! Android finds its input devices in `/dev/input`. budwood has two there: a
//! touchscreen as large as the display, which a finger touches where the
//! mouse presses, and up to two where the trackpad's gestures have them
//! (`gestures.rs`), and a keyboard with a PC's keys. What the window hears
//! ([`crate::window`]) is sent to them.
//!
//! A phone's buttons are a third device ([`Button`]). Game controllers are more,
//! while they are connected ([`crate::gamepad`]).
//!
//! A display besides the first has a touchscreen of its own
//! ([`Inputs::beside`]), and shares the rest. Android knows that they belong
//! together by the port both are connected to ([`ports`]).
//!
//! The Command key is macOS's own. Escape is Android's Back key.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use lx::fs::Tmpfs;
use lx::input::{ABS_MT_SLOT, Axis, Description, Device, Event, kind};
use lx::kernel::Kernel;

use crate::gamepad::{Pad, Pads};
use crate::layout::{self, Layout};
use crate::mac::{self, Looks};
use crate::text::{self, Edit, Text};

/// Where Android looks for input devices.
pub const DIRECTORY: &str = "/dev/input";
/// The devices' names in it.
const TOUCHSCREEN: &str = "event0";
const KEYBOARD: &str = "event1";
const BUTTONS: &str = "event2";

/// `BUS_HOST`: part of the device, not plugged in.
const BUS_HOST: u16 = 0x19;
/// `INPUT_PROP_DIRECT`: touched where it shows.
const DIRECT: u16 = 1;
/// Where Android reads which display a touchscreen on a port belongs to.
pub const PORTS_PATH: &str = "/vendor/etc/input-port-associations.xml";
/// How many places a touchscreen besides the first has along each side: the
/// display changes size, and the device cannot.
const FINE: i32 = 1 << 15;
/// `BTN_TOUCH`.
const BTN_TOUCH: u16 = 0x14a;
/// `ABS_MT_POSITION_X`, `ABS_MT_POSITION_Y` and `ABS_MT_TRACKING_ID`.
const POSITION_X: u16 = 0x35;
const POSITION_Y: u16 = 0x36;
const TRACKING_ID: u16 = 0x39;
/// `ABS_MT_TOOL_TYPE`, and its `MT_TOOL_FINGER` and `MT_TOOL_PALM`: Android
/// takes back what a touch did that turns out to be a palm's.
const TOOL: u16 = 0x37;
const FINGER: i32 = 0;
const PALM: i32 = 2;
/// The last ID a touch has, before they start again.
const LAST_ID: i32 = 0xffff;

/// The Mac's keys by their codes (`kVK_*`), and Linux's (`KEY_*`).
const KEYS: &[(u16, u16)] = &[
    // Letters.
    (0, 30),
    (1, 31),
    (2, 32),
    (3, 33),
    (4, 35),
    (5, 34),
    (6, 44),
    (7, 45),
    (8, 46),
    (9, 47),
    (11, 48),
    (12, 16),
    (13, 17),
    (14, 18),
    (15, 19),
    (16, 21),
    (17, 20),
    (31, 24),
    (32, 22),
    (34, 23),
    (35, 25),
    (37, 38),
    (38, 36),
    (40, 37),
    (45, 49),
    (46, 50),
    // Digits.
    (18, 2),
    (19, 3),
    (20, 4),
    (21, 5),
    (23, 6),
    (22, 7),
    (26, 8),
    (28, 9),
    (25, 10),
    (29, 11),
    // Punctuation: - = [ ] \ ; ' ` , . / and the key beside the left Shift.
    (27, 12),
    (24, 13),
    (33, 26),
    (30, 27),
    (42, 43),
    (41, 39),
    (39, 40),
    (50, 41),
    (43, 51),
    (47, 52),
    (44, 53),
    (10, 86),
    // The Yen and the underscore of a Japanese keyboard.
    (93, 124),
    (94, 89),
    // Return, Tab, Space, Delete, and Escape, which goes back.
    (36, 28),
    (48, 15),
    (49, 57),
    (51, 14),
    (53, 158),
    // Shift, Caps Lock, Option and Control, left and right.
    (56, 42),
    (60, 54),
    (57, 58),
    (58, 56),
    (61, 100),
    (59, 29),
    (62, 97),
    // The keypad: . * + / Enter - = and its digits.
    (65, 83),
    (67, 55),
    (69, 78),
    (75, 98),
    (76, 96),
    (78, 74),
    (81, 117),
    (82, 82),
    (83, 79),
    (84, 80),
    (85, 81),
    (86, 75),
    (87, 76),
    (88, 77),
    (89, 71),
    (91, 72),
    (92, 73),
    // F1 to F12.
    (122, 59),
    (120, 60),
    (99, 61),
    (118, 62),
    (96, 63),
    (97, 64),
    (98, 65),
    (100, 66),
    (101, 67),
    (109, 68),
    (103, 87),
    (111, 88),
    // Home, Page Up, forward Delete, End, Page Down and the arrows.
    (115, 102),
    (116, 104),
    (117, 111),
    (119, 107),
    (121, 109),
    (123, 105),
    (124, 106),
    (125, 108),
    (126, 103),
    // The volume keys, and Help, which is a PC's Insert.
    (74, 113),
    (73, 114),
    (72, 115),
    (114, 110),
];

/// A button of a phone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    /// Goes to the home screen.
    Home,
    /// Goes back.
    Back,
    /// Shows the apps used last.
    Recents,
    /// Turns the display off and on, and has a menu if held.
    Power,
    /// Makes sound louder.
    VolumeUp,
    /// Makes sound quieter.
    VolumeDown,
    /// Makes no sound, or sound again.
    Mute,
    /// Turns the display on, if it is off. No phone has it, but Android does.
    Wake,
}

impl Button {
    pub(crate) const ALL: [Self; 8] = [
        Self::Home,
        Self::Back,
        Self::Recents,
        Self::Power,
        Self::VolumeUp,
        Self::VolumeDown,
        Self::Mute,
        Self::Wake,
    ];

    /// Linux's key for it, which Android's `Generic.kl` gives that meaning.
    fn key(self) -> u16 {
        match self {
            Self::Home => 172,
            Self::Back => 158,
            Self::Recents => 580,
            Self::Power => 116,
            Self::VolumeUp => 115,
            Self::VolumeDown => 114,
            Self::Mute => 113,
            Self::Wake => 143,
        }
    }
}

/// What a window's mouse, trackpad and keys do things to.
pub trait Input: std::fmt::Debug + Send + Sync {
    /// `button` is pressed (`down`) or let go.
    fn button(&self, button: Button, down: bool);

    /// These fingers touch, or move there, and those that are none lift.
    fn fingers(&self, fingers: [Option<(i32, i32)>; 2]);

    /// Whether a finger touches.
    fn is_touched(&self) -> bool;

    /// The fingers lift, and Android takes back what they did.
    fn take_back(&self);

    /// The Mac's key `code` is pressed (`down`) or let go. A key it has no
    /// Linux key for does nothing, nor one that already is as it says. Caps
    /// Lock is `down` for as long as it is on, not as it is
    /// pressed.
    fn key(&self, code: u16, down: bool);

    /// Whether the Mac's key `code` is down.
    fn is_down(&self, code: u16) -> bool;

    /// Game controller `which` is held as `pad` says, or is not there.
    fn pad(&self, which: usize, pad: Option<Pad>);

    /// Lets go of everything, as when the window is no longer the one used.
    fn release(&self);

    /// The Mac's keys type what `layout` has from now on.
    fn types(&self, layout: Layout);

    /// The Mac has another time zone, or is light or dark now.
    fn looks(&self, looks: Looks);

    /// macOS writes `text` into the text field that has the keyboard, if one
    /// has.
    fn write(&self, text: &Text);

    /// The user chose this in the Edit menu.
    fn edit(&self, edit: Edit);

    /// The finger touches `x`, `y`, or moves there, and no other does.
    fn touch(&self, x: i32, y: i32) {
        self.fingers([Some((x, y)), None]);
    }

    /// The fingers lift, if any touch.
    fn lift(&self) {
        self.fingers([None; 2]);
    }
}

/// How many displays there may be besides the first: Android finds their
/// touchscreens as it starts.
pub(crate) const MOST: usize = 8;
/// The ID of the first of them.
pub(crate) const FIRST: i64 = 2;
/// What each of them is touched with, by its place.
static BESIDE: OnceLock<Vec<Inputs>> = OnceLock::new();

/// Makes what displays beside the first, which `main` is for, are touched with.
pub fn prepare(main: &Inputs) {
    // Their sizes are set once they are there.
    let beside = |id| main.beside(id, (1, 1));
    // There is one Android.
    let _ = BESIDE.set((FIRST..).take(MOST).map(beside).collect());
}

/// The IDs of those displays.
pub fn ids() -> impl Iterator<Item = i64> {
    (FIRST..).take(BESIDE.get().map_or(0, Vec::len))
}

/// Their touchscreens.
pub fn touchscreens() -> Vec<Arc<Device>> {
    let inputs = BESIDE.get().into_iter().flatten();
    inputs
        .map(|inputs| Arc::clone(inputs.touchscreen()))
        .collect()
}

/// The Mac's keys type what `layout` has from now on, on all displays.
pub(crate) fn types(layout: Layout) {
    if let Some(inputs) = BESIDE.get().and_then(|all| all.first()) {
        inputs.types(layout);
    }
}

/// What display `id` is touched with.
pub(crate) fn beside(id: i64) -> Option<&'static Inputs> {
    let place = usize::try_from(id - FIRST).ok()?;
    BESIDE.get()?.get(place)
}

/// The fingers on the touchscreen.
#[derive(Debug, Default)]
struct Touch {
    /// Where each is, while it touches.
    fingers: [Option<(i32, i32)>; 2],
    /// Which of them the device spoke of last.
    slot: usize,
}

/// The Mac's code of Caps Lock.
pub(crate) const CAPS_LOCK: u16 = 57;
/// `KEY_LEFTCTRL`.
const CONTROL: u16 = 29;
/// `KEY_CAPSLOCK`.
const KEY_CAPSLOCK: u16 = 58;

/// The keyboard's state, which all displays share.
#[derive(Debug, Default)]
struct Keys {
    /// The keys that are down, and the touchscreen of the display whose window
    /// heard each last.
    down: BTreeMap<u16, u16>,
    /// Whether Caps Lock is on.
    is_locked: bool,
    /// What they type, if macOS has said.
    layout: Option<Layout>,
    /// Who is told of that, once there is an Android.
    told: Option<Told>,
}

/// Who is told what the keys type.
#[derive(Debug)]
struct Told {
    kernel: Weak<Kernel>,
    /// [`DIRECTORY`] on the Mac.
    directory: PathBuf,
    /// Android's own map of a keyboard.
    generic: String,
}

impl Told {
    /// Has the map of `layout` be the keyboard's.
    fn provide(&self, layout: &Layout) {
        if let Some(kernel) = self.kernel.upgrade() {
            let map = layout::map(layout, &self.generic);
            kernel.provide_file(layout::PATH.as_bytes(), map.into_bytes().into());
        }
    }
}

/// The devices, and what is pressed on them.
#[derive(Debug)]
pub struct Inputs {
    touchscreen: Arc<Device>,
    keyboard: Arc<Device>,
    buttons: Arc<Device>,
    touch: Mutex<Touch>,
    next_id: AtomicI32,
    keys: Arc<Mutex<Keys>>,
    pads: Arc<Pads>,
    /// The number of the touchscreen, which tells these from those of the other
    /// displays.
    number: u16,
    /// The size of the display, if the touchscreen's is not that.
    size: Option<Mutex<(i32, i32)>>,
}

/// The port that display `id` is connected to, and its touchscreen.
fn port(id: i64) -> String {
    format!("budwood/{id}")
}

/// What [`PORTS_PATH`] says of the displays `ids`.
pub fn ports(ids: impl IntoIterator<Item = i64>) -> String {
    let port = |id| format!("<port display=\"{id}\" input=\"{}\"/>\n", port(id));
    let ports: String = ids.into_iter().map(port).collect();
    format!("<ports>\n{ports}</ports>\n")
}

fn touchscreen(path: &str, number: u16, last: (i32, i32), physical: String) -> Arc<Device> {
    let axis = |max: i32| Axis {
        min: 0,
        max,
        resolution: 0,
    };
    let has = Description {
        name: "budwood touchscreen".into(),
        physical,
        id: [BUS_HOST, 0, number, 1],
        properties: BTreeSet::from([DIRECT]),
        keys: BTreeSet::from([BTN_TOUCH]),
        axes: BTreeMap::from([
            (ABS_MT_SLOT, axis(1)),
            (POSITION_X, axis(last.0)),
            (POSITION_Y, axis(last.1)),
            (TOOL, axis(PALM)),
            (TRACKING_ID, axis(LAST_ID)),
        ]),
    };
    Device::new(path, has)
}

impl Touch {
    /// Makes what comes after in `happened` be of the finger `slot`.
    fn speak_of(&mut self, slot: usize, happened: &mut Vec<Event>) {
        if self.slot != slot {
            self.slot = slot;
            let slot = i32::try_from(slot).expect("one of two");
            happened.push((kind::ABS, ABS_MT_SLOT, slot));
        }
    }
}

impl Inputs {
    /// A keyboard, and a touchscreen of `width` by `height` pixels.
    pub fn new(width: u16, height: u16) -> Self {
        let description = |name: &str, product: u16| Description {
            name: name.to_owned(),
            id: [BUS_HOST, 0, product, 1],
            ..Description::default()
        };
        let last = (i32::from(width) - 1, i32::from(height) - 1);
        let keyboard = Description {
            keys: KEYS.iter().map(|&(_, key)| key).collect(),
            ..description("budwood keyboard", 2)
        };
        let buttons = Description {
            keys: Button::ALL.map(Button::key).into(),
            ..description("budwood buttons", 3)
        };
        let path = |name: &str| format!("{DIRECTORY}/{name}");
        Self {
            touchscreen: touchscreen(&path(TOUCHSCREEN), 1, last, String::new()),
            keyboard: Device::new(&path(KEYBOARD), keyboard),
            buttons: Device::new(&path(BUTTONS), buttons),
            touch: Mutex::default(),
            next_id: AtomicI32::new(0),
            keys: Arc::default(),
            pads: Arc::default(),
            number: 0,
            size: None,
        }
    }

    /// Those of display `id`, of `size`: a touchscreen of its own, and the
    /// rest of these.
    pub fn beside(&self, id: i64, size: (i32, i32)) -> Self {
        // The first display's devices are 0 to 2, and it is display 1.
        let number = u16::try_from(id + 1).expect("few displays");
        let path = format!("{DIRECTORY}/event{number}");
        let last = (FINE - 1, FINE - 1);
        Self {
            touchscreen: touchscreen(&path, number + 1, last, port(id)),
            keyboard: Arc::clone(&self.keyboard),
            buttons: Arc::clone(&self.buttons),
            touch: Mutex::default(),
            next_id: AtomicI32::new(0),
            keys: Arc::clone(&self.keys),
            pads: Arc::clone(&self.pads),
            number,
            size: Some(Mutex::new(size)),
        }
    }

    /// The display is of `size` now.
    pub fn resize(&self, size: (i32, i32)) {
        if let Some(now) = &self.size {
            *now.lock().unwrap_or_else(PoisonError::into_inner) = size;
        }
    }

    /// Where the touchscreen is touched by a finger at `x`, `y` on the
    /// display.
    fn on_device(&self, (x, y): (i32, i32)) -> (i32, i32) {
        let Some(size) = &self.size else {
            return (x, y);
        };
        let size = *size.lock().unwrap_or_else(PoisonError::into_inner);
        // The middle of the pixel.
        let along = |at: i32, side: i32| {
            let place = (2 * i64::from(at) + 1) * i64::from(FINE) / (2 * i64::from(side.max(1)));
            i32::try_from(place).map_or(FINE - 1, |place| place.clamp(0, FINE - 1))
        };
        (along(x, size.0), along(y, size.1))
    }

    /// Tells the Android at `root` that runs on `kernel` what the keys type,
    /// and which game controllers there are, from now on. `directory` is its
    /// [`DIRECTORY`] on the Mac.
    pub fn attach(&self, kernel: &Arc<Kernel>, root: &Path, directory: &Path) {
        self.pads.attach(kernel, directory.to_path_buf());
        // Without it there is none of budwood's either.
        let Ok(generic) = std::fs::read_to_string(root.join(layout::GENERIC)) else {
            return;
        };
        let told = Told {
            kernel: Arc::downgrade(kernel),
            directory: directory.to_path_buf(),
            generic,
        };
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(layout) = &keys.layout {
            told.provide(layout);
        }
        keys.told = Some(told);
    }

    /// The touchscreen alone.
    pub fn touchscreen(&self) -> &Arc<Device> {
        &self.touchscreen
    }

    /// The devices.
    pub fn devices(&self) -> [Arc<Device>; 3] {
        [&self.touchscreen, &self.keyboard, &self.buttons].map(Arc::clone)
    }

    /// The game controllers' devices. They are in no directory until they are
    /// connected.
    pub fn pads(&self) -> Vec<Arc<Device>> {
        self.pads.devices()
    }

    /// The app that these are for is gone, and what it knew of controllers.
    pub fn leave(&self) {
        self.release();
        self.pads.leave(self.number);
    }

    /// A file system for [`DIRECTORY`], with the devices' names in it for
    /// programs to find, and those of the touchscreens of the displays `ids`.
    pub fn directory(ids: impl IntoIterator<Item = i64>) -> io::Result<Arc<Tmpfs>> {
        let tmpfs = Tmpfs::new(0o755).map_err(|e| io::Error::other(format!("{e:?}")))?;
        let names = [TOUCHSCREEN, KEYBOARD, BUTTONS].map(str::to_owned);
        let others = ids.into_iter().map(|id| format!("event{}", id + 1));
        for name in names.into_iter().chain(others) {
            std::fs::write(tmpfs.host().join(name), [])?;
        }
        Ok(tmpfs)
    }
}

impl Input for Inputs {
    fn button(&self, button: Button, down: bool) {
        self.buttons.send(&[(kind::KEY, button.key(), down.into())]);
    }

    fn fingers(&self, fingers: [Option<(i32, i32)>; 2]) {
        let fingers = fingers.map(|finger| finger.map(|at| self.on_device(at)));
        // Every update leaves it consistent.
        let mut touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        if touch.fingers == fingers {
            return;
        }
        let touched = touch.fingers != [None; 2];
        let mut happened: Vec<Event> = Vec::new();
        for (slot, finger) in fingers.into_iter().enumerate() {
            let old = std::mem::replace(&mut touch.fingers[slot], finger);
            if old == finger {
                continue;
            }
            touch.speak_of(slot, &mut happened);
            if finger.is_none() {
                happened.push((kind::ABS, TRACKING_ID, -1));
            } else if old.is_none() {
                let id = self.next_id.fetch_add(1, Ordering::Relaxed) & LAST_ID;
                happened.push((kind::ABS, TRACKING_ID, id));
            }
            if let Some((x, y)) = finger {
                happened.push((kind::ABS, POSITION_X, x));
                happened.push((kind::ABS, POSITION_Y, y));
            }
        }
        let touches = fingers != [None; 2];
        if touches != touched {
            happened.push((kind::KEY, BTN_TOUCH, touches.into()));
        }
        self.touchscreen.send(&happened);
    }

    fn is_touched(&self) -> bool {
        let touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        touch.fingers != [None; 2]
    }

    fn take_back(&self) {
        let of_each = |tool: i32, of: [bool; 2]| {
            let mut touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
            let mut happened: Vec<Event> = Vec::new();
            for slot in (0..2).filter(|&slot| of[slot]) {
                touch.speak_of(slot, &mut happened);
                happened.push((kind::ABS, TOOL, tool));
            }
            if !happened.is_empty() {
                self.touchscreen.send(&happened);
            }
        };
        let touching = {
            let touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
            touch.fingers.map(|finger| finger.is_some())
        };
        of_each(PALM, touching);
        self.lift();
        of_each(FINGER, touching);
    }

    fn key(&self, code: u16, down: bool) {
        let Some(&(_, key)) = KEYS.iter().find(|&&(mac, _)| mac == code) else {
            return;
        };
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if key == KEY_CAPSLOCK {
            // Android turns it on or off each time it goes down.
            if std::mem::replace(&mut keys.is_locked, down) != down {
                self.keyboard.send(&[(kind::KEY, key, 1)]);
                self.keyboard.send(&[(kind::KEY, key, 0)]);
            }
            return;
        }
        let changed = if down {
            keys.down.insert(key, self.number).is_none()
        } else {
            keys.down.remove(&key).is_some()
        };
        if changed {
            self.keyboard.send(&[(kind::KEY, key, down.into())]);
        }
    }

    fn is_down(&self, code: u16) -> bool {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        KEYS.iter()
            .any(|&(mac, key)| mac == code && keys.down.contains_key(&key))
    }

    fn pad(&self, which: usize, pad: Option<Pad>) {
        self.pads.hold(self.number, which, pad);
    }

    fn looks(&self, looks: Looks) {
        mac::is(looks);
    }

    fn write(&self, text: &Text) {
        // There is one, whichever display it is on.
        text::write(text);
    }

    fn edit(&self, edit: Edit) {
        // A field has no use for keys that would do more, as in a terminal.
        if text::edit(edit) {
            return;
        }
        // Text that is only read, as on a web page.
        let name = match edit {
            Edit::Cut => return,
            Edit::Copy => "C",
            Edit::SelectAll => "A",
        };
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let layout = keys.layout.as_ref();
        let code = layout.and_then(|layout| layout::key(layout, name));
        let key = KEYS.iter().find(|&&(mac, _)| Some(mac) == code);
        if let Some(&(_, key)) = key {
            for (key, down) in [(CONTROL, 1), (key, 1), (key, 0), (CONTROL, 0)] {
                self.keyboard.send(&[(kind::KEY, key, down)]);
            }
        }
    }

    fn types(&self, layout: Layout) {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if keys.layout.as_ref() == Some(&layout) {
            return;
        }
        if let Some(told) = &keys.told {
            told.provide(&layout);
            // Android reads the map as it finds the keyboard, which it takes
            // for another then, with nothing held.
            let up = keys.down.keys().map(|&key| (kind::KEY, key, 0));
            let up: Vec<Event> = up.collect();
            if !up.is_empty() {
                self.keyboard.send(&up);
            }
            if keys.is_locked {
                self.keyboard.send(&[(kind::KEY, KEY_CAPSLOCK, 1)]);
                self.keyboard.send(&[(kind::KEY, KEY_CAPSLOCK, 0)]);
            }
            if let Some(kernel) = told.kernel.upgrade() {
                kernel.tell_replaced(&told.directory, KEYBOARD);
            }
            keys.down.clear();
            keys.is_locked = false;
        }
        keys.layout = Some(layout);
    }

    fn release(&self) {
        self.lift();
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        // Not those that another window has heard since.
        let own = keys
            .down
            .iter()
            .filter(|&(_, &number)| number == self.number);
        let up: Vec<Event> = own.map(|(&key, _)| (kind::KEY, key, 0)).collect();
        keys.down.retain(|_, &mut number| number != self.number);
        if !up.is_empty() {
            self.keyboard.send(&up);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device that keeps what happens to it: a second one of the same path,
    /// read as a program would.
    fn events(kernel: &Arc<Kernel>, path: &str) -> lx::input::Handle {
        kernel.open_input(path.as_bytes()).expect("a device")
    }

    fn read(open: &lx::input::Handle) -> Vec<Event> {
        let mut buf = [0; 24 * 32];
        let Ok(len) = open.read(&mut buf) else {
            return Vec::new();
        };
        let half = |at: usize| u16::from_le_bytes([buf[at], buf[at + 1]]);
        let word = |at: usize| i32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
        let events = (0..len).step_by(24);
        let all = events.map(|at| (half(at + 16), half(at + 18), word(at + 20)));
        // Without the reports.
        all.filter(|event| event.0 != kind::SYN).collect()
    }

    fn inputs() -> (Inputs, lx::input::Handle, lx::input::Handle) {
        let inputs = Inputs::new(1080, 2400);
        let kernel = Kernel::new();
        for device in inputs.devices() {
            kernel.add_input(device);
        }
        let touchscreen = events(&kernel, "/dev/input/event0");
        let keyboard = events(&kernel, "/dev/input/event1");
        (inputs, touchscreen, keyboard)
    }

    #[test]
    fn text_that_is_no_fields_is_copied_with_keys() {
        let (inputs, _, keyboard) = inputs();
        inputs.edit(Edit::Copy);
        assert_eq!(read(&keyboard), [], "it is not known which");
        let typed = Layout::all('a');
        let code = layout::key(&typed, "C").unwrap();
        let key = KEYS.iter().find(|key| key.0 == code).unwrap().1;
        inputs.types(typed);
        inputs.edit(Edit::Copy);
        let copies = [(1, 29, 1), (1, key, 1), (1, key, 0), (1, 29, 0)];
        assert_eq!(read(&keyboard), copies);
        inputs.edit(Edit::Cut);
        assert_eq!(read(&keyboard), [], "nor is it deleted");
        inputs.edit(Edit::SelectAll);
        assert_eq!(read(&keyboard).len(), 4);
    }

    #[test]
    fn a_finger_touches_moves_and_lifts() {
        let (inputs, touchscreen, keyboard) = inputs();
        inputs.lift();
        assert_eq!(read(&touchscreen), [], "it did not touch");
        let at = |x, y| [(3, 0x35, x), (3, 0x36, y)];
        for id in 0..2 {
            assert!(!inputs.is_touched());
            inputs.touch(5, 6);
            assert!(inputs.is_touched());
            let [x, y] = at(5, 6);
            assert_eq!(read(&touchscreen), [(3, 0x39, id), x, y, (1, 0x14a, 1)]);
            inputs.touch(5, 6);
            assert_eq!(read(&touchscreen), [], "where it was");
            inputs.touch(5, 7);
            assert_eq!(read(&touchscreen), at(5, 7));
            inputs.lift();
            assert_eq!(read(&touchscreen), [(3, 0x39, -1), (1, 0x14a, 0)]);
        }
        assert_eq!(read(&keyboard), []);
    }

    #[test]
    fn a_second_display_is_touched_on_its_own_screen() {
        let (inputs, touchscreen, keyboard) = inputs();
        let other = inputs.beside(2, (100, 50));
        assert_eq!(other.touchscreen().path(), b"/dev/input/event3");
        let kernel = Kernel::new();
        kernel.add_input(Arc::clone(other.touchscreen()));
        let its = events(&kernel, "/dev/input/event3");
        // EVIOCGPHYS: the port its display has too.
        let (len, port) = its.ioctl(2 << 30 | 32 << 16 | 0x4507, &[0; 32]).unwrap();
        assert_eq!((len, &port[..10]), (10, &b"budwood/2\0"[..]));
        let port = "<port display=\"2\" input=\"budwood/2\"/>";
        assert_eq!(ports([2]), format!("<ports>\n{port}\n</ports>\n"));
        // The middles of pixels, of 32768 along each side.
        let touched = |x, y| {
            other.touch(x, y);
            let happened = read(&its);
            let at = |code| happened.iter().find(|event| event.1 == code).unwrap().2;
            other.lift();
            read(&its);
            (at(0x35), at(0x36))
        };
        assert_eq!(touched(0, 0), (163, 327));
        assert_eq!(touched(99, 49), (32604, 32440));
        assert_eq!(touched(100, -1), (32767, 0), "past the edges");
        other.resize((200, 25));
        assert_eq!(touched(100, 12), (16465, 16384));
        assert_eq!(read(&touchscreen), [], "the first is left alone");
        // The keyboard is the same, and a key is down once.
        other.key(0, true);
        inputs.key(0, true);
        assert_eq!(read(&keyboard), [(1, 30, 1)]);
    }

    #[test]
    fn two_fingers_touch_and_what_they_did_is_taken_back() {
        let (inputs, touchscreen, _keyboard) = inputs();
        let (slot, id, tool, button) = (0x2f, 0x39, 0x37, 0x14a);
        let at = |x, y| [(3, 0x35, x), (3, 0x36, y)];
        inputs.fingers([Some((1, 2)), Some((3, 4))]);
        let ([a, b], [c, d]) = (at(1, 2), at(3, 4));
        let both = [(3, id, 0), a, b, (3, slot, 1), (3, id, 1), c, d];
        let both: Vec<_> = both.into_iter().chain([(1, button, 1)]).collect();
        assert_eq!(read(&touchscreen), both);
        // One moves past the edge.
        inputs.fingers([Some((-1, 2)), Some((3, 4))]);
        let [a, b] = at(-1, 2);
        assert_eq!(read(&touchscreen), [(3, slot, 0), a, b]);
        inputs.fingers([Some((-1, 2)), None]);
        assert_eq!(read(&touchscreen), [(3, slot, 1), (3, id, -1)]);
        inputs.take_back();
        let palm = [(3, slot, 0), (3, tool, 2), (3, id, -1), (1, button, 0)];
        let palm: Vec<_> = palm.into_iter().chain([(3, tool, 0)]).collect();
        assert_eq!(read(&touchscreen), palm);
        inputs.take_back();
        assert_eq!(read(&touchscreen), [], "nothing touches");
    }

    #[test]
    fn keys_go_down_and_up_once() {
        let (inputs, touchscreen, keyboard) = inputs();
        // A, and Escape, which is Back.
        for (mac, linux) in [(0, 30), (53, 158)] {
            assert!(!inputs.is_down(mac));
            inputs.key(mac, true);
            inputs.key(mac, true);
            assert!(inputs.is_down(mac));
            assert_eq!(read(&keyboard), [(1, linux, 1)]);
            inputs.key(mac, false);
            inputs.key(mac, false);
            assert_eq!(read(&keyboard), [(1, linux, 0)]);
        }
        // Command, and one no Mac has.
        for none in [55, 999] {
            inputs.key(none, true);
            assert!(!inputs.is_down(none));
        }
        assert_eq!(read(&keyboard), []);
        // Left for another window, everything is let go of.
        inputs.key(56, true);
        inputs.key(1, true);
        inputs.touch(1, 1);
        read(&keyboard);
        read(&touchscreen);
        inputs.release();
        assert_eq!(read(&keyboard), [(1, 31, 0), (1, 42, 0)]);
        assert_eq!(read(&touchscreen).len(), 2);
        assert!(!inputs.is_down(1) && !inputs.is_touched());
        inputs.release();
        assert_eq!(read(&keyboard), []);
    }

    #[test]
    fn caps_lock_is_tapped_as_it_changes() {
        let (inputs, _touchscreen, keyboard) = inputs();
        let tap = [(1, 58, 1), (1, 58, 0)];
        for on in [true, false, true] {
            inputs.key(CAPS_LOCK, on);
            assert_eq!(read(&keyboard), tap, "{on}");
            inputs.key(CAPS_LOCK, on);
            assert_eq!(read(&keyboard), [], "it is so already");
        }
        // It stays on, and other windows know.
        inputs.release();
        let other = inputs.beside(2, (100, 100));
        other.key(CAPS_LOCK, true);
        assert_eq!(read(&keyboard), []);
        other.key(CAPS_LOCK, false);
        assert_eq!(read(&keyboard), tap);
    }

    #[test]
    fn a_window_lets_go_of_its_own_keys_only() {
        let (inputs, _touchscreen, keyboard) = inputs();
        let others = [2, 3].map(|id| inputs.beside(id, (100, 100)));
        // S in the first, D in the second, and F in the first and then it.
        inputs.key(1, true);
        others[0].key(2, true);
        inputs.key(3, true);
        others[0].key(3, true);
        assert_eq!(read(&keyboard).len(), 3);
        others[1].release();
        assert_eq!(read(&keyboard), []);
        inputs.release();
        assert_eq!(read(&keyboard), [(1, 31, 0)]);
        assert!(inputs.is_down(2) && inputs.is_down(3), "of all windows");
        others[0].release();
        assert_eq!(read(&keyboard), [(1, 32, 0), (1, 33, 0)]);
    }

    #[test]
    fn a_button_is_pressed_and_let_go() {
        let kernel = Kernel::new();
        let inputs = Inputs::new(1080, 2400);
        for device in inputs.devices() {
            kernel.add_input(device);
        }
        let buttons = events(&kernel, "/dev/input/event2");
        for button in Button::ALL {
            inputs.button(button, true);
            inputs.button(button, false);
        }
        let keys = [172, 158, 580, 116, 115, 114, 113, 143];
        let pressed = keys.into_iter().flat_map(|key| [(1, key, 1), (1, key, 0)]);
        assert_eq!(read(&buttons), pressed.collect::<Vec<_>>());
    }

    #[test]
    fn every_key_is_there_once() {
        let macs: BTreeSet<u16> = KEYS.iter().map(|key| key.0).collect();
        let linux: BTreeSet<u16> = KEYS.iter().map(|key| key.1).collect();
        assert_eq!((macs.len(), linux.len()), (KEYS.len(), KEYS.len()));
        // What makes Android take it for a full keyboard: Q to P, A to L and
        // Z to M.
        let letters = (16..=25).chain(30..=38).chain(44..=50);
        assert!(letters.into_iter().all(|key| linux.contains(&key)));
    }

    #[test]
    fn programs_find_the_devices_by_name() {
        let directory = Inputs::directory([2]).unwrap();
        let names = std::fs::read_dir(directory.host()).unwrap();
        let mut names: Vec<_> = names.map(|name| name.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["event0", "event1", "event2", "event3"]);
        let (inputs, touchscreen, _) = inputs();
        let paths = inputs.devices().map(|device| device.path().to_vec());
        let all = [
            b"/dev/input/event0",
            b"/dev/input/event1",
            b"/dev/input/event2",
        ];
        assert_eq!(paths, all);
        // As large as the display: EVIOCGABS of each axis.
        for (axis, last) in [
            (0x35, 1079),
            (0x36, 2399),
            (0x2f, 1),
            (0x37, 2),
            (0x39, 0xffff),
        ] {
            let request = 2 << 30 | 24 << 16 | 0x45 << 8 | (0x40 + axis);
            let (_, info) = touchscreen.ioctl(request, &[0; 24]).unwrap();
            let word = |i: usize| i32::from_le_bytes(info[4 * i..4 * i + 4].try_into().unwrap());
            assert_eq!([word(1), word(2)], [0, last], "{axis:#x}");
        }
    }

    #[test]
    fn the_keyboard_is_found_again_when_it_types_something_else() {
        let (inputs, _, keyboard) = inputs();
        let root = Tmpfs::new(0o755).unwrap();
        let generic = root.host().join(layout::GENERIC);
        std::fs::create_dir_all(generic.parent().unwrap()).unwrap();
        std::fs::write(generic, "type FULL\n").unwrap();
        let kernel = Kernel::new();
        inputs.types(Layout::all('a'));
        inputs.attach(&kernel, root.host(), root.host());
        inputs.key(0, true);
        inputs.key(CAPS_LOCK, true);
        read(&keyboard);
        inputs.types(Layout::all('a'));
        assert_eq!(read(&keyboard), [], "the same");
        inputs.types(Layout::all('b'));
        let lock = [(1, 58, 1), (1, 58, 0)];
        assert_eq!(read(&keyboard), [(1, 30, 0), lock[0], lock[1]]);
        assert!(!inputs.is_down(0));
        inputs.key(CAPS_LOCK, true);
        assert_eq!(read(&keyboard), lock, "on again");
    }
}
