//! The touchscreen and keyboard Android has: the macOS window's mouse and
//! the Mac's keyboard.
//!
//! Android finds its input devices in `/dev/input`. budwood has two there: a
//! touchscreen as large as the display, which one finger touches where the
//! mouse presses, and a keyboard with a PC's keys. What the window hears
//! ([`crate::window`]) is sent to them.
//!
//! The Command key is macOS's own. Escape is Android's Back key.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use lx::fs::Tmpfs;
use lx::input::{ABS_MT_SLOT, Axis, Description, Device, Event, kind};

/// Where Android looks for input devices.
pub const DIRECTORY: &str = "/dev/input";
/// The devices' names in it.
const TOUCHSCREEN: &str = "event0";
const KEYBOARD: &str = "event1";

/// `BUS_HOST`: part of the device, not plugged in.
const BUS_HOST: u16 = 0x19;
/// `INPUT_PROP_DIRECT`: touched where it shows.
const DIRECT: u16 = 1;
/// `BTN_TOUCH`.
const BTN_TOUCH: u16 = 0x14a;
/// `ABS_MT_POSITION_X`, `ABS_MT_POSITION_Y` and `ABS_MT_TRACKING_ID`.
const POSITION_X: u16 = 0x35;
const POSITION_Y: u16 = 0x36;
const TRACKING_ID: u16 = 0x39;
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

/// The devices, and what is pressed on them.
#[derive(Debug)]
pub struct Inputs {
    touchscreen: Arc<Device>,
    keyboard: Arc<Device>,
    /// Where the finger is, while it touches.
    touch: Mutex<Option<(i32, i32)>>,
    next_id: AtomicI32,
    keys: Mutex<BTreeSet<u16>>,
}

impl Inputs {
    /// A keyboard, and a touchscreen of `width` by `height` pixels.
    pub fn new(width: u16, height: u16) -> Self {
        let axis = |max: i32| Axis {
            min: 0,
            max,
            resolution: 0,
        };
        let description = |name: &str, product: u16| Description {
            name: name.to_owned(),
            id: [BUS_HOST, 0, product, 1],
            ..Description::default()
        };
        let touchscreen = Description {
            properties: BTreeSet::from([DIRECT]),
            keys: BTreeSet::from([BTN_TOUCH]),
            axes: BTreeMap::from([
                (ABS_MT_SLOT, axis(0)),
                (POSITION_X, axis(i32::from(width) - 1)),
                (POSITION_Y, axis(i32::from(height) - 1)),
                (TRACKING_ID, axis(LAST_ID)),
            ]),
            ..description("budwood touchscreen", 1)
        };
        let keyboard = Description {
            keys: KEYS.iter().map(|&(_, key)| key).collect(),
            ..description("budwood keyboard", 2)
        };
        let path = |name: &str| format!("{DIRECTORY}/{name}");
        Self {
            touchscreen: Device::new(&path(TOUCHSCREEN), touchscreen),
            keyboard: Device::new(&path(KEYBOARD), keyboard),
            touch: Mutex::default(),
            next_id: AtomicI32::new(0),
            keys: Mutex::default(),
        }
    }

    /// The devices.
    pub fn devices(&self) -> [Arc<Device>; 2] {
        [Arc::clone(&self.touchscreen), Arc::clone(&self.keyboard)]
    }

    /// A file system for [`DIRECTORY`], with the devices' names in it for
    /// programs to find.
    pub fn directory() -> io::Result<Arc<Tmpfs>> {
        let tmpfs = Tmpfs::new(0o755).map_err(|e| io::Error::other(format!("{e:?}")))?;
        for name in [TOUCHSCREEN, KEYBOARD] {
            std::fs::write(tmpfs.host().join(name), [])?;
        }
        Ok(tmpfs)
    }

    /// The finger touches `x`, `y`, or moves there.
    pub fn touch(&self, x: i32, y: i32) {
        // Every update leaves it consistent.
        let mut touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        if *touch == Some((x, y)) {
            return;
        }
        let mut happened: Vec<Event> = Vec::new();
        let fresh = touch.is_none();
        if fresh {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) & LAST_ID;
            happened.push((kind::ABS, TRACKING_ID, id));
        }
        happened.push((kind::ABS, POSITION_X, x));
        happened.push((kind::ABS, POSITION_Y, y));
        if fresh {
            happened.push((kind::KEY, BTN_TOUCH, 1));
        }
        *touch = Some((x, y));
        self.touchscreen.send(&happened);
    }

    /// Whether the finger touches.
    pub fn is_touched(&self) -> bool {
        let touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        touch.is_some()
    }

    /// The finger lifts, if it touches.
    pub fn lift(&self) {
        let mut touch = self.touch.lock().unwrap_or_else(PoisonError::into_inner);
        if touch.take().is_some() {
            let up = [(kind::ABS, TRACKING_ID, -1), (kind::KEY, BTN_TOUCH, 0)];
            self.touchscreen.send(&up);
        }
    }

    /// The Mac's key `code` is pressed (`down`) or let go. A key it has no
    /// Linux key for does nothing, nor one that already is as it says.
    pub fn key(&self, code: u16, down: bool) {
        let Some(&(_, key)) = KEYS.iter().find(|&&(mac, _)| mac == code) else {
            return;
        };
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let changed = if down {
            keys.insert(key)
        } else {
            keys.remove(&key)
        };
        if changed {
            self.keyboard.send(&[(kind::KEY, key, down.into())]);
        }
    }

    /// Whether the Mac's key `code` is down.
    pub fn is_down(&self, code: u16) -> bool {
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        KEYS.iter()
            .any(|&(mac, key)| mac == code && keys.contains(&key))
    }

    /// Lets go of everything, as when the window is no longer the one used.
    pub fn release(&self) {
        self.lift();
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let up: Vec<Event> = keys.iter().map(|&key| (kind::KEY, key, 0)).collect();
        keys.clear();
        if !up.is_empty() {
            self.keyboard.send(&up);
        }
    }
}
