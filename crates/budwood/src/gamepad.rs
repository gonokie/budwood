//! The game controllers Android has: those that are connected to the Mac.
//!
//! Each is an input device in `/dev/input` ([`crate::input`]) with the buttons
//! and sticks that Android asks of a controller. It is there only while its
//! controller is connected, as games hide what is to be touched, and ask for a
//! controller's buttons, when there is one.
//!
//! macOS tells each Mac app of the controllers (`window/pads.rs`). One is
//! there while any of them knows it, and what the app that is used says of it
//! goes.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use lx::input::{Axis, Description, Device, Event, kind};
use lx::kernel::Kernel;

use crate::input::{DIRECTORY, FIRST, MOST as DISPLAYS};

/// How many there may be at once.
pub const MOST: usize = 4;

/// `BUS_USB`: not part of the device.
const BUS_USB: u16 = 3;
/// How far a stick goes from its middle, and a trigger from its rest.
pub const FAR: i32 = 32767;

/// A controller's buttons, as [`Pad::held`] has them from its lowest bit on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "they are named as on a controller")]
pub enum Button {
    A,
    B,
    X,
    Y,
    LeftShoulder,
    RightShoulder,
    Select,
    Start,
    LeftStick,
    RightStick,
    Up,
    Down,
    Left,
    Right,
}

/// Linux's keys (`BTN_*`) for the buttons that are no directions, in
/// [`Button`]'s order. Android's `Generic.kl` gives them that meaning.
const KEYS: [u16; 10] = [304, 305, 307, 308, 310, 311, 314, 315, 317, 318];

/// The axes: `ABS_X` and `ABS_Y` are the left stick's, `ABS_Z` and `ABS_RZ` the
/// right one's, `ABS_BRAKE` and `ABS_GAS` the triggers', and `ABS_HAT0X` and
/// `ABS_HAT0Y` the directions'.
const X: u16 = 0;
const Y: u16 = 1;
const Z: u16 = 2;
const RZ: u16 = 5;
const GAS: u16 = 9;
const BRAKE: u16 = 10;
const HAT_X: u16 = 0x10;
const HAT_Y: u16 = 0x11;

/// How a controller is held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pad {
    /// The buttons that are down, a bit for each [`Button`].
    pub held: u32,
    /// Where the left stick is: to the right, and down, up to [`FAR`].
    pub left: (i32, i32),
    /// Where the right one is.
    pub right: (i32, i32),
    /// How far the left and the right trigger are pulled, up to [`FAR`].
    pub pulled: (i32, i32),
}

impl Pad {
    /// It, with `button` down too.
    #[must_use]
    pub fn with(self, button: Button) -> Self {
        let held = self.held | 1 << button as u32;
        Self { held, ..self }
    }

    fn has(&self, button: Button) -> bool {
        self.held >> button as u32 & 1 != 0
    }

    /// Everything it has, as events.
    fn events(&self) -> Vec<Event> {
        let key = |(place, &key): (usize, &u16)| {
            let is_down = self.held >> place & 1 != 0;
            (kind::KEY, key, i32::from(is_down))
        };
        let along = |back, on| i32::from(self.has(on)) - i32::from(self.has(back));
        let axes = [
            (X, self.left.0),
            (Y, self.left.1),
            (Z, self.right.0),
            (RZ, self.right.1),
            (BRAKE, self.pulled.0),
            (GAS, self.pulled.1),
            (HAT_X, along(Button::Left, Button::Right)),
            (HAT_Y, along(Button::Up, Button::Down)),
        ];
        let axis = |(axis, value): (u16, i32)| {
            let Axis { min, max, .. } = range(axis);
            (kind::ABS, axis, value.clamp(min, max))
        };
        let keys = KEYS.iter().enumerate().map(key);
        keys.chain(axes.into_iter().map(axis)).collect()
    }
}

fn range(axis: u16) -> Axis {
    let (min, max) = match axis {
        BRAKE | GAS => (0, FAR),
        HAT_X | HAT_Y => (-1, 1),
        _ => (-FAR, FAR),
    };
    Axis {
        min,
        max,
        resolution: 0,
    }
}

/// The name of controller `which` in [`DIRECTORY`], after those of the
/// displays' touchscreens.
fn name(which: usize) -> String {
    // The first display's devices are 0 to 2.
    let first = usize::try_from(FIRST).expect("small") + 1 + DISPLAYS;
    format!("event{}", first + which)
}

fn device(which: usize) -> Arc<Device> {
    let product = u16::try_from(which).expect("few") + 0x10;
    let axes = [X, Y, Z, RZ, GAS, BRAKE, HAT_X, HAT_Y];
    let has = Description {
        name: "budwood controller".into(),
        id: [BUS_USB, 0, product, 1],
        keys: KEYS.into(),
        axes: axes.map(|axis| (axis, range(axis))).into(),
        ..Description::default()
    };
    Device::new(&format!("{DIRECTORY}/{}", name(which)), has)
}

/// Who is told that one is there.
#[derive(Debug)]
struct Told {
    kernel: Weak<Kernel>,
    /// [`DIRECTORY`] on the Mac.
    directory: PathBuf,
}

impl Told {
    /// Controller `which` is there now, or no longer.
    fn tell(&self, which: usize, is_there: bool) {
        let name = name(which);
        let path = self.directory.join(&name);
        let done = if is_there {
            std::fs::write(path, [])
        } else {
            std::fs::remove_file(path)
        };
        if let Err(e) = done {
            eprintln!("budwood: cannot tell Android of a controller: {e}");
        } else if let Some(kernel) = self.kernel.upgrade() {
            kernel.tell_entry(&self.directory, &name, is_there);
        }
    }
}

/// One there may be.
#[derive(Debug)]
struct Slot {
    device: Arc<Device>,
    /// The numbers of the displays whose apps know it.
    known: BTreeSet<u16>,
    /// The one that said last how it is held.
    user: u16,
    pad: Pad,
}

impl Slot {
    /// It is held as `pad` says, says `number`.
    fn hold(&mut self, number: u16, pad: Pad) {
        // One that is left lets go of what it held, not of what another holds.
        if pad == Pad::default() && self.user != number {
            return;
        }
        self.user = number;
        let before = self.pad.events();
        let now = pad.events().into_iter().zip(before);
        let changed: Vec<Event> = now
            .filter(|(now, old)| now != old)
            .map(|(e, _)| e)
            .collect();
        self.pad = pad;
        if !changed.is_empty() {
            self.device.send(&changed);
        }
    }
}

#[derive(Debug)]
struct State {
    slots: [Slot; MOST],
    /// Once there is an Android.
    told: Option<Told>,
}

/// The controllers, which all displays share.
#[derive(Debug)]
pub(crate) struct Pads(Mutex<State>);

impl Default for Pads {
    fn default() -> Self {
        let slot = |which| Slot {
            device: device(which),
            known: BTreeSet::new(),
            user: 0,
            pad: Pad::default(),
        };
        Self(Mutex::new(State {
            slots: std::array::from_fn(slot),
            told: None,
        }))
    }
}

impl Pads {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves it consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Their devices, connected or not.
    pub(crate) fn devices(&self) -> Vec<Arc<Device>> {
        let state = self.state();
        let devices = state.slots.iter().map(|slot| Arc::clone(&slot.device));
        devices.collect()
    }

    /// The Android that runs on `kernel` is told of them from now on.
    /// `directory` is its [`DIRECTORY`] on the Mac.
    pub(crate) fn attach(&self, kernel: &Arc<Kernel>, directory: PathBuf) {
        let mut state = self.state();
        let told = Told {
            kernel: Arc::downgrade(kernel),
            directory,
        };
        for (which, slot) in state.slots.iter().enumerate() {
            if !slot.known.is_empty() {
                told.tell(which, true);
            }
        }
        state.told = Some(told);
    }

    /// The app on the display with `number` has controller `which` held as
    /// `pad` says, or knows of none there.
    pub(crate) fn hold(&self, number: u16, which: usize, pad: Option<Pad>) {
        let mut state = self.state();
        let State { slots, told } = &mut *state;
        let Some(slot) = slots.get_mut(which) else {
            return;
        };
        let was = !slot.known.is_empty();
        if pad.is_some() {
            slot.known.insert(number);
        } else {
            slot.known.remove(&number);
        }
        let is = !slot.known.is_empty();
        if is
            && !was
            && let Some(told) = told
        {
            told.tell(which, true);
        }
        slot.hold(number, pad.unwrap_or_default());
        if was
            && !is
            && let Some(told) = told
        {
            told.tell(which, false);
        }
    }

    /// The app on the display with `number` is gone.
    pub(crate) fn leave(&self, number: u16) {
        for which in 0..MOST {
            self.hold(number, which, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use lx::fs::Tmpfs;
    use lx::input::Handle;

    use super::*;

    /// The events there are to be read, but for those that end a report.
    fn read(handle: &Handle) -> Vec<Event> {
        let mut buf = [0; 24 * 64];
        let len = handle.read(&mut buf).unwrap_or(0);
        let short = |e: &[u8], at: usize| u16::from_le_bytes([e[at], e[at + 1]]);
        let event = |e: &[u8]| {
            let value = i32::from_le_bytes(e[20..24].try_into().unwrap());
            (short(e, 16), short(e, 18), value)
        };
        let all = buf[..len].chunks(24).map(event);
        all.filter(|event| event.0 != kind::SYN).collect()
    }

    fn there(directory: &Tmpfs) -> Vec<String> {
        let names = std::fs::read_dir(directory.host()).unwrap();
        let name = |name: std::io::Result<std::fs::DirEntry>| name.unwrap().file_name();
        let mut names: Vec<_> = names.map(|n| name(n).into_string().unwrap()).collect();
        names.sort();
        names
    }

    fn pads() -> (Pads, Arc<Kernel>, Handle) {
        let (pads, kernel) = (Pads::default(), Kernel::new());
        for device in pads.devices() {
            kernel.add_input(device);
        }
        let first = kernel.open_input(b"/dev/input/event11").unwrap();
        (pads, kernel, first)
    }

    #[test]
    fn what_is_held_is_told_as_it_changes() {
        let (pads, _kernel, first) = pads();
        let held = Pad {
            left: (FAR, -FAR),
            pulled: (0, 100),
            ..Pad::default()
        };
        let held = held.with(Button::A).with(Button::RightStick);
        pads.hold(1, 0, Some(held));
        let sticks = [(3, X, FAR), (3, Y, -FAR), (3, GAS, 100)];
        let keys = [(1, 304, 1), (1, 318, 1)];
        assert_eq!(read(&first), [&keys[..], &sticks[..]].concat());
        pads.hold(1, 0, Some(held));
        assert_eq!(read(&first), [], "the same");
        pads.hold(1, 0, Some(held.with(Button::Up).with(Button::Right)));
        assert_eq!(read(&first), [(3, HAT_X, 1), (3, HAT_Y, -1)]);
        // No further than it goes.
        let beyond = Pad {
            right: (i32::MIN, i32::MAX),
            pulled: (-1, i32::MAX),
            ..Pad::default()
        };
        pads.hold(1, 0, Some(beyond));
        let all = read(&first);
        for event in [(3, Z, -FAR), (3, RZ, FAR), (3, GAS, FAR)] {
            assert!(all.contains(&event), "{event:?}");
        }
        assert!(!all.iter().any(|event| event.1 == BRAKE));
        pads.hold(1, MOST, Some(held));
    }

    #[test]
    fn each_is_there_while_an_app_knows_it() {
        let (pads, kernel, first) = pads();
        let directory = Tmpfs::new(0o755).unwrap();
        // Before Android is.
        pads.hold(3, 0, Some(Pad::default()));
        pads.attach(&kernel, directory.host().to_path_buf());
        assert_eq!(there(&directory), ["event11"]);
        pads.hold(4, 0, Some(Pad::default()));
        pads.hold(4, 3, Some(Pad::default().with(Button::B)));
        assert_eq!(there(&directory), ["event11", "event14"]);
        pads.hold(3, 0, None);
        assert_eq!(there(&directory).len(), 2, "the other still knows it");
        // What it held is let go as it goes.
        pads.hold(4, 0, Some(Pad::default().with(Button::X)));
        pads.leave(4);
        assert!(there(&directory).is_empty());
        assert_eq!(read(&first), [(1, 307, 1), (1, 307, 0)]);
        pads.leave(4);
    }

    #[test]
    fn an_app_that_is_left_lets_go_of_its_own_alone() {
        let (pads, _kernel, first) = pads();
        let held = Pad::default().with(Button::Start);
        pads.hold(3, 0, Some(held));
        // Another is used, and says so before the first says it is left.
        pads.hold(4, 0, Some(held));
        pads.hold(3, 0, Some(Pad::default()));
        assert_eq!(read(&first), [(1, 315, 1)]);
        pads.hold(4, 0, Some(Pad::default()));
        assert_eq!(read(&first), [(1, 315, 0)]);
    }

    #[test]
    fn their_names_are_no_touchscreens() {
        let last = crate::input::Inputs::new(10, 10).beside(FIRST + 7, (1, 1));
        assert_eq!(last.touchscreen().path(), b"/dev/input/event10");
        assert_eq!((DISPLAYS, name(0)), (8, "event11".to_owned()));
    }
}
