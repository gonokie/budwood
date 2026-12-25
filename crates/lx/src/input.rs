//! Input devices as Linux's evdev presents them: `/dev/input/event<N>`.
//!
//! A program opens a device, asks with ioctls what it has (keys, axes and
//! their ranges), and reads what happens to it as `struct input_event`s. The
//! runtime makes the devices ([`Device`]) and says what happens to them
//! ([`Device::send`]). Every open of one has the events from then on.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::clock;
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// The kinds of events (`EV_*`), and `EV_SYN`'s codes.
pub mod kind {
    /// Ends what happened at once, or says that some was lost.
    pub const SYN: u16 = 0;
    /// A key or button, down (1) or up (0).
    pub const KEY: u16 = 1;
    /// An axis's new value.
    pub const ABS: u16 = 3;
}
/// `SYN_REPORT` and `SYN_DROPPED`.
const REPORT: u16 = 0;
const DROPPED: u16 = 3;

/// `ABS_MT_SLOT`: which of the touches the multitouch axes after it are of.
pub const ABS_MT_SLOT: u16 = 0x2f;
/// `ABS_MT_TRACKING_ID`: which touch a slot has, or -1 for none, which each
/// starts with.
const TRACKING_ID: u16 = 0x39;
const NO_TOUCH: i32 = -1;
/// `ABS_MT_TOUCH_MAJOR` to `ABS_MT_TOOL_Y`: the axes each slot has.
const SLOT_AXES: std::ops::RangeInclusive<u16> = 0x30..=0x3d;

/// The size of a `struct input_event`: its time, kind, code and value.
const EVENT_SIZE: usize = 24;
/// The most events that wait to be read. More are dropped, and the reader
/// told.
const MAX_WAITING: usize = 1024;
/// evdev's version, which `EVIOCGVERSION` gives.
const VERSION: u32 = 0x1_0001;

/// The ioctls' type, `'E'`, and their numbers.
const IOCTL_TYPE: u64 = 0x45;
mod ioctl {
    pub(super) const VERSION: u64 = 0x01;
    pub(super) const ID: u64 = 0x02;
    pub(super) const REPEAT: u64 = 0x03;
    pub(super) const NAME: u64 = 0x06;
    pub(super) const PHYSICAL: u64 = 0x07;
    pub(super) const UNIQUE: u64 = 0x08;
    pub(super) const PROPERTIES: u64 = 0x09;
    pub(super) const SLOTS: u64 = 0x0a;
    pub(super) const KEYS_DOWN: u64 = 0x18;
    pub(super) const LEDS: u64 = 0x19;
    pub(super) const SOUNDS: u64 = 0x1a;
    pub(super) const SWITCHES: u64 = 0x1b;
    pub(super) const BITS: u64 = 0x20;
    pub(super) const BITS_END: u64 = 0x3f;
    pub(super) const ABS: u64 = 0x40;
    pub(super) const ABS_END: u64 = 0x7f;
    pub(super) const CLOCK: u64 = 0xa0;
}

/// How many codes the kinds that have bits have: `KEY_CNT`, `ABS_CNT`, and
/// the kinds themselves.
const KEYS: usize = 0x300;
const AXES: usize = 0x40;
const KINDS: usize = 0x20;

/// An axis's range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Axis {
    /// Its least value.
    pub min: i32,
    /// Its greatest.
    pub max: i32,
    /// How many units a millimetre has, or 0 if that is not known.
    pub resolution: i32,
}

/// What a device is and has.
#[derive(Debug, Clone, Default)]
pub struct Description {
    /// Its name.
    pub name: String,
    /// Where it is connected, if it says so.
    pub physical: String,
    /// Its bus (`BUS_*`), vendor, product and version.
    pub id: [u16; 4],
    /// Its properties (`INPUT_PROP_*`).
    pub properties: BTreeSet<u16>,
    /// Its keys and buttons.
    pub keys: BTreeSet<u16>,
    /// Its axes.
    pub axes: BTreeMap<u16, Axis>,
}

/// Something that happened to a device: its kind, code and value.
pub type Event = (u16, u16, i32);

/// An input device.
#[derive(Debug)]
pub struct Device {
    path: Vec<u8>,
    has: Description,
    state: Mutex<State>,
}

/// How a device is now, and who reads it.
#[derive(Debug, Default)]
struct State {
    down: BTreeSet<u16>,
    axes: BTreeMap<u16, i32>,
    /// The slots' own axes, by slot and axis.
    slots: BTreeMap<(i32, u16), i32>,
    readers: Vec<Weak<Reader>>,
}

/// What waits for one open of a device.
#[derive(Debug, Default)]
struct Reader {
    waiting: Mutex<Waiting>,
}

#[derive(Debug, Default)]
struct Waiting {
    events: VecDeque<(std::time::Duration, Event)>,
    queue: WaitQueue,
    /// The clock its times are of: Linux's number.
    clock: u64,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Device {
    /// A device at the guest path `path`, which has what `has` says, with
    /// nothing pressed.
    pub fn new(path: &str, has: Description) -> Arc<Self> {
        Arc::new(Self {
            path: path.into(),
            has,
            state: Mutex::default(),
        })
    }

    /// Its guest path.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// Opens it.
    pub(crate) fn open(self: &Arc<Self>) -> Handle {
        let reader = Arc::new(Reader::default());
        let mut state = lock(&self.state);
        state.readers.retain(|reader| reader.strong_count() > 0);
        state.readers.push(Arc::downgrade(&reader));
        drop(state);
        Handle {
            device: Arc::clone(self),
            reader,
        }
    }

    /// Tells everyone who has it open that `happened`, all at once.
    pub fn send(&self, happened: &[Event]) {
        let mut state = lock(&self.state);
        for &(kind, code, value) in happened {
            match kind {
                kind::KEY if value == 0 => {
                    state.down.remove(&code);
                }
                kind::KEY => {
                    state.down.insert(code);
                }
                kind::ABS if SLOT_AXES.contains(&code) => {
                    let slot = state.axes.get(&ABS_MT_SLOT).copied().unwrap_or(0);
                    state.slots.insert((slot, code), value);
                }
                kind::ABS => {
                    state.axes.insert(code, value);
                }
                _ => {}
            }
        }
        // With the state locked, so that all hear of things in one order.
        for reader in state.readers.iter().filter_map(Weak::upgrade) {
            reader.add(happened);
        }
    }
}

impl Reader {
    fn add(&self, happened: &[Event]) {
        let mut waiting = lock(&self.waiting);
        let clock = clock::host_clock(waiting.clock).unwrap_or(clock::CLOCK_MONOTONIC);
        let now = clock::now(clock);
        if waiting.events.len() + happened.len() >= MAX_WAITING {
            // It must ask how the device is, and read on from there.
            waiting.events.clear();
            waiting.events.push_back((now, (kind::SYN, DROPPED, 0)));
        }
        waiting
            .events
            .extend(happened.iter().map(|&event| (now, event)));
        waiting.events.push_back((now, (kind::SYN, REPORT, 0)));
        waiting.queue.notify(events::IN);
    }
}

/// An open input device.
#[derive(Debug)]
pub struct Handle {
    device: Arc<Device>,
    reader: Arc<Reader>,
}

/// The bits of `codes`, of `count` there can be, as evdev lays them out.
fn bits<'a>(codes: impl IntoIterator<Item = &'a u16>, count: usize) -> Vec<u8> {
    let mut bits = vec![0u8; count / 8];
    for &code in codes {
        if let Some(byte) = bits.get_mut(usize::from(code / 8)) {
            *byte |= 1 << (code % 8);
        }
    }
    bits
}

impl Handle {
    /// The device's guest path.
    pub fn path(&self) -> &[u8] {
        self.device.path()
    }

    /// Reads whole events into `buf`: `EAGAIN` with none, `EINVAL` with no
    /// room for one.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let (rooms, _) = buf.as_chunks_mut::<EVENT_SIZE>();
        if rooms.is_empty() {
            return Err(Errno::EINVAL);
        }
        let mut waiting = lock(&self.reader.waiting);
        if waiting.events.is_empty() {
            return Err(Errno::EAGAIN);
        }
        let mut read = 0;
        for room in rooms {
            let Some((time, (kind, code, value))) = waiting.events.pop_front() else {
                break;
            };
            room[..8].copy_from_slice(&time.as_secs().to_le_bytes());
            room[8..16].copy_from_slice(&u64::from(time.subsec_micros()).to_le_bytes());
            room[16..18].copy_from_slice(&kind.to_le_bytes());
            room[18..20].copy_from_slice(&code.to_le_bytes());
            room[20..].copy_from_slice(&value.to_le_bytes());
            read += EVENT_SIZE;
        }
        Ok(read)
    }

    /// Takes events a program sends the device, as to light a keyboard's
    /// lamps: these have none.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        if data.len() < EVENT_SIZE {
            return Err(Errno::EINVAL);
        }
        Ok(data.len() - data.len() % EVENT_SIZE)
    }

    /// Does the ioctl `request` with the argument `arg` (of the request's
    /// size): what it returns, and what it writes to the argument.
    pub fn ioctl(&self, request: u64, arg: &[u8]) -> Result<(u64, Vec<u8>), Errno> {
        if request >> 8 & 0xff != IOCTL_TYPE {
            return Err(Errno::ENOTTY);
        }
        let has = &self.device.has;
        let words = |words: &[u32]| words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let first = || {
            let bytes = arg.first_chunk::<4>().ok_or(Errno::EINVAL)?;
            Ok(u32::from_le_bytes(*bytes))
        };
        // Those of any length give as much as there is room for, and how
        // much that is.
        let some = |mut bytes: Vec<u8>| {
            bytes.truncate(arg.len());
            Ok((bytes.len() as u64, bytes))
        };
        let code = |n: u64| u16::try_from(n).map_err(|_| Errno::EINVAL);
        match request & 0xff {
            ioctl::VERSION => Ok((0, words(&[VERSION]))),
            ioctl::ID => Ok((0, has.id.iter().flat_map(|n| n.to_le_bytes()).collect())),
            // The programs here repeat keys themselves.
            ioctl::REPEAT => Ok((0, Vec::new())),
            ioctl::NAME => some([has.name.as_bytes(), b"\0"].concat()),
            ioctl::PHYSICAL if !has.physical.is_empty() => {
                some([has.physical.as_bytes(), b"\0"].concat())
            }
            ioctl::PHYSICAL | ioctl::UNIQUE => Err(Errno::ENOENT),
            ioctl::PROPERTIES => some(bits(&has.properties, KINDS)),
            ioctl::SLOTS => {
                let axis = u16::try_from(first()?).map_err(|_| Errno::EINVAL)?;
                if !SLOT_AXES.contains(&axis) || !has.axes.contains_key(&axis) {
                    return Err(Errno::EINVAL);
                }
                let last = has.axes.get(&ABS_MT_SLOT).ok_or(Errno::EINVAL)?.max;
                let untouched = if axis == TRACKING_ID { NO_TOUCH } else { 0 };
                let state = lock(&self.device.state);
                let values = (0..=last)
                    .map(|slot| state.slots.get(&(slot, axis)).copied())
                    .map(|value| value.unwrap_or(untouched).cast_unsigned());
                let mut out: Vec<u8> = words(&[axis.into()]);
                out.extend(values.flat_map(u32::to_le_bytes));
                out.truncate(arg.len());
                Ok((0, out))
            }
            ioctl::KEYS_DOWN => some(bits(&lock(&self.device.state).down, KEYS)),
            ioctl::LEDS | ioctl::SOUNDS | ioctl::SWITCHES => some(vec![0; 2]),
            kind @ ioctl::BITS..=ioctl::BITS_END => some(match code(kind - ioctl::BITS)? {
                kind::SYN => {
                    let keys = (!has.keys.is_empty()).then_some(&kind::KEY);
                    let axes = (!has.axes.is_empty()).then_some(&kind::ABS);
                    bits([&kind::SYN].into_iter().chain(keys).chain(axes), KINDS)
                }
                kind::KEY => bits(&has.keys, KEYS),
                kind::ABS => bits(has.axes.keys(), AXES),
                _ => vec![0; 8],
            }),
            axis @ ioctl::ABS..=ioctl::ABS_END => {
                let code = code(axis - ioctl::ABS)?;
                let axis = has.axes.get(&code).ok_or(Errno::EINVAL)?;
                let value = lock(&self.device.state).axes.get(&code).copied();
                let info = [
                    value.unwrap_or(0),
                    axis.min,
                    axis.max,
                    0,
                    0,
                    axis.resolution,
                ];
                Ok((0, words(&info.map(i32::cast_unsigned))))
            }
            ioctl::CLOCK => {
                let clock = u64::from(first()?);
                clock::host_clock(clock).ok_or(Errno::EINVAL)?;
                lock(&self.reader.waiting).clock = clock;
                Ok((0, Vec::new()))
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        readiness(&lock(&self.reader.waiting))
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if one
    /// already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut waiting = lock(&self.reader.waiting);
        waiting.queue.add(waiter, wanted);
        if readiness(&waiting) & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        lock(&self.reader.waiting).queue.add(waiter, wanted);
    }
}

fn readiness(waiting: &Waiting) -> u32 {
    let readable = if waiting.events.is_empty() {
        0
    } else {
        events::IN + events::RDNORM
    };
    readable + events::OUT + events::WRNORM
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    const TOUCH: u16 = 0x14a;
    const X: u16 = 0x35;
    const ID: u16 = 0x39;

    fn device() -> Arc<Device> {
        let axis = |max| Axis {
            min: -1,
            max,
            resolution: 6,
        };
        Device::new(
            "/dev/input/event7",
            Description {
                name: "a screen".into(),
                physical: String::new(),
                id: [0x19, 1, 2, 0x304],
                properties: BTreeSet::from([1]),
                keys: BTreeSet::from([30, TOUCH, 0x2ff]),
                axes: BTreeMap::from([
                    (0, axis(9)),
                    (ABS_MT_SLOT, axis(1)),
                    (X, axis(1079)),
                    (ID, axis(9)),
                    (0x3d, axis(5)),
                ]),
            },
        )
    }

    /// An ioctl to read `size` bytes, or to write them if `write`.
    fn request(number: u64, size: usize, write: bool) -> u64 {
        let direction = if write { 1 } else { 2 };
        direction << 30 | (size as u64) << 16 | IOCTL_TYPE << 8 | number
    }

    fn ask(open: &Handle, number: u64, size: usize) -> Result<(u64, Vec<u8>), Errno> {
        open.ioctl(request(number, size, false), &vec![0; size])
    }

    fn words(bytes: &[u8]) -> Vec<i32> {
        let words = bytes.as_chunks::<4>().0.iter();
        words.map(|word| i32::from_le_bytes(*word)).collect()
    }

    /// The codes whose bits are set.
    fn codes(bits: &[u8]) -> Vec<usize> {
        let set = |code: &usize| bits[code / 8] >> (code % 8) & 1 == 1;
        (0..8 * bits.len()).filter(set).collect()
    }

    /// The events read, without their times.
    fn read(open: &Handle, room: usize) -> Result<Vec<Event>, Errno> {
        let mut buf = vec![0; room * EVENT_SIZE];
        let len = open.read(&mut buf)?;
        let events = buf[..len].as_chunks::<EVENT_SIZE>().0.iter();
        let half = |event: &[u8], at: usize| u16::from_le_bytes([event[at], event[at + 1]]);
        Ok(events
            .map(|event| (half(event, 16), half(event, 18), words(&event[20..])[0]))
            .collect())
    }

    #[test]
    fn a_device_says_what_it_is() {
        let open = device().open();
        assert_eq!(open.path(), b"/dev/input/event7");
        let ok = |bytes: &[u8]| Ok((0, bytes.to_vec()));
        assert_eq!(ask(&open, 0x01, 4), ok(&[1, 0, 1, 0]));
        assert_eq!(ask(&open, 0x02, 8), ok(&[0x19, 0, 1, 0, 2, 0, 4, 3]));
        // Its name, with its end, or as much as there is room for.
        assert_eq!(ask(&open, 0x06, 79), Ok((9, b"a screen\0".to_vec())));
        assert_eq!(ask(&open, 0x06, 3), Ok((3, b"a s".to_vec())));
        for nothing in [0x07, 0x08] {
            assert_eq!(ask(&open, nothing, 79), Err(Errno::ENOENT));
        }
        let physical = "a/port".into();
        let connected = Description {
            physical,
            ..Description::default()
        };
        let connected = Device::new("/dev/input/event8", connected).open();
        assert_eq!(ask(&connected, 0x07, 79), Ok((7, b"a/port\0".to_vec())));
        assert_eq!(ask(&connected, 0x08, 79), Err(Errno::ENOENT));
        let (len, bits) = ask(&open, 0x09, 32).unwrap();
        assert_eq!((len, codes(&bits)), (4, vec![1]));
        // The programs repeat keys, and have nothing else to set.
        assert_eq!(open.ioctl(request(0x03, 8, true), &[0; 8]), Ok((0, vec![])));
        assert_eq!(ask(&open, 0x90, 4), Err(Errno::EINVAL));
        let other = request(0x01, 4, false) + (1 << 8);
        assert_eq!(open.ioctl(other, &[0; 4]), Err(Errno::ENOTTY));
    }

    #[test]
    fn a_device_says_what_it_has() {
        let open = device().open();
        let bits = |kind: u64| {
            let (len, bits) = ask(&open, 0x20 + kind, 96).unwrap();
            assert_eq!(len, bits.len() as u64);
            (bits.len(), codes(&bits))
        };
        assert_eq!(bits(0), (4, vec![0, 1, 3]));
        assert_eq!(bits(1), (96, vec![30, 0x14a, 0x2ff]));
        assert_eq!(bits(3), (8, vec![0, 0x2f, 0x35, 0x39, 0x3d]));
        for none in [2, 4, 5, 0x11, 0x1f] {
            assert_eq!(bits(none), (8, vec![]), "{none}");
        }
        assert_eq!(ask(&open, 0x21, 2).unwrap().1.len(), 2, "as much as fits");
        for none in [0x19, 0x1a, 0x1b] {
            assert_eq!(ask(&open, none, 16), Ok((2, vec![0; 2])));
        }
        // One with nothing has no kinds but the one all have.
        let bare = Device::new("/dev/input/event8", Description::default()).open();
        assert_eq!(codes(&ask(&bare, 0x20, 4).unwrap().1), [0]);
        assert_eq!(ask(&bare, 0x01, 4).unwrap().0, 0);
        let mut arg = vec![0; 12];
        arg[0] = 0x35;
        assert_eq!(
            bare.ioctl(request(0x0a, 12, false), &arg),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn a_device_says_how_it_is() {
        let device = device();
        let open = device.open();
        let axis = |code: u64| ask(&open, 0x40 + code, 24).map(|(_, info)| words(&info));
        assert_eq!(axis(0), Ok(vec![0, -1, 9, 0, 0, 6]));
        assert_eq!(axis(1), Err(Errno::EINVAL));
        let down = || codes(&ask(&open, 0x18, 96).unwrap().1);
        assert_eq!(down(), Vec::<usize>::new());
        device.send(&[(kind::ABS, 0, 7), (kind::KEY, 30, 1), (kind::KEY, TOUCH, 1)]);
        assert_eq!(axis(0), Ok(vec![7, -1, 9, 0, 0, 6]));
        assert_eq!(down(), [30, 0x14a]);
        device.send(&[(kind::KEY, 30, 0)]);
        assert_eq!(down(), [0x14a]);
        // Each touch has its own axes.
        let slots = |code: u8, size: usize| {
            let mut arg = vec![0; size];
            arg[0] = code;
            let done = open.ioctl(request(0x0a, size, false), &arg);
            done.map(|(returned, out)| (returned, words(&out)))
        };
        let slot = |n| (kind::ABS, ABS_MT_SLOT, n);
        device.send(&[(kind::ABS, X, 5), slot(1), (kind::ABS, X, 6)]);
        assert_eq!(slots(0x35, 12), Ok((0, vec![0x35, 5, 6])));
        assert_eq!(slots(0x35, 8), Ok((0, vec![0x35, 5])));
        device.send(&[slot(0), (kind::ABS, 0x3d, 4)]);
        assert_eq!(slots(0x3d, 12), Ok((0, vec![0x3d, 4, 0])));
        // One that never touched has no touch.
        assert_eq!(slots(0x39, 12), Ok((0, vec![0x39, -1, -1])));
        device.send(&[(kind::ABS, ID, 0)]);
        assert_eq!(slots(0x39, 12), Ok((0, vec![0x39, 0, -1])));
        assert_eq!(slots(0, 12), Err(Errno::EINVAL), "no axis of a touch");
        assert_eq!(slots(0x36, 12), Err(Errno::EINVAL), "one it has not");
        assert_eq!(
            open.ioctl(request(0x0a, 2, false), &[0x35, 0]),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn everyone_who_has_it_open_reads_what_happens() {
        let device = device();
        device.send(&[(kind::KEY, 30, 1)]);
        let (one, two) = (device.open(), device.open());
        assert_eq!(read(&one, 4), Err(Errno::EAGAIN), "from now on");
        assert_eq!(one.poll(), events::OUT | events::WRNORM);
        let happened = [(kind::ABS, X, -4), (kind::KEY, TOUCH, 1)];
        device.send(&happened);
        let ready = events::IN | events::RDNORM | events::OUT | events::WRNORM;
        assert_eq!(one.poll(), ready);
        let all = [happened[0], happened[1], (kind::SYN, REPORT, 0)];
        assert_eq!(read(&one, 9), Ok(all.to_vec()));
        // As many as there is room for, and the rest later.
        assert_eq!(read(&two, 2), Ok(all[..2].to_vec()));
        assert_eq!(read(&two, 2), Ok(all[2..].to_vec()));
        assert_eq!(two.read(&mut [0; EVENT_SIZE - 1]), Err(Errno::EINVAL));
        // Who closed it is forgotten.
        drop(two);
        let _three = device.open();
        assert_eq!(lock(&device.state).readers.len(), 2);
        // What is written to it does nothing.
        assert_eq!(one.write(&[0; EVENT_SIZE * 2 + 5]), Ok(EVENT_SIZE * 2));
        assert_eq!(one.write(&[0; EVENT_SIZE - 1]), Err(Errno::EINVAL));
    }

    #[test]
    fn events_have_the_time_of_the_clock_asked_for() {
        let device = device();
        let open = device.open();
        let time = || {
            device.send(&[]);
            let mut buf = [0; EVENT_SIZE];
            assert_eq!(open.read(&mut buf), Ok(EVENT_SIZE));
            let long = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
            assert!(long(8) < 1_000_000, "microseconds");
            long(0) * 1_000_000 + long(8)
        };
        let set = |clock: u32| open.ioctl(request(0xa0, 4, true), &clock.to_le_bytes());
        let micros = |clock| u64::try_from(clock::now(clock).as_micros()).unwrap();
        for (number, clock) in [(0, libc::CLOCK_REALTIME), (1, clock::CLOCK_MONOTONIC)] {
            if number != 0 {
                assert_eq!(set(number), Ok((0, vec![])));
            }
            let before = micros(clock);
            let at = time();
            assert!((before..=micros(clock)).contains(&at), "{number}");
        }
        assert_eq!(set(99), Err(Errno::EINVAL));
        assert_eq!(
            open.ioctl(request(0xa0, 2, true), &[1, 0]),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn a_reader_too_slow_is_told_that_it_missed_some() {
        let device = device();
        let open = device.open();
        let one = [(kind::ABS, ID, 1); 3];
        // Four each, with the report.
        for _ in 0..MAX_WAITING / 4 {
            device.send(&one);
        }
        assert_eq!(lock(&open.reader.waiting).events.len(), MAX_WAITING);
        device.send(&one);
        let left = [
            (kind::SYN, DROPPED, 0),
            one[0],
            one[1],
            one[2],
            (kind::SYN, REPORT, 0),
        ];
        assert_eq!(read(&open, 9), Ok(left.to_vec()));
    }

    #[test]
    fn events_wake_who_waits_for_them() {
        let device = device();
        let open = device.open();
        let waiter = Arc::new(Waiter::new());
        open.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        device.send(&[(kind::KEY, 30, 1)]);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        let late = Arc::new(Waiter::new());
        open.wait(&late, events::IN);
        assert_eq!(late.ended(), Some(WaitEnd::Woken), "there already");
        let next = Arc::new(Waiter::new());
        open.watch(&next, events::IN);
        assert_eq!(next.ended(), None, "only what is new");
        device.send(&[]);
        assert_eq!(next.ended(), Some(WaitEnd::Woken));
    }
}
