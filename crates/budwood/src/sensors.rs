//! Android's sensors HAL, answered by budwood: how a phone in place of the
//! window would be held.
//!
//! A Mac does not move, but its window shows Android's display upright however
//! that is turned. So the phone it stands for is turned as the display is, and
//! leans back a little, as one that somebody looks at does. The sensors tell
//! that: where down is, for apps and games that ask an accelerometer, and how
//! the device is turned, for Android. Android thus never turns the display for
//! them: they say what it does already. When it turns, they follow within the
//! time a hand takes, as something thrown about in no time is taken for shaken.
//!
//! There is no gyroscope and no compass. A game that finds a gyroscope may have
//! the player aim with it, and nothing could.
//!
//! system_server has the one client of the HAL, which gives it a queue in shared
//! memory ([`lx::message_queue`]) for what the sensors tell. A thread writes
//! there while a sensor is in use, and there is none otherwise. Android would
//! listen to an accelerometer all the time to know how it is held, but not where
//! there is a sensor for that, which speaks only when it changes.
//!
//! Codes are the order of the interface's methods, version 3, and layouts the
//! order of each parcelable's fields, as the image's `libsensorservice.so` has
//! them; an event's is that of its memory.

use std::f32::consts::FRAC_PI_2;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, HostService, Objects, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{EX_ILLEGAL_ARGUMENT, EX_SECURITY, Parcel, Reader};
use lx::kernel::Kernel;
use lx::message_queue::{MessageQueue, Part};

use crate::priority;
use crate::turn::Turn;

/// The HAL's name in servicemanager.
pub const NAME: &str = "android.hardware.sensors.ISensors/default";
/// Its package, as a VINTF manifest declares it.
pub const PACKAGE: &str = "android.hardware.sensors";
/// Its instance there.
pub const INSTANCE: &str = "ISensors/default";
/// Its interface version, and its hash, as the image's version 3 has it.
pub const VERSION: Version = Version {
    number: 3,
    hash: "b051523be857524c99057b69f253a7d0bd295400",
};

/// `ISensors`' calls.
const ACTIVATE: u32 = 1;
const BATCH: u32 = 2;
const CONFIG_DIRECT_REPORT: u32 = 3;
const FLUSH: u32 = 4;
const GET_SENSORS_LIST: u32 = 5;
const INITIALIZE: u32 = 6;
const SET_OPERATION_MODE: u32 = 9;
/// Its last call.
const LAST_CALL: u32 = 10;

/// `AID_SYSTEM`, system_server's user.
const SYSTEM: u32 = 1000;
/// `EVENT_QUEUE_FLAG_BITS_READ_AND_PROCESS`: there are events to read.
const READ_AND_PROCESS: u32 = 1;

/// The Earth's pull on a phone at rest, in m/s².
const GRAVITY: f32 = 9.806_65;
/// How far it leans back from upright, in radians: 30 degrees.
const LEAN: f32 = FRAC_PI_2 / 3.0;
/// How long it takes to turn it by a quarter.
const TURNING: Duration = Duration::from_millis(300);

/// What a sensor tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tells {
    /// How hard it is held up, along each side, which is down's opposite.
    Down,
    /// How it is moved besides.
    Moves,
    /// How it is turned from lying on its back, about axes that are not said.
    Attitude,
    /// By how many quarters it is turned, once that changes.
    Turned,
}

/// A sensor, as `SensorInfo` has it.
#[derive(Debug)]
struct Sensor {
    name: &'static str,
    /// Its `SensorType`, and the name of that.
    kind: i32,
    kind_name: &'static str,
    /// The most it tells, and the least difference.
    range: f32,
    resolution: f32,
    tells: Tells,
}

/// The sensors there are. Each one's handle is its place here, from 1 on.
const SENSORS: [Sensor; 5] = [
    Sensor {
        name: "budwood accelerometer",
        kind: 1,
        kind_name: "android.sensor.accelerometer",
        range: 4.0 * GRAVITY,
        resolution: 0.001,
        tells: Tells::Down,
    },
    Sensor {
        name: "budwood gravity",
        kind: 9,
        kind_name: "android.sensor.gravity",
        range: GRAVITY,
        resolution: 0.001,
        tells: Tells::Down,
    },
    Sensor {
        name: "budwood linear acceleration",
        kind: 10,
        kind_name: "android.sensor.linear_acceleration",
        range: 4.0 * GRAVITY,
        resolution: 0.001,
        tells: Tells::Moves,
    },
    Sensor {
        name: "budwood game rotation vector",
        kind: 15,
        kind_name: "android.sensor.game_rotation_vector",
        range: 1.0,
        resolution: 0.000_1,
        tells: Tells::Attitude,
    },
    Sensor {
        name: "budwood device orientation",
        kind: 27,
        kind_name: "android.sensor.device_orientation",
        range: 3.0,
        resolution: 1.0,
        tells: Tells::Turned,
    },
];

/// How often one that tells all the time may be asked to at most and at least,
/// in microseconds: 100 and 5 times a second.
const MIN_DELAY_US: i32 = 10_000;
const MAX_DELAY_US: i32 = 200_000;
/// `SensorInfo.SENSOR_FLAG_BITS_ON_CHANGE_MODE`.
const ON_CHANGE: i32 = 2;

/// What an event has: which member of its union, and that.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Payload {
    Vec3([f32; 3]),
    Vec4([f32; 4]),
    /// All that was told before a call to flush was.
    Flushed,
    Scalar(f32),
}

/// Where an event's parts are in its memory: `Event`'s timestamp, sensor and
/// type, the union's tag, and its value.
const TAG_AT: usize = 16;
const VALUE_AT: usize = 24;
/// The least an event takes, up to the end of what is written here.
const LEAST_EVENT: usize = VALUE_AT + 16;
/// And the most, by far.
const MOST_EVENT: usize = 512;

/// `SensorStatus.ACCURACY_HIGH`.
const ACCURACY_HIGH: u8 = 3;

/// The event of sensor `handle`, of type `kind`, at `time`: `size` bytes.
fn event(size: usize, time: Duration, handle: i32, kind: i32, payload: Payload) -> Vec<u8> {
    let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(size);
    bytes.extend(nanos.to_le_bytes());
    bytes.extend(handle.to_le_bytes());
    bytes.extend(kind.to_le_bytes());
    let tag: u8 = match payload {
        Payload::Vec3(_) => 0,
        Payload::Vec4(_) => 1,
        Payload::Flushed => 3,
        Payload::Scalar(_) => 4,
    };
    debug_assert_eq!(bytes.len(), TAG_AT);
    bytes.push(tag);
    bytes.resize(VALUE_AT, 0);
    let numbers: &[f32] = match &payload {
        Payload::Vec3(all) => all,
        Payload::Vec4(all) => all,
        Payload::Scalar(one) => std::slice::from_ref(one),
        Payload::Flushed => &[],
    };
    bytes.extend(numbers.iter().flat_map(|number| number.to_le_bytes()));
    match payload {
        Payload::Vec3(_) => bytes.push(ACCURACY_HIGH),
        // `META_DATA_FLUSH_COMPLETE`.
        Payload::Flushed => bytes.extend(1_i32.to_le_bytes()),
        _ => {}
    }
    bytes.resize(size, 0);
    bytes
}

/// How the phone is held.
#[derive(Debug, Clone, Copy, Default)]
struct Held {
    turn: Turn,
    /// How far it was turned to the left when it began to turn to that, in
    /// quarters, and when that was.
    from: f32,
    since: Option<Duration>,
}

impl Held {
    /// How far it is turned to the left at `now`, in quarters.
    fn quarters(&self, now: Duration) -> f32 {
        let to = quarters_of(self.turn);
        let Some(since) = self.since else {
            return to;
        };
        let done = now.saturating_sub(since).as_secs_f32() / TURNING.as_secs_f32();
        // The shorter way around.
        let way = (to - self.from + 2.0).rem_euclid(4.0) - 2.0;
        self.from + way * done.min(1.0)
    }

    /// Turns it to `turn` from `now` on.
    fn turn_to(&mut self, turn: Turn, now: Duration) {
        *self = Self {
            turn,
            from: self.quarters(now),
            since: Some(now),
        };
    }

    fn tell(&self, what: Tells, now: Duration) -> Payload {
        let left = self.quarters(now) * FRAC_PI_2;
        match what {
            Tells::Down => {
                let up = GRAVITY * LEAN.cos();
                let out = GRAVITY * LEAN.sin();
                Payload::Vec3([up * left.sin(), up * left.cos(), out])
            }
            Tells::Moves => Payload::Vec3([0.0; 3]),
            Tells::Attitude => {
                // Raised from its back by what it does not lean, then turned
                // about the line that comes out of its screen.
                let (raised, raised_by) = ((FRAC_PI_2 - LEAN) / 2.0).sin_cos();
                let (turned, turned_by) = (left / 2.0).sin_cos();
                Payload::Vec4([
                    raised * turned_by,
                    -raised * turned,
                    raised_by * turned,
                    raised_by * turned_by,
                ])
            }
            Tells::Turned => Payload::Scalar(quarters_of(self.turn)),
        }
    }
}

#[expect(clippy::cast_precision_loss, reason = "from 0 to 3")]
fn quarters_of(turn: Turn) -> f32 {
    turn.rotation() as f32
}

/// A sensor's use.
#[derive(Debug, Clone, Copy)]
struct Use {
    /// How long from one event to the next.
    period: Duration,
    /// When the next is due, if it is in use.
    due: Option<Duration>,
}

#[derive(Debug, Default)]
struct State {
    /// Where events go, and how large each is.
    events: Option<(MessageQueue, usize)>,
    uses: [Use; SENSORS.len()],
    held: Held,
    /// Whether a thread writes them.
    writes: bool,
}

impl Default for Use {
    fn default() -> Self {
        Self {
            period: Duration::from_micros(u64::from(MAX_DELAY_US.unsigned_abs())),
            due: None,
        }
    }
}

impl State {
    /// Writes `payload` of the sensor at `i`. One that Android has no room for
    /// is lost, as on a phone.
    fn write(&self, kernel: &Kernel, i: usize, kind: i32, payload: Payload, now: Duration) {
        if let Some((queue, size)) = &self.events {
            let event = event(*size, now, handle(i), kind, payload);
            queue.write_signaling(kernel, &event, READ_AND_PROCESS);
        }
    }

    /// Writes what is due at `now`, and says when the next is: nothing if no
    /// sensor is in use, and no time if those in use have nothing to tell.
    fn write_due(&mut self, kernel: &Kernel, now: Duration) -> Option<Duration> {
        for (i, sensor) in SENSORS.iter().enumerate() {
            let Use { period, due } = self.uses[i];
            let Some(due) = due.filter(|&due| due <= now) else {
                continue;
            };
            let payload = self.held.tell(sensor.tells, now);
            self.write(kernel, i, sensor.kind, payload, now);
            self.uses[i].due = Some(if sensor.tells == Tells::Turned {
                Duration::MAX
            } else {
                // Those it is too late for are left out.
                (due + period).max(now)
            });
        }
        self.uses.iter().filter_map(|one| one.due).min()
    }
}

/// The handle of the sensor at `i`.
fn handle(i: usize) -> i32 {
    i32::try_from(i).expect("few sensors") + 1
}

/// The time now by the clock Android times sensors with, `CLOCK_BOOTTIME`.
fn now() -> Duration {
    const CLOCK_BOOTTIME: u64 = 7;
    let clock = lx::clock::host_clock(CLOCK_BOOTTIME).expect("the host has it");
    lx::clock::now(clock)
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes what the sensors tell until none is in use.
    fn write(&self, kernel: &Weak<Kernel>) {
        let mut state = self.state();
        while let Some(kernel) = kernel.upgrade() {
            let Some(next) = state.write_due(&kernel, now()) else {
                break;
            };
            drop(kernel);
            // Longer than any wait: it is told of each change.
            let wait = next.saturating_sub(now()).min(Duration::from_secs(3600));
            let waited = self.changed.wait_timeout(state, wait);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        state.writes = false;
    }
}

/// `ISensors`, of a phone held as the window shows its display.
#[derive(Debug, Default)]
pub struct Sensors {
    shared: Arc<Shared>,
    /// What system_server runs in, whose memory the queue is in.
    kernel: OnceLock<Weak<Kernel>>,
}

impl Sensors {
    /// Has who reads the events woken through `kernel`, where it runs.
    pub fn attach(&self, kernel: &Arc<Kernel>) {
        let _ = self.kernel.set(Arc::downgrade(kernel));
    }

    /// Holds the phone turned as a display is that is turned by `turn`.
    pub(crate) fn hold(&self, turn: Turn) {
        let mut state = self.shared.state();
        if state.held.turn == turn {
            return;
        }
        let now = now();
        state.held.turn_to(turn, now);
        for (one, sensor) in state.uses.iter_mut().zip(&SENSORS) {
            if sensor.tells == Tells::Turned && one.due.is_some() {
                one.due = Some(now);
            }
        }
        drop(state);
        self.shared.changed.notify_one();
    }

    /// `initialize`: takes the queue for events. Whoever had one before is gone,
    /// and used every sensor there was in use. The other queue is for sensors
    /// that wake a phone, and the binder for those that are plugged in.
    fn initialize(&self, r: &mut Reader<'_>, objects: &Objects) -> Option<Parcel> {
        let events = read_queue(r, objects)?;
        let mut state = self.shared.state();
        state.uses = Default::default();
        state.events = Some(events);
        drop(state);
        self.shared.changed.notify_one();
        Some(done())
    }

    /// `activate`: has one be in use, or no more.
    fn activate(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let (which, on) = (r.i32()?, r.i32()? != 0);
        let mut state = self.shared.state();
        let Some(one) = place(which).map(|i| &mut state.uses[i]) else {
            return Some(no_sensor());
        };
        one.due = on.then(|| one.due.unwrap_or_else(now));
        let starts = on && !state.writes;
        if starts && let Some(kernel) = self.kernel.get().cloned() {
            let shared = Arc::clone(&self.shared);
            let write = priority::kept(move || shared.write(&kernel));
            let thread = std::thread::Builder::new().name("sensors".into());
            state.writes = thread.spawn(write).is_ok();
        }
        drop(state);
        self.shared.changed.notify_one();
        Some(done())
    }

    /// `batch`: how often one is to tell. None keeps what it tells for later.
    fn batch(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let (which, period) = (r.i32()?, r.i64()?);
        let Some(i) = place(which) else {
            return Some(no_sensor());
        };
        let least = i64::from(MIN_DELAY_US) * 1000;
        let period = period.clamp(least, i64::from(MAX_DELAY_US) * 1000);
        let mut state = self.shared.state();
        let one = &mut state.uses[i];
        one.period = Duration::from_nanos(period.unsigned_abs());
        // Not after as long as it was before.
        if SENSORS[i].tells != Tells::Turned {
            one.due = one.due.map(|due| due.min(now() + one.period));
        }
        drop(state);
        self.shared.changed.notify_one();
        Some(done())
    }

    /// `flush`: says that all one told is there.
    fn flush(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        let i = place(r.i32()?);
        let state = self.shared.state();
        let Some(i) = i.filter(|&i| state.uses[i].due.is_some()) else {
            return Some(no_sensor());
        };
        if let Some(kernel) = self.kernel.get().and_then(Weak::upgrade) {
            // Of the type `META_DATA`.
            state.write(&kernel, i, 0, Payload::Flushed, now());
        }
        Some(done())
    }
}

/// The place of the sensor with this handle.
fn place(handle: i32) -> Option<usize> {
    let i = usize::try_from(handle).ok()?.checked_sub(1)?;
    (i < SENSORS.len()).then_some(i)
}

fn done() -> Parcel {
    let mut p = Parcel::new();
    p.no_exception();
    p
}

fn refused(code: i32, why: &str) -> Parcel {
    let mut p = Parcel::new();
    p.exception(code, why);
    p
}

fn no_sensor() -> Parcel {
    refused(EX_ILLEGAL_ARGUMENT, "no such sensor in use")
}

/// Reads an `MQDescriptor` of events: the queue, and how large each is.
fn read_queue(r: &mut Reader<'_>, objects: &Objects) -> Option<(MessageQueue, usize)> {
    // Not null, and its size.
    (r.i32()? != 0).then_some(())?;
    r.i32()?;
    let mut parts = Vec::new();
    for _ in 0..r.i32()?.clamp(0, 8) {
        (r.i32()? != 0).then_some(())?;
        // Its size, and which file it is in: the one there is.
        r.i32()?;
        (r.i32()? == 0).then_some(())?;
        parts.push(Part {
            offset: r.i32()?.try_into().ok()?,
            len: r.i64()?.try_into().ok()?,
        });
    }
    // The handle, its size, and its files: one, not null, with no other to
    // say when it closes.
    (r.i32()? != 0).then_some(())?;
    r.i32()?;
    (r.i32()? == 1 && r.i32()? != 0 && r.i32()? == 0).then_some(())?;
    let file = objects.file(r.at())?;
    r.skip(OBJECT_SIZE)?;
    for _ in 0..r.i32()?.max(0) {
        r.i32()?;
    }
    let size = usize::try_from(r.i32()?).ok()?;
    let fits =
        (LEAST_EVENT..=MOST_EVENT).contains(&size) && parts.get(2)?.len.is_multiple_of(size as u64);
    let queue = MessageQueue::open(file, &parts).ok()?;
    fits.then_some((queue, size))
}

/// The size of a `flat_binder_object`, as which a file is sent.
const OBJECT_SIZE: usize = 24;

/// `getSensorsList`.
fn write_list(p: &mut Parcel) {
    p.i32(handle(SENSORS.len() - 1));
    for (i, sensor) in SENSORS.iter().enumerate() {
        let changes = sensor.tells == Tells::Turned;
        p.i32(1).parcelable(|p| {
            p.i32(handle(i));
            p.string(Some(sensor.name)).string(Some("budwood"));
            p.i32(1).i32(sensor.kind).string(Some(sensor.kind_name));
            p.f32(sensor.range).f32(sensor.resolution);
            // It takes next to no power.
            p.f32(0.001);
            p.i32(if changes { 0 } else { MIN_DELAY_US });
            // No room to keep events, and no permission needed.
            p.i32(0).i32(0).string(Some(""));
            p.i32(if changes { 0 } else { MAX_DELAY_US });
            p.i32(if changes { ON_CHANGE } else { 0 });
        });
    }
}

impl HostService for Sensors {
    fn descriptor(&self) -> &str {
        PACKAGE_INTERFACE
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_objects(code, data, &Objects::default(), sender)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        // An app asks system_server, which knows who may hear what.
        if !matches!(sender.euid, 0 | SYSTEM) {
            return Ok(refused(EX_SECURITY, "only for the system"));
        }
        let mut r = Reader::new(data);
        if code == GET_SENSORS_LIST {
            return Parcel::ok(write_list);
        }
        if !(1..=LAST_CALL).contains(&code) {
            return Err(UNKNOWN_TRANSACTION);
        }
        r.interface_token().ok_or(BAD_VALUE)?;
        let answer = match code {
            INITIALIZE => self.initialize(&mut r, objects),
            ACTIVATE => self.activate(&mut r),
            BATCH => self.batch(&mut r),
            FLUSH => self.flush(&mut r),
            // `OperationMode.NORMAL`, and not events that Android makes up.
            SET_OPERATION_MODE if r.i32() == Some(0) => Some(done()),
            // Events of others, or in memory apps share, which no sensor says
            // it can.
            CONFIG_DIRECT_REPORT..=LAST_CALL => {
                return Parcel::unsupported("budwood's sensors have no such feature");
            }
            _ => None,
        };
        answer.ok_or(BAD_VALUE)
    }
}

/// The interface's descriptor.
const PACKAGE_INTERFACE: &str = "android.hardware.sensors.ISensors";

#[cfg(test)]
mod tests {
    use lx::binder::parcel::EX_UNSUPPORTED_OPERATION;

    use super::*;
    use crate::testing::SENDER;

    const EVENT: usize = 88;
    const SECOND: Duration = Duration::from_secs(1);

    fn turn(rotation: i32) -> Turn {
        Turn::from_rotation(rotation).unwrap()
    }

    /// Calls `code` with what `write` puts after the interface's token.
    fn call(sensors: &Sensors, code: u32, write: impl FnOnce(&mut Parcel)) -> Result<i32, i32> {
        let mut p = Parcel::new();
        p.interface_token(PACKAGE_INTERFACE);
        write(&mut p);
        let reply = sensors.call(code, p.data(), SENDER)?;
        Ok(Reader::new(reply.data()).i32().unwrap())
    }

    /// `initialize` with `queue`, of events of `size` bytes, whose file is in as
    /// many as `files`.
    fn initialize(
        sensors: &Sensors,
        queue: &MessageQueue,
        size: i32,
        files: i32,
    ) -> Result<i32, i32> {
        let mut p = Parcel::new();
        p.interface_token(PACKAGE_INTERFACE);
        let mut at = 0;
        p.i32(1).i32(0).i32(4);
        for part in queue.parts() {
            p.i32(1).i32(20).i32(0);
            p.i32(part.offset.try_into().unwrap())
                .i64(part.len.cast_signed());
        }
        p.i32(1).i32(0).i32(files);
        for _ in 0..files {
            p.i32(1).i32(0);
            at = p.data().len();
            p.file(queue.file());
        }
        p.i32(0).i32(size).i32(1);
        let objects = Objects {
            files: vec![(at, queue.file())],
            ..Objects::default()
        };
        let reply = sensors.call_with_objects(INITIALIZE, p.data(), &objects, SENDER)?;
        Ok(Reader::new(reply.data()).i32().unwrap())
    }

    fn queue() -> MessageQueue {
        MessageQueue::new(b"events", 8 * EVENT as u64, true).unwrap()
    }

    fn activate(sensors: &Sensors, which: i32, on: bool) -> Result<i32, i32> {
        call(sensors, ACTIVATE, |p| {
            p.i32(which).bool(on);
        })
    }

    /// The next event in `queue`: its sensor, its type, its tag, and the first
    /// numbers of its value.
    fn next(queue: &MessageQueue) -> Option<(i32, i32, u8, [f32; 4])> {
        let mut event = [0; EVENT];
        queue.read(&mut event).then(|| {
            let word = |at: usize| event[at..at + 4].try_into().unwrap();
            let number = |i| f32::from_le_bytes(word(VALUE_AT + 4 * i));
            (
                i32::from_le_bytes(word(8)),
                i32::from_le_bytes(word(12)),
                event[TAG_AT],
                std::array::from_fn(number),
            )
        })
    }

    fn vector(payload: Payload) -> [f32; 3] {
        let Payload::Vec3(vector) = payload else {
            panic!("{payload:?}");
        };
        vector
    }

    fn is_near(one: &[f32], other: &[f32]) -> bool {
        one.len() == other.len() && one.iter().zip(other).all(|(a, b)| (a - b).abs() < 0.001)
    }

    #[test]
    fn down_is_where_the_display_has_it() {
        let (up, out) = (8.4928, 4.9033);
        for (rotation, wanted) in [
            (0, [0.0, up, out]),
            // Turned to the left, its right side is up.
            (1, [up, 0.0, out]),
            (2, [0.0, -up, out]),
            (3, [-up, 0.0, out]),
        ] {
            let held = Held {
                turn: turn(rotation),
                ..Held::default()
            };
            let down = vector(held.tell(Tells::Down, SECOND));
            assert!(is_near(&down, &wanted), "{rotation}: {down:?}");
            assert_eq!(vector(held.tell(Tells::Moves, SECOND)), [0.0; 3]);
            let turned = Payload::Scalar(quarters_of(turn(rotation)));
            assert_eq!(held.tell(Tells::Turned, SECOND), turned);
            // The attitude has up, turned into the phone's own axes, there too.
            let Payload::Vec4([x, y, z, w]) = held.tell(Tells::Attitude, SECOND) else {
                panic!("four numbers");
            };
            assert!((x * x + y * y + z * z + w * w - 1.0).abs() < 0.001);
            let up = [
                2.0 * (x * z - w * y),
                2.0 * (y * z + w * x),
                1.0 - 2.0 * (x * x + y * y),
            ];
            assert!(is_near(&up.map(|part| part * GRAVITY), &wanted), "{up:?}");
        }
    }

    #[test]
    fn it_turns_the_shorter_way_and_in_a_while() {
        let mut held = Held::default();
        held.turn_to(turn(3), SECOND);
        for (after, quarters) in [(0, 0.0), (150, -0.5), (300, -1.0), (5000, -1.0)] {
            let now = SECOND + Duration::from_millis(after);
            assert!((held.quarters(now) - quarters).abs() < 0.001, "{after}");
            // As strong as ever.
            let down = vector(held.tell(Tells::Down, now));
            let strength = down.iter().map(|part| part * part).sum::<f32>().sqrt();
            assert!((strength - GRAVITY).abs() < 0.001);
        }
        // Back from where it is.
        held.turn_to(turn(0), SECOND + TURNING / 2);
        assert!((held.quarters(SECOND + TURNING / 2) + 0.5).abs() < 0.001);
        assert!(held.quarters(SECOND * 3).abs() < 0.001);
        held.turn_to(turn(1), SECOND * 3);
        assert!((held.quarters(SECOND * 3 + TURNING / 2) - 0.5).abs() < 0.001);
    }

    #[test]
    fn events_lie_as_android_reads_them() {
        let time = Duration::from_nanos(0x0102_0304_0506);
        let one = event(EVENT, time, 7, 9, Payload::Vec3([1.0, 2.0, 3.0]));
        assert_eq!(one.len(), EVENT);
        assert_eq!(one[..8], [6, 5, 4, 3, 2, 1, 0, 0]);
        assert_eq!(one[8..24], [7, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(one[24..36], [0, 0, 128, 63, 0, 0, 0, 64, 0, 0, 64, 64]);
        assert_eq!((one[36], &one[37..]), (3, &[0; EVENT - 37][..]));
        let flushed = event(EVENT, time, 2, 0, Payload::Flushed);
        assert_eq!((flushed[16], &flushed[24..28]), (3, &[1, 0, 0, 0][..]));
    }

    #[test]
    fn those_in_use_tell_when_it_is_time() {
        let (kernel, sensors, queue) = (Kernel::new(), Sensors::default(), queue());
        // No kernel is attached, so no thread writes.
        assert_eq!(initialize(&sensors, &queue, 88, 1), Ok(0));
        let write = |now| sensors.shared.state().write_due(&kernel, now);
        assert_eq!(write(now()), None, "none is in use");
        for which in [1, 5] {
            assert_eq!(activate(&sensors, which, true), Ok(0));
        }
        let period = |nanos: i64| {
            call(&sensors, BATCH, |p| {
                p.i32(1).i64(nanos).i64(0);
            })
        };
        assert_eq!(period(20_000_000), Ok(0));
        let start = now() + SECOND;
        let step = Duration::from_millis(20);
        let due = write(start).unwrap();
        assert_eq!(due, start, "a second late, it starts again from now");
        let (which, kind, tag, down) = next(&queue).unwrap();
        assert_eq!((which, kind, tag), (1, 1, 0));
        assert!(is_near(&down[..3], &[0.0, 8.4928, 4.9033]));
        assert_eq!(next(&queue), Some((5, 27, 4, [0.0; 4])));
        assert_eq!(write(start), Some(start + step));
        assert_eq!(next(&queue).unwrap().0, 1);
        assert_eq!(write(start + step / 2), Some(start + step));
        assert_eq!(next(&queue), None, "it is not time");
        // It is turned: who tells only that does so once.
        sensors.hold(turn(1));
        sensors.hold(turn(1));
        write(start + step);
        assert_eq!(next(&queue).unwrap().0, 1);
        assert_eq!(next(&queue), Some((5, 27, 4, [1.0, 0.0, 0.0, 0.0])));
        write(start + step);
        assert_eq!(next(&queue), None);
        // Neither too often nor too seldom.
        for (asked, given) in [(0, 10), (i64::MAX, 200), (50_000_000, 50)] {
            assert_eq!(period(asked), Ok(0));
            let period = sensors.shared.state().uses[0].period;
            assert_eq!(period, Duration::from_millis(given));
        }
        assert_eq!(activate(&sensors, 1, false), Ok(0));
        assert_eq!(write(start + SECOND), Some(Duration::MAX));
        // Another system_server has used none.
        assert_eq!(initialize(&sensors, &queue, 88, 1), Ok(0));
        assert_eq!(write(start + SECOND), None);
    }

    #[test]
    fn a_thread_tells_and_ends() {
        let (kernel, sensors, queue) = (Kernel::new(), Sensors::default(), queue());
        sensors.attach(&kernel);
        assert_eq!(initialize(&sensors, &queue, 88, 1), Ok(0));
        let flush = |which| {
            call(&sensors, FLUSH, |p| {
                p.i32(which);
            })
        };
        assert_eq!(flush(5), Ok(EX_ILLEGAL_ARGUMENT), "it is not in use");
        assert_eq!(activate(&sensors, 5, true), Ok(0));
        let until = |done: &dyn Fn() -> bool| {
            let limit = now() + SECOND * 5;
            while !done() {
                assert!(now() < limit, "it takes too long");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        until(&|| queue.readable() > 0);
        assert_eq!(next(&queue), Some((5, 27, 4, [0.0; 4])));
        sensors.hold(turn(3));
        until(&|| queue.readable() > 0);
        assert_eq!(next(&queue), Some((5, 27, 4, [3.0, 0.0, 0.0, 0.0])));
        assert_eq!(flush(5), Ok(0));
        let (which, kind, tag, _) = next(&queue).unwrap();
        assert_eq!((which, kind, tag), (5, 0, 3));
        assert_eq!(activate(&sensors, 5, false), Ok(0));
        until(&|| !sensors.shared.state().writes);
        assert_eq!(activate(&sensors, 5, true), Ok(0));
        until(&|| queue.readable() > 0);
        assert_eq!(activate(&sensors, 5, false), Ok(0));
    }

    #[test]
    fn a_queue_that_makes_no_sense_is_not_taken() {
        let sensors = Sensors::default();
        let queue = queue();
        for (size, files) in [(39, 1), (513, 1), (87, 1), (88, 0), (88, 2), (-1, 1)] {
            let taken = initialize(&sensors, &queue, size, files);
            assert_eq!(taken, Err(BAD_VALUE), "{size} {files}");
        }
        let empty = Parcel::new();
        assert_eq!(
            sensors.call(INITIALIZE, empty.data(), SENDER).err(),
            Some(BAD_VALUE)
        );
    }

    #[test]
    fn the_list_has_each_sensor() {
        let mut p = Parcel::new();
        write_list(&mut p);
        let mut r = Reader::new(p.data());
        assert_eq!(r.i32(), Some(5));
        for (i, sensor) in SENSORS.iter().enumerate() {
            assert_eq!(r.i32(), Some(1));
            r.i32().unwrap();
            assert_eq!(r.i32(), Some(handle(i)));
            assert_eq!(r.string().unwrap().as_deref(), Some(sensor.name));
            assert_eq!(r.string().unwrap().as_deref(), Some("budwood"));
            assert_eq!((r.i32(), r.i32()), (Some(1), Some(sensor.kind)));
            assert_eq!(r.string().unwrap().as_deref(), Some(sensor.kind_name));
            r.skip(12).unwrap();
            let least = r.i32().unwrap();
            assert_eq!((r.i32(), r.i32()), (Some(0), Some(0)));
            assert_eq!(r.string(), Some(Some(String::new())));
            let changes = sensor.kind == 27;
            let wanted = if changes {
                (0, 0, 2)
            } else {
                (10_000, 200_000, 0)
            };
            assert_eq!((least, r.i32().unwrap(), r.i32().unwrap()), wanted);
        }
        assert_eq!(r.i32(), None);
    }

    #[test]
    fn it_answers_the_system_alone() {
        let sensors = Sensors::default();
        for which in [0, 6, -1] {
            assert_eq!(activate(&sensors, which, true), Ok(EX_ILLEGAL_ARGUMENT));
        }
        let mode = |mode: i32| {
            call(&sensors, SET_OPERATION_MODE, |p| {
                p.i32(mode);
            })
        };
        assert_eq!(mode(0), Ok(0));
        assert_eq!(mode(1), Ok(EX_UNSUPPORTED_OPERATION));
        for code in [3, 7, 8, 10] {
            assert_eq!(call(&sensors, code, |_| {}), Ok(EX_UNSUPPORTED_OPERATION));
        }
        for code in [0, 11] {
            assert_eq!(call(&sensors, code, |_| {}), Err(UNKNOWN_TRANSACTION));
        }
        assert_eq!(call(&sensors, ACTIVATE, |_| {}), Err(BAD_VALUE));
        let app = Sender {
            euid: 10_100,
            ..SENDER
        };
        let reply = sensors.call(GET_SENSORS_LIST, &[], app).unwrap();
        assert_eq!(Reader::new(reply.data()).i32(), Some(EX_SECURITY));
        assert_eq!(sensors.version(), Some(VERSION));
    }
}
