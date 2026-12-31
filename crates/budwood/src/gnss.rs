//! Android's satellite receiver, answered by budwood: where the Mac is.
//!
//! Android asks for positions while an app of its does, which it has let the
//! user allow. Only then is macOS asked, which asks the user once more, by the
//! Mac app that is used ([`crate::serving`], `window/place.rs`). One position
//! may be given on the command line instead.
//!
//! macOS tells a position when it changes. Android expects one as often as it
//! asked to have it, as a receiver finds one, so it is told the last again for as
//! long as it asks. There are no satellites to tell of, and what only a receiver
//! can do is refused.
//!
//! Codes are the order of the interface's methods, version 6, and layouts the
//! order of each parcelable's fields, as the image's
//! `android.hardware.gnss-V6-cpp.so` has them.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, Callbacks, HostService, Objects, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{EX_ILLEGAL_ARGUMENT, EX_SECURITY, Parcel, Reader};

use crate::serving;

/// The HAL's name in servicemanager.
pub const NAME: &str = "android.hardware.gnss.IGnss/default";
/// Its package, as a VINTF manifest declares it.
pub const PACKAGE: &str = "android.hardware.gnss";
/// Its instance there.
pub const INSTANCE: &str = "IGnss/default";
/// Its interface version, and its hash, as the image's version 6 has it.
pub const VERSION: Version = Version {
    number: 6,
    hash: "da99c936e327ce4b93e04fdfa4c7770913667f21",
};

const INTERFACE: &str = "android.hardware.gnss.IGnss";
const CALLBACK_INTERFACE: &str = "android.hardware.gnss.IGnssCallback";

/// `IGnss`' calls.
const SET_CALLBACK: u32 = 1;
const CLOSE: u32 = 2;
const START: u32 = 14;
const STOP: u32 = 15;
const INJECT_TIME: u32 = 16;
const INJECT_LOCATION: u32 = 17;
const INJECT_BEST_LOCATION: u32 = 18;
const DELETE_AIDING_DATA: u32 = 19;
const SET_POSITION_MODE: u32 = 20;
const START_SV_STATUS: u32 = 23;
const STOP_NMEA: u32 = 26;
/// Its last call.
const LAST_CALL: u32 = 27;

/// `IGnssCallback`'s.
const SET_CAPABILITIES: u32 = 1;
const STATUS: u32 = 2;
const LOCATION: u32 = 4;

/// `CAPABILITY_SCHEDULING`: it finds positions as often as asked by itself.
const SCHEDULING: i32 = 1;
/// `GnssStatusValue`: a session begins, or ends.
const BEGINS: i32 = 1;
const ENDS: i32 = 2;

/// `AID_SYSTEM`, system_server's user.
const SYSTEM: u32 = 1000;

/// How often Android is told where it is, at most and at least.
const OFTEN: Duration = Duration::from_secs(1);
const SELDOM: Duration = Duration::from_secs(60);

/// Where something is, as macOS says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// The latitude and the longitude, in ten millionths of a degree.
    pub at: (i32, i32),
    /// How far off that may be, in millimetres.
    pub within: u32,
    /// The height above the sea, and how far off that may be, in millimetres.
    pub height: Option<(i32, u32)>,
    /// How fast it moves, in millimetres a second.
    pub speed: Option<u32>,
    /// Where to, in thousandths of a degree from north by east.
    pub course: Option<u32>,
}

/// How many parts a degree has in [`Position::at`].
const DEGREE: f64 = 1e7;

impl Position {
    /// The one of `LATITUDE,LONGITUDE`, in degrees, as exact as satellites are.
    pub fn parse(text: &str) -> Option<Self> {
        let (latitude, longitude) = text.split_once(',')?;
        let degrees = |text: &str, most: f64| {
            let degrees: f64 = text.trim().parse().ok()?;
            Self::degrees(degrees, most)
        };
        Some(Self {
            at: (degrees(latitude, 90.0)?, degrees(longitude, 180.0)?),
            within: 5000,
            height: None,
            speed: None,
            course: None,
        })
    }

    /// `degrees`, of which there are up to `most`, as [`Position::at`] has them.
    pub(crate) fn degrees(degrees: f64, most: f64) -> Option<i32> {
        #[expect(clippy::cast_possible_truncation, reason = "up to 1.8 billion")]
        let parts = (degrees * DEGREE).round() as i32;
        // Not where there is no number, either.
        (degrees.abs() <= most).then_some(parts)
    }

    /// `GnssLocation`, found at `now`: since 1970, and since the Mac started.
    fn write(&self, p: &mut Parcel, (now, up): (Duration, Duration)) {
        const LAT_LONG: i32 = 0x1;
        const ALTITUDE: i32 = 0x2;
        const SPEED: i32 = 0x4;
        const BEARING: i32 = 0x8;
        const HORIZONTAL: i32 = 0x10;
        const VERTICAL: i32 = 0x20;
        let has = LAT_LONG
            | HORIZONTAL
            | self.height.map_or(0, |_| ALTITUDE | VERTICAL)
            | self.speed.map_or(0, |_| SPEED)
            | self.course.map_or(0, |_| BEARING);
        let thousandths = |n: u32| f64::from(n) / 1000.0;
        let (height, height_within) = self.height.unwrap_or_default();
        p.i32(1).parcelable(|p| {
            p.i32(has);
            for number in [
                f64::from(self.at.0) / DEGREE,
                f64::from(self.at.1) / DEGREE,
                f64::from(height) / 1000.0,
                thousandths(self.speed.unwrap_or(0)),
                thousandths(self.course.unwrap_or(0)),
                thousandths(self.within),
                thousandths(height_within),
                // How exact the speed and the course are is not said.
                0.0,
                0.0,
            ] {
                p.i64(number.to_bits().cast_signed());
            }
            p.i64(i64::try_from(now.as_millis()).unwrap_or(i64::MAX));
            // `ElapsedRealtime`: the time is there, and how exact it is not.
            p.i32(1).parcelable(|p| {
                p.i32(1);
                p.i64(i64::try_from(up.as_nanos()).unwrap_or(i64::MAX));
                p.i64(0);
            });
        });
    }
}

#[derive(Debug, Default)]
struct State {
    /// The handle of who is told.
    callback: Option<u32>,
    /// Those of who was before, to let go of.
    gone: Vec<u32>,
    /// Whether positions are wanted, and how often.
    wanted: bool,
    period: Duration,
    position: Option<Position>,
    /// Whether the position is new, and so is told at once.
    is_new: bool,
    /// Whether a thread tells them.
    tells: bool,
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
    /// How to call back.
    callbacks: OnceLock<Callbacks>,
    /// The position that was given on the command line.
    fixed: Option<Position>,
}

/// What is to be done next.
#[derive(Debug, PartialEq, Eq)]
enum Next {
    /// To tell this handle this position.
    Tell(u32, Position),
    /// To wait for as long.
    Wait(Duration),
    /// Nobody wants to know any more.
    End,
}

impl State {
    /// What is next where the last was told `since`.
    fn next(&mut self, since: Option<Duration>) -> Next {
        let (true, Some(callback)) = (self.wanted, self.callback) else {
            return Next::End;
        };
        let period = self.period.clamp(OFTEN, SELDOM);
        let Some(position) = self.position else {
            return Next::Wait(SELDOM);
        };
        let rest = since.map_or(Duration::ZERO, |since| period.saturating_sub(since));
        if self.is_new || rest.is_zero() {
            self.is_new = false;
            Next::Tell(callback, position)
        } else {
            Next::Wait(rest)
        }
    }
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn send(&self, handle: u32, code: u32, write: impl FnOnce(&mut Parcel)) {
        let mut p = Parcel::new();
        p.interface_token(CALLBACK_INTERFACE);
        write(&mut p);
        if let Some(callbacks) = self.callbacks.get() {
            callbacks.send(vec![(handle, code, p)], &[]);
        }
    }

    /// Says whether it begins or ends, to who is told, and to the Mac app.
    fn say(&self, begins: bool) {
        let (callback, gone) = {
            let mut state = self.state();
            (state.callback, std::mem::take(&mut state.gone))
        };
        if let Some(callbacks) = self.callbacks.get() {
            callbacks.send(Vec::new(), &gone);
        }
        if let Some(callback) = callback {
            let status = if begins { BEGINS } else { ENDS };
            self.send(callback, STATUS, |p| {
                p.i32(status);
            });
        }
        if self.fixed.is_none() {
            serving::locate(begins);
        }
    }

    /// Tells positions for as long as they are wanted. No lock is held while it
    /// calls, as answering a call takes it.
    fn tell(&self) {
        loop {
            {
                // An old one may be of anywhere.
                let mut state = self.state();
                state.position = self.fixed;
                state.is_new = true;
            }
            self.say(true);
            let mut last = None;
            loop {
                let mut state = self.state();
                match state.next(last.map(|last| now().1.saturating_sub(last))) {
                    Next::End => break,
                    Next::Wait(rest) => {
                        let waited = self.changed.wait_timeout(state, rest);
                        drop(waited.unwrap_or_else(PoisonError::into_inner));
                    }
                    Next::Tell(callback, position) => {
                        drop(state);
                        let time = now();
                        self.send(callback, LOCATION, |p| position.write(p, time));
                        last = Some(time.1);
                    }
                }
            }
            self.say(false);
            let mut state = self.state();
            if !state.wanted || state.callback.is_none() {
                state.tells = false;
                break;
            }
        }
    }
}

/// The time since 1970, and that since the Mac started by the clock Android
/// times positions with, `CLOCK_BOOTTIME`.
fn now() -> (Duration, Duration) {
    const CLOCK_BOOTTIME: u64 = 7;
    let clock = lx::clock::host_clock(CLOCK_BOOTTIME).expect("the host has it");
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    (since.unwrap_or_default(), lx::clock::now(clock))
}

/// Says, once, that macOS cannot be asked from here, and what can be done.
pub(crate) fn cannot_ask() {
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        eprintln!(
            "budwood: an app asks where it is, and macOS tells only Mac apps: \
             make it one with File > Make Mac App, or start Android with --location"
        );
    });
}

/// The one that macOS tells of positions.
static ONE: OnceLock<Arc<Shared>> = OnceLock::new();

/// The Mac is at `position`.
pub(crate) fn found(position: Position) {
    if let Some(shared) = ONE.get() {
        shared.find(position);
    }
}

impl Shared {
    fn find(&self, position: Position) {
        let mut state = self.state();
        // None is kept that nobody asked for.
        if state.wanted {
            state.is_new = state.position != Some(position);
            state.position = Some(position);
            drop(state);
            self.changed.notify_one();
        }
    }
}

/// `IGnss`, of a receiver that is where the Mac is.
#[derive(Debug, Default)]
pub struct Gnss(Arc<Shared>);

impl Gnss {
    /// A receiver that is at `fixed`, or where macOS says.
    pub fn new(fixed: Option<Position>) -> Self {
        let shared = Arc::new(Shared {
            fixed,
            ..Shared::default()
        });
        let _ = ONE.set(Arc::clone(&shared));
        Self(shared)
    }

    /// `setCallback`: whom to tell from now on.
    fn set_callback(&self, r: &Reader<'_>, objects: &Objects) -> Option<Parcel> {
        let callback = objects.binder(r.at())?;
        let mut state = self.0.state();
        let old = state.callback.replace(callback);
        state.gone.extend(old);
        state.wanted = false;
        drop(state);
        self.0.changed.notify_one();
        let mut can = Parcel::new();
        can.interface_token(CALLBACK_INTERFACE).i32(SCHEDULING);
        let mut p = done();
        p.keep(callback).then_call(callback, SET_CAPABILITIES, can);
        Some(p)
    }

    /// `start`, or `stop`.
    fn want(&self, wanted: bool) -> Parcel {
        let mut state = self.0.state();
        state.wanted = wanted;
        if wanted && !state.tells {
            let shared = Arc::clone(&self.0);
            let thread = std::thread::Builder::new().name("gnss".into());
            state.tells = thread.spawn(move || shared.tell()).is_ok();
        }
        drop(state);
        self.0.changed.notify_one();
        done()
    }

    /// `setPositionMode`: how often to tell.
    fn set_mode(&self, r: &mut Reader<'_>) -> Option<Parcel> {
        // Not null, its size, and whether servers help and how often it is done.
        (r.i32()? != 0).then_some(())?;
        r.skip(12)?;
        let period = r.i32()?;
        self.0.state().period = Duration::from_millis(u64::try_from(period).unwrap_or(0));
        self.0.changed.notify_one();
        Some(done())
    }
}

fn done() -> Parcel {
    let mut p = Parcel::new();
    p.no_exception();
    p
}

impl HostService for Gnss {
    fn descriptor(&self) -> &str {
        INTERFACE
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn served(&self, callbacks: Callbacks) {
        let _ = self.0.callbacks.set(callbacks);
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
        // An app asks system_server, which knows whether the user lets it.
        if !matches!(sender.euid, 0 | SYSTEM) {
            let mut p = Parcel::new();
            p.exception(EX_SECURITY, "only for the system");
            return Ok(p);
        }
        let mut r = Reader::new(data);
        let answer = match code {
            SET_CALLBACK => {
                r.interface_token().ok_or(BAD_VALUE)?;
                self.set_callback(&r, objects)
            }
            SET_POSITION_MODE => {
                r.interface_token().ok_or(BAD_VALUE)?;
                self.set_mode(&mut r)
            }
            START => {
                if self.0.state().callback.is_none() {
                    let mut p = Parcel::new();
                    p.exception(EX_ILLEGAL_ARGUMENT, "nobody is to be told");
                    return Ok(p);
                }
                Some(self.want(true))
            }
            STOP | CLOSE => Some(self.want(false)),
            // What would help a receiver, and what it has of satellites: none.
            INJECT_TIME
            | INJECT_LOCATION
            | INJECT_BEST_LOCATION
            | DELETE_AIDING_DATA
            | START_SV_STATUS..=STOP_NMEA => Some(done()),
            // The interfaces of what else one may do.
            _ if (1..=LAST_CALL).contains(&code) => {
                return Parcel::unsupported("budwood has no satellites");
            }
            _ => return Err(UNKNOWN_TRANSACTION),
        };
        answer.ok_or(BAD_VALUE)
    }
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::EX_UNSUPPORTED_OPERATION;

    use super::*;
    use crate::testing::SENDER;

    const HERE: Position = Position {
        at: (488_583_700, -22_944_810),
        within: 12_500,
        height: Some((-3500, 4000)),
        speed: Some(1500),
        course: Some(270_000),
    };

    fn call(gnss: &Gnss, code: u32, write: impl FnOnce(&mut Parcel)) -> Result<i32, i32> {
        let mut p = Parcel::new();
        p.interface_token(INTERFACE);
        write(&mut p);
        let reply = gnss.call(code, p.data(), SENDER)?;
        Ok(Reader::new(reply.data()).i32().unwrap())
    }

    /// `setCallback` with `handle`: the reply.
    fn set_callback(gnss: &Gnss, handle: u32) -> Parcel {
        let mut p = Parcel::new();
        p.interface_token(INTERFACE);
        let at = p.data().len();
        p.handle(handle);
        let objects = Objects {
            binders: vec![(at, handle)],
            ..Objects::default()
        };
        gnss.call_with_objects(SET_CALLBACK, p.data(), &objects, SENDER)
            .unwrap()
    }

    #[test]
    fn a_position_is_two_numbers_of_degrees() {
        let parsed = Position::parse("48.85837, -2.294481").unwrap();
        assert_eq!((parsed.at, parsed.within), (HERE.at, 5000));
        assert_eq!(Position::parse("-90,180").unwrap().at.1, 1_800_000_000);
        for bad in ["", "1", "91,0", "0,180.1", "a,1", "1,NaN", "1,2,3", "inf,0"] {
            assert_eq!(Position::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_position_lies_as_android_reads_it() {
        let write = |position: Position| {
            let mut p = Parcel::new();
            position.write(
                &mut p,
                (Duration::from_millis(77), Duration::from_nanos(88)),
            );
            p.into_data()
        };
        let data = write(HERE);
        let mut r = Reader::new(&data);
        assert_eq!(r.i32(), Some(1));
        assert_eq!(r.i32(), Some(i32::try_from(data.len() - 4).unwrap()));
        assert_eq!(r.i32(), Some(0x3f));
        let numbers: Vec<f64> = (0..9)
            .map(|_| f64::from_bits(r.i64().unwrap().cast_unsigned()))
            .collect();
        let wanted = [48.85837, -2.294481, -3.5, 1.5, 270.0, 12.5, 4.0, 0.0, 0.0];
        assert_eq!(numbers, wanted);
        assert_eq!(r.i64(), Some(77));
        assert_eq!((r.i32(), r.i32(), r.i32()), (Some(1), Some(24), Some(1)));
        assert_eq!((r.i64(), r.i64(), r.i32()), (Some(88), Some(0), None));
        let least = write(Position::parse("1,2").unwrap());
        assert_eq!(Reader::new(&least[8..]).i32(), Some(0x11));
    }

    #[test]
    fn who_is_told_is_kept_and_told_what_it_can() {
        let gnss = Gnss::default();
        assert_eq!(call(&gnss, START, |_| {}), Ok(EX_ILLEGAL_ARGUMENT));
        let reply = set_callback(&gnss, 7);
        assert_eq!(reply.kept(), [7]);
        let [(7, SET_CAPABILITIES, told)] = reply.calls() else {
            panic!("{:?}", reply.calls());
        };
        let mut r = Reader::new(told.data());
        assert_eq!(r.interface_token().as_deref(), Some(CALLBACK_INTERFACE));
        assert_eq!(r.i32(), Some(SCHEDULING));
        set_callback(&gnss, 8);
        let state = gnss.0.state();
        assert_eq!((state.callback, &state.gone[..]), (Some(8), &[7][..]));
        drop(state);
        assert_eq!(call(&gnss, SET_CALLBACK, |_| {}), Err(BAD_VALUE));
    }

    #[test]
    fn it_tells_as_often_as_asked_and_at_once_what_is_new() {
        let mode = |gnss: &Gnss, period: i32| {
            call(gnss, SET_POSITION_MODE, |p| {
                p.i32(1).parcelable(|p| {
                    p.i32(0).i32(0).i32(period).i32(0).i32(0).bool(false);
                });
            })
        };
        let gnss = Gnss::default();
        assert_eq!(mode(&gnss, 5000), Ok(0));
        let second = Duration::from_secs(1);
        let next = |since: Option<u32>| gnss.0.state().next(since.map(|n| second * n));
        assert_eq!(next(None), Next::End);
        set_callback(&gnss, 7);
        // None that comes unasked is kept.
        gnss.0.find(HERE);
        assert_eq!((next(None), gnss.0.state().position), (Next::End, None));
        gnss.0.state().wanted = true;
        assert_eq!(next(None), Next::Wait(SELDOM), "until it is known");
        gnss.0.find(HERE);
        assert_eq!(next(Some(0)), Next::Tell(7, HERE));
        gnss.0.find(HERE);
        assert_eq!(next(Some(2)), Next::Wait(second * 3));
        assert_eq!(next(Some(5)), Next::Tell(7, HERE));
        for (period, rest) in [(0, OFTEN), (i32::MAX, SELDOM), (-1, OFTEN)] {
            assert_eq!(mode(&gnss, period), Ok(0));
            assert_eq!(next(Some(0)), Next::Wait(rest));
        }
        assert_eq!(call(&gnss, STOP, |_| {}), Ok(0));
        assert_eq!(next(None), Next::End);
    }

    #[test]
    fn a_thread_runs_while_it_is_asked() {
        let gnss = Gnss(Arc::new(Shared {
            fixed: Position::parse("1,2"),
            ..Shared::default()
        }));
        set_callback(&gnss, 7);
        assert_eq!(call(&gnss, START, |_| {}), Ok(0));
        let until = |done: &dyn Fn(&State) -> bool| {
            let limit = now().1 + Duration::from_secs(5);
            while !done(&gnss.0.state()) {
                assert!(now().1 < limit, "it takes too long");
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        until(&|state| state.tells && !state.is_new);
        assert_eq!(call(&gnss, STOP, |_| {}), Ok(0));
        until(&|state| !state.tells);
    }

    #[test]
    fn it_answers_the_system_alone() {
        let gnss = Gnss::default();
        for code in [2, 15, 16, 17, 18, 19, 23, 24, 25, 26] {
            assert_eq!(call(&gnss, code, |_| {}), Ok(0), "{code}");
        }
        for code in [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 21, 22, 27] {
            let refused = call(&gnss, code, |_| {});
            assert_eq!(refused, Ok(EX_UNSUPPORTED_OPERATION), "{code}");
        }
        for code in [0, 28] {
            assert_eq!(call(&gnss, code, |_| {}), Err(UNKNOWN_TRANSACTION));
        }
        let app = Sender {
            euid: 10_100,
            ..SENDER
        };
        let reply = gnss.call(START, &[], app).unwrap();
        assert_eq!(Reader::new(reply.data()).i32(), Some(EX_SECURITY));
        assert_eq!(gnss.version(), Some(VERSION));
    }
}
