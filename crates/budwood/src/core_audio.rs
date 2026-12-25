//! The Mac's sound output, through Core Audio.
//!
//! macOS plays sound by asking for it: a thread of Core Audio's calls
//! budwood back each few milliseconds for the next frames, and says when the
//! first of them will be heard. It must never wait, so what is to play lies
//! in a ring that one thread fills and Core Audio's empties, with no lock.
//!
//! The output is the one the user has chosen, and macOS moves the sound when
//! they choose another, as when headphones connect. It converts to that
//! output's own format. How late the sound is heard is each output's own, so
//! [`changes`] tells when to ask again.

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::time::Duration;

use crate::speaker::{FRAME_SIZE, RATE, duration_of, frames_in};

/// A `ComponentInstance`.
type Unit = *mut c_void;
/// An `OSStatus`: 0 is success.
type Status = i32;

/// `AudioComponentDescription`.
#[repr(C)]
struct Description {
    kind: u32,
    subtype: u32,
    manufacturer: u32,
    flags: u32,
    mask: u32,
}

/// `AudioStreamBasicDescription`.
#[repr(C)]
struct Format {
    rate: f64,
    id: u32,
    flags: u32,
    bytes_per_packet: u32,
    frames_per_packet: u32,
    bytes_per_frame: u32,
    channels: u32,
    bits: u32,
    reserved: u32,
}

/// The start of an `AudioTimeStamp`.
#[repr(C)]
struct TimeStamp {
    sample: f64,
    host: u64,
}

/// An `AudioBufferList` of one buffer.
#[repr(C)]
struct Buffers {
    count: u32,
    buffer: Buffer,
}

/// `AudioBuffer`.
#[repr(C)]
struct Buffer {
    channels: u32,
    size: u32,
    data: *mut c_void,
}

type Listener = unsafe extern "C" fn(u32, u32, *const Address, *mut c_void) -> Status;

type Render =
    unsafe extern "C" fn(*mut c_void, *mut u32, *const TimeStamp, u32, u32, *mut Buffers) -> Status;

/// `AURenderCallbackStruct`.
#[repr(C)]
struct Callback {
    render: Render,
    context: *const c_void,
}

/// `AudioObjectPropertyAddress`.
#[repr(C)]
struct Address {
    selector: u32,
    scope: u32,
    element: u32,
}

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioComponentFindNext(after: *mut c_void, description: *const Description) -> *mut c_void;
    fn AudioComponentInstanceNew(component: *mut c_void, unit: *mut Unit) -> Status;
    fn AudioComponentInstanceDispose(unit: Unit) -> Status;
    fn AudioUnitInitialize(unit: Unit) -> Status;
    fn AudioUnitUninitialize(unit: Unit) -> Status;
    fn AudioUnitSetProperty(
        unit: Unit,
        property: u32,
        scope: u32,
        element: u32,
        value: *const c_void,
        size: u32,
    ) -> Status;
    fn AudioUnitGetProperty(
        unit: Unit,
        property: u32,
        scope: u32,
        element: u32,
        value: *mut c_void,
        size: *mut u32,
    ) -> Status;
    fn AudioOutputUnitStart(unit: Unit) -> Status;
    fn AudioOutputUnitStop(unit: Unit) -> Status;
}

#[link(name = "CoreAudio", kind = "framework")]
unsafe extern "C" {
    fn AudioObjectGetPropertyData(
        object: u32,
        address: *const Address,
        qualifier_size: u32,
        qualifier: *const c_void,
        size: *mut u32,
        value: *mut c_void,
    ) -> Status;
    fn AudioObjectAddPropertyListener(
        object: u32,
        address: *const Address,
        listener: Listener,
        context: *mut c_void,
    ) -> Status;
    fn AudioConvertHostTimeToNanos(host: u64) -> u64;
}

/// A four-letter code.
const fn code(letters: [u8; 4]) -> u32 {
    u32::from_be_bytes(letters)
}

/// `AudioUnit`'s properties and scopes.
const STREAM_FORMAT: u32 = 8;
const RENDER_CALLBACK: u32 = 23;
const CURRENT_DEVICE: u32 = 2000;
const GLOBAL: u32 = 0;
const INPUT: u32 = 1;

/// `kAudioObjectSystemObject`.
const SYSTEM: u32 = 1;

/// How many times the Mac's output has become another.
static CHANGES: AtomicU64 = AtomicU64::new(0);

/// Core Audio's callback for when the Mac's output becomes another.
unsafe extern "C" fn changed(_: u32, _: u32, _: *const Address, _: *mut c_void) -> Status {
    CHANGES.fetch_add(1, Ordering::Release);
    0
}

/// How many times the Mac's output has become another since this was first
/// asked.
pub fn changes() -> u64 {
    static LISTENS: Once = Once::new();
    LISTENS.call_once(|| {
        let output = Address {
            selector: code(*b"dOut"),
            scope: code(*b"glob"),
            element: 0,
        };
        // SAFETY: the address is one, and the callback needs no context. If
        // it cannot be added, the output is taken to stay as it is.
        unsafe { AudioObjectAddPropertyListener(SYSTEM, &raw const output, changed, null_mut()) };
    });
    CHANGES.load(Ordering::Acquire)
}

/// `size_of`, as Core Audio takes it.
fn size_of<T>() -> u32 {
    u32::try_from(core::mem::size_of::<T>()).expect("a small structure")
}

/// What the thread that fills the ring and Core Audio's share. Frames are
/// counted from when the output was opened.
#[derive(Debug)]
struct Ring {
    /// Each frame's two samples, as they lie in memory.
    frames: Box<[AtomicU64]>,
    written: AtomicU64,
    /// How many Core Audio took.
    taken: AtomicU64,
    /// Whether it may take any. It gets silence if not.
    plays: AtomicBool,
    /// Whether it is taking some now.
    taking: AtomicBool,
    /// How long after Core Audio's time a frame is heard, in nanoseconds.
    delay: AtomicU64,
    /// Odd while the two below change.
    version: AtomicU64,
    /// The first frame it took last, and when that is heard, in nanoseconds.
    first: AtomicU64,
    heard_at: AtomicU64,
}

impl Ring {
    fn new(capacity: u64) -> Self {
        Self {
            frames: (0..capacity).map(|_| AtomicU64::new(0)).collect(),
            written: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            plays: AtomicBool::new(false),
            taking: AtomicBool::new(false),
            delay: AtomicU64::new(0),
            version: AtomicU64::new(0),
            first: AtomicU64::new(0),
            heard_at: AtomicU64::new(0),
        }
    }

    fn slot(&self, frame: u64) -> &AtomicU64 {
        let index = frame % self.frames.len() as u64;
        &self.frames[usize::try_from(index).expect("in the ring")]
    }

    /// How many frames wait to be taken.
    fn waiting(&self) -> u64 {
        self.written.load(Ordering::Acquire) - self.taken.load(Ordering::Acquire)
    }

    fn room(&self) -> u64 {
        self.frames.len() as u64 - self.waiting()
    }

    /// Adds `frames`, for which there is room.
    fn fill(&self, frames: &[u64]) {
        let mut at = self.written.load(Ordering::Relaxed);
        for &frame in frames {
            self.slot(at).store(frame, Ordering::Relaxed);
            at += 1;
        }
        self.written.store(at, Ordering::Release);
    }

    /// Core Audio's side: gives the next frames, of which the first is heard
    /// at `at`, and silence after the last.
    fn take(&self, frames: &mut [u64], at: u64) {
        // Whoever stops it from playing then waits for this to end.
        self.taking.store(true, Ordering::SeqCst);
        let count = if self.plays.load(Ordering::SeqCst) {
            self.waiting().min(frames.len() as u64)
        } else {
            0
        };
        let first = self.taken.load(Ordering::Relaxed);
        let (some, none) = frames.split_at_mut(usize::try_from(count).expect("no more than asked"));
        for (frame, number) in some.iter_mut().zip(first..) {
            *frame = self.slot(number).load(Ordering::Relaxed);
        }
        none.fill(0);
        if count > 0 {
            self.set_heard(first, at);
            self.taken.store(first + count, Ordering::Release);
        }
        self.taking.store(false, Ordering::SeqCst);
    }

    fn set_heard(&self, first: u64, at: u64) {
        self.version.fetch_add(1, Ordering::AcqRel);
        self.first.store(first, Ordering::Release);
        self.heard_at.store(at, Ordering::Release);
        self.version.fetch_add(1, Ordering::AcqRel);
    }

    /// How many frames have been heard by `now`.
    fn heard(&self, now: Duration) -> u64 {
        let (first, at) = loop {
            let before = self.version.load(Ordering::Acquire);
            let pair = (
                self.first.load(Ordering::Acquire),
                self.heard_at.load(Ordering::Acquire),
            );
            if before.is_multiple_of(2) && self.version.load(Ordering::Acquire) == before {
                break pair;
            }
            core::hint::spin_loop();
        };
        let at = Duration::from_nanos(at);
        let heard = if now >= at {
            first.saturating_add(frames_in(now - at))
        } else {
            first.saturating_sub(frames_in(at - now))
        };
        heard.min(self.taken.load(Ordering::Acquire))
    }

    /// Has Core Audio take no more, from when this returns.
    fn pause(&self) {
        self.plays.store(false, Ordering::SeqCst);
        while self.taking.load(Ordering::SeqCst) {
            core::hint::spin_loop();
        }
    }

    /// Drops what was not taken, while paused, and returns how many frames.
    fn drop_waiting(&self) -> u64 {
        let dropped = self.waiting();
        let written = self.written.load(Ordering::Relaxed);
        self.taken.store(written, Ordering::Release);
        self.set_heard(written, 0);
        dropped
    }
}

/// Core Audio's callback: `context` is the [`Ring`].
unsafe extern "C" fn render(
    context: *mut c_void,
    _flags: *mut u32,
    time: *const TimeStamp,
    _bus: u32,
    _frames: u32,
    buffers: *mut Buffers,
) -> Status {
    // SAFETY: the ring outlives the unit that calls this (`Output::drop`),
    // and Core Audio gives a time and a list of one buffer, as the format it
    // was told of has both channels in one.
    let ring = unsafe { &*context.cast::<Ring>() };
    // SAFETY: as above.
    let time = unsafe { &*time };
    // SAFETY: as above.
    let buffer = unsafe { &(*buffers).buffer };
    if buffer.data.is_null() {
        return 0;
    }
    let len = usize::try_from(buffer.size / FRAME_SIZE).expect("in memory");
    // SAFETY: the buffer is `size` bytes, for this call alone, and Core Audio
    // aligns it for more than 8 bytes.
    let frames = unsafe { core::slice::from_raw_parts_mut(buffer.data.cast::<u64>(), len) };
    // SAFETY: it only converts a number.
    let at = unsafe { AudioConvertHostTimeToNanos(time.host) };
    ring.take(frames, at + ring.delay.load(Ordering::Relaxed));
    0
}

/// The Mac's output, open.
#[derive(Debug)]
pub struct Output {
    unit: Unit,
    ring: Arc<Ring>,
    /// Whether macOS plays what it takes.
    runs: bool,
    /// How many frames were played before it was opened, less those dropped
    /// since.
    base: i64,
    /// How many had been heard when last asked: it never goes back.
    heard: u64,
}

// SAFETY: a unit may be used from any thread, one at a time, which owning it
// ensures.
unsafe impl Send for Output {}

impl Output {
    /// The user's output, with room for `capacity` frames, after `played`
    /// were played otherwise. `None` if macOS has none to give.
    pub fn open(capacity: u64, played: u64) -> Option<Self> {
        let description = Description {
            kind: code(*b"auou"),
            subtype: code(*b"def "),
            manufacturer: code(*b"appl"),
            flags: 0,
            mask: 0,
        };
        let mut unit = null_mut();
        // SAFETY: the description is one, to look for from the first.
        let component = unsafe { AudioComponentFindNext(null_mut(), &raw const description) };
        if component.is_null() {
            return None;
        }
        // SAFETY: the component is one, and `unit` takes the instance.
        if unsafe { AudioComponentInstanceNew(component, &raw mut unit) } != 0 {
            return None;
        }
        // From here on, dropping it disposes of the unit.
        let output = Self {
            unit,
            ring: Arc::new(Ring::new(capacity)),
            runs: false,
            base: played.cast_signed(),
            heard: 0,
        };
        let format = Format {
            rate: RATE.into(),
            id: code(*b"lpcm"),
            // Floats, packed.
            flags: 1 + 8,
            bytes_per_packet: FRAME_SIZE,
            frames_per_packet: 1,
            bytes_per_frame: FRAME_SIZE,
            channels: 2,
            bits: 32,
            reserved: 0,
        };
        let callback = Callback {
            render,
            context: Arc::as_ptr(&output.ring).cast(),
        };
        let ready = output.set(STREAM_FORMAT, &format)
            && output.set(RENDER_CALLBACK, &callback)
            // SAFETY: the unit is new, and has all it needs.
            && unsafe { AudioUnitInitialize(unit) } == 0;
        ready.then_some(output)
    }

    /// Sets a property of what goes into the unit.
    fn set<T>(&self, property: u32, value: &T) -> bool {
        let value: *const T = value;
        // SAFETY: the value is the one the property has, of its size.
        unsafe {
            AudioUnitSetProperty(self.unit, property, INPUT, 0, value.cast(), size_of::<T>()) == 0
        }
    }

    /// The device it plays on now.
    fn device(&self) -> Option<u32> {
        let (mut device, mut size) = (0u32, size_of::<u32>());
        let to = (&raw mut device).cast();
        // SAFETY: the property is a `u32`, for which there is room.
        let status = unsafe {
            AudioUnitGetProperty(self.unit, CURRENT_DEVICE, GLOBAL, 0, to, &raw mut size)
        };
        (status == 0).then_some(device)
    }

    /// How long after the time Core Audio gives for a frame it is heard:
    /// what the device and its first stream say they add.
    fn delay(&self) -> Option<Duration> {
        let output = code(*b"outp");
        let device = self.device()?;
        let rate: f64 = property(device, code(*b"nsrt"), output)?;
        let latency = code(*b"ltnc");
        let stream = property(device, code(*b"stm#"), output)
            .and_then(|stream: u32| property(stream, latency, code(*b"glob")));
        let frames: u32 =
            property(device, latency, output).unwrap_or(0u32) + stream.unwrap_or(0u32);
        Duration::try_from_secs_f64(f64::from(frames) / rate).ok()
    }

    /// Learns how late sound is heard on the output it plays on now.
    pub fn follow(&mut self) {
        let delay = self.delay().unwrap_or_default().as_nanos();
        let delay = u64::try_from(delay).unwrap_or(0);
        self.ring.delay.store(delay, Ordering::Relaxed);
    }

    /// Begins to play, or goes on. False if macOS will not.
    pub fn play(&mut self) -> bool {
        if !self.runs {
            self.follow();
            // SAFETY: the unit is initialised.
            self.runs = unsafe { AudioOutputUnitStart(self.unit) } == 0;
        }
        self.ring.plays.store(true, Ordering::SeqCst);
        self.runs
    }

    /// Plays no more, and keeps what waits.
    pub fn pause(&mut self) {
        self.ring.pause();
    }

    /// Lets the Mac's output rest.
    pub fn stop(&mut self) {
        self.pause();
        if self.runs {
            // SAFETY: the unit runs. No callback comes once this returns.
            unsafe { AudioOutputUnitStop(self.unit) };
            self.runs = false;
        }
    }

    /// Drops what waits.
    pub fn flush(&mut self) {
        self.pause();
        self.base -= self.ring.drop_waiting().cast_signed();
    }

    /// How many frames have been heard, but for those dropped.
    pub fn played(&mut self, now: Duration) -> u64 {
        self.heard = self.heard.max(self.ring.heard(now));
        self.heard.saturating_add_signed(self.base)
    }

    /// How many frames it was given, but for those dropped.
    pub fn written(&self) -> u64 {
        let written = self.ring.written.load(Ordering::Relaxed);
        written.saturating_add_signed(self.base)
    }

    /// How many frames it has room for.
    pub fn room(&self) -> u64 {
        self.ring.room()
    }

    /// How long until there may be room for `frames`: not before that. It
    /// may be longer, as Core Audio takes many at a time.
    pub fn until_room(&self, frames: u64) -> Duration {
        /// Core Audio takes some every few of these.
        const LEAST: Duration = Duration::from_millis(1);
        match frames.saturating_sub(self.room()) {
            0 => Duration::ZERO,
            short => duration_of(short).max(LEAST),
        }
    }

    /// Gives it `frames`, for which it has room.
    pub fn write(&mut self, frames: &[u64]) {
        self.ring.fill(frames);
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.stop();
        // SAFETY: the unit is this value's own. It calls back no more, so the
        // ring can go after it.
        unsafe { AudioUnitUninitialize(self.unit) };
        // SAFETY: as above, and it is not used again.
        unsafe { AudioComponentInstanceDispose(self.unit) };
    }
}

/// A property of `object`, or the first of several.
fn property<T: Copy + Default>(object: u32, selector: u32, scope: u32) -> Option<T> {
    let address = Address {
        selector,
        scope,
        element: 0,
    };
    let (mut value, mut size) = (T::default(), size_of::<T>());
    // SAFETY: Core Audio writes at most `size` bytes to `value`, a number.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            &raw const address,
            0,
            null(),
            &raw mut size,
            (&raw mut value).cast(),
        )
    };
    (status == 0 && size == size_of::<T>()).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `count` frames from Core Audio's side, the first heard at `at`.
    fn take(ring: &Ring, count: usize, at: Duration) -> Vec<u64> {
        let mut frames = vec![9; count];
        ring.take(&mut frames, u64::try_from(at.as_nanos()).unwrap());
        frames
    }

    const SECOND: Duration = Duration::from_secs(1);

    #[test]
    fn frames_come_out_in_order_with_silence_after_the_last() {
        let ring = Ring::new(4);
        ring.fill(&[1, 2, 3]);
        assert_eq!((ring.room(), ring.waiting()), (1, 3));
        assert_eq!(take(&ring, 2, SECOND), [0, 0], "it does not play yet");
        ring.plays.store(true, Ordering::SeqCst);
        assert_eq!(take(&ring, 2, SECOND), [1, 2]);
        ring.fill(&[4, 5, 6]);
        assert_eq!(ring.room(), 0);
        assert_eq!(take(&ring, 6, SECOND), [3, 4, 5, 6, 0, 0]);
        ring.fill(&[7, 8]);
        ring.pause();
        assert_eq!(take(&ring, 1, SECOND), [0]);
        assert_eq!(ring.drop_waiting(), 2);
        assert_eq!((ring.room(), ring.waiting()), (4, 0));
    }

    #[test]
    fn what_was_heard_follows_the_time_core_audio_gives() {
        let ring = Ring::new(4800);
        let ms = Duration::from_millis;
        ring.fill(&[1; 960]);
        ring.plays.store(true, Ordering::SeqCst);
        take(&ring, 480, SECOND);
        assert_eq!(ring.heard(SECOND - ms(1)), 0);
        assert_eq!(ring.heard(SECOND + ms(1)), 48);
        // No more than was taken.
        assert_eq!(ring.heard(SECOND + ms(90)), 480);
        take(&ring, 480, SECOND + ms(10));
        assert_eq!(ring.heard(SECOND + ms(9)), 432);
        assert_eq!(ring.heard(SECOND + ms(11)), 528);
        // Silence is not counted.
        take(&ring, 480, SECOND + ms(20));
        assert_eq!(ring.heard(SECOND + ms(25)), 960);
    }

    #[test]
    fn macos_takes_and_plays_what_it_is_given() {
        let Some(mut output) = Output::open(4800, 0) else {
            return;
        };
        // Silence, so that no one hears the tests.
        output.write(&[0; 4800]);
        if !output.play() {
            return;
        }
        let start = std::time::Instant::now();
        while output.played(lx::clock::now(lx::clock::CLOCK_MONOTONIC)) < 4800 {
            assert!(start.elapsed() < SECOND * 5, "macOS plays it");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(output.room(), 4800);
        output.stop();
    }

    #[test]
    fn an_output_learns_the_delay_of_another() {
        let Some(mut output) = Output::open(960, 0) else {
            return;
        };
        output.follow();
        let delay = output.ring.delay.load(Ordering::Relaxed);
        output.ring.delay.store(delay + 1, Ordering::Relaxed);
        output.follow();
        assert_eq!(output.ring.delay.load(Ordering::Relaxed), delay);
    }

    #[test]
    fn an_output_counts_on_from_what_was_played_before() {
        // The Mac may have no output, as in CI.
        let Some(mut output) = Output::open(960, 1000) else {
            return;
        };
        assert_eq!((output.written(), output.played(SECOND)), (1000, 1000));
        output.write(&[0; 900]);
        assert_eq!(output.written(), 1900);
        assert_eq!(output.until_room(60), Duration::ZERO);
        assert_eq!(output.until_room(540), Duration::from_millis(10));
        assert_eq!(output.until_room(61), Duration::from_millis(1));
        // Nothing plays, so all of it is dropped, and none was heard.
        output.flush();
        assert_eq!((output.written(), output.played(SECOND)), (1000, 1000));
        assert_eq!(output.room(), 960);
    }
}
