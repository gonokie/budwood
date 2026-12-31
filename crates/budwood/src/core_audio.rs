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

pub(crate) mod input;

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, PoisonError};
use std::thread::Thread;
use std::time::Duration;

use crate::speaker::{FRAME_SIZE, RATE, frames_in};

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

/// `kAudioDevicePropertyBufferFrameSize`.
const STEP: u32 = code(*b"fsiz");
/// How many frames Core Audio takes at a time if nothing wants fewer, as is
/// its own way.
const USUAL_STEP: u32 = 512;

/// How many frames each output that plays wants Core Audio to take at a time,
/// at most. It takes as many for all outputs of a program.
static STEPS: Mutex<Vec<u32>> = Mutex::new(Vec::new());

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

/// [`STEPS`].
fn steps() -> MutexGuard<'static, Vec<u32>> {
    STEPS.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// Whether it wanted more than there was, since it was last asked.
    short: AtomicBool,
    /// The thread that fills it, which may wait for room.
    fills: Thread,
    /// How long after Core Audio's time a frame is heard, in nanoseconds.
    delay: AtomicU64,
    /// Odd while the two below change.
    version: AtomicU64,
    /// The first frame it took last, and when that is heard, in nanoseconds.
    first: AtomicU64,
    heard_at: AtomicU64,
}

impl Ring {
    /// A ring that this thread fills.
    fn new(capacity: u64) -> Self {
        Self {
            frames: (0..capacity).map(|_| AtomicU64::new(0)).collect(),
            written: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            plays: AtomicBool::new(false),
            taking: AtomicBool::new(false),
            short: AtomicBool::new(false),
            fills: std::thread::current(),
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
            let waiting = self.waiting();
            if waiting < frames.len() as u64 {
                self.short.store(true, Ordering::Relaxed);
            }
            waiting.min(frames.len() as u64)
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
            // It takes no lock, and is cheap if that thread does not wait.
            self.fills.unpark();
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

    /// Drops what was not taken, while paused.
    fn drop_waiting(&self) {
        let written = self.written.load(Ordering::Relaxed);
        self.taken.store(written, Ordering::Release);
        self.set_heard(written, 0);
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
    /// How many frames it is given at a time.
    burst: u32,
    /// How many are to wait at most: two bursts at first, and one more each
    /// time that was too few, as far as the ring goes. How many are enough
    /// depends on the device, and on how busy the Mac is.
    depth: u64,
    /// Whether it was given some since it began to play, so that too few are
    /// too few.
    given: bool,
    /// Whether macOS plays what it takes.
    runs: bool,
    /// How many frames were played before it was opened.
    base: u64,
    /// How many had been heard when last asked: it never goes back.
    heard: u64,
}

// SAFETY: a unit may be used from any thread, one at a time, which owning it
// ensures.
unsafe impl Send for Output {}

impl Output {
    /// The user's output, with room for `capacity` frames, after `played`
    /// were played otherwise. This thread gives it `burst` at a time. `None`
    /// if macOS has none to give.
    pub fn open(capacity: u64, played: u64, burst: u32) -> Option<Self> {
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
            burst,
            depth: least_depth(capacity, burst),
            given: false,
            runs: false,
            base: played,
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
        let ready = output.set(STREAM_FORMAT, INPUT, &format)
            && output.set(RENDER_CALLBACK, INPUT, &callback)
            // SAFETY: the unit is new, and has all it needs.
            && unsafe { AudioUnitInitialize(unit) } == 0;
        ready.then_some(output)
    }

    /// Sets a property of the unit, or in `scope` INPUT of what goes into it.
    fn set<T>(&self, property: u32, scope: u32, value: &T) -> bool {
        let value: *const T = value;
        // SAFETY: the value is the one the property has, of its size.
        unsafe {
            AudioUnitSetProperty(self.unit, property, scope, 0, value.cast(), size_of::<T>()) == 0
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

    /// Goes on with an output that has become another, for which fewer frames
    /// may have to wait.
    pub fn change(&mut self) {
        self.depth = least_depth(self.ring.frames.len() as u64, self.burst);
        self.given = false;
        self.follow();
    }

    /// Learns how late sound is heard on the output it plays on now.
    fn follow(&mut self) {
        let delay = self.delay().unwrap_or_default().as_nanos();
        let delay = u64::try_from(delay).unwrap_or(0);
        self.ring.delay.store(delay, Ordering::Relaxed);
        self.set_step(&steps());
    }

    /// Has Core Audio take as many frames at a time as the output among
    /// `steps` that wants the fewest. If it will not, sound may stop and start.
    fn set_step(&self, steps: &[u32]) {
        let wanted = steps.iter().copied().fold(USUAL_STEP, u32::min);
        // Of the device's own frames, of which it may play fewer.
        let rate = self.device().and_then(|device| {
            let rate: Option<f64> = property(device, code(*b"nsrt"), code(*b"outp"));
            rate
        });
        let share = (rate.unwrap_or(RATE.into()) / f64::from(RATE)).min(1.0);
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let step = (f64::from(wanted) * share) as u32;
        self.set(STEP, GLOBAL, &step);
    }

    /// Begins to play, or goes on. False if macOS will not.
    pub fn play(&mut self) -> bool {
        if !self.runs {
            steps().push(self.burst);
            self.follow();
            // SAFETY: the unit is initialised.
            self.runs = unsafe { AudioOutputUnitStart(self.unit) } == 0;
            if !self.runs {
                self.wants_no_step();
            }
        }
        if !self.ring.plays.swap(true, Ordering::SeqCst) {
            self.given = false;
        }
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
            self.wants_no_step();
        }
    }

    /// Core Audio may take more at a time again, as far as this one goes.
    fn wants_no_step(&self) {
        let mut steps = steps();
        if let Some(own) = steps.iter().position(|&step| step == self.burst) {
            steps.swap_remove(own);
        }
        self.set_step(&steps);
    }

    /// Drops what waits, which counts as heard: Android counts all it wrote.
    pub fn flush(&mut self) {
        self.pause();
        self.ring.drop_waiting();
    }

    /// How many frames have been heard, or dropped.
    pub fn played(&mut self, now: Duration) -> u64 {
        self.heard = self.heard.max(self.ring.heard(now));
        self.heard + self.base
    }

    /// How many frames it was given.
    pub fn written(&self) -> u64 {
        self.ring.written.load(Ordering::Relaxed) + self.base
    }

    /// How many frames it has room for.
    pub fn room(&self) -> u64 {
        self.depth.saturating_sub(self.ring.waiting())
    }

    /// How many frames wait at most.
    pub fn depth(&self) -> u64 {
        self.depth
    }

    /// Waits until Core Audio takes some, or for `longest`. It may return
    /// early. The thread that opened it does.
    pub fn wait(&self, longest: Duration) {
        std::thread::park_timeout(longest);
    }

    /// Gives it `frames`, for which it has room.
    pub fn write(&mut self, frames: &[u64]) {
        self.ring.fill(frames);
        let short = self.ring.short.swap(false, Ordering::Relaxed);
        if short && self.given {
            let most = self.ring.frames.len() as u64;
            self.depth = most.min(self.depth + u64::from(self.burst));
        }
        self.given = true;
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

/// How many frames are to wait at first, of `capacity`, if they come `burst`
/// at a time: one burst that is taken, and one that is ready.
fn least_depth(capacity: u64, burst: u32) -> u64 {
    capacity.min(2 * u64::from(burst))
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
        assert_eq!(ring.waiting(), 3);
        assert_eq!(take(&ring, 2, SECOND), [0, 0], "it does not play yet");
        ring.plays.store(true, Ordering::SeqCst);
        assert_eq!(take(&ring, 2, SECOND), [1, 2]);
        ring.fill(&[4, 5, 6]);
        assert_eq!(ring.waiting(), 4);
        assert!(!ring.short.load(Ordering::Relaxed));
        assert_eq!(take(&ring, 6, SECOND), [3, 4, 5, 6, 0, 0]);
        assert!(ring.short.load(Ordering::Relaxed));
        ring.fill(&[7, 8]);
        ring.pause();
        assert_eq!(take(&ring, 1, SECOND), [0]);
        ring.drop_waiting();
        assert_eq!(ring.heard(SECOND), 8, "as if they had been heard");
        assert_eq!(ring.waiting(), 0);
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
    fn who_fills_it_is_woken_as_core_audio_takes_some() {
        let ring = Ring::new(4);
        ring.fill(&[1, 2]);
        ring.plays.store(true, Ordering::SeqCst);
        let start = std::time::Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| take(&ring, 2, SECOND));
            while ring.waiting() > 0 {
                std::thread::park_timeout(SECOND * 9);
            }
        });
        assert!(start.elapsed() < SECOND * 5, "it waited no longer");
    }

    #[test]
    fn macos_takes_and_plays_what_it_is_given() {
        let Some(mut output) = Output::open(4800, 0, 2400) else {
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
        let Some(mut output) = Output::open(960, 0, 480) else {
            return;
        };
        output.follow();
        let delay = output.ring.delay.load(Ordering::Relaxed);
        output.ring.delay.store(delay + 1, Ordering::Relaxed);
        output.follow();
        assert_eq!(output.ring.delay.load(Ordering::Relaxed), delay);
    }

    #[test]
    fn more_waits_for_an_output_that_finds_too_little() {
        // The Mac may have no output, as in CI.
        let Some(mut output) = Output::open(1100, 0, 240) else {
            return;
        };
        let ring = Arc::clone(&output.ring);
        let mut depths = Vec::new();
        ring.plays.store(true, Ordering::SeqCst);
        for _ in 0..5 {
            // Nothing is there the first time, as it has only begun.
            take(&ring, 300, SECOND);
            output.write(&[0; 240]);
            depths.push(output.depth());
        }
        assert_eq!(depths, [480, 720, 960, 1100, 1100]);
        assert_eq!(output.room(), 860);
        take(&ring, 200, SECOND);
        output.write(&[0; 240]);
        assert_eq!(output.room(), 820, "enough was there");
        output.change();
        assert_eq!((output.depth(), output.room()), (480, 200));
    }

    #[test]
    fn an_output_counts_on_from_what_was_played_before() {
        // The Mac may have no output, as in CI.
        let Some(mut output) = Output::open(960, 1000, 480) else {
            return;
        };
        assert_eq!((output.written(), output.played(SECOND)), (1000, 1000));
        output.write(&[0; 900]);
        assert_eq!(output.written(), 1900);
        // Nothing plays, so all of it is dropped, as if it had been heard.
        output.flush();
        assert_eq!((output.written(), output.played(SECOND)), (1900, 1900));
        assert_eq!(output.room(), 960);
    }
}
