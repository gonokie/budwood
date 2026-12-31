//! Android's microphone, which hears what the Mac's does.
//!
//! audioserver opens a stream of [`crate::audio_hal`] and asks it for one buffer
//! after another while an app records. Each is given once there is as much
//! sound, which keeps the app to the time of a microphone.
//!
//! macOS is asked for its microphone only while a stream is read and Android has
//! not muted it, and by the Mac app that is used, which the user allows to have it
//! ([`crate::serving`], `window/listen.rs`). Where there is no sound, Android
//! hears silence, in the time it takes. A file's may be heard instead.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::core_audio::input;
use crate::serving;
use crate::speaker::{RATE, Reply, State, command, duration_of, status};

/// Bytes in a frame: 16 bits, of one channel.
pub const FRAME_SIZE: u32 = 2;
/// The frames of audioserver's buffer, at least: 10 ms.
pub const FRAMES: u32 = RATE / 100;
/// The most samples that wait to be read. What was heard before is lost.
const MOST: usize = RATE as usize / 5;
/// How long the Mac may say nothing until it is taken to hear nothing.
const QUIET: Duration = Duration::from_millis(200);

/// What the Mac hears.
#[derive(Debug)]
struct Ear {
    /// The samples nobody has read yet, and when the last came.
    heard: Mutex<(VecDeque<i16>, Option<Instant>)>,
    changed: Condvar,
    /// The sound of a file, heard over and over instead.
    fixed: OnceLock<Vec<i16>>,
}

impl Ear {
    const fn new() -> Self {
        Self {
            heard: Mutex::new((VecDeque::new(), None)),
            changed: Condvar::new(),
            fixed: OnceLock::new(),
        }
    }

    fn hear(&self, samples: impl Iterator<Item = i16>) {
        let mut heard = lock(&self.heard);
        heard.0.extend(samples);
        let old = heard.0.len().saturating_sub(MOST);
        heard.0.drain(..old);
        heard.1 = Some(Instant::now());
        drop(heard);
        self.changed.notify_all();
    }

    /// Forgets what was heard.
    fn clear(&self) {
        *lock(&self.heard) = (VecDeque::new(), None);
    }

    /// The next `count` samples once there are as many, or silence for what is
    /// missing: at `due` if the Mac says nothing, or once it has stopped to. None
    /// if it is `closed` before.
    fn take(&self, count: usize, due: Instant, closed: impl Fn() -> bool) -> Option<Vec<i16>> {
        /// How often to look whether it is closed.
        const LOOKS: Duration = Duration::from_millis(20);
        let mut heard = lock(&self.heard);
        loop {
            let until = heard.1.map_or(due, |last| due.max(last + QUIET));
            let rest = until.saturating_duration_since(Instant::now());
            if heard.0.len() >= count || rest.is_zero() {
                let there = count.min(heard.0.len());
                let mut samples: Vec<i16> = heard.0.drain(..there).collect();
                samples.resize(count, 0);
                return Some(samples);
            }
            if closed() {
                return None;
            }
            let waited = self.changed.wait_timeout(heard, rest.min(LOOKS));
            heard = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

static EAR: Ear = Ear::new();

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves what is there consistent.
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The Mac hears `samples`.
pub(crate) fn hears(samples: &[u8]) {
    let samples = samples.as_chunks().0.iter();
    EAR.hear(samples.map(|&sample| i16::from_le_bytes(sample)));
}

/// Has Android hear the sound in the file at `path` instead of what the Mac does.
///
/// # Errors
///
/// macOS reads no sound there.
pub fn play(path: &OsStr) -> Result<(), &'static str> {
    let sound = input::read(path).ok_or("it is no sound that macOS reads")?;
    // There is one.
    let _ = EAR.fixed.set(sound);
    Ok(())
}

/// macOS's microphone is for Mac apps only: said once.
pub(crate) fn cannot_listen() {
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        eprintln!(
            "budwood: an app records sound, and only a Mac app listens with the Mac's \
             microphone: make it one with File > Make Mac App, or start Android with \
             --microphone"
        );
    });
}

/// Has the Mac listen, for as long as there is one.
#[derive(Debug)]
struct Listens;

/// How many there are.
static LISTENS: Mutex<u32> = Mutex::new(0);

impl Listens {
    fn new() -> Self {
        let mut count = lock(&LISTENS);
        *count += 1;
        if *count == 1 && EAR.fixed.get().is_none() {
            EAR.clear();
            serving::record(true);
        }
        Self
    }
}

impl Drop for Listens {
    fn drop(&mut self) {
        let mut count = lock(&LISTENS);
        *count -= 1;
        if *count == 0 && EAR.fixed.get().is_none() {
            serving::record(false);
        }
    }
}

/// A stream's state, apart from the queues it is reached through.
#[derive(Debug)]
pub(crate) struct Recorder {
    state: State,
    /// How many frames it gave, ever.
    given: u64,
    /// When the last of them was heard, if none came from the Mac.
    at: Instant,
    listens: Option<Listens>,
}

impl Recorder {
    pub(crate) fn new() -> Self {
        Self {
            state: State::Standby,
            given: 0,
            at: Instant::now(),
            listens: None,
        }
    }

    pub(crate) fn reply(&self, status: i32, bytes: u64, now: Duration) -> Reply {
        Reply {
            status,
            taken: bytes,
            played: self.given,
            at: now,
            latency_ms: 1000 / (RATE / FRAMES).cast_signed(),
            state: self.state,
        }
    }

    /// Does what the command `tag` with `value` asks at `now`, unless it is a
    /// burst, and answers.
    pub(crate) fn command(&mut self, tag: u8, value: i32, now: Duration) -> Reply {
        // There is one way to stop: nothing waits here.
        if tag == command::DRAIN && value & 0xff != 0 {
            return self.reply(status::BAD_VALUE, 0, now);
        }
        let next = match (tag, self.state) {
            // Nothing is left to drain.
            (command::GET_STATUS, State::Draining)
            | (command::STANDBY, State::Idle)
            | (command::FLUSH, State::Paused) => State::Standby,
            (command::GET_STATUS, state) => state,
            (command::START, State::Standby) => State::Idle,
            (command::START, State::Paused | State::Draining) => State::Active,
            (command::DRAIN, State::Active) => State::Draining,
            (command::PAUSE, State::Active) => State::Paused,
            (command::START..=command::FLUSH, _) if tag != command::BURST => {
                return self.reply(status::INVALID_OPERATION, 0, now);
            }
            _ => return self.reply(status::BAD_VALUE, 0, now),
        };
        self.state = next;
        if next != State::Active {
            self.listens = None;
        }
        self.reply(status::OK, 0, now)
    }

    /// The next `count` samples, silent if it is `muted`, or none if it does not
    /// record or is `closed`.
    pub(crate) fn record(
        &mut self,
        count: usize,
        muted: &AtomicBool,
        closed: impl Fn() -> bool,
    ) -> Vec<i16> {
        match self.state {
            State::Idle | State::Paused => {
                self.state = State::Active;
                self.at = Instant::now();
            }
            State::Active => {}
            _ => {
                self.state = State::Standby;
                return Vec::new();
            }
        }
        let frames = count as u64;
        let due = self.at + duration_of(frames);
        let samples = if muted.load(Ordering::Relaxed) {
            self.listens = None;
            sleep_until(due);
            vec![0; count]
        } else {
            self.listens.get_or_insert_with(Listens::new);
            if let Some(sound) = EAR.fixed.get() {
                sleep_until(due);
                let len = sound.len() as u64;
                let from = usize::try_from(self.given % len).expect("within it");
                sound
                    .iter()
                    .copied()
                    .cycle()
                    .skip(from)
                    .take(count)
                    .collect()
            } else if let Some(samples) = EAR.take(count, due, closed) {
                samples
            } else {
                return Vec::new();
            }
        };
        self.given += frames;
        // One that is late does not have the next hurry.
        let now = Instant::now();
        self.at = if now > due + duration_of(frames) {
            now
        } else {
            due
        };
        samples
    }
}

fn sleep_until(due: Instant) {
    std::thread::sleep(due.saturating_duration_since(Instant::now()));
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn what_is_heard_is_read_in_order_and_the_oldest_is_lost() {
        let ear = Ear::new();
        ear.hear(1..=10);
        let now = Instant::now();
        assert_eq!(ear.take(4, now, || false), Some(vec![1, 2, 3, 4]));
        ear.hear(std::iter::repeat_n(7, MOST - 2));
        assert_eq!(ear.take(3, now, || false), Some(vec![9, 10, 7]));
        ear.clear();
        assert_eq!(ear.take(2, now, || false), Some(vec![0, 0]));
    }

    #[test]
    fn silence_comes_in_its_time() {
        let ear = Ear::new();
        let start = Instant::now();
        assert_eq!(ear.take(2, start + MS * 30, || false), Some(vec![0; 2]));
        assert!(start.elapsed() >= MS * 30);
        // Where the Mac hears, there is more to come, for a while.
        ear.hear(1..=2);
        let start = Instant::now();
        assert_eq!(ear.take(3, start, || false), Some(vec![1, 2, 0]));
        assert!(start.elapsed() > QUIET / 2);
        // Nobody waits for one that is closed.
        assert_eq!(ear.take(1, start + QUIET * 100, || true), None);
    }

    #[test]
    fn commands_move_it_from_state_to_state() {
        use State::*;
        use command::*;
        let after = |state, commands: &[(u8, i32)]| -> Vec<Result<State, i32>> {
            let mut recorder = Recorder::new();
            recorder.state = state;
            let run = |&(tag, value): &(u8, i32)| {
                let reply = recorder.command(tag, value, MS);
                if reply.status == status::OK {
                    Ok(reply.state)
                } else {
                    Err(reply.status)
                }
            };
            commands.iter().map(run).collect()
        };
        assert_eq!(
            after(Standby, &[(START, 0), (GET_STATUS, 0), (STANDBY, 0)]),
            [Ok(Idle), Ok(Idle), Ok(Standby)]
        );
        assert_eq!(
            after(Active, &[(PAUSE, 0), (START, 0), (PAUSE, 0), (FLUSH, 0)]),
            [Ok(Paused), Ok(Active), Ok(Paused), Ok(Standby)]
        );
        assert_eq!(
            after(
                Active,
                &[(DRAIN, 0), (START, 0), (DRAIN, 0), (GET_STATUS, 0)]
            ),
            [Ok(Draining), Ok(Active), Ok(Draining), Ok(Standby)]
        );
        assert_eq!(
            after(Active, &[(DRAIN, 1), (BURST, 0), (8, 0)]),
            [Err(status::BAD_VALUE); 3]
        );
        assert_eq!(
            after(Active, &[(STANDBY, 0), (FLUSH, 0)]),
            [Err(status::INVALID_OPERATION); 2]
        );
    }

    #[test]
    fn a_muted_one_records_silence_at_the_pace_of_sound() {
        let mut recorder = Recorder::new();
        let (muted, open) = (AtomicBool::new(true), || false);
        assert!(recorder.record(480, &muted, open).is_empty(), "in standby");
        recorder.command(command::START, 0, MS);
        let start = Instant::now();
        for _ in 0..5 {
            assert_eq!(recorder.record(480, &muted, open), [0; 480]);
        }
        assert!(start.elapsed() >= MS * 50);
        let reply = recorder.reply(status::OK, 960, MS);
        assert_eq!((reply.played, reply.state), (2400, State::Active));
        assert!(recorder.listens.is_none(), "the Mac does not listen");
    }
}
