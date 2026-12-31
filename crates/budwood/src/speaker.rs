//! The sound outputs Android has: streams of samples from audioserver, each
//! taken at the pace a speaker plays them. Its microphone ([`crate::microphone`])
//! is reached by a stream too, with samples that go the other way.
//!
//! audioserver mixes what apps play and writes it, a buffer at a time, into
//! a ring it shares with budwood ([`lx::message_queue`]). For each it sends
//! a command through a second ring and waits for the reply in a third, so
//! no sound passes through Binder. A command's reply comes once there is
//! room for more, which is what keeps audioserver, and with it every app
//! that plays sound, to the time of a speaker.
//!
//! With a window, the Mac plays it ([`crate::core_audio`]). Without one, or
//! where the Mac has no output, the samples are dropped once they would have
//! played, and Android cannot tell.
//!
//! The states a stream goes through, and what each command does in them, are
//! `StreamDescriptor`'s in Android's audio HAL.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use lx::errno::Errno;
use lx::kernel::Kernel;
use lx::message_queue::MessageQueue;

use crate::core_audio::{self, Output};
use crate::microphone::{self, Recorder};
use crate::priority;

use self::status::{BAD_VALUE, INVALID_OPERATION, OK};

/// Samples a second, of each channel.
pub const RATE: u32 = 48_000;
/// Bytes in a frame: a 32-bit float for each of two channels.
pub const FRAME_SIZE: u32 = 8;
/// The frames of audioserver's buffer for most sound: 20 ms, as often as its
/// mixer wants to run.
pub const DEEP_FRAMES: u32 = RATE / 50;
/// And for sound that must not be late, as a game's: 5 ms. audioserver then
/// has a second mixer, for that sound alone, run as often.
pub const FAST_FRAMES: u32 = RATE / 200;
/// The most: a second.
pub const MAX_FRAMES: u32 = RATE;
/// How many of audioserver's buffers the speaker holds: one that plays, and
/// one that is ready.
const BUFFERS: u32 = 2;
/// The most frames the Mac's output holds, where those are too few.
const MOST_HELD: u32 = RATE / 25;

/// The size of a `Command`: its tag, padded, and a value.
pub const COMMAND_SIZE: usize = 8;
/// The size of a `Reply`.
pub const REPLY_SIZE: usize = 56;

/// `Command`'s tags.
pub(crate) mod command {
    pub(crate) const GET_STATUS: u8 = 1;
    pub(crate) const START: u8 = 2;
    pub(crate) const BURST: u8 = 3;
    pub(crate) const DRAIN: u8 = 4;
    pub(crate) const STANDBY: u8 = 5;
    pub(crate) const PAUSE: u8 = 6;
    pub(crate) const FLUSH: u8 = 7;
}

/// The statuses a reply gives.
pub(crate) mod status {
    pub(crate) const OK: i32 = 0;
    pub(crate) const BAD_VALUE: i32 = -22;
    pub(crate) const INVALID_OPERATION: i32 = -38;
}

/// A stream's state, as a reply gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Standby = 1,
    Idle = 2,
    Active = 3,
    Paused = 4,
    Draining = 5,
    DrainPaused = 6,
}

/// How long `frames` play.
pub(crate) fn duration_of(frames: u64) -> Duration {
    let nanos = frames.saturating_mul(1_000_000_000);
    Duration::from_nanos(nanos.div_ceil(RATE.into()))
}

/// How many whole frames play in `time`.
pub(crate) fn frames_in(time: Duration) -> u64 {
    let frames = time.as_nanos() * u128::from(RATE) / 1_000_000_000;
    u64::try_from(frames).unwrap_or(u64::MAX)
}

/// How long the frames of a buffer of `frames` take to be heard, in
/// milliseconds.
pub fn latency_ms(frames: u32) -> i32 {
    milliseconds((frames * BUFFERS).into())
}

/// How long `frames` play, in whole milliseconds.
fn milliseconds(frames: u64) -> i32 {
    i32::try_from(frames / u64::from(RATE / 1000)).expect("at most a few seconds")
}

/// What a speaker has played, by the clock alone.
#[derive(Debug)]
struct Pace {
    /// How many frames it holds.
    capacity: u64,
    /// How many it was given, ever.
    written: u64,
    /// How many it had played at `since`.
    base: u64,
    /// When it last began, if it plays.
    since: Option<Duration>,
}

impl Pace {
    fn new(capacity: u64) -> Self {
        Self {
            capacity,
            written: 0,
            base: 0,
            since: None,
        }
    }

    /// How many frames it has played by `now`: no more than it was given.
    fn played(&self, now: Duration) -> u64 {
        let more = self
            .since
            .map_or(0, |since| frames_in(now.saturating_sub(since)));
        self.written.min(self.base.saturating_add(more))
    }

    /// Whether everything it was given has played.
    fn is_done(&self, now: Duration) -> bool {
        self.played(now) == self.written
    }

    /// Plays from `now` on: nothing changes if it does already, unless it
    /// ran out of frames, and then the next plays from now.
    fn play(&mut self, now: Duration) {
        if self.since.is_none() || self.is_done(now) {
            self.base = self.played(now);
            self.since = Some(now);
        }
    }

    fn pause(&mut self, now: Duration) {
        self.base = self.played(now);
        self.since = None;
    }

    /// Drops what has not played, which counts as played: audioserver counts
    /// all it wrote, and would take sound to be later after each flush.
    fn flush(&mut self, now: Duration) {
        self.pause(now);
        self.base = self.written;
    }

    /// How many frames it has room for.
    fn room(&self, now: Duration) -> u64 {
        self.capacity - (self.written - self.played(now))
    }

    /// How long until it has room for `frames`, if it plays on.
    fn until_room(&self, frames: u64, now: Duration) -> Duration {
        // By when this many have played.
        let played = (self.written + frames).saturating_sub(self.capacity);
        let Some(since) = self.since.filter(|_| played > self.played(now)) else {
            return Duration::ZERO;
        };
        (since + duration_of(played - self.base)).saturating_sub(now)
    }
}

/// What a stream tells of itself, but for what a command answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reply {
    pub(crate) status: i32,
    /// How many bytes it took.
    pub(crate) taken: u64,
    pub(crate) played: u64,
    pub(crate) at: Duration,
    pub(crate) latency_ms: i32,
    pub(crate) state: State,
}

impl Reply {
    /// As the parcelable lies in memory.
    fn encode(&self) -> [u8; REPLY_SIZE] {
        let mut bytes = Vec::with_capacity(REPLY_SIZE);
        let taken = i32::try_from(self.taken).unwrap_or(i32::MAX);
        bytes.extend(self.status.to_le_bytes());
        bytes.extend(taken.to_le_bytes());
        // What has been heard, then what the hardware has taken: one here.
        for _ in 0..2 {
            bytes.extend(self.played.to_le_bytes());
            let nanos = u64::try_from(self.at.as_nanos()).unwrap_or(u64::MAX);
            bytes.extend(nanos.to_le_bytes());
        }
        // No frames missed that audioserver should count.
        for word in [self.latency_ms, 0, self.state as i32, 0] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.try_into().expect("every field, and its padding")
    }
}

/// Where a stream's sound goes.
#[derive(Debug)]
enum Sink {
    /// Nowhere, in the time it would take.
    Pace(Pace),
    /// To the Mac's output.
    Mac(Output),
}

impl Sink {
    /// No sound, after `played` frames.
    fn silent(capacity: u64, played: u64) -> Self {
        Self::Pace(Pace {
            written: played,
            base: played,
            ..Pace::new(capacity)
        })
    }

    fn written(&self) -> u64 {
        match self {
            Self::Pace(pace) => pace.written,
            Self::Mac(output) => output.written(),
        }
    }

    fn played(&mut self, now: Duration) -> u64 {
        match self {
            Self::Pace(pace) => pace.played(now),
            Self::Mac(output) => output.played(now),
        }
    }

    /// How long until what it is given is heard, in milliseconds, but for what
    /// the device adds.
    fn latency_ms(&self) -> i32 {
        let frames = match self {
            Self::Pace(pace) => pace.capacity,
            Self::Mac(output) => output.depth(),
        };
        milliseconds(frames)
    }

    fn is_done(&mut self, now: Duration) -> bool {
        self.played(now) == self.written()
    }

    /// Plays from `now` on. False if the Mac no longer does.
    fn play(&mut self, now: Duration) -> bool {
        match self {
            Self::Pace(pace) => {
                pace.play(now);
                true
            }
            Self::Mac(output) => output.play(),
        }
    }

    fn pause(&mut self, now: Duration) {
        match self {
            Self::Pace(pace) => pace.pause(now),
            Self::Mac(output) => output.pause(),
        }
    }

    fn flush(&mut self, now: Duration) {
        match self {
            Self::Pace(pace) => pace.flush(now),
            Self::Mac(output) => output.flush(),
        }
    }

    fn room(&self, now: Duration) -> u64 {
        match self {
            Self::Pace(pace) => pace.room(now),
            Self::Mac(output) => output.room(),
        }
    }

    /// Waits until it may have room for `frames`, for `longest` at most.
    fn wait(&self, frames: u64, longest: Duration) {
        match self {
            Self::Pace(pace) => std::thread::sleep(pace.until_room(frames, now()).min(longest)),
            Self::Mac(output) => output.wait(longest),
        }
    }

    /// Gives it `frames`, for which it has room.
    fn write(&mut self, frames: &[u64]) {
        match self {
            Self::Pace(pace) => pace.written += frames.len() as u64,
            Self::Mac(output) => output.write(frames),
        }
    }
}

/// A stream's state, apart from the queues it is reached through.
#[derive(Debug)]
struct Player {
    state: State,
    sink: Sink,
    /// Whether to play on the Mac, if it can.
    heard: bool,
    /// How many changes of the Mac's output it knows of.
    changes: u64,
    /// How many frames wait to be played at most.
    capacity: u64,
    /// How many audioserver writes at a time.
    burst: u32,
}

impl Player {
    fn new(frames: u32, heard: bool) -> Self {
        let capacity = (frames * BUFFERS).into();
        Self {
            state: State::Standby,
            sink: Sink::silent(capacity, 0),
            heard,
            changes: if heard { core_audio::changes() } else { 0 },
            capacity,
            burst: frames,
        }
    }

    /// Plays from `now` on: on the Mac if it is to be heard and macOS will,
    /// and otherwise in silence, until the stream next leaves standby or the
    /// Mac's output becomes another.
    fn play(&mut self, now: Duration) {
        if !self.sink.play(now) {
            self.fall_silent(now);
        }
    }

    /// Has the Mac play what comes, if it has an output.
    fn open_mac(&mut self) {
        let most = self.capacity.max(MOST_HELD.into());
        if let Some(output) = Output::open(most, self.sink.written(), self.burst) {
            self.sink = Sink::Mac(output);
        }
    }

    /// Follows the Mac's output if it has become another, of which there were
    /// `changes`. Sound that had none to play on is heard from here on.
    fn follow(&mut self, changes: u64) {
        if !self.heard || changes == self.changes {
            return;
        }
        self.changes = changes;
        match &mut self.sink {
            Sink::Mac(output) => output.change(),
            Sink::Pace(_) => self.open_mac(),
        }
    }

    /// Goes on without the Mac's output, which does not play.
    fn fall_silent(&mut self, now: Duration) {
        self.sink = Sink::silent(self.capacity, self.sink.written());
        self.sink.play(now);
    }

    fn reply(&mut self, status: i32, taken: u64, now: Duration) -> Reply {
        Reply {
            status,
            taken,
            played: self.sink.played(now),
            at: now,
            latency_ms: self.sink.latency_ms(),
            state: self.state,
        }
    }

    /// Does what the command `tag` with `value` asks at `now`, unless it is
    /// a burst, and answers.
    fn command(&mut self, tag: u8, value: i32, now: Duration) -> Reply {
        self.settle(now);
        // All of it, or told a little before the end, which only a stream
        // that does not block is.
        if tag == command::DRAIN && !matches!(value & 0xff, 1 | 2) {
            return self.reply(BAD_VALUE, 0, now);
        }
        let next = match (tag, self.state) {
            (command::GET_STATUS, state) => Some(state),
            (command::START, State::Standby)
            | (command::FLUSH, State::Paused | State::DrainPaused) => Some(State::Idle),
            (command::START, State::Paused) => Some(State::Active),
            (command::START, State::DrainPaused) | (command::DRAIN, State::Active) => {
                Some(State::Draining)
            }
            (command::STANDBY, State::Idle) => Some(State::Standby),
            (command::PAUSE, State::Active) => Some(State::Paused),
            (command::PAUSE, State::Draining) => Some(State::DrainPaused),
            (command::START..=command::FLUSH, _) if tag != command::BURST => None,
            _ => return self.reply(BAD_VALUE, 0, now),
        };
        let Some(next) = next else {
            return self.reply(INVALID_OPERATION, 0, now);
        };
        match tag {
            command::FLUSH => self.sink.flush(now),
            command::PAUSE => self.sink.pause(now),
            command::START if next != State::Idle => self.play(now),
            command::START if self.heard && matches!(self.sink, Sink::Pace(_)) => {
                self.open_mac();
            }
            command::STANDBY => {
                if let Sink::Mac(output) = &mut self.sink {
                    output.stop();
                }
            }
            _ => {}
        }
        self.state = next;
        self.reply(OK, 0, now)
    }

    /// Ends a drain whose last frame has played by `now`.
    fn settle(&mut self, now: Duration) {
        if self.state == State::Draining && self.sink.is_done(now) {
            self.sink.pause(now);
            self.state = State::Idle;
        }
    }

    /// Begins to take a burst of `frames` at `now`: how many of them it
    /// takes, once there is room.
    fn begin_burst(&mut self, frames: u64, now: Duration) -> u64 {
        self.settle(now);
        match self.state {
            State::Idle | State::Active | State::Draining => {
                self.state = State::Active;
                self.play(now);
                frames
            }
            // They wait to be played, as far as there is room.
            State::Standby | State::Paused | State::DrainPaused => {
                self.state = State::Paused;
                frames.min(self.sink.room(now))
            }
        }
    }
}

/// What is at a stream's other end.
#[derive(Debug)]
pub enum End {
    /// The speaker.
    Speaker {
        /// Whether the Mac is to play the sound.
        heard: bool,
    },
    /// The microphone.
    Microphone {
        /// Whether Android has muted it.
        muted: Arc<AtomicBool>,
    },
}

impl End {
    /// How many bytes a frame has.
    pub fn frame_size(&self) -> u32 {
        match self {
            Self::Speaker { .. } => FRAME_SIZE,
            Self::Microphone { .. } => microphone::FRAME_SIZE,
        }
    }
}

/// An open stream: the queues audioserver shares, and whether it is closed.
#[derive(Debug)]
pub struct Stream {
    /// How many frames `data` holds.
    pub frames: u32,
    /// Commands, from audioserver.
    pub commands: MessageQueue,
    /// The replies to them.
    pub replies: MessageQueue,
    /// The samples.
    pub data: MessageQueue,
    /// Whose they are.
    pub end: End,
    closed: AtomicBool,
}

impl Stream {
    /// A stream whose buffer holds `frames`, which nothing serves yet.
    ///
    /// # Errors
    ///
    /// The memory for its queues cannot be had.
    pub fn new(frames: u32, end: End) -> Result<Self, Errno> {
        let queue = |name: &[u8], size, waits| MessageQueue::new(name, size, waits);
        Ok(Self {
            frames,
            commands: queue(b"audio commands", COMMAND_SIZE as u64, true)?,
            replies: queue(b"audio replies", REPLY_SIZE as u64, true)?,
            data: queue(
                b"audio",
                u64::from(frames) * u64::from(end.frame_size()),
                false,
            )?,
            end,
            closed: AtomicBool::new(false),
        })
    }

    /// Answers its commands on a thread of its own until it is closed.
    ///
    /// # Errors
    ///
    /// The thread cannot be made.
    pub fn serve(self: Arc<Self>, kernel: Arc<Kernel>) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name("sound".into())
            .spawn(move || self.run(&kernel))
            .map(drop)
    }

    /// Ends it, and the thread that serves it.
    pub fn close(&self, kernel: &Kernel) {
        self.closed.store(true, Ordering::Release);
        self.commands.stop(kernel);
    }

    fn run(&self, kernel: &Kernel) {
        match &self.end {
            &End::Speaker { heard } => {
                if heard {
                    // Late, it would be heard.
                    priority::in_time();
                }
                let mut player = Player::new(self.frames, heard);
                self.answer(kernel, |tag, value| match tag {
                    command::BURST => self.burst(&mut player, value),
                    _ => player.command(tag, value, now()),
                });
            }
            End::Microphone { muted } => {
                let mut recorder = Recorder::new();
                self.answer(kernel, |tag, value| match tag {
                    command::BURST => self.record(&mut recorder, muted, value),
                    _ => recorder.command(tag, value, now()),
                });
            }
        }
    }

    /// Replies to each command what `does` says, until it is closed.
    fn answer(&self, kernel: &Kernel, mut does: impl FnMut(u8, i32) -> Reply) {
        let mut message = [0; COMMAND_SIZE];
        while (self.commands).read_waiting(kernel, &mut message, || self.is_closed()) {
            let value = i32::from_le_bytes(*message.last_chunk().expect("its value"));
            let reply = does(message[0], value);
            // Full only if audioserver does not read what it asked for.
            self.replies.write_waking(kernel, &reply.encode());
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Puts as many `bytes` in the ring as audioserver asked for, once the
    /// microphone has heard them.
    fn record(&self, recorder: &mut Recorder, muted: &AtomicBool, bytes: i32) -> Reply {
        let Ok(bytes) = u64::try_from(bytes) else {
            return recorder.reply(BAD_VALUE, 0, now());
        };
        let room = u64::from(self.frames * self.end.frame_size()) - self.data.readable();
        let frames = bytes.min(room) / u64::from(self.end.frame_size());
        let count = usize::try_from(frames).expect("in memory");
        let samples = recorder.record(count, muted, || self.is_closed());
        let samples: Vec<u8> = samples.into_iter().flat_map(i16::to_le_bytes).collect();
        self.data.write(&samples);
        recorder.reply(OK, samples.len() as u64, now())
    }

    /// Takes the `bytes` audioserver put in the ring, once they fit.
    fn burst(&self, player: &mut Player, bytes: i32) -> Reply {
        let Ok(bytes) = u64::try_from(bytes) else {
            return player.reply(BAD_VALUE, 0, now());
        };
        let frame = u64::from(FRAME_SIZE);
        let frames = bytes.min(self.data.readable()) / frame;
        if player.heard {
            player.follow(core_audio::changes());
        }
        let frames = player.begin_burst(frames, now());
        if !wait_for_room(player, frames, || self.is_closed()) {
            return player.reply(INVALID_OPERATION, 0, now());
        }
        let mut samples = vec![0; usize::try_from(frames * frame).expect("in memory")];
        if !self.data.read(&mut samples) {
            return player.reply(BAD_VALUE, 0, now());
        }
        let samples = samples.as_chunks().0.iter();
        let samples: Vec<u64> = samples.map(|&frame| u64::from_ne_bytes(frame)).collect();
        player.sink.write(&samples);
        player.reply(OK, frames * frame, now())
    }
}

/// Waits until `player` has room for `frames`: false if it is `closed` before
/// that, as nobody waits for the sound any more. An output that makes none for
/// longer than wireless headphones take to start is given up: Android's sound
/// goes on, unheard.
fn wait_for_room(player: &mut Player, frames: u64, closed: impl Fn() -> bool) -> bool {
    const TOO_LONG: Duration = Duration::from_secs(3);
    /// How often to look whether it is closed.
    const LOOKS: Duration = Duration::from_millis(20);
    let start = now();
    loop {
        if player.sink.room(now()) >= frames {
            return true;
        }
        if closed() {
            return false;
        }
        if now() - start > TOO_LONG && matches!(player.sink, Sink::Mac(_)) {
            player.fall_silent(now());
            return true;
        }
        player.sink.wait(frames, LOOKS);
    }
}

/// The time now by the clock Android times sound with, `CLOCK_MONOTONIC`.
fn now() -> Duration {
    const CLOCK_MONOTONIC: u64 = 1;
    let clock = lx::clock::host_clock(CLOCK_MONOTONIC).expect("the host has it");
    lx::clock::now(clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);
    /// Frames in a millisecond.
    const PER_MS: u64 = RATE as u64 / 1000;

    fn at(ms: u32) -> Duration {
        Duration::from_secs(100) + MS * ms
    }

    #[test]
    fn a_speaker_plays_in_its_own_time_and_waits_when_it_has_nothing() {
        let mut pace = Pace::new(40 * PER_MS);
        pace.written = 20 * PER_MS;
        assert_eq!(pace.played(at(5)), 0, "it does not play yet");
        pace.play(at(0));
        assert_eq!(pace.played(at(5)), 5 * PER_MS);
        // Asked again, it goes on.
        pace.play(at(5));
        assert_eq!(pace.since, Some(at(0)));
        assert_eq!(pace.room(at(5)), 25 * PER_MS);
        assert!(!pace.is_done(at(19)));
        assert!(pace.is_done(at(20)));
        assert_eq!(pace.played(at(50)), 20 * PER_MS);
        // What comes late plays from when it comes.
        pace.play(at(50));
        pace.written += 20 * PER_MS;
        assert_eq!(pace.played(at(51)), 21 * PER_MS);
        pace.pause(at(52));
        assert_eq!(pace.played(at(90)), 22 * PER_MS);
        pace.flush(at(90));
        assert_eq!(
            (pace.written, pace.room(at(90))),
            (40 * PER_MS, 40 * PER_MS)
        );
        assert_eq!(pace.played(at(90)), 40 * PER_MS, "as if it had played");
    }

    #[test]
    fn there_is_room_once_enough_has_played() {
        let mut pace = Pace::new(40 * PER_MS);
        pace.play(at(0));
        assert_eq!(pace.until_room(20 * PER_MS, at(0)), Duration::ZERO);
        pace.written = 40 * PER_MS;
        assert_eq!(pace.until_room(20 * PER_MS, at(0)), MS * 20);
        assert_eq!(pace.until_room(20 * PER_MS, at(15)), MS * 5);
        assert_eq!(pace.until_room(20 * PER_MS, at(20)), Duration::ZERO);
        // To the frame: never before there is room.
        let until = pace.until_room(1, at(0));
        assert_eq!(pace.played(at(0) + until), 1);
        assert_eq!(pace.played(at(0) + until - Duration::from_nanos(1)), 0);
        pace.pause(at(1));
        assert_eq!(pace.until_room(20 * PER_MS, at(1)), Duration::ZERO);
    }

    /// The state after each of `commands`, sent at once to a player in
    /// `state` with something to play, or the status that refuses it.
    fn after(state: State, commands: &[(u8, i32)]) -> Vec<Result<State, i32>> {
        let mut player = Player::new(DEEP_FRAMES, false);
        player.state = state;
        player.sink = Sink::silent(player.capacity, 0);
        player.sink.write(&[0; 100]);
        let run = |&(tag, value): &(u8, i32)| {
            let reply = player.command(tag, value, at(0));
            if reply.status == OK {
                Ok(reply.state)
            } else {
                Err(reply.status)
            }
        };
        commands.iter().map(run).collect()
    }

    #[test]
    fn commands_move_a_stream_from_state_to_state() {
        use State::*;
        use command::*;
        assert_eq!(
            after(Standby, &[(GET_STATUS, 0), (START, 0), (STANDBY, 0)]),
            [Ok(Standby), Ok(Idle), Ok(Standby)]
        );
        assert_eq!(
            after(Active, &[(PAUSE, 0), (START, 0), (PAUSE, 0), (FLUSH, 0)]),
            [Ok(Paused), Ok(Active), Ok(Paused), Ok(Idle)]
        );
        let drain = [(DRAIN, 1), (PAUSE, 0), (START, 0), (PAUSE, 0), (FLUSH, 0)];
        assert_eq!(
            after(Active, &drain),
            [
                Ok(Draining),
                Ok(DrainPaused),
                Ok(Draining),
                Ok(DrainPaused),
                Ok(Idle)
            ]
        );
        assert_eq!(after(Active, &[(DRAIN, 2)]), [Ok(Draining)]);
        assert_eq!(
            after(Active, &[(DRAIN, 0), (DRAIN, 3), (0, 0), (8, 0)]),
            [Err(BAD_VALUE); 4]
        );
        assert_eq!(
            after(Active, &[(START, 0), (STANDBY, 0), (FLUSH, 0)]),
            [Err(INVALID_OPERATION); 3]
        );
        assert_eq!(
            after(Idle, &[(PAUSE, 0), (DRAIN, 1), (START, 0), (FLUSH, 0)]),
            [Err(INVALID_OPERATION); 4]
        );
    }

    #[test]
    fn a_drain_ends_with_its_last_frame() {
        let mut player = Player::new(DEEP_FRAMES, false);
        player.command(command::START, 0, at(0));
        assert_eq!(
            player.begin_burst(DEEP_FRAMES.into(), at(0)),
            u64::from(DEEP_FRAMES)
        );
        player.sink.write(&[0; DEEP_FRAMES as usize]);
        player.command(command::DRAIN, 1, at(1));
        let status = |player: &mut Player, ms| player.command(command::GET_STATUS, 0, at(ms));
        assert_eq!(status(&mut player, 19).state, State::Draining);
        let done = status(&mut player, 20);
        assert_eq!((done.state, done.played), (State::Idle, DEEP_FRAMES.into()));
        assert_eq!((done.at, done.latency_ms), (at(20), 40));
    }

    #[test]
    fn a_stream_that_does_not_play_takes_what_fits() {
        for state in [State::Standby, State::Paused, State::DrainPaused] {
            let mut player = Player::new(DEEP_FRAMES, false);
            player.state = state;
            player.sink = Sink::silent(player.capacity, 0);
            player.sink.write(&[0; DEEP_FRAMES as usize + 100]);
            let taken = u64::from(DEEP_FRAMES) - 100;
            let begun = player.begin_burst(DEEP_FRAMES.into(), at(0));
            assert_eq!(begun, taken);
            assert_eq!(player.state, State::Paused);
        }
    }

    #[test]
    fn a_reply_lies_in_memory_as_audioserver_reads_it() {
        let reply = Reply {
            status: BAD_VALUE,
            taken: 7,
            played: 5,
            at: Duration::from_nanos(9),
            latency_ms: 40,
            state: State::Paused,
        };
        let words: Vec<i32> = reply
            .encode()
            .as_chunks()
            .0
            .iter()
            .map(|&word| i32::from_le_bytes(word))
            .collect();
        assert_eq!(words, [-22, 7, 5, 0, 9, 0, 5, 0, 9, 0, 40, 0, 4, 0]);
    }

    /// Sends a command, as audioserver does, and gives the reply's words.
    fn ask(kernel: &Kernel, stream: &Stream, tag: u8, value: i32) -> Vec<i32> {
        let mut message = [tag, 0, 0, 0, 0, 0, 0, 0];
        message[4..].copy_from_slice(&value.to_le_bytes());
        assert!(stream.commands.write_waking(kernel, &message));
        let mut reply = [0; REPLY_SIZE];
        assert!(stream.replies.read_waiting(kernel, &mut reply, || false));
        let words = reply.as_chunks().0.iter();
        words.map(|&word| i32::from_le_bytes(word)).collect()
    }

    #[test]
    fn sound_without_an_output_is_heard_once_the_mac_has_another() {
        let mut player = Player::new(DEEP_FRAMES, true);
        player.sink.write(&[0; 100]);
        player.follow(player.changes);
        assert!(matches!(player.sink, Sink::Pace(_)), "nothing changed");
        player.follow(player.changes + 1);
        // The Mac may have no output, as in CI.
        if let Sink::Mac(output) = &mut player.sink {
            assert_eq!((output.written(), output.played(at(1))), (100, 100));
        }
        let mut unheard = Player::new(DEEP_FRAMES, false);
        unheard.follow(1);
        assert!(matches!(unheard.sink, Sink::Pace(_)));
    }

    #[test]
    fn a_stream_for_the_mac_keeps_time_and_ends_whether_or_not_it_can_play() {
        let kernel = Kernel::new();
        let stream = Arc::new(Stream::new(DEEP_FRAMES, End::Speaker { heard: true }).unwrap());
        Arc::clone(&stream).serve(Arc::clone(&kernel)).unwrap();
        ask(&kernel, &stream, command::START, 0);
        // Silence, so that no one hears the tests.
        let buffer = vec![0; (DEEP_FRAMES * FRAME_SIZE) as usize];
        let bytes = i32::try_from(buffer.len()).unwrap();
        let (mut last, mut bursts) = (0, 0);
        // Wireless headphones take a while until the first is heard.
        while bursts < 12 || last == 0 && bursts < 150 {
            bursts += 1;
            assert!(stream.data.write(&buffer));
            let reply = ask(&kernel, &stream, command::BURST, bytes);
            assert_eq!((reply[0], reply[1], reply[12]), (0, bytes, 3));
            assert!(reply[2] >= last, "it never goes back");
            last = reply[2];
        }
        assert!(last > 0, "some was heard");
        ask(&kernel, &stream, command::DRAIN, 1);
        let start = std::time::Instant::now();
        let end = loop {
            let reply = ask(&kernel, &stream, command::GET_STATUS, 0);
            if reply[12] == State::Idle as i32 {
                break reply;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "it ends");
            std::thread::sleep(MS);
        };
        assert_eq!(
            end[2],
            bursts * DEEP_FRAMES.cast_signed(),
            "all of it was heard"
        );
        let rest = ask(&kernel, &stream, command::STANDBY, 0);
        assert_eq!((rest[2], rest[12]), (end[2], State::Standby as i32));
        stream.close(&kernel);
    }

    #[test]
    fn a_closed_stream_waits_for_no_room() {
        // Two seconds of sound wait, and more is to come.
        let full = || {
            let mut player = Player::new(RATE, false);
            player.play(now());
            player.sink.write(&vec![0; (RATE * BUFFERS) as usize]);
            player
        };
        let mut player = full();
        let start = std::time::Instant::now();
        assert!(!wait_for_room(&mut player, u64::from(RATE), || true));
        assert!(start.elapsed() < Duration::from_millis(500));
        // With room, it is taken all the same.
        player.sink.flush(now());
        assert!(wait_for_room(&mut player, 1, || true));
        // It is closed while it waits.
        let mut player = full();
        let start = std::time::Instant::now();
        let closed = || start.elapsed() > Duration::from_millis(50);
        assert!(!wait_for_room(&mut player, u64::from(RATE), closed));
        assert!(start.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn an_open_stream_takes_sound_at_the_pace_of_a_speaker() {
        let kernel = Kernel::new();
        let stream = Arc::new(Stream::new(DEEP_FRAMES, End::Speaker { heard: false }).unwrap());
        Arc::clone(&stream).serve(Arc::clone(&kernel)).unwrap();
        assert_eq!(ask(&kernel, &stream, command::START, 0)[12], 2);
        let buffer = vec![0; (DEEP_FRAMES * FRAME_SIZE) as usize];
        let bytes = i32::try_from(buffer.len()).unwrap();
        let start = std::time::Instant::now();
        for _ in 0..6 {
            assert!(stream.data.write(&buffer));
            let reply = ask(&kernel, &stream, command::BURST, bytes);
            assert_eq!((reply[0], reply[1], reply[12]), (0, bytes, 3));
        }
        // Six buffers, of which two wait in the speaker.
        assert!(start.elapsed() >= MS * 80);
        // Only what is there is taken.
        assert_eq!(ask(&kernel, &stream, command::BURST, bytes)[..2], [0, 0]);
        assert_eq!(ask(&kernel, &stream, command::BURST, -1)[0], BAD_VALUE);
        stream.close(&kernel);
        // Its thread lets go of it.
        while Arc::strong_count(&stream) > 1 {
            std::thread::sleep(MS);
        }
    }

    #[test]
    fn a_microphone_gives_as_much_as_is_asked_for() {
        let kernel = Kernel::new();
        let muted = Arc::new(AtomicBool::new(true));
        let stream = Stream::new(microphone::FRAMES, End::Microphone { muted });
        let stream = Arc::new(stream.unwrap());
        Arc::clone(&stream).serve(Arc::clone(&kernel)).unwrap();
        assert_eq!(ask(&kernel, &stream, command::START, 0)[12], 2);
        let bytes = i32::try_from(microphone::FRAMES * microphone::FRAME_SIZE).unwrap();
        let mut buffer = vec![1; bytes.unsigned_abs() as usize];
        for burst in 1..=3 {
            let reply = ask(&kernel, &stream, command::BURST, bytes);
            assert_eq!((reply[0], reply[1], reply[12]), (0, bytes, 3));
            assert_eq!(reply[2], burst * microphone::FRAMES.cast_signed());
            assert!(stream.data.read(&mut buffer));
            assert!(buffer.iter().all(|&byte| byte == 0), "it is muted");
        }
        // No more than there is room for.
        ask(&kernel, &stream, command::BURST, bytes);
        assert_eq!(ask(&kernel, &stream, command::BURST, bytes)[..2], [0, 0]);
        assert_eq!(ask(&kernel, &stream, command::BURST, -1)[0], BAD_VALUE);
        stream.close(&kernel);
    }
}
