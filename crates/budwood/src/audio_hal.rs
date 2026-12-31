//! Android's audio HAL, answered by budwood: a device with one speaker and one
//! microphone.
//!
//! audioserver mixes the sound of every app and hands it to the vendor's
//! HAL, which it finds by `IModule`. budwood's module has two outputs that
//! mixed sound is written to, one device it can go to, the speaker, and a
//! route from both to it. audioserver configures them, joins each with a patch
//! and opens a stream, which is where the sound goes ([`crate::speaker`]).
//! A third route goes from the microphone to the one input there is.
//!
//! Sound that must not be late, as a game's or a key's, goes to the primary
//! output, which takes little at a time. Music and videos go to the other, as
//! on a phone, and cost less.
//!
//! `IConfig` gives the audio policy its volume curves, and `IFactory` the
//! sound effects there are, which are none.
//!
//! Codes are the order of each interface's methods, and layouts the order
//! of each parcelable's fields, in version 3 of `android.hardware.audio.core`
//! and `android.hardware.audio.effect`, as the image's libraries have them.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, HostService, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader};
use lx::kernel::Kernel;
use lx::message_queue::MessageQueue;

use crate::android::DeclaredHal;
use crate::microphone;
use crate::speaker::{
    COMMAND_SIZE, DEEP_FRAMES, End, FAST_FRAMES, MAX_FRAMES, RATE, REPLY_SIZE, Stream, latency_ms,
};

/// The HAL's package, as a manifest declares it.
pub const PACKAGE: &str = "android.hardware.audio.core";
/// The module's interface and instance there: `default` is the primary one.
pub const MODULE: &str = "IModule/default";
/// The configuration's.
pub const CONFIG: &str = "IConfig/default";
/// The interfaces' version, and its hash, as the image's version 3 has it.
pub const VERSION: Version = Version {
    number: 3,
    hash: "eb5f1f5af402830af56b50eb66bdd60fd8cc774e",
};
/// The package of the effects' HAL.
pub const EFFECT_PACKAGE: &str = "android.hardware.audio.effect";
/// Its interface and instance.
pub const EFFECT_FACTORY: &str = "IFactory/default";
/// Its version.
pub const EFFECT_VERSION: Version = Version {
    number: 3,
    hash: "bfeb16c941085370dc6b68bcd7aec2dbb9435f49",
};

/// All three, as a manifest declares them.
pub const DECLARED: [DeclaredHal; 3] = [
    DeclaredHal {
        package: PACKAGE,
        version: VERSION.number,
        instance: MODULE,
    },
    DeclaredHal {
        package: PACKAGE,
        version: VERSION.number,
        instance: CONFIG,
    },
    DeclaredHal {
        package: EFFECT_PACKAGE,
        version: EFFECT_VERSION.number,
        instance: EFFECT_FACTORY,
    },
];

const REFUSAL: &str = "budwood has one speaker and one microphone, and does only what they need";

/// `EX_ILLEGAL_ARGUMENT`: an argument that names nothing there is.
const EX_ILLEGAL_ARGUMENT: i32 = -3;
/// `EX_ILLEGAL_STATE`: a call that cannot be done now.
const EX_ILLEGAL_STATE: i32 = -5;

/// A reply refusing an argument, for `reason`.
fn illegal_argument(reason: &str) -> Parcel {
    let mut reply = Parcel::new();
    reply.exception(EX_ILLEGAL_ARGUMENT, reason);
    reply
}

/// A reply that failed, for `reason`.
fn illegal_state(reason: &str) -> Parcel {
    let mut reply = Parcel::new();
    reply.exception(EX_ILLEGAL_STATE, reason);
    reply
}

/// A parcelable that is present, with what `fields` writes.
fn put(p: &mut Parcel, fields: impl FnOnce(&mut Parcel)) {
    p.i32(1).parcelable(fields);
}

/// An array of parcelables, each as `fields` writes it.
fn put_all<T>(p: &mut Parcel, items: &[T], fields: impl Fn(&mut Parcel, &T)) {
    p.i32(count(items));
    for item in items {
        put(p, |p| fields(p, item));
    }
}

/// An array of 32-bit integers.
fn put_ints(p: &mut Parcel, ints: &[i32]) {
    p.i32(count(ints));
    for &int in ints {
        p.i32(int);
    }
}

/// An array's length.
fn count<T>(items: &[T]) -> i32 {
    i32::try_from(items.len()).expect("a short array")
}

/// Reads an array of 32-bit integers.
fn ints(r: &mut Reader<'_>) -> Option<Vec<i32>> {
    let count = usize::try_from(r.i32()?).ok()?;
    // Each is read before the next is asked for, so a false length ends
    // with the data.
    let mut ints = Vec::new();
    for _ in 0..count {
        ints.push(r.i32()?);
    }
    Some(ints)
}

/// The value of a field that may be absent, as `read` reads it.
fn optional<'a, T>(
    r: &mut Reader<'a>,
    read: impl FnOnce(&mut Reader<'a>) -> Option<T>,
) -> Option<Option<T>> {
    match r.i32()? {
        0 => Some(None),
        _ => read(r).map(Some),
    }
}

/// Reads a union of 32-bit values: its tag, then its value.
fn tagged(r: &mut Reader<'_>) -> Option<(i32, i32)> {
    Some((r.i32()?, r.i32()?))
}

/// The ports: the two outputs and their device, and the input and its.
const MIX_PORT: i32 = 1;
const SPEAKER_PORT: i32 = 2;
const DEEP_PORT: i32 = 3;
const INPUT_PORT: i32 = 4;
const MIC_PORT: i32 = 5;
const PORTS: [i32; 5] = [MIX_PORT, SPEAKER_PORT, DEEP_PORT, INPUT_PORT, MIC_PORT];
/// The first number a configuration or a patch gets.
const FIRST_ID: i32 = 1;

/// `AudioFormatDescription`: 32-bit floats, what audioserver mixes in, and
/// integers of 16 bits, what it records.
const PCM: i32 = 1;
const FLOAT_32_BIT: i32 = 4;
const INT_16_BIT: i32 = 1;
/// `AudioChannelLayout.layoutMask`, front left and front right, or one alone.
const STEREO: (i32, i32) = (3, 3);
const MONO: (i32, i32) = (3, 1);
/// `AudioIoFlags.output`, and in it `AudioOutputFlags.PRIMARY`: the output
/// audioserver wants there to be.
const OUTPUT: i32 = 1;
const INPUT: i32 = 0;
const PRIMARY: i32 = 1 << 1;
/// `FAST`: for sound that must not be late.
const FAST: i32 = 1 << 2;
/// `DEEP_BUFFER`: for music, which may be.
const DEEP_BUFFER: i32 = 1 << 3;
/// `AudioPortExt`'s tags.
const EXT_DEVICE: i32 = 1;
const EXT_MIX: i32 = 2;
/// `AudioDeviceType.OUT_SPEAKER`.
const OUT_SPEAKER: i32 = 140;
/// `AudioDeviceType.IN_MICROPHONE`.
const IN_MICROPHONE: i32 = 9;
/// `AudioPortDeviceExt.flags`: the device sound goes to if nothing says
/// otherwise.
const DEFAULT_DEVICE: i32 = 1;

/// The flags of port `port`.
fn flags(port: i32) -> (i32, i32) {
    let flags = match port {
        MIX_PORT => PRIMARY | FAST,
        DEEP_PORT => DEEP_BUFFER,
        _ => 0,
    };
    (if is_input(port) { INPUT } else { OUTPUT }, flags)
}

/// Whether `port` is where sound comes in.
fn is_input(port: i32) -> bool {
    matches!(port, INPUT_PORT | MIC_PORT)
}

/// The channels and the samples of port `port`.
fn sound(port: i32) -> ((i32, i32), i32) {
    if is_input(port) {
        (MONO, INT_16_BIT)
    } else {
        (STEREO, FLOAT_32_BIT)
    }
}

/// Whether `port` is an output or the input, and not a device.
fn is_mix(port: i32) -> bool {
    !matches!(port, SPEAKER_PORT | MIC_PORT)
}

/// How many frames output `port` is given at a time, or the input gives, at
/// least.
fn frames_of(port: i32) -> u32 {
    match port {
        MIX_PORT => FAST_FRAMES,
        INPUT_PORT => microphone::FRAMES,
        _ => DEEP_FRAMES,
    }
}

/// What audioserver says of the use of a mix port: a handle of its own, and
/// the use, a union.
type Mix = (i32, (i32, i32));
/// A mix port's, until one says.
const NO_USE: Mix = (0, (0, 0));

fn put_format(p: &mut Parcel, samples: i32) {
    put(p, |p| {
        // No encoding: it is not compressed.
        p.i32(PCM).i32(samples).string(Some(""));
    });
}

fn put_tagged(p: &mut Parcel, (tag, value): (i32, i32)) {
    p.i32(1).i32(tag).i32(value);
}

/// The part of a port, or of its configuration, that depends on its kind.
fn put_ext(p: &mut Parcel, port: i32, (handle, usecase): Mix, streams: i32) {
    p.i32(1);
    if is_mix(port) {
        p.i32(EXT_MIX);
        put(p, |p| {
            p.i32(handle);
            put_tagged(p, usecase);
            // How many streams may be open, and how many active, and no
            // time to be muted for as its device changes.
            p.i32(streams).i32(streams).i32(0);
        });
    } else {
        p.i32(EXT_DEVICE);
        put(p, |p| {
            put(p, |p| {
                put(p, |p| {
                    // Built in, so no way of connecting it.
                    let device = if is_input(port) {
                        IN_MICROPHONE
                    } else {
                        OUT_SPEAKER
                    };
                    p.i32(device).string(Some(""));
                });
                // Its address, by an empty name: there is no other.
                p.i32(1).i32(0).string(Some(""));
            });
            // No encoded formats, no encapsulation, and nothing to say of
            // the speakers' places.
            p.i32(DEFAULT_DEVICE).i32(0).i32(0).i32(0).i32(0);
        });
    }
}

/// `AudioPort` `port`.
fn put_port(p: &mut Parcel, port: i32) {
    let name = match port {
        MIX_PORT => "primary output",
        DEEP_PORT => "deep buffer",
        INPUT_PORT => "primary input",
        MIC_PORT => "Built-In Mic",
        _ => "Speaker",
    };
    let (channels, samples) = sound(port);
    p.i32(port).string(Some(name));
    put_all(p, &[()], |p, ()| {
        p.string(Some(""));
        put_format(p, samples);
        p.i32(1);
        put_tagged(p, channels);
        put_ints(p, &[RATE.cast_signed()]);
        // Not encapsulated.
        p.i32(0);
    });
    put_tagged(p, flags(port));
    // No descriptors, and no gain: audioserver sets the volume.
    p.i32(0).i32(0);
    put_ext(p, port, NO_USE, 1);
}

/// A port as audioserver has configured it: there is one way, so only the
/// number and the use differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortConfig {
    id: i32,
    port: i32,
    mix: Mix,
}

fn put_config(p: &mut Parcel, config: &PortConfig) {
    p.i32(config.id).i32(config.port);
    put(p, |p| {
        p.i32(RATE.cast_signed());
    });
    let (channels, samples) = sound(config.port);
    put_tagged(p, channels);
    put_format(p, samples);
    // No gain.
    p.i32(0);
    put_tagged(p, flags(config.port));
    put_ext(p, config.port, config.mix, 0);
}

/// What an `AudioPortConfig` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    id: i32,
    port: i32,
    rate: Option<i32>,
    channels: Option<(i32, i32)>,
    /// The kind of format, of samples, and the encoding.
    format: Option<(i32, i32, String)>,
    flags: Option<(i32, i32)>,
    mix: Option<Mix>,
}

impl Asked {
    /// Reads one that is present.
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.i32().filter(|&present| present != 0)?;
        r.i32()?;
        let (id, port) = (r.i32()?, r.i32()?);
        let rate = optional(r, |r| {
            r.i32()?;
            r.i32()
        })?;
        let channels = optional(r, tagged)?;
        let format = optional(r, |r| {
            r.i32()?;
            Some((r.i32()?, r.i32()?, r.string()?.unwrap_or_default()))
        })?;
        optional(r, Reader::skip_parcelable)?;
        let flags = optional(r, tagged)?;
        r.i32()?;
        let mix = if r.i32()? == EXT_MIX {
            r.i32()?;
            r.i32()?;
            let handle = r.i32()?;
            r.i32()?;
            Some((handle, tagged(r)?))
        } else {
            None
        };
        Some(Self {
            id,
            port,
            rate,
            channels,
            format,
            flags,
            mix,
        })
    }

    /// Whether the one configuration of `port` is what it asks for: `None`
    /// if it leaves some of it open.
    fn fits(&self, port: i32) -> Option<bool> {
        let (channels, samples) = sound(port);
        let format = (PCM, samples, String::new());
        let checks = [
            self.rate.map(|rate| rate == RATE.cast_signed()),
            self.channels.map(|asked| asked == channels),
            self.format.as_ref().map(|asked| *asked == format),
            self.flags.map(|asked| asked == flags(port)),
        ];
        if checks.contains(&Some(false)) {
            return Some(false);
        }
        checks.iter().all(Option::is_some).then_some(true)
    }
}

/// An `AudioPatch`: which mix configurations sound at which devices', or which
/// device's sound goes to which.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Patch {
    id: i32,
    sources: Vec<i32>,
    sinks: Vec<i32>,
}

impl Patch {
    /// Reads one that is present.
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.i32().filter(|&present| present != 0)?;
        r.i32()?;
        Some(Self {
            id: r.i32()?,
            sources: ints(r)?,
            sinks: ints(r)?,
        })
    }
}

/// `AudioPatch` `patch`, for streams of `frames` at a time.
fn put_patch(p: &mut Parcel, patch: &Patch, frames: u32) {
    p.i32(patch.id);
    put_ints(p, &patch.sources);
    put_ints(p, &patch.sinks);
    p.i32(frames.cast_signed());
    put_ints(p, &vec![latency_ms(frames); patch.sinks.len()]);
}

/// The routes: the ports that sound comes from, which any number of patches may
/// use, and the one it goes to.
const ROUTES: [(&[i32], i32); 2] = [
    (&[MIX_PORT, DEEP_PORT], SPEAKER_PORT),
    (&[MIC_PORT], INPUT_PORT),
];

fn put_routes(p: &mut Parcel, routes: &[(&[i32], i32)]) {
    put_all(p, routes, |p, (sources, sink)| {
        put_ints(p, sources);
        p.i32(*sink).bool(false);
    });
}

/// `MQDescriptor`: where `queue`, of messages of `size` bytes, is.
fn put_queue(p: &mut Parcel, queue: &MessageQueue, size: usize) {
    /// `kSynchronizedReadWrite`: one reads, and the writer waits for it.
    const SYNCHRONIZED: i32 = 1;
    put(p, |p| {
        put_all(p, &queue.parts(), |p, part| {
            // In the one file.
            p.i32(0);
            p.i32(i32::try_from(part.offset).expect("a small queue"));
            p.i64(part.len.cast_signed());
        });
        // The handle: one file, and no integers.
        put(p, |p| {
            p.i32(1).i32(1).i32(0).file(queue.file()).i32(0);
        });
        p.i32(i32::try_from(size).expect("a small message"));
        p.i32(SYNCHRONIZED);
    });
}

/// `StreamDescriptor`: how audioserver reaches `stream`.
fn put_stream(p: &mut Parcel, stream: &Stream) {
    put_queue(p, &stream.commands, COMMAND_SIZE);
    put_queue(p, &stream.replies, REPLY_SIZE);
    p.i32(stream.end.frame_size().cast_signed());
    p.i64(stream.frames.into());
    // `AudioBuffer.fmq`: a queue of bytes, not memory the device plays.
    p.i32(1).i32(0);
    put_queue(p, &stream.data, 1);
}

/// `IModule`'s calls.
mod module {
    pub(super) const SET_MODULE_DEBUG: u32 = 1;
    pub(super) const GET_TELEPHONY: u32 = 2;
    pub(super) const GET_BLUETOOTH: u32 = 3;
    pub(super) const GET_BLUETOOTH_A2DP: u32 = 4;
    pub(super) const GET_BLUETOOTH_LE: u32 = 5;
    pub(super) const GET_AUDIO_PATCHES: u32 = 8;
    pub(super) const GET_AUDIO_PORT: u32 = 9;
    pub(super) const GET_AUDIO_PORT_CONFIGS: u32 = 10;
    pub(super) const GET_AUDIO_PORTS: u32 = 11;
    pub(super) const GET_AUDIO_ROUTES: u32 = 12;
    pub(super) const GET_AUDIO_ROUTES_FOR_AUDIO_PORT: u32 = 13;
    pub(super) const OPEN_INPUT_STREAM: u32 = 14;
    pub(super) const OPEN_OUTPUT_STREAM: u32 = 15;
    pub(super) const GET_SUPPORTED_PLAYBACK_RATE_FACTORS: u32 = 16;
    pub(super) const SET_AUDIO_PATCH: u32 = 17;
    pub(super) const SET_AUDIO_PORT_CONFIG: u32 = 18;
    pub(super) const RESET_AUDIO_PATCH: u32 = 19;
    pub(super) const RESET_AUDIO_PORT_CONFIG: u32 = 20;
    pub(super) const GET_MIC_MUTE: u32 = 25;
    pub(super) const SET_MIC_MUTE: u32 = 26;
    pub(super) const GET_MICROPHONES: u32 = 27;
    pub(super) const UPDATE_AUDIO_MODE: u32 = 28;
    pub(super) const UPDATE_SCREEN_ROTATION: u32 = 29;
    pub(super) const UPDATE_SCREEN_STATE: u32 = 30;
    pub(super) const GET_SOUND_DOSE: u32 = 31;
    pub(super) const GET_VENDOR_PARAMETERS: u32 = 33;
    pub(super) const SET_VENDOR_PARAMETERS: u32 = 34;
    pub(super) const GET_MMAP_POLICY_INFOS: u32 = 37;
    pub(super) const SUPPORTS_VARIABLE_LATENCY: u32 = 38;
    pub(super) const GET_AAUDIO_MIXER_BURST_COUNT: u32 = 39;
    pub(super) const GET_AAUDIO_HARDWARE_BURST_MIN_USEC: u32 = 40;
    /// Its last call.
    pub(super) const PREPARE_TO_DISCONNECT_EXTERNAL_DEVICE: u32 = 41;
}

/// What audioserver has set up.
#[derive(Debug, Default)]
struct Setup {
    configs: Vec<PortConfig>,
    patches: Vec<Patch>,
    /// How many configurations and patches there have been.
    made: i32,
    mic_muted: Arc<AtomicBool>,
    /// The stream it has open on each output, and on the input.
    streams: BTreeMap<i32, Arc<Stream>>,
}

impl Setup {
    fn next_id(&mut self) -> i32 {
        self.made += 1;
        FIRST_ID - 1 + self.made
    }

    /// `setAudioPortConfig`: whether what is `asked` was done, and what was,
    /// or what would be. `None` if it names nothing there is.
    fn configure(&mut self, asked: &Asked) -> Option<(bool, PortConfig)> {
        let known = self.configs.iter().position(|c| c.id == asked.id);
        let mut config = match known {
            Some(known) => self.configs[known],
            None if asked.id == 0 && PORTS.contains(&asked.port) => PortConfig {
                id: 0,
                port: asked.port,
                mix: NO_USE,
            },
            None => return None,
        };
        if let Some(mix) = asked.mix.filter(|_| is_mix(config.port)) {
            config.mix = mix;
        }
        // One that exists can be changed in part; a new one is all said.
        let done = asked.fits(config.port).unwrap_or(known.is_some());
        if done {
            if let Some(known) = known {
                self.configs[known] = config;
            } else {
                config.id = self.next_id();
                self.configs.push(config);
            }
        }
        Some((done, config))
    }

    /// The port of configuration `id`.
    fn port_of(&self, id: i32) -> Option<i32> {
        let config = self.configs.iter().find(|config| config.id == id);
        config.map(|config| config.port)
    }

    /// Whether `ids` are some configurations of the ports that `are`.
    fn are_of(&self, ids: &[i32], are: impl Fn(i32) -> bool) -> bool {
        let fits = |&id: &i32| self.port_of(id).is_some_and(&are);
        !ids.is_empty() && ids.iter().all(fits)
    }

    /// Whether sound goes from the ports of `patch` to where it goes to.
    fn is_routed(&self, patch: &Patch) -> bool {
        ROUTES.iter().any(|&(sources, sink)| {
            self.are_of(&patch.sources, |port| sources.contains(&port))
                && self.are_of(&patch.sinks, |port| port == sink)
        })
    }

    /// How many frames the streams `patch` joins have at a time: as many as the
    /// one that has the most.
    fn frames(&self, patch: &Patch) -> u32 {
        let ids = patch.sources.iter().chain(&patch.sinks);
        let ports = ids.filter_map(|&id| self.port_of(id));
        ports
            .filter(|&port| is_mix(port))
            .map(frames_of)
            .max()
            .unwrap_or(DEEP_FRAMES)
    }

    /// `setAudioPatch`: `patch` with its number, or `None` if there is no
    /// such route.
    fn connect(&mut self, mut patch: Patch) -> Option<Patch> {
        if !self.is_routed(&patch) {
            return None;
        }
        if patch.id == 0 {
            patch.id = self.next_id();
            self.patches.push(patch.clone());
        } else {
            let known = self.patches.iter_mut().find(|p| p.id == patch.id)?;
            known.clone_from(&patch);
        }
        Some(patch)
    }
}

/// `IModule`: the speaker, what plays through it, and the microphone.
#[derive(Debug, Default)]
pub struct Module {
    setup: Mutex<Setup>,
    /// Whether the Mac plays its sound.
    heard: bool,
    /// What audioserver runs in, whose memory a stream shares.
    kernel: OnceLock<Weak<Kernel>>,
}

impl Module {
    /// A module whose sound the Mac plays if it is to be `heard`.
    pub fn new(heard: bool) -> Self {
        Self {
            heard,
            ..Self::default()
        }
    }

    /// Has streams wait and wake through `kernel`, where audioserver runs.
    pub fn attach(&self, kernel: &Arc<Kernel>) {
        let _ = self.kernel.set(Arc::downgrade(kernel));
    }

    fn setup(&self) -> MutexGuard<'_, Setup> {
        self.setup.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `openOutputStream`, or `openInputStream` if it is an `input`. Its stream
    /// takes the place of one still open there, whose audioserver has died.
    fn open(&self, r: &mut Reader<'_>, input: bool) -> Option<Parcel> {
        r.i32()?;
        r.i32()?;
        let config = r.i32()?;
        // What will play, or record.
        optional(r, Reader::skip_parcelable)?;
        if !input {
            // And if it is compressed, how, which it is not.
            optional(r, Reader::skip_parcelable)?;
        }
        let frames = r.i64()?;
        let mut setup = self.setup();
        let fits = |&port: &i32| is_mix(port) && is_input(port) == input;
        let Some(port) = setup.port_of(config).filter(fits) else {
            return Some(illegal_argument("not a configuration of such a stream"));
        };
        let frames = u32::try_from(frames).unwrap_or(0);
        if !(frames_of(port)..=MAX_FRAMES).contains(&frames) {
            return Some(illegal_argument("a buffer too small or too large"));
        }
        let Some(kernel) = self.kernel.get().and_then(Weak::upgrade) else {
            return Some(illegal_state("nothing runs"));
        };
        let end = if input {
            End::Microphone {
                muted: Arc::clone(&setup.mic_muted),
            }
        } else {
            End::Speaker { heard: self.heard }
        };
        let opened = Stream::new(frames, end).map(Arc::new).ok();
        let Some(stream) = opened.filter(|s| Arc::clone(s).serve(Arc::clone(&kernel)).is_ok())
        else {
            return Some(illegal_state("no memory or thread for a stream"));
        };
        if let Some(old) = setup.streams.insert(port, Arc::clone(&stream)) {
            old.close(&kernel);
        }
        let common = Arc::new(StreamCommon {
            stream: Arc::clone(&stream),
            kernel: Arc::downgrade(&kernel),
        });
        Parcel::ok(|p| {
            put(p, |p| {
                p.service(if input {
                    Arc::new(StreamIn { common }) as Arc<dyn HostService>
                } else {
                    Arc::new(StreamOut { common })
                });
                put(p, |p| put_stream(p, &stream));
            });
        })
        .ok()
    }

    /// Answers a call that has arguments, or `None` if they cannot be read.
    fn change(&self, code: u32, r: &mut Reader<'_>) -> Option<Parcel> {
        let mut setup = self.setup();
        let reply = match code {
            module::GET_AUDIO_PORT => {
                let port = r.i32()?;
                if !PORTS.contains(&port) {
                    return Some(illegal_argument("no such port"));
                }
                Parcel::ok(|p| put(p, |p| put_port(p, port)))
            }
            module::SET_AUDIO_PORT_CONFIG => {
                let asked = Asked::read(r)?;
                let Some((done, config)) = setup.configure(&asked) else {
                    return Some(illegal_argument("no such port or configuration"));
                };
                Parcel::ok(|p| {
                    p.bool(done);
                    put(p, |p| put_config(p, &config));
                })
            }
            module::SET_AUDIO_PATCH => {
                let asked = Patch::read(r)?;
                let Some(patch) = setup.connect(asked) else {
                    return Some(illegal_argument("no such route or patch"));
                };
                let frames = setup.frames(&patch);
                Parcel::ok(|p| put(p, |p| put_patch(p, &patch, frames)))
            }
            module::RESET_AUDIO_PATCH => {
                let id = r.i32()?;
                setup.patches.retain(|patch| patch.id != id);
                Parcel::ok(|_| {})
            }
            module::RESET_AUDIO_PORT_CONFIG => {
                let id = r.i32()?;
                setup.configs.retain(|config| config.id != id);
                Parcel::ok(|_| {})
            }
            module::SET_MIC_MUTE => {
                setup.mic_muted.store(r.i32()? != 0, Ordering::Relaxed);
                Parcel::ok(|_| {})
            }
            _ => return None,
        };
        reply.ok()
    }
}

impl HostService for Module {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.core.IModule"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        use module::*;
        let mut r = Reader::new(data);
        r.interface_token();
        match code {
            GET_AUDIO_PORT
            | SET_AUDIO_PORT_CONFIG
            | SET_AUDIO_PATCH
            | RESET_AUDIO_PATCH
            | RESET_AUDIO_PORT_CONFIG
            | SET_MIC_MUTE => self.change(code, &mut r).ok_or(BAD_VALUE),
            OPEN_OUTPUT_STREAM => self.open(&mut r, false).ok_or(BAD_VALUE),
            OPEN_INPUT_STREAM => self.open(&mut r, true).ok_or(BAD_VALUE),
            GET_AUDIO_PORTS => Parcel::ok(|p| {
                put_all(p, &PORTS, |p, &port| put_port(p, port));
            }),
            GET_AUDIO_ROUTES => Parcel::ok(|p| put_routes(p, &ROUTES)),
            GET_AUDIO_ROUTES_FOR_AUDIO_PORT => {
                let port = r.i32().ok_or(BAD_VALUE)?;
                let has = |route: &&(&[i32], i32)| route.0.contains(&port) || route.1 == port;
                let routes: Vec<_> = ROUTES.iter().filter(has).copied().collect();
                Parcel::ok(|p| put_routes(p, &routes))
            }
            GET_AUDIO_PORT_CONFIGS => Parcel::ok(|p| put_all(p, &self.setup().configs, put_config)),
            GET_AUDIO_PATCHES => Parcel::ok(|p| {
                let setup = self.setup();
                put_all(p, &setup.patches, |p, patch| {
                    put_patch(p, patch, setup.frames(patch));
                });
            }),
            GET_SUPPORTED_PLAYBACK_RATE_FACTORS => Parcel::ok(|p| {
                put(p, |p| {
                    // Neither faster nor higher: audioserver does that.
                    p.f32(1.0).f32(1.0).f32(1.0).f32(1.0);
                });
            }),
            GET_MIC_MUTE => Parcel::ok(|p| {
                p.bool(self.setup().mic_muted.load(Ordering::Relaxed));
            }),
            // What a device may do without.
            GET_TELEPHONY | GET_BLUETOOTH | GET_BLUETOOTH_A2DP | GET_BLUETOOTH_LE
            | GET_SOUND_DOSE => Parcel::ok(|p| {
                p.null_binder();
            }),
            // None of any.
            GET_MICROPHONES | GET_VENDOR_PARAMETERS | GET_MMAP_POLICY_INFOS => Parcel::ok(|p| {
                p.i32(0);
            }),
            SUPPORTS_VARIABLE_LATENCY => Parcel::ok(|p| {
                p.bool(false);
            }),
            // As the interface says to answer when there is nothing better.
            GET_AAUDIO_MIXER_BURST_COUNT => Parcel::ok(|p| {
                p.i32(2);
            }),
            GET_AAUDIO_HARDWARE_BURST_MIN_USEC => Parcel::ok(|p| {
                p.i32(1000);
            }),
            // Told what it has no use for.
            SET_MODULE_DEBUG
            | UPDATE_AUDIO_MODE
            | UPDATE_SCREEN_ROTATION
            | UPDATE_SCREEN_STATE
            | SET_VENDOR_PARAMETERS => Parcel::ok(|_| {}),
            // Other devices, the hardware's own volume, effects on
            // a device, and clocks shared with video.
            1..=PREPARE_TO_DISCONNECT_EXTERNAL_DEVICE => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `IStreamOut`: an open stream, but for its sound.
#[derive(Debug)]
struct StreamOut {
    common: Arc<StreamCommon>,
}

impl HostService for StreamOut {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.core.IStreamOut"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        const GET_STREAM_COMMON: u32 = 1;
        const UPDATE_METADATA: u32 = 2;
        const SELECT_PRESENTATION: u32 = 14;
        match code {
            GET_STREAM_COMMON => Parcel::ok(|p| {
                p.service(Arc::clone(&self.common) as Arc<dyn HostService>);
            }),
            UPDATE_METADATA => Parcel::ok(|_| {}),
            // audioserver sets the volume and the speed itself.
            3..=SELECT_PRESENTATION => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `IStreamIn`: the open input, but for its sound.
#[derive(Debug)]
struct StreamIn {
    common: Arc<StreamCommon>,
}

impl HostService for StreamIn {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.core.IStreamIn"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        const GET_STREAM_COMMON: u32 = 1;
        const GET_ACTIVE_MICROPHONES: u32 = 2;
        const UPDATE_METADATA: u32 = 7;
        const SET_HW_GAIN: u32 = 9;
        match code {
            GET_STREAM_COMMON => Parcel::ok(|p| {
                p.service(Arc::clone(&self.common) as Arc<dyn HostService>);
            }),
            // Nothing is known of where they are.
            GET_ACTIVE_MICROPHONES => Parcel::ok(|p| {
                p.i32(0);
            }),
            UPDATE_METADATA => Parcel::ok(|_| {}),
            // Where it is turned to, and its gain.
            3..=SET_HW_GAIN => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `IStreamCommon`: what every stream has.
#[derive(Debug)]
struct StreamCommon {
    stream: Arc<Stream>,
    kernel: Weak<Kernel>,
}

impl HostService for StreamCommon {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.core.IStreamCommon"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        const CLOSE: u32 = 1;
        const PREPARE_TO_CLOSE: u32 = 2;
        const GET_VENDOR_PARAMETERS: u32 = 4;
        const SET_VENDOR_PARAMETERS: u32 = 5;
        const REMOVE_EFFECT: u32 = 7;
        match code {
            CLOSE => {
                if let Some(kernel) = self.kernel.upgrade() {
                    self.stream.close(&kernel);
                }
                Parcel::ok(|_| {})
            }
            PREPARE_TO_CLOSE | SET_VENDOR_PARAMETERS => Parcel::ok(|_| {}),
            GET_VENDOR_PARAMETERS => Parcel::ok(|p| {
                p.i32(0);
            }),
            3..=REMOVE_EFFECT => Parcel::unsupported(REFUSAL),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// A volume curve: how much is taken off, in hundredths of a decibel, at
/// each of some points from 0 to 100.
type Curve = &'static [(i32, i32)];

/// Android's own curves for a speaker, from its `audio_policy_volumes.xml`
/// and `default_volume_tables.xml`.
const FULL: Curve = &[(0, 0), (100, 0)];
const SYSTEM: Curve = &[(1, -2400), (33, -1800), (66, -1200), (100, -600)];
const MEDIA: Curve = &[(1, -5800), (20, -4000), (60, -1700), (100, 0)];
const NEVER_MUTED: Curve = &[(0, -5800), (20, -4000), (60, -1700), (100, 0)];
const VOICE: Curve = &[(0, -2400), (33, -1600), (66, -800), (100, 0)];
const RING: Curve = &[(1, -2970), (33, -2010), (66, -1020), (100, 0)];
const ALARM: Curve = &[(0, -2970), (33, -2010), (66, -1020), (100, 0)];

/// The volume groups, by the names the policy's own strategies use, with
/// their curves.
const VOLUMES: [(&str, Curve); 15] = [
    ("AUDIO_STREAM_VOICE_CALL", VOICE),
    ("AUDIO_STREAM_SYSTEM", SYSTEM),
    ("AUDIO_STREAM_RING", RING),
    ("AUDIO_STREAM_MUSIC", MEDIA),
    ("AUDIO_STREAM_ALARM", ALARM),
    ("AUDIO_STREAM_NOTIFICATION", RING),
    ("AUDIO_STREAM_BLUETOOTH_SCO", VOICE),
    ("AUDIO_STREAM_ENFORCED_AUDIBLE", SYSTEM),
    ("AUDIO_STREAM_DTMF", SYSTEM),
    ("AUDIO_STREAM_TTS", FULL),
    ("AUDIO_STREAM_ACCESSIBILITY", NEVER_MUTED),
    ("AUDIO_STREAM_ASSISTANT", MEDIA),
    (CALL_ASSISTANT, VOICE),
    (REROUTING, FULL),
    (PATCH, FULL),
];
/// The groups no app has: of an assistant that answers calls, and of sound
/// the policy itself moves. system_server does not know them.
const CALL_ASSISTANT: &str = "AUDIO_STREAM_CALL_ASSISTANT";
const REROUTING: &str = "AUDIO_STREAM_REROUTING";
const PATCH: &str = "AUDIO_STREAM_PATCH";
/// `AudioHalVolumeCurve.DeviceCategory`: every kind of device. There is
/// only a speaker, and the policy wants a curve for each.
const DEVICE_CATEGORIES: [i32; 5] = [0, 1, 2, 3, 4];

/// `IConfig`: how the audio policy decides.
#[derive(Debug, Default)]
pub struct Config;

impl HostService for Config {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.core.IConfig"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        const GET_SURROUND_SOUND_CONFIG: u32 = 1;
        const GET_ENGINE_CONFIG: u32 = 2;
        /// `AudioProductStrategyType.SYS_RESERVED_NONE`.
        const NO_STRATEGY: i32 = -1;
        match code {
            GET_SURROUND_SOUND_CONFIG => Parcel::ok(|p| {
                // No formats.
                put(p, |p| {
                    p.i32(0);
                });
            }),
            GET_ENGINE_CONFIG => Parcel::ok(|p| {
                put(p, |p| {
                    // No strategies: the policy has its own.
                    p.i32(NO_STRATEGY).i32(0);
                    put_all(p, &VOLUMES, |p, &(name, curve)| put_volume(p, name, curve));
                    // Nor a configurable engine.
                    p.i32(0);
                });
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `AudioHalVolumeGroup` `name`.
fn put_volume(p: &mut Parcel, name: &str, curve: Curve) {
    /// `INDEX_DEFERRED_TO_AUDIO_SERVICE`: system_server says how many steps
    /// a volume has.
    const DEFERRED: i32 = -1;
    let steps = if [CALL_ASSISTANT, REROUTING, PATCH].contains(&name) {
        (0, 100)
    } else {
        (DEFERRED, DEFERRED)
    };
    p.string(Some(name)).i32(steps.0).i32(steps.1);
    put_all(p, &DEVICE_CATEGORIES, |p, &category| {
        p.i32(category);
        put_all(p, curve, |p, &(index, attenuation)| {
            p.i32(index).i32(attenuation);
        });
    });
}

/// The effects' `IFactory`, which makes none.
#[derive(Debug, Default)]
pub struct EffectFactory;

impl HostService for EffectFactory {
    fn descriptor(&self) -> &str {
        "android.hardware.audio.effect.IFactory"
    }

    fn version(&self) -> Option<Version> {
        Some(EFFECT_VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        const QUERY_EFFECTS: u32 = 1;
        const QUERY_PROCESSING: u32 = 2;
        const DESTROY_EFFECT: u32 = 4;
        match code {
            QUERY_EFFECTS | QUERY_PROCESSING => Parcel::ok(|p| {
                p.i32(0);
            }),
            1..=DESTROY_EFFECT => Ok(illegal_argument("there are no effects")),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// The three, by their names in servicemanager, with `module`.
pub fn services(module: &Arc<Module>) -> Vec<(String, Arc<dyn HostService>)> {
    vec![
        (
            format!("{PACKAGE}.{MODULE}"),
            Arc::clone(module) as Arc<dyn HostService>,
        ),
        (format!("{PACKAGE}.{CONFIG}"), Arc::new(Config)),
        (
            format!("{EFFECT_PACKAGE}.{EFFECT_FACTORY}"),
            Arc::new(EffectFactory),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{SENDER, reply, words};

    /// A call's arguments, after the token every call starts with.
    fn arguments(write: impl FnOnce(&mut Parcel)) -> Vec<u8> {
        let mut data = Parcel::new();
        data.interface_token("android.hardware.audio.core.IModule");
        write(&mut data);
        data.into_data()
    }

    /// The reply of `module` to call `code`.
    fn ask(module: &Module, code: u32, write: impl FnOnce(&mut Parcel)) -> Parcel {
        module.call(code, &arguments(write), SENDER).unwrap()
    }

    /// The exception a reply starts with.
    fn exception(reply: &Parcel) -> i32 {
        Reader::new(reply.data()).i32().unwrap()
    }

    /// What `write` writes, alone.
    fn written(write: impl FnOnce(&mut Parcel)) -> Vec<u8> {
        let mut data = Parcel::new();
        write(&mut data);
        data.into_data()
    }

    const HANDLE: Mix = (13, (1, 3));

    /// Configures `port` in `module`, and gives the configuration's number.
    fn configure(module: &Module, port: i32) -> i32 {
        let config = PortConfig {
            id: 0,
            port,
            mix: HANDLE,
        };
        let reply = ask(module, module::SET_AUDIO_PORT_CONFIG, |p| {
            put(p, |p| put_config(p, &config));
        });
        let mut r = Reader::new(reply.data());
        assert_eq!((r.i32(), r.i32()), (Some(0), Some(1)), "it was done");
        Asked::read(&mut r).unwrap().id
    }

    /// `openOutputStream` with configuration `config` and `frames`.
    fn open(module: &Module, config: i32, frames: i64) -> Parcel {
        ask(module, module::OPEN_OUTPUT_STREAM, |p| {
            put(p, |p| {
                p.i32(config);
                put(p, |p| {
                    p.i32(0);
                });
                p.i32(0).i64(frames).null_binder().null_binder();
            });
        })
    }

    #[test]
    fn a_configuration_reads_as_it_was_written() {
        for (port, mix) in [
            (MIX_PORT, Some(HANDLE)),
            (DEEP_PORT, Some(HANDLE)),
            (SPEAKER_PORT, None),
            (INPUT_PORT, Some(HANDLE)),
            (MIC_PORT, None),
        ] {
            let config = PortConfig {
                id: 7,
                port,
                mix: HANDLE,
            };
            let data = written(|p| put(p, |p| put_config(p, &config)));
            let mut r = Reader::new(&data);
            let asked = Asked::read(&mut r).unwrap();
            let (channels, samples) = sound(port);
            let expected = Asked {
                id: 7,
                port,
                rate: Some(48_000),
                channels: Some(channels),
                format: Some((PCM, samples, String::new())),
                flags: Some(flags(port)),
                mix,
            };
            assert_eq!(asked, expected);
            assert_eq!(asked.fits(port), Some(true));
            for len in 0..r.at() {
                if is_mix(port) {
                    assert_eq!(Asked::read(&mut Reader::new(&data[..len])), None);
                }
            }
        }
        assert_eq!(Asked::read(&mut Reader::new(&words(&[0; 40]))), None);
    }

    /// A request that leaves everything open.
    fn open_request(id: i32, port: i32) -> Asked {
        Asked {
            id,
            port,
            rate: None,
            channels: None,
            format: None,
            flags: None,
            mix: None,
        }
    }

    #[test]
    fn a_request_that_does_not_fit_is_answered_with_what_would() {
        let mut setup = Setup::default();
        let suggested = PortConfig {
            id: 0,
            port: MIX_PORT,
            mix: NO_USE,
        };
        let request = open_request(0, MIX_PORT);
        assert_eq!(setup.configure(&request), Some((false, suggested)));
        let whole = Asked {
            rate: Some(48_000),
            channels: Some(STEREO),
            format: Some((PCM, FLOAT_32_BIT, String::new())),
            flags: Some((OUTPUT, PRIMARY | FAST)),
            ..request.clone()
        };
        let other = [
            Asked {
                rate: Some(44_100),
                ..whole.clone()
            },
            Asked {
                channels: Some((3, 1)),
                ..whole.clone()
            },
            Asked {
                format: Some((PCM, 1, String::new())),
                ..whole.clone()
            },
            Asked {
                flags: Some((OUTPUT, 0)),
                ..whole.clone()
            },
        ];
        for other in other {
            assert_eq!(setup.configure(&other), Some((false, suggested)));
        }
        assert!(setup.configs.is_empty());
        let done = PortConfig { id: 1, ..suggested };
        assert_eq!(setup.configure(&whole), Some((true, done)));
        // Then a part can change, and keeps its number.
        let mix = Asked {
            mix: Some(HANDLE),
            ..open_request(1, 0)
        };
        let used = PortConfig {
            mix: HANDLE,
            ..done
        };
        assert_eq!(setup.configure(&mix), Some((true, used)));
        let faster = Asked {
            rate: Some(96_000),
            ..mix
        };
        assert_eq!(setup.configure(&faster), Some((false, used)));
        assert_eq!(setup.configs, [used]);
        // The speaker has no use of its own.
        let speaker = Asked {
            port: SPEAKER_PORT,
            flags: Some((OUTPUT, 0)),
            mix: Some(HANDLE),
            ..whole
        };
        assert_eq!(setup.configure(&speaker).unwrap().1.mix, NO_USE);
        for (id, port) in [(0, 0), (0, 6), (9, MIX_PORT)] {
            assert_eq!(setup.configure(&open_request(id, port)), None);
        }
    }

    #[test]
    fn a_patch_joins_the_output_to_the_speaker() {
        let module = Module::default();
        let (mix, speaker) = (
            configure(&module, MIX_PORT),
            configure(&module, SPEAKER_PORT),
        );
        let patch = |id, sources: &[i32], sinks: &[i32]| Patch {
            id,
            sources: sources.to_vec(),
            sinks: sinks.to_vec(),
        };
        let connect = |asked: &Patch| {
            let reply = ask(&module, module::SET_AUDIO_PATCH, |p| {
                put(p, |p| put_patch(p, asked, 0));
            });
            let mut r = Reader::new(reply.data());
            match r.i32() {
                Some(0) => Patch::read(&mut r),
                other => {
                    assert_eq!(other, Some(EX_ILLEGAL_ARGUMENT));
                    None
                }
            }
        };
        let made = connect(&patch(0, &[mix], &[speaker])).unwrap();
        assert_eq!(made, patch(3, &[mix], &[speaker]));
        assert_eq!(connect(&made), Some(made.clone()));
        let refused = [
            patch(0, &[speaker], &[mix]),
            patch(0, &[], &[speaker]),
            patch(0, &[mix], &[]),
            patch(0, &[mix, 9], &[speaker]),
            patch(9, &[mix], &[speaker]),
        ];
        for refused in &refused {
            assert_eq!(connect(refused), None);
        }
        // Both are listed until they are reset.
        let count = |code| {
            let reply = reply(&module, code).unwrap();
            i32::from_le_bytes(reply[4..8].try_into().unwrap())
        };
        assert_eq!(count(module::GET_AUDIO_PATCHES), 1);
        assert_eq!(count(module::GET_AUDIO_PORT_CONFIGS), 2);
        let reset = |code, id| {
            ask(&module, code, |p| {
                p.i32(id);
            })
        };
        reset(module::RESET_AUDIO_PATCH, 9);
        assert_eq!(count(module::GET_AUDIO_PATCHES), 1);
        reset(module::RESET_AUDIO_PATCH, made.id);
        assert_eq!(count(module::GET_AUDIO_PATCHES), 0);
        reset(module::RESET_AUDIO_PORT_CONFIG, mix);
        assert_eq!(count(module::GET_AUDIO_PORT_CONFIGS), 1);
    }

    #[test]
    fn there_are_two_outputs_an_input_and_their_routes() {
        let module = Module::default();
        let port = |port| written(|p| put(p, |p| put_port(p, port)));
        let ports = [words(&[0, 5]), port(1), port(2), port(3), port(4), port(5)].concat();
        assert_eq!(reply(&module, module::GET_AUDIO_PORTS), Ok(ports));
        let get = |number| {
            ask(&module, module::GET_AUDIO_PORT, |p| {
                p.i32(number);
            })
        };
        assert_eq!(
            get(SPEAKER_PORT).into_data(),
            [words(&[0]), port(SPEAKER_PORT)].concat()
        );
        assert_eq!(exception(&get(6)), EX_ILLEGAL_ARGUMENT);
        // From two ports, to the speaker, shared; and from the microphone.
        let out = words(&[1, 24, 2, MIX_PORT, DEEP_PORT, SPEAKER_PORT, 0]);
        let mic = words(&[1, 20, 1, MIC_PORT, INPUT_PORT, 0]);
        let both = [words(&[0, 2]), out.clone(), mic.clone()].concat();
        assert_eq!(reply(&module, module::GET_AUDIO_ROUTES), Ok(both));
        for (port, route) in [
            (MIX_PORT, &out),
            (SPEAKER_PORT, &out),
            (INPUT_PORT, &mic),
            (MIC_PORT, &mic),
        ] {
            let code = module::GET_AUDIO_ROUTES_FOR_AUDIO_PORT;
            let its = ask(&module, code, |p| {
                p.i32(port);
            });
            assert_eq!(its.into_data(), [&words(&[0, 1]), &route[..]].concat());
        }
    }

    #[test]
    fn the_input_records_what_the_microphone_hears() {
        let module = Module::default();
        let kernel = Kernel::new();
        module.attach(&kernel);
        let (input, mic) = (configure(&module, INPUT_PORT), configure(&module, MIC_PORT));
        let mix = configure(&module, MIX_PORT);
        let patch = |sources: &[i32], sinks: &[i32]| Patch {
            id: 0,
            sources: sources.to_vec(),
            sinks: sinks.to_vec(),
        };
        let mut setup = module.setup();
        let made = setup.connect(patch(&[mic], &[input])).unwrap();
        assert_eq!(setup.frames(&made), microphone::FRAMES);
        for (source, sink) in [(input, mic), (mix, input), (mic, mix), (mix, mic)] {
            assert_eq!(setup.connect(patch(&[source], &[sink])), None);
        }
        drop(setup);
        let open = |config| {
            ask(&module, module::OPEN_INPUT_STREAM, |p| {
                put(p, |p| {
                    p.i32(config);
                    put(p, |p| {
                        p.i32(0);
                    });
                    p.i64(microphone::FRAMES.into());
                });
            })
        };
        for other in [mix, mic] {
            assert_eq!(exception(&open(other)), EX_ILLEGAL_ARGUMENT);
        }
        let opened = open(input);
        assert_eq!((exception(&opened), opened.files().len()), (0, 3));
        let stream = module.setup().streams[&INPUT_PORT].clone();
        let End::Microphone { muted } = &stream.end else {
            panic!("the microphone");
        };
        ask(&module, module::SET_MIC_MUTE, |p| {
            p.bool(true);
        });
        assert!(muted.load(Ordering::Relaxed));
        let common = Arc::new(StreamCommon {
            stream: Arc::clone(&stream),
            kernel: Arc::downgrade(&kernel),
        });
        let input = StreamIn { common };
        assert_eq!(exception(&input.call(1, &[], SENDER).unwrap()), 0);
        assert_eq!(reply(&input, 2), Ok(words(&[0, 0])));
        assert_eq!(exception(&input.call(3, &[], SENDER).unwrap()), -7);
        assert_eq!(reply(&input, 7), Ok(words(&[0])));
        assert_eq!(reply(&input, 10), Err(UNKNOWN_TRANSACTION));
        stream.close(&kernel);
    }

    #[test]
    fn a_stream_is_opened_on_the_output_alone_and_closed() {
        let module = Module::default();
        let (mix, speaker) = (
            configure(&module, MIX_PORT),
            configure(&module, SPEAKER_PORT),
        );
        let frames = i64::from(FAST_FRAMES);
        assert_eq!(exception(&open(&module, mix, frames)), EX_ILLEGAL_STATE);
        let kernel = Kernel::new();
        module.attach(&kernel);
        for (config, frames) in [
            (speaker, frames),
            (mix, frames - 1),
            (mix, i64::from(MAX_FRAMES) + 1),
            (mix, -1),
        ] {
            assert_eq!(
                exception(&open(&module, config, frames)),
                EX_ILLEGAL_ARGUMENT
            );
        }
        let opened = open(&module, mix, frames);
        assert_eq!(exception(&opened), 0);
        // The commands', the replies' and the samples'.
        assert_eq!(opened.files().len(), 3);
        let stream = module.setup().streams[&MIX_PORT].clone();
        assert_eq!(stream.frames, FAST_FRAMES);
        drop(opened);
        // Another takes its place, and its thread ends.
        open(&module, mix, frames * 2);
        while Arc::strong_count(&stream) > 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let stream = module.setup().streams[&MIX_PORT].clone();
        let common = Arc::new(StreamCommon {
            stream: Arc::clone(&stream),
            kernel: Arc::downgrade(&kernel),
        });
        let out = StreamOut {
            common: Arc::clone(&common),
        };
        assert_eq!(reply(&*common, 2), Ok(words(&[0])));
        assert_eq!(reply(&*common, 4), Ok(words(&[0, 0])));
        assert_eq!(exception(&common.call(6, &[], SENDER).unwrap()), -7);
        assert_eq!(reply(&*common, 8), Err(UNKNOWN_TRANSACTION));
        assert_eq!(exception(&out.call(1, &[], SENDER).unwrap()), 0);
        assert_eq!(reply(&out, 2), Ok(words(&[0])));
        assert_eq!(exception(&out.call(5, &[], SENDER).unwrap()), -7);
        assert_eq!(reply(&out, 15), Err(UNKNOWN_TRANSACTION));
        drop(out);
        assert_eq!(reply(&*common, 1), Ok(words(&[0])));
        drop(common);
        // The module's and this one's.
        while Arc::strong_count(&stream) > 2 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn the_rest_of_the_module_is_settings_and_what_it_lacks() {
        let module = Module::default();
        for code in [
            module::SET_MODULE_DEBUG,
            module::UPDATE_AUDIO_MODE,
            module::UPDATE_SCREEN_ROTATION,
            module::UPDATE_SCREEN_STATE,
            module::SET_VENDOR_PARAMETERS,
        ] {
            assert_eq!(reply(&module, code), Ok(words(&[0])), "{code}");
        }
        for code in [
            module::GET_MIC_MUTE,
            module::GET_MICROPHONES,
            module::GET_VENDOR_PARAMETERS,
            module::GET_MMAP_POLICY_INFOS,
            module::SUPPORTS_VARIABLE_LATENCY,
        ] {
            assert_eq!(reply(&module, code), Ok(words(&[0, 0])), "{code}");
        }
        ask(&module, module::SET_MIC_MUTE, |p| {
            p.bool(true);
        });
        assert_eq!(reply(&module, module::GET_MIC_MUTE), Ok(words(&[0, 1])));
        assert_eq!(
            reply(&module, module::GET_AAUDIO_MIXER_BURST_COUNT),
            Ok(words(&[0, 2]))
        );
        assert_eq!(
            reply(&module, module::GET_AAUDIO_HARDWARE_BURST_MIN_USEC),
            Ok(words(&[0, 1000]))
        );
        let none = written(|p| {
            p.i32(0).null_binder();
        });
        for code in [2, 3, 4, 5, module::GET_SOUND_DOSE] {
            assert_eq!(reply(&module, code), Ok(none.clone()), "{code}");
        }
        let one = 1.0f32.to_bits().cast_signed();
        assert_eq!(
            reply(&module, module::GET_SUPPORTED_PLAYBACK_RATE_FACTORS),
            Ok(words(&[0, 1, 20, one, one, one, one]))
        );
        // connectExternalDevice, getMasterVolume, and
        // prepareToDisconnectExternalDevice.
        for code in [6, 23, 41] {
            let refused = module.call(code, &arguments(|_| {}), SENDER).unwrap();
            assert_eq!(exception(&refused), -7, "{code}");
        }
        for code in [0, 42] {
            assert_eq!(reply(&module, code), Err(UNKNOWN_TRANSACTION));
        }
        // Arguments that end too soon.
        for code in [
            module::SET_AUDIO_PATCH,
            module::OPEN_OUTPUT_STREAM,
            module::OPEN_INPUT_STREAM,
        ] {
            assert_eq!(reply(&module, code), Err(BAD_VALUE));
        }
    }

    #[test]
    fn every_volume_the_policy_knows_has_a_curve() {
        let surround = reply(&Config, 1);
        assert_eq!(surround, Ok(words(&[0, 1, 8, 0])));
        let engine = reply(&Config, 2).unwrap();
        // No exception, present, its size, no default strategy and none of
        // its own, then the groups.
        let size = i32::try_from(engine.len()).unwrap() - 8;
        assert!(engine.starts_with(&words(&[0, 1, size, -1, 0, 15])));
        let group = written(|p| put_volume(p, PATCH, FULL));
        let mut r = Reader::new(&group);
        assert_eq!(r.string(), Some(Some(PATCH.to_owned())));
        assert_eq!([r.i32(), r.i32(), r.i32()], [Some(0), Some(100), Some(5)]);
        let music = written(|p| put_volume(p, "AUDIO_STREAM_MUSIC", MEDIA));
        let mut r = Reader::new(&music);
        r.string();
        assert_eq!([r.i32(), r.i32()], [Some(-1), Some(-1)]);
        // Louder as the volume goes up.
        for (name, curve) in VOLUMES {
            assert!(curve.is_sorted_by(|a, b| a.0 < b.0 && a.1 <= b.1), "{name}");
        }
        assert_eq!(reply(&Config, 3), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn there_are_no_effects() {
        for code in [1, 2] {
            assert_eq!(reply(&EffectFactory, code), Ok(words(&[0, 0])));
        }
        for code in [3, 4] {
            let refused = EffectFactory.call(code, &[], SENDER).unwrap();
            assert_eq!(exception(&refused), EX_ILLEGAL_ARGUMENT);
        }
        assert_eq!(reply(&EffectFactory, 5), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn each_is_served_by_the_name_it_is_declared_under() {
        let services = services(&Arc::new(Module::default()));
        for (hal, (name, service)) in DECLARED.iter().zip(&services) {
            assert_eq!(*name, format!("{}.{}", hal.package, hal.instance));
            let interface = name.split('/').next().unwrap();
            assert_eq!(service.descriptor(), interface);
            assert_eq!(service.version().unwrap().number, hal.version);
        }
        assert_eq!(services.len(), DECLARED.len());
    }
}
