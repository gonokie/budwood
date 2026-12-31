//! Android's video decoders, `android.hardware.media.c2`, with the Mac's own
//! behind them: H.264 and HEVC are decoded by the Mac's video decoder rather
//! than by Android's, on the CPU.
//!
//! An app's frames come from its own process, and the pictures go into the
//! graphics buffers of its surface. What the Mac cannot decode Android still
//! does itself.

mod order;
mod params;
mod pool;
mod stream;
mod toolbox;
mod wire;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use lx::binder::host::{BAD_VALUE, Callbacks, HostService, Objects, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::Description;
use lx::gralloc::{Buffer, Descriptor, format};
use lx::shared::HostMapping;
use lx::syscall::gralloc::{HANDLE_INTS, pixels_to_write};
use lx::wait::{Waiter, events};

use self::order::{Frame, Order, Shown};
use self::params::{Configurable, Has, Settings};
use self::pool::Pools;
use self::stream::{Codec, Kind, Sets};
use self::toolbox::{Decoder, Format, Picture, Refused};
use self::wire::{Block, Done, END_OF_STREAM, Graphic, Input, Work, inside, numbers, put_param};

/// The HAL's package, as a manifest declares it.
pub const PACKAGE: &str = "android.hardware.media.c2";
/// Its interface and instance.
pub const INSTANCE: &str = "IComponentStore/default";
/// Its name in servicemanager.
pub const NAME: &str = "android.hardware.media.c2.IComponentStore/default";
/// Its interface version, and its hash.
pub const VERSION: Version = Version {
    number: 1,
    hash: "d4c3897135ef9475dee2021ac39a41ae79c7690e",
};

/// Where a vendor says what its codecs can do.
pub const CODECS_PATH: &[u8] = b"/vendor/etc/media_codecs.xml";
/// What budwood's can.
pub const CODECS: &str = r#"<MediaCodecs>
    <Decoders>
        <MediaCodec name="c2.budwood.avc.decoder" type="video/avc">
            <Limit name="size" min="64x64" max="4096x2304" />
            <Limit name="alignment" value="2x2" />
            <Limit name="block-size" value="16x16" />
            <Limit name="block-count" range="1-36864" />
            <Limit name="blocks-per-second" range="1-2211840" />
            <Limit name="bitrate" range="1-240000000" />
            <Limit name="concurrent-instances" max="16" />
            <Feature name="adaptive-playback" />
        </MediaCodec>
        <MediaCodec name="c2.budwood.hevc.decoder" type="video/hevc">
            <Limit name="size" min="64x64" max="8192x4320" />
            <Limit name="alignment" value="2x2" />
            <Limit name="block-size" value="16x16" />
            <Limit name="block-count" range="1-138240" />
            <Limit name="blocks-per-second" range="1-4147200" />
            <Limit name="bitrate" range="1-240000000" />
            <Limit name="concurrent-instances" max="16" />
            <Feature name="adaptive-playback" />
        </MediaCodec>
    </Decoders>
</MediaCodecs>
"#;

const DECODERS: [(&str, Codec); 2] = [
    ("c2.budwood.avc.decoder", Codec::Avc),
    ("c2.budwood.hevc.decoder", Codec::Hevc),
];
/// What their names are preferred by: Android's own have 512.
const RANK: i32 = 256;

/// `IComponentStore`'s calls.
const COPY_BUFFER: u32 = 1;
const CREATE_COMPONENT: u32 = 2;
const CREATE_INTERFACE: u32 = 3;
const GET_CONFIGURABLE: u32 = 4;
const GET_POOL_CLIENT_MANAGER: u32 = 5;
const GET_STRUCT_DESCRIPTORS: u32 = 6;
const LIST_COMPONENTS: u32 = 7;
const CREATE_INPUT_SURFACE: u32 = 8;

/// `IComponentListener`'s, all one-way.
const LISTENER: &str = "android.hardware.media.c2.IComponentListener";
const ON_ERROR: u32 = 1;
const ON_INPUT_BUFFERS_RELEASED: u32 = 3;
const ON_WORK_DONE: u32 = 5;

/// `IGraphicBufferAllocator`'s.
const ALLOCATOR: &str = "android.hardware.media.c2.IGraphicBufferAllocator";
const ALLOCATE: u32 = 1;
const DEALLOCATE: u32 = 2;

/// `C2_NOT_FOUND`, `C2_CORRUPTED`.
const NOT_FOUND: i32 = 2;
const CORRUPTED: i32 = 14;

/// What the CPU reads and writes often.
const CPU: u64 = 0x33;
/// How long an app may take to answer.
const ANSWERS: Duration = Duration::from_secs(2);
/// How many buffers stay mapped: more than a surface has.
const MAPPED: usize = 32;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `IComponentStore`.
#[derive(Debug)]
struct Store {
    pools: Arc<Pools>,
    callbacks: OnceLock<Callbacks>,
}

fn codec(name: Option<Option<String>>) -> Result<(&'static str, Codec), i32> {
    let name = name.flatten().ok_or(BAD_VALUE)?;
    let found = DECODERS.into_iter().find(|(known, _)| *known == name);
    found.ok_or(NOT_FOUND)
}

impl Store {
    fn create(&self, r: &mut Reader<'_>, objects: &Objects) -> Result<Parcel, i32> {
        let Ok((name, codec)) = codec(r.string()) else {
            return Parcel::service_specific(NOT_FOUND, "there is no such decoder");
        };
        let listener = objects.binder(r.at()).ok_or(BAD_VALUE)?;
        let callbacks = self.callbacks.get().cloned().unwrap_or_default();
        let component = Component::new(name, codec, (callbacks, listener), Arc::clone(&self.pools));
        let mut reply = Parcel::ok(|p| _ = p.service(Arc::new(component)))?;
        reply.keep(listener);
        Ok(reply)
    }
}

impl HostService for Store {
    fn descriptor(&self) -> &str {
        "android.hardware.media.c2.IComponentStore"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn served(&self, callbacks: Callbacks) {
        // It is served by one name.
        let _ = self.callbacks.set(callbacks);
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: lx::binder::Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        _sender: lx::binder::Sender,
    ) -> Result<Parcel, i32> {
        let mut r = Reader::new(data);
        r.interface_token();
        match code {
            CREATE_COMPONENT => self.create(&mut r, objects),
            CREATE_INTERFACE => {
                let Ok((name, codec)) = codec(r.string()) else {
                    return Parcel::service_specific(NOT_FOUND, "there is no such decoder");
                };
                let interface = Interface::new(name, codec);
                Parcel::ok(|p| _ = p.service(Arc::new(interface)))
            }
            GET_CONFIGURABLE => Parcel::ok(|p| {
                p.service(Arc::new(Configurable::new("budwood", Has::Heap)));
            }),
            GET_POOL_CLIENT_MANAGER => {
                let pools: Arc<dyn HostService> = Arc::clone(&self.pools) as _;
                Parcel::ok(|p| _ = p.service(pools))
            }
            GET_STRUCT_DESCRIPTORS => {
                let count = r.i32().ok_or(BAD_VALUE)?.max(0);
                let asked: Option<Vec<u32>> =
                    (0..count).map(|_| Some(r.i32()?.cast_unsigned())).collect();
                let asked = asked.ok_or(BAD_VALUE)?;
                Parcel::ok(|p| params::put_structs(p, &asked))
            }
            LIST_COMPONENTS => Parcel::ok(|p| {
                p.i32(i32::try_from(DECODERS.len()).expect("a few"));
                for (name, codec) in DECODERS {
                    p.i32(1).parcelable(|p| {
                        // Of video, and a decoder.
                        p.string(Some(name)).i32(1).i32(1).i32(RANK);
                        // By no other names.
                        p.string(Some(codec.media_type())).i32(0);
                    });
                }
            }),
            COPY_BUFFER | CREATE_INPUT_SURFACE => {
                Parcel::unsupported("budwood only decodes videos")
            }
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// `IComponentInterface`: a decoder's settings.
#[derive(Debug)]
struct Interface {
    configurable: Arc<Configurable>,
    settings: Arc<Mutex<Settings>>,
}

impl Interface {
    fn new(name: &str, codec: Codec) -> Self {
        let settings = Arc::new(Mutex::new(Settings::new(codec)));
        let configurable = Configurable::new(name, Has::Decoder(Arc::clone(&settings)));
        Self {
            configurable: Arc::new(configurable),
            settings,
        }
    }
}

impl HostService for Interface {
    fn descriptor(&self) -> &str {
        "android.hardware.media.c2.IComponentInterface"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, _data: &[u8], _sender: lx::binder::Sender) -> Result<Parcel, i32> {
        /// `getConfigurable`.
        const GET_CONFIGURABLE: u32 = 1;
        let configurable: Arc<dyn HostService> = Arc::clone(&self.configurable) as _;
        match code {
            GET_CONFIGURABLE => Parcel::ok(|p| _ = p.service(configurable)),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// Where the buffers pictures go to come from.
#[derive(Debug, Clone)]
enum Buffers {
    /// budwood makes them.
    Own,
    /// The app gives them, of its surface: its allocator's handle, and a file
    /// that can be read when there is one.
    App(u32, Arc<Description>),
}

/// What a decoder's thread is to do.
enum Job {
    /// Decode a frame, which came in the given time between two flushes.
    Work(Work, u64),
    Decoded(u64, Option<Picture>),
    /// Show all that was decoded.
    Drain,
    /// Forget all but the parameter sets, or those too.
    Flush {
        sets: bool,
    },
    /// Let go of where buffers came from.
    Forget(Buffers),
    End,
}

/// What a decoder and its thread share.
#[derive(Debug)]
struct Shared {
    settings: Arc<Mutex<Settings>>,
    /// The sources of buffers, by number.
    sources: Mutex<BTreeMap<i64, Buffers>>,
    /// Which time between two flushes it is.
    era: AtomicU64,
    ended: AtomicBool,
    /// What its thread waits on for a buffer.
    waiter: Mutex<Option<Arc<Waiter>>>,
}

impl Shared {
    /// Has its thread look again whether what it waits for is still wanted.
    fn wake(&self) {
        let waiter = lock(&self.waiter).take();
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

/// `IComponent`: a decoder.
#[derive(Debug)]
struct Component {
    interface: Arc<Interface>,
    shared: Arc<Shared>,
    jobs: Sender<Job>,
}

/// `IComponent`'s calls.
const CONFIGURE_VIDEO_TUNNEL: u32 = 1;
const CREATE_BLOCK_POOL: u32 = 2;
const DESTROY_BLOCK_POOL: u32 = 3;
const DRAIN: u32 = 4;
const FLUSH: u32 = 5;
const GET_INTERFACE: u32 = 6;
const QUEUE: u32 = 7;
const RELEASE: u32 = 8;
const RESET: u32 = 9;
const START: u32 = 10;
const STOP: u32 = 11;

impl Component {
    fn new(
        name: &str,
        codec: Codec,
        (callbacks, listener): (Callbacks, u32),
        pools: Arc<Pools>,
    ) -> Self {
        let interface = Arc::new(Interface::new(name, codec));
        let shared = Arc::new(Shared {
            settings: Arc::clone(&interface.settings),
            sources: Mutex::default(),
            era: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            waiter: Mutex::default(),
        });
        let (jobs, to_do) = channel();
        let worker = Worker {
            codec,
            callbacks,
            listener,
            pools,
            shared: Arc::clone(&shared),
            jobs: jobs.clone(),
            sets: Sets::default(),
            depth: 0,
            decoder: None,
            order: Order::default(),
            next: 1,
            era: 0,
            mapped: VecDeque::new(),
            source: 0,
        };
        // Without its thread it takes frames and gives none, as one that hangs.
        let _ = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || worker.run(&to_do));
        Self {
            interface,
            shared,
            jobs,
        }
    }

    /// Has the thread do `job`, unless it ended.
    fn has(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    /// What the frames that came until now are for is over.
    fn flush(&self, sets: bool) {
        self.shared.era.fetch_add(1, Ordering::AcqRel);
        self.shared.wake();
        self.has(Job::Flush { sets });
    }

    fn end(&self) {
        if !self.shared.ended.swap(true, Ordering::AcqRel) {
            self.shared.wake();
            self.has(Job::End);
        }
    }

    fn create_pool(&self, r: &mut Reader<'_>, objects: &Objects) -> Option<Parcel> {
        /// Numbers below are Codec2's own.
        static NEXT: AtomicI64 = AtomicI64::new(16);
        /// A file's object.
        const OBJECT: usize = 24;
        let app = inside(r, |r| {
            // Which of Android's allocators it is: what matters is whether the
            // app gives one.
            r.i32()?;
            inside(r, |r| {
                if r.i32()? == 0 {
                    return None;
                }
                r.i32()?;
                let ready = Arc::clone(objects.file(r.at())?);
                r.skip(OBJECT)?;
                Some((objects.binder(r.at())?, ready))
            })
        })??;
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut reply = Parcel::new();
        reply.no_exception().i32(1).parcelable(|p| {
            let configurable = Configurable::new("budwood pool", Has::Nothing);
            p.i64(id).service(Arc::new(configurable));
        });
        let buffers = match app {
            Some((handle, ready)) => {
                reply.keep(handle);
                Buffers::App(handle, ready)
            }
            None => Buffers::Own,
        };
        lock(&self.shared.sources).insert(id, buffers);
        Some(reply)
    }
}

impl Drop for Component {
    fn drop(&mut self) {
        self.end();
    }
}

impl HostService for Component {
    fn descriptor(&self) -> &str {
        "android.hardware.media.c2.IComponent"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: lx::binder::Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        _sender: lx::binder::Sender,
    ) -> Result<Parcel, i32> {
        let mut r = Reader::new(data);
        r.interface_token();
        match code {
            CREATE_BLOCK_POOL => return self.create_pool(&mut r, objects).ok_or(BAD_VALUE),
            GET_INTERFACE => {
                let interface: Arc<dyn HostService> = Arc::clone(&self.interface) as _;
                return Parcel::ok(|p| _ = p.service(interface));
            }
            CONFIGURE_VIDEO_TUNNEL => {
                return Parcel::unsupported("budwood shows no video itself");
            }
            DESTROY_BLOCK_POOL => {
                let id = r.i64().ok_or(BAD_VALUE)?;
                let source = lock(&self.shared.sources).remove(&id);
                if let Some(buffers) = source {
                    self.has(Job::Forget(buffers));
                }
            }
            QUEUE => {
                let era = self.shared.era.load(Ordering::Acquire);
                for work in wire::works(&mut r, objects).ok_or(BAD_VALUE)? {
                    self.has(Job::Work(work, era));
                }
            }
            DRAIN => self.has(Job::Drain),
            FLUSH => {
                self.flush(false);
                // Its thread tells of the frames it had.
                return Parcel::ok(|p| {
                    p.i32(1).parcelable(|p| _ = p.i32(0).i32(0));
                });
            }
            START => {}
            STOP | RESET => self.flush(true),
            RELEASE => self.end(),
            _ => return Err(UNKNOWN_TRANSACTION),
        }
        Parcel::ok(|_| {})
    }
}

/// A buffer of the app's that is mapped here.
struct Mapped {
    id: i64,
    buffer: Buffer,
    pixels: HostMapping,
}

/// A decoder's thread.
struct Worker {
    codec: Codec,
    callbacks: Callbacks,
    listener: u32,
    pools: Arc<Pools>,
    shared: Arc<Shared>,
    jobs: Sender<Job>,
    sets: Sets,
    depth: usize,
    decoder: Option<Decoder>,
    order: Order<Picture>,
    /// The number of the next frame.
    next: u64,
    era: u64,
    mapped: VecDeque<Mapped>,
    /// Where the last buffer came from.
    source: i64,
}

impl Worker {
    fn run(mut self, jobs: &Receiver<Job>) {
        self.pools.tidy(&self.callbacks);
        for job in jobs {
            match job {
                Job::Work(work, era) => self.take(&work, era),
                Job::Decoded(tag, picture) => self.order.decoded(tag, picture),
                Job::Drain => self.drain(),
                Job::Flush { sets } => {
                    self.order.clear();
                    self.era += 1;
                    if sets {
                        self.sets = Sets::default();
                        self.decoder = None;
                    }
                }
                Job::Forget(Buffers::App(handle, _)) => {
                    self.callbacks.send(Vec::new(), &[handle]);
                }
                Job::Forget(Buffers::Own) => {}
                Job::End => break,
            }
            self.show();
        }
        self.decoder = None;
        let mut done = vec![self.listener];
        let sources = std::mem::take(&mut *lock(&self.shared.sources));
        done.extend(sources.into_values().filter_map(|buffers| match buffers {
            Buffers::App(handle, _) => Some(handle),
            Buffers::Own => None,
        }));
        self.callbacks.send(Vec::new(), &done);
    }

    /// Whether what it does now is still wanted.
    fn is_wanted(&self) -> bool {
        let ended = self.shared.ended.load(Ordering::Acquire);
        !ended && self.shared.era.load(Ordering::Acquire) == self.era
    }

    fn tell(&self, code: u32, write: impl FnOnce(&mut Parcel)) {
        let mut p = Parcel::new();
        p.interface_token(LISTENER);
        write(&mut p);
        self.callbacks.send(vec![(self.listener, code, p)], &[]);
    }

    /// Copies what is to be decoded, and tells the app that its buffer is free.
    fn read(&self, work: &Work) -> Option<Vec<u8>> {
        let Input {
            block,
            offset,
            size,
        } = work.input.as_ref()?;
        let bytes = match block {
            Block::Pooled(status) => self.pools.take(&self.callbacks, *status, (*offset, *size)),
            Block::File(file) => {
                let file = file.host();
                file.and_then(|file| pool::read(file, *offset, *size))
            }
        };
        self.tell(ON_INPUT_BUFFERS_RELEASED, |p| {
            p.i32(1).i32(1).parcelable(|p| {
                p.i64(work.ordinal.frame).i32(0);
            });
        });
        bytes
    }

    fn take(&mut self, work: &Work, era: u64) {
        let bytes = self.read(work).unwrap_or_default();
        let (mut sample, mut fresh) = (Vec::with_capacity(bytes.len() + 16), false);
        for unit in stream::units(&bytes) {
            match self.codec.kind(unit) {
                Kind::Set(kind) => self.sets.add(self.codec, kind, unit),
                kind => {
                    fresh |= kind == Kind::Fresh;
                    let len = u32::try_from(unit.len()).expect("no frame is so large");
                    sample.extend(len.to_be_bytes());
                    sample.extend(unit);
                }
            }
        }
        // Of frames that are not wanted, the sets still are.
        if era != self.era || !self.is_wanted() {
            return;
        }
        let updates = self.renew();
        let tag = self.next;
        self.next += 1;
        self.order.add(Frame {
            tag,
            flags: work.flags,
            ordinal: work.ordinal,
            fresh,
            depth: self.depth,
            updates,
        });
        let has_picture = work.flags & wire::CODEC_CONFIG == 0 && !sample.is_empty();
        if !has_picture || !self.decode(tag, &sample, fresh) {
            self.order.decoded(tag, None);
        }
        // What comes after the end starts anew.
        if work.flags & END_OF_STREAM != 0
            && let Some(decoder) = &self.decoder
        {
            decoder.finish();
        }
    }

    /// Decodes frame `tag`, and gives whether its picture comes.
    fn decode(&mut self, tag: u64, sample: &[u8], fresh: bool) -> bool {
        let Some(decoder) = &self.decoder else {
            return false;
        };
        match decoder.decode(tag, sample, fresh) {
            Ok(()) => true,
            Err(Refused::Frame) => false,
            // Such as after the Mac slept. The frames up to the next that
            // needs no other may be broken.
            Err(Refused::Session) => {
                let format = self.decoder.take().map(Decoder::into_format);
                let takes = toolbox::takes(self.jobs.clone(), Job::Decoded);
                self.decoder = format.and_then(|format| Decoder::new(format, takes));
                let again = self.decoder.as_ref();
                again.is_some_and(|decoder| decoder.decode(tag, sample, fresh).is_ok())
            }
        }
    }

    /// Has the decoder go on with the parameter sets there are now, if they
    /// changed, and gives what else did.
    fn renew(&mut self) -> Vec<u8> {
        let mut updates = Vec::new();
        let Some(sets) = self.sets.news(self.codec) else {
            return updates;
        };
        let format = Format::new(self.codec, &sets);
        let depth = self.sets.reorders(self.codec);
        let Some(format) = format else {
            self.fail();
            return updates;
        };
        let (width, height) = format.size();
        let colors = format.colors();
        let format = match self.decoder.as_mut() {
            Some(decoder) => decoder.goes_on(format).err(),
            None => Some(format),
        };
        if let Some(format) = format {
            // The last pictures of the old one come first.
            self.decoder = None;
            self.decoder = Decoder::new(format, toolbox::takes(self.jobs.clone(), Job::Decoded));
            if self.decoder.is_none() {
                self.fail();
                return updates;
            }
        }
        self.depth = depth;
        let delay = u32::try_from(depth).expect("a few");
        let now = [
            (params::OUTPUT_DELAY, numbers(&[delay])),
            (params::SIZE, numbers(&[width, height])),
        ];
        let mut settings = lock(&self.shared.settings);
        settings.put(params::CODED_COLORS, numbers(&colors));
        for (index, says) in now {
            if settings.get(index) != Some(&says[..]) {
                put_param(&mut updates, index, &says);
                settings.put(index, says);
            }
        }
        updates
    }

    /// Tells the app that this cannot be decoded.
    fn fail(&self) {
        self.tell(ON_ERROR, |p| {
            wire::put_status(p, CORRUPTED);
            p.i32(0);
        });
    }

    /// Gives the app what is done.
    fn show(&mut self) {
        while let Some(shown) = self.order.next() {
            self.give(shown);
        }
    }

    /// Gives it all there is.
    fn drain(&mut self) {
        if let Some(decoder) = &self.decoder {
            decoder.finish();
        }
        // What was decoded meanwhile is among the jobs, and shown as it is
        // taken: only the last wait for more.
        if self.order.is_waiting() {
            let _ = self.jobs.send(Job::Drain);
            return;
        }
        self.show();
        while let Some(shown) = self.order.first() {
            self.give(shown);
        }
    }

    fn give(&mut self, shown: Shown<Picture>) {
        let Shown {
            frame,
            picture,
            last,
        } = shown;
        let picture = picture.and_then(|picture| {
            let colors = lock(&self.shared.settings).get(params::COLORS)?.to_vec();
            let mut about = Vec::new();
            put_param(&mut about, params::COLORS, &colors);
            Some((self.graphic(&picture)?, about, picture.size()))
        });
        if !self.is_wanted() {
            return;
        }
        let end = if last { END_OF_STREAM } else { 0 };
        let done = Done {
            flags: frame.flags & !END_OF_STREAM | end,
            ordinal: frame.ordinal,
            picture,
            updates: frame.updates,
        };
        self.tell(ON_WORK_DONE, |p| wire::put_done(p, &[done]));
    }

    /// A graphics buffer with `picture`.
    fn graphic(&mut self, picture: &Picture) -> Option<Graphic> {
        let (width, height) = picture.size();
        let size = (i32::try_from(width).ok()?, i32::try_from(height).ok()?);
        let pool = lock(&self.shared.settings).get(params::POOLS)?.to_vec();
        let pool = i64::from_le_bytes(*pool.first_chunk()?);
        if pool != self.source {
            self.mapped.clear();
            self.source = pool;
        }
        let source = lock(&self.shared.sources).get(&pool).cloned();
        match source.unwrap_or(Buffers::Own) {
            Buffers::Own => {
                let graphic = own(size)?;
                let (buffer, pixels) = pixels_to_write(&graphic.file)?;
                picture.copy(&buffer, &pixels)?;
                Some(graphic)
            }
            Buffers::App(allocator, ready) => {
                let graphic = self.allocate(allocator, &ready, size)?;
                if self.copy(picture, &graphic).is_none() {
                    let mut call = Parcel::new();
                    call.interface_token(ALLOCATOR).i64(graphic.id());
                    let ignored = Box::new(|_: Option<(&[u8], &Objects)>| Parcel::new());
                    self.callbacks.ask(allocator, DEALLOCATE, call, ignored);
                    return None;
                }
                Some(graphic)
            }
        }
    }

    /// Copies `picture` to a buffer of the app's.
    fn copy(&mut self, picture: &Picture, graphic: &Graphic) -> Option<()> {
        let id = graphic.id();
        if let Some(at) = self.mapped.iter().position(|mapped| mapped.id == id) {
            let mapped = self.mapped.remove(at)?;
            self.mapped.push_front(mapped);
        } else {
            let (buffer, pixels) = pixels_to_write(&graphic.file)?;
            self.mapped.push_front(Mapped { id, buffer, pixels });
            self.mapped.truncate(MAPPED);
        }
        let mapped = self.mapped.front()?;
        picture.copy(&mapped.buffer, &mapped.pixels)
    }

    /// Has the app give a buffer of its surface, once it has one.
    fn allocate(
        &self,
        allocator: u32,
        ready: &Arc<Description>,
        (width, height): (i32, i32),
    ) -> Option<Graphic> {
        /// How long it waits before it asks all the same.
        const ASKS: Duration = Duration::from_secs(1);
        while self.is_wanted() {
            let waiter = Arc::new(Waiter::new());
            *lock(&self.shared.waiter) = Some(Arc::clone(&waiter));
            // What is over by now does not wake it.
            if !self.is_wanted() {
                break;
            }
            ready.wait(&waiter, events::IN);
            waiter.wait(Some(Instant::now() + ASKS));
            if !self.is_wanted() {
                break;
            }
            let mut call = Parcel::new();
            call.interface_token(ALLOCATOR).i32(1).parcelable(|p| {
                p.i32(width).i32(height).i32(format::YCBCR_420_888);
                p.i64(CPU.cast_signed());
            });
            let (gives, given) = channel();
            let on_reply = move |reply: Option<(&[u8], &Objects)>| {
                let graphic = reply.and_then(|(data, objects)| allocated(data, objects));
                // Who asked may have stopped waiting.
                let _ = gives.send(graphic);
                Parcel::new()
            };
            self.callbacks
                .ask(allocator, ALLOCATE, call, Box::new(on_reply));
            if let Ok(Some(graphic)) = given.recv_timeout(ANSWERS) {
                return Some(graphic);
            }
            // It had one for another, or is about to end.
            std::thread::sleep(Duration::from_millis(2));
        }
        None
    }
}

/// The buffer in the reply to `allocate`.
fn allocated(data: &[u8], objects: &Objects) -> Option<Graphic> {
    let mut r = Reader::new(data);
    if r.i32()? != 0 {
        return None;
    }
    inside(&mut r, |r| Graphic::read(r, objects))?
}

/// A graphics buffer of budwood's own.
fn own((width, height): (i32, i32)) -> Option<Graphic> {
    /// The upper half of its number, where Android's have a process's.
    const PROCESS: u64 = 0x4257 << 32;
    let asked = Descriptor {
        name: b"video".to_vec(),
        width,
        height,
        layers: 1,
        format: format::YCBCR_420_888,
        usage: CPU | 1 << 8,
        reserved: 0,
    };
    let (buffer, file) = crate::gralloc::buffer(asked).ok()?;
    let shape = [
        width,
        height,
        buffer.stride().cast_signed(),
        format::YCBCR_420_888,
    ];
    let words = Graphic::words(shape, CPU | 1 << 8, PROCESS | buffer.id, &HANDLE_INTS);
    Some(Graphic {
        words,
        file: Arc::new(Description::from(file)),
    })
}

/// The HAL, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    let store = Store {
        pools: Pools::new(),
        callbacks: OnceLock::new(),
    };
    (NAME.to_owned(), Arc::new(store))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{SENDER, bytes};

    /// A picture of 64 by 64 pixels of one colour, as x264 has it.
    const ONE: &str = "000000016764000aacd94426c044000003000400000300f03c4896580000000168ebe3cb22c0000001658884\
0027fffed469f32c6c0fa9662082ecfd25067fbbb762eacd29e2e55082ba574b1041";

    #[test]
    fn the_mac_decodes_into_androids_buffers() {
        let stream = bytes(ONE);
        let (mut sets, mut sample) = (Sets::default(), Vec::new());
        for unit in stream::units(&stream) {
            match Codec::Avc.kind(unit) {
                Kind::Set(kind) => sets.add(Codec::Avc, kind, unit),
                _ => {
                    let len = u32::try_from(unit.len()).unwrap();
                    sample.extend(len.to_be_bytes());
                    sample.extend(unit);
                }
            }
        }
        let format = Format::new(Codec::Avc, &sets.news(Codec::Avc).unwrap()).unwrap();
        assert!(sets.news(Codec::Avc).is_none(), "nothing new");
        assert_eq!(format.size(), (64, 64));
        assert_eq!(format.colors(), [2, 0, 0, 0], "it does not say");
        let (to, from) = channel();
        let takes = toolbox::takes(to, |tag, picture| (tag, picture));
        let decoder = Decoder::new(format, takes).expect("a decoder");
        assert_eq!(decoder.decode(7, &sample, true), Ok(()));
        decoder.finish();
        let (tag, picture) = from.recv().unwrap();
        let picture = picture.expect("a picture");
        assert_eq!((tag, picture.size()), (7, (64, 64)));

        let graphic = own((64, 64)).unwrap();
        let (buffer, pixels) = pixels_to_write(&graphic.file).unwrap();
        picture.copy(&buffer, &pixels).unwrap();
        let mut written = vec![0; pixels.len()];
        let file = graphic.file.host().unwrap();
        file.pread(&mut written, lx::gralloc::HEADER_SIZE).unwrap();
        let wanted = [0x60, 0xb1, 0x64];
        for (samples, (side, wanted)) in buffer.video().unwrap().into_iter().zip([
            (64, wanted[0]),
            (32, wanted[1]),
            (32, wanted[2]),
        ]) {
            for (y, x) in (0..side).flat_map(|y| (0..side).map(move |x| (y, x))) {
                let at = samples.offset + y * samples.stride + x * samples.step;
                assert_eq!(written[at], wanted, "at {x}, {y}");
            }
        }
        // It does not fit in a smaller one.
        for size in [(62, 64), (64, 62)] {
            let small = own(size).unwrap();
            let (buffer, pixels) = pixels_to_write(&small.file).unwrap();
            assert_eq!(picture.copy(&buffer, &pixels), None);
        }
        // The decoder goes on after what is no frame, with one that comes while
        // it still tries.
        let _ = decoder.decode(8, &[0, 0, 0, 2, 0x65, 0xff], true);
        assert_eq!(decoder.decode(9, &sample, true), Ok(()));
        decoder.finish();
        drop(decoder);
        let last = from.iter().last().unwrap();
        assert!(last.0 == 9 && last.1.is_some());
    }

    #[test]
    fn the_store_lists_what_the_file_does() {
        let (_, store) = service();
        let mut call = Parcel::new();
        call.interface_token(store.descriptor());
        let objects = Objects::default();
        let listed = store.call_with_objects(LIST_COMPONENTS, call.data(), &objects, SENDER);
        let listed = listed.unwrap();
        let mut r = Reader::new(listed.data());
        assert_eq!((r.i32(), r.i32()), (Some(0), Some(2)));
        for _ in 0..2 {
            let decoder = inside(&mut r, |r| {
                let name = r.string()??;
                r.skip(12)?;
                Some((name, r.string()??))
            });
            let (name, kind) = decoder.unwrap().unwrap();
            let line = format!("<MediaCodec name=\"{name}\" type=\"{kind}\">");
            assert!(CODECS.contains(&line), "{line}");
        }
        // There is no other.
        call.string(Some("c2.budwood.vp9.decoder"));
        for code in [CREATE_COMPONENT, CREATE_INTERFACE] {
            let refused = store.call_with_objects(code, call.data(), &objects, SENDER);
            let wanted = Parcel::service_specific(NOT_FOUND, "there is no such decoder");
            assert_eq!(refused.unwrap().data(), wanted.unwrap().data());
        }
    }
}
