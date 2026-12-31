//! The transactions programs send the compositor, and what it answers.
//!
//! A program changes its layers with a transaction: a new buffer to show,
//! a position, a parent. SurfaceFlinger applies it at the display's next
//! refresh, and then tells the program, through the listeners the
//! transaction names (`ITransactionCompletedListener`):
//!
//! - that a buffer another replaced is free again (`onReleaseBuffer`, and on
//!   the layer's release channel, if it has one). A window has three or so,
//!   and draws no more once all are taken;
//! - that the transaction was committed and is shown
//!   (`onTransactionCompleted`). WindowManager waits for that.
//!
//! budwood does the same ([`Transactions`]), and shows the display on a
//! [`Screen`] if there is one ([`crate::scene`]). A layer that asks for backpressure, as every window does, takes one buffer a refresh,
//! and the transactions after wait, so that a program which draws as fast as
//! it can draws as fast as the display.
//!
//! A transaction is one parcel with everything in it, so all of it is read,
//! to find the few parts that matter. Its layout is that of the image's
//! `libgui.so` (`TransactionState` and `layer_state_t`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, Callbacks, HostService, Objects, OnReply, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::{Description, SocketType};

use crate::apps;
use crate::awake;
use crate::capture::{self, Asked, May, Planned};
use crate::compositor::Layers;
use crate::displays::{Displays, FIRST_STACK, Named, Other, Placed};
use crate::expected;
use crate::mac;
use crate::mouse;
use crate::notices;
use crate::scene::{Frame, Picture, Place, Rect, Scene, Screen};
use crate::turn::Turn;
use crate::vsync::Vsync;
use crate::windows::{self, Focus, WindowInfo};

/// The older `ISurfaceComposer`'s one call.
const SET_TRANSACTION_STATE: u32 = 8;
/// The listener's interface, and its calls.
const LISTENER: &str = "android.gui.ITransactionComposerListener";
const ON_TRANSACTION_COMPLETED: u32 = 1;
const ON_RELEASE_BUFFER: u32 = 2;

/// `layer_state_t`'s changes: its flags, its buffer, and its window.
const FLAGS_CHANGED: i64 = 0x40;
const BUFFER_CHANGED: i64 = 0x20_0000;
const INPUT_INFO_CHANGED: i64 = 0x4000_0000;
/// `DisplayState::eLayerStackChanged`: which layers a display shows.
const STACK_CHANGED: i32 = 2;
/// `DisplayState::eDisplayProjectionChanged`: how a display is turned, and
/// where layers go on it.
const PROJECTION_CHANGED: i32 = 4;
/// The layer flag `eEnableBackpressure`.
const ENABLE_BACKPRESSURE: i32 = 0x100;

/// Who is told that the windows are as a transaction says.
const REPORTED_LISTENER: &str = "android.gui.IWindowInfosReportedListener";

/// The size of a binder in a parcel: its object, and its stability.
const BINDER_SIZE: usize = 28;
/// The size of a file in a parcel: its object.
const FILE_SIZE: usize = 24;

/// A callback a listener is to have: its ID, and its type.
type CallbackId = (i64, i32);

/// A listener, and the callbacks it is to have.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Listener {
    handle: u32,
    ids: Vec<CallbackId>,
}

/// A buffer a layer is to show.
#[derive(Debug, Clone)]
struct Buffer {
    id: i64,
    frame: i64,
    /// Which of the program's queues numbered the frame.
    producer: i32,
    /// Who to tell when it is free.
    listener: Option<u32>,
    /// What is in it, the first time it is sent, if it can be shown.
    picture: Option<Arc<Picture>>,
}

/// Whether they are the same frame.
impl PartialEq for Buffer {
    fn eq(&self, other: &Self) -> bool {
        (self.id, self.frame, self.producer, self.listener)
            == (other.id, other.frame, other.producer, other.listener)
    }
}

/// What a transaction changes of a layer.
#[derive(Debug, Default)]
struct Change {
    layer: i32,
    /// What changes, as `layer_state_t` has it.
    what: i64,
    place: Place,
    /// Whether it is a window now, and which.
    window: Option<Option<WindowInfo>>,
    listeners: Vec<Listener>,
    /// Its new buffer, or that it is to have none.
    buffer: Option<Option<Buffer>>,
    channel: Option<Arc<Description>>,
}

/// What a transaction changes of a display that is not the first.
#[derive(Debug)]
struct Aimed {
    display: Arc<Other>,
    /// The stack it shows, or `None` in it if that is none of its own.
    stack: Option<Option<i32>>,
    turn: Option<Turn>,
}

/// A transaction, as far as budwood uses it.
#[derive(Debug, Default)]
struct Transaction {
    /// The process that sent it.
    pid: u32,
    /// Transactions with the same token are applied in order.
    token: Option<u32>,
    changes: Vec<Change>,
    /// How far to turn the first display, if it changes.
    turn: Option<Turn>,
    /// What is to change of the others.
    others: Vec<Aimed>,
    /// The windows to give the keyboard.
    focus: Vec<Focus>,
    /// Whom to tell once the windows are as it says.
    reported: Vec<u32>,
    /// The buffers that will not be named by their IDs again.
    forgotten: Vec<i64>,
    /// The listeners of no layer.
    listeners: Vec<Listener>,
}

/// Reads a transaction from a call's parcel.
struct Reading<'a> {
    data: Reader<'a>,
    objects: &'a Objects,
    layers: &'a Layers,
    displays: &'a Displays,
    /// Whose it is.
    pid: u32,
}

impl Reading<'_> {
    fn i32(&mut self) -> Option<i32> {
        self.data.i32()
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.data.skip(len)
    }

    fn bool(&mut self) -> Option<bool> {
        self.i32().map(|value| value != 0)
    }

    fn count(&mut self) -> Option<usize> {
        usize::try_from(self.i32()?).ok()
    }

    /// Passes over a value that gives its size.
    fn skip_sized(&mut self) -> Option<()> {
        let size = self.count()?;
        self.skip(size)
    }

    /// Passes over an AIDL parcelable, if there is one.
    fn skip_parcelable(&mut self) -> Option<()> {
        if self.bool()? {
            self.data.skip_parcelable()?;
        }
        Some(())
    }

    /// The handle to a binder, if it is another process's.
    fn binder(&mut self) -> Option<Option<u32>> {
        let at = self.data.at();
        self.skip(BINDER_SIZE)?;
        Some(self.objects.binder(at))
    }

    /// Passes over `count` files.
    fn skip_files(&mut self, count: usize) -> Option<()> {
        self.skip(count.checked_mul(FILE_SIZE)?)
    }

    fn listener(&mut self) -> Option<Option<Listener>> {
        let handle = self.binder()?;
        let mut ids = Vec::new();
        for _ in 0..self.count()? {
            // Present.
            self.i32()?;
            ids.push((self.data.i64()?, self.i32()?));
        }
        Some(handle.map(|handle| Listener { handle, ids }))
    }

    fn listeners(&mut self) -> Option<Vec<Listener>> {
        let mut listeners = Vec::new();
        for _ in 0..self.count()? {
            listeners.extend(self.listener()?);
        }
        Some(listeners)
    }

    fn f32(&mut self) -> Option<f32> {
        self.i32().map(|bits| f32::from_bits(bits.cast_unsigned()))
    }

    /// The ID of the layer of a `SurfaceControl`, if there is one.
    fn surface(&mut self) -> Option<Option<i32>> {
        if !self.bool()? {
            return Some(None);
        }
        // Its client and handle; then its name, hint, size and format.
        self.skip(2 * BINDER_SIZE)?;
        let id = self.i32()?;
        self.data.string()?;
        self.skip(16)?;
        Some(Some(id))
    }

    /// A `Rect`, of whole numbers.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn rect(&mut self) -> Option<Rect> {
        let mut edge = || self.i32().map(|edge| edge as f32);
        Some(Rect::new(edge()?, edge()?, edge()?, edge()?))
    }

    /// A `WindowInfo`, or `None` in it if the layer is no window.
    fn window(&mut self) -> Option<Option<WindowInfo>> {
        let objects = self.objects;
        let layers = self.layers;
        let layer = |at: usize| layers.id_of(objects.service(at)?);
        WindowInfo::read(&mut self.data, &|at| objects.binder(at), &layer)
    }

    /// Passes over a value with files (`Flattenable`).
    fn skip_flattened(&mut self) -> Option<()> {
        let (size, files) = (self.count()?, self.count()?);
        self.skip(size)?;
        self.skip_files(files)
    }

    /// A `BufferData`, or `None` in it if it has no buffer.
    fn buffer(&mut self) -> Option<Option<Buffer>> {
        // Present, and its flags.
        self.skip(8)?;
        let mut id = None;
        let mut picture = None;
        if self.bool()? {
            // A `GraphicBuffer`, whose ID is its eighth and ninth words, the
            // high one first.
            let (size, files) = (self.count()?, self.count()?);
            self.skip(28)?;
            let (high, low) = (self.i32()?, self.i32()?);
            id = Some((i64::from(high) << 32) + i64::from(low.cast_unsigned()));
            self.skip(size.checked_sub(36)?)?;
            let file = self.objects.file(self.data.at());
            picture = file.and_then(|file| Picture::of(file)).map(Arc::new);
            self.skip_files(files)?;
        }
        if self.bool()? {
            // The fence it is drawn at: budwood's driver is done drawing
            // when it hands a buffer on, so there is nothing to wait for.
            self.skip_flattened()?;
        }
        let frame = self.data.i64()?;
        let listener = self.binder()?;
        // The endpoint, and the cache's token.
        self.skip(2 * BINDER_SIZE)?;
        // A buffer sent before is named by its ID alone.
        let cached = self.data.i64()?;
        self.skip(12)?;
        let producer = self.i32()?;
        self.skip(8)?;
        let id = id.or((cached != 0).then_some(cached));
        Some(id.map(|id| Buffer {
            id,
            frame,
            producer,
            listener,
            picture,
        }))
    }

    /// A `layer_state_t`.
    fn change(&mut self) -> Option<Change> {
        self.skip(BINDER_SIZE)?;
        let layer = self.i32()?;
        let what = self.data.i64()?;
        let mut place = Place {
            x: self.f32()?,
            y: self.f32()?,
            z: self.i32()?,
            stack: self.i32()?,
            flags: self.i32()?,
            mask: self.i32()?,
            ..Place::default()
        };
        for part in &mut place.matrix {
            *part = self.f32()?;
        }
        // Its crop gives its top first.
        let [top, left, bottom, right] = [self.f32()?, self.f32()?, self.f32()?, self.f32()?];
        place.crop = Rect::new(left, top, right, bottom);
        place.relative = self.surface()?;
        place.parent = self.surface()?;
        for part in &mut place.color {
            *part = self.f32()?;
        }
        // Its window, transparent region, buffer transform and dataspace,
        // HDR metadata, damage and API.
        let window = self.window()?;
        self.skip_sized()?;
        place.transform = self.i32()?;
        self.skip(4)?;
        place.dataspace = self.i32()?;
        self.skip_sized()?;
        self.skip_sized()?;
        self.skip(4)?;
        if self.bool()? {
            // A sideband stream.
            let (files, words) = (self.count()?, self.count()?);
            self.skip_files(files)?;
            self.skip(words.checked_mul(4)?)?;
        }
        // Its colour transform, corners and blur.
        self.skip(64 + 12)?;
        if self.bool()? {
            // Its metadata, by key.
            for _ in 0..self.count()? {
                self.skip(4)?;
                self.data.bytes()?;
            }
        }
        // Its background.
        self.skip(24)?;
        let listeners = self.listeners()?;
        // Its shadow and border, then its frame rate, hint and dimming.
        self.skip(4)?;
        self.skip_parcelable()?;
        self.skip(44)?;
        let blurs = self.count()?;
        self.skip(blurs.checked_mul(40)?)?;
        // Its stretch and edges; its buffer's crop, its frame, trust and
        // input mode.
        self.skip(40)?;
        self.skip_parcelable()?;
        place.buffer_crop = self.rect()?;
        place.frame = self.rect()?;
        place.trusted = self.i32()?;
        self.skip(4)?;
        let mut buffer = None;
        if self.bool()? {
            buffer = Some(self.buffer()?);
        }
        // Its trusted presentation's thresholds and listener; HDR ratios
        // and caching.
        self.skip_parcelable()?;
        if self.bool()? {
            self.skip(BINDER_SIZE + 4)?;
        }
        self.skip(12)?;
        let mut channel = None;
        if self.bool()? {
            self.i32()?;
            self.data.string()?;
            let at = self.data.at();
            self.skip_files(1)?;
            channel = self.objects.file(at).cloned();
        }
        // Its picture profile and priority.
        self.skip(12)?;
        if self.bool()? {
            // Its lookup tables: a file, their offsets and properties.
            self.i32()?;
            self.skip_files(1)?;
            let offsets = self.count()?;
            self.skip(offsets.checked_mul(4)?)?;
            let tables = self.count()?;
            self.skip(tables.checked_mul(12)?)?;
        }
        Some(Change {
            layer,
            what,
            place,
            window: (what & INPUT_INFO_CHANGED != 0).then_some(window),
            listeners,
            buffer: buffer.filter(|_| what & BUFFER_CHANGED != 0),
            channel,
        })
    }

    /// The call's arguments: a `TransactionState`.
    fn transaction(&mut self) -> Option<Transaction> {
        self.data.interface_token()?;
        // Its ID and flags; when it is to be shown, and whether that is
        // only a guess.
        self.skip(24)?;
        self.skip_parcelable()?;
        let token = self.binder()?;
        self.skip(8)?;
        // Displays: a token and a surface, what changes, flags, the layers it
        // shows, and how it is turned; then where they go on it, and its size.
        let mut turn = None;
        let mut others = Vec::new();
        for _ in 0..self.count()? {
            let display = self.displays.at(self.objects, self.data.at());
            self.skip(2 * BINDER_SIZE)?;
            let what = self.i32()?;
            self.skip(4)?;
            let stack = self.i32()?;
            let rotation = self.i32()?;
            let turned = (what & PROJECTION_CHANGED != 0)
                .then(|| Turn::from_rotation(rotation))
                .flatten();
            match display {
                Named::First => turn = turned.or(turn),
                Named::Other(display) => others.push(Aimed {
                    display,
                    stack: (what & STACK_CHANGED != 0)
                        .then_some(Some(stack).filter(|&stack| stack > FIRST_STACK)),
                    turn: turned,
                }),
                Named::Gone => {}
            }
            self.skip(40)?;
        }
        let mut changes = Vec::new();
        for _ in 0..self.count()? {
            changes.push(self.change()?);
        }
        // Input commands: whom to focus, and whom to tell of windows.
        let mut focus = Vec::new();
        for _ in 0..self.count()? {
            if self.bool()? {
                let objects = self.objects;
                focus.push(Focus::read(&mut self.data, &|at| objects.binder(at))?);
            }
        }
        let mut reported = Vec::new();
        for _ in 0..self.count()? {
            reported.extend(self.binder()?);
        }
        // Buffers to forget, and the transactions merged into this one.
        let mut forgotten = Vec::new();
        for _ in 0..self.count()? {
            self.skip(BINDER_SIZE)?;
            forgotten.push(self.data.i64()?);
        }
        let merged = self.count()?;
        self.skip(merged.checked_mul(8)?)?;
        self.skip(4)?;
        Some(Transaction {
            pid: self.pid,
            token,
            changes,
            turn,
            others,
            focus,
            reported,
            forgotten,
            listeners: self.listeners()?,
        })
    }
}

impl Transaction {
    /// The handles in it, each as often as it is there.
    fn handles(&self) -> Vec<u32> {
        let changes = self.changes.iter();
        let buffers = changes
            .clone()
            .filter_map(|change| change.buffer.as_ref()?.as_ref()?.listener);
        let listeners = changes.flat_map(|change| &change.listeners);
        let listeners = listeners.chain(&self.listeners).map(|l| l.handle);
        let windows = self
            .changes
            .iter()
            .filter_map(|change| change.window.as_ref()?.as_ref());
        let windows = windows.flat_map(WindowInfo::handles);
        let focus = self.focus.iter().filter_map(|focus| focus.token);
        self.token
            .into_iter()
            .chain(buffers)
            .chain(listeners)
            .chain(windows)
            .chain(focus)
            .chain(self.reported.iter().copied())
            .collect()
    }
}

/// What is known of a layer.
#[derive(Debug, Default)]
struct Layer {
    backpressure: bool,
    buffer: Option<Buffer>,
    /// The number of the last frame it showed.
    frame: i64,
    channel: Option<Arc<Description>>,
}

/// A layer a listener is told of: its handle, the frame it shows, and the
/// one before.
#[derive(Debug)]
struct Surface {
    handle: Arc<dyn HostService>,
    frame: i64,
    previous: i64,
}

/// What a listener is told of one transaction.
type Stats = (Vec<CallbackId>, Vec<Surface>);

/// What a refresh gives programs: the calls to send, and the handles there
/// is no more use for.
#[derive(Debug, Default)]
struct News {
    calls: Vec<(u32, u32, Parcel)>,
    done: Vec<u32>,
    /// Whom to tell that the windows are as their transaction says.
    reported: Vec<u32>,
    /// Whether any layer went, as they do when a process ends.
    let_go: bool,
}

/// An empty `Fence`, one that is over: its size, no files, and that number
/// again.
fn write_no_fence(p: &mut Parcel) {
    p.i32(4).i32(0).i32(0);
}

impl News {
    /// Tells the program that `buffer`, which a layer with `channel`
    /// showed, is free.
    fn release(&mut self, buffer: &Buffer, channel: Option<&Arc<Description>>) {
        // As if there were no limit on how many it may have waiting: that
        // stays as it is.
        let limit = -1;
        if let Some(channel) = channel {
            // `BufferReleaseChannel::Message`: no fence, the buffer, the
            // frame, and the limit. A program that went hears nothing.
            let mut message = Parcel::new();
            message.i32(0).i64(buffer.id).i64(buffer.frame).i32(limit);
            let _ = channel.write(message.data(), false);
        }
        let Some(listener) = buffer.listener else {
            return;
        };
        let mut call = Parcel::new();
        // `ReleaseCallbackId`, present; no fence; the limit.
        call.interface_token(LISTENER)
            .i32(1)
            .i64(buffer.id)
            .i64(buffer.frame);
        write_no_fence(&mut call);
        call.i32(limit);
        self.calls.push((listener, ON_RELEASE_BUFFER, call));
        self.done.push(listener);
    }

    /// Tells `listener` that the transactions of `stats` were committed at
    /// the refresh at `time`, and are shown.
    fn complete(&mut self, listener: u32, stats: Vec<Stats>, time: i64, period: i64) {
        let mut p = Parcel::new();
        let count = |len: usize| i32::try_from(len).expect("as many as came");
        // `ListenerStats`, and each `TransactionStats` in it, present.
        p.interface_token(LISTENER).i32(1).i32(count(stats.len()));
        for (ids, surfaces) in stats {
            p.i32(1).i32(count(ids.len()));
            for (id, kind) in ids {
                p.i32(1).i64(id).i32(kind);
            }
            // When it was latched, and the fence it was shown at.
            p.i64(time).bool(true);
            write_no_fence(&mut p);
            p.i32(count(surfaces.len()));
            for surface in surfaces {
                // `SurfaceStats`: the layer, when its buffer came, no fence
                // for the last one, no rotation to draw with, and how many
                // buffers it may have waiting.
                p.i32(1).service(surface.handle);
                p.bool(false).i64(time).bool(false);
                p.bool(true).i32(0).i32(1);
                // `FrameEventHistoryStats`: the frames, no fence for the
                // GPU, the next deadline, the period and how long a frame
                // takes to show; when it was composed, and when the last
                // buffer was free.
                p.i32(1).i64(surface.frame).i64(surface.previous);
                p.bool(false).i64(time + period).i64(period).i64(period);
                p.i64(time).i64(time);
                // No buffer is released here: that is a call of its own.
                p.i32(1).i64(0).i64(0);
            }
        }
        self.calls.push((listener, ON_TRANSACTION_COMPLETED, p));
    }
}

/// The transactions that wait, and what those before did.
#[derive(Debug, Default)]
struct State {
    waiting: VecDeque<Transaction>,
    layers: HashMap<i32, Layer>,
    /// What is where on the display.
    scene: Scene,
    /// How far the display is turned.
    turn: Turn,
    /// Android's window manager, and its service for tasks, once they are
    /// there.
    manager: Option<u32>,
    tasks: Option<u32>,
    /// The one for tasks that tells of changes.
    heard: Option<u32>,
    /// And that for the apps there are.
    packages: Option<u32>,
    /// And that for what they do.
    activities: Option<u32>,
    /// And that which takes input.
    pointed: Option<u32>,
    /// Its service for power, until that is told to keep the screen on.
    power: Option<u32>,
    /// The layers whose handles no program has any more, but which are in
    /// others.
    dead: BTreeSet<i32>,
    /// What is in the buffers sent so far, by their IDs, and the process that
    /// sent each and will say when to forget it, if it does not end before.
    pictures: HashMap<i64, (u32, Arc<Picture>)>,
    /// Whether the next refresh will apply what waits.
    due: bool,
    /// The layers that are windows.
    windows: BTreeMap<i32, WindowInfo>,
    /// What those who are told of windows were told last, how many there were
    /// of them, and the displays.
    told: (Vec<WindowInfo>, i64, Vec<Placed>),
    /// Android's input service, once it is there, and the window last asked to
    /// have the keyboard before it was.
    input: Option<u32>,
    focus: Option<Focus>,
    /// The pictures to take at the next refresh, each with whose it is.
    asked: Vec<(u32, Asked)>,
    /// What each user may have in a picture, or `None` while that is asked.
    may: HashMap<u32, Option<May>>,
    /// Those to ask it of, with a process of each.
    wonder: Vec<(u32, u32)>,
    /// Android's service that says so, once it is there.
    permissions: Option<u32>,
}

impl State {
    /// The displays that show layers of their own: the first, of `size`, and
    /// those of `others`.
    fn displays(&self, size: (i32, i32), others: &[Arc<Other>]) -> Vec<Placed> {
        let first = Placed {
            stack: FIRST_STACK,
            size,
            turn: self.turn,
        };
        let others = others.iter().filter_map(|other| other.placed());
        std::iter::once(first).chain(others).collect()
    }

    /// Tells those who want to know where the windows are now, on `displays`,
    /// if that is not what they know; and then has the window that is to have
    /// the keyboard get it.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn tell_windows(&mut self, news: &mut News, layers: &Layers, displays: Vec<Placed>, time: i64) {
        let mut windows = Vec::new();
        for &Placed { stack, size, turn } in &displays {
            let panel = (size.0 as f32, size.1 as f32);
            windows.extend(self.scene.windows(stack, panel, turn, &self.windows));
        }
        news.done.extend(layers.take_gone());
        let (listeners, count) = layers.listeners();
        if (&windows, count, &displays) != (&self.told.0, self.told.1, &self.told.2) {
            for listener in listeners {
                let call = windows::changed(&windows, &displays, time);
                let code = windows::ON_WINDOW_INFOS_CHANGED;
                news.calls.push((listener, code, call));
            }
            self.told = (windows, count, displays);
        }
        for listener in news.reported.drain(..) {
            let mut call = Parcel::new();
            call.interface_token(REPORTED_LISTENER);
            news.calls.push((listener, 1, call));
            news.done.push(listener);
        }
        if let Some(input) = self.input
            && let Some(focus) = self.focus.take()
        {
            let code = windows::SET_FOCUSED_WINDOW;
            news.calls.push((input, code, focus.call()));
            news.done.extend(focus.token);
        }
    }

    /// What is in the picture `asked` for, on a panel of `size`, by one who may
    /// have what `may` says; or why there is none.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn plan(&self, asked: &Asked, may: May, size: (i32, i32)) -> Result<Planned, i32> {
        let what = asked.what.as_ref().map_err(|&why| why)?;
        if !may.have(what) {
            return Err(capture::DENIED);
        }
        what.plan(&self.scene, self.turn.size((size.0 as f32, size.1 as f32)))
    }

    /// The pictures to take now, each with whom to tell: all but those of
    /// users who may or may not have them.
    fn pictures_due(&mut self, size: (i32, i32)) -> Vec<(u32, Result<Planned, i32>)> {
        let mut due = Vec::new();
        for (uid, asked) in std::mem::take(&mut self.asked) {
            let known = May::always(uid).or(self.may.get(&uid).copied().flatten());
            match (asked.listener, known) {
                (Some(listener), Some(may)) => due.push((listener, self.plan(&asked, may, size))),
                _ => self.asked.push((uid, asked)),
            }
        }
        due
    }

    /// Applies the transactions that wait at the refresh at `time`, but
    /// those that must wait for the next.
    fn refresh(&mut self, time: i64, period: i64, layers: &Layers) -> News {
        for new in layers.take_new() {
            match new.copies {
                Some(of) => self.scene.copy(new.id, of),
                None => (self.scene).add(new.id, new.parent, new.hidden, new.color),
            }
        }
        let mut news = News::default();
        let mut told: BTreeMap<u32, Vec<Stats>> = BTreeMap::new();
        // The layers with a new buffer, and the tokens that must wait.
        let mut fresh = HashSet::new();
        let mut held = HashSet::new();
        for transaction in std::mem::take(&mut self.waiting) {
            let early = transaction.changes.iter().any(|change| {
                change.buffer.is_some()
                    && fresh.contains(&change.layer)
                    && self
                        .layers
                        .get(&change.layer)
                        .is_some_and(|l| l.backpressure)
            });
            let in_order = transaction.token.is_some_and(|token| held.contains(&token));
            if early || in_order {
                held.extend(transaction.token);
                self.waiting.push_back(transaction);
                continue;
            }
            fresh.extend(
                transaction
                    .changes
                    .iter()
                    .filter(|change| change.buffer.is_some())
                    .map(|change| change.layer),
            );
            self.apply(transaction, layers, &mut news, &mut told);
        }
        for (listener, stats) in told {
            news.complete(listener, stats, time, period);
        }
        self.dead.extend(layers.take_dead());
        self.let_go(&mut news);
        news
    }

    /// Lets go of the layers that no program can change or show any more: those
    /// whose handles are gone, and that are in no other.
    fn let_go(&mut self, news: &mut News) {
        if self.dead.is_empty() {
            return;
        }
        // Another layer's change that waits may yet put one in it.
        let changes = self.waiting.iter().flat_map(|waiting| &waiting.changes);
        let named = |change: &Change| {
            let place = &change.place;
            [Some(change.layer), place.parent, place.relative]
        };
        let waits: HashSet<i32> = changes.flat_map(named).flatten().collect();
        // Those in one that goes may be the next.
        loop {
            let goes = |id: &i32| !waits.contains(id) && self.scene.is_alone(*id);
            let gone: Vec<i32> = self.dead.iter().copied().filter(goes).collect();
            if gone.is_empty() {
                return;
            }
            news.let_go = true;
            for id in gone {
                self.dead.remove(&id);
                self.scene.remove(id);
                let window = self.windows.remove(&id);
                news.done
                    .extend(window.iter().flat_map(WindowInfo::handles));
                if let Some(mut layer) = self.layers.remove(&id) {
                    layer.show(None, news);
                }
            }
        }
    }

    /// Forgets the pictures that the processes `gone` sent.
    fn forget_pictures(&mut self, gone: &HashSet<u32>) {
        self.pictures.retain(|_, (pid, _)| !gone.contains(pid));
    }

    fn apply(
        &mut self,
        transaction: Transaction,
        layers: &Layers,
        news: &mut News,
        told: &mut BTreeMap<u32, Vec<Stats>>,
    ) {
        news.done.extend(transaction.token);
        self.turn = transaction.turn.unwrap_or(self.turn);
        for aimed in transaction.others {
            aimed.display.have(|shows| {
                shows.stack = aimed.stack.unwrap_or(shows.stack);
                shows.turn = aimed.turn.unwrap_or(shows.turn);
            });
        }
        // What each listener is told of this transaction, one entry for the
        // same callbacks.
        let mut entries: Vec<(Listener, Vec<Surface>)> = Vec::new();
        for change in transaction.changes {
            let handle = layers.handle(change.layer);
            let layer = self.layers.entry(change.layer).or_default();
            let place = &change.place;
            if change.what & FLAGS_CHANGED != 0 && place.mask & ENABLE_BACKPRESSURE != 0 {
                layer.backpressure = place.flags & ENABLE_BACKPRESSURE != 0;
            }
            self.scene.change(change.layer, change.what, place);
            if let Some(window) = change.window {
                let old = match window {
                    Some(window) => self.windows.insert(change.layer, window),
                    None => self.windows.remove(&change.layer),
                };
                news.done.extend(old.iter().flat_map(WindowInfo::handles));
            }
            // Only a socket of the right kind is a channel: writing to
            // anything else might wait.
            if let Some(channel) = change.channel
                && channel
                    .as_socket()
                    .is_some_and(|s| s.kind() == SocketType::SeqPacket)
            {
                layer.channel = Some(channel);
            }
            let previous = layer.frame;
            if let Some(mut buffer) = change.buffer {
                if let Some(buffer) = &mut buffer {
                    // Sent whole once, and then by its ID.
                    match &buffer.picture {
                        Some(picture) => {
                            let sent = (transaction.pid, Arc::clone(picture));
                            self.pictures.insert(buffer.id, sent);
                        }
                        None => {
                            let known = self.pictures.get(&buffer.id);
                            buffer.picture = known.map(|(_, picture)| Arc::clone(picture));
                        }
                    }
                }
                layer.show(buffer, news);
                let shown = layer.buffer.as_ref();
                let picture = shown.and_then(|buffer| buffer.picture.clone());
                self.scene.show(change.layer, picture);
            }
            for listener in change.listeners {
                let surface = handle.as_ref().map(|handle| Surface {
                    handle: Arc::clone(handle),
                    frame: layer.frame,
                    previous,
                });
                match entries.iter_mut().find(|(known, _)| *known == listener) {
                    Some((_, surfaces)) => {
                        news.done.push(listener.handle);
                        surfaces.extend(surface);
                    }
                    None => entries.push((listener, surface.into_iter().collect())),
                }
            }
        }
        for listener in transaction.reported {
            news.reported.push(listener);
        }
        for focus in transaction.focus {
            let old = self.focus.replace(focus);
            news.done.extend(old.and_then(|old| old.token));
        }
        for buffer in transaction.forgotten {
            self.pictures.remove(&buffer);
        }
        entries.extend(transaction.listeners.into_iter().map(|l| (l, Vec::new())));
        for (listener, surfaces) in entries {
            news.done.push(listener.handle);
            told.entry(listener.handle)
                .or_default()
                .push((listener.ids, surfaces));
        }
    }
}

impl Layer {
    /// Shows `new`, or nothing, in place of the buffer it has.
    fn show(&mut self, new: Option<Buffer>, news: &mut News) {
        let old = self.buffer.take();
        let (stays, goes) = match (old, new) {
            (Some(old), Some(new)) if (old.id, old.frame) == (new.id, new.frame) => {
                // The same one again: it is not free.
                news.done.extend(old.listener);
                (Some(new), None)
            }
            // One that comes after a later one of its queue is not shown.
            (Some(old), Some(new)) if old.producer == new.producer && new.frame < old.frame => {
                (Some(old), Some(new))
            }
            (old, new) => (new, old),
        };
        if let Some(buffer) = goes {
            news.release(&buffer, self.channel.as_ref());
        }
        if let Some(buffer) = &stays {
            self.frame = buffer.frame;
        }
        self.buffer = stays;
    }
}

/// What applies the transactions, and tells the programs.
#[derive(Debug)]
pub(crate) struct Composer {
    state: Mutex<State>,
    layers: Arc<Layers>,
    vsync: Arc<Vsync>,
    callbacks: Mutex<Callbacks>,
    /// Where the first display is shown.
    screen: Option<Arc<dyn Screen>>,
    /// Its size.
    size: (i32, i32),
    displays: Arc<Displays>,
    /// Whether the input service was asked for.
    asked: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Composer {
    /// Has `transaction` applied at the next refresh.
    fn queue(self: &Arc<Self>, transaction: Transaction) {
        let mut state = lock(&self.state);
        state.waiting.push_back(transaction);
        self.wake(&mut state);
    }

    /// Has the next refresh come even if no transaction waits.
    fn wake(self: &Arc<Self>, state: &mut State) {
        if !std::mem::replace(&mut state.due, true) {
            self.wait();
        }
    }

    /// Where the first display is shown, if it is.
    pub(crate) fn screen(&self) -> Option<&Arc<dyn Screen>> {
        self.screen.as_ref()
    }

    /// What `sender` may have in a picture, if that is known. If not, it is
    /// asked, for when it is.
    pub(crate) fn may(self: &Arc<Self>, sender: Sender) -> Option<May> {
        if let Some(may) = May::always(sender.euid) {
            return Some(may);
        }
        let mut state = lock(&self.state);
        if let Some(&may) = state.may.get(&sender.euid) {
            return may;
        }
        state.may.insert(sender.euid, None);
        state.wonder.push((sender.euid, sender.pid));
        self.wake(&mut state);
        None
    }

    /// Answers call `code` for a picture ([`capture::read`]).
    pub(crate) fn capture(
        self: &Arc<Self>,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        let asked = capture::read(code, data, objects, &self.layers).ok_or(BAD_VALUE)?;
        let may = self.may(sender);
        let mut reply = Parcel::new();
        reply.no_exception();
        if let Some(listener) = asked.listener {
            // Those before it may still change what is seen.
            reply.keep(listener);
            let mut state = lock(&self.state);
            state.asked.push((sender.euid, asked));
            self.wake(&mut state);
        } else {
            // Drawn with the state locked: no buffer is given back meanwhile.
            let state = lock(&self.state);
            let planned = state.plan(&asked, may.unwrap_or_default(), self.size);
            let taken = planned.and_then(|planned| planned.take());
            capture::write(&mut reply, taken.as_ref().map_err(|&why| why));
        }
        Ok(reply)
    }

    /// Asks Android what those wondered about may.
    fn ask_permissions(self: &Arc<Self>, callbacks: &Callbacks) {
        let (service, wonder) = {
            let mut state = lock(&self.state);
            let Some(service) = state.permissions else {
                return;
            };
            (service, std::mem::take(&mut state.wonder))
        };
        for (uid, pid) in wonder {
            let ask = |permission: &str, on_reply| {
                let call = capture::check(permission, pid, uid);
                callbacks.ask(service, capture::CHECK_PERMISSION, call, on_reply);
            };
            let [read, secure] = May::PERMISSIONS;
            let composer = Arc::downgrade(self);
            let known = Arc::new(Mutex::new(May::default()));
            let first = Arc::clone(&known);
            ask(
                read,
                Box::new(move |reply| {
                    lock(&first).read = capture::is_granted(reply.map(|(data, _)| data));
                    Parcel::new()
                }),
            );
            ask(
                secure,
                Box::new(move |reply| {
                    let mut may = *lock(&known);
                    may.secure = capture::is_granted(reply.map(|(data, _)| data));
                    if let Some(composer) = composer.upgrade() {
                        let mut state = lock(&composer.state);
                        state.may.insert(uid, Some(may));
                        composer.wake(&mut state);
                    }
                    Parcel::new()
                }),
            );
        }
    }

    /// Waits for the next refresh.
    fn wait(self: &Arc<Self>) {
        let this = Arc::clone(self);
        self.vsync.then(move |time| this.refresh(time));
    }

    /// The displays refresh at `time`.
    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn refresh(self: &Arc<Self>, time: u64) {
        let period = self.vsync.period().cast_signed();
        let others = self.displays.others();
        let (mut news, frames, pictures) = {
            let mut state = lock(&self.state);
            let mut news = state.refresh(time.cast_signed(), period, &self.layers);
            if let Some((manager, tasks)) = state.manager.zip(state.tasks) {
                let ready = others.iter().filter_map(|other| other.take_new());
                let calls = ready.flat_map(|(stack, task)| {
                    let listens = apps::listen(tasks, &mut state.heard);
                    apps::settle(manager, tasks, stack, task).chain(listens)
                });
                news.calls.extend(calls);
            }
            news.calls.extend(state.power.take().map(awake::keep));
            let displays = state.displays(self.size, &others);
            state.tell_windows(&mut news, &self.layers, displays, time.cast_signed());
            state.due = !state.waiting.is_empty();
            if state.due {
                self.wait();
            }
            let frame = |placed: Placed| {
                let Placed { stack, size, turn } = placed;
                let (width, height) = turn.size((size.0 as f32, size.1 as f32));
                (Frame(state.scene.flatten(stack, width, height)), size, turn)
            };
            let first = self.screen.iter().map(|screen| {
                let first = state.displays(self.size, &[])[0];
                (screen, frame(first))
            });
            // One with nothing of its own is empty.
            let nothing = |other: &Other| {
                let (display, _) = other.now();
                let size = (display.width, display.height);
                (Frame::default(), size, Turn::default())
            };
            let others = others.iter().map(|other| {
                let shown = other.placed().map_or_else(|| nothing(other), frame);
                (&other.screen, shown)
            });
            let frames: Vec<_> = first.chain(others).collect();
            let pictures = state.pictures_due(self.size);
            self.displays.hold(state.turn);
            (news, frames, pictures)
        };
        for (listener, planned) in pictures {
            let taken = planned.and_then(|planned| planned.take());
            let call = capture::completed(taken.as_ref().map_err(|&why| why));
            news.calls.push((listener, capture::ON_COMPLETED, call));
            news.done.push(listener);
        }
        // Not with the state locked: a call holds the device's lock when it
        // takes that one.
        let callbacks = lock(&self.callbacks).clone();
        if !self.asked.swap(true, Ordering::Relaxed) {
            // The context manager is there, as the program found this service.
            let composer = Arc::downgrade(self);
            let on_input = move |service| {
                if let Some(composer) = composer.upgrade() {
                    composer.input_service(service);
                }
            };
            expected::expect(&callbacks, windows::INPUT_SERVICE, Box::new(on_input));
            let composer = Arc::downgrade(self);
            let on_manager = move |service| {
                if let Some(composer) = composer.upgrade() {
                    lock(&composer.state).manager = Some(service);
                }
            };
            expected::expect(&callbacks, windows::WINDOW_MANAGER, Box::new(on_manager));
            let composer = Arc::downgrade(self);
            let on_tasks = move |service| {
                if let Some(composer) = composer.upgrade() {
                    lock(&composer.state).tasks = Some(service);
                }
            };
            expected::expect(&callbacks, apps::TASKS, Box::new(on_tasks));
            let composer = Arc::downgrade(self);
            let on_packages = move |service| {
                if let Some(composer) = composer.upgrade() {
                    lock(&composer.state).packages = Some(service);
                }
            };
            expected::expect(&callbacks, apps::PACKAGES, Box::new(on_packages));
            let composer = Arc::downgrade(self);
            let on_activities = move |service| {
                if let Some(composer) = composer.upgrade() {
                    lock(&composer.state).activities = Some(service);
                }
            };
            expected::expect(&callbacks, apps::ACTIVITIES, Box::new(on_activities));
            let composer = Arc::downgrade(self);
            let on_pointed = move |service| {
                if let Some(composer) = composer.upgrade() {
                    lock(&composer.state).pointed = Some(service);
                }
            };
            expected::expect(&callbacks, mouse::SERVICE, Box::new(on_pointed));
            let composer = Arc::downgrade(self);
            let on_power = move |service| {
                if let Some(composer) = composer.upgrade() {
                    let mut state = lock(&composer.state);
                    state.power = Some(service);
                    composer.wake(&mut state);
                }
            };
            expected::expect(&callbacks, awake::POWER, Box::new(on_power));
            let composer = Arc::downgrade(self);
            let on_permissions = move |service| {
                if let Some(composer) = composer.upgrade() {
                    let mut state = lock(&composer.state);
                    state.permissions = Some(service);
                    composer.wake(&mut state);
                }
            };
            expected::expect(&callbacks, capture::PERMISSIONS, Box::new(on_permissions));
            mac::expect(&callbacks);
            notices::expect(&callbacks);
        }
        self.ask_permissions(&callbacks);
        callbacks.send(news.calls, &news.done);
        if news.let_go {
            let senders: HashSet<u32> = {
                let state = lock(&self.state);
                state.pictures.values().map(|&(pid, _)| pid).collect()
            };
            // Asked with the state unlocked, as above. A process sends nothing
            // after it ended.
            let gone: HashSet<u32> = senders
                .into_iter()
                .filter(|&pid| !callbacks.is_there(pid))
                .collect();
            if !gone.is_empty() {
                lock(&self.state).forget_pictures(&gone);
            }
        }
        // Before the next refresh, so before a buffer in it is given back.
        for (screen, (frame, size, turn)) in frames {
            let side = |side: i32| usize::try_from(side).unwrap_or(0);
            screen.show(frame, (side(size.0), side(size.1)), turn);
        }
    }

    /// The user looks at display `id`.
    pub(crate) fn look_at(&self, id: i64) {
        self.displays.look_at(id);
        self.displays.hold(lock(&self.state).turn);
    }

    /// Asks WindowManager for the display turned by `turn`, if it is there.
    fn ask_turn(&self, turn: Turn) {
        self.tell_manager(windows::FREEZE_DISPLAY_ROTATION, windows::freeze(turn));
    }

    /// As [`Composer::tell_tasks`], to the window manager.
    pub(crate) fn tell_manager(&self, code: u32, call: Parcel) {
        let manager = lock(&self.state).manager;
        self.tell(manager, code, call);
    }

    /// Makes call `code` to Android's service for tasks, and gives `on_reply`
    /// the reply, or nothing if the service is not there.
    pub(crate) fn ask_tasks(&self, code: u32, call: Parcel, on_reply: OnReply) {
        let tasks = lock(&self.state).tasks;
        self.ask(tasks, code, call, on_reply);
    }

    /// As [`Composer::ask_tasks`], of the service for the apps there are.
    pub(crate) fn ask_packages(&self, code: u32, call: Parcel, on_reply: OnReply) {
        let packages = lock(&self.state).packages;
        self.ask(packages, code, call, on_reply);
    }

    /// As [`Composer::ask_tasks`], of the service for what apps do.
    pub(crate) fn ask_activities(&self, code: u32, call: Parcel, on_reply: OnReply) {
        let activities = lock(&self.state).activities;
        self.ask(activities, code, call, on_reply);
    }

    fn ask(&self, service: Option<u32>, code: u32, call: Parcel, on_reply: OnReply) {
        let Some(service) = service else {
            on_reply(None);
            return;
        };
        let callbacks = lock(&self.callbacks).clone();
        callbacks.ask(service, code, call, on_reply);
    }

    /// Makes call `code` to it, if it is there, and waits for no reply.
    pub(crate) fn tell_tasks(&self, code: u32, call: Parcel) {
        // Not with the state locked, as `if let` would keep it: a call holds the
        // device's lock when it takes that one.
        let tasks = lock(&self.state).tasks;
        self.tell(tasks, code, call);
    }

    /// Gives Android `events` of the mouse, in order.
    pub(crate) fn tell_input(&self, events: Vec<Parcel>) {
        let pointed = lock(&self.state).pointed;
        for event in events {
            self.tell(pointed, mouse::INJECT, event);
        }
    }

    fn tell(&self, service: Option<u32>, code: u32, call: Parcel) {
        if let Some(service) = service {
            let callbacks = lock(&self.callbacks).clone();
            callbacks.send(vec![(service, code, call)], &[]);
        }
    }

    /// Android's input service is there, as `service`.
    fn input_service(self: &Arc<Self>, service: u32) {
        lock(&self.state).input = Some(service);
        // What has the keyboard may have been decided before.
        self.queue(Transaction::default());
    }
}

/// The older `ISurfaceComposer`, which libgui sends transactions to.
#[derive(Debug)]
pub struct Transactions {
    composer: Arc<Composer>,
    /// Whether it was said that one could not be read.
    warned: AtomicBool,
}

impl Transactions {
    /// What it hands them to.
    pub(crate) fn composer(&self) -> &Arc<Composer> {
        &self.composer
    }

    /// Takes transactions for `layers`, and applies them at `vsync`'s
    /// refreshes. The first display, of `size`, is shown on `screen`.
    pub(crate) fn new(
        layers: Arc<Layers>,
        displays: Arc<Displays>,
        vsync: Arc<Vsync>,
        screen: Option<Arc<dyn Screen>>,
        size: (i32, i32),
    ) -> Self {
        let composer = Arc::new(Composer {
            state: Mutex::default(),
            layers,
            vsync,
            callbacks: Mutex::default(),
            screen,
            size,
            displays,
            asked: AtomicBool::new(false),
        });
        if let Some(screen) = &composer.screen {
            let composer = Arc::downgrade(&composer);
            screen.when_turned(Box::new(move |turn| {
                if let Some(composer) = composer.upgrade() {
                    composer.ask_turn(turn);
                }
            }));
        }
        Self {
            composer,
            warned: AtomicBool::new(false),
        }
    }
}

impl HostService for Transactions {
    fn descriptor(&self) -> &str {
        "android.ui.ISurfaceComposer"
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
        if code != SET_TRANSACTION_STATE {
            return Err(UNKNOWN_TRANSACTION);
        }
        let mut reading = Reading {
            data: Reader::new(data),
            objects,
            layers: &self.composer.layers,
            displays: &self.composer.displays,
            pid: sender.pid,
        };
        let Some(transaction) = reading.transaction() else {
            if !self.warned.swap(true, Ordering::Relaxed) {
                eprintln!("budwood: warning: a window transaction could not be read; ignored");
            }
            return Err(BAD_VALUE);
        };
        // Its reply is a status alone, with no exception before it. The
        // handles are kept until the last call to each.
        let mut reply = Parcel::new();
        for handle in transaction.handles() {
            reply.keep(handle);
        }
        self.composer.queue(transaction);
        Ok(reply)
    }

    fn served(&self, callbacks: Callbacks) {
        *lock(&self.composer.callbacks) = callbacks;
    }
}

#[cfg(test)]
mod tests {
    use lx::fs::{Ucred, UnixSocket};

    use super::*;
    use crate::compositor::{Display, HEADLESS};

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };
    const TIME: i64 = 1000;
    /// Every change the tests make.
    const ALL: i64 = FLAGS_CHANGED | BUFFER_CHANGED | INPUT_INFO_CHANGED;
    const PERIOD: i64 = 10;

    /// A parcel as libgui writes a transaction, and the objects in it.
    #[derive(Default)]
    struct Sent {
        p: Parcel,
        objects: Objects,
        layers: Layers,
        displays: Displays,
    }

    impl Sent {
        fn words(&mut self, count: usize) -> &mut Self {
            for _ in 0..count {
                self.p.i32(0x5555);
            }
            self
        }

        fn i32(&mut self, value: i32) -> &mut Self {
            self.p.i32(value);
            self
        }

        fn string(&mut self, value: &str) -> &mut Self {
            self.p.string(Some(value));
            self
        }

        /// A parcelable, present, of `words` words.
        fn parcelable(&mut self, words: usize) -> &mut Self {
            let size = i32::try_from(4 + 4 * words).unwrap();
            self.i32(1).i32(size).words(words)
        }

        /// A binder, null if `handle` is.
        fn binder(&mut self, handle: Option<u32>) -> &mut Self {
            let at = self.p.data().len();
            self.objects
                .binders
                .extend(handle.map(|handle| (at, handle)));
            self.p.binder(0, 0);
            self
        }

        fn file(&mut self, file: &Arc<Description>) -> &mut Self {
            let at = self.p.data().len();
            self.objects.files.push((at, Arc::clone(file)));
            self.p.file(Arc::clone(file));
            self
        }

        fn listeners(&mut self, listeners: &[Listener]) -> &mut Self {
            self.i32(i32::try_from(listeners.len()).unwrap());
            for listener in listeners {
                self.binder(Some(listener.handle));
                self.i32(i32::try_from(listener.ids.len()).unwrap());
                for &(id, kind) in &listener.ids {
                    self.p.i32(1).i64(id).i32(kind);
                }
            }
            self
        }

        fn f32(&mut self, value: f32) -> &mut Self {
            self.i32(value.to_bits().cast_signed())
        }

        #[expect(clippy::cast_possible_truncation, reason = "whole numbers")]
        fn rect(&mut self, rect: Rect) -> &mut Self {
            self.i32(rect.left as i32).i32(rect.top as i32);
            self.i32(rect.right as i32).i32(rect.bottom as i32)
        }

        /// A `SurfaceControl`, if there is one.
        fn surface(&mut self, layer: Option<i32>) -> &mut Self {
            let Some(layer) = layer else {
                return self.i32(0);
            };
            self.i32(1).binder(Some(90)).binder(None).i32(layer);
            self.string("a longer name").words(4)
        }

        fn buffer(&mut self, buffer: &Buffer, new: Option<&Arc<Description>>) -> &mut Self {
            self.i32(1).i32(7);
            if let Some(file) = new {
                // 13 words, and two of the handle's; one file.
                self.i32(1).i32(60).i32(1).words(7);
                let [low, high] = [0, 32].map(|shift| {
                    let word = buffer.id.cast_unsigned() >> shift & 0xffff_ffff;
                    u32::try_from(word).unwrap().cast_signed()
                });
                self.p.i32(high).i32(low);
                self.words(6).file(file);
                // A fence with a file.
                self.i32(1).i32(4).i32(1).i32(1).file(file);
            } else {
                self.i32(0).i32(0);
            }
            self.p.i64(buffer.frame);
            self.binder(buffer.listener).binder(Some(91)).binder(None);
            self.p.i64(if new.is_some() { 0 } else { buffer.id });
            self.words(3).i32(buffer.producer).words(2)
        }

        /// A `WindowInfo`, present: a window touched no further than layer 1.
        fn window(&mut self) -> &mut Self {
            // Its token, timeout, ID and name; flags, type, frame, content and
            // inset; scale, alpha and transform; occlusion and owner.
            self.i32(1).binder(Some(40)).words(3).string("window");
            self.words(9).words(2).words(6).words(3);
            // Its package, how it takes input, and its display.
            self.string("a.package").i32(8).i32(0);
            // Its application: its size, token, name and timeout.
            self.i32(56).binder(Some(41)).string("app").words(2);
            // Where it is touched: two rectangles and their bounds.
            self.i32(52).i32(3);
            for edge in [0, 0, 4, 2, 0, 2, 2, 6, 0, 0, 4, 6] {
                self.i32(edge);
            }
            self.i32(0);
            let (_, layer) = self.layers.add(None, 0).unwrap();
            let at = self.p.data().len();
            self.objects.services.push((at, layer));
            self.p.null_binder();
            self.binder(Some(42)).binder(None).i32(1);
            // The map of a clone.
            self.i32(1).words(6)
        }

        /// A `layer_state_t`, with every optional part if `full` gives a
        /// file for those that have one.
        fn change(
            &mut self,
            change: &Change,
            what: i64,
            full: Option<&Arc<Description>>,
        ) -> &mut Self {
            self.binder(Some(92)).i32(change.layer);
            self.p.i64(what);
            let place = &change.place;
            self.f32(place.x).f32(place.y).i32(place.z).i32(place.stack);
            self.i32(place.flags).i32(place.mask);
            for part in place.matrix {
                self.f32(part);
            }
            let crop = place.crop;
            self.f32(crop.top).f32(crop.left);
            self.f32(crop.bottom).f32(crop.right);
            self.surface(place.relative).surface(place.parent);
            for part in place.color {
                self.f32(part);
            }
            if let Some(file) = full {
                // A window.
                self.window();
                // Regions and HDR metadata.
                self.i32(4).words(1).i32(place.transform).words(1);
                self.i32(place.dataspace).i32(8).words(2);
                self.i32(4).words(1).words(1);
                // A sideband stream: a file, and two words.
                self.i32(1).i32(1).i32(2).file(file).words(2);
                self.words(19);
                // Metadata: one entry, of 5 bytes.
                self.i32(1).i32(1).i32(9).i32(5).words(2);
            } else {
                self.i32(0).i32(4).words(1).i32(place.transform).words(1);
                self.i32(place.dataspace).i32(4).words(1);
                self.i32(4).words(1).words(1).i32(0).words(19);
                self.i32(1).i32(0);
            }
            self.words(6).listeners(&change.listeners).words(1);
            self.parcelable(2).words(11);
            let blurs = usize::from(full.is_some());
            self.i32(i32::try_from(blurs).unwrap()).words(10 * blurs);
            self.words(10).parcelable(4);
            self.rect(place.buffer_crop).rect(place.frame);
            self.i32(place.trusted).words(1);
            match &change.buffer {
                Some(Some(buffer)) => self.i32(1).buffer(buffer, full),
                Some(None) => self.i32(1).i32(1).i32(0).i32(0).i32(0).words(2),
                None => self.i32(0),
            };
            if let Some(None) = &change.buffer {
                self.binder(None).binder(None).binder(None);
                self.p.i64(0);
                self.words(6);
            }
            self.parcelable(3).i32(1).binder(None).words(1).words(3);
            match &change.channel {
                Some(channel) => self.i32(1).i32(1).string("channel").file(channel),
                None => self.i32(0),
            };
            self.words(3);
            match full {
                // Lookup tables: two offsets, one table.
                Some(file) => self
                    .i32(1)
                    .i32(1)
                    .file(file)
                    .i32(2)
                    .words(2)
                    .i32(1)
                    .words(3),
                None => self.i32(0),
            }
        }

        /// A `TransactionState`, with displays and commands if `full`.
        fn transaction(sent: &Transaction, what: i64, full: Option<&Arc<Description>>) -> Self {
            let mut this = Self::default();
            this.p.interface_token("android.ui.ISurfaceComposer");
            this.words(6).parcelable(10).binder(sent.token).words(2);
            let some = usize::from(full.is_some());
            let count = i32::try_from(some).unwrap();
            this.i32(count);
            for _ in 0..some {
                // What changes, and how it is turned, are those of `turn`.
                let (what, rotation) = sent.turn.map_or((8, 3), |turn| (12, turn.rotation()));
                this.binder(None).binder(None).i32(what).words(2);
                this.i32(rotation).words(10);
            }
            this.i32(i32::try_from(sent.changes.len()).unwrap());
            for change in &sent.changes {
                this.change(change, what, full);
            }
            // Whom to focus: one that is there, and none.
            this.i32(2 * count);
            for _ in 0..some {
                this.i32(1).i32(56).binder(Some(43)).string("a").words(3);
                this.i32(0);
            }
            this.i32(2 * count);
            for _ in 0..some {
                this.binder(None).binder(Some(44));
            }
            this.i32(count);
            for _ in 0..some {
                this.binder(None);
                this.p.i64(77);
            }
            this.i32(count).words(2 * some).i32(1);
            this.listeners(&sent.listeners);
            this
        }

        fn read(&self) -> Option<Transaction> {
            let mut reading = Reading {
                data: Reader::new(self.p.data()),
                objects: &self.objects,
                layers: &self.layers,
                displays: &self.displays,
                pid: SENDER.pid,
            };
            let read = reading.transaction()?;
            assert_eq!(reading.data.at(), self.p.data().len(), "all of it");
            Some(read)
        }
    }

    fn pair() -> (Arc<Description>, Arc<Description>) {
        let creds = Ucred {
            pid: 1,
            uid: 1000,
            gid: 1000,
        };
        let (a, b) = UnixSocket::pair(SocketType::SeqPacket, creds);
        (
            Arc::new(Description::socket(a, 0)),
            Arc::new(Description::socket(b, 0)),
        )
    }

    fn buffer(id: i64, frame: i64) -> Buffer {
        Buffer {
            id,
            frame,
            producer: 4,
            listener: Some(20),
            picture: None,
        }
    }

    fn listener(handle: u32, id: i64) -> Listener {
        Listener {
            handle,
            ids: vec![(id, 0), (id, 1)],
        }
    }

    /// A change of layer 1 to show `buffer`.
    fn shows(buffer: Buffer) -> Change {
        Change {
            layer: 1,
            buffer: Some(Some(buffer)),
            ..Change::default()
        }
    }

    fn with(changes: Vec<Change>) -> Transaction {
        Transaction {
            token: Some(30),
            changes,
            ..Transaction::default()
        }
    }

    /// Applies `transactions` at one refresh: the calls, each to whom and
    /// with which code, and the handles let go of.
    fn refresh(state: &mut State, transactions: Vec<Transaction>) -> (Vec<(u32, u32)>, Vec<u32>) {
        let layers = Layers::default();
        let _held = [layers.add(None, 0), layers.add(None, 0)];
        state.waiting.extend(transactions);
        let mut news = state.refresh(TIME, PERIOD, &layers);
        news.done.sort_unstable();
        let calls = news.calls.iter().map(|&(to, code, _)| (to, code));
        (calls.collect(), news.done)
    }

    #[test]
    fn transactions_are_read_whatever_is_in_them() {
        let (file, _other) = pair();
        for full in [None, Some(&file)] {
            let sent = Transaction {
                token: Some(30),
                changes: vec![
                    Change {
                        layer: 1,
                        what: ALL,
                        place: Place {
                            x: 1.5,
                            y: -2.0,
                            z: -3,
                            stack: 4,
                            flags: 0x100,
                            mask: 0x140,
                            matrix: [0.5, 0.25, -0.25, 2.0],
                            crop: Rect::new(1.0, 2.0, 3.0, 4.0),
                            relative: Some(5),
                            parent: Some(6),
                            color: [0.1, 0.2, 0.3, 0.4],
                            transform: 7,
                            dataspace: 0x1082_0000,
                            buffer_crop: Rect::new(5.0, 6.0, 7.0, 8.0),
                            frame: Rect::new(9.0, 10.0, 11.0, 12.0),
                            trusted: 2,
                        },
                        window: None,
                        listeners: vec![listener(21, 5), listener(22, 6)],
                        buffer: Some(Some(buffer(0x7_8000_0001, 9))),
                        channel: Some(Arc::clone(&file)),
                    },
                    Change {
                        layer: 2,
                        what: ALL,
                        buffer: Some(None),
                        ..Change::default()
                    },
                    Change {
                        layer: 3,
                        what: ALL,
                        ..Change::default()
                    },
                ],
                forgotten: if full.is_some() { vec![77] } else { Vec::new() },
                listeners: vec![listener(23, 7)],
                ..Transaction::default()
            };
            let parcel = Sent::transaction(&sent, ALL, full);
            let read = parcel.read().expect("a transaction");
            assert_eq!(read.token, Some(30));
            assert_eq!(read.listeners, sent.listeners);
            assert_eq!(read.forgotten, sent.forgotten);
            assert_eq!(read.changes.len(), 3);
            for (read, sent) in read.changes.iter().zip(&sent.changes) {
                assert_eq!((read.layer, read.what), (sent.layer, sent.what));
                assert_eq!(read.place, sent.place);
                assert_eq!(read.listeners, sent.listeners);
                assert_eq!(read.buffer, sent.buffer);
                assert_eq!(read.channel.is_some(), sent.channel.is_some());
            }
            let channel = read.changes[0].channel.as_ref().unwrap();
            assert!(Arc::ptr_eq(channel, &file));
            let mut handles = read.handles();
            handles.sort_unstable();
            let windows: Vec<_> = read.changes.iter().map(|c| c.window.as_ref()).collect();
            if full.is_some() {
                // Three layers with a window each, one to focus, one to tell.
                let mut all = vec![20, 21, 22, 23, 30, 43, 44];
                all.extend([40, 41, 42].repeat(3));
                all.sort_unstable();
                assert_eq!(handles, all);
                let window = windows[1].unwrap().as_ref().expect("a window");
                assert_eq!(
                    (window.token, window.application.token),
                    (Some(40), Some(41))
                );
                assert_eq!((window.window, window.focus), (Some(42), None));
                assert_eq!(window.crop, Some(2), "the layer the second made");
                assert_eq!((read.focus.len(), &read.reported[..]), (1, &[44][..]));
            } else {
                assert_eq!(handles, [20, 21, 22, 23, 30]);
                assert!(windows.iter().all(|window| *window == Some(&None)));
                assert!(read.focus.is_empty() && read.reported.is_empty());
            }
            // What is not said to change does not.
            let read = Sent::transaction(&sent, 0, full).read().unwrap();
            assert_eq!((read.changes[0].what, &read.changes[0].buffer), (0, &None));
            assert!(read.changes[0].window.is_none());
            // One cut short anywhere is refused, and none panics.
            let data = parcel.p.data();
            for len in (0..data.len()).step_by(4) {
                let mut reading = Reading {
                    data: Reader::new(&data[..len]),
                    objects: &parcel.objects,
                    layers: &parcel.layers,
                    displays: &parcel.displays,
                    pid: SENDER.pid,
                };
                assert!(reading.transaction().is_none(), "{len}");
            }
        }
    }

    #[test]
    fn a_buffer_is_free_once_another_replaces_it() {
        let mut state = State::default();
        let (calls, done) = refresh(&mut state, vec![with(vec![shows(buffer(5, 1))])]);
        assert_eq!((calls, done), (vec![], vec![30]), "it is shown");
        // The same again, then another.
        let (calls, done) = refresh(&mut state, vec![with(vec![shows(buffer(5, 1))])]);
        assert_eq!((calls, done), (vec![], vec![20, 30]));
        let (calls, done) = refresh(&mut state, vec![with(vec![shows(buffer(6, 2))])]);
        assert_eq!((calls, done), (vec![(20, 2)], vec![20, 30]));
        // The same buffer with a new frame in it is another.
        let (calls, _) = refresh(&mut state, vec![with(vec![shows(buffer(6, 3))])]);
        assert_eq!(calls, [(20, 2)]);
        // One that comes late is free at once; another queue's is not late.
        let (calls, _) = refresh(&mut state, vec![with(vec![shows(buffer(7, 2))])]);
        assert_eq!(calls, [(20, 2)]);
        assert_eq!(state.layers[&1].buffer, Some(buffer(6, 3)));
        assert_ne!(buffer(6, 3), buffer(6, 4));
        // One with the same number is not late either.
        refresh(&mut state, vec![with(vec![shows(buffer(9, 3))])]);
        assert_eq!(state.layers[&1].buffer, Some(buffer(9, 3)));
        let other = Buffer {
            producer: 5,
            listener: None,
            ..buffer(8, 1)
        };
        refresh(&mut state, vec![with(vec![shows(other.clone())])]);
        assert_eq!(state.layers[&1].buffer, Some(other));
        assert_eq!(state.layers[&1].frame, 1);
        // Nobody asked to hear of that one. A layer may show nothing.
        let nothing = Change {
            buffer: Some(None),
            ..shows(buffer(0, 0))
        };
        let (calls, done) = refresh(&mut state, vec![with(vec![nothing])]);
        assert_eq!((calls, done), (vec![], vec![30]));
        assert_eq!(state.layers[&1].buffer, None);
    }

    #[test]
    fn a_free_buffer_is_named_to_its_listener_and_on_its_channel() {
        let (receive, send) = pair();
        let mut news = News::default();
        news.release(&buffer(0x1_0000_0002, 3), Some(&send));
        let mut message = [0; 32];
        assert_eq!(receive.read(&mut message), Ok(24));
        let mut expected = Parcel::new();
        expected.i32(0).i64(0x1_0000_0002).i64(3).i32(-1);
        assert_eq!(message[..24], *expected.data());
        let mut expected = Parcel::new();
        expected.interface_token("android.gui.ITransactionComposerListener");
        expected.i32(1).i64(0x1_0000_0002).i64(3);
        expected.i32(4).i32(0).i32(0).i32(-1);
        assert_eq!(news.calls[0].2.data(), expected.data());
        // Only a packet socket is taken for a channel.
        let (stream, _other) = UnixSocket::pair(SocketType::Stream, Ucred::default());
        let stream = Arc::new(Description::socket(stream, 0));
        for (channel, taken) in [(stream, false), (send, true)] {
            let mut state = State::default();
            let change = Change {
                channel: Some(channel),
                ..shows(buffer(5, 1))
            };
            refresh(&mut state, vec![with(vec![change])]);
            assert_eq!(state.layers[&1].channel.is_some(), taken);
        }
    }

    #[test]
    fn listeners_are_told_what_was_shown_and_when() {
        let layers = Layers::default();
        let _held = [layers.add(None, 0), layers.add(None, 0)];
        let mut state = State::default();
        let both = |layer| Change {
            layer,
            listeners: vec![listener(21, 5)],
            ..shows(buffer(4 + i64::from(layer), 8))
        };
        let mut transaction = with(vec![both(1), both(2)]);
        transaction.listeners = vec![listener(23, 7)];
        state.waiting.push_back(transaction);
        let news = state.refresh(TIME, PERIOD, &layers);
        let mut done = news.done.clone();
        done.sort_unstable();
        assert_eq!(done, [21, 21, 23, 30], "each as often as it was sent");
        let [(21, 1, two), (23, 1, none)] = &news.calls[..] else {
            panic!("{:?}", news.calls);
        };
        // The callbacks with no layer: one transaction, two callbacks, when
        // it was latched, a fence that is over, and no layers.
        let start = |id| {
            let mut p = Parcel::new();
            p.interface_token("android.gui.ITransactionComposerListener");
            p.i32(1).i32(1).i32(1).i32(2);
            p.i32(1).i64(id).i32(0).i32(1).i64(id).i32(1);
            p.i64(TIME).i32(1).i32(4).i32(0).i32(0);
            p
        };
        let mut expected = start(7);
        expected.i32(0);
        assert_eq!(none.data(), expected.data());
        // The same callbacks for two layers are one entry.
        let mut expected = start(5);
        expected.i32(2);
        for _ in 0..2 {
            expected.i32(1).binder(0, 0);
            expected.i32(0).i64(TIME).i32(0).i32(1).i32(0).i32(1);
            expected.i32(1).i64(8).i64(0).i32(0);
            expected.i64(TIME + PERIOD).i64(PERIOD).i64(PERIOD);
            expected.i64(TIME).i64(TIME);
            expected.i32(1).i64(0).i64(0);
        }
        assert_eq!(two.data(), expected.data());
        // A layer nobody made is not named.
        state.waiting.push_back(with(vec![both(9)]));
        let news = state.refresh(TIME, PERIOD, &layers);
        let mut expected = start(5);
        expected.i32(0);
        assert_eq!(news.calls[0].2.data(), expected.data());
    }

    #[test]
    fn a_window_shows_one_buffer_a_refresh() {
        let mut state = State::default();
        let pressed = |mask| Change {
            layer: 1,
            what: FLAGS_CHANGED,
            place: Place {
                flags: ENABLE_BACKPRESSURE,
                mask,
                ..Place::default()
            },
            ..Change::default()
        };
        // Without backpressure, the last of them wins at once; a flag that
        // is not meant asks for nothing.
        let frames = |from: i64| {
            let frames = (from..from + 3).map(|frame| with(vec![shows(buffer(frame, frame))]));
            frames.collect::<Vec<_>>()
        };
        let mut all = vec![with(vec![pressed(0)])];
        all.extend(frames(1));
        let (calls, _) = refresh(&mut state, all);
        assert_eq!((calls.len(), state.waiting.len()), (2, 0));
        // With it, one is shown each time. What has the same token waits
        // behind it, and what has another does not.
        let mut all = vec![with(vec![pressed(ENABLE_BACKPRESSURE)])];
        all.extend(frames(4));
        for token in [30, 31] {
            all.push(Transaction {
                token: Some(token),
                listeners: vec![listener(token + 10, 1)],
                ..Transaction::default()
            });
        }
        let (calls, _) = refresh(&mut state, all);
        assert_eq!((calls, state.waiting.len()), (vec![(20, 2), (41, 1)], 3));
        let (calls, _) = refresh(&mut state, Vec::new());
        assert_eq!((calls, state.waiting.len()), (vec![(20, 2)], 2));
        let (calls, _) = refresh(&mut state, Vec::new());
        assert_eq!((calls, state.waiting.len()), (vec![(20, 2), (40, 1)], 0));
        // What does not say its flags change leaves them.
        let silent = Change {
            what: 0,
            place: Place {
                mask: ENABLE_BACKPRESSURE,
                ..Place::default()
            },
            ..pressed(0)
        };
        refresh(&mut state, vec![with(vec![silent])]);
        assert!(state.layers[&1].backpressure);
        // Until it is turned off.
        let off = Change {
            place: Place {
                mask: ENABLE_BACKPRESSURE,
                ..Place::default()
            },
            ..pressed(0)
        };
        let mut all = vec![with(vec![off])];
        all.extend(frames(7));
        refresh(&mut state, all);
        assert_eq!(state.waiting.len(), 0);
    }

    #[test]
    fn a_call_is_taken_and_applied_at_the_next_refreshes() {
        let layers = Arc::new(Layers::default());
        let _held = layers.add(None, 0);
        let screen = Arc::new(Seen::default());
        let service = Transactions::new(
            layers,
            Arc::default(),
            Vsync::new(1, 5_000_000),
            Some(screen.clone()),
            (4, 1),
        );
        assert_eq!(service.descriptor(), "android.ui.ISurfaceComposer");
        for code in [1, 7, 9] {
            let refused = service.call(code, &[], SENDER);
            assert_eq!(refused.map(Parcel::into_data), Err(UNKNOWN_TRANSACTION));
        }
        let refused = service.call(8, &[0; 8], SENDER);
        assert_eq!(refused.map(Parcel::into_data), Err(BAD_VALUE));
        assert!(service.warned.load(Ordering::Relaxed));
        for frame in 1..4 {
            let sent = with(vec![Change {
                place: Place {
                    flags: ENABLE_BACKPRESSURE,
                    mask: ENABLE_BACKPRESSURE,
                    ..Place::default()
                },
                ..shows(buffer(frame, frame))
            }]);
            let sent = Sent::transaction(&sent, ALL, None);
            let reply = service.call_with_objects(8, sent.p.data(), &sent.objects, SENDER);
            let reply = reply.unwrap();
            assert_eq!(reply.kept(), [30, 20]);
            assert!(reply.data().is_empty(), "a status alone");
        }
        let shown = || {
            let state = lock(&service.composer.state);
            let frame = state.layers.get(&1).map_or(0, |layer| layer.frame);
            (frame, state.due)
        };
        assert!((0..1000).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            shown() == (3, false)
        }));
        // The display was shown at each of those refreshes.
        assert!((0..1000).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            *lock(&screen.0) == 3
        }));
    }

    /// Counts the frames it is shown.
    #[derive(Debug, Default)]
    struct Seen(Mutex<usize>);

    impl Screen for Seen {
        fn when_turned(&self, _: Box<dyn Fn(Turn) + Send + Sync>) {}

        fn show(&self, _: Frame, _: (usize, usize), _: Turn) {
            *lock(&self.0) += 1;
        }

        fn light(&self, _: bool) {}

        fn hertz(&self) -> u16 {
            60
        }
    }

    #[test]
    fn a_buffer_is_sent_whole_once_and_then_named() {
        let layers = Layers::default();
        let _held = layers.add(None, 0);
        let mut state = State::default();
        let refresh = |state: &mut State, buffer, forgotten| {
            state.waiting.push_back(Transaction {
                forgotten,
                ..with(vec![shows(buffer)])
            });
            state.refresh(TIME, PERIOD, &layers);
            state.scene.flatten(0, 9.0, 9.0).len()
        };
        let picture = Arc::new(Picture::test(2, 2, &[u32::MAX; 4]));
        let whole = Buffer {
            picture: Some(picture),
            ..buffer(5, 1)
        };
        assert_eq!(refresh(&mut state, whole, Vec::new()), 1);
        assert_eq!(refresh(&mut state, buffer(6, 2), Vec::new()), 0, "unknown");
        assert_eq!(refresh(&mut state, buffer(5, 3), Vec::new()), 1, "known");
        // Forgotten, it is still shown, and then no more.
        assert_eq!(refresh(&mut state, buffer(5, 4), vec![5]), 1);
        assert_eq!(refresh(&mut state, buffer(5, 5), Vec::new()), 0);
    }

    #[test]
    fn layers_go_once_nothing_can_show_them() {
        let layers = Layers::default();
        let (outer, outer_handle) = layers.add(None, 0).unwrap();
        let (inner, inner_handle) = layers.add(Some(&outer_handle), 0).unwrap();
        let picture = Some(Arc::new(Picture::test(2, 2, &[u32::MAX; 4])));
        let mut state = State::default();
        let shown = Change {
            layer: inner,
            window: Some(Some(WindowInfo::with_token(40))),
            ..shows(Buffer {
                picture,
                ..buffer(5, 1)
            })
        };
        let refresh = |state: &mut State, sent: Vec<Transaction>| {
            state.waiting.extend(sent);
            let news = state.refresh(TIME, PERIOD, &layers);
            let calls: Vec<_> = news.calls.iter().map(|&(to, code, _)| (to, code)).collect();
            let there = [outer, inner].map(|id| state.scene.size_of(id).is_some());
            (calls, news.done, news.let_go, there)
        };
        let nothing = |there| (vec![], vec![], false, there);
        let told = refresh(&mut state, vec![with(vec![shown])]);
        assert_eq!(told, (vec![], vec![30], false, [true; 2]));
        // It is still shown, as it is in one that a program has.
        drop(inner_handle);
        assert_eq!(refresh(&mut state, vec![]), nothing([true; 2]));
        // A change that waits puts another in the first.
        drop(outer_handle);
        let shows_twice = || {
            let pressed = Place {
                flags: ENABLE_BACKPRESSURE,
                mask: ENABLE_BACKPRESSURE,
                ..Place::default()
            };
            let named = |frame, parent| {
                let mut change = shows(buffer(frame, frame));
                (change.layer, change.what) = (9, FLAGS_CHANGED);
                change.place = Place { parent, ..pressed };
                let mut sent = with(vec![change]);
                sent.token = None;
                sent
            };
            vec![named(1, None), named(2, Some(outer))]
        };
        let (_, _, let_go, there) = refresh(&mut state, shows_twice());
        assert_eq!((let_go, there, state.waiting.len()), (false, [true; 2], 1));
        // Then both go, with the buffer and the window.
        let (calls, mut done, let_go, there) = refresh(&mut state, vec![]);
        done.sort_unstable();
        assert_eq!(calls, [(20, 2), (20, 2)]);
        assert_eq!((done, let_go), (vec![20, 20, 40], true));
        assert_eq!(there, [false; 2]);
        assert!(state.windows.is_empty() && state.dead.is_empty());
        assert!(!state.layers.contains_key(&inner));
        assert_eq!(refresh(&mut state, vec![]), nothing([false; 2]));
        // What was in it is known until its process ends.
        state.forget_pictures(&HashSet::from([SENDER.pid]));
        assert!(state.pictures.contains_key(&5));
        state.forget_pictures(&HashSet::from([0]));
        assert!(state.pictures.is_empty());
    }

    #[test]
    fn a_transaction_with_no_token_holds_no_other() {
        let mut state = State::default();
        let pressed = |frame| Change {
            what: ALL,
            place: Place {
                flags: ENABLE_BACKPRESSURE,
                mask: ENABLE_BACKPRESSURE,
                ..Place::default()
            },
            ..shows(buffer(frame, frame))
        };
        let mut all: Vec<_> = [1, 2].map(|frame| with(vec![pressed(frame)])).into();
        all.push(Transaction {
            listeners: vec![listener(50, 1)],
            ..Transaction::default()
        });
        for sent in &mut all {
            sent.token = None;
        }
        let (calls, _) = refresh(&mut state, all);
        assert_eq!((calls, state.waiting.len()), (vec![(50, 1)], 1));
    }

    #[test]
    fn a_picture_waits_until_its_asker_is_known() {
        let mut state = State::default();
        let mut ask = |uid| {
            let asked = Asked {
                what: Err(-2),
                listener: Some(uid),
            };
            state.asked.push((uid, asked));
        };
        for uid in [1000, 10117, 10118] {
            ask(uid);
        }
        let due = |state: &mut State| {
            let due = state.pictures_due((4, 4)).into_iter();
            due.map(|(listener, picture)| (listener, picture.unwrap_err()))
                .collect::<Vec<_>>()
        };
        assert_eq!(due(&mut state), [(1000, -2)]);
        state.may.insert(10117, None);
        assert_eq!(due(&mut state), []);
        state.may.insert(10118, Some(May::default()));
        assert_eq!(due(&mut state), [(10118, -2)]);
        assert_eq!(state.asked.len(), 1);
    }

    #[test]
    fn the_display_stays_turned_until_it_is_turned_again() {
        let mut state = State::default();
        let layers = Layers::default();
        layers.listen(50);
        let mut refresh = |turn: Option<i32>| {
            let turn = turn.and_then(Turn::from_rotation);
            state.waiting.push_back(Transaction {
                turn,
                ..with(vec![])
            });
            let mut news = state.refresh(TIME, PERIOD, &layers);
            let displays = state.displays((100, 200), &[]);
            state.tell_windows(&mut news, &layers, displays, TIME);
            (state.turn.rotation(), news.calls.len())
        };
        // Who listens to windows is told of each turn.
        assert_eq!(refresh(None), (0, 1));
        assert_eq!(refresh(Some(1)), (1, 1));
        assert_eq!(refresh(None), (1, 0));
        assert_eq!(refresh(Some(3)), (3, 1));
    }

    /// The display's part of a transaction: the token of `display`, what
    /// changes, the stack and the rotation.
    fn of_display(token: &Arc<dyn HostService>, what: i32, stack: i32, turn: i32) -> Sent {
        let mut sent = Sent::default();
        sent.p.interface_token("android.ui.ISurfaceComposer");
        sent.words(6).parcelable(10).binder(None).words(2).i32(1);
        let at = sent.p.data().len();
        sent.objects.services.push((at, Arc::clone(token)));
        sent.binder(None).binder(None).i32(what).words(1).i32(stack);
        sent.i32(turn).words(10);
        // No layers, focus, listeners, buffers, merged ones and callbacks.
        sent.i32(0).i32(0).i32(0).i32(0).i32(0).i32(1).i32(0);
        sent
    }

    #[test]
    fn a_second_display_is_shown_with_its_own_layers() {
        let layers = Arc::new(Layers::default());
        let displays = Arc::new(Displays::default());
        let screen = Arc::new(Last::default());
        let desk = Display {
            width: 30,
            height: 20,
            ..HEADLESS
        };
        displays.add(desk, screen.clone());
        let other = Arc::clone(&displays.others()[0]);
        let service = Transactions::new(
            layers,
            Arc::clone(&displays),
            Vsync::new(1, 5_000_000),
            None,
            (4, 1),
        );
        let composer = &service.composer;
        let send = |token: &Arc<dyn HostService>, what, stack, turn| {
            let sent = of_display(token, what, stack, turn);
            let reply = service.call_with_objects(8, sent.p.data(), &sent.objects, SENDER);
            assert!(reply.is_ok());
            // Now, not at the refresh the thread waits for.
            composer.refresh(1);
        };
        let first = Arc::clone(displays.first());
        let placed = || {
            other
                .placed()
                .map(|placed| (placed.stack, placed.turn.rotation()))
        };
        send(other.token(), STACK_CHANGED | PROJECTION_CHANGED, 5, 1);
        assert_eq!(placed(), Some((5, 1)));
        assert_eq!(*lock(&screen.0), Some(((30, 20), 1)));
        assert_eq!(lock(&composer.state).turn, Turn::default(), "the first's");
        // Only what changes does.
        send(other.token(), 8, 9, 3);
        assert_eq!(placed(), Some((5, 1)));
        send(&first, STACK_CHANGED | PROJECTION_CHANGED, 0, 3);
        assert_eq!(
            (placed(), lock(&composer.state).turn.rotation()),
            (Some((5, 1)), 3)
        );
        // Both are what windows are on.
        let on = lock(&composer.state).displays((4, 1), &displays.others());
        assert_eq!(on.iter().map(|on| on.stack).collect::<Vec<_>>(), [0, 5]);
        // One that is to show what the first does shows nothing.
        send(other.token(), STACK_CHANGED, 0, 0);
        assert_eq!(placed(), None);
        assert_eq!(*lock(&screen.0), Some(((30, 20), 0)));
        // What one that is gone was to change is not the first's.
        displays.remove(other.id);
        send(other.token(), STACK_CHANGED | PROJECTION_CHANGED, 5, 1);
        assert_eq!((placed(), lock(&composer.state).turn.rotation()), (None, 3));
    }

    /// Keeps the size and the turn of the frame it was shown last.
    #[derive(Debug, Default)]
    struct Last(Mutex<Option<((usize, usize), i32)>>);

    impl Screen for Last {
        fn when_turned(&self, _: Box<dyn Fn(Turn) + Send + Sync>) {}

        fn show(&self, _: Frame, size: (usize, usize), turn: Turn) {
            *lock(&self.0) = Some((size, turn.rotation()));
        }

        fn light(&self, _: bool) {}

        fn hertz(&self) -> u16 {
            60
        }
    }

    #[test]
    fn who_listens_is_told_where_the_windows_are() {
        let layers = Layers::default();
        let _held = [layers.add(None, 0), layers.add(None, 0)];
        let mut state = State::default();
        let window = WindowInfo::with_token;
        // At a refresh: the calls, each to whom and with which code, and the
        // handles let go of.
        let refresh = |state: &mut State, transaction| {
            state.waiting.push_back(transaction);
            let mut news = state.refresh(TIME, PERIOD, &layers);
            let displays = state.displays((4, 4), &[]);
            state.tell_windows(&mut news, &layers, displays, TIME);
            let calls: Vec<_> = news.calls.iter().map(|&(to, code, _)| (to, code)).collect();
            (calls, news.done)
        };
        let changes = |layer, window| Transaction {
            changes: vec![Change {
                layer,
                window: Some(window),
                ..Change::default()
            }],
            ..Transaction::default()
        };
        let none = || Transaction::default();
        let told = refresh(&mut state, changes(1, Some(window(40))));
        assert_eq!(told, (vec![], vec![]), "nobody listens");
        // One who comes is told what there is, and then only what is new.
        layers.listen(50);
        assert_eq!(refresh(&mut state, none()).0, [(50, 1)]);
        assert_eq!(refresh(&mut state, none()).0, []);
        layers.listen(51);
        assert_eq!(refresh(&mut state, none()).0, [(50, 1), (51, 1)]);
        let told = refresh(&mut state, changes(2, Some(window(41))));
        assert_eq!(told, (vec![(50, 1), (51, 1)], vec![]));
        // What a window had is let go of as it is another, or none.
        let told = refresh(&mut state, changes(1, Some(window(42))));
        assert_eq!(told, (vec![(50, 1), (51, 1)], vec![40]));
        let told = refresh(&mut state, changes(1, None));
        assert_eq!(told, (vec![(50, 1), (51, 1)], vec![42]));
        // Who wants to know that it is so is told after them.
        let mut last = changes(2, None);
        last.reported = vec![60];
        let told = refresh(&mut state, last);
        assert_eq!(told, (vec![(50, 1), (51, 1), (60, 1)], vec![41, 60]));
        // One who goes is told no more, and let go of.
        layers.listen_no_more(50);
        assert_eq!(refresh(&mut state, none()), (vec![], vec![50]));
        let told = refresh(&mut state, changes(1, Some(window(43))));
        assert_eq!(told, (vec![(51, 1)], vec![]));
    }

    #[test]
    fn the_window_to_have_the_keyboard_waits_for_the_input_service() {
        let layers = Arc::new(Layers::default());
        let service = Transactions::new(
            layers,
            Arc::default(),
            Vsync::new(1, 5_000_000),
            None,
            (4, 1),
        );
        let composer = &service.composer;
        let focus = |token: u32| {
            let mut sent = Sent::default();
            sent.i32(56).binder(Some(token)).string("a").words(3);
            let objects = sent.objects;
            let mut data = Reader::new(sent.p.data());
            Focus::read(&mut data, &|at| objects.binder(at)).unwrap()
        };
        let mut state = State::default();
        let tell = |state: &mut State, tokens: &[u32]| {
            let mut news = News::default();
            for &token in tokens {
                let transaction = Transaction {
                    focus: vec![focus(token)],
                    ..Transaction::default()
                };
                let mut told = BTreeMap::new();
                state.apply(transaction, &composer.layers, &mut news, &mut told);
            }
            let displays = state.displays((4, 1), &[]);
            state.tell_windows(&mut news, &composer.layers, displays, TIME);
            let calls: Vec<_> = news.calls.iter().map(|&(to, code, _)| (to, code)).collect();
            (calls, news.done)
        };
        // Only the last one asked for matters.
        assert_eq!(tell(&mut state, &[43, 44]), (vec![], vec![43]));
        state.input = Some(70);
        assert_eq!(tell(&mut state, &[]), (vec![(70, 3)], vec![44]));
        assert_eq!(tell(&mut state, &[]), (vec![], vec![]), "once");
        assert_eq!(tell(&mut state, &[45]), (vec![(70, 3)], vec![45]));
        composer.input_service(71);
        assert_eq!(lock(&composer.state).input, Some(71));
        // It is asked for once, at the first refresh.
        assert!((0..1000).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            composer.asked.load(Ordering::Relaxed)
        }));
    }
}
