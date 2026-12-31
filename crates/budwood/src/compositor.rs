//! Android's compositor, answered by budwood.
//!
//! On a device SurfaceFlinger composes the screen, through the GPU and the
//! display HAL, and tells the framework what displays there are. budwood
//! has neither, and a program's window is a macOS window, which macOS
//! composes: so budwood answers the compositor's interface itself
//! (`android.gui.ISurfaceComposer`, as `SurfaceFlingerAIDL`), and
//! describes each [`Display`] to DisplayManager: the first, and those that
//! come and go ([`crate::displays`]).
//!
//! - The displays: each one's ID and token, its static and dynamic information
//!   (one mode), and the mode specs DisplayManager wants before it takes a
//!   display as its default.
//! - Its stats: the time between refreshes, which Vulkan's loader needs for
//!   a swapchain, and when the last one was.
//! - Display event connections, whose channel is a socket pair, as on a
//!   device. Each is told of the display's refreshes when it asks
//!   ([`crate::vsync`]), and when a display comes, goes or changes.
//! - Client connections (`ISurfaceComposerClient`), which make layers:
//!   each has a handle and its own ID. A copy of a layer shows what that
//!   does; one of a display stays empty.
//! - Transactions, which libgui sends to the older `ISurfaceComposer`
//!   (as `SurfaceFlinger`): applied and answered ([`crate::transactions`]).
//! - Listeners for region sampling, FPS, tunnel mode and HDR layers are
//!   accepted, and never called: nothing is sampled or counted, no layer
//!   is tunnelled, and none is HDR.
//! - The overlay properties, which say what buffers the display can show
//!   without the GPU's help: plain sRGB ones, as nothing composes any
//!   other yet. An app's renderer asks for them before it draws.
//! - The composition preference, the colours and format that buffers do best
//!   to have: plain sRGB too, and Display P3 for wide colours. An app's
//!   renderer stops the app if it cannot have it.
//! - The display's power: the window is dark while Android has it off.
//! - Pictures of the display and of layers (`capture`).
//! - Boot display modes and brightness are unsupported; every other call
//!   is an unsupported operation.
//!
//! Codes are the order of the interface's methods, as the image's
//! `libgui.so` sends them; layouts are its parcelables'. A structured
//! parcelable gives its size, and its reader takes the fields left out as
//! their defaults, so the replies give only the fields up to the last one
//! that matters.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, HostService, Objects, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{EX_UNSUPPORTED_OPERATION, Parcel, Reader};
use lx::fs::{Description, SocketType, Ucred, UnixSocket};

use crate::apps::Apps;
use crate::capture;
use crate::displays::{Displays, Named, Other};
use crate::scene::Screen;
use crate::sensors::Sensors;
use crate::transactions::{Composer, Transactions};
use crate::vsync::{Connection, Vsync};

/// What has Android let apps use wide colours.
pub const PROPERTIES: &[(&str, &str)] = &[("ro.surface_flinger.has_wide_color_display", "true")];

/// The compositor's name in servicemanager.
pub const NAME: &str = "SurfaceFlingerAIDL";
/// The name of its older interface, which takes transactions.
pub const TRANSACTIONS_NAME: &str = "SurfaceFlinger";

/// `ISurfaceComposer`'s calls budwood answers.
const BOOT_FINISHED: u32 = 1;
const CREATE_DISPLAY_EVENT_CONNECTION: u32 = 2;
const CREATE_CONNECTION: u32 = 3;
const GET_PHYSICAL_DISPLAY_IDS: u32 = 6;
const GET_PHYSICAL_DISPLAY_TOKEN: u32 = 7;
const SET_POWER_MODE: u32 = 9;
const GET_DISPLAY_STATS: u32 = 10;
const GET_STATIC_DISPLAY_INFO: u32 = 12;
const GET_DYNAMIC_DISPLAY_INFO_FROM_ID: u32 = 13;
const GET_DYNAMIC_DISPLAY_INFO_FROM_TOKEN: u32 = 14;
const GET_BOOT_DISPLAY_MODE_SUPPORT: u32 = 19;
const GET_COMPOSITION_PREFERENCE: u32 = 34;
const GET_DESIRED_DISPLAY_MODE_SPECS: u32 = 47;
const GET_DISPLAY_BRIGHTNESS_SUPPORT: u32 = 48;
const IS_WIDE_COLOR_DISPLAY: u32 = 39;
/// The listeners' registrations: region sampling, FPS, tunnel mode and
/// HDR layer information, each added and then removed.
const ADD_REGION_SAMPLING_LISTENER: u32 = 40;
const REMOVE_REGION_SAMPLING_LISTENER: u32 = 41;
const ADD_FPS_LISTENER: u32 = 42;
const REMOVE_FPS_LISTENER: u32 = 43;
const ADD_TUNNEL_MODE_ENABLED_LISTENER: u32 = 44;
const REMOVE_TUNNEL_MODE_ENABLED_LISTENER: u32 = 45;
const ADD_HDR_LAYER_INFO_LISTENER: u32 = 50;
const REMOVE_HDR_LAYER_INFO_LISTENER: u32 = 51;
/// Who is to be told where the windows are.
const ADD_WINDOW_INFOS_LISTENER: u32 = 66;
const REMOVE_WINDOW_INFOS_LISTENER: u32 = 67;
const GET_OVERLAY_SUPPORT: u32 = 68;
/// Its last call: `removeActivePictureListener`.
const LAST_CALL: u32 = 76;

/// `ISurfaceComposerClient`'s.
const CREATE_SURFACE: u32 = 1;
const MIRROR_SURFACE: u32 = 4;
const MIRROR_DISPLAY: u32 = 5;
/// Its last call: `getSchedulingPolicy`.
const LAST_CLIENT_CALL: u32 = 6;
/// The flags a layer may be made with: `eHidden`, `eNoColorFill`, and the
/// kinds, of which only `eFXSurfaceEffect` has a colour.
const HIDDEN: i32 = 0x4;
const NO_COLOR_FILL: i32 = 0x4000;
const FX_SURFACE_MASK: i32 = 0xf_0000;
const FX_SURFACE_EFFECT: i32 = 0x2_0000;

/// `IDisplayEventConnection`'s.
const STEAL_RECEIVE_CHANNEL: u32 = 1;
const SET_VSYNC_RATE: u32 = 2;
const REQUEST_NEXT_VSYNC: u32 = 3;
const GET_LATEST_VSYNC_EVENT_DATA: u32 = 4;
/// Its last call: `getSchedulingPolicy`.
const LAST_EVENT_CALL: u32 = 5;

/// The first display's physical ID.
pub(crate) const DISPLAY_ID: i64 = 1;
/// `DisplayConnectionType`'s `INTERNAL`, for the first, and `EXTERNAL`.
const INTERNAL: i32 = 0;
const EXTERNAL: i32 = 1;
/// `Rotation.ROTATION_0`.
const ROTATION_0: i32 = 0;
/// `ColorMode.NATIVE`, `ColorMode.SRGB` and `ColorMode.DISPLAY_P3`.
const NATIVE: i32 = 0;
const SRGB: i32 = 7;
const DISPLAY_P3: i32 = 9;
/// The first display's one mode, and the group of every display's.
const MODE: i32 = 0;
/// `HAL_PIXEL_FORMAT_RGBA_8888`.
const RGBA_8888: i32 = 1;
/// The parts of the sRGB dataspace: `HAL_DATASPACE_STANDARD_BT709`,
/// `HAL_DATASPACE_TRANSFER_SRGB` and `HAL_DATASPACE_RANGE_FULL`.
const STANDARD_BT709: i32 = 1 << 16;
/// `HAL_DATASPACE_STANDARD_DCI_P3`, Display P3's.
const STANDARD_DCI_P3: i32 = 10 << 16;
const TRANSFER_SRGB: i32 = 2 << 22;
const RANGE_FULL: i32 = 1 << 27;
/// The density `1.0` stands for, in dots per inch.
const DENSITY_MEDIUM: f32 = 160.0;
/// SurfaceFlinger's user, who the event channel's sockets belong to.
const AID_SYSTEM: u32 = 1000;

/// A display, as budwood describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    /// Its size in pixels.
    pub width: i32,
    /// Its height in pixels.
    pub height: i32,
    /// Its density, in dots per inch.
    pub dpi: u16,
    /// Its refresh rate, in hertz.
    pub hertz: u16,
}

/// The display budwood describes when there is no window: a phone's
/// portrait screen.
pub const HEADLESS: Display = Display {
    width: 1080,
    height: 2400,
    dpi: 420,
    hertz: 60,
};

impl Display {
    /// Nanoseconds between two refreshes.
    fn period(self) -> i64 {
        1_000_000_000 / i64::from(self.hertz)
    }

    /// Its `StaticDisplayInfo`, connected as `connection` says.
    fn write_static(self, connection: i32, p: &mut Parcel) {
        p.i32(connection)
            // No `DeviceProductInfo`: there is no EDID.
            .i32(0)
            .f32(f32::from(self.dpi) / DENSITY_MEDIUM)
            // Secure: nothing it shows is seen elsewhere.
            .bool(true)
            .i32(ROTATION_0);
    }

    /// Its one `DisplayMode`, with `id`.
    fn write_mode(self, id: i32, p: &mut Parcel) {
        let hertz = f32::from(self.hertz);
        p.i32(id).i32(1).parcelable(|size| {
            size.i32(self.width).i32(self.height);
        });
        p.f32(f32::from(self.dpi))
            .f32(f32::from(self.dpi))
            // No HDR types.
            .i32(0)
            .f32(hertz)
            .f32(hertz)
            // The app's and SurfaceFlinger's vsync offsets, then the
            // presentation deadline: a frame is due a period on.
            .i64(0)
            .i64(0)
            .i64(self.period())
            .i32(MODE);
    }

    /// Its `DynamicDisplayInfo`, with its mode's ID.
    fn write_dynamic(self, mode: i32, p: &mut Parcel) {
        // One mode, present.
        p.i32(1).i32(1).parcelable(|p| self.write_mode(mode, p));
        p.i32(mode)
            .f32(f32::from(self.hertz))
            // Its color modes, and the active one: the native one, which shows
            // each layer as it says.
            .i32(3)
            .i32(NATIVE)
            .i32(SRGB)
            .i32(DISPLAY_P3)
            .i32(NATIVE);
    }

    /// Its `DisplayStatInfo`: the last vsync's time, and the period.
    fn write_stats(self, vsync: &Vsync, p: &mut Parcel) {
        p.i64(vsync.last_time().cast_signed()).i64(self.period());
    }

    /// Its `DisplayModeSpecs`: its mode, at its rate.
    fn write_specs(self, mode: i32, p: &mut Parcel) {
        let hertz = f32::from(self.hertz);
        // `RefreshRateRanges`: the physical and render ranges.
        let ranges = |p: &mut Parcel| {
            p.i32(1).parcelable(|ranges| {
                for _ in 0..2 {
                    ranges.i32(1).parcelable(|range| {
                        range.f32(hertz).f32(hertz);
                    });
                }
            });
        };
        // No group switching.
        p.i32(mode).bool(false);
        // The primary ranges, then the app's.
        ranges(p);
        ranges(p);
        // No idle screen refresh rate config.
        p.i32(0);
    }
}

/// The `OverlayProperties` of every display: one combination, 8-bit sRGB,
/// no mixing of colour spaces, and no lookup tables.
fn write_overlay_properties(p: &mut Parcel) {
    // One combination: its formats, standards, transfers and ranges.
    p.i32(1).i32(1).parcelable(|p| {
        for only in [RGBA_8888, STANDARD_BT709, TRANSFER_SRGB, RANGE_FULL] {
            p.i32(1).i32(only);
        }
    });
    p.bool(false);
    // A null array of lookup tables' properties.
    p.i32(-1);
}

/// The `CompositionPreference`: 8-bit sRGB by default, and 8-bit Display P3 for
/// wide colour gamuts, as windows have no more bits.
fn write_composition_preference(p: &mut Parcel) {
    for standard in [STANDARD_BT709, STANDARD_DCI_P3] {
        p.i32(standard | TRANSFER_SRGB | RANGE_FULL).i32(RGBA_8888);
    }
}

/// A reply with no exception, and then, present, the parcelable `write`
/// writes.
fn present(write: impl FnOnce(&mut Parcel)) -> Result<Parcel, i32> {
    let mut reply = Parcel::new();
    reply.no_exception().i32(1).parcelable(write);
    Ok(reply)
}

/// `HWC_POWER_MODE_OFF`. The others show something, if only a dim clock.
const POWER_OFF: i32 = 0;

/// The mode in `setPowerMode(display, mode)`'s parcel.
fn power_mode(data: &[u8]) -> Option<i32> {
    /// A `flat_binder_object`, and its stability.
    const BINDER: usize = 24 + 4;
    let mut args = Reader::new(data);
    args.interface_token()?;
    args.skip(BINDER)?;
    args.i32()
}

/// What a call in the interface that is not answered gives.
fn unsupported(code: u32, last: u32) -> Result<Parcel, i32> {
    if code > last {
        return Err(UNKNOWN_TRANSACTION);
    }
    let mut reply = Parcel::new();
    reply.exception(
        EX_UNSUPPORTED_OPERATION,
        "budwood's display has no such feature",
    );
    Ok(reply)
}

/// A `CreateSurfaceResult`: the layer's handle, its ID, its name as
/// SurfaceFlinger makes it unique, and no transform hint.
fn created(id: i32, handle: Arc<dyn HostService>, name: &str) -> Result<Parcel, i32> {
    present(|p| {
        p.service(handle)
            .i32(id)
            .string(Some(&format!("{name}#{id}")))
            .i32(0);
    })
}

/// `ISurfaceComposer`.
#[derive(Debug)]
pub struct Compositor {
    display: Display,
    /// Which others there are, and the tokens of all.
    displays: Arc<Displays>,
    /// The layers made, through every client.
    layers: Arc<Layers>,
    vsync: Arc<Vsync>,
    /// Whom those told of windows answer.
    publisher: Arc<dyn HostService>,
    /// What puts the layers on the display.
    composer: OnceLock<Arc<Composer>>,
}

impl Compositor {
    /// The compositor, with `display` its first display.
    pub fn new(display: Display) -> Self {
        Self {
            display,
            displays: Arc::default(),
            layers: Arc::default(),
            publisher: Arc::new(Publisher),
            composer: OnceLock::new(),
            vsync: Vsync::new(DISPLAY_ID, display.period().unsigned_abs()),
        }
    }

    /// Has `sensors` tell how the display the user looks at is turned.
    pub fn move_with(&self, sensors: Arc<Sensors>) {
        self.displays.move_with(sensors);
    }

    /// The displays besides the first.
    pub fn displays(&self) -> &Arc<Displays> {
        &self.displays
    }

    /// What puts apps on displays of their own, once there is what
    /// [`Compositor::transactions`] makes.
    pub fn apps(&self) -> Option<Apps> {
        let composer = self.composer.get()?;
        Some(Apps::new(composer, Arc::clone(&self.displays)))
    }

    /// Its older interface, for the same layers and displays. What is on the
    /// first is shown on `screen`, if there is one.
    pub fn transactions(&self, screen: Option<Arc<dyn Screen>>) -> Transactions {
        let size = (self.display.width, self.display.height);
        let transactions = Transactions::new(
            Arc::clone(&self.layers),
            Arc::clone(&self.displays),
            Arc::clone(&self.vsync),
            screen,
            size,
        );
        // There is one, which main makes once.
        let _ = self.composer.set(Arc::clone(transactions.composer()));
        transactions
    }
}

/// The display a call means: one of those that give its ID or its token first.
fn named(displays: &Displays, code: u32, data: &[u8], objects: &Objects) -> Named {
    let mut args = Reader::new(data);
    if args.interface_token().is_none() {
        return Named::First;
    }
    match code {
        GET_PHYSICAL_DISPLAY_TOKEN | GET_STATIC_DISPLAY_INFO | GET_DYNAMIC_DISPLAY_INFO_FROM_ID => {
            args.i64().map_or(Named::First, |id| displays.with_id(id))
        }
        GET_DYNAMIC_DISPLAY_INFO_FROM_TOKEN
        | SET_POWER_MODE
        | GET_DISPLAY_STATS
        | GET_DESIRED_DISPLAY_MODE_SPECS => displays.at(objects, args.at()),
        _ => Named::First,
    }
}

/// Answers a call that means `other`.
fn call_other(other: &Other, vsync: &Vsync, code: u32, data: &[u8]) -> Result<Parcel, i32> {
    let (display, mode) = other.now();
    match code {
        GET_PHYSICAL_DISPLAY_TOKEN => Parcel::ok(|r| {
            r.service(Arc::clone(other.token()));
        }),
        GET_STATIC_DISPLAY_INFO => present(|p| display.write_static(EXTERNAL, p)),
        GET_DESIRED_DISPLAY_MODE_SPECS => present(|p| display.write_specs(mode, p)),
        GET_DISPLAY_STATS => present(|p| display.write_stats(vsync, p)),
        SET_POWER_MODE => {
            let on = power_mode(data).ok_or(BAD_VALUE)? != POWER_OFF;
            other.screen.light(on);
            Parcel::ok(|_| {})
        }
        _ => present(|p| display.write_dynamic(mode, p)),
    }
}

impl HostService for Compositor {
    fn descriptor(&self) -> &str {
        "android.gui.ISurfaceComposer"
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        match named(&self.displays, code, data, objects) {
            Named::First => {}
            Named::Other(other) => return call_other(&other, &self.vsync, code, data),
            // Android hears that it went, if it has not yet.
            Named::Gone if code == GET_PHYSICAL_DISPLAY_TOKEN => {
                return Parcel::ok(|r| {
                    r.null_binder();
                });
            }
            Named::Gone => return Err(BAD_VALUE),
        }
        if let Some(composer) = self.composer.get() {
            if (capture::DISPLAY..=capture::LAYERS).contains(&code) {
                return composer.capture(code, data, objects, sender);
            }
            // Whether it may have pictures takes a while to find out.
            if code == CREATE_CONNECTION {
                composer.may(sender);
            }
        }
        let binders: Vec<u32> = objects.binders.iter().map(|&(_, handle)| handle).collect();
        self.call_with_binders(code, data, &binders, sender)
    }

    fn call_with_binders(
        &self,
        code: u32,
        data: &[u8],
        binders: &[u32],
        sender: Sender,
    ) -> Result<Parcel, i32> {
        match (code, binders) {
            // `WindowInfosListenerInfo`: its number, and whom it tells that it
            // got the news.
            (ADD_WINDOW_INFOS_LISTENER, &[listener]) => {
                let number = self.layers.listen(listener);
                let mut reply = present(|p| {
                    p.i64(number).service(Arc::clone(&self.publisher));
                })?;
                reply.keep(listener);
                Ok(reply)
            }
            (REMOVE_WINDOW_INFOS_LISTENER, &[listener]) => {
                self.layers.listen_no_more(listener);
                Parcel::ok(|_| {})
            }
            _ => self.call(code, data, sender),
        }
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        let display = self.display;
        match code {
            // There is no boot animation to end. WindowManager asks again and
            // again until this succeeds, and Android boots no further.
            BOOT_FINISHED => Parcel::ok(|_| {}),
            CREATE_DISPLAY_EVENT_CONNECTION => Parcel::ok(|r| {
                let connection = Arc::default();
                self.displays.watch(&connection);
                r.service(Arc::new(EventConnection {
                    vsync: Arc::clone(&self.vsync),
                    connection,
                }));
            }),
            CREATE_CONNECTION => Parcel::ok(|r| {
                r.service(Arc::new(Client {
                    layers: Arc::clone(&self.layers),
                }));
            }),
            GET_PHYSICAL_DISPLAY_IDS => Parcel::ok(|r| {
                let others = self.displays.others();
                let count = i32::try_from(1 + others.len()).expect("few displays");
                r.i32(count).i64(DISPLAY_ID);
                for other in others {
                    r.i64(other.id);
                }
            }),
            GET_PHYSICAL_DISPLAY_TOKEN => Parcel::ok(|r| {
                r.service(Arc::clone(self.displays.first()));
            }),
            SET_POWER_MODE => {
                let on = power_mode(data).ok_or(BAD_VALUE)? != POWER_OFF;
                if let Some(screen) = self.composer.get().and_then(|c| c.screen()) {
                    screen.light(on);
                }
                Parcel::ok(|_| {})
            }
            GET_DISPLAY_STATS => present(|p| display.write_stats(&self.vsync, p)),
            GET_STATIC_DISPLAY_INFO => present(|p| display.write_static(INTERNAL, p)),
            GET_DYNAMIC_DISPLAY_INFO_FROM_ID | GET_DYNAMIC_DISPLAY_INFO_FROM_TOKEN => {
                present(|p| display.write_dynamic(MODE, p))
            }
            GET_DESIRED_DISPLAY_MODE_SPECS => present(|p| display.write_specs(MODE, p)),
            GET_COMPOSITION_PREFERENCE => present(write_composition_preference),
            GET_OVERLAY_SUPPORT => present(write_overlay_properties),
            ADD_REGION_SAMPLING_LISTENER
            | REMOVE_REGION_SAMPLING_LISTENER
            | ADD_FPS_LISTENER
            | REMOVE_FPS_LISTENER
            | ADD_TUNNEL_MODE_ENABLED_LISTENER
            | REMOVE_TUNNEL_MODE_ENABLED_LISTENER
            | ADD_HDR_LAYER_INFO_LISTENER
            | REMOVE_HDR_LAYER_INFO_LISTENER => Parcel::ok(|_| {}),
            IS_WIDE_COLOR_DISPLAY => Parcel::ok(|r| {
                r.bool(true);
            }),
            GET_BOOT_DISPLAY_MODE_SUPPORT | GET_DISPLAY_BRIGHTNESS_SUPPORT => Parcel::ok(|r| {
                r.bool(false);
            }),
            _ => unsupported(code, LAST_CALL),
        }
    }
}

/// The layers: the handles that programs have.
#[derive(Debug, Default)]
pub(crate) struct Layers(Mutex<Made>);

#[derive(Debug, Default)]
struct Made {
    /// Those who are told of windows, and how many there ever were.
    listeners: Vec<(u32, i64)>,
    listened: i64,
    /// Those who no longer are, for each time they were ([`Layers::take_gone`]).
    gone: Vec<u32>,
    /// By the layers' IDs. A layer whose handle no program has any more is not
    /// here, or soon will not be ([`Layers::take_dead`]).
    handles: BTreeMap<i32, Weak<dyn HostService>>,
    /// How many layers were made so far. The last has that ID.
    made: i32,
    /// Those nobody asked about yet ([`Layers::take_new`]).
    new: Vec<NewLayer>,
}

/// A layer as it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NewLayer {
    pub(crate) id: i32,
    pub(crate) parent: Option<i32>,
    pub(crate) hidden: bool,
    /// Whether it has a colour of its own to show.
    pub(crate) color: bool,
    /// The layer it shows a copy of, if it was made for that. It is nowhere
    /// until it is put in another.
    pub(crate) copies: Option<i32>,
}

impl Made {
    /// Adds `new`, and gives its handle.
    fn keep(&mut self, new: NewLayer) -> Arc<dyn HostService> {
        let handle: Arc<dyn HostService> = Arc::new(Token);
        self.handles.insert(new.id, Arc::downgrade(&handle));
        self.new.push(new);
        handle
    }

    fn id_of(&self, service: &Arc<dyn HostService>) -> Option<i32> {
        let is_its = |handle: &Weak<_>| std::ptr::addr_eq(handle.as_ptr(), Arc::as_ptr(service));
        let mut handles = self.handles.iter();
        handles.find_map(|(&id, handle)| is_its(handle).then_some(id))
    }
}

impl Layers {
    fn lock(&self) -> MutexGuard<'_, Made> {
        // Every update leaves the list consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new layer, in the one with handle `parent` if in any, made with
    /// `flags`: its ID, and its handle. A parent that is no layer is refused.
    pub(crate) fn add(
        &self,
        parent: Option<&Arc<dyn HostService>>,
        flags: i32,
    ) -> Option<(i32, Arc<dyn HostService>)> {
        let mut layers = self.lock();
        let parent = match parent {
            Some(parent) => Some(layers.id_of(parent)?),
            None => None,
        };
        layers.made = layers.made.checked_add(1).expect("fewer layers");
        let new = NewLayer {
            id: layers.made,
            parent,
            hidden: flags & HIDDEN != 0,
            color: flags & FX_SURFACE_MASK == FX_SURFACE_EFFECT && flags & NO_COLOR_FILL == 0,
            copies: None,
        };
        Some((new.id, layers.keep(new)))
    }

    /// A new layer that shows what the one with handle `of` does, with those in
    /// it, as that changes: its ID, and its handle. Of what is no layer it
    /// shows nothing.
    fn copy(&self, of: Option<&Arc<dyn HostService>>) -> (i32, Arc<dyn HostService>) {
        let mut layers = self.lock();
        layers.made = layers.made.checked_add(1).expect("fewer layers");
        let new = NewLayer {
            id: layers.made,
            parent: None,
            hidden: false,
            color: false,
            // There is no layer 0.
            copies: Some(of.and_then(|of| layers.id_of(of)).unwrap_or(0)),
        };
        (new.id, layers.keep(new))
    }

    /// The layers made since this was last asked, in order.
    pub(crate) fn take_new(&self) -> Vec<NewLayer> {
        std::mem::take(&mut self.lock().new)
    }

    /// The layers whose handles no program has any more, since this was last
    /// asked. One that is being told of in a call is not among them yet.
    pub(crate) fn take_dead(&self) -> Vec<i32> {
        let mut dead = Vec::new();
        self.lock().handles.retain(|&id, handle| {
            let lives = handle.strong_count() > 0;
            if !lives {
                dead.push(id);
            }
            lives
        });
        dead
    }

    /// Adds `listener`, a handle, to those who are told of windows, and gives
    /// its number.
    pub(crate) fn listen(&self, listener: u32) -> i64 {
        let mut made = self.lock();
        made.listened += 1;
        let number = made.listened;
        made.listeners.push((listener, number));
        number
    }

    /// Takes `listener` from those who are told of windows.
    pub(crate) fn listen_no_more(&self, listener: u32) {
        let mut made = self.lock();
        let Made {
            listeners, gone, ..
        } = &mut *made;
        let went = listeners.extract_if(.., |&mut (handle, _)| handle == listener);
        gone.extend(went.map(|(handle, _)| handle));
    }

    /// The handles of those who went since this was last asked, to be let go
    /// of. Not as they go: a refresh may be about to tell them still.
    pub(crate) fn take_gone(&self) -> Vec<u32> {
        std::mem::take(&mut self.lock().gone)
    }

    /// Those who are told of windows, and how many there ever were.
    pub(crate) fn listeners(&self) -> (Vec<u32>, i64) {
        let made = self.lock();
        let handles = made.listeners.iter().map(|&(handle, _)| handle);
        (handles.collect(), made.listened)
    }

    /// The ID of the layer whose handle `service` is, if one's.
    pub(crate) fn id_of(&self, service: &Arc<dyn HostService>) -> Option<i32> {
        self.lock().id_of(service)
    }

    /// The handle of layer `id`, if a program has it.
    pub(crate) fn handle(&self, id: i32) -> Option<Arc<dyn HostService>> {
        self.lock().handles.get(&id)?.upgrade()
    }
}

/// An `ISurfaceComposerClient`: a connection that makes layers.
#[derive(Debug)]
struct Client {
    layers: Arc<Layers>,
}

impl HostService for Client {
    fn descriptor(&self) -> &str {
        "android.gui.ISurfaceComposerClient"
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_objects(code, data, &Objects::default(), sender)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        _sender: Sender,
    ) -> Result<Parcel, i32> {
        match code {
            CREATE_SURFACE => {
                let mut args = Reader::new(data);
                args.interface_token().ok_or(BAD_VALUE)?;
                let name = args.string().ok_or(BAD_VALUE)?.unwrap_or_default();
                let flags = args.i32().ok_or(BAD_VALUE)?;
                let parent = objects.service(args.at());
                let (id, handle) = self.layers.add(parent, flags).ok_or(BAD_VALUE)?;
                created(id, handle, &name)
            }
            // Android expects a layer, and crashes without. It copies a display
            // as the layer all others on it are in, and never as a display.
            MIRROR_SURFACE | MIRROR_DISPLAY => {
                let mut args = Reader::new(data);
                args.interface_token().ok_or(BAD_VALUE)?;
                let of = objects.service(args.at());
                let (id, handle) = self.layers.copy(of);
                created(id, handle, "Mirror")
            }
            _ => unsupported(code, LAST_CLIENT_CALL),
        }
    }
}

/// An `IWindowInfosPublisher`, which those told of windows tell that they were:
/// nothing waits for that.
#[derive(Debug)]
struct Publisher;

impl HostService for Publisher {
    fn descriptor(&self) -> &str {
        "android.gui.IWindowInfosPublisher"
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        Parcel::ok(|_| {})
    }
}

/// A token callers name something by, the display or a layer: a node,
/// which answers nothing.
#[derive(Debug)]
pub(crate) struct Token;

impl HostService for Token {
    fn descriptor(&self) -> &str {
        ""
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }
}

/// An `IDisplayEventConnection`.
#[derive(Debug)]
struct EventConnection {
    vsync: Arc<Vsync>,
    connection: Arc<Connection>,
}

impl HostService for EventConnection {
    fn descriptor(&self) -> &str {
        "android.gui.IDisplayEventConnection"
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            // A `BitTube`, present: its receiving end, then its sending
            // end, as SurfaceFlinger sends both.
            STEAL_RECEIVE_CHANNEL => Parcel::ok(|r| {
                let creds = Ucred {
                    pid: 0,
                    uid: AID_SYSTEM,
                    gid: AID_SYSTEM,
                };
                let (receive, send) = UnixSocket::pair(SocketType::SeqPacket, creds);
                let send = Arc::new(Description::socket(send, 0));
                self.connection.tell_on(Arc::clone(&send));
                r.i32(1)
                    .file(Arc::new(Description::socket(receive, 0)))
                    .file(send);
            }),
            SET_VSYNC_RATE => {
                let mut args = Reader::new(data);
                args.interface_token().ok_or(BAD_VALUE)?;
                let every = args.i32().ok_or(BAD_VALUE)?;
                let every = u32::try_from(every).map_err(|_| BAD_VALUE)?;
                self.vsync.every(&self.connection, every);
                Parcel::ok(|_| {})
            }
            REQUEST_NEXT_VSYNC => {
                self.vsync.next(&self.connection);
                Parcel::ok(|_| {})
            }
            // `ParcelableVsyncEventData`, present: it gives no size.
            GET_LATEST_VSYNC_EVENT_DATA => Parcel::ok(|r| {
                r.i32(1);
                self.vsync.write_latest(r);
            }),
            _ => unsupported(code, LAST_EVENT_CALL),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scene::Frame;
    use crate::turn::Turn;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    /// A parcel of 32-bit words.
    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn f(value: f32) -> u32 {
        value.to_bits()
    }

    fn call(service: &dyn HostService, code: u32) -> Result<Vec<u8>, i32> {
        service.call(code, &[], SENDER).map(Parcel::into_data)
    }

    #[test]
    fn there_is_one_display() {
        let compositor = Compositor::new(HEADLESS);
        assert_eq!(compositor.descriptor(), "android.gui.ISurfaceComposer");
        // No exception; one ID.
        assert_eq!(call(&compositor, 6), Ok(words(&[0, 1, 1, 0])));
        let token = compositor.call(7, &[], SENDER).unwrap();
        assert_eq!(token.into_parts().1, [4], "a binder after no exception");
        // No exception, present, its size; internal, no product info,
        // density 420 / 160, secure, not rotated.
        assert_eq!(
            call(&compositor, 12),
            Ok(words(&[0, 1, 4 * 6, 0, 0, f(2.625), 1, 0]))
        );
        for code in [19, 48] {
            assert_eq!(call(&compositor, code), Ok(words(&[0, 0])), "unsupported");
        }
    }

    #[test]
    fn the_screen_is_dark_while_the_display_is_off() {
        let compositor = Compositor::new(HEADLESS);
        let set = |mode| {
            let mut data = Parcel::new();
            data.interface_token(compositor.descriptor()).handle(1);
            data.i32(mode);
            let reply = compositor.call(9, data.data(), SENDER);
            assert_eq!(reply.map(Parcel::into_data), Ok(words(&[0])));
        };
        set(0);
        let screen = Arc::new(Lit::default());
        compositor.transactions(Some(screen.clone()));
        // Off, dozing, on.
        for mode in [0, 1, 2] {
            set(mode);
        }
        assert_eq!(*screen.0.lock().unwrap(), [false, true, true]);
        assert_eq!(call(&compositor, 9), Err(BAD_VALUE), "no mode");
    }

    /// Keeps whether it is lit.
    #[derive(Debug, Default)]
    struct Lit(Mutex<Vec<bool>>);
    impl Screen for Lit {
        fn when_turned(&self, _: Box<dyn Fn(Turn) + Send + Sync>) {}
        fn show(&self, _: Frame, _: (usize, usize), _: Turn) {}
        fn light(&self, on: bool) {
            self.0.lock().unwrap().push(on);
        }
        fn hertz(&self) -> u16 {
            60
        }
    }

    #[test]
    fn a_second_display_is_described_as_it_is() {
        let compositor = Compositor::new(HEADLESS);
        let screen = Arc::new(Lit::default());
        let desk = Display {
            width: 1280,
            height: 960,
            dpi: 320,
            hertz: 60,
        };
        let id = compositor.displays().add(desk, screen.clone());
        assert_eq!(call(&compositor, 6), Ok(words(&[0, 2, 1, 0, 2, 0])));
        let other = Arc::clone(&compositor.displays().others()[0]);
        // Calls that give an ID, and those that give a token.
        let ask = |code, id: i64| {
            let mut data = Parcel::new();
            data.interface_token(compositor.descriptor()).i64(id);
            compositor.call_with_objects(code, data.data(), &Objects::default(), SENDER)
        };
        let ask_token = |code| {
            let mut data = Parcel::new();
            data.interface_token(compositor.descriptor());
            let mut objects = Objects::default();
            let token = Arc::clone(other.token());
            objects.services.push((data.data().len(), token));
            data.binder(0, 0).i32(0);
            let reply = compositor.call_with_objects(code, data.data(), &objects, SENDER);
            reply.map(Parcel::into_data)
        };
        assert_eq!(ask(7, id).unwrap().into_parts().1, [4], "its token");
        // External, no product info, density 320 / 160, secure, not rotated.
        assert_eq!(
            ask(12, id).map(Parcel::into_data),
            Ok(words(&[0, 1, 4 * 6, 1, 0, f(2.0), 1, 0]))
        );
        let first = ask(12, 1).map(Parcel::into_data);
        assert_eq!(first, call(&compositor, 12), "the first is as it was");
        // Its one mode has another number at another size.
        let mode = |data: Result<Vec<u8>, i32>| words_of(&data.unwrap())[6..11].to_vec();
        let by_id = || mode(ask(13, id).map(Parcel::into_data));
        assert_eq!(by_id()[..1], [1]);
        assert_eq!(by_id()[3..5], [1280, 960]);
        compositor.displays().resize(id, (800, 600));
        assert_eq!((by_id()[0], &by_id()[3..5]), (2, &[800, 600][..]));
        assert_eq!(mode(ask_token(14)), by_id());
        // When it refreshes, as the first says of itself.
        assert_eq!(
            ask_token(10).unwrap().len(),
            call(&compositor, 10).unwrap().len()
        );
        let specs = words_of(&ask_token(47).unwrap());
        assert_eq!(specs[3], 2, "the mode it is to have");
        // Its power is its own.
        assert_eq!(ask_token(9), Ok(words(&[0])));
        assert_eq!(*screen.0.lock().unwrap(), [false]);
        // Once it is gone it has no token, and nothing is known of it.
        compositor.displays().remove(id);
        assert_eq!(call(&compositor, 6), Ok(words(&[0, 1, 1, 0])));
        assert_eq!(ask(7, id).unwrap().into_parts().1, [0; 0]);
        assert_eq!(ask(12, id).map(Parcel::into_data), Err(BAD_VALUE));
        assert_eq!(ask_token(47), Err(BAD_VALUE));
    }

    #[test]
    fn a_copy_is_a_layer_that_knows_what_it_is_of() {
        let layers = Arc::new(Layers::default());
        let client = Client {
            layers: Arc::clone(&layers),
        };
        let (of, handle) = layers.add(None, 0).unwrap();
        layers.take_new();
        let mut args = Parcel::new();
        args.interface_token(client.descriptor());
        let at = args.data().len();
        args.binder(0, 0);
        let mut objects = Objects::default();
        objects.services.push((at, handle));
        // Of a layer, of a display, and of what is no layer.
        for (code, id, copied) in [(4, 2, of), (5, 3, 0), (4, 4, 0)] {
            if copied == 0 {
                objects.services[0].1 = Arc::new(Token);
            }
            let reply = client.call_with_objects(code, args.data(), &objects, SENDER);
            let reply = reply.unwrap();
            assert_eq!(reply.data()[..4], [0; 4]);
            let made = NewLayer {
                id,
                parent: None,
                hidden: false,
                color: false,
                copies: Some(copied),
            };
            assert_eq!(layers.take_new(), [made]);
            assert!(layers.handle(id).is_some());
            assert_eq!(reply.into_parts().1, [12], "a handle");
            // Nobody has it any more.
            assert!(layers.handle(id).is_none());
            assert!(layers.take_dead().contains(&id));
            assert_eq!(layers.take_dead(), [0; 0], "it is said once");
        }
        assert_eq!(
            client.call(4, &[], SENDER).map(Parcel::into_data),
            Err(BAD_VALUE)
        );
    }

    #[test]
    fn listeners_are_accepted() {
        let compositor = Compositor::new(HEADLESS);
        for code in [40, 41, 42, 43, 44, 45, 50, 51] {
            assert_eq!(call(&compositor, code), Ok(words(&[0])), "{code}");
        }
    }

    #[test]
    fn the_display_has_one_mode() {
        let compositor = Compositor::new(HEADLESS);
        let mode = [
            &[4 * 18, 0, 1, 4 * 3, 1080, 2400][..],
            &[f(420.0), f(420.0), 0, f(60.0), f(60.0)],
            // The offsets, then the deadline: 16,666,666 ns.
            &[0, 0, 0, 0, 16_666_666, 0],
            &[0],
        ]
        .concat();
        let dynamic = [
            &[0, 1, 4 * 28, 1, 1][..],
            &mode,
            &[0, f(60.0), 3, 0, 7, 9, 0],
        ]
        .concat();
        for code in [13, 14] {
            assert_eq!(call(&compositor, code), Ok(words(&dynamic)), "{code}");
        }
    }

    #[test]
    fn a_faster_display_says_so() {
        let compositor = Compositor::new(Display {
            hertz: 120,
            ..HEADLESS
        });
        let (data, _) = compositor.call(13, &[], SENDER).unwrap().into_parts();
        let words = words_of(&data);
        // The mode's rate and deadline, then the rate in use.
        assert_eq!(words[14..16], [f(120.0), f(120.0)]);
        assert_eq!(words[20..22], [8_333_333, 0]);
        assert_eq!(words[24], f(120.0));
        assert_eq!(compositor.vsync.period(), 8_333_333);
    }

    #[test]
    fn the_modes_specs_are_its_one_mode_and_rate() {
        let compositor = Compositor::new(HEADLESS);
        let range = [1, 4 * 3, f(60.0), f(60.0)];
        let ranges = [&[1, 4 * 9][..], &range, &range].concat();
        let specs = [&[0, 1, 4 * 24, 0, 0][..], &ranges, &ranges, &[0]].concat();
        assert_eq!(call(&compositor, 47), Ok(words(&specs)));
    }

    #[test]
    fn the_display_shows_plain_srgb_buffers() {
        let compositor = Compositor::new(HEADLESS);
        // One combination, of one value each; no mixed colour spaces, and
        // no lookup tables.
        let combination = [1, 4 * 9, 1, 1, 1, 1 << 16, 1, 2 << 22, 1, 1 << 27];
        let properties = [&[0, 1, 4 * 14, 1][..], &combination, &[0, u32::MAX]].concat();
        assert_eq!(call(&compositor, 68), Ok(words(&properties)));
    }

    #[test]
    fn the_display_refreshes_at_its_rate() {
        let compositor = Compositor::new(HEADLESS);
        assert_eq!(call(&compositor, 1), Ok(words(&[0])), "booted");
        let stats = words_of(&call(&compositor, 10).unwrap());
        assert_eq!(
            [&stats[..3], &stats[5..]],
            [&[0, 1, 4 * 5][..], &[16_666_666, 0]]
        );
        let last = u64::from(stats[3]) | u64::from(stats[4]) << 32;
        assert!(last > 0 && last.is_multiple_of(16_666_666));
    }

    #[test]
    fn buffers_do_best_as_srgb_or_display_p3() {
        let compositor = Compositor::new(HEADLESS);
        // `HAL_DATASPACE_V0_SRGB`, `RGBA_8888`; `HAL_DATASPACE_DISPLAY_P3`.
        let preference = [0, 1, 4 * 5, 142_671_872, 1, 143_261_696, 1];
        assert_eq!(call(&compositor, 34), Ok(words(&preference)));
        assert_eq!(call(&compositor, 39), Ok(words(&[0, 1])), "it shows both");
    }

    #[test]
    fn other_calls_are_unsupported() {
        let compositor = Compositor::new(HEADLESS);
        let mut refused = Parcel::new();
        refused.exception(
            EX_UNSUPPORTED_OPERATION,
            "budwood's display has no such feature",
        );
        for code in [4, 8, 11, 33, 35, 65, 69, 76] {
            assert_ne!(code, CREATE_CONNECTION);
            assert_eq!(
                call(&compositor, code),
                Ok(refused.clone().into_data()),
                "{code}"
            );
        }
        assert_eq!(call(&compositor, 77), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(&Token, 1), Err(UNKNOWN_TRANSACTION));
        assert_eq!(Token.descriptor(), "");
    }

    /// `createSurface(name, ...)`'s parcel, its name as given.
    fn create_surface(name: Option<&str>) -> Vec<u8> {
        let mut call = Parcel::new();
        call.interface_token("android.gui.ISurfaceComposerClient")
            .string(name)
            // Flags, and no parent.
            .i32(0)
            .i32(0);
        call.into_data()
    }

    /// A parcel's data, in words.
    fn words_of(data: &[u8]) -> Vec<u32> {
        data.as_chunks::<4>()
            .0
            .iter()
            .map(|&w| u32::from_le_bytes(w))
            .collect()
    }

    /// A String16 as a parcel holds it, in words.
    fn string16(s: &str) -> Vec<u32> {
        let mut p = Parcel::new();
        p.string(Some(s));
        words_of(&p.into_data())
    }

    #[test]
    fn clients_make_layers_with_their_own_ids() {
        let compositor = Compositor::new(HEADLESS);
        let connection = compositor.call(3, &[], SENDER).unwrap();
        assert_eq!(
            connection.into_parts().1,
            [4],
            "a binder after no exception"
        );
        let client = Client {
            layers: Arc::clone(&compositor.layers),
        };
        assert_eq!(client.descriptor(), "android.gui.ISurfaceComposerClient");
        for (id, name, made) in [(1, Some("Display Root"), "Display Root#1"), (2, None, "#2")] {
            let reply = client.call(1, &create_surface(name), SENDER).unwrap();
            let made = string16(made);
            // The size, the handle and its stability, the ID, the name, the hint.
            let size = 4 * (1 + 7 + 1 + made.len() + 1);
            let (data, objects) = reply.into_parts();
            // No exception, present, its size, then the handle.
            assert_eq!(objects, [12], "{name:?}");
            let words = words_of(&data);
            assert_eq!(words[..3], [0, 1, u32::try_from(size).unwrap()]);
            // After the handle and its stability: the ID, the name, no hint.
            let rest = [&[id][..], &made, &[0]].concat();
            assert_eq!(words[10..], rest[..], "{name:?}");
        }
        // Another client's layers take the IDs after.
        let other = Client {
            layers: Arc::clone(&compositor.layers),
        };
        let reply = other.call(1, &create_surface(Some("x")), SENDER).unwrap();
        assert_eq!(reply.into_parts().0[40..44], 3u32.to_le_bytes());
        // Unreadable arguments, and the calls not answered.
        assert_eq!(
            client.call(1, &[], SENDER).map(Parcel::into_data),
            Err(BAD_VALUE)
        );
        let mut no_name = Parcel::new();
        no_name.interface_token("android.gui.ISurfaceComposerClient");
        let no_name = no_name.into_data();
        assert_eq!(
            client.call(1, &no_name, SENDER).map(Parcel::into_data),
            Err(BAD_VALUE)
        );
        assert!(call(&client, 6).is_ok_and(|r| r[..4] == (-7i32).to_le_bytes()));
        assert_eq!(call(&client, 7), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn who_wants_to_know_of_windows_is_kept() {
        let compositor = Compositor::new(HEADLESS);
        for (listener, number) in [(9, 1u32), (8, 2)] {
            let reply = compositor.call_with_binders(66, &[], &[listener], SENDER);
            let reply = reply.unwrap();
            assert_eq!(reply.kept(), [listener]);
            // No exception; present, its size, the number and the publisher.
            let (data, objects) = reply.into_parts();
            assert_eq!(objects, [20]);
            assert_eq!(words_of(&data)[..5], [0, 1, 40, number, 0]);
        }
        assert_eq!(compositor.layers.listeners(), (vec![9, 8], 2));
        let gone = compositor.call_with_binders(67, &[], &[9], SENDER);
        assert_eq!(gone.map(Parcel::into_data), Ok(words(&[0])));
        assert_eq!(compositor.layers.listeners(), (vec![8], 2));
        assert_eq!(compositor.layers.take_gone(), [9]);
        // One who never came does not go.
        compositor.layers.listen_no_more(7);
        assert_eq!(compositor.layers.take_gone(), []);
        // Without a listener there is nobody to tell.
        let none = compositor.call_with_binders(66, &[], &[], SENDER).unwrap();
        assert_ne!(none.data()[..4], [0; 4]);
        assert_eq!(compositor.layers.listeners().1, 2);
        // Any other call is as it was.
        let ids = compositor.call_with_binders(6, &[], &[], SENDER).unwrap();
        assert_eq!(Ok(ids.into_data()), call(&compositor, 6));
        assert_eq!(Publisher.descriptor(), "android.gui.IWindowInfosPublisher");
        assert_eq!(call(&Publisher, 1), Ok(words(&[0])));
    }

    #[test]
    fn transactions_reach_the_layers_clients_make() {
        let compositor = Compositor::new(HEADLESS);
        let transactions = compositor.transactions(None);
        assert_eq!(transactions.descriptor(), "android.ui.ISurfaceComposer");
        let layers = &compositor.layers;
        assert!(layers.handle(1).is_none());
        let (id, handle) = layers.add(None, 0).unwrap();
        assert!(Arc::ptr_eq(&layers.handle(id).unwrap(), &handle));
        assert_eq!(layers.id_of(&handle), Some(id));
        let other: Arc<dyn HostService> = Arc::new(Token);
        assert_eq!(layers.id_of(&other), None);
        assert!([-1, 0, 2].iter().all(|&id| layers.handle(id).is_none()));
        // One in it, made through a client, with a colour and hidden.
        let client = Client {
            layers: Arc::clone(layers),
        };
        let mut args = Parcel::new();
        args.interface_token("android.gui.ISurfaceComposerClient")
            .string(Some("a layer"))
            .i32(0x2_0004);
        let at = args.data().len();
        args.binder(0, 0);
        let mut objects = Objects::default();
        objects.services.push((at, handle));
        let made = client.call_with_objects(1, args.data(), &objects, SENDER);
        assert_eq!(made.unwrap().data()[..4], [0; 4]);
        // One in what is no layer is refused, and no layer is made.
        objects.services[0].1 = Arc::new(Token);
        let refused = client.call_with_objects(1, args.data(), &objects, SENDER);
        assert_eq!(refused.map(Parcel::into_data), Err(BAD_VALUE));
        // An effect with no colour, and a plain layer.
        layers.add(None, 0x2_4000);
        let new = |id, parent, hidden, color| NewLayer {
            id,
            parent,
            hidden,
            color,
            copies: None,
        };
        let made = [
            new(1, None, false, false),
            new(2, Some(1), true, true),
            new(3, None, false, false),
        ];
        assert_eq!(layers.take_new(), made);
        assert!(layers.take_new().is_empty(), "each once");
    }

    #[test]
    fn an_event_connection_gives_a_socket_pair() {
        let compositor = Compositor::new(HEADLESS);
        let connection = compositor.call(2, &[], SENDER).unwrap();
        assert_eq!(connection.into_parts().1, [4]);
        let events = EventConnection {
            vsync: Arc::clone(&compositor.vsync),
            connection: Arc::default(),
        };
        assert_eq!(events.descriptor(), "android.gui.IDisplayEventConnection");
        let channel = events.call(1, &[], SENDER).unwrap();
        let [receive, send] = channel.files() else {
            panic!("two ends");
        };
        for end in [receive, send] {
            let socket = end.as_socket().unwrap();
            assert_eq!(socket.kind(), SocketType::SeqPacket);
            assert_eq!(socket.peer_creds().map(|c| c.uid), Some(AID_SYSTEM));
        }
        // What is sent on one end is received on the other.
        assert_eq!(send.write(b"vsync", false), Ok(5));
        let mut event = [0; 8];
        assert_eq!(receive.read(&mut event), Ok(5));
        assert_eq!(&event[..5], b"vsync");
        // Asked, it tells of the next refresh there.
        let told = || {
            let mut event = [0; 256];
            (0..1000).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(1));
                receive.read(&mut event) == Ok(224)
            })
        };
        assert_eq!(call(&events, 3), Ok(words(&[0])));
        assert!(told());
        let rate = |every| {
            let mut args = Parcel::new();
            args.interface_token("android.gui.IDisplayEventConnection")
                .i32(every);
            let done = events.call(2, &args.into_data(), SENDER);
            done.map(Parcel::into_data)
        };
        assert_eq!(rate(1), Ok(words(&[0])));
        assert!(told() && told());
        // No exception, present, then the two ends.
        let (data, objects) = channel.into_parts();
        assert_eq!(&data[..8], &words(&[0, 1])[..]);
        assert_eq!(objects, [8, 32]);
        assert_eq!(rate(0), Ok(words(&[0])));
        assert_eq!(rate(-1), Err(BAD_VALUE));
        assert_eq!(call(&events, 2), Err(BAD_VALUE));
        // The last refresh: present, the period, the first of 7 timelines,
        // each its number, its end and when it shows.
        let latest = words_of(&call(&events, 4).unwrap());
        assert_eq!(latest[..6], [0, 1, 16_666_666, 0, 0, 7]);
        assert_eq!(latest.len(), 6 + 7 * 6);
        let long = |at: usize| u64::from(latest[at]) | u64::from(latest[at + 1]) << 32;
        assert_eq!(long(8), long(6) * 16_666_666);
        assert_eq!([long(10), long(12)], [long(8) + 16_666_666, long(6) + 1]);
        assert!(
            call(&events, 5)
                .is_ok_and(|r| r[..4] == words(&[EX_UNSUPPORTED_OPERATION.cast_unsigned()])[..])
        );
        assert_eq!(call(&events, 6), Err(UNKNOWN_TRANSACTION));
    }
}
