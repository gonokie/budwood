//! Where the windows are, as Android's input dispatcher wants to know.
//!
//! WindowManager says with a layer that it is a window: whose input channel
//! it has, how it takes input, and where in it it is touched
//! ([`WindowInfo`]). The compositor knows where the layer is. It puts the two
//! together, and tells its listeners of every window, from the front to the
//! back, each time any of that changes, as SurfaceFlinger does
//! (`WindowInfosListenerInvoker`). The dispatcher finds the window a touch is
//! for in that list.

use lx::binder::parcel::{Parcel, Reader};

use crate::scene::{Map, Rect};

/// The listener's interface, and its call.
pub(crate) const LISTENER: &str = "android.gui.IWindowInfosListener";
pub(crate) const ON_WINDOW_INFOS_CHANGED: u32 = 1;

/// `InputConfig`'s bits: a window with no channel, one that is not seen, and
/// one that may be over what is touched.
const NO_INPUT_CHANNEL: i32 = 1 << 0;
const NOT_VISIBLE: i32 = 1 << 1;
const TRUSTED_OVERLAY: i32 = 1 << 8;

/// The size of a binder in a parcel.
const BINDER_SIZE: usize = 28;

/// A rectangle of whole numbers: its left, top, right and bottom edges.
type Edges = [i32; 4];

/// The program a window is of (`InputApplicationInfo`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Application {
    pub(crate) token: Option<u32>,
    name: Option<String>,
    timeout: i64,
}

/// A layer that is a window, as WindowManager describes it (`WindowInfo`).
/// Its binders are the runtime's handles.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct WindowInfo {
    /// Its input channel's.
    pub(crate) token: Option<u32>,
    timeout: i64,
    pub(crate) id: i32,
    name: Option<String>,
    layout: [i32; 2],
    frame: Edges,
    content: [i32; 2],
    pub(crate) inset: i32,
    scale: f32,
    alpha: f32,
    /// From the display to it: `dsdx`, `dtdx`, `tx`, `dtdy`, `dsdy` and `ty`.
    transform: [f32; 6],
    occlusion: i32,
    owner: [i32; 2],
    package: Option<String>,
    config: i32,
    display: i32,
    pub(crate) application: Application,
    touchable: Vec<Edges>,
    /// Whether all of it is touched, or all of the layer `crop`.
    replace: bool,
    /// The layer it is touched no further than.
    pub(crate) crop: Option<i32>,
    pub(crate) window: Option<u32>,
    pub(crate) focus: Option<u32>,
    occludes: bool,
}

/// Where a window is on the display.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Site {
    /// The map from the window's own coordinates to the display's.
    pub(crate) map: Map,
    /// The part of the display it takes.
    pub(crate) frame: Rect,
    /// Its size, if it has any.
    pub(crate) size: Option<(f32, f32)>,
    pub(crate) alpha: f32,
    pub(crate) visible: bool,
    /// Whether it may be over what is touched.
    pub(crate) trusted: bool,
    /// The part of the display the layer its touches are cropped to takes.
    pub(crate) crop: Option<Rect>,
}

/// The whole pixels of `rect`, as SurfaceFlinger rounds them.
#[expect(clippy::cast_possible_truncation, reason = "on the display")]
fn whole(rect: Rect) -> Edges {
    let edge = |edge: f32| (edge + 0.5).floor() as i32;
    [
        edge(rect.left),
        edge(rect.top),
        edge(rect.right),
        edge(rect.bottom),
    ]
}

#[expect(clippy::cast_precision_loss, reason = "sides are small")]
fn rect([left, top, right, bottom]: Edges) -> Rect {
    Rect::new(left as f32, top as f32, right as f32, bottom as f32)
}

/// Reads a binder of another process: a handle, given by `binder` for its
/// place, or `None` in it.
fn read_binder(r: &mut Reader<'_>, binder: &impl Fn(usize) -> Option<u32>) -> Option<Option<u32>> {
    let at = r.at();
    r.skip(BINDER_SIZE)?;
    Some(binder(at))
}

fn read_f32(r: &mut Reader<'_>) -> Option<f32> {
    r.i32().map(|bits| f32::from_bits(bits.cast_unsigned()))
}

fn read_edges(r: &mut Reader<'_>) -> Option<Edges> {
    Some([r.i32()?, r.i32()?, r.i32()?, r.i32()?])
}

/// Reads a `Region`: its size, its count, and that many rectangles. One of
/// several ends with their bounds.
fn read_region(r: &mut Reader<'_>) -> Option<Vec<Edges>> {
    r.i32()?;
    let count = usize::try_from(r.i32()?).ok()?;
    let mut rects = Vec::new();
    for _ in 0..count {
        rects.push(read_edges(r)?);
    }
    if count > 1 {
        rects.pop();
    }
    rects.retain(|[left, top, right, bottom]| left < right && top < bottom);
    Some(rects)
}

fn write_region(p: &mut Parcel, rects: &[Edges]) {
    let bounds = rects.iter().copied().reduce(|a, b| {
        [
            a[0].min(b[0]),
            a[1].min(b[1]),
            a[2].max(b[2]),
            a[3].max(b[3]),
        ]
    });
    // One rectangle is its own bounds, and none is an empty one.
    let more = if rects.len() == 1 {
        None
    } else {
        Some(bounds.unwrap_or_default())
    };
    let count = rects.len() + usize::from(more.is_some());
    let count = i32::try_from(count).expect("as many as came");
    p.i32(4 + 16 * count).i32(count);
    for edge in rects.iter().chain(&more).flatten() {
        p.i32(*edge);
    }
}

fn write_binder(p: &mut Parcel, handle: Option<u32>) {
    match handle {
        Some(handle) => p.handle(handle),
        None => p.null_binder(),
    };
}

impl WindowInfo {
    /// Reads one, or `None` in it if the layer is no window. `binder` gives
    /// the handle to another process's binder by its place, and `layer` the
    /// ID of a layer by its handle's.
    pub(crate) fn read(
        r: &mut Reader<'_>,
        binder: &impl Fn(usize) -> Option<u32>,
        layer: &impl Fn(usize) -> Option<i32>,
    ) -> Option<Option<Self>> {
        if r.i32()? == 0 {
            return Some(None);
        }
        let mut info = Self {
            token: read_binder(r, binder)?,
            timeout: r.i64()?,
            id: r.i32()?,
            name: r.string()?,
            layout: [r.i32()?, r.i32()?],
            frame: read_edges(r)?,
            content: [r.i32()?, r.i32()?],
            inset: r.i32()?,
            scale: read_f32(r)?,
            alpha: read_f32(r)?,
            ..Self::default()
        };
        for part in &mut info.transform {
            *part = read_f32(r)?;
        }
        info.occlusion = r.i32()?;
        info.owner = [r.i32()?, r.i32()?];
        info.package = r.string()?;
        info.config = r.i32()?;
        info.display = r.i32()?;
        // The application's size, then what it has.
        r.i32()?;
        info.application = Application {
            token: read_binder(r, binder)?,
            name: r.string()?,
            timeout: r.i64()?,
        };
        info.touchable = read_region(r)?;
        info.replace = r.i32()? != 0;
        info.crop = layer(r.at());
        r.skip(BINDER_SIZE)?;
        info.window = read_binder(r, binder)?;
        info.focus = read_binder(r, binder)?;
        info.occludes = r.i32()? != 0;
        if r.i32()? != 0 {
            r.skip(24)?;
        }
        Some(Some(info))
    }

    /// Whether the dispatcher is to know of it.
    pub(crate) fn takes_input(&self) -> bool {
        self.token.is_some() || self.config & NO_INPUT_CHANNEL != 0
    }

    /// The handles in it, each as often as it is there.
    pub(crate) fn handles(&self) -> impl Iterator<Item = u32> {
        let binders = [self.token, self.application.token, self.window, self.focus];
        binders.into_iter().flatten()
    }

    /// The window as it is on the display, as layer `id`, at `site`.
    #[expect(clippy::cast_possible_truncation, reason = "sides are small")]
    pub(crate) fn placed(&self, id: i32, site: &Site) -> Self {
        let mut placed = self.clone();
        placed.id = id;
        placed.display = 0;
        placed.frame = whole(site.frame);
        placed.alpha = site.alpha;
        placed.config = if site.visible {
            self.config & !NOT_VISIBLE
        } else {
            self.config | NOT_VISIBLE
        };
        if site.trusted {
            placed.config |= TRUSTED_OVERLAY;
        }
        let (width, height) = site.size.unwrap_or_default();
        // Its height first, as SurfaceFlinger has it.
        placed.content = [height as i32, width as i32];
        let back = site.map.inverse().unwrap_or(Map::IDENTITY);
        placed.transform = [back.a, back.c, back.tx, back.b, back.d, back.ty];
        let on_display = |edges: &Edges| site.map.bounds(rect(*edges));
        let crop = |r: Rect| site.crop.map_or(r, |crop| r.intersect(crop));
        placed.touchable = if self.replace {
            vec![whole(site.crop.unwrap_or(site.frame))]
        } else if site.size.is_some() {
            let rects = self.touchable.iter().map(on_display);
            rects.map(|r| whole(crop(r))).collect()
        } else {
            Vec::new()
        };
        let solid = |r: &Edges| r[0] < r[2] && r[1] < r[3];
        placed.touchable.retain(solid);
        placed
    }

    /// Writes it, as [`WindowInfo::read`] reads it.
    fn write(&self, p: &mut Parcel) {
        p.i32(1);
        write_binder(p, self.token);
        // One without a name would be taken for none.
        let name = self.name.as_deref().filter(|name| !name.is_empty());
        p.i64(self.timeout).i32(self.id);
        p.string(Some(name.unwrap_or("window")));
        for word in self.layout.iter().chain(&self.frame).chain(&self.content) {
            p.i32(*word);
        }
        p.i32(self.inset).f32(self.scale).f32(self.alpha);
        for part in self.transform {
            p.f32(part);
        }
        p.i32(self.occlusion).i32(self.owner[0]).i32(self.owner[1]);
        p.string(self.package.as_deref());
        p.i32(self.config).i32(self.display);
        p.parcelable(|p| {
            write_binder(p, self.application.token);
            p.string(self.application.name.as_deref());
            p.i64(self.application.timeout);
        });
        write_region(p, &self.touchable);
        // The region is cropped already.
        p.bool(false).null_binder();
        write_binder(p, self.window);
        write_binder(p, self.focus);
        p.bool(self.occludes).bool(false);
    }
}

/// The call that tells a listener of `windows`, from the front to the back, on
/// a display of `size`, as they are at the refresh at `time`.
pub(crate) fn changed(windows: &[WindowInfo], size: (i32, i32), time: i64) -> Parcel {
    let mut p = Parcel::new();
    let count = i32::try_from(windows.len()).expect("few windows");
    // `WindowInfosUpdate`, present.
    p.interface_token(LISTENER).i32(1).i32(count);
    for window in windows {
        window.write(&mut p);
    }
    // One display, 0: its size, and the map of its rotation, none.
    p.i32(1).i32(0).i32(size.0).i32(size.1);
    for part in [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
        p.f32(part);
    }
    // The refresh, by its number and its time.
    p.i64(time).i64(time);
    p
}

/// The window WindowManager wants to have the keyboard (`FocusRequest`).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Focus {
    pub(crate) token: Option<u32>,
    name: Option<String>,
    time: i64,
    display: i32,
}

/// Android's input service, its name, and the call that gives a window the
/// keyboard.
pub(crate) const INPUT_SERVICE: &str = "inputflinger";
const INPUT_INTERFACE: &str = "android.os.IInputFlinger";
pub(crate) const SET_FOCUSED_WINDOW: u32 = 3;

impl Focus {
    /// Reads one, after its size.
    pub(crate) fn read(r: &mut Reader<'_>, binder: &impl Fn(usize) -> Option<u32>) -> Option<Self> {
        r.i32()?;
        Some(Self {
            token: read_binder(r, binder)?,
            name: r.string()?,
            time: r.i64()?,
            display: r.i32()?,
        })
    }

    /// The call that asks the input service for it.
    pub(crate) fn call(&self) -> Parcel {
        let mut p = Parcel::new();
        p.interface_token(INPUT_INTERFACE).i32(1).parcelable(|p| {
            write_binder(p, self.token);
            p.string(self.name.as_deref()).i64(self.time);
            p.i32(self.display);
        });
        p
    }
}
