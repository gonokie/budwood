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

use crate::displays::Placed;
use crate::scene::{Map, Rect};
use crate::turn::Turn;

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
    /// The part where it is touched, if it is touched all over.
    pub(crate) whole: Rect,
    /// Its size, if it has any.
    pub(crate) size: Option<(f32, f32)>,
    pub(crate) alpha: f32,
    pub(crate) visible: bool,
    /// Whether it may be over what is touched.
    pub(crate) trusted: bool,
    /// The part of the display the layer its touches are cropped to takes.
    pub(crate) crop: Option<Rect>,
}

impl Site {
    /// Where it is on the panel, to which `panel` maps from the display.
    pub(crate) fn seen_by(self, panel: Map) -> Self {
        Self {
            map: panel.after(self.map),
            frame: panel.bounds(self.frame),
            whole: panel.bounds(self.whole),
            crop: self.crop.map(|crop| panel.bounds(crop)),
            ..self
        }
    }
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

    /// A window with the input channel `token`, and nothing else.
    #[cfg(test)]
    pub(crate) fn with_token(token: u32) -> Self {
        Self {
            token: Some(token),
            ..Self::default()
        }
    }

    /// Whether it is seen.
    #[cfg(test)]
    pub(crate) fn is_visible(&self) -> bool {
        self.config & NOT_VISIBLE == 0
    }

    /// The handles in it, each as often as it is there.
    pub(crate) fn handles(&self) -> impl Iterator<Item = u32> {
        let binders = [self.token, self.application.token, self.window, self.focus];
        binders.into_iter().flatten()
    }

    /// The window as it is on the display with `stack`, as layer `id`, at
    /// `site`.
    #[expect(clippy::cast_possible_truncation, reason = "sides are small")]
    pub(crate) fn placed(&self, id: i32, stack: i32, site: &Site) -> Self {
        let mut placed = self.clone();
        placed.id = id;
        placed.display = stack;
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
        placed.transform = back.parts();
        let on_display = |edges: &Edges| site.map.bounds(rect(*edges));
        let crop = |r: Rect| site.crop.map_or(r, |crop| r.intersect(crop));
        placed.touchable = if self.replace {
            vec![whole(site.crop.unwrap_or(site.whole))]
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

/// The call that tells a listener of `windows`, those of each of `displays`
/// from the front to the back, as they are at the refresh at `time`.
#[expect(clippy::cast_precision_loss, reason = "sides are small")]
pub(crate) fn changed(windows: &[WindowInfo], displays: &[Placed], time: i64) -> Parcel {
    let mut p = Parcel::new();
    let count = i32::try_from(windows.len()).expect("few windows");
    // `WindowInfosUpdate`, present.
    p.interface_token(LISTENER).i32(1).i32(count);
    for window in windows {
        window.write(&mut p);
    }
    // Each display: its number, its size as it is turned, and the map to it
    // from the panel, where touches are.
    p.i32(i32::try_from(displays.len()).expect("few displays"));
    for &Placed { stack, size, turn } in displays {
        let (width, height) = turn.size(size);
        p.i32(stack).i32(width).i32(height);
        let to_panel = turn.to_panel((size.0 as f32, size.1 as f32));
        for part in to_panel.inverse().unwrap_or(Map::IDENTITY).parts() {
            p.f32(part);
        }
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

/// Android's window manager, its name, and the call that turns a display and
/// keeps it so: Android 16's.
pub(crate) const WINDOW_MANAGER: &str = "window";
pub(crate) const WINDOW_MANAGER_INTERFACE: &str = "android.view.IWindowManager";
pub(crate) const FREEZE_DISPLAY_ROTATION: u32 = 57;

/// The call that asks the window manager for display 0 turned by `turn`. An
/// app that says how it is to be seen still decides while it is.
pub(crate) fn freeze(turn: Turn) -> Parcel {
    let mut p = Parcel::new();
    p.interface_token(WINDOW_MANAGER_INTERFACE).i32(0);
    p.i32(turn.rotation()).string(Some("budwood"));
    p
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

#[cfg(test)]
mod tests {
    use super::*;

    fn first(size: (i32, i32), turn: Turn) -> Placed {
        Placed {
            stack: 0,
            size,
            turn,
        }
    }

    /// A window with something in every part.
    fn window() -> WindowInfo {
        WindowInfo {
            token: Some(3),
            timeout: 5000,
            id: 9,
            name: Some("a window".into()),
            layout: [1, 2],
            frame: [1, 2, 3, 4],
            content: [5, 6],
            inset: 7,
            scale: 1.5,
            alpha: 0.5,
            transform: [1.0, 2.0, 3.0, 4.0, 5.0, 6.0],
            occlusion: 2,
            owner: [100, 1000],
            package: Some("a.package".into()),
            config: 1 << 9,
            display: 4,
            application: Application {
                token: Some(5),
                name: Some("an app".into()),
                timeout: 77,
            },
            touchable: vec![[0, 0, 10, 5], [0, 5, 4, 8]],
            replace: false,
            crop: None,
            window: Some(6),
            focus: None,
            occludes: true,
        }
    }

    /// The handle at `at` in the parcel `data`, if there is one.
    fn handle(data: &[u8], at: usize) -> Option<u32> {
        let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
        (word(at) == u32::from_le_bytes([0x85, b'*', b'h', b's'])).then(|| word(at + 8))
    }

    fn read(data: &[u8]) -> Option<Option<WindowInfo>> {
        let mut r = Reader::new(data);
        let read = WindowInfo::read(&mut r, &|at| handle(data, at), &|_| Some(12));
        assert!(read.is_none() || r.at() == data.len(), "all of it");
        read
    }

    #[test]
    fn a_window_is_written_as_it_is_read() {
        let mut p = Parcel::new();
        window().write(&mut p);
        let data = p.into_data();
        // Its crop is a layer, given by its handle.
        let mut expected = window();
        expected.crop = Some(12);
        assert_eq!(read(&data), Some(Some(expected)));
        assert_eq!(read(&[0; 4]), Some(None), "no window");
        for len in (0..data.len()).step_by(4) {
            assert_eq!(read(&data[..len]), None, "{len}");
        }
        // One without a name is given one, or it would be taken for none.
        for name in [None, Some(String::new())] {
            let mut p = Parcel::new();
            WindowInfo { name, ..window() }.write(&mut p);
            let named = read(p.data()).unwrap().unwrap();
            assert_eq!(named.name.as_deref(), Some("window"));
        }
        let handles: Vec<u32> = window().handles().collect();
        assert_eq!(handles, [3, 5, 6]);
    }

    #[test]
    fn regions_have_their_bounds_last() {
        let written = |rects: &[Edges]| {
            let mut p = Parcel::new();
            write_region(&mut p, rects);
            let data = p.into_data();
            let words = data.as_chunks::<4>().0.iter();
            let words: Vec<i32> = words.map(|w| i32::from_le_bytes(*w)).collect();
            assert_eq!(read_region(&mut Reader::new(&data)), Some(rects.to_vec()));
            words
        };
        assert_eq!(written(&[]), [20, 1, 0, 0, 0, 0]);
        assert_eq!(written(&[[1, 2, 3, 4]]), [20, 1, 1, 2, 3, 4]);
        let two = [[5, 0, 9, 2], [1, 2, 3, 4]];
        assert_eq!(written(&two), [52, 3, 5, 0, 9, 2, 1, 2, 3, 4, 1, 0, 9, 4]);
    }

    #[test]
    fn what_is_empty_is_no_part_of_a_region() {
        let mut p = Parcel::new();
        p.i32(68).i32(4);
        for edge in [1, 1, 1, 5, 1, 1, 5, 1, 0, 0, 2, 3, 0, 0, 5, 5] {
            p.i32(edge);
        }
        let read = read_region(&mut Reader::new(p.data()));
        assert_eq!(read, Some(vec![[0, 0, 2, 3]]));
    }

    fn site() -> Site {
        Site {
            // Twice as large, from 100, 50.
            map: Map {
                a: 2.0,
                b: 0.0,
                c: 0.0,
                d: 2.0,
                tx: 100.0,
                ty: 50.0,
            },
            frame: Rect::new(100.0, 50.4, 120.5, 90.0),
            whole: Rect::new(90.0, 40.0, 130.0, 95.0),
            size: Some((10.0, 20.0)),
            alpha: 0.25,
            visible: true,
            trusted: false,
            crop: None,
        }
    }

    #[test]
    fn a_turned_display_has_its_windows_on_the_panel() {
        let turn = Turn::from_rotation(1).unwrap();
        // On a panel of 1080 by 2400: the display's top is its right side.
        let placed = window().placed(31, 0, &site().seen_by(turn.to_panel((1080.0, 2400.0))));
        assert_eq!(placed.frame, [990, 100, 1030, 121]);
        assert_eq!(placed.touchable[0], [1020, 100, 1030, 120]);
        // Down the panel is across the window, and to its left is down.
        assert_eq!(placed.transform, [0.0, 0.5, -50.0, -0.5, 0.0, 515.0]);
        let mut cropped = site();
        cropped.crop = Some(Rect::new(0.0, 0.0, 10.0, 20.0));
        let cropped = cropped.seen_by(turn.to_panel((1080.0, 2400.0)));
        assert_eq!(cropped.crop, Some(Rect::new(1060.0, 0.0, 1080.0, 10.0)));
        assert_eq!(cropped.whole, Rect::new(985.0, 90.0, 1040.0, 130.0));

        // The display: its size as it is seen, and from the panel to it.
        let news = changed(&[], &[first((1080, 2400), turn)], 1);
        let mut display = Parcel::new();
        display.i32(1).i32(0).i32(2400).i32(1080);
        for part in [0.0, 1.0, 0.0, -1.0, 0.0, 1080.0] {
            display.f32(part);
        }
        display.i64(1).i64(1);
        assert!(news.data().ends_with(display.data()));
    }

    #[test]
    fn a_window_is_placed_on_the_display() {
        let placed = window().placed(31, 0, &site());
        assert_eq!((placed.id, placed.display), (31, 0));
        assert_eq!(placed.frame, [100, 50, 121, 90]);
        assert_eq!((placed.alpha, placed.content), (0.25, [20, 10]));
        // From the display to the window.
        assert_eq!(placed.transform, [0.5, 0.0, -50.0, 0.0, 0.5, -25.0]);
        let touchable = [[100, 50, 120, 60], [100, 60, 108, 66]];
        assert_eq!(placed.touchable, touchable);
        assert_eq!(placed.config, 1 << 9);
        assert_eq!((placed.token, placed.name), (Some(3), window().name));
        // A turned one: across is down in the window.
        let mut turned = site();
        turned.map = Map {
            a: 0.0,
            b: -1.0,
            c: 1.0,
            d: 0.0,
            tx: 0.0,
            ty: 0.0,
        };
        let placed = window().placed(31, 0, &turned);
        assert_eq!(placed.transform, [0.0, 1.0, 0.0, -1.0, 0.0, 0.0]);
    }

    #[test]
    fn a_window_is_touched_where_it_and_its_crop_say() {
        let mut at = site();
        at.crop = Some(Rect::new(0.0, 55.0, 110.0, 60.0));
        let placed = window().placed(1, 0, &at);
        assert_eq!(placed.touchable, [[100, 55, 110, 60]], "the rest is out");
        let all = WindowInfo {
            replace: true,
            ..window()
        };
        assert_eq!(all.placed(1, 0, &at).touchable, [[0, 55, 110, 60]]);
        assert_eq!(all.placed(1, 0, &site()).touchable, [[90, 40, 130, 95]]);
        // One with no size is touched nowhere, but if all of it is.
        let mut none = site();
        none.size = None;
        assert_eq!(window().placed(1, 0, &none).touchable, [[0; 4]; 0]);
        assert_eq!(all.placed(1, 0, &none).touchable.len(), 1);
        none.whole = Rect::new(4.0, 4.0, 4.0, 9.0);
        assert_eq!(all.placed(1, 0, &none).touchable, [[0; 4]; 0]);
    }

    #[test]
    fn a_window_says_if_it_is_seen_and_trusted() {
        let config = |config, visible, trusted| {
            let info = WindowInfo { config, ..window() };
            let at = Site {
                visible,
                trusted,
                ..site()
            };
            info.placed(1, 0, &at).config
        };
        assert_eq!(config(8, true, false), 8);
        assert_eq!(config(8, false, false), 8 | 2);
        assert_eq!(config(8 | 2, true, false), 8, "it was not");
        assert_eq!(config(8, true, true), 8 | 256);
        assert_eq!(config(256, true, false), 256, "WindowManager said so");
        // Only one with a channel, or said to have none, takes input.
        assert!(window().takes_input());
        let mut other = WindowInfo::default();
        assert!(!other.takes_input());
        other.config = 1;
        assert!(other.takes_input());
        other.config = 2;
        assert!(!other.takes_input());
    }

    #[test]
    fn the_news_has_the_windows_and_the_display() {
        let windows = [window(), window()];
        let news = changed(&windows, &[first((1080, 2400), Turn::default())], 1234);
        let mut expected = Parcel::new();
        expected.interface_token("android.gui.IWindowInfosListener");
        expected.i32(1).i32(2);
        for window in &windows {
            window.write(&mut expected);
        }
        expected.i32(1).i32(0).i32(1080).i32(2400);
        for part in [1.0, 0.0, 0.0, 0.0, 1.0, 0.0] {
            expected.f32(part);
        }
        expected.i64(1234).i64(1234);
        assert_eq!(news.data(), expected.data());
    }

    #[test]
    fn a_window_is_asked_to_be_given_the_keyboard() {
        let focus = Focus {
            token: Some(8),
            name: Some("a window".into()),
            time: 55,
            display: 0,
        };
        let call = focus.call();
        let mut r = Reader::new(call.data());
        let interface = r.interface_token();
        assert_eq!(interface.as_deref(), Some("android.os.IInputFlinger"));
        assert_eq!(r.i32(), Some(1), "present");
        let read = Focus::read(&mut r, &|at| handle(call.data(), at));
        assert_eq!((read, r.at()), (Some(focus), call.data().len()));
    }
}
