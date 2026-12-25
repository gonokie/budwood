//! How the budwood app's window looks: a header, and the apps below it.
//!
//! What is in it, and what a click does, is `library.rs`'s.

use std::ffi::{CStr, CString};
use std::ptr::null_mut;

use super::{
    ICON_EDGE, Id, Point, Rect, class, image, new_class, objc_msgSend, sel_registerName, selector,
    string,
};

/// The room an app has, and its icon's side, in points.
const CELL: (f64, f64) = (124.0, 132.0);
const ICON: f64 = 72.0;
/// The least space between two of them, and the space around all.
const GAP: f64 = 8.0;
const MARGIN: f64 = 24.0;
/// The header's height, with the window's own buttons in it.
const HEADER: f64 = 112.0;
/// How round an icon is, and what lights up behind it.
const ROUND: f64 = 17.0;
/// The logo's leaf, and one dark enough for white words on it.
const LEAF: (f64, f64, f64) = (0.41, 0.85, 0.60);
const DEEP_LEAF: (f64, f64, f64) = (0.12, 0.54, 0.33);
/// Neither light nor dark, so that it suits both.
const GREY: (f64, f64, f64) = (0.5, 0.5, 0.5);
/// `NSFontWeight`s.
const REGULAR: f64 = 0.0;
const MEDIUM: f64 = 0.23;
const BOLD: f64 = 0.4;
/// `NSTextAlignmentCenter`.
const CENTERED: i64 = 1;

/// An app in the window, or one on its way there.
#[derive(Debug)]
pub(super) struct Tile<'a> {
    pub(super) name: &'a str,
    /// A picture, or nothing.
    pub(super) icon: &'a [u8],
    /// What a click tells, unless it is being installed.
    pub(super) tag: Option<i64>,
    pub(super) is_chosen: bool,
}

/// What the window is made of, for the main thread only.
#[derive(Debug, Clone, Copy)]
pub(super) struct Shelf {
    root: Id,
    status: Id,
    dot: Id,
    spinner: Id,
    pub(super) search: Id,
    install: Id,
    scroll: Id,
    content: Id,
    notice: Id,
    drop: Id,
    tiles: Id,
    /// What is told of clicks.
    listener: Id,
}

// SAFETY: these are only used on the main thread.
unsafe impl Send for Shelf {}
// SAFETY: as above.
unsafe impl Sync for Shelf {}

fn color((red, green, blue): (f64, f64, f64), alpha: f64) -> Id {
    send!(
        class(c"NSColor"),
        c"colorWithSRGBRed:green:blue:alpha:",
        red => f64,
        green => f64,
        blue => f64,
        alpha => f64;
        Id
    )
}

fn paint(layer: Id, color: Id) {
    let color = send!(color, c"CGColor"; Id);
    send!(layer, c"setBackgroundColor:", color => Id; ());
}

fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn view(name: &CStr) -> Id {
    send!(class(name), c"new"; Id)
}

fn place(view: Id, area: Rect) {
    send!(view, c"setFrame:", area => Rect; ());
}

fn text(says: &str, size: f64, weight: f64) -> Id {
    let label = send!(
        class(c"NSTextField"),
        c"labelWithString:",
        string(&CString::new(says).unwrap_or_default()) => Id;
        Id
    );
    let font = send!(
        class(c"NSFont"),
        c"systemFontOfSize:weight:",
        size => f64,
        weight => f64;
        Id
    );
    send!(label, c"setFont:", font => Id; ());
    // `NSLineBreakByTruncatingTail`.
    send!(label, c"setLineBreakMode:", 4 => u64; ());
    label
}

fn quiet(label: Id) -> Id {
    let color = send!(class(c"NSColor"), c"secondaryLabelColor"; Id);
    send!(label, c"setTextColor:", color => Id; ());
    label
}

fn say(label: Id, says: &str) {
    let says = CString::new(says).unwrap_or_default();
    send!(label, c"setStringValue:", string(&says) => Id; ());
}

/// One of macOS's own symbols, `size` points high.
fn symbol(name: &CStr, size: f64) -> Id {
    let image = send!(
        class(c"NSImage"),
        c"imageWithSystemSymbolName:accessibilityDescription:",
        string(name) => Id,
        null_mut() => Id;
        Id
    );
    let how = send!(
        class(c"NSImageSymbolConfiguration"),
        c"configurationWithPointSize:weight:",
        size => f64,
        MEDIUM => f64;
        Id
    );
    send!(image, c"imageWithSymbolConfiguration:", how => Id; Id)
}

/// What turns while something is done.
fn spinner(small: bool) -> Id {
    let spinner = view(c"NSProgressIndicator");
    // `NSProgressIndicatorStyleSpinning`, and `NSControlSizeSmall`.
    send!(spinner, c"setStyle:", 1 => u64; ());
    send!(spinner, c"setControlSize:", u64::from(small) => u64; ());
    send!(spinner, c"setDisplayedWhenStopped:", false => bool; ());
    spinner
}

/// A ground that shows what is behind it, blurred.
fn glass(material: i64, blends: i64) -> Id {
    let glass = view(c"NSVisualEffectView");
    send!(glass, c"setMaterial:", material => i64; ());
    send!(glass, c"setBlendingMode:", blends => i64; ());
    glass
}

/// What lets less of that through, in the logo's black, or nearly white, as the
/// Mac's look is.
fn ground() -> Id {
    let changed = (
        c"viewDidChangeEffectiveAppearance",
        looks_other as super::Method,
    );
    let ground = send!(new_class(c"NSView", c"BudwoodGround", &[changed]), c"new"; Id);
    // As wide and high as the window.
    send!(ground, c"setAutoresizingMask:", 2 | 16 => u64; ());
    ground
}

/// The Mac's look has changed, or `ground` is new in the window. AppKit gives
/// no more than the first two.
unsafe extern "C" fn looks_other(ground: Id, _: Id, _: Id) {
    super::pooled(|| {
        let looks = send!(ground, c"effectiveAppearance"; Id);
        let name = send!(looks, c"name"; Id);
        let is_dark = send!(name, c"containsString:", string(c"Dark") => Id; bool);
        let (ground_color, alpha) = if is_dark {
            ((0.067, 0.082, 0.071), 0.7)
        } else {
            ((0.98, 0.99, 0.98), 0.6)
        };
        paint(layer_of(ground), color(ground_color, alpha));
    });
}

fn round(layer: Id, radius: f64) {
    send!(layer, c"setCornerRadius:", radius => f64; ());
    // `kCACornerCurveContinuous`, as macOS's own icons have it.
    send!(layer, c"setCornerCurve:", string(c"continuous") => Id; ());
}

fn layer_of(view: Id) -> Id {
    send!(view, c"setWantsLayer:", true => bool; ());
    send!(view, c"layer"; Id)
}

impl Shelf {
    /// Fills `window`, whose controls tell `listener`.
    pub(super) fn new(window: Id, listener: Id) -> Self {
        send!(window, c"setTitlebarAppearsTransparent:", true => bool; ());
        // `NSWindowTitleHidden`: the header has one.
        send!(window, c"setTitleVisibility:", 1 => i64; ());
        send!(window, c"setMovableByWindowBackground:", true => bool; ());
        // `NSVisualEffectMaterialUnderWindowBackground`, behind the window.
        let root = glass(21, 0);
        send!(window, c"setContentView:", root => Id; ());
        let add = |view: Id| {
            send!(root, c"addSubview:", view => Id; ());
            view
        };
        let bounds = send!(root, c"bounds"; Rect);
        place(add(ground()), bounds);
        let title = add(text("Apps", 28.0, BOLD));
        // `NSViewMinYMargin`: it stays at the top.
        send!(title, c"setAutoresizingMask:", 8 => u64; ());
        let at = rect(MARGIN - 2.0, bounds.height - 74.0, 160.0, 36.0);
        place(title, at);
        let status = add(quiet(text("", 12.0, REGULAR)));
        let dot = add(view(c"NSView"));
        let ground = layer_of(dot);
        send!(ground, c"setCornerRadius:", 4.0 => f64; ());
        paint(ground, color(LEAF, 1.0));
        let spinner = add(spinner(true));

        let search = add(view(c"NSSearchField"));
        send!(search, c"setPlaceholderString:", string(c"Search") => Id; ());
        send!(search, c"setSendsSearchStringImmediately:", true => bool; ());
        send!(search, c"setTarget:", listener => Id; ());
        send!(search, c"setAction:", selector(c"searches:") => Id; ());
        let install = add(send!(
            class(c"NSButton"),
            c"buttonWithTitle:image:target:action:",
            string(c"Install") => Id,
            symbol(c"plus", 12.0) => Id,
            listener => Id,
            selector(c"chooses:") => Id;
            Id
        ));
        send!(install, c"setBezelColor:", color(DEEP_LEAF, 1.0) => Id; ());
        let hint = c"Install an app from an APK, or drop one on the window";
        send!(install, c"setToolTip:", string(hint) => Id; ());
        for control in [search, install] {
            // `NSControlSizeLarge`.
            send!(control, c"setControlSize:", 3 => u64; ());
        }

        let scroll = add(view(c"NSScrollView"));
        let content = view(c"NSView");
        send!(scroll, c"setHasVerticalScroller:", true => bool; ());
        // `NSScrollerStyleOverlay`.
        send!(scroll, c"setScrollerStyle:", 1 => i64; ());
        send!(scroll, c"setDrawsBackground:", false => bool; ());
        send!(scroll, c"setAutomaticallyAdjustsContentInsets:", false => bool; ());
        send!(scroll, c"setDocumentView:", content => Id; ());
        let notice = add(view(c"NSView"));
        let drop = add(drop_sign());
        let methods = [
            (c"mouseEntered:", enters as super::Method),
            (c"mouseExited:", leaves),
        ];
        Self {
            root,
            status,
            dot,
            spinner,
            search,
            install,
            scroll,
            content,
            notice,
            drop,
            tiles: new_class(c"NSButton", c"BudwoodTile", &methods),
            listener,
        }
    }

    /// Puts everything in its place, in a window of any size.
    pub(super) fn arrange(&self) {
        let area = send!(self.root, c"bounds"; Rect);
        let top = area.height;
        place(self.dot, rect(MARGIN, top - 90.0, 8.0, 8.0));
        place(self.spinner, rect(MARGIN - 4.0, top - 94.0, 16.0, 16.0));
        let wide = (area.width - 2.0 * MARGIN - 16.0).max(0.0);
        place(self.status, rect(MARGIN + 16.0, top - 95.0, wide, 17.0));
        let install = send!(self.install, c"fittingSize"; Point);
        let right = area.width - MARGIN;
        let middle = top - 56.0;
        let at = middle - install.y / 2.0;
        place(
            self.install,
            rect(right - install.x, at, install.x, install.y),
        );
        let search = send!(self.search, c"fittingSize"; Point);
        let right = right - install.x - 10.0;
        let wide = (right - MARGIN - 90.0).clamp(80.0, 220.0);
        let at = middle - search.y / 2.0;
        place(self.search, rect(right - wide, at, wide, search.y));

        let below = rect(0.0, 0.0, area.width, (top - HEADER).max(0.0));
        place(self.scroll, below);
        let size = send!(self.notice, c"frame"; Rect);
        let x = ((below.width - size.width) / 2.0).floor();
        let y = ((below.height - size.height) / 2.0 + 24.0).floor();
        place(self.notice, rect(x, y, size.width, size.height));
        let drop = rect(12.0, 12.0, area.width - 24.0, top - 52.0);
        place(self.drop, drop);
        let signs = send!(self.drop, c"subviews"; Id);
        let sign = send!(signs, c"firstObject"; Id);
        let size = send!(sign, c"frame"; Rect);
        let x = ((drop.width - size.width) / 2.0).floor();
        let y = ((drop.height - size.height) / 2.0).floor();
        place(sign, rect(x, y, size.width, size.height));

        let tiles = send!(self.content, c"subviews"; Id);
        let count = send!(tiles, c"count"; usize);
        let rows = count.div_ceil(across(below.width));
        let height = (times(rows, CELL.1) + MARGIN).max(below.height);
        let size = Point {
            x: below.width,
            y: height,
        };
        // An `NSSize` is as an `NSPoint`.
        send!(self.content, c"setFrameSize:", size => Point; ());
        for number in 0..count {
            let (x, y) = cell(number, below.width);
            let tile = send!(tiles, c"objectAtIndex:", number => usize; Id);
            // The view counts up from the bottom.
            place(tile, rect(x, height - y - CELL.1, CELL.0, CELL.1));
        }
    }

    /// Shows `tiles`, and nothing of before.
    pub(super) fn fill(&self, tiles: &[Tile<'_>]) {
        // As far from the top as it was.
        let seen = |content: Id| {
            let height = send!(content, c"frame"; Rect).height;
            (height, send!(content, c"visibleRect"; Rect))
        };
        let (height, area) = seen(self.content);
        let above = height - area.y - area.height;
        empty(self.content);
        for tile in tiles {
            send!(self.content, c"addSubview:", self.tile(tile) => Id; ());
        }
        self.arrange();
        let (height, area) = seen(self.content);
        let y = (height - above - area.height).max(0.0);
        send!(self.content, c"scrollPoint:", Point { x: 0.0, y } => Point; ());
        self.light_pointed();
    }

    /// Lights up the tile under the pointer, which AppKit tells only of moves.
    fn light_pointed(&self) {
        let window = send!(self.content, c"window"; Id);
        let at = send!(window, c"mouseLocationOutsideOfEventStream"; Point);
        let view = send!(self.root, c"hitTest:", at => Point; Id);
        if send!(view, c"isKindOfClass:", self.tiles => Id; bool) {
            light(view, true);
        }
    }

    /// Says what budwood does, or how it is: `ready`, or not yet.
    pub(super) fn say(&self, says: &str, busy: bool, ready: bool) {
        say(self.status, says);
        send!(self.dot, c"setHidden:", busy => bool; ());
        paint(
            layer_of(self.dot),
            if ready {
                color(LEAF, 1.0)
            } else {
                color(GREY, 0.6)
            },
        );
        if busy {
            send!(self.spinner, c"startAnimation:", null_mut() => Id; ());
        } else {
            send!(self.spinner, c"stopAnimation:", null_mut() => Id; ());
        }
    }

    /// Says something where the apps would be, or nothing.
    pub(super) fn notice(&self, says: Option<(&str, &str)>, with_logo: bool) {
        empty(self.notice);
        let Some((title, more)) = says else {
            return;
        };
        let mut views = Vec::new();
        if with_logo {
            let mac = send!(class(c"NSApplication"), c"sharedApplication"; Id);
            let logo = send!(mac, c"applicationIconImage"; Id);
            let logo = send!(class(c"NSImageView"), c"imageViewWithImage:", logo => Id; Id);
            views.push((logo, (88.0, 88.0)));
        } else {
            let sign = picture(symbol(c"magnifyingglass", 34.0));
            views.push((sign, (48.0, 48.0)));
        }
        views.push((text(title, 17.0, BOLD), (360.0, 24.0)));
        views.push((quiet(text(more, 13.0, REGULAR)), (360.0, 18.0)));
        stack(self.notice, &views);
        self.arrange();
    }

    /// Shows where files may be dropped, as they are over the window.
    pub(super) fn offer(&self, offers: bool) {
        send!(self.drop, c"setHidden:", !offers => bool; ());
    }

    fn tile(&self, tile: &Tile<'_>) -> Id {
        let cell = view(c"NSView");
        let layer = layer_of(cell);
        let fill = send!(class(c"CALayer"), c"layer"; Id);
        let area = rect(0.0, 0.0, CELL.0, CELL.1);
        send!(fill, c"setFrame:", area => Rect; ());
        round(fill, ROUND);
        if tile.is_chosen {
            paint(fill, color(LEAF, 0.24));
        }
        let left = (CELL.0 - ICON) / 2.0;
        let place_of_icon = rect(left, CELL.1 - ICON - 14.0, ICON, ICON);
        let icon = icon_layer(tile);
        send!(icon, c"setFrame:", place_of_icon => Rect; ());
        for part in [fill, icon] {
            send!(layer, c"addSublayer:", part => Id; ());
        }
        // For when the pointer is there.
        keep(layer, c"fill", fill);
        keep(layer, c"icon", icon);
        let chosen = if tile.is_chosen { fill } else { null_mut() };
        keep(layer, c"chosen", chosen);

        let name = text(tile.name, 13.0, MEDIUM);
        send!(name, c"setAlignment:", CENTERED => i64; ());
        place(name, rect(6.0, 15.0, CELL.0 - 12.0, 18.0));
        send!(cell, c"addSubview:", name => Id; ());
        let Some(tag) = tile.tag else {
            quiet(name);
            let spinner = spinner(false);
            let middle = place_of_icon.y + ICON / 2.0 - 16.0;
            place(spinner, rect(CELL.0 / 2.0 - 16.0, middle, 32.0, 32.0));
            send!(spinner, c"startAnimation:", null_mut() => Id; ());
            send!(cell, c"addSubview:", spinner => Id; ());
            return cell;
        };
        if tile.icon.is_empty() {
            let first: String = tile.name.chars().take(1).collect();
            let letter = quiet(text(&first.to_uppercase(), 30.0, MEDIUM));
            send!(letter, c"setAlignment:", CENTERED => i64; ());
            let area = rect(left, place_of_icon.y + 17.0, ICON, 38.0);
            place(letter, area);
            send!(cell, c"addSubview:", letter => Id; ());
        }
        send!(cell, c"addSubview:", self.button(tile.name, tag) => Id; ());
        cell
    }

    /// What is clicked, over all of a tile, and not seen.
    fn button(&self, name: &str, tag: i64) -> Id {
        let name = CString::new(name).unwrap_or_default();
        let button = send!(self.tiles, c"new"; Id);
        place(button, rect(0.0, 0.0, CELL.0, CELL.1));
        send!(button, c"setTransparent:", true => bool; ());
        send!(button, c"setTitle:", string(&name) => Id; ());
        send!(button, c"setToolTip:", string(&name) => Id; ());
        send!(button, c"setTag:", tag => i64; ());
        send!(button, c"setTarget:", self.listener => Id; ());
        send!(button, c"setAction:", selector(c"opens:") => Id; ());
        // `NSTrackingMouseEnteredAndExited`, `ActiveInKeyWindow` and
        // `InVisibleRect`.
        let area = send!(class(c"NSTrackingArea"), c"alloc"; Id);
        let area = send!(
            area,
            c"initWithRect:options:owner:userInfo:",
            rect(0.0, 0.0, 0.0, 0.0) => Rect,
            0x01 | 0x20 | 0x200 => u64,
            button => Id,
            null_mut() => Id;
            Id
        );
        send!(button, c"addTrackingArea:", area => Id; ());
        button
    }
}

/// An app's icon, with a shadow; a grey one if there is no picture.
fn icon_layer(tile: &Tile<'_>) -> Id {
    let new = || send!(class(c"CALayer"), c"layer"; Id);
    let (holder, icon) = (new(), new());
    send!(icon, c"setFrame:", rect(0.0, 0.0, ICON, ICON) => Rect; ());
    round(icon, ROUND);
    send!(icon, c"setMasksToBounds:", true => bool; ());
    if let Some(picture) = image(tile.icon) {
        send!(icon, c"setContents:", picture => Id; ());
        let inner = 1.0 - 2.0 * ICON_EDGE;
        let part = rect(ICON_EDGE, ICON_EDGE, inner, inner);
        send!(icon, c"setContentsRect:", part => Rect; ());
        // A white one has an edge on a light window too.
        send!(icon, c"setBorderWidth:", 0.5 => f64; ());
        let edge = send!(color(GREY, 0.35), c"CGColor"; Id);
        send!(icon, c"setBorderColor:", edge => Id; ());
        send!(holder, c"setShadowOpacity:", 0.28 => f32; ());
        send!(holder, c"setShadowRadius:", 5.0 => f64; ());
        let down = Point { x: 0.0, y: -3.0 };
        send!(holder, c"setShadowOffset:", down => Point; ());
    } else {
        paint(icon, color(GREY, 0.2));
    }
    send!(holder, c"addSublayer:", icon => Id; ());
    holder
}

/// Has `layer` know `other` by `name`.
fn keep(layer: Id, name: &CStr, other: Id) {
    send!(layer, c"setValue:forKey:", other => Id, string(name) => Id; ());
}

/// The parts of the tile whose button is `button`.
fn parts(button: Id) -> [Id; 3] {
    let layer = send!(send!(button, c"superview"; Id), c"layer"; Id);
    [c"fill", c"icon", c"chosen"].map(|name| send!(layer, c"valueForKey:", string(name) => Id; Id))
}

/// Lights a tile up, or no longer. Core Animation makes it gradual.
fn light(button: Id, on: bool) {
    let [fill, icon, chosen] = parts(button);
    if chosen.is_null() {
        paint(fill, color(GREY, if on { 0.16 } else { 0.0 }));
    }
    let workspace = send!(class(c"NSWorkspace"), c"sharedWorkspace"; Id);
    if !send!(workspace, c"accessibilityDisplayShouldReduceMotion"; bool) {
        let scale = if on { 1.06 } else { 1.0 };
        let scale = send!(class(c"NSNumber"), c"numberWithDouble:", scale => f64; Id);
        let path = string(c"transform.scale");
        send!(icon, c"setValue:forKeyPath:", scale => Id, path => Id; ());
    }
}

unsafe extern "C" fn enters(button: Id, _: Id, _: Id) {
    super::pooled(|| light(button, true));
}

unsafe extern "C" fn leaves(button: Id, _: Id, _: Id) {
    super::pooled(|| light(button, false));
}

fn empty(view: Id) {
    let old = send!(send!(view, c"subviews"; Id), c"copy"; Id);
    let remove = selector(c"removeFromSuperview");
    send!(old, c"makeObjectsPerformSelector:", remove => Id; ());
    send!(old, c"release"; ());
}

fn picture(image: Id) -> Id {
    let view = send!(class(c"NSImageView"), c"imageViewWithImage:", image => Id; Id);
    let color = send!(class(c"NSColor"), c"secondaryLabelColor"; Id);
    send!(view, c"setContentTintColor:", color => Id; ());
    view
}

/// Puts `views` of these sizes in `parent`, each below the one before, and
/// makes it as large.
fn stack(parent: Id, views: &[(Id, (f64, f64))]) {
    const SPACE: f64 = 8.0;
    let width = views.iter().map(|(_, size)| size.0).fold(0.0, f64::max);
    let height: f64 = views.iter().map(|(_, size)| size.1 + SPACE).sum();
    place(parent, rect(0.0, 0.0, width, height));
    let mut top = height;
    for &(view, (wide, high)) in views {
        top -= high;
        place(view, rect((width - wide) / 2.0, top, wide, high));
        top -= SPACE;
        if send!(view, c"isKindOfClass:", class(c"NSTextField") => Id; bool) {
            send!(view, c"setAlignment:", CENTERED => i64; ());
        }
        send!(parent, c"addSubview:", view => Id; ());
    }
}

/// What covers the window while files are over it.
fn drop_sign() -> Id {
    // `NSVisualEffectMaterialHUDWindow`, over what is in the window.
    let sign = glass(13, 1);
    let layer = layer_of(sign);
    round(layer, 18.0);
    send!(layer, c"setMasksToBounds:", true => bool; ());
    send!(layer, c"setBorderWidth:", 2.5 => f64; ());
    let edge = send!(color(LEAF, 1.0), c"CGColor"; Id);
    send!(layer, c"setBorderColor:", edge => Id; ());
    let words = view(c"NSView");
    let arrow = picture(symbol(c"arrow.down.app.fill", 52.0));
    send!(arrow, c"setContentTintColor:", color(LEAF, 1.0) => Id; ());
    let title = text("Drop to install", 20.0, BOLD);
    let more = quiet(text("APK, APKM, XAPK or APKS", 13.0, REGULAR));
    let views = [
        (arrow, (72.0, 68.0)),
        (title, (300.0, 26.0)),
        (more, (300.0, 18.0)),
    ];
    stack(words, &views);
    send!(sign, c"addSubview:", words => Id; ());
    send!(sign, c"setHidden:", true => bool; ());
    sign
}

fn times(count: usize, step: f64) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(0)) * step
}

/// How many are in a row, in a window `width` wide.
fn across(width: f64) -> usize {
    let room = (width - 2.0 * MARGIN + GAP) / (CELL.0 + GAP);
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a few apps"
    )]
    let across = room as usize;
    across.max(1)
}

/// Where tile `number` is, from the top left: rows go from edge to edge.
fn cell(number: usize, width: f64) -> (f64, f64) {
    let across = across(width);
    let step = if across > 1 {
        (width - 2.0 * MARGIN - CELL.0) / times(across - 1, 1.0)
    } else {
        0.0
    };
    let x = MARGIN + times(number % across, step);
    (x.floor(), times(number / across, CELL.1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_go_from_edge_to_edge() {
        assert_eq!(across(760.0), 5);
        assert_eq!(cell(0, 760.0), (MARGIN, 0.0));
        assert_eq!(cell(4, 760.0), (760.0 - MARGIN - CELL.0, 0.0));
        assert_eq!(cell(5, 760.0), (MARGIN, CELL.1));
        // One, however narrow.
        assert_eq!(across(50.0), 1);
        assert_eq!(cell(2, 50.0), (MARGIN, 2.0 * CELL.1));
    }
}
