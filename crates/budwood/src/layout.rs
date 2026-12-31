//! What the Mac's keys type, for Android.
//!
//! Android gets the keys' codes, and looks up what each types in a file it
//! has for the keyboard, a *key character map*. budwood makes that from the
//! keyboard layout the Mac uses ([`map`]), so a French or a German keyboard
//! types in Android what is on its keys, and Option and the dead keys what
//! they do on the Mac.
//!
//! As in Android's own maps for such keyboards, a letter's key also has that
//! letter's code: apps know Control and A by it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt::Write as _;
use std::io;
use std::sync::Arc;

use lx::fs::Tmpfs;

/// Where Android looks for the map of a keyboard of that name.
pub const PATH: &str = "/vendor/usr/keychars/budwood_keyboard.kcm";
/// Android's own, for any keyboard.
pub const GENERIC: &str = "system/usr/keychars/Generic.kcm";

/// Where Android reads which parts of its own apps are off.
pub const PARTS: &str = "/vendor/etc/sysconfig";

/// A directory for [`PARTS`]. The keyboard layouts of Android's own are off:
/// it would put the one of its language over budwood's map.
pub fn parts() -> io::Result<Arc<Tmpfs>> {
    const OFF: &str = r#"<config>
    <component-override package="com.android.inputdevices">
        <component class=".InputDeviceReceiver" enabled="false"/>
    </component-override>
</config>
"#;
    let tmpfs = Tmpfs::new(0o755).map_err(|e| io::Error::other(format!("{e:?}")))?;
    std::fs::write(tmpfs.host().join("budwood.xml"), OFF)?;
    Ok(tmpfs)
}

/// The keys that type something the layout says: the Mac's code, Linux's, what
/// Android calls the key there on a US keyboard, and what that types.
const KEYS: &[(u16, u16, &str, char)] = &[
    (0, 30, "A", 'a'),
    (1, 31, "S", 's'),
    (2, 32, "D", 'd'),
    (3, 33, "F", 'f'),
    (4, 35, "H", 'h'),
    (5, 34, "G", 'g'),
    (6, 44, "Z", 'z'),
    (7, 45, "X", 'x'),
    (8, 46, "C", 'c'),
    (9, 47, "V", 'v'),
    (11, 48, "B", 'b'),
    (12, 16, "Q", 'q'),
    (13, 17, "W", 'w'),
    (14, 18, "E", 'e'),
    (15, 19, "R", 'r'),
    (16, 21, "Y", 'y'),
    (17, 20, "T", 't'),
    (31, 24, "O", 'o'),
    (32, 22, "U", 'u'),
    (34, 23, "I", 'i'),
    (35, 25, "P", 'p'),
    (37, 38, "L", 'l'),
    (38, 36, "J", 'j'),
    (40, 37, "K", 'k'),
    (45, 49, "N", 'n'),
    (46, 50, "M", 'm'),
    (18, 2, "1", '1'),
    (19, 3, "2", '2'),
    (20, 4, "3", '3'),
    (21, 5, "4", '4'),
    (23, 6, "5", '5'),
    (22, 7, "6", '6'),
    (26, 8, "7", '7'),
    (28, 9, "8", '8'),
    (25, 10, "9", '9'),
    (29, 11, "0", '0'),
    (27, 12, "MINUS", '-'),
    (24, 13, "EQUALS", '='),
    (33, 26, "LEFT_BRACKET", '['),
    (30, 27, "RIGHT_BRACKET", ']'),
    (42, 43, "BACKSLASH", '\\'),
    (41, 39, "SEMICOLON", ';'),
    (39, 40, "APOSTROPHE", '\''),
    (50, 41, "GRAVE", '`'),
    (43, 51, "COMMA", ','),
    (47, 52, "PERIOD", '.'),
    (44, 53, "SLASH", '/'),
    // Those that a US keyboard does not have: beside the left Shift, and the
    // Yen and the underscore of a Japanese one.
    (10, 86, "PLUS", '+'),
    (93, 124, "YEN", '¥'),
    (94, 89, "RO", '_'),
];

/// What a key types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Typed {
    Char(char),
    /// This accent, on the letter that comes next.
    Dead(Accent),
}

/// An accent, by itself and as Unicode has it for after a letter, which is how
/// Android's maps tell a dead key.
type Accent = (char, char);

/// The accents that Android knows dead keys of.
const ACCENTS: &[Accent] = &[
    ('`', '\u{300}'),
    ('\u{b4}', '\u{301}'),
    ('^', '\u{302}'),
    ('\u{2c6}', '\u{302}'),
    ('~', '\u{303}'),
    ('\u{2dc}', '\u{303}'),
    ('\u{af}', '\u{304}'),
    ('\u{2d8}', '\u{306}'),
    ('\u{2d9}', '\u{307}'),
    ('\u{a8}', '\u{308}'),
    ('\u{2da}', '\u{30a}'),
    ('\u{2dd}', '\u{30b}'),
    ('\u{2c7}', '\u{30c}'),
    ('\u{b8}', '\u{327}'),
    ('\u{2db}', '\u{328}'),
];

/// Shift, Caps Lock and Option, as the bits of a place in [`Key::typed`], as
/// macOS has them, and as Android's maps call them.
const HELD: [(usize, u32, &str); 3] = [(1, 2, "shift"), (2, 4, "capslock"), (4, 8, "alt")];
const LEVELS: usize = 8;

/// Set in the number of an accent.
const DEAD: u32 = 1 << 31;

/// Whether Android's maps can have `c`, which have 16 bits for each: not
/// macOS's own characters, such as the Apple logo.
fn fits(c: char) -> bool {
    !c.is_control() && c <= '\u{ffff}' && !('\u{e000}'..='\u{f8ff}').contains(&c)
}

/// A key, and what it types with each of the keys of [`HELD`] held or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    code: u16,
    typed: [Option<Typed>; LEVELS],
}

/// What the Mac's keys type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout(Vec<Key>);

impl Layout {
    /// The one the Mac uses now, if macOS says. Only the first thread may ask.
    pub fn now() -> Option<Self> {
        // SAFETY: it returns an input source to let go of, or null.
        let source = Owned(unsafe { TISCopyCurrentKeyboardLayoutInputSource() });
        Self::of(&source)
    }

    /// The one the Mac uses now, if that is another than when this was last
    /// asked. Only the first thread may ask.
    pub(crate) fn changed() -> Option<Self> {
        thread_local! {
            /// The source, held so that no other gets its address, that of its
            /// layout, and the kind of keyboard.
            static LAST: RefCell<Option<(Owned, *const c_void, u8)>> = const { RefCell::new(None) };
        }
        // SAFETY: it returns an input source to let go of, or null.
        let source = Owned(unsafe { TISCopyCurrentKeyboardLayoutInputSource() });
        if source.0.is_null() {
            return None;
        }
        let layout = source.layout();
        // SAFETY: it takes nothing.
        let keyboard = unsafe { LMGetKbdType() };
        LAST.with_borrow_mut(|last| {
            if matches!(last, Some((_, one, kind)) if (*one, *kind) == (layout, keyboard)) {
                return None;
            }
            let now = Self::of(&source);
            *last = Some((source, layout, keyboard));
            now
        })
    }

    /// It as numbers, for another process: a character, or an accent with
    /// [`DEAD`] set, for each key and what is held with it, or 0.
    pub(crate) fn to_numbers(&self) -> Vec<u32> {
        let keys = self.0.iter().flat_map(|key| key.typed);
        keys.map(|typed| match typed {
            None => 0,
            Some(Typed::Char(c)) => c.into(),
            Some(Typed::Dead((alone, _))) => DEAD | u32::from(alone),
        })
        .collect()
    }

    /// The one that `numbers` are, if they are one.
    pub(crate) fn from_numbers(numbers: &[u32]) -> Option<Self> {
        if numbers.len() != KEYS.len() * LEVELS {
            return None;
        }
        let typed = |&number: &u32| match number {
            0 => Some(None),
            _ if number & DEAD != 0 => {
                let is = |(alone, _): &&Accent| u32::from(*alone) == number & !DEAD;
                Some(Some(Typed::Dead(*ACCENTS.iter().find(is)?)))
            }
            _ => char::from_u32(number)
                .filter(|&c| fits(c))
                .map(|c| Some(Typed::Char(c))),
        };
        let keys = KEYS.iter().zip(numbers.as_chunks::<LEVELS>().0);
        let key = |(&(code, ..), numbers): (&(u16, _, _, _), &[u32; LEVELS])| {
            let typed: Option<Vec<_>> = numbers.iter().map(typed).collect();
            let typed = typed?.try_into().ok()?;
            Some(Key { code, typed })
        };
        keys.map(key).collect::<Option<_>>().map(Self)
    }

    /// One whose keys all type `c`.
    #[cfg(test)]
    pub(crate) fn all(c: char) -> Self {
        let typed = [Some(Typed::Char(c)); LEVELS];
        Self(KEYS.iter().map(|&(code, ..)| Key { code, typed }).collect())
    }

    /// That of `source`.
    fn of(source: &Owned) -> Option<Self> {
        if source.0.is_null() {
            return None;
        }
        let data = source.layout();
        if data.is_null() {
            return None;
        }
        // SAFETY: the data is some, and stays with the source.
        let layout = unsafe { CFDataGetBytePtr(data) };
        let key = |&(code, ..): &(u16, u16, &str, char)| Key {
            code,
            typed: std::array::from_fn(|level| {
                let held = HELD.iter().filter(|(bit, ..)| level & bit != 0);
                // SAFETY: the layout is there while `source` is.
                unsafe { typed(layout, code, held.map(|(_, held, _)| held).sum()) }
            }),
        };
        Some(Self(KEYS.iter().map(key).collect()))
    }
}

/// What the key `code` types with `held`.
///
/// # Safety
///
/// `layout` must be a keyboard layout.
unsafe fn typed(layout: *const u8, code: u16, held: u32) -> Option<Typed> {
    /// Space, after which a dead key types its accent alone.
    const SPACE: u16 = 49;
    // SAFETY: it takes nothing.
    let keyboard = u32::from(unsafe { LMGetKbdType() });
    let mut dead = 0;
    let mut press = |code, held| {
        let (mut text, mut len) = ([0u16; 4], 0);
        let most = text.len();
        // SAFETY: `layout` is one, and the others are as large as is said.
        let status = unsafe {
            UCKeyTranslate(
                layout,
                code,
                0,
                held,
                keyboard,
                0,
                &raw mut dead,
                most,
                &raw mut len,
                text.as_mut_ptr(),
            )
        };
        let text = String::from_utf16(text.get(..len)?).ok()?;
        let mut chars = text.chars();
        let one = chars.next().filter(|_| chars.next().is_none());
        let one = one.filter(|&c| fits(c));
        (status == 0).then_some((one, dead != 0))
    };
    let (typed, waits) = press(code, held)?;
    if !waits {
        return typed.map(Typed::Char);
    }
    let (accent, _) = press(SPACE, 0)?;
    let known = ACCENTS.iter().find(|(alone, _)| Some(*alone) == accent);
    known.map(|&accent| Typed::Dead(accent))
}

/// Android's name for each key of `layout`: a letter's for the key that types
/// it, and for the others the one it has on a US keyboard, unless that is
/// another's now.
fn names(layout: &Layout) -> BTreeMap<u16, &'static str> {
    let alone = |code| {
        let key = layout.0.iter().find(|key| key.code == code)?;
        match key.typed[0]? {
            Typed::Char(c) => Some(c),
            Typed::Dead((alone, _)) => Some(alone),
        }
    };
    let mut names = BTreeMap::new();
    let mut left: Vec<_> = KEYS
        .iter()
        .map(|&(_, _, name, types)| (name, types))
        .collect();
    let mut give = |code, wanted: &dyn Fn(&str, char) -> bool| {
        if !names.contains_key(&code)
            && let Some(at) = left.iter().position(|&(name, types)| wanted(name, types))
        {
            names.insert(code, left.remove(at).0);
        }
    };
    for &(code, ..) in KEYS {
        give(code, &|_, types| {
            types.is_ascii_lowercase() && alone(code) == Some(types)
        });
    }
    for &(code, _, own, _) in KEYS {
        give(code, &|name, _| name == own);
    }
    for &(code, ..) in KEYS {
        give(code, &|_, types| alone(code) == Some(types));
    }
    for &(code, ..) in KEYS {
        give(code, &|_, _| true);
    }
    names
}

/// The Mac's key that Android takes for its key `name`.
pub(crate) fn key(layout: &Layout, name: &str) -> Option<u16> {
    let names = names(layout);
    let mut found = names.iter().filter(|&(_, its)| *its == name);
    found.next().map(|(&code, _)| code)
}

/// `c` as a map has it.
fn literal(c: char) -> String {
    format!("'\\u{:04x}'", u32::from(c))
}

/// The map of a keyboard of `layout`, and `generic` for its other keys.
pub fn map(layout: &Layout, generic: &str) -> String {
    let names = names(layout);
    let mut map = String::new();
    let mut own = String::new();
    for &(code, linux, us, _) in KEYS {
        let name = names[&code];
        if name != us || us == "PLUS" {
            let _ = writeln!(own, "map key {linux} {name}");
        }
    }
    for key in &layout.0 {
        let name = names[&key.code];
        let label = match key.typed[0] {
            Some(Typed::Char(c)) => {
                let mut upper = c.to_uppercase();
                upper.next().filter(|_| upper.next().is_none()).unwrap_or(c)
            }
            Some(Typed::Dead((alone, _))) => alone,
            None => ' ',
        };
        let _ = writeln!(own, "key {name} {{\n    label: {}", literal(label));
        for (level, typed) in key.typed.iter().enumerate() {
            let Some(typed) = typed else { continue };
            let held: Vec<_> = HELD
                .iter()
                .filter(|(bit, ..)| level & bit != 0)
                .map(|held| held.2)
                .collect();
            let held = if held.is_empty() {
                "base".to_owned()
            } else {
                held.join("+")
            };
            let (Typed::Char(c) | Typed::Dead((_, c))) = *typed;
            let _ = writeln!(own, "    {held}: {}", literal(c));
        }
        own.push_str("}\n");
    }
    let mut ours = false;
    for line in generic.lines() {
        if let Some(name) = line
            .strip_prefix("key ")
            .and_then(|rest| rest.split_whitespace().next())
        {
            ours = names.values().any(|&other| other == name);
        }
        if !ours {
            map.push_str(line);
            map.push('\n');
        }
        ours &= line != "}";
    }
    map + &own
}

/// Whether the Mac's keys go to an input method, and not only to a layout.
pub(crate) fn is_method() -> bool {
    // SAFETY: it returns an input source to let go of, or null.
    let source = Owned(unsafe { TISCopyCurrentKeyboardInputSource() });
    if source.0.is_null() {
        return false;
    }
    // SAFETY: a constant of the framework's, set when it is loaded.
    let key = unsafe { kTISPropertyInputSourceType };
    // SAFETY: this is an input source.
    let kind = unsafe { TISGetInputSourceProperty(source.0, key) };
    // SAFETY: as above.
    let layout = unsafe { kTISTypeKeyboardLayout };
    // SAFETY: both are strings, if there is one.
    !kind.is_null() && unsafe { CFEqual(kind, layout) } == 0
}

/// Something of Core Foundation's to let go of, or null.
#[derive(Debug)]
struct Owned(*const c_void);

impl Owned {
    /// The data of its keyboard layout, or null if this source is none.
    fn layout(&self) -> *const c_void {
        // SAFETY: a constant of the framework's, set when it is loaded.
        let key = unsafe { kTISPropertyUnicodeKeyLayoutData };
        // SAFETY: this is an input source.
        unsafe { TISGetInputSourceProperty(self.0, key) }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: it is this value's to let go of.
            unsafe { CFRelease(self.0.cast_mut()) };
        }
    }
}

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    static kTISPropertyUnicodeKeyLayoutData: *const c_void;
    static kTISPropertyInputSourceType: *const c_void;
    static kTISTypeKeyboardLayout: *const c_void;
    fn TISCopyCurrentKeyboardInputSource() -> *const c_void;
    fn CFEqual(one: *const c_void, other: *const c_void) -> u8;
    fn TISCopyCurrentKeyboardLayoutInputSource() -> *const c_void;
    fn TISGetInputSourceProperty(source: *const c_void, key: *const c_void) -> *const c_void;
    fn LMGetKbdType() -> u8;
    fn UCKeyTranslate(
        layout: *const u8,
        code: u16,
        action: u16,
        held: u32,
        keyboard: u32,
        options: u32,
        dead: *mut u32,
        most: usize,
        len: *mut usize,
        text: *mut u16,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFRelease(object: *mut c_void);
}

#[cfg(test)]
mod tests {
    use std::ffi::{CStr, c_char};
    use std::ptr;

    use super::*;

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        static kTISPropertyInputSourceID: *const c_void;
        fn TISCreateInputSourceList(having: *const c_void, all: u8) -> *const c_void;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(array: *const c_void, at: isize) -> *const c_void;
        fn CFRetain(object: *const c_void) -> *const c_void;
        fn CFStringGetCString(
            string: *const c_void,
            to: *mut c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
    }

    /// Every layout macOS has, by its ID.
    #[allow(clippy::multiple_unsafe_ops_per_block)]
    fn all() -> Vec<(String, Layout)> {
        // SAFETY: these are the types that each returns and takes.
        unsafe {
            let list = Owned(TISCreateInputSourceList(ptr::null(), 1));
            let count = CFArrayGetCount(list.0);
            let sources = (0..count).map(|at| Owned(CFRetain(CFArrayGetValueAtIndex(list.0, at))));
            sources
                .filter_map(|source| {
                    let mut name = [0; 256];
                    let id = TISGetInputSourceProperty(source.0, kTISPropertyInputSourceID);
                    CFStringGetCString(id, name.as_mut_ptr(), 256, 0x0800_0100);
                    let name = CStr::from_ptr(name.as_ptr()).to_str().unwrap().to_owned();
                    Some((name, Layout::of(&source)?))
                })
                .collect()
        }
    }

    fn of(name: &str) -> Layout {
        let name = format!("com.apple.keylayout.{name}");
        let mut all = all().into_iter();
        all.find(|(id, _)| *id == name).expect("macOS has it").1
    }

    /// The lines that `map` has for the key `name`.
    fn key<'a>(map: &'a str, name: &str) -> Vec<&'a str> {
        let start = format!("key {name} {{");
        let mut keys = map.lines().skip_while(|line| *line != start).skip(1);
        let lines = keys.by_ref().take_while(|line| *line != "}");
        let lines = lines.map(str::trim).collect();
        assert!(!keys.any(|line| line == start), "{name} twice");
        lines
    }

    // One test: only one thread at a time may ask macOS.
    #[test]
    fn keys_type_what_the_macs_layout_says() {
        const GENERIC: &str =
            "type FULL\n\nkey A {\n    base: 'a'\n}\n\nkey SPACE {\n    base: ' '\n}\n";
        let french = map(&of("French"), GENERIC);
        assert!(french.starts_with("type FULL\n"));
        assert_eq!(key(&french, "SPACE"), ["base: ' '"]);
        // The key that is Q's on a US keyboard.
        assert!(french.contains("\nmap key 16 A\n") && french.contains("\nmap key 30 Q\n"));
        let a = key(&french, "A");
        assert_eq!(
            a[..3],
            [r"label: '\u0041'", r"base: '\u0061'", r"shift: '\u0041'"]
        );
        let two = key(&french, "2");
        assert_eq!(two[1..3], [r"base: '\u00e9'", r"shift: '\u0032'"]);
        let circumflex = key(&french, "LEFT_BRACKET");
        assert_eq!(
            circumflex[..3],
            [r"label: '\u005e'", r"base: '\u0302'", r"shift: '\u0308'"]
        );

        // Copying is Control and the key that types C, wherever it is.
        for (layout, copies, selects) in [("French", 8, 12), ("Russian", 8, 0), ("Dvorak", 34, 0)] {
            let layout = of(layout);
            let found = ["C", "A", "no key"].map(|name| super::key(&layout, name));
            assert_eq!(found, [Some(copies), Some(selects), None]);
        }

        let german = map(&of("German"), GENERIC);
        assert!(german.contains("\nmap key 21 Z\n") && german.contains("\nmap key 44 Y\n"));
        assert!(
            key(&german, "L").contains(&r"alt: '\u0040'"),
            "Option and L is @"
        );

        let polish = map(&of("PolishPro"), GENERIC);
        assert!(
            key(&polish, "A").contains(&r"alt: '\u0105'"),
            "Option and A is ą"
        );

        let us = map(&of("US"), GENERIC);
        assert_eq!(
            us.matches("map key").count(),
            1,
            "the one a US keyboard has not"
        );
        assert!(
            key(&us, "E").contains(&r"alt: '\u0301'"),
            "Option and E is an accent"
        );

        for (name, layout) in all() {
            let numbers = layout.to_numbers();
            assert_eq!(
                Layout::from_numbers(&numbers),
                Some(layout.clone()),
                "{name}"
            );
            let names = names(&layout);
            let different: std::collections::BTreeSet<_> = names.values().collect();
            assert_eq!(different.len(), KEYS.len(), "{name}");
        }
        assert!(Layout::now().is_some());
        assert!(Layout::changed().is_some());
        assert_eq!(Layout::changed(), None, "as before");
    }

    #[test]
    fn numbers_that_are_no_layout_are_refused() {
        let mut numbers = vec![0; KEYS.len() * LEVELS];
        assert!(Layout::from_numbers(&numbers).is_some());
        assert!(Layout::from_numbers(&numbers[1..]).is_none());
        for wrong in [0xd800, 0x1_f600, 0xf8ff, 10, DEAD, DEAD | 97] {
            numbers[3] = wrong;
            assert!(Layout::from_numbers(&numbers).is_none(), "{wrong:#x}");
        }
    }
}
