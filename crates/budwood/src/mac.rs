//! What Android has as the Mac has it: the time zone, the language, and whether
//! it is light or dark.
//!
//! Android starts with the Mac's time zone and language. Later it is told of the
//! time zone as that changes; macOS too has apps use another language only as
//! they start. Light or dark is told as it changes on the Mac, even while
//! Android did not run, so that who chose otherwise in Android's own settings
//! keeps that until then.

use std::ffi::{CStr, c_char, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use lx::binder::host::Callbacks;
use lx::binder::parcel::Parcel;

use crate::expected;

/// The properties of the time zone and the language.
const ZONE: &str = "persist.sys.timezone";
const LANGUAGE: &str = "persist.sys.locale";

/// The service for the time zone, its interface, and `setTimeZone`.
const ALARM: &str = "alarm";
const ALARM_INTERFACE: &str = "android.app.IAlarmManager";
const SET_TIME_ZONE: u32 = 3;
/// The service for light and dark, its interface, `setNightMode`, and its
/// `MODE_NIGHT_NO` and `MODE_NIGHT_YES`.
const THEME: &str = "uimode";
const THEME_INTERFACE: &str = "android.app.IUiModeManager";
const SET_NIGHT_MODE: u32 = 6;
const LIGHT: i32 = 1;
const DARK: i32 = 2;

/// Where it is noted, in Android's root, what Android was last told to be: light
/// or dark.
const NOTE: &str = "data/system/budwood-theme";

/// What may change on the Mac while Android runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Looks {
    /// The time zone, such as `Europe/Paris`, if it is known.
    pub zone: Option<String>,
    /// Whether it is dark.
    pub dark: bool,
}

impl Looks {
    /// As the Mac is now.
    pub(crate) fn now() -> Self {
        let zone = std::fs::read_link("/etc/localtime").ok();
        Self {
            zone: zone.as_deref().and_then(zone_of),
            dark: is_dark(),
        }
    }
}

/// The time zone whose file is at `path`, as Android names it too.
fn zone_of(path: &Path) -> Option<String> {
    let (_, zone) = path.to_str()?.rsplit_once("/zoneinfo/")?;
    (!zone.is_empty()).then(|| zone.to_owned())
}

/// What Android is to be told, and by what.
#[derive(Debug, Default)]
struct Follows {
    /// The Mac's, once Android is to start.
    looks: Option<Looks>,
    /// What Android has.
    zone: Option<String>,
    dark: Option<bool>,
    /// Where the latter is noted.
    note: Option<PathBuf>,
    callbacks: Callbacks,
    alarm: Option<u32>,
    theme: Option<u32>,
}

/// Where the handle to a service is.
type At = fn(&mut Follows) -> &mut Option<u32>;

static FOLLOWS: Mutex<Option<Follows>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Follows {
    /// For the Android at `root`, which starts with the time zone of `looks`.
    fn new(root: &Path, looks: Looks) -> Self {
        let note = root.join(NOTE);
        let dark = match std::fs::read_to_string(&note).as_deref() {
            Ok("dark") => Some(true),
            Ok("light") => Some(false),
            _ => None,
        };
        Self {
            zone: looks.zone.clone(),
            looks: Some(looks),
            dark,
            note: Some(note),
            ..Self::default()
        }
    }

    /// The calls that tell Android what it does not have yet.
    fn news(&mut self) -> Vec<(u32, u32, Parcel)> {
        let mut calls = Vec::new();
        let Some(looks) = &self.looks else {
            return calls;
        };
        if let (Some(alarm), Some(zone)) = (self.alarm, &looks.zone)
            && self.zone.as_ref() != Some(zone)
        {
            let mut call = Parcel::new();
            call.interface_token(ALARM_INTERFACE).string(Some(zone));
            calls.push((alarm, SET_TIME_ZONE, call));
            self.zone = Some(zone.clone());
        }
        if let Some(theme) = self.theme
            && self.dark != Some(looks.dark)
        {
            let mut call = Parcel::new();
            call.interface_token(THEME_INTERFACE)
                .i32(if looks.dark { DARK } else { LIGHT });
            calls.push((theme, SET_NIGHT_MODE, call));
            self.dark = Some(looks.dark);
            if let Some(note) = &self.note {
                // Android is told again next time if it cannot be noted.
                let _ = std::fs::write(note, if looks.dark { "dark" } else { "light" });
            }
        }
        calls
    }
}

/// The properties with which the Android at `root` is to start. It is told of
/// what changes from now on.
pub fn start(root: &Path) -> Vec<(&'static str, String)> {
    let looks = Looks::now();
    let zone = looks.zone.clone().map(|zone| (ZONE, zone));
    let language = language().map(|language| (LANGUAGE, language));
    *lock(&FOLLOWS) = Some(Follows::new(root, looks));
    zone.into_iter().chain(language).collect()
}

/// The Mac is as `looks` says now.
pub(crate) fn is(looks: Looks) {
    if let Some(follows) = &mut *lock(&FOLLOWS) {
        follows.looks = Some(looks);
    }
    tell();
}

/// Tells Android what it does not have yet. Not with the Binder device locked.
fn tell() {
    let (callbacks, news) = match &mut *lock(&FOLLOWS) {
        Some(follows) => (follows.callbacks.clone(), follows.news()),
        None => return,
    };
    if !news.is_empty() {
        callbacks.send(news, &[]);
    }
}

/// Waits for Android's services, which `callbacks` calls. The context manager is
/// there.
pub(crate) fn expect(callbacks: &Callbacks) {
    match &mut *lock(&FOLLOWS) {
        Some(follows) => follows.callbacks = callbacks.clone(),
        None => return,
    }
    let services: [(&str, At); 2] = [
        (ALARM, |follows| &mut follows.alarm),
        (THEME, |follows| &mut follows.theme),
    ];
    for (name, place) in services {
        let on_service = move |service| {
            if let Some(follows) = &mut *lock(&FOLLOWS) {
                *place(follows) = Some(service);
            }
            // This runs with the device locked.
            std::thread::spawn(tell);
        };
        expected::expect(callbacks, name, Box::new(on_service));
    }
}

/// Something of Core Foundation's to let go of, or null.
struct Owned(*const c_void);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: it is this value's to let go of.
            unsafe { CFRelease(self.0.cast_mut()) };
        }
    }
}

/// The language that the Mac's user likes best, such as `pt-BR`.
fn language() -> Option<String> {
    // SAFETY: it returns an array to let go of, or null.
    let languages = Owned(unsafe { CFLocaleCopyPreferredLanguages() });
    if languages.0.is_null() {
        return None;
    }
    // SAFETY: this is an array.
    if unsafe { CFArrayGetCount(languages.0) } == 0 {
        return None;
    }
    // SAFETY: it has a first one, a string that it holds.
    let first = unsafe { CFArrayGetValueAtIndex(languages.0, 0) };
    text(first)
}

/// The directory where macOS saves its own screenshots, if the user chose one
/// that is there.
pub(crate) fn screenshots() -> Option<PathBuf> {
    let app = new_string(c"com.apple.screencapture");
    // Others may have changed it since.
    // SAFETY: a string.
    unsafe { CFPreferencesAppSynchronize(app.0) };
    // The second is also for films, and was the only one in earlier versions.
    let names = [c"location-screenshot", c"location"];
    let mut chosen = names.into_iter().filter_map(|name| {
        let name = new_string(name);
        // SAFETY: both are strings, and it returns something to let go of, or
        // null.
        let value = Owned(unsafe { CFPreferencesCopyAppValue(name.0, app.0) });
        from_home(&text(value.0)?, std::env::home_dir())
    });
    chosen.find(|directory| directory.is_dir())
}

/// The directory `path`, which may start with a `~` for `home`.
fn from_home(path: &str, home: Option<PathBuf>) -> Option<PathBuf> {
    let path = Path::new(path);
    let path = match path.strip_prefix("~") {
        Ok(rest) => home?.join(rest),
        Err(_) => path.to_owned(),
    };
    path.is_absolute().then_some(path)
}

/// What `value` says, if it is a string, and of a path's length at most.
fn text(value: *const c_void) -> Option<String> {
    const LONGEST: usize = 1024;
    // SAFETY: it takes nothing.
    let strings = unsafe { CFStringGetTypeID() };
    // SAFETY: something of Core Foundation's, if it is not null.
    let is_text = !value.is_null() && unsafe { CFGetTypeID(value) } == strings;
    let mut bytes = [0; LONGEST];
    let size = LONGEST.cast_signed();
    // SAFETY: a string, and the buffer is as long as said.
    if !is_text || unsafe { CFStringGetCString(value, bytes.as_mut_ptr(), size, UTF_8) } == 0 {
        return None;
    }
    // SAFETY: a C string was written there.
    let text = unsafe { CStr::from_ptr(bytes.as_ptr()) };
    text.to_str().ok().map(str::to_owned)
}

fn new_string(text: &CStr) -> Owned {
    // SAFETY: a C string, and it returns one to let go of, or null.
    Owned(unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), UTF_8) })
}

/// Whether the Mac is dark, as it may be only at night.
fn is_dark() -> bool {
    let name = new_string(c"AppleInterfaceStyle");
    // SAFETY: a constant of the framework's, set when it is loaded.
    let any = unsafe { kCFPreferencesAnyApplication };
    // SAFETY: both are strings, and it returns something to let go of, or null.
    let style = Owned(unsafe { CFPreferencesCopyAppValue(name.0, any) });
    // It is there only if it is dark.
    !style.0.is_null()
}

/// `kCFStringEncodingUTF8`.
const UTF_8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFPreferencesAnyApplication: *const c_void;
    fn CFRelease(object: *mut c_void);
    fn CFLocaleCopyPreferredLanguages() -> *const c_void;
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, at: isize) -> *const c_void;
    fn CFStringGetCString(string: *const c_void, to: *mut c_char, size: isize, encoding: u32)
    -> u8;
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        string: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFGetTypeID(object: *const c_void) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFPreferencesAppSynchronize(app: *const c_void) -> u8;
    fn CFPreferencesCopyAppValue(key: *const c_void, app: *const c_void) -> *const c_void;
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::Reader;

    use super::*;

    fn looks(zone: &str, dark: bool) -> Looks {
        Looks {
            zone: Some(zone.to_owned()),
            dark,
        }
    }

    /// What `follows` tells: the service, the code and the interface of each
    /// call, and what it says.
    fn told(follows: &mut Follows) -> Vec<(u32, u32, String, String)> {
        let news = follows.news();
        let read = news.into_iter().map(|(service, code, call)| {
            let mut call = Reader::new(call.data());
            let interface = call.interface_token().unwrap();
            let says = if code == SET_TIME_ZONE {
                call.string().unwrap().unwrap()
            } else {
                call.i32().unwrap().to_string()
            };
            (service, code, interface, says)
        });
        read.collect()
    }

    #[test]
    fn a_directory_may_be_in_the_users_own() {
        let at = |path| from_home(path, Some("/Users/a".into()));
        assert_eq!(at("~/b c"), Some("/Users/a/b c".into()));
        assert_eq!(at("~"), Some("/Users/a".into()));
        assert_eq!(at("/tmp"), Some("/tmp".into()));
        assert_eq!((at("b"), at(""), at("~other/b")), (None, None, None));
        assert_eq!(from_home("~/b", None), None);
    }

    #[test]
    fn only_text_is_read() {
        assert_eq!(text(new_string(c"~/b").0).as_deref(), Some("~/b"));
        assert_eq!(text(ptr::null()), None);
        let long = std::ffi::CString::new("a".repeat(2000)).unwrap();
        assert_eq!(text(new_string(&long).0), None);
        // SAFETY: it returns an array to let go of, or null.
        let array = Owned(unsafe { CFLocaleCopyPreferredLanguages() });
        assert_eq!(text(array.0), None);
    }

    #[test]
    fn a_time_zone_is_named_by_its_file() {
        let zone = |path: &str| zone_of(Path::new(path));
        let paris = Some("Europe/Paris".to_owned());
        assert_eq!(zone("/var/db/timezone/zoneinfo/Europe/Paris"), paris);
        assert_eq!(zone("/usr/share/zoneinfo/UTC"), Some("UTC".to_owned()));
        assert_eq!(zone("/usr/share/zoneinfo/"), None);
        assert_eq!(zone("/etc/other"), None);
    }

    #[test]
    fn the_mac_says_how_it_is() {
        let language = language().expect("a language");
        assert!(language.len() >= 2 && language.is_ascii(), "{language}");
        assert_eq!(Looks::now(), Looks::now());
    }

    #[test]
    fn android_is_told_what_changed_on_the_mac() {
        let root = std::env::temp_dir().join(format!("budwood-mac-{}", std::process::id()));
        std::fs::create_dir_all(root.join("data/system")).unwrap();
        let mut follows = Follows::new(&root, looks("Europe/Paris", true));
        assert_eq!(told(&mut follows), [], "no service yet");
        (follows.alarm, follows.theme) = (Some(5), Some(6));
        let theme = |mode: i32| (6, 6, THEME_INTERFACE.to_owned(), mode.to_string());
        assert_eq!(told(&mut follows), [theme(DARK)]);
        assert_eq!(told(&mut follows), [], "once");
        follows.looks = Some(looks("Asia/Tokyo", false));
        let zone = (5, 3, ALARM_INTERFACE.to_owned(), "Asia/Tokyo".to_owned());
        assert_eq!(told(&mut follows), [zone, theme(LIGHT)]);
        // It starts again. The Mac is as it was, and later is not.
        for (dark, expected) in [(false, vec![]), (true, vec![theme(DARK)])] {
            let mut follows = Follows::new(&root, looks("Asia/Tokyo", dark));
            (follows.alarm, follows.theme) = (Some(5), Some(6));
            assert_eq!(told(&mut follows), expected);
        }
        // The Mac's zone is not known: Android keeps its own.
        follows.looks = Some(Looks {
            zone: None,
            dark: false,
        });
        assert_eq!(told(&mut follows), []);
        std::fs::remove_dir_all(root).unwrap();
    }
}
