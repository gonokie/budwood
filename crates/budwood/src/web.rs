//! The links that apps open, which go to the Mac's own browser.
//!
//! Android's image has a browser for tests alone, and it would cover the app
//! in its window. Android asks an activity controller, as `monkey` is one,
//! before each activity it starts ([`control`]). This one lets all start but
//! that browser: the page opens on the Mac, and the app stays where it is.
//!
//! Pages to sign in at lead back to the app, with a link. If that has a scheme
//! of the app's own ([`leads_to`]), macOS has the user sign in with the Mac's
//! browser, and gives the link back ([`serving::sign_in`]). The others stay in
//! Android ([`stays`]), which alone knows whose their links are. So does what no
//! one asked for: apps may open pages only just after something was pressed
//! ([`pressed`]).
//!
//! The calls and their layouts are Android 16's.

use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{Parcel, Reader};

use crate::serving;

const CONTROLLER_INTERFACE: &str = "android.app.IActivityController";
const ACTIVITY_STARTING: u32 = 1;
const ACTIVITY_RESUMING: u32 = 2;
const APP_CRASHED: u32 = 3;
const APP_EARLY_NOT_RESPONDING: u32 = 4;
const APP_NOT_RESPONDING: u32 = 5;
const SYSTEM_NOT_RESPONDING: u32 = 6;

/// The package of the browser in Android's image.
pub(crate) const BROWSER: &str = "org.chromium.webview_shell";
const VIEW: &str = "android.intent.action.VIEW";

/// How long after a press an app may open a page on the Mac: some ask their
/// server first which it is.
const LATELY: Duration = Duration::from_secs(10);

/// How long the address of a page to sign in at on the Mac may be.
const LONGEST: usize = 1 << 14;

/// How long after a page the next may open.
const APART: Duration = Duration::from_secs(1);

/// What lets apps open pages: each press lets them open one. Android does not
/// say which app asks, so it is not known whether that is the one pressed.
#[derive(Debug, Default)]
struct Presses {
    /// The last, unless a page was opened for it.
    pressed: Option<Instant>,
    opened: Option<Instant>,
}

impl Presses {
    /// Whether a page may open at `now`, which uses the press up.
    fn take(&mut self, now: Instant) -> bool {
        let is_within = |at: Option<Instant>, time| {
            at.is_some_and(|at| now.saturating_duration_since(at) < time)
        };
        let may = is_within(self.pressed, LATELY) && !is_within(self.opened, APART);
        if may {
            self.pressed = None;
            self.opened = Some(now);
        }
        may
    }
}

static PRESSES: Mutex<Presses> = Mutex::new(Presses {
    pressed: None,
    opened: None,
});

/// A finger, a key or a button goes down in an app's window.
pub(crate) fn pressed() {
    let mut presses = PRESSES.lock().unwrap_or_else(PoisonError::into_inner);
    presses.pressed = Some(Instant::now());
}

/// Something is pressed elsewhere: what opens now is not for that window.
pub(crate) fn pressed_elsewhere() {
    let mut presses = PRESSES.lock().unwrap_or_else(PoisonError::into_inner);
    presses.pressed = None;
}

fn take_press() -> bool {
    let mut presses = PRESSES.lock().unwrap_or_else(PoisonError::into_inner);
    presses.take(Instant::now())
}

/// What has the call that makes this the controller, but for the interface's
/// token.
pub(crate) fn control(call: &mut Parcel) {
    let controller = Controller {
        may: take_press,
        open,
        signs: |link, scheme| serving::is_on() && take_press() && serving::sign_in(link, scheme),
    };
    // It is not a monkey: apps can ask, and some behave otherwise then.
    call.service(Arc::new(controller)).bool(false);
}

/// Opens `link` in the Mac's browser, without waiting for it.
fn open(link: &str) {
    let mut open = Command::new("/usr/bin/open");
    open.args(["-u", link])
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    std::thread::spawn(move || {
        if !open.status().is_ok_and(|status| status.success()) {
            eprintln!("budwood: macOS did not open a link");
        }
    });
}

/// Whether the page at `link` is to be seen in Android: those to sign in at,
/// as far as their addresses tell.
fn stays(link: &str) -> bool {
    /// What the address gives that names where to go next, or who asks.
    const GIVES: [&str; 8] = [
        "client_id",
        "code_challenge",
        "oauth_token",
        "redirect_uri",
        "redirect_url",
        "return_to",
        "return_url",
        "samlrequest",
    ];
    /// Parts of its host and its path.
    const PARTS: [&str; 12] = [
        "accounts",
        "auth",
        "authorize",
        "login",
        "oauth",
        "oauth2",
        "saml",
        "sign-in",
        "sign_in",
        "signin",
        "sso",
        "webauthn",
    ];
    let link = link.to_ascii_lowercase();
    let link = link.split('#').next().unwrap_or_default();
    let (page, query) = link.split_once('?').unwrap_or((link, ""));
    let mut gives = query.split('&').filter_map(|pair| pair.split('=').next());
    let (host, path) = page.split_once("://").map_or(("", page), |(_, rest)| {
        rest.split_once('/').unwrap_or((rest, ""))
    });
    let mut parts = host.split('.').chain(path.split('/'));
    gives.any(|name| GIVES.contains(&name)) || parts.any(|part| PARTS.contains(&part))
}

/// `text` without its `%` and two digits in place of a byte.
fn decode(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        let digits = after.get(..2).filter(|_| *first == b'%');
        let digits = digits.and_then(|two| std::str::from_utf8(two).ok());
        if let Some(byte) = digits.and_then(|two| u8::from_str_radix(two, 16).ok()) {
            bytes.push(byte);
            rest = &after[2..];
        } else {
            bytes.push(*first);
            rest = after;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The scheme of `link`, in small letters, if it is well formed.
fn scheme(link: &str) -> Option<String> {
    let scheme = link.split_once(':')?.0;
    let is_part = |c: char| c.is_ascii_alphanumeric() || "+-.".contains(c);
    let is_one =
        scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(is_part);
    is_one.then(|| scheme.to_ascii_lowercase())
}

/// Whether `link` has `scheme`.
pub(crate) fn has_scheme(link: &str, wanted: &str) -> bool {
    scheme(link).is_some_and(|scheme| scheme == wanted)
}

/// The scheme of the link that the page at `link` leads back to once the user
/// has signed in, if it says so, and an app may have that scheme for its own.
fn leads_to(link: &str) -> Option<String> {
    /// What names that link.
    const NAMES: [&str; 4] = ["redirect_uri", "redirect_url", "return_to", "return_url"];
    /// Schemes that are no app's own.
    const COMMON: [&str; 11] = [
        "about",
        "android-app",
        "blob",
        "content",
        "data",
        "file",
        "http",
        "https",
        "intent",
        "javascript",
        "urn",
    ];
    if link.len() > LONGEST {
        return None;
    }
    let query = link.split('#').next()?.split_once('?')?.1;
    let mut pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    let is_named = |name: &str| NAMES.iter().any(|one| one.eq_ignore_ascii_case(name));
    let (_, back) = pairs.find(|(name, _)| is_named(name))?;
    scheme(&decode(back)).filter(|scheme| !COMMON.contains(&scheme.as_str()))
}

/// The page that Android's browser is to show although it leads to an app: the
/// Mac could not.
static STAYS: Mutex<Option<String>> = Mutex::new(None);

/// Has the page at `link` open in Android the next time.
pub(crate) fn let_stay(link: &str) {
    *STAYS.lock().unwrap_or_else(PoisonError::into_inner) = Some(link.to_owned());
}

fn is_let_stay(link: &str) -> bool {
    let mut stays = STAYS.lock().unwrap_or_else(PoisonError::into_inner);
    stays.take_if(|page| page == link).is_some()
}

/// Reads an `Intent`: the web page it is to show, if it is to show one in the
/// image's browser.
fn page(r: &mut Reader<'_>) -> Option<String> {
    // Present; what to do; with a `Uri`, which has its kind and then itself.
    if r.i32()? == 0 || r.string8()?? != VIEW || r.i32()? == 0 {
        return None;
    }
    let link = r.string8()??;
    // Its type and identifier, two sets of flags, and the package asked for.
    r.string8()?;
    r.string8()?;
    r.skip(8)?;
    r.string8()?;
    // The package of the activity Android found for it.
    if r.string()?? != BROWSER {
        return None;
    }
    let scheme = link.split_once("://")?.0;
    let is_web = ["http", "https"]
        .iter()
        .any(|web| scheme.eq_ignore_ascii_case(web));
    is_web.then_some(link)
}

/// What Android asks before it starts an activity.
#[derive(Debug)]
struct Controller {
    /// Whether an app may open a page on the Mac now, which is asked once for
    /// each.
    may: fn() -> bool,
    open: fn(&str),
    /// Has the user sign in at a page that leads back to a link with a scheme,
    /// if they can on the Mac.
    signs: fn(&str, &str) -> bool,
}

impl Controller {
    /// Whether the page at `link` opens on the Mac, which it does then.
    fn takes(&self, link: &str) -> bool {
        if is_let_stay(link) {
            return false;
        }
        if let Some(scheme) = leads_to(link) {
            return (self.signs)(link, &scheme);
        }
        let goes = !stays(link) && (self.may)();
        if goes {
            (self.open)(link);
        }
        goes
    }
}

impl HostService for Controller {
    fn descriptor(&self) -> &'static str {
        CONTROLLER_INTERFACE
    }

    fn call(&self, code: u32, data: &[u8], _: Sender) -> Result<Parcel, i32> {
        let starts = || {
            let mut r = Reader::new(data);
            r.interface_token()?;
            page(&mut r)
        };
        match code {
            ACTIVITY_STARTING => {
                let goes = starts().is_some_and(|link| self.takes(&link));
                Parcel::ok(|p| {
                    p.bool(!goes);
                })
            }
            // What Android would do without a controller, for these.
            ACTIVITY_RESUMING | APP_CRASHED => Parcel::ok(|p| {
                p.bool(true);
            }),
            APP_EARLY_NOT_RESPONDING | APP_NOT_RESPONDING => Parcel::ok(|p| {
                p.i32(0);
            }),
            SYSTEM_NOT_RESPONDING => Parcel::ok(|p| {
                p.i32(-1);
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    thread_local! {
        static OPENED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn controller(may: fn() -> bool) -> Controller {
        Controller {
            may,
            open: |link| OPENED.with_borrow_mut(|opened| opened.push(link.to_owned())),
            signs: |link, scheme| {
                OPENED.with_borrow_mut(|opened| opened.push(format!("{scheme} {link}")));
                true
            },
        }
    }

    fn sender() -> Sender {
        Sender {
            pid: 1,
            tid: 1,
            euid: 1000,
        }
    }

    /// The call that asks for `action` with `link`, which `package` has the
    /// activity for.
    fn starting(action: &str, link: Option<&str>, package: &str) -> Vec<u8> {
        let mut call = Parcel::new();
        call.interface_token(CONTROLLER_INTERFACE)
            .i32(1)
            .string8(Some(action));
        match link {
            Some(link) => call.i32(1).string8(Some(link)),
            None => call.i32(0),
        };
        call.string8(None)
            .string8(None)
            .i32(0x1000_0000)
            .i32(4)
            .string8(None)
            .string(Some(package))
            .string(Some(".Activity"));
        call.into_data()
    }

    /// Whether the activity starts, and what is opened on the Mac.
    fn asked(may: fn() -> bool, data: &[u8]) -> (bool, Vec<String>) {
        let reply = controller(may).call(ACTIVITY_STARTING, data, sender());
        let reply = reply.unwrap().into_data();
        let mut r = Reader::new(&reply);
        assert_eq!(r.i32(), Some(0), "no exception");
        (
            r.i32().unwrap() != 0,
            OPENED.with_borrow_mut(std::mem::take),
        )
    }

    #[test]
    fn pages_open_on_the_mac() {
        for link in ["https://example.com/a?b=c", "HTTP://example.com"] {
            let data = starting(VIEW, Some(link), BROWSER);
            assert_eq!(asked(|| true, &data), (false, vec![link.to_owned()]));
        }
    }

    #[test]
    fn all_else_stays_in_android() {
        let page = Some("https://example.com/");
        for (action, link, package) in [
            // Another app has the page.
            (VIEW, page, "org.example.app"),
            ("android.intent.action.MAIN", None, BROWSER),
            ("android.intent.action.MAIN", page, BROWSER),
            (VIEW, None, BROWSER),
            (VIEW, Some("file:///etc/hosts"), BROWSER),
            (VIEW, Some("-a://example.com"), BROWSER),
            (VIEW, Some("https://example.com/login"), BROWSER),
        ] {
            let data = starting(action, link, package);
            assert_eq!(asked(|| true, &data), (true, vec![]), "{action} {link:?}");
        }
        // Nobody touched the app.
        let data = starting(VIEW, page, BROWSER);
        assert_eq!(asked(|| false, &data), (true, vec![]));
        assert_eq!(asked(|| true, &data[..40]), (true, vec![]), "cut short");
    }

    #[test]
    fn pages_to_sign_in_at_are_told_from_others() {
        for link in [
            "https://accounts.example.com/",
            "https://example.com/oauth/authorize?scope=read",
            "https://example.com/Login#top",
            "https://example.com/start?a=b&redirect_uri=app%3A%2F%2Fdone",
            "https://login.example.com",
        ] {
            assert!(stays(link), "{link}");
        }
        for link in [
            "https://example.com",
            "https://example.com/authors/logins?q=login",
            "https://example.com/?next=client_id",
            "https://example.com/#/login",
        ] {
            assert!(!stays(link), "{link}");
        }
    }

    #[test]
    fn one_signs_in_on_the_mac_if_that_leads_to_the_app() {
        let at = |back: &str| format!("https://example.com/auth?a=b&redirect_uri={back}&c=%zz");
        for (back, scheme) in [
            ("org.app%3A%2Fdone", "org.app"),
            ("App+1://x", "app+1"),
            (
                "com.googleusercontent.apps.12-a:/oauth2redirect",
                "com.googleusercontent.apps.12-a",
            ),
        ] {
            let link = at(back);
            let data = starting(VIEW, Some(&link), BROWSER);
            assert_eq!(
                asked(|| true, &data),
                (false, vec![format!("{scheme} {link}")])
            );
        }
        for back in [
            "https%3A%2F%2Fapp.example.com%2Fdone",
            "HTTP://127.0.0.1",
            "urn:ietf:wg:oauth:2.0:oob",
            "javascript:x",
            "intent://x",
            "1a:x",
            "a%20b:x",
            ":x",
            "done",
            "",
        ] {
            let data = starting(VIEW, Some(&at(back)), BROWSER);
            assert_eq!(asked(|| true, &data), (true, vec![]), "{back}");
        }
        let long = at(&format!("app:{}", "a".repeat(LONGEST)));
        assert_eq!(leads_to(&long), None);
        assert_eq!(leads_to("https://example.com/#?redirect_uri=app:x"), None);
        assert!(has_scheme("App:/done?code=1", "app"));
        assert!(!has_scheme("other:/done", "app") && !has_scheme("app", "app"));
    }

    #[test]
    fn a_page_the_mac_cannot_open_is_androids_once() {
        let link = "https://example.com/auth?redirect_uri=once:/done";
        let data = starting(VIEW, Some(link), BROWSER);
        let_stay(link);
        assert_eq!(asked(|| true, &data), (true, vec![]));
        assert!(!asked(|| true, &data).0, "only the next time");
    }

    #[test]
    fn a_press_lets_one_page_open() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut presses = Presses::default();
        assert!(!presses.take(at(0)), "nobody pressed");
        presses.pressed = Some(at(0));
        assert!(presses.take(at(9_999)));
        assert!(!presses.take(at(9_999)), "it was used");
        // As many presses as there may be, as of a key that is held.
        presses.pressed = Some(at(10_500));
        assert!(!presses.take(at(10_500)), "so soon after the other");
        assert!(presses.take(at(10_999)));
        presses.pressed = Some(at(20_000));
        assert!(!presses.take(at(30_000)), "too late");
    }

    #[test]
    fn a_page_that_stays_in_android_uses_no_press() {
        let data = starting(VIEW, Some("https://example.com/login"), BROWSER);
        assert_eq!(asked(|| panic!("asked"), &data), (true, vec![]));
    }

    #[test]
    fn crashes_and_hangs_are_androids_to_handle() {
        let controller = controller(|| true);
        for (code, answer) in [
            (ACTIVITY_RESUMING, 1),
            (APP_CRASHED, 1),
            (APP_EARLY_NOT_RESPONDING, 0),
            (APP_NOT_RESPONDING, 0),
            (SYSTEM_NOT_RESPONDING, -1),
        ] {
            let reply = controller.call(code, &[], sender()).unwrap().into_data();
            let mut r = Reader::new(&reply);
            assert_eq!((r.i32(), r.i32()), (Some(0), Some(answer)), "{code}");
        }
        assert_eq!(
            controller.call(99, &[], sender()).unwrap_err(),
            UNKNOWN_TRANSACTION
        );
        assert_eq!(controller.descriptor(), CONTROLLER_INTERFACE);
    }
}
