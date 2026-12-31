//! The notifications of the apps that are Mac apps, for those to show.
//!
//! Android tells each notification to who listens for them, as its own status
//! bar does ([`Listener`]). What it tells is a binder to ask for the
//! notification itself, without its pictures and views, as budwood wants it. A
//! thread asks, one after the other, so that they stay in order. The Mac app of
//! the app that has it hears of it ([`serving::notice`]), if it is open.
//!
//! One that is clicked does what the app wants of that, in the app's window.
//!
//! The calls and their layouts are Android 16's.

use std::collections::HashMap;
use std::sync::mpsc::{Receiver, Sender as Tells, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use lx::binder::Sender;
use lx::binder::host::{Callbacks, HostService, Objects, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{Parcel, Reader};

use crate::link::Message;
use crate::{apps, expected, serving};

/// The service for notifications, its interface, and what it is asked.
const SERVICE: &str = "notification";
const INTERFACE: &str = "android.app.INotificationManager";
const REGISTER_LISTENER: u32 = 73;
const CANCEL_FROM_LISTENER: u32 = 76;
const SET_TRIM: u32 = 93;
/// `NotificationListenerService.TRIM_LIGHT`: without pictures and views.
const LIGHT: i32 = 1;
/// `UserHandle.USER_ALL`.
const ALL_USERS: i32 = -1;

/// What a listener is told.
const POSTED: u32 = 2;
const REMOVED: u32 = 5;
/// What has the notification then, and its `get`.
const HOLDER_INTERFACE: &str = "android.service.notification.IStatusBarNotificationHolder";
const GET: u32 = 1;

/// What a click does, and its `send`.
const INTENT_INTERFACE: &str = "android.content.IIntentSender";
const SEND: u32 = 1;

/// The option that lets an app open something even if nobody sees it, and
/// `MODE_BACKGROUND_ACTIVITY_START_ALLOW_ALWAYS`, which root may say.
const FROM_BEHIND: &str = "android.pendingIntent.backgroundActivityAllowed";
const ALWAYS: i32 = 3;

/// `Notification`'s flags: something goes on, such as music; it is told only
/// once; a click takes it away; a service of the app's needs it; it stands for
/// others.
const ONGOING: i32 = 0x2;
const ONLY_ONCE: i32 = 0x8;
const AUTO_CANCEL: i32 = 0x10;
const SERVICE_RUNS: i32 = 0x40;
const SUMMARY: i32 = 0x200;

/// How many characters of the title and the text are told.
const TITLE: usize = 200;
const TEXT: usize = 1000;
/// The longest key.
const KEY: usize = 1000;
/// How long Android may take to give a notification.
const GIVES: Duration = Duration::from_secs(5);

/// A notification, as Android has it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Posted {
    /// What Android knows it by.
    key: String,
    package: String,
    title: String,
    text: String,
    flags: i32,
    /// The handle to what a click does.
    opens: Option<u32>,
}

impl Posted {
    /// Whether it is one to show.
    fn is_news(&self) -> bool {
        self.flags & (ONGOING | SERVICE_RUNS | SUMMARY) == 0
            && !(self.title.is_empty() && self.text.is_empty())
            && self.key.len() <= KEY
    }
}

/// Reads a binder's place: the handle to it, if it is not null.
fn binder(r: &mut Reader<'_>, objects: &Objects) -> Option<Option<u32>> {
    let handle = objects.binder(r.at());
    // The object, and how stable its interface is.
    r.skip(28)?;
    Some(handle)
}

/// Skips an `Icon`, unless it is a picture itself.
fn skip_icon(r: &mut Reader<'_>) -> Option<()> {
    const RESOURCE: i32 = 2;
    const DATA: i32 = 3;
    const URI: i32 = 4;
    const ADAPTIVE_URI: i32 = 6;
    match r.i32()? {
        RESOURCE => {
            r.string()?;
            // Which; whether it has one colour, and how far in that is.
            r.skip(12)?;
        }
        DATA => {
            // How long it is, twice, and whether it is in memory shared.
            r.i32()?;
            let len = usize::try_from(r.i32()?).ok()?;
            (r.i32()? == 0).then(|| r.skip(len))??;
        }
        URI | ADAPTIVE_URI => {
            r.string()?;
        }
        _ => return None,
    }
    if r.i32()? != 0 {
        // Its tints: the states of each, and the colours.
        for _ in 0..r.i32()? {
            skip_numbers(r)?;
        }
        skip_numbers(r)?;
    }
    // How they are blended.
    r.i32()?;
    Some(())
}

fn skip_numbers(r: &mut Reader<'_>) -> Option<()> {
    let count = usize::try_from(r.i32()?).ok()?;
    r.skip(count.checked_mul(4)?)
}

/// Reads what a click does, and the flags, from the start of a `Notification`.
/// What cannot be read is as if it was not there.
fn read_start(r: &mut Reader<'_>, objects: &Objects, posted: &mut Posted) -> Option<()> {
    // Its version; who may start things for it; two times.
    r.i32()?;
    binder(r, objects)?;
    r.skip(16)?;
    if r.i32()? != 0 {
        skip_icon(r)?;
    }
    // The icon's level.
    r.i32()?;
    if r.i32()? != 0 {
        posted.opens = binder(r, objects)?;
    }
    // What is done as it is taken away.
    if r.i32()? != 0 {
        binder(r, objects)?;
    }
    // What is said of it to who does not see it: only plain text is short.
    if r.i32()? != 0 {
        (r.i32()? == 1).then_some(())?;
        r.string8()?;
    }
    // Two views and a picture, which were left out; what it does by default.
    for _ in 0..3 {
        (r.i32()? == 0).then_some(())?;
    }
    r.i32()?;
    posted.flags = r.i32()?;
    Some(())
}

/// Finds the text with `name` in `data`, which has a bundle somewhere. Those
/// before it may be of any kind, so they are not read.
fn find_text(data: &[u8], name: &str) -> Option<String> {
    const STRING: i32 = 0;
    const TEXT: i32 = 10;
    let mut named = Parcel::new();
    named.string(Some(name));
    let named = named.into_data();
    let mut at = (0..data.len()).step_by(4);
    let at = at.find(|&at| data[at..].starts_with(&named))?;
    let mut r = Reader::new(&data[at + named.len()..]);
    match r.i32()? {
        STRING => r.string()?,
        TEXT => {
            // Whether it is plain. How it looks is after it if not.
            r.i32()?;
            r.string8()?
        }
        _ => None,
    }
}

/// The first `most` characters of `text`.
fn short(text: Option<String>, most: usize) -> String {
    text.unwrap_or_default().chars().take(most).collect()
}

/// Reads the reply to `get`.
fn read(data: &[u8], objects: &Objects) -> Option<Posted> {
    let mut r = Reader::new(data);
    // No exception; a `StatusBarNotification`, present.
    (r.i32()? == 0 && r.i32()? != 0).then_some(())?;
    let package = r.string()??;
    // Who posted it for that.
    r.string()?;
    let id = r.i32()?;
    let tag = if r.i32()? == 0 { None } else { r.string()? };
    let uid = r.i32()?;
    // Its process.
    r.i32()?;
    let (tag, user) = (tag.as_deref().unwrap_or("null"), uid / 100_000);
    let mut posted = Posted {
        key: format!("{user}|{package}|{id}|{tag}|{uid}"),
        package,
        title: short(find_text(data, "android.title"), TITLE),
        text: short(find_text(data, "android.text"), TEXT),
        ..Posted::default()
    };
    // As much as can be.
    let _ = read_start(&mut r, objects, &mut posted);
    Some(posted)
}

/// `INotificationListener`, which Android tells. It gives each holder on, with
/// whether what it holds was removed.
#[derive(Debug)]
struct Listener(Mutex<Tells<(u32, bool)>>);

impl HostService for Listener {
    fn descriptor(&self) -> &str {
        "android.service.notification.INotificationListener"
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_binders(code, data, &[], sender)
    }

    fn call_with_binders(
        &self,
        code: u32,
        _data: &[u8],
        binders: &[u32],
        _sender: Sender,
    ) -> Result<Parcel, i32> {
        let removed = match code {
            POSTED => false,
            REMOVED => true,
            // Which matter more than others, and so on.
            1..=20 => return Ok(Parcel::new()),
            _ => return Err(UNKNOWN_TRANSACTION),
        };
        let mut reply = Parcel::new();
        if let Some(&holder) = binders.first()
            && lock(&self.0).send((holder, removed)).is_ok()
        {
            reply.keep(holder);
        }
        Ok(reply)
    }
}

/// One that Android has, which a Mac app may show.
#[derive(Debug)]
struct Shown {
    opens: Option<u32>,
    flags: i32,
}

#[derive(Debug, Default)]
struct Notices {
    callbacks: Callbacks,
    service: Option<u32>,
    listener: Option<Arc<Listener>>,
    /// Those there are, by their keys.
    shown: HashMap<String, Shown>,
}

static NOTICES: Mutex<Option<Notices>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves it consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Notices {
    /// Android has `posted`, or it was removed. Gives what its Mac app is to
    /// hear, and the handle that is not needed any more.
    fn take(&mut self, posted: Posted, removed: bool) -> (Option<Message>, Option<u32>) {
        let before = self.shown.remove(&posted.key);
        let was = before.is_some();
        let done = before.and_then(|before| before.opens);
        if removed || !posted.is_news() {
            // A new handle of one that is not shown is let go of too. One that
            // is removed has none kept.
            let key = posted.key;
            return (was.then_some(Message::Unnoticed { key }), done);
        }
        let shown = Shown {
            opens: posted.opens,
            flags: posted.flags,
        };
        self.shown.insert(posted.key.clone(), shown);
        let message = Message::Noticed {
            key: posted.key,
            title: posted.title,
            text: posted.text,
            quiet: was && posted.flags & ONLY_ONCE != 0,
        };
        (Some(message), done)
    }
}

/// Asks for what `holder` holds. Waits for it.
fn get(callbacks: &Callbacks, holder: u32, removed: bool) -> Option<Posted> {
    let mut call = Parcel::new();
    call.interface_token(HOLDER_INTERFACE);
    let (gives, given) = channel();
    let on_reply = move |reply: Option<(&[u8], &Objects)>| {
        let mut kept = Parcel::new();
        if let Some(mut posted) = reply.and_then(|(data, objects)| read(data, objects)) {
            if removed || !posted.is_news() {
                posted.opens = None;
            }
            let opens = posted.opens;
            if gives.send(posted).is_ok()
                && let Some(opens) = opens
            {
                kept.keep(opens);
            }
        }
        kept
    };
    callbacks.ask(holder, GET, call, Box::new(on_reply));
    let posted = given.recv_timeout(GIVES).ok();
    callbacks.send(Vec::new(), &[holder]);
    posted
}

/// Tells the Mac apps of what the `holders` hold.
fn follow(callbacks: &Callbacks, holders: &Receiver<(u32, bool)>) {
    for (holder, removed) in holders {
        let Some(posted) = get(callbacks, holder, removed) else {
            continue;
        };
        let package = posted.package.clone();
        let (message, done) = match &mut *lock(&NOTICES) {
            Some(notices) => notices.take(posted, removed),
            None => return,
        };
        if let Some(done) = done {
            callbacks.send(Vec::new(), &[done]);
        }
        if let Some(message) = message {
            serving::notice(&package, &message);
        }
    }
}

/// The calls that have Android tell `listener`.
fn listen(listener: &Arc<Listener>) -> [(u32, Parcel); 2] {
    let service: Arc<dyn HostService> = Arc::<Listener>::clone(listener);
    let mut register = Parcel::new();
    register.interface_token(INTERFACE).service(service.clone());
    // As the component of an app that Android does not look for.
    register
        .i32(1)
        .string(Some("android"))
        .string(Some("budwood"))
        .i32(ALL_USERS);
    let mut trim = Parcel::new();
    trim.interface_token(INTERFACE).service(service).i32(LIGHT);
    [(REGISTER_LISTENER, register), (SET_TRIM, trim)]
}

/// Waits for Android's service, which `callbacks` calls, if Mac apps may join.
/// The context manager is there.
pub(crate) fn expect(callbacks: &Callbacks) {
    if !serving::is_on() {
        return;
    }
    let (tells, holders) = channel();
    let listener = Arc::new(Listener(Mutex::new(tells)));
    *lock(&NOTICES) = Some(Notices {
        callbacks: callbacks.clone(),
        listener: Some(Arc::clone(&listener)),
        ..Notices::default()
    });
    let asks = callbacks.clone();
    let spawned = std::thread::Builder::new()
        .name("budwood-notices".into())
        .spawn(move || follow(&asks, &holders));
    if spawned.is_err() {
        // Then there are no notifications, and the rest is as it was.
        return;
    }
    let calls = callbacks.clone();
    let on_service = move |service| {
        if let Some(notices) = &mut *lock(&NOTICES) {
            notices.service = Some(service);
        }
        let (calls, listener) = (calls.clone(), Arc::clone(&listener));
        // This runs with the device locked.
        std::thread::spawn(move || {
            let listen = listen(&listener).map(|(code, call)| (service, code, call));
            calls.send(listen.into(), &[]);
        });
    };
    expected::expect(callbacks, SERVICE, Box::new(on_service));
}

/// The notification with `key` was clicked in the Mac app that has the display
/// with `number`: does what its app wants of that, there.
pub(crate) fn open(key: &str, number: i32) {
    let (callbacks, calls) = {
        let notices = lock(&NOTICES);
        let Some(notices) = &*notices else {
            return;
        };
        let Some(shown) = notices.shown.get(key) else {
            return;
        };
        let mut calls = Vec::new();
        if let Some(opens) = shown.opens {
            calls.push((opens, SEND, click(number)));
        }
        if shown.flags & AUTO_CANCEL != 0
            && let (Some(service), Some(listener)) = (notices.service, &notices.listener)
        {
            let mut call = Parcel::new();
            call.interface_token(INTERFACE)
                .service(Arc::<Listener>::clone(listener))
                .i32(1)
                .string(Some(key));
            calls.push((service, CANCEL_FROM_LISTENER, call));
        }
        (notices.callbacks.clone(), calls)
    };
    callbacks.send(calls, &[]);
}

/// The call that does what a click does, on the display with `number`.
fn click(number: i32) -> Parcel {
    let mut call = Parcel::new();
    // No result's code, intent or type; no token, nobody to tell, and no
    // permission that is needed.
    call.interface_token(INTENT_INTERFACE)
        .i32(0)
        .i32(0)
        .string(None)
        .null_binder()
        .null_binder()
        .string(None);
    apps::write_options(&mut call, number, &[(FROM_BEHIND, ALWAYS)]);
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    /// The reply with one of `flags`, and where what its click does is.
    fn reply(flags: i32, spans: bool) -> (Vec<u8>, usize) {
        let mut p = Parcel::new();
        p.i32(0).i32(1).string(Some("org.chat"));
        p.string(Some("org.chat")).i32(7);
        p.i32(1).string(Some("room")).i32(10_061).i32(400);
        p.i32(1).null_binder().i64(5).i64(6);
        // An icon of the app's, with one tint.
        p.i32(1).i32(2).string(Some("org.chat"));
        p.i32(99).i32(0).f32(0.0);
        p.i32(1).i32(1).i32(1).i32(3).i32(1).i32(-1).i32(5);
        p.i32(0).i32(1);
        let at = p.data().len();
        p.null_binder().i32(0);
        p.i32(1).i32(i32::from(!spans)).string8(Some("Ann: hi"));
        p.i32(0).i32(0).i32(0).i32(0).i32(flags);
        // Its bundle, somewhere after.
        p.i32(3).string(Some("android.title"));
        p.i32(10).i32(1).string8(Some("Ann"));
        p.string(Some("android.text")).i32(0).string(Some("hi"));
        (p.into_data(), at)
    }

    fn posted(flags: i32) -> Posted {
        let (data, at) = reply(flags, false);
        let objects = Objects {
            binders: vec![(at, 12)],
            ..Objects::default()
        };
        read(&data, &objects).unwrap()
    }

    #[test]
    fn a_notification_is_read() {
        let expected = Posted {
            key: "0|org.chat|7|room|10061".into(),
            package: "org.chat".into(),
            title: "Ann".into(),
            text: "hi".into(),
            flags: AUTO_CANCEL,
            opens: Some(12),
        };
        assert_eq!(posted(AUTO_CANCEL), expected);
        // Text that is not plain ends what is read, not what is shown.
        let (data, _) = reply(AUTO_CANCEL, true);
        let read = read(&data, &Objects::default()).unwrap();
        assert_eq!((read.title.as_str(), read.flags), ("Ann", 0));
        assert_eq!(super::read(&[0; 8], &Objects::default()), None);
    }

    #[test]
    fn a_mac_app_hears_of_what_is_news() {
        let mut notices = Notices::default();
        let key = posted(0).key;
        let noticed = |quiet| Message::Noticed {
            key: key.clone(),
            title: "Ann".into(),
            text: "hi".into(),
            quiet,
        };
        let gone = Message::Unnoticed { key: key.clone() };
        assert_eq!(notices.take(posted(ONGOING), false), (None, None));
        let first = notices.take(posted(ONLY_ONCE), false);
        assert_eq!(first, (Some(noticed(false)), None));
        let again = notices.take(posted(ONLY_ONCE), false);
        assert_eq!(again, (Some(noticed(true)), Some(12)));
        let louder = notices.take(posted(0), false);
        assert_eq!(louder, (Some(noticed(false)), Some(12)));
        let removed = notices.take(posted(0), true);
        assert_eq!(removed, (Some(gone.clone()), Some(12)));
        assert_eq!(notices.take(posted(0), true), (None, None));
        // One that goes on from now is no news any more.
        notices.take(posted(0), false);
        assert_eq!(notices.take(posted(ONGOING), false).0, Some(gone));
    }

    #[test]
    fn the_listener_gives_holders_on() {
        let (tells, holders) = channel();
        let listener = Listener(Mutex::new(tells));
        let call = |code| listener.call_with_binders(code, &[], &[3], SENDER);
        assert_eq!(call(POSTED).unwrap().kept(), [3]);
        assert_eq!(call(REMOVED).unwrap().kept(), [3]);
        assert!(call(1).unwrap().kept().is_empty());
        assert!(matches!(call(99), Err(UNKNOWN_TRANSACTION)));
        assert_eq!(
            holders.try_iter().collect::<Vec<_>>(),
            [(3, false), (3, true)]
        );
        drop(holders);
        assert!(call(POSTED).unwrap().kept().is_empty());
    }
}
