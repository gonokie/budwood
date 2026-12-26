//! Apps on displays of their own, each in a window.
//!
//! Android is asked which app is in front ([`Manage::front`]), or what starts one
//! ([`Manage::launcher`]). A new display is made for it ([`Manage::open`]), and once Android has given that a layer stack
//! the app's task is moved there, or started there ([`Manage::start`]). A display that goes takes its app with it:
//! WindowManager would move it to the first display otherwise.
//!
//! The calls and their layouts are Android 16's.

use std::sync::{Arc, Weak};

use lx::binder::parcel::{Parcel, Reader};

use crate::compositor::Display;
use crate::displays::{Displays, FIRST_STACK, Named};
use crate::installs;
use crate::permissions::{self, Permission};
use crate::scene::Screen;
use crate::serving;
use crate::transactions::Composer;
use crate::web;
use crate::windows::WINDOW_MANAGER_INTERFACE;

/// Android's service for tasks, its name, and its calls.
pub(crate) const TASKS: &str = "activity_task";
const TASKS_INTERFACE: &str = "android.app.IActivityTaskManager";
const START_ACTIVITY: u32 = 1;
const GET_FOCUSED_ROOT_TASK_INFO: u32 = 31;
const FOCUS_TOP_TASK: u32 = 33;
const MOVE_ROOT_TASK_TO_DISPLAY: u32 = 49;
const GET_ALL_ROOT_TASK_INFOS_ON_DISPLAY: u32 = 55;
const SET_ACTIVITY_CONTROLLER: u32 = 82;

/// Android's service for the apps there are, its name, and its call.
pub(crate) const PACKAGES: &str = "package";
const PACKAGES_INTERFACE: &str = "android.content.pm.IPackageManager";
const QUERY_INTENT_ACTIVITIES: u32 = 30;
/// `MATCH_DIRECT_BOOT_AWARE` and `MATCH_DIRECT_BOOT_UNAWARE`: all there are,
/// whether or not the user's files can be used yet.
const EVERY_APP: i64 = 0x80000 | 0x40000;

/// `Intent.FLAG_ACTIVITY_NEW_TASK`, and `UserHandle.USER_CURRENT`.
const NEW_TASK: i32 = 0x1000_0000;
const CURRENT_USER: i32 = -2;
/// `Bundle`'s mark, `Parcel.VAL_INTEGER`, and `ActivityOptions`' key for the
/// display to start on.
const BUNDLE: i32 = 0x4c44_4e42;
const INTEGER: i32 = 1;
const LAUNCH_DISPLAY: &str = "android.activity.launchDisplayId";

/// The window manager's: what becomes of a display's tasks as it goes
/// (`REMOVE_CONTENT_MODE_DESTROY`), and where its keyboard is
/// (`DISPLAY_IME_POLICY_LOCAL`).
const SET_REMOVE_CONTENT_MODE: u32 = 101;
const DESTROY: i32 = 2;
const SET_DISPLAY_IME_POLICY: u32 = 108;
const LOCAL: i32 = 0;
/// Whether a display stays as it is when an app wants it wide or tall, as those
/// that are plugged in do unless they are told not to
/// (`FIXED_TO_USER_ROTATION_DISABLED`, `FIXED_TO_USER_ROTATION_ENABLED`).
const SET_FIXED_TO_USER_ROTATION: u32 = 60;
const TURNS: i32 = 1;
const STAYS: i32 = 2;

/// An app's task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// Its number.
    pub id: i32,
    /// The package it shows.
    pub package: String,
}

/// What starts an app: one of its activities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launcher {
    /// The app's package.
    pub package: String,
    /// The activity's class.
    pub class: String,
}

/// What is told of an app: what starts it, or that nothing does. Nothing if
/// Android does not say.
pub type OnLauncher = Box<dyn FnOnce(Option<Option<Launcher>>) + Send>;
/// What is told whether an app has started.
pub type OnStart = Box<dyn FnOnce(bool) + Send>;

/// What is told that an app is installed, or why it is not.
pub type OnInstall = Box<dyn FnOnce(Result<(), String>) + Send>;

/// What is told of what an app asks to be let do, or why that is not known.
pub type OnPermissions = Box<dyn FnOnce(Result<Vec<Permission>, String>) + Send>;

/// What is told that something is done, or why it is not.
pub type OnDone = Box<dyn FnOnce(Result<(), String>) + Send>;

/// Writes the `Intent` that opens an app from the home screen: that of
/// `package`, or what `launcher` says.
fn write_intent(call: &mut Parcel, package: &str, launcher: Option<&Launcher>) {
    call.string8(Some("android.intent.action.MAIN"))
        // No data, type or identifier.
        .i32(0)
        .string8(None)
        .string8(None)
        .i32(NEW_TASK)
        .i32(0)
        .string8(Some(package));
    match launcher {
        Some(launcher) => call
            .string(Some(&launcher.package))
            .string(Some(&launcher.class)),
        None => call.string(None),
    };
    // No source's bounds; one category; no selector or clip.
    call.i32(0)
        .i32(1)
        .string8(Some("android.intent.category.LAUNCHER"))
        .i32(0)
        .i32(0)
        .i32(CURRENT_USER)
        // No extras, original or creator.
        .i32(-1)
        .i32(0)
        .i32(0);
}

/// The call that starts `launcher` on the display with `number`.
fn start(launcher: &Launcher, number: i32) -> Parcel {
    let mut value = Parcel::new();
    value
        .i32(1)
        .string(Some(LAUNCH_DISPLAY))
        .i32(INTEGER)
        .i32(number);
    let value = value.into_data();
    let mut call = call(TASKS_INTERFACE, &[]);
    // From no app, but root, and no attribution.
    call.null_binder().string(Some("root")).string(None).i32(1);
    write_intent(&mut call, &launcher.package, Some(launcher));
    // No type; nothing to give a result to; no flags or profiler.
    call.string(None).null_binder().string(None);
    call.i32(0).i32(0).i32(0);
    // The options, a bundle: its size, its mark, what is in it, and that no
    // intent is.
    call.i32(1)
        .i32(i32::try_from(value.len()).expect("a few words"))
        .i32(BUNDLE);
    for word in value.as_chunks::<4>().0 {
        call.i32(i32::from_le_bytes(*word));
    }
    call.i32(0);
    call
}

/// Reads the reply to `startActivity`: whether it did.
fn read_started(data: &[u8]) -> Option<()> {
    let mut r = Reader::new(data);
    // No exception; `ActivityManager.START_SUCCESS`, or another that is not
    // an error.
    (r.i32()? == 0 && r.i32()? >= 0).then_some(())
}

/// Reads the reply to `queryIntentActivities`: the first there is.
fn read_launcher(data: &[u8]) -> Option<Option<Launcher>> {
    let mut r = Reader::new(data);
    // No exception; a list, present; how many are in it.
    if r.i32()? != 0 || r.i32()? == 0 {
        return None;
    }
    if r.i32()? <= 0 {
        return Some(None);
    }
    // What they are; the first, here; an activity.
    r.string()?;
    if r.i32()? != 1 || r.i32()? != 1 {
        return None;
    }
    let class = r.string8()??;
    let package = r.string8()??;
    Some(Some(Launcher { package, class }))
}

/// What is told of the task in front, or that there is none.
pub type OnTask = Box<dyn FnOnce(Option<Task>) + Send>;

/// Reads the reply to `getFocusedRootTaskInfo`.
fn read_front(data: &[u8]) -> Option<Task> {
    let mut r = Reader::new(data);
    // No exception; a `RootTaskInfo`, present; its bounds, if there are any.
    if r.i32()? != 0 || r.i32()? == 0 {
        return None;
    }
    if r.i32()? != 0 {
        r.skip(16)?;
    }
    // The tasks in it, or itself: their numbers, and then what each shows.
    let tasks = usize::try_from(r.i32()?).ok()?;
    let mut id = None;
    for _ in 0..tasks {
        id = Some(r.i32()?);
    }
    let names = usize::try_from(r.i32()?).ok()?;
    let mut name = None;
    for _ in 0..names {
        name = r.string()?;
    }
    let package = name?.split('/').next()?.to_owned();
    Some(Task { id: id?, package })
}

/// What is told whether a display has any task, or that this is not known.
pub type OnUse = Box<dyn FnOnce(Option<bool>) + Send>;

/// Reads the reply to `getAllRootTaskInfosOnDisplay`: whether there are any.
fn read_any(data: &[u8]) -> Option<bool> {
    let mut r = Reader::new(data);
    // No exception; how many there are.
    (r.i32()? == 0).then_some(())?;
    Some(r.i32()? > 0)
}

fn call(interface: &str, arguments: &[i32]) -> Parcel {
    let mut call = Parcel::new();
    call.interface_token(interface);
    for &argument in arguments {
        call.i32(argument);
    }
    call
}

/// The calls, by service, that have what is on the display with `stack` end
/// with that, have it turn as its app wants, and move `task` there if there is one: those to the window
/// manager `manager`, and that to `tasks`.
pub(crate) fn settle(
    manager: u32,
    tasks: u32,
    stack: i32,
    task: Option<i32>,
) -> impl Iterator<Item = (u32, u32, Parcel)> {
    let manage = |code, how| {
        let call = call(WINDOW_MANAGER_INTERFACE, &[stack, how]);
        (manager, code, call)
    };
    let shift = task.map(|task| {
        let call = call(TASKS_INTERFACE, &[task, stack]);
        (tasks, MOVE_ROOT_TASK_TO_DISPLAY, call)
    });
    [
        manage(SET_REMOVE_CONTENT_MODE, DESTROY),
        manage(SET_DISPLAY_IME_POLICY, LOCAL),
        manage(SET_FIXED_TO_USER_ROTATION, TURNS),
    ]
    .into_iter()
    .chain(shift)
}

/// What has apps on displays of their own.
///
/// What it is told to tell runs with the Binder device locked, or as
/// messages are heard, so it must not wait.
pub trait Manage: std::fmt::Debug + Send + Sync {
    /// Gives `on_task` the task that has the keyboard.
    fn front(&self, on_task: OnTask);

    /// Makes `display`, shown on `screen`, for `task` if there is one yet, and
    /// gives its ID.
    fn open(&self, display: Display, screen: Arc<dyn Screen>, task: Option<&Task>) -> i64;

    /// Tells `on_launcher` what opens the app `package`.
    fn launcher(&self, package: &str, on_launcher: OnLauncher);

    /// Starts `launcher` on display `id`, and tells `on_start` whether that
    /// worked: it does not before Android uses the display and has its home
    /// screen.
    fn start(&self, id: i64, launcher: &Launcher, on_start: OnStart);

    /// Display `id` is of `size` now.
    fn resize(&self, id: i64, size: (i32, i32));

    /// Whether Android turns display `id` as the app there wants it, which it
    /// does from the start. It puts bars beside the app otherwise.
    fn turns(&self, id: i64, does: bool);

    /// Takes away display `id`, and ends the app on it.
    fn close(&self, id: i64);

    /// Tells `on_use` whether display `id` has any task: one may show nothing,
    /// as while Android sleeps.
    fn is_used(&self, id: i64, on_use: OnUse);

    /// Gives the keyboard to what is on display `id`.
    fn focus(&self, id: i64);

    /// Installs the app whose APKs are at the paths `apks`, and tells
    /// `on_install` why not if that does not work.
    fn install(&self, apks: Vec<String>, on_install: OnInstall);

    /// Asks what the app `package` asks to be let do.
    fn permissions(&self, package: String, on_permissions: OnPermissions);

    /// Lets the app `package` do what the permissions `names` say, or no
    /// longer.
    fn permit(&self, package: String, names: Vec<String>, gives: bool, on_done: OnDone);
}

/// Puts apps on displays of their own.
#[derive(Debug)]
pub struct Apps {
    composer: Weak<Composer>,
    displays: Arc<Displays>,
}

impl Apps {
    pub(crate) fn new(composer: &Arc<Composer>, displays: Arc<Displays>) -> Self {
        Self {
            composer: Arc::downgrade(composer),
            displays,
        }
    }

    /// Android's own number for display `id`.
    fn number(&self, id: i64) -> Option<i32> {
        match self.displays.with_id(id) {
            Named::First => Some(FIRST_STACK),
            Named::Other(other) => other.number(),
            Named::Gone => None,
        }
    }
}

impl Manage for Apps {
    fn front(&self, on_task: OnTask) {
        let Some(composer) = self.composer.upgrade() else {
            return;
        };
        let ask = call(TASKS_INTERFACE, &[]);
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            on_task(reply.and_then(|(data, _)| read_front(data)));
            Parcel::new()
        });
        composer.ask_tasks(GET_FOCUSED_ROOT_TASK_INFO, ask, on_reply);
    }

    fn open(&self, display: Display, screen: Arc<dyn Screen>, task: Option<&Task>) -> i64 {
        self.displays
            .add_for(display, screen, task.map(|task| task.id))
    }

    fn launcher(&self, package: &str, on_launcher: OnLauncher) {
        let Some(composer) = self.composer.upgrade() else {
            return;
        };
        let mut ask = call(PACKAGES_INTERFACE, &[1]);
        write_intent(&mut ask, package, None);
        // Of no type, and the first user's.
        ask.string(None).i64(EVERY_APP).i32(0);
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            on_launcher(reply.and_then(|(data, _)| read_launcher(data)));
            Parcel::new()
        });
        composer.ask_packages(QUERY_INTENT_ACTIVITIES, ask, on_reply);
    }

    fn start(&self, id: i64, launcher: &Launcher, on_start: OnStart) {
        let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) else {
            on_start(false);
            return;
        };
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            on_start(reply.and_then(|(data, _)| read_started(data)).is_some());
            Parcel::new()
        });
        if serving::is_on() {
            // Each time, as another that takes over leaves none behind.
            let mut control = call(TASKS_INTERFACE, &[]);
            web::control(&mut control);
            composer.tell_tasks(SET_ACTIVITY_CONTROLLER, control);
        }
        composer.ask_tasks(START_ACTIVITY, start(launcher, number), on_reply);
    }

    fn resize(&self, id: i64, size: (i32, i32)) {
        self.displays.resize(id, size);
    }

    fn turns(&self, id: i64, does: bool) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            let how = if does { TURNS } else { STAYS };
            let call = call(WINDOW_MANAGER_INTERFACE, &[number, how]);
            composer.tell_manager(SET_FIXED_TO_USER_ROTATION, call);
        }
    }

    fn close(&self, id: i64) {
        self.displays.remove(id);
    }

    fn is_used(&self, id: i64, on_use: OnUse) {
        let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) else {
            // Android has not come to use it.
            on_use(Some(false));
            return;
        };
        let ask = call(TASKS_INTERFACE, &[number]);
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            on_use(reply.and_then(|(data, _)| read_any(data)));
            Parcel::new()
        });
        composer.ask_tasks(GET_ALL_ROOT_TASK_INFOS_ON_DISPLAY, ask, on_reply);
    }

    fn focus(&self, id: i64) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            composer.tell_tasks(FOCUS_TOP_TASK, call(TASKS_INTERFACE, &[number]));
        }
    }

    fn install(&self, apks: Vec<String>, on_install: OnInstall) {
        let composer = self.composer.upgrade();
        // It waits for Android, more than once.
        std::thread::spawn(move || {
            on_install(composer.map_or_else(
                || Err("Android has ended".into()),
                |composer| installs::install(composer, &apks),
            ));
        });
    }

    fn permissions(&self, package: String, on_permissions: OnPermissions) {
        let composer = self.composer.upgrade();
        std::thread::spawn(move || {
            let composer = composer.ok_or_else(|| "Android has ended".to_owned());
            on_permissions(composer.and_then(|composer| permissions::of(composer, &package)));
        });
    }

    fn permit(&self, package: String, names: Vec<String>, gives: bool, on_done: OnDone) {
        let composer = self.composer.upgrade();
        std::thread::spawn(move || {
            let composer = composer.ok_or_else(|| "Android has ended".to_owned());
            on_done(
                composer
                    .and_then(|composer| permissions::change(&composer, &package, &names, gives)),
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply with a task of these numbers and names.
    fn reply(bounds: bool, ids: &[i32], names: &[&str]) -> Vec<u8> {
        let count = |len: usize| i32::try_from(len).unwrap();
        let mut p = Parcel::new();
        p.i32(0).i32(1).bool(bounds);
        if bounds {
            p.i32(0).i32(0).i32(1080).i32(2400);
        }
        p.i32(count(ids.len()));
        for &id in ids {
            p.i32(id);
        }
        p.i32(count(names.len()));
        for name in names {
            p.string(Some(name));
        }
        p.i32(7);
        p.into_data()
    }

    #[test]
    fn the_task_in_front_is_read() {
        let task = |id, package: &str| {
            let package = package.into();
            Some(Task { id, package })
        };
        let one = reply(true, &[8], &["com.android.settings/.Settings"]);
        assert_eq!(read_front(&one), task(8, "com.android.settings"));
        // Of several the last is in front.
        let two = reply(false, &[8, 9], &["a.b/.C", "d.e/f.G"]);
        assert_eq!(read_front(&two), task(9, "d.e"));
        // None, an exception, and one cut short.
        assert_eq!(read_front(&reply(false, &[], &[])), None);
        assert_eq!(read_front(&[0; 8]), None);
        assert_eq!(read_front(&[255; 64]), None);
        for len in 0..80 {
            assert_eq!(read_front(&one[..len]), None, "{len}");
        }
    }

    #[test]
    fn what_opens_an_app_is_read() {
        let reply = |count, kind| {
            let mut p = Parcel::new();
            p.i32(0).i32(1).i32(count);
            p.string(Some("android.content.pm.ResolveInfo"));
            p.i32(1).i32(kind);
            p.string8(Some("a.b.Main")).string8(Some("a.b")).i32(7);
            p.into_data()
        };
        let launcher = Launcher {
            package: "a.b".into(),
            class: "a.b.Main".into(),
        };
        assert_eq!(read_launcher(&reply(2, 1)), Some(Some(launcher)));
        assert_eq!(read_launcher(&reply(0, 1)), Some(None), "no such app");
        assert_eq!(read_launcher(&reply(1, 2)), None, "a service");
        assert_eq!(read_launcher(&[255; 64]), None, "an exception");
        assert_eq!(read_launcher(&reply(1, 1)[..90]), None, "cut short");
    }

    #[test]
    fn an_app_starts_on_its_display() {
        let launcher = Launcher {
            package: "a.b".into(),
            class: "a.b.Main".into(),
        };
        let data = start(&launcher, 5).into_data();
        let mut r = Reader::new(&data);
        assert_eq!(r.interface_token().as_deref(), Some(TASKS_INTERFACE));
        r.skip(28).unwrap();
        assert_eq!(r.string(), Some(Some("root".into())));
        assert_eq!((r.string(), r.i32()), (Some(None), Some(1)));
        assert_eq!(r.string8(), Some(Some("android.intent.action.MAIN".into())));
        r.skip(12).unwrap();
        assert_eq!((r.i32(), r.i32()), (Some(NEW_TASK), Some(0)));
        assert_eq!(r.string8(), Some(Some("a.b".into())));
        assert_eq!(r.string(), Some(Some("a.b".into())));
        assert_eq!(r.string(), Some(Some("a.b.Main".into())));
        // The bundle is as long as it says.
        let end = data.len() - 4;
        let mark = data.windows(4).position(|w| w == BUNDLE.to_le_bytes());
        let from = mark.unwrap() + 4;
        let size = i32::from_le_bytes(data[from - 8..from - 4].try_into().unwrap());
        assert_eq!(usize::try_from(size).unwrap(), end - from);
        assert_eq!(data[end - 4..end], 5i32.to_le_bytes());
    }

    #[test]
    fn whether_an_app_started_is_read() {
        let read = |words: [i32; 2]| read_started(&words.map(i32::to_le_bytes).concat());
        assert!(read([0, 0]).is_some() && read([0, 2]).is_some());
        assert!(read([0, -92]).is_none() && read([-1, 0]).is_none());
    }

    #[test]
    fn whether_a_display_has_tasks_is_read() {
        let read = |words: &[i32]| {
            let data: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            read_any(&data)
        };
        assert_eq!(read(&[0, 2, 1]), Some(true));
        assert_eq!(read(&[0, 0]), Some(false));
        assert_eq!(read(&[-1, 2]), None, "an exception");
        assert_eq!(read(&[0]), None);
    }

    #[test]
    fn a_task_is_moved_once_it_will_end_with_its_display() {
        assert_eq!(settle(10, 20, 5, None).count(), 3, "none to move");
        let calls = settle(10, 20, 5, Some(8)).map(|(to, code, parcel)| {
            let data = parcel.into_data();
            let mut r = Reader::new(&data);
            let interface = r.interface_token().unwrap();
            (to, code, interface, r.i32().unwrap(), r.i32().unwrap())
        });
        let (window, tasks) = ("android.view.IWindowManager", TASKS_INTERFACE);
        assert_eq!(
            calls.collect::<Vec<_>>(),
            [
                (10, 101, window.to_owned(), 5, 2),
                (10, 108, window.to_owned(), 5, 0),
                (10, 60, window.to_owned(), 5, 1),
                (20, 49, tasks.to_owned(), 8, 5),
            ]
        );
    }
}
