//! Apps on displays of their own, each in a window.
//!
//! Android is asked which app is in front ([`Manage::front`]), or what starts one
//! ([`Manage::launcher`]). A new display is made for it ([`Manage::open`]), and once Android has given that a layer stack
//! the app's task is moved there, or started there ([`Manage::start`]). A display that goes takes its app with it:
//! WindowManager would move it to the first display otherwise.
//!
//! The calls and their layouts are Android 16's.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use lx::binder::Sender;
use lx::binder::host::HostService;
use lx::binder::parcel::{Parcel, Reader};

use crate::compositor::Display;
use crate::displays::{Displays, FIRST_STACK, Named};
use crate::dropped;
use crate::installs;
use crate::mouse::{Mouse, Pointer};
use crate::permissions::{self, Permission};
use crate::scene::Screen;
use crate::serving;
use crate::transactions::Composer;
use crate::web;
use crate::window::app;
use crate::windows::WINDOW_MANAGER_INTERFACE;

/// Android's service for tasks, its name, and its calls.
pub(crate) const TASKS: &str = "activity_task";
const TASKS_INTERFACE: &str = "android.app.IActivityTaskManager";
const START_ACTIVITY: u32 = 1;
const GET_FOCUSED_ROOT_TASK_INFO: u32 = 31;
const FOCUS_TOP_TASK: u32 = 33;
const MOVE_ROOT_TASK_TO_DISPLAY: u32 = 49;
const GET_ALL_ROOT_TASK_INFOS_ON_DISPLAY: u32 = 55;
const REGISTER_TASK_STACK_LISTENER: u32 = 45;
const SET_ACTIVITY_CONTROLLER: u32 = 82;

/// What that service tells of tasks, all of it one-way, and that they changed.
const LISTENER_INTERFACE: &str = "android.app.ITaskStackListener";
const ON_TASK_STACK_CHANGED: u32 = 1;

/// Android's service for the apps there are, its name, and its call.
pub(crate) const PACKAGES: &str = "package";
/// Android's service for what its apps do, which also sends broadcasts.
pub(crate) const ACTIVITIES: &str = "activity";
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

/// Writes the options to start an activity on the display with `number`, and
/// `others`.
pub(crate) fn write_options(call: &mut Parcel, number: i32, others: &[(&str, i32)]) {
    let mut value = Parcel::new();
    let options = [&[(LAUNCH_DISPLAY, number)], others].concat();
    value.i32(i32::try_from(options.len()).expect("a few"));
    for (name, option) in options {
        value.string(Some(name)).i32(INTEGER).i32(option);
    }
    let value = value.into_data();
    // The options, a bundle: its size, its mark, what is in it, and that no
    // intent is.
    call.i32(1)
        .i32(i32::try_from(value.len()).expect("a few words"))
        .i32(BUNDLE);
    for word in value.as_chunks::<4>().0 {
        call.i32(i32::from_le_bytes(*word));
    }
    call.i32(0);
}

/// Writes the `Intent` that opens `link` in the app `package`, as a browser
/// does.
fn write_view(call: &mut Parcel, package: &str, link: &str) {
    call.string8(Some("android.intent.action.VIEW"))
        // A `Uri` that is a string; no type or identifier.
        .i32(1)
        .string8(Some(link))
        .string8(None)
        .string8(None)
        .i32(NEW_TASK)
        .i32(0)
        .string8(Some(package))
        .string(None);
    // No source's bounds; one category; no selector or clip.
    call.i32(0)
        .i32(1)
        .string8(Some("android.intent.category.BROWSABLE"))
        .i32(0)
        .i32(0)
        .i32(CURRENT_USER)
        // No extras, original or creator.
        .i32(-1)
        .i32(0)
        .i32(0);
}

/// The call that starts what `write` writes the `Intent` of, on the display
/// with `number`.
fn start(number: i32, write: impl FnOnce(&mut Parcel)) -> Parcel {
    let mut call = call(TASKS_INTERFACE, &[]);
    // From no app, but root, and no attribution.
    call.null_binder().string(Some("root")).string(None).i32(1);
    write(&mut call);
    // No type; nothing to give a result to; no flags or profiler.
    call.string(None).null_binder().string(None);
    call.i32(0).i32(0).i32(0);
    write_options(&mut call, number, &[]);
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

/// Reads a string of 16 bits a character, and one after it unless it is null.
fn skip_component(r: &mut Reader<'_>) -> Option<()> {
    if r.string()?.is_some() {
        r.string()?;
    }
    Some(())
}

/// Skips an `Intent` that has only what tells it from others, as those of tasks
/// have.
fn skip_intent(r: &mut Reader<'_>) -> Option<()> {
    let is_none = |r: &mut Reader<'_>, none| (r.i32()? == none).then_some(());
    r.string8()?;
    if r.i32()? != 0 {
        r.string8()?;
    }
    // Type and identifier; flags; package.
    r.string8()?;
    r.string8()?;
    r.skip(8)?;
    r.string8()?;
    skip_component(r)?;
    // No source's bounds; categories; no selector or clip; whose it is; no
    // extras, original or creator.
    is_none(r, 0)?;
    for _ in 0..r.i32()? {
        r.string8()?;
    }
    is_none(r, 0)?;
    is_none(r, 0)?;
    r.i32()?;
    is_none(r, -1)?;
    is_none(r, 0)?;
    is_none(r, 0)
}

/// Reads the reply to `getAllRootTaskInfosOnDisplay`: whether there is more
/// than one activity, so that something covers the app's first.
fn read_covered(data: &[u8]) -> Option<bool> {
    let mut r = Reader::new(data);
    // No exception; how many there are; the first, present.
    if r.i32()? != 0 {
        return None;
    }
    match r.i32()? {
        0 => return Some(false),
        1 if r.i32()? != 0 => {}
        2.. => return Some(true),
        _ => return None,
    }
    // Its bounds.
    if r.i32()? != 0 {
        r.skip(16)?;
    }
    // The tasks in it: their numbers, what they show, their bounds and users.
    for _ in 0..r.i32()? {
        r.i32()?;
    }
    for _ in 0..r.i32()? {
        r.string()?;
    }
    for _ in 0..r.i32()? {
        if r.i32()? != 0 {
            r.skip(16)?;
        }
    }
    for _ in 0..r.i32()? {
        r.i32()?;
    }
    // Whether it is seen, and its place. Its user, number, app and display, and
    // whether it runs.
    r.skip(7 * 4)?;
    if r.i32()? != 0 {
        skip_intent(&mut r)?;
    }
    // The first activity and the top one, and two names of what started it.
    for _ in 0..4 {
        skip_component(&mut r)?;
    }
    Some(r.i32()? > 1)
}

/// Looks at Android's tasks for a while after they have changed. One that ends is
/// still among them for some time, and Android does not say when it is not.
#[derive(Debug, Default)]
pub(crate) struct Watch(AtomicU32);

impl Watch {
    /// How often, and how far apart.
    const MANY: u32 = 10;
    const APART: Duration = Duration::from_millis(200);

    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Has `look` be done so, from now on. This does not wait.
    pub(crate) fn start(&'static self, look: impl Fn() + Send + 'static) {
        if self.0.swap(Self::MANY, Ordering::Relaxed) != 0 {
            // The one that looks goes on for longer.
            return;
        }
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Self::APART);
                look();
                // This was the last, unless they changed again.
                if self.0.fetch_sub(1, Ordering::Relaxed) == 1 {
                    break;
                }
            }
        });
    }
}

/// Hears of tasks.
#[derive(Debug)]
struct Changes {
    on_change: fn(),
}

impl HostService for Changes {
    fn descriptor(&self) -> &'static str {
        LISTENER_INTERFACE
    }

    fn call(&self, code: u32, _: &[u8], _: Sender) -> Result<Parcel, i32> {
        if code == ON_TASK_STACK_CHANGED {
            (self.on_change)();
        }
        // Nobody waits for it.
        Ok(Parcel::new())
    }
}

/// The calls that have `tasks`, Android's service for them, ask before an
/// activity starts ([`web`]) and tell of changes, if apps may have windows of
/// their own. They are for each display that gets a stack. The last controller
/// counts, and `monkey` leaves none; but every listener is told, so there is
/// one for each service, the last of which is `heard`.
pub(crate) fn listen(tasks: u32, heard: &mut Option<u32>) -> Vec<(u32, u32, Parcel)> {
    if serving::is_on() || app::is_served() {
        listening(tasks, heard)
    } else {
        Vec::new()
    }
}

fn listening(tasks: u32, heard: &mut Option<u32>) -> Vec<(u32, u32, Parcel)> {
    let mut control = call(TASKS_INTERFACE, &[]);
    web::control(&mut control);
    let mut calls = vec![(tasks, SET_ACTIVITY_CONTROLLER, control)];
    if heard.replace(tasks) != Some(tasks) {
        let mut listen = call(TASKS_INTERFACE, &[]);
        listen.service(Arc::new(Changes {
            on_change: if serving::is_on() {
                serving::tasks_changed
            } else {
                app::tasks_changed
            },
        }));
        calls.push((tasks, REGISTER_TASK_STACK_LISTENER, listen));
    }
    calls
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

    /// Opens `link` in the app `package` on display `id`.
    fn view(&self, _id: i64, _package: &str, _link: &str) {}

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

    /// Tells `on_use` whether display `id` has more than the app's first
    /// activity: another app's, or another of its own.
    fn is_covered(&self, _id: i64, on_use: OnUse) {
        on_use(None);
    }

    /// Gives the keyboard to what is on display `id`.
    fn focus(&self, id: i64);

    /// The mouse does `what` on display `id`, as large as that is turned.
    fn mouse(&self, id: i64, what: Mouse);

    /// Installs the app whose APKs are at the paths `apks`, and tells
    /// `on_install` why not if that does not work.
    fn install(&self, apks: Vec<String>, on_install: OnInstall);

    /// Removes the app `package`, with its data, if it did not come with
    /// Android.
    fn remove(&self, package: String, on_done: OnDone);

    /// Asks what the app `package` asks to be let do.
    fn permissions(&self, package: String, on_permissions: OnPermissions);

    /// Has apps find the files `names`, which were put in `Download`.
    fn added(&self, _names: Vec<String>) {}

    /// Lets the app `package` do what the permissions `names` say, or no
    /// longer.
    fn permit(&self, package: String, names: Vec<String>, gives: bool, on_done: OnDone);
}

/// Puts apps on displays of their own.
#[derive(Debug)]
pub struct Apps {
    composer: Weak<Composer>,
    displays: Arc<Displays>,
    pointer: Pointer,
}

impl Apps {
    pub(crate) fn new(composer: &Arc<Composer>, displays: Arc<Displays>) -> Self {
        Self {
            composer: Arc::downgrade(composer),
            displays,
            pointer: Pointer::default(),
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

    /// Tells `on_use` what `read` makes of the tasks on display `id`.
    fn ask_of_tasks(&self, id: i64, read: fn(&[u8]) -> Option<bool>, on_use: OnUse) {
        let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) else {
            // Android has not come to use it.
            on_use(Some(false));
            return;
        };
        let ask = call(TASKS_INTERFACE, &[number]);
        let on_reply = Box::new(move |reply: Option<(&[u8], &_)>| {
            on_use(reply.and_then(|(data, _)| read(data)));
            Parcel::new()
        });
        composer.ask_tasks(GET_ALL_ROOT_TASK_INFOS_ON_DISPLAY, ask, on_reply);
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
        let call = start(number, |call| {
            write_intent(call, &launcher.package, Some(launcher));
        });
        composer.ask_tasks(START_ACTIVITY, call, on_reply);
    }

    fn view(&self, id: i64, package: &str, link: &str) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            let call = start(number, |call| write_view(call, package, link));
            // One that has nothing for it stays as it is.
            composer.tell_tasks(START_ACTIVITY, call);
        }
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
        self.ask_of_tasks(id, read_any, on_use);
    }

    fn is_covered(&self, id: i64, on_use: OnUse) {
        self.ask_of_tasks(id, read_covered, on_use);
    }

    fn focus(&self, id: i64) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            composer.look_at(id);
            composer.tell_tasks(FOCUS_TOP_TASK, call(TASKS_INTERFACE, &[number]));
        }
    }

    fn mouse(&self, id: i64, what: Mouse) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            composer.tell_input(self.pointer.calls(number, what));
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

    fn remove(&self, package: String, on_done: OnDone) {
        let composer = self.composer.upgrade();
        std::thread::spawn(move || {
            let composer = composer.ok_or_else(|| "Android has ended".to_owned());
            on_done(composer.and_then(|composer| installs::remove(composer, &package)));
        });
    }

    fn permissions(&self, package: String, on_permissions: OnPermissions) {
        let composer = self.composer.upgrade();
        std::thread::spawn(move || {
            let composer = composer.ok_or_else(|| "Android has ended".to_owned());
            on_permissions(composer.and_then(|composer| permissions::of(composer, &package)));
        });
    }

    fn added(&self, names: Vec<String>) {
        if let Some(composer) = self.composer.upgrade() {
            // It waits for Android.
            std::thread::spawn(move || dropped::tell(&composer, &names));
        }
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
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn each_service_for_tasks_gets_one_listener() {
        let codes = |tasks, heard: &mut _| -> Vec<_> {
            let calls = listening(tasks, heard).into_iter();
            calls.map(|(to, code, _)| (to, code)).collect()
        };
        let mut heard = None;
        let control = |tasks| (tasks, SET_ACTIVITY_CONTROLLER);
        let listen = |tasks| (tasks, REGISTER_TASK_STACK_LISTENER);
        assert_eq!(codes(7, &mut heard), [control(7), listen(7)]);
        // `monkey` may have taken the controller, but not the listener.
        assert_eq!(codes(7, &mut heard), [control(7)]);
        // Android's services started again.
        assert_eq!(codes(9, &mut heard), [control(9), listen(9)]);
    }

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

    /// The start of what Android 16 says of a display with `tasks`, the first
    /// of which has `activities`.
    fn covers(tasks: i32, activities: i32) -> Vec<u8> {
        let mut p = Parcel::new();
        p.i32(0).i32(tasks).i32(1);
        p.i32(1).i32(0).i32(0).i32(1520).i32(840);
        p.i32(1).i32(8).i32(1).string(Some("a.b/.C"));
        p.i32(1).i32(1).i32(0).i32(0).i32(1520).i32(840);
        p.i32(1).i32(0);
        // Seen, first; user 0, task 8, app 10152, display 2, running.
        p.i32(1).i32(0);
        p.i32(0).i32(8).i32(10152).i32(2).i32(1);
        // Its intent.
        p.i32(1).string8(Some("android.intent.action.MAIN")).i32(0);
        p.string8(None).string8(None).i32(0x1000_0000).i32(0);
        p.string8(None).string(Some("a.b")).string(Some("a.b.C"));
        p.i32(0).i32(1);
        p.string8(Some("android.intent.category.LAUNCHER"));
        p.i32(0).i32(0).i32(-2).i32(-1).i32(0).i32(0);
        for _ in 0..3 {
            p.string(Some("a.b")).string(Some("a.b.C"));
        }
        p.string(None).i32(activities).i64(5);
        p.into_data()
    }

    #[test]
    fn what_covers_an_app_is_read() {
        assert_eq!(read_covered(&covers(1, 1)), Some(false));
        assert_eq!(read_covered(&covers(1, 2)), Some(true));
        assert_eq!(read_covered(&covers(2, 1)), Some(true), "another task");
        assert_eq!(read_covered(&[0; 8]), Some(false), "nothing is there");
        assert_eq!(read_covered(&[255; 64]), None, "an exception");
        let whole = covers(1, 2);
        for len in (0..whole.len() - 8).step_by(4) {
            assert_eq!(read_covered(&whole[..len]), None, "{len}");
        }
    }

    #[test]
    fn changes_of_tasks_are_heard() {
        static HEARD: AtomicUsize = AtomicUsize::new(0);
        let changes = Changes {
            on_change: || {
                HEARD.fetch_add(1, Ordering::Relaxed);
            },
        };
        let sender = Sender {
            pid: 1,
            tid: 1,
            euid: 1000,
        };
        for code in [ON_TASK_STACK_CHANGED, 2, 30] {
            changes.call(code, &[], sender).unwrap();
        }
        assert_eq!(HEARD.load(Ordering::Relaxed), 1);
        assert_eq!(changes.descriptor(), LISTENER_INTERFACE);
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
        let write = |call: &mut Parcel| write_intent(call, &launcher.package, Some(&launcher));
        let data = start(5, write).into_data();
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
