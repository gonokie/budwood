//! Apps on displays of their own, each in a window.
//!
//! Android is asked which app is in front ([`Apps::front`]). A new display is
//! made for it ([`Apps::open`]), and once Android has given that a layer stack
//! the app's task is moved there. A display that goes takes its app with it:
//! WindowManager would move it to the first display otherwise.
//!
//! The calls and their layouts are Android 16's.

use std::sync::{Arc, Weak};

use lx::binder::parcel::{Parcel, Reader};

use crate::compositor::Display;
use crate::displays::{Displays, FIRST_STACK, Named};
use crate::scene::Screen;
use crate::transactions::Composer;
use crate::windows::WINDOW_MANAGER_INTERFACE;

/// Android's service for tasks, its name, and its calls.
pub(crate) const TASKS: &str = "activity_task";
const TASKS_INTERFACE: &str = "android.app.IActivityTaskManager";
const GET_FOCUSED_ROOT_TASK_INFO: u32 = 31;
const FOCUS_TOP_TASK: u32 = 33;
const MOVE_ROOT_TASK_TO_DISPLAY: u32 = 49;
const GET_ALL_ROOT_TASK_INFOS_ON_DISPLAY: u32 = 55;

/// The window manager's: what becomes of a display's tasks as it goes
/// (`REMOVE_CONTENT_MODE_DESTROY`), and where its keyboard is
/// (`DISPLAY_IME_POLICY_LOCAL`).
const SET_REMOVE_CONTENT_MODE: u32 = 101;
const DESTROY: i32 = 2;
const SET_DISPLAY_IME_POLICY: u32 = 108;
const LOCAL: i32 = 0;

/// An app's task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// Its number.
    pub id: i32,
    /// The package it shows.
    pub package: String,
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

/// The calls, by service, that move `task` to the display with `stack`, and
/// have it end with that: those to the window manager `manager`, and those to
/// `tasks`.
pub(crate) fn settle(manager: u32, tasks: u32, stack: i32, task: i32) -> [(u32, u32, Parcel); 3] {
    let manage = |code, how| {
        let call = call(WINDOW_MANAGER_INTERFACE, &[stack, how]);
        (manager, code, call)
    };
    let shift = call(TASKS_INTERFACE, &[task, stack]);
    [
        manage(SET_REMOVE_CONTENT_MODE, DESTROY),
        manage(SET_DISPLAY_IME_POLICY, LOCAL),
        (tasks, MOVE_ROOT_TASK_TO_DISPLAY, shift),
    ]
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

    /// Gives `on_task` the task that has the keyboard. It runs with the
    /// Binder device locked, so it must not wait.
    pub fn front(&self, on_task: OnTask) {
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

    /// Makes `display`, shown on `screen`, for `task`, and gives its ID.
    pub fn open(&self, display: Display, screen: Arc<dyn Screen>, task: &Task) -> i64 {
        self.displays.add_for(display, screen, Some(task.id))
    }

    /// Display `id` is of `size` now.
    pub fn resize(&self, id: i64, size: (i32, i32)) {
        self.displays.resize(id, size);
    }

    /// Takes away display `id`, and ends the app on it.
    pub fn close(&self, id: i64) {
        self.displays.remove(id);
    }

    /// Android's own number for display `id`.
    fn number(&self, id: i64) -> Option<i32> {
        match self.displays.with_id(id) {
            Named::First => Some(FIRST_STACK),
            Named::Other(other) => other.number(),
            Named::Gone => None,
        }
    }

    /// Tells `on_use` whether display `id` has any task: one may show nothing,
    /// as while Android sleeps. It runs as what [`Apps::front`] is given does.
    pub fn is_used(&self, id: i64, on_use: OnUse) {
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

    /// Gives the keyboard to what is on display `id`.
    pub fn focus(&self, id: i64) {
        if let Some((composer, number)) = self.composer.upgrade().zip(self.number(id)) {
            composer.tell_tasks(FOCUS_TOP_TASK, call(TASKS_INTERFACE, &[number]));
        }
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
        let calls = settle(10, 20, 5, 8);
        let calls = calls.map(|(to, code, parcel)| {
            let data = parcel.into_data();
            let mut r = Reader::new(&data);
            let interface = r.interface_token().unwrap();
            (to, code, interface, r.i32().unwrap(), r.i32().unwrap())
        });
        let (window, tasks) = ("android.view.IWindowManager", TASKS_INTERFACE);
        assert_eq!(
            calls,
            [
                (10, 101, window.to_owned(), 5, 2),
                (10, 108, window.to_owned(), 5, 0),
                (20, 49, tasks.to_owned(), 8, 5),
            ]
        );
    }
}
