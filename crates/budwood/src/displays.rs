//! The displays Android has besides its first, for apps to be on alone.
//!
//! Android takes them for screens plugged into a phone. They come and go
//! while it runs ([`Displays::add`], [`Displays::remove`]) and change size
//! ([`Displays::resize`]). DisplayManager is told on its event connections,
//! as SurfaceFlinger tells it, and asks what there is now.
//!
//! Android gives each display that has something of its own a layer stack,
//! which numbers the display for its windows too. Until then the display is
//! to show a copy of the first; budwood shows nothing there.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use lx::binder::host::{HostService, Objects};
use lx::clock;

use crate::camera;
use crate::compositor::{DISPLAY_ID, Display, Token};
use crate::scene::Screen;
use crate::sensors::Sensors;
use crate::turn::Turn;
use crate::vsync::{Connection, plugged};

/// The first display's stack.
pub(crate) const FIRST_STACK: i32 = 0;

/// One of them.
#[derive(Debug)]
pub(crate) struct Other {
    pub(crate) id: i64,
    token: Arc<dyn HostService>,
    pub(crate) screen: Arc<dyn Screen>,
    /// What it is now, and the number of its mode: another size is another
    /// mode.
    now: Mutex<(Display, i32)>,
    /// The layers it shows, and how it is turned.
    shows: Mutex<Shows>,
    /// Android's own number for it, which its stack has: it has none while
    /// Android sleeps.
    number: Mutex<Option<i32>>,
    /// Whether it has not had a stack yet, and the task to move there then.
    new: Mutex<Option<Option<i32>>>,
}

/// What Android has a display show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Shows {
    /// Its layer stack, if it has one of its own.
    pub(crate) stack: Option<i32>,
    pub(crate) turn: Turn,
}

/// A display with a stack of its own, as those told of windows know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Placed {
    pub(crate) stack: i32,
    /// Its size, as it is upright.
    pub(crate) size: (i32, i32),
    pub(crate) turn: Turn,
}

/// Which display a call or a transaction means.
#[derive(Debug, Clone)]
pub(crate) enum Named {
    First,
    Other(Arc<Other>),
    /// One that is no more, or never was.
    Gone,
}

/// Which displays there are.
#[derive(Debug)]
pub struct Displays {
    /// The first one's token.
    first: Arc<dyn HostService>,
    others: Mutex<Vec<Arc<Other>>>,
    /// Held from a change until those who watch were told of it. Another could
    /// be told of first otherwise, and an ID that is free again may be taken:
    /// Android would think that the new display went.
    changes: Mutex<()>,
    /// Those to tell when one comes, goes or changes.
    watchers: Mutex<Vec<Weak<Connection>>>,
    /// The ID of the one the user looks at, and the sensors of a phone that is
    /// held as that one is turned.
    front: AtomicI64,
    sensors: OnceLock<Arc<Sensors>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Default for Displays {
    fn default() -> Self {
        Self {
            first: Arc::new(Token),
            others: Mutex::default(),
            changes: Mutex::default(),
            watchers: Mutex::default(),
            front: AtomicI64::new(DISPLAY_ID),
            sensors: OnceLock::new(),
        }
    }
}

impl Other {
    /// What it is, and its mode's number.
    pub(crate) fn now(&self) -> (Display, i32) {
        *lock(&self.now)
    }

    pub(crate) fn token(&self) -> &Arc<dyn HostService> {
        &self.token
    }

    /// Has it show what `change` makes of what it shows.
    pub(crate) fn have(&self, change: impl FnOnce(&mut Shows)) {
        let mut shows = lock(&self.shows);
        change(&mut shows);
        if shows.stack.is_some() {
            *lock(&self.number) = shows.stack;
        }
    }

    /// Android's own number for it, once it is known.
    pub(crate) fn number(&self) -> Option<i32> {
        *lock(&self.number)
    }

    /// Its stack once it has one, and the task to move there if there is one.
    /// They are given once.
    pub(crate) fn take_new(&self) -> Option<(i32, Option<i32>)> {
        let stack = self.placed()?.stack;
        lock(&self.new).take().map(|task| (stack, task))
    }

    /// Where its layers are, if it has any of its own.
    pub(crate) fn placed(&self) -> Option<Placed> {
        let shows = *lock(&self.shows);
        let (display, _) = self.now();
        shows.stack.map(|stack| Placed {
            stack,
            size: (display.width, display.height),
            turn: shows.turn,
        })
    }
}

impl Displays {
    /// Adds `display`, shown on `screen`, and gives its ID: the lowest that is
    /// free.
    pub fn add(&self, display: Display, screen: Arc<dyn Screen>) -> i64 {
        self.add_for(display, screen, None)
    }

    /// Adds `display` as [`Displays::add`] does, for `task` to be moved to.
    pub(crate) fn add_for(
        &self,
        display: Display,
        screen: Arc<dyn Screen>,
        task: Option<i32>,
    ) -> i64 {
        let _in_order = lock(&self.changes);
        let id = {
            let mut others = lock(&self.others);
            let is_free = |id: &i64| others.iter().all(|other| other.id != *id);
            let id = (DISPLAY_ID + 1..).find(is_free).expect("few displays");
            others.push(Arc::new(Other {
                id,
                token: Arc::new(Token),
                screen,
                now: Mutex::new((display, 1)),
                shows: Mutex::default(),
                number: Mutex::default(),
                new: Mutex::new(Some(task)),
            }));
            id
        };
        self.tell(id, true);
        id
    }

    /// Takes away the display with `id`. Android moves what is on it.
    pub fn remove(&self, id: i64) {
        let _in_order = lock(&self.changes);
        lock(&self.others).retain(|other| other.id != id);
        self.tell(id, false);
    }

    /// Makes the display with `id` be `width` by `height` pixels.
    pub fn resize(&self, id: i64, (width, height): (i32, i32)) {
        let _in_order = lock(&self.changes);
        let Named::Other(other) = self.with_id(id) else {
            return;
        };
        {
            let (display, mode) = &mut *lock(&other.now);
            if (display.width, display.height) == (width, height) {
                return;
            }
            (display.width, display.height) = (width, height);
            *mode = mode.checked_add(1).unwrap_or(1);
        }
        // As if it were plugged in again: Android looks at it anew.
        self.tell(id, true);
    }

    /// Has `sensors` tell how the one the user looks at is turned.
    pub(crate) fn move_with(&self, sensors: Arc<Sensors>) {
        let _ = self.sensors.set(sensors);
    }

    /// The user looks at the display with `id`, if there is one.
    pub(crate) fn look_at(&self, id: i64) {
        if !matches!(self.with_id(id), Named::Gone) {
            self.front.store(id, Ordering::Relaxed);
        }
    }

    /// How the one the user looks at is turned, where the first is by `first`.
    pub(crate) fn turned(&self, first: Turn) -> Turn {
        match self.with_id(self.front.load(Ordering::Relaxed)) {
            Named::Other(other) => lock(&other.shows).turn,
            Named::First | Named::Gone => first,
        }
    }

    /// Holds the phone as the one the user looks at is turned, where the first
    /// is by `first`.
    pub(crate) fn hold(&self, first: Turn) {
        let turn = self.turned(first);
        camera::hold(turn);
        if let Some(sensors) = self.sensors.get() {
            sensors.hold(turn);
        }
    }

    /// Those there are now.
    pub(crate) fn others(&self) -> Vec<Arc<Other>> {
        lock(&self.others).clone()
    }

    /// The first display's token.
    pub(crate) fn first(&self) -> &Arc<dyn HostService> {
        &self.first
    }

    /// The display with `id`.
    pub(crate) fn with_id(&self, id: i64) -> Named {
        if id == DISPLAY_ID {
            return Named::First;
        }
        let others = lock(&self.others);
        let other = others.iter().find(|other| other.id == id);
        other.map_or(Named::Gone, |other| Named::Other(Arc::clone(other)))
    }

    /// The display whose token is at `at` in a parcel. None there means the
    /// first.
    pub(crate) fn at(&self, objects: &Objects, at: usize) -> Named {
        let Some(token) = objects.service(at) else {
            return Named::First;
        };
        if Arc::ptr_eq(token, &self.first) {
            return Named::First;
        }
        let others = lock(&self.others);
        let other = others.iter().find(|other| Arc::ptr_eq(&other.token, token));
        other.map_or(Named::Gone, |other| Named::Other(Arc::clone(other)))
    }

    /// Has `connection` told when a display comes, goes or changes.
    pub(crate) fn watch(&self, connection: &Arc<Connection>) {
        let mut watchers = lock(&self.watchers);
        watchers.retain(|watcher| watcher.strong_count() > 0);
        watchers.push(Arc::downgrade(connection));
    }

    fn tell(&self, id: i64, on: bool) {
        let event = plugged(id, on, clock::now(clock::CLOCK_MONOTONIC));
        let watchers = lock(&self.watchers).clone();
        for watcher in watchers.iter().filter_map(Weak::upgrade) {
            watcher.tell(&event);
        }
    }
}

#[cfg(test)]
mod tests {
    use lx::fs::{Description, SocketType, Ucred, UnixSocket};

    use super::*;
    use crate::compositor::HEADLESS;
    use crate::scene::Frame;

    #[derive(Debug)]
    struct Nothing;
    impl Screen for Nothing {
        fn show(&self, _: Frame, _: (usize, usize), _: Turn) {}
        fn when_turned(&self, _: Box<dyn Fn(Turn) + Send + Sync>) {}
        fn light(&self, _: bool) {}
        fn hertz(&self) -> u16 {
            60
        }
    }

    /// Who is told, and what it reads: which display, and whether it is there.
    fn watch(displays: &Displays) -> (Arc<Connection>, impl Fn() -> Vec<(i64, bool)>) {
        let creds = Ucred {
            pid: 1,
            uid: 1000,
            gid: 1000,
        };
        let (receive, send) = UnixSocket::pair(SocketType::SeqPacket, creds);
        let connection = Arc::new(Connection::default());
        connection.tell_on(Arc::new(Description::socket(send, 0)));
        displays.watch(&connection);
        let receive = Description::socket(receive, 0);
        let read = move || {
            let mut told = Vec::new();
            let mut event = [0; 256];
            while let Ok(len) = receive.read(&mut event) {
                assert_eq!(len, 224, "as long as any event");
                assert_eq!(event[..4], *b"gulp", "a word, lowest byte first");
                let id = i64::from_le_bytes(*event[8..].first_chunk().unwrap());
                told.push((id, event[24] == 1));
            }
            told
        };
        (connection, read)
    }

    fn ids(displays: &Displays) -> Vec<i64> {
        displays.others().iter().map(|other| other.id).collect()
    }

    #[test]
    fn displays_come_and_go() {
        let displays = Displays::default();
        let (connection, told) = watch(&displays);
        let add = || displays.add(HEADLESS, Arc::new(Nothing));
        assert_eq!((add(), add(), add()), (2, 3, 4));
        assert_eq!(told(), [(2, true), (3, true), (4, true)]);
        displays.remove(3);
        assert_eq!((ids(&displays), told()), (vec![2, 4], vec![(3, false)]));
        // Its ID is free again.
        assert_eq!((add(), ids(&displays)), (3, vec![2, 4, 3]));
        assert_eq!(told(), [(3, true)]);
        // Who went is forgotten.
        drop(connection);
        let (_other, _) = watch(&displays);
        assert_eq!(lock(&displays.watchers).len(), 1);
    }

    #[test]
    fn another_size_is_another_mode() {
        let displays = Displays::default();
        let id = displays.add(HEADLESS, Arc::new(Nothing));
        let (_connection, told) = watch(&displays);
        let now = || {
            let (display, mode) = displays.others()[0].now();
            (display.width, display.height, mode)
        };
        assert_eq!(now(), (1080, 2400, 1));
        displays.resize(id, (1080, 2400));
        assert_eq!((now(), told()), ((1080, 2400, 1), vec![]), "as it was");
        displays.resize(id, (1080, 600));
        displays.resize(id, (800, 600));
        assert_eq!(now(), (800, 600, 3));
        assert_eq!(told(), [(id, true), (id, true)]);
        displays.resize(9, (1, 1));
        assert_eq!(told(), [], "there is none");
    }

    #[test]
    fn android_is_told_of_changes_in_their_order() {
        let displays = Displays::default();
        let (_connection, told) = watch(&displays);
        let mut there = std::collections::HashSet::new();
        for _ in 0..200 {
            std::thread::scope(|scope| {
                for size in 1..=4 {
                    let displays = &displays;
                    scope.spawn(move || {
                        let id = displays.add(HEADLESS, Arc::new(Nothing));
                        displays.resize(id, (size, size));
                        displays.remove(id);
                    });
                }
            });
            // One that stays has an ID that others had.
            let stays = displays.add(HEADLESS, Arc::new(Nothing));
            for (id, on) in told() {
                if on {
                    there.insert(id);
                } else {
                    assert!(there.remove(&id), "{id} went twice");
                }
            }
            assert_eq!(there.iter().collect::<Vec<_>>(), [&stays]);
            displays.remove(stays);
        }
    }

    #[test]
    fn a_display_is_found_by_its_id_and_its_token() {
        let displays = Displays::default();
        let id = displays.add(HEADLESS, Arc::new(Nothing));
        let other = Arc::clone(&displays.others()[0]);
        let mut objects = Objects::default();
        objects.services.push((4, Arc::clone(displays.first())));
        objects.services.push((40, Arc::clone(other.token())));
        let name = |named: Named| match named {
            Named::First => 1,
            Named::Other(other) => other.id,
            Named::Gone => 0,
        };
        let at = |at| name(displays.at(&objects, at));
        assert_eq!((at(4), at(40), at(80)), (1, id, 1));
        let with = |id| name(displays.with_id(id));
        assert_eq!((with(1), with(id), with(7)), (1, id, 0));
        displays.remove(id);
        let at = |at| name(displays.at(&objects, at));
        assert_eq!((at(4), at(40), name(displays.with_id(id))), (1, 0, 0));
    }

    #[test]
    fn a_display_has_a_place_once_it_has_a_stack() {
        let displays = Displays::default();
        displays.add_for(HEADLESS, Arc::new(Nothing), Some(9));
        let other = &displays.others()[0];
        assert_eq!((other.placed(), other.take_new()), (None, None));
        let turn = Turn::from_rotation(1).unwrap();
        other.have(|shows| shows.turn = turn);
        // The phone is held as the one that is looked at.
        let first = Turn::from_rotation(3).unwrap();
        assert_eq!(displays.turned(first), first);
        displays.look_at(other.id);
        assert_eq!(displays.turned(first), turn);
        displays.look_at(99);
        assert_eq!(displays.turned(first), turn, "there is no such");
        assert_eq!(other.placed(), None);
        other.have(|shows| shows.stack = Some(5));
        let size = (1080, 2400);
        let stack = 5;
        assert_eq!(other.placed(), Some(Placed { stack, size, turn }));
        assert_eq!(other.take_new(), Some((5, Some(9))));
        assert_eq!(other.take_new(), None, "once");
        // While Android sleeps.
        other.have(|shows| shows.stack = None);
        assert_eq!((other.placed(), other.number()), (None, Some(5)));
        other.have(|shows| shows.stack = Some(5));
    }
}
