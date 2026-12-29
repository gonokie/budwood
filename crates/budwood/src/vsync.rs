//! The display's refreshes, as the compositor tells programs of them.
//!
//! Android draws in step with the display: a program asks for the next
//! refresh, is told of it on a socket (a [`Connection`]'s), and draws a
//! frame for a later one. budwood's display refreshes at every whole
//! multiple of its period on `CLOCK_MONOTONIC`, so nothing has to be
//! counted, and when nobody asks nothing runs: one thread sleeps until
//! somebody does.
//!
//! The layouts are those of the image's `libgui.so`: `DisplayEventReceiver`'s
//! `Event`, and `VsyncEventData`.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use lx::binder::parcel::Parcel;
use lx::clock;
use lx::fs::Description;

use crate::priority;

/// `DISPLAY_EVENT_VSYNC`: `'vsyn'`.
const VSYNC: u32 = u32::from_be_bytes(*b"vsyn");
/// `DISPLAY_EVENT_HOTPLUG`.
const HOTPLUG: u32 = u32::from_be_bytes(*b"plug");
/// How many frames' timelines an event has: the most it may.
const TIMELINES: u64 = 7;
/// The size of an `Event`.
const EVENT_SIZE: usize = 224;

/// A refresh, by its number: how many periods the clock had counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Refresh(u64);

/// One frame's timeline: its number, when the program must be done with it,
/// and when it is to be shown.
fn timeline(refresh: Refresh, period: u64, i: u64) -> [u64; 3] {
    // A program has a period to draw, and so has the compositor after it.
    let due = refresh.0 + 1 + i;
    [due, due * period, (due + 1) * period]
}

/// The `Event` that tells of `refresh` of display `display`.
fn event(display: i64, refresh: Refresh, period: u64) -> Vec<u8> {
    let mut event = Vec::new();
    let mut long = |value: u64| event.extend(value.to_le_bytes());
    long(VSYNC.into());
    long(display.cast_unsigned());
    long(refresh.0 * period);
    // The refresh's number, which may wrap, and padding.
    long(refresh.0 & 0xffff_ffff);
    long(period);
    // The first timeline is the one to use; how many there are.
    long(TIMELINES << 32);
    // No buffers wait to be shown.
    long(0);
    for i in 0..TIMELINES {
        timeline(refresh, period, i).into_iter().for_each(&mut long);
    }
    event
}

/// The `Event` that says at `time` that display `display` is there, or no
/// longer. One that was there already has changed.
pub(crate) fn plugged(display: i64, on: bool, time: Duration) -> Vec<u8> {
    let mut event = Vec::new();
    let mut long = |value: u64| event.extend(value.to_le_bytes());
    long(HOTPLUG.into());
    long(display.cast_unsigned());
    long(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX));
    // And no error.
    long(on.into());
    event.resize(EVENT_SIZE, 0);
    event
}

/// How often a program wants to be told.
#[derive(Debug, Default)]
struct Wish {
    /// The one refresh it asked for.
    next: bool,
    /// Every so many refreshes, or 0 for none.
    every: u32,
}

/// A program's connection: its wishes, and the end of the socket it is told
/// on.
#[derive(Debug, Default)]
pub struct Connection {
    wish: Mutex<Wish>,
    channel: Mutex<Option<Arc<Description>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves the state consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Connection {
    /// Has the program told on `channel` from now on.
    pub fn tell_on(&self, channel: Arc<Description>) {
        *lock(&self.channel) = Some(channel);
    }

    /// Whether the program wants to be told of `refresh`, or, if there is
    /// none yet, of any. Its one-time wish is then met.
    fn wants(&self, refresh: Option<Refresh>) -> bool {
        let mut wish = lock(&self.wish);
        match refresh {
            None => wish.next || wish.every > 0,
            Some(refresh) => {
                let regular = wish.every > 0 && refresh.0.is_multiple_of(wish.every.into());
                std::mem::take(&mut wish.next) || regular
            }
        }
    }

    /// Tells the program. One that does not read what it is told misses
    /// refreshes, as a slow one does on a device.
    pub(crate) fn tell(&self, event: &[u8]) {
        let channel = lock(&self.channel).clone();
        if let Some(channel) = channel {
            let _ = channel.write(event, false);
        }
    }
}

/// What is to be done at a refresh, given its time.
type Act = Box<dyn FnOnce(u64) + Send>;

/// Who waits for refreshes.
#[derive(Default)]
struct Waiting {
    /// Those that want to be told, while they live.
    told: Vec<Weak<Connection>>,
    /// What is to be done at the next.
    acts: Vec<Act>,
}

impl std::fmt::Debug for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waiting")
            .field("told", &self.told)
            .field("acts", &self.acts.len())
            .finish()
    }
}

impl Waiting {
    fn is_empty(&self) -> bool {
        self.told.is_empty() && self.acts.is_empty()
    }
}

/// Tells connections of a display's refreshes.
#[derive(Debug)]
pub struct Vsync {
    display: i64,
    /// Nanoseconds between refreshes.
    period: u64,
    /// Who waits; `None` before the thread runs.
    waiting: Mutex<Option<Waiting>>,
    more: Condvar,
}

impl Vsync {
    /// The refreshes of the display with ID `display`, `period` nanoseconds
    /// apart.
    pub fn new(display: i64, period: u64) -> Arc<Self> {
        Arc::new(Self {
            display,
            period,
            waiting: Mutex::new(None),
            more: Condvar::new(),
        })
    }

    /// Nanoseconds between refreshes.
    pub fn period(&self) -> u64 {
        self.period
    }

    fn now(&self) -> Duration {
        clock::now(clock::CLOCK_MONOTONIC)
    }

    /// The last refresh by `time`.
    fn last(&self, time: Duration) -> Refresh {
        let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        Refresh(nanos / self.period)
    }

    /// When the last refresh was, in nanoseconds.
    pub fn last_time(&self) -> u64 {
        self.last(self.now()).0 * self.period
    }

    /// Tells `connection` of the next refresh.
    pub fn next(self: &Arc<Self>, connection: &Arc<Connection>) {
        lock(&connection.wish).next = true;
        self.add(connection);
    }

    /// Tells `connection` of every `every`th refresh, or if that is 0 only
    /// of those it asks for.
    pub fn every(self: &Arc<Self>, connection: &Arc<Connection>, every: u32) {
        lock(&connection.wish).every = every;
        if every > 0 {
            self.add(connection);
        }
    }

    /// Does `act` at the next refresh, given its time in nanoseconds, before
    /// anybody is told of it. The display waits for it to be done.
    pub fn then(self: &Arc<Self>, act: impl FnOnce(u64) + Send + 'static) {
        self.wait(|waiting| waiting.acts.push(Box::new(act)));
    }

    fn add(self: &Arc<Self>, connection: &Arc<Connection>) {
        let connection = Arc::downgrade(connection);
        self.wait(|waiting| {
            if !waiting.told.iter().any(|other| other.ptr_eq(&connection)) {
                waiting.told.push(connection);
            }
        });
    }

    /// Has `add` add to who waits, and the thread see it.
    fn wait(self: &Arc<Self>, add: impl FnOnce(&mut Waiting)) {
        let mut waiting = lock(&self.waiting);
        let list = waiting.get_or_insert_with(|| {
            let this = Arc::clone(self);
            std::thread::Builder::new()
                .name("budwood-vsync".into())
                .spawn(priority::kept(move || this.run()))
                .expect("a thread for the display");
            Waiting::default()
        });
        add(list);
        self.more.notify_one();
    }

    fn run(&self) {
        loop {
            let waiting = lock(&self.waiting);
            let waiting = self
                .more
                .wait_while(waiting, |w| w.as_ref().is_none_or(Waiting::is_empty))
                .unwrap_or_else(PoisonError::into_inner);
            drop(waiting);
            // Whoever asks before the refresh is told of it too.
            let now = self.now();
            let next = Refresh(self.last(now).0 + 1);
            let at = Duration::from_nanos(next.0 * self.period);
            std::thread::sleep(at.saturating_sub(now));
            // It may have slept past more than one.
            let refresh = self.last(self.now()).max(next);
            let acts = lock(&self.waiting)
                .as_mut()
                .map(|waiting| std::mem::take(&mut waiting.acts));
            for act in acts.into_iter().flatten() {
                act(refresh.0 * self.period);
            }
            self.tell(refresh);
        }
    }

    /// Tells those that want it of `refresh`, and forgets those that want no
    /// more.
    fn tell(&self, refresh: Refresh) {
        let mut told = Vec::new();
        if let Some(waiting) = lock(&self.waiting).as_mut() {
            waiting.told.retain(|connection| {
                let Some(connection) = connection.upgrade() else {
                    return false;
                };
                if connection.wants(Some(refresh)) {
                    told.push(Arc::clone(&connection));
                }
                connection.wants(None)
            });
        }
        if told.is_empty() {
            return;
        }
        let event = event(self.display, refresh, self.period);
        for connection in told {
            connection.tell(&event);
        }
    }

    /// Writes the `VsyncEventData` of the last refresh.
    pub fn write_latest(&self, p: &mut Parcel) {
        let refresh = self.last(self.now());
        let long = |p: &mut Parcel, value: u64| {
            p.i64(value.cast_signed());
        };
        long(p, self.period);
        p.i32(0).i32(TIMELINES.try_into().expect("few"));
        for i in 0..TIMELINES {
            for value in timeline(refresh, self.period, i) {
                long(p, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use lx::fs::{SocketType, Ucred, UnixSocket};

    use super::*;

    const PERIOD: u64 = 5_000_000;

    /// A connection, and the program's end of its socket.
    fn connect() -> (Arc<Connection>, Arc<Description>) {
        let creds = Ucred {
            pid: 1,
            uid: 1000,
            gid: 1000,
        };
        let (receive, send) = UnixSocket::pair(SocketType::SeqPacket, creds);
        let connection = Arc::new(Connection::default());
        connection.tell_on(Arc::new(Description::socket(send, 0)));
        (connection, Arc::new(Description::socket(receive, 0)))
    }

    /// The next event, in 64-bit words, if one comes in a second.
    fn read(from: &Description) -> Option<Vec<u64>> {
        let mut event = [0; EVENT_SIZE + 1];
        for _ in 0..1000 {
            match from.read(&mut event) {
                Ok(len) => {
                    assert_eq!(len, EVENT_SIZE);
                    let words = event[..len].as_chunks::<8>().0;
                    return Some(words.iter().map(|w| u64::from_le_bytes(*w)).collect());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        None
    }

    /// Waits until nobody wants to be told, for up to a second.
    fn nobody(vsync: &Vsync) -> bool {
        (0..1000).any(|_| {
            std::thread::sleep(Duration::from_millis(1));
            lock(&vsync.waiting).as_ref().is_none_or(Waiting::is_empty)
        })
    }

    fn quiet(from: &Description) -> bool {
        std::thread::sleep(Duration::from_nanos(4 * PERIOD));
        from.read(&mut [0; EVENT_SIZE]).is_err()
    }

    #[test]
    fn events_are_laid_out_as_libguis() {
        let event = event(-2, Refresh(1 << 32 | 9), 10);
        assert_eq!(event.len(), EVENT_SIZE);
        let at = |i: usize| u64::from_le_bytes(event[i..i + 8].try_into().unwrap());
        let first = 1u64 << 32 | 10;
        // Its type, display and time.
        assert_eq!(event[..4], *b"nysv");
        assert_eq!([at(8), at(16)], [(-2i64).cast_unsigned(), (first - 1) * 10]);
        // Its count, the period; the first of seven timelines; no buffers.
        assert_eq!([at(24), at(32), at(40), at(48)], [9, 10, 7 << 32, 0]);
        assert_eq!(
            [at(56), at(64), at(72)],
            [first, first * 10, first * 10 + 10]
        );
        let last = first + 6;
        assert_eq!(
            [at(200), at(208), at(216)],
            [last, last * 10, last * 10 + 10]
        );
    }

    #[test]
    fn who_asks_is_told_once_of_the_next_refresh() {
        let vsync = Vsync::new(1, PERIOD);
        let (asks, on) = connect();
        let (silent, other) = connect();
        for _ in 0..2 {
            let before = vsync.last_time();
            // Asking twice is asking once.
            vsync.next(&asks);
            vsync.next(&asks);
            let event = read(&on).expect("told");
            assert!(event[2] > before && event[2].is_multiple_of(PERIOD));
            assert!(event[2] <= u64::try_from(vsync.now().as_nanos()).unwrap());
            assert!(quiet(&on), "only once");
        }
        assert!(nobody(&vsync));
        assert!(quiet(&other));
        drop(silent);
    }

    #[test]
    fn acts_are_done_once_at_the_next_refresh() {
        let vsync = Vsync::new(1, PERIOD);
        assert_eq!(vsync.period(), PERIOD);
        let (done, told) = std::sync::mpsc::channel();
        let before = vsync.last_time();
        let again = Arc::clone(&vsync);
        vsync.then(move |first| {
            let next = done.clone();
            // One asked for at a refresh is done at the one after.
            again.then(move |second| next.send((first, second)).unwrap());
        });
        // Its thread may have it locked: then the whole says only that.
        assert!(format!("{:?}", lock(&vsync.waiting)).contains("acts: "));
        let (first, second) = told.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(before < first && first < second);
        assert!(first.is_multiple_of(PERIOD) && second.is_multiple_of(PERIOD));
        assert!(told.recv().is_err(), "each once");
        assert!(nobody(&vsync));
    }

    #[test]
    fn a_rate_is_kept_until_it_is_changed() {
        let vsync = Vsync::new(1, PERIOD);
        let (connection, on) = connect();
        vsync.every(&connection, 2);
        let times: Vec<u64> = (0..3).map(|_| read(&on).unwrap()[2] / PERIOD).collect();
        assert!(times.iter().all(|time| time.is_multiple_of(2)));
        assert!(times.is_sorted_by(|a, b| a < b), "{times:?}");
        vsync.every(&connection, 0);
        assert!(nobody(&vsync));
        // What was on its way.
        std::thread::sleep(Duration::from_nanos(2 * PERIOD));
        while on.read(&mut [0; EVENT_SIZE]).is_ok() {}
        assert!(quiet(&on));
        // A rate of none asks for nothing.
        let vsync = Vsync::new(1, PERIOD);
        vsync.every(&connection, 0);
        assert!(lock(&vsync.waiting).is_none());
    }

    #[test]
    fn wishes_are_met_when_due() {
        let connection = Connection::default();
        assert!(!connection.wants(None) && !connection.wants(Some(Refresh(4))));
        connection.wish.lock().unwrap().every = 3;
        let due: Vec<u64> = (1..10)
            .filter(|&i| connection.wants(Some(Refresh(i))))
            .collect();
        assert_eq!(due, [3, 6, 9]);
        connection.wish.lock().unwrap().next = true;
        assert!(connection.wants(None));
        assert!(connection.wants(Some(Refresh(10))) && !connection.wants(Some(Refresh(11))));
    }

    #[test]
    fn programs_that_went_are_forgotten() {
        let vsync = Vsync::new(1, PERIOD);
        let (gone, _on) = connect();
        vsync.every(&gone, 1);
        drop(gone);
        assert!(nobody(&vsync));
        // One whose socket is closed is told nothing, and harms nothing.
        let (deaf, on) = connect();
        drop(on);
        vsync.next(&deaf);
        let (asks, on) = connect();
        vsync.next(&asks);
        assert!(read(&on).is_some());
    }
}
