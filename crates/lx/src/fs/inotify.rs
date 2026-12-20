//! `inotify` instances: watches on files and directories, and the events
//! they see, as `inotify(7)` describes.
//!
//! The runtime makes every change guests make to their files, so it
//! raises the events itself (see `Kernel::notify`); it does not watch the
//! host, so changes made outside the guests go unseen. A watch is on a
//! host file, by its device and inode, as Linux's are on an inode.
//!
//! Like pipes, reads report `EAGAIN` instead of blocking; the system call
//! layer decides whether to wait.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::FileId;
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// Metadata changed (`IN_ATTRIB`).
pub(crate) const IN_ATTRIB: u32 = 0x0000_0004;
/// A name left a watched directory (`IN_MOVED_FROM`).
pub(crate) const IN_MOVED_FROM: u32 = 0x0000_0040;
/// A name came to a watched directory (`IN_MOVED_TO`).
pub(crate) const IN_MOVED_TO: u32 = 0x0000_0080;
/// A name was made in a watched directory (`IN_CREATE`).
pub(crate) const IN_CREATE: u32 = 0x0000_0100;
/// A name was removed from a watched directory (`IN_DELETE`).
pub(crate) const IN_DELETE: u32 = 0x0000_0200;
/// The watched file itself was deleted (`IN_DELETE_SELF`).
pub(crate) const IN_DELETE_SELF: u32 = 0x0000_0400;
/// The watched file itself was moved (`IN_MOVE_SELF`).
pub(crate) const IN_MOVE_SELF: u32 = 0x0000_0800;
/// Events were lost: the queue was full (`IN_Q_OVERFLOW`).
pub(crate) const IN_Q_OVERFLOW: u32 = 0x0000_4000;
/// The watch was removed (`IN_IGNORED`).
pub(crate) const IN_IGNORED: u32 = 0x0000_8000;
/// Watch only a directory (`IN_ONLYDIR`).
pub(crate) const IN_ONLYDIR: u32 = 0x0100_0000;
/// Do not follow a final link (`IN_DONT_FOLLOW`).
pub(crate) const IN_DONT_FOLLOW: u32 = 0x0200_0000;
/// Not for names already unlinked (`IN_EXCL_UNLINK`), which no event here
/// is for.
pub(crate) const IN_EXCL_UNLINK: u32 = 0x0400_0000;
/// Fail if the file is watched already (`IN_MASK_CREATE`).
pub(crate) const IN_MASK_CREATE: u32 = 0x1000_0000;
/// Add to the watch's events instead of replacing them (`IN_MASK_ADD`).
pub(crate) const IN_MASK_ADD: u32 = 0x2000_0000;
/// The event is about a directory (`IN_ISDIR`).
pub(crate) const IN_ISDIR: u32 = 0x4000_0000;
/// Watch for one event only (`IN_ONESHOT`).
pub(crate) const IN_ONESHOT: u32 = 0x8000_0000;

/// Every event a watch can ask for. Of the events about what is done to
/// a file's contents (access, modify, open, close), none is raised yet.
pub(crate) const IN_ALL_EVENTS: u32 = 0x0000_0fff;
/// What `inotify_add_watch` takes.
const ACCEPTED: u32 = IN_ALL_EVENTS
    | IN_ONLYDIR
    | IN_DONT_FOLLOW
    | IN_EXCL_UNLINK
    | IN_MASK_CREATE
    | IN_MASK_ADD
    | IN_ONESHOT;
/// What a watch keeps of it.
const KEPT: u32 = IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT;
/// The readiness of an instance with events.
const READABLE: u32 = events::IN | events::RDNORM;

/// How many events a queue holds: `max_queued_events`' default.
const MAX_QUEUED: usize = 16_384;
/// The size of `struct inotify_event` before its name, which is padded to
/// a multiple of it.
const EVENT_SIZE: usize = 16;

/// An event waiting to be read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Vec<u8>,
}

impl Event {
    /// The length of the name as read: with a NUL, padded to whole events.
    fn name_len(&self) -> usize {
        if self.name.is_empty() {
            0
        } else {
            (self.name.len() + 1).next_multiple_of(EVENT_SIZE)
        }
    }

    fn size(&self) -> usize {
        EVENT_SIZE + self.name_len()
    }

    fn write(&self, out: &mut [u8]) {
        let len = u32::try_from(self.name_len()).expect("a short name");
        out[0..4].copy_from_slice(&self.wd.to_le_bytes());
        out[4..8].copy_from_slice(&self.mask.to_le_bytes());
        out[8..12].copy_from_slice(&self.cookie.to_le_bytes());
        out[12..16].copy_from_slice(&len.to_le_bytes());
        let name = &mut out[EVENT_SIZE..self.size()];
        name.fill(0);
        name[..self.name.len()].copy_from_slice(&self.name);
    }
}

/// A watch: what it is on, and what it hears.
#[derive(Debug, Clone, Copy)]
struct Watch {
    file: FileId,
    mask: u32,
}

#[derive(Debug, Default)]
struct State {
    watches: BTreeMap<i32, Watch>,
    last_wd: i32,
    events: VecDeque<Event>,
    queue: WaitQueue,
}

impl State {
    /// Queues `event`, unless it repeats the last unread one, or the queue
    /// is full: then one overflow says events were lost.
    fn push(&mut self, event: Event) {
        if self.events.back() == Some(&event) {
            return;
        }
        if self.events.len() >= MAX_QUEUED {
            let overflow = Event {
                wd: -1,
                mask: IN_Q_OVERFLOW,
                cookie: 0,
                name: Vec::new(),
            };
            if self.events.back() != Some(&overflow) {
                self.events.push_back(overflow);
            }
        } else {
            self.events.push_back(event);
        }
        self.queue.notify(events::IN);
    }

    /// Ends watch `wd`, which hears that it did.
    fn ignore(&mut self, wd: i32) {
        self.watches.remove(&wd);
        self.push(Event {
            wd,
            mask: IN_IGNORED,
            cookie: 0,
            name: Vec::new(),
        });
    }
}

/// An inotify instance.
#[derive(Debug, Default)]
pub struct Inotify {
    state: Mutex<State>,
}

impl Inotify {
    /// An instance with no watches.
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Watches `file` for the events in `mask`, with its flags
    /// (`IN_MASK_ADD`, `IN_MASK_CREATE`, `IN_ONESHOT`): the watch's
    /// descriptor, the same for a file watched already.
    pub fn add_watch(&self, file: FileId, mask: u32) -> Result<i32, Errno> {
        if mask & !ACCEPTED != 0
            || mask & IN_ALL_EVENTS == 0
            || mask & IN_MASK_ADD != 0 && mask & IN_MASK_CREATE != 0
        {
            return Err(Errno::EINVAL);
        }
        let kept = mask & KEPT;
        let mut state = self.lock();
        if let Some((&wd, watch)) = state.watches.iter_mut().find(|(_, w)| w.file == file) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(Errno::EEXIST);
            }
            watch.mask = if mask & IN_MASK_ADD != 0 {
                watch.mask | kept
            } else {
                kept
            };
            return Ok(wd);
        }
        let wd = state.last_wd.checked_add(1).ok_or(Errno::ENOSPC)?;
        state.last_wd = wd;
        state.watches.insert(wd, Watch { file, mask: kept });
        Ok(wd)
    }

    /// Removes watch `wd`, which hears `IN_IGNORED`.
    pub fn rm_watch(&self, wd: i32) -> Result<(), Errno> {
        let mut state = self.lock();
        if !state.watches.contains_key(&wd) {
            return Err(Errno::EINVAL);
        }
        state.ignore(wd);
        Ok(())
    }

    /// Hears `mask` (with `IN_ISDIR` if about a directory) happen to
    /// `name` in directory `dir`, or to `dir` itself if `name` is empty,
    /// with `cookie` joining the two halves of a move. A watch on a file
    /// deleted or moved itself is told so; a deleted file's is then
    /// removed.
    pub fn notify(&self, dir: FileId, mask: u32, cookie: u32, name: &[u8]) {
        let mut state = self.lock();
        let watching: Vec<(i32, Watch)> = state
            .watches
            .iter()
            .filter(|(_, w)| w.file == dir && w.mask & mask & IN_ALL_EVENTS != 0)
            .map(|(&wd, &w)| (wd, w))
            .collect();
        for (wd, watch) in watching {
            state.push(Event {
                wd,
                mask,
                cookie,
                name: name.to_vec(),
            });
            if watch.mask & IN_ONESHOT != 0 {
                state.ignore(wd);
            }
        }
        if mask & IN_DELETE_SELF != 0 {
            let gone: Vec<i32> = state
                .watches
                .iter()
                .filter(|(_, w)| w.file == dir)
                .map(|(&wd, _)| wd)
                .collect();
            for wd in gone {
                state.ignore(wd);
            }
        }
    }

    /// Whether it watches anything.
    pub fn watching(&self) -> bool {
        !self.lock().watches.is_empty()
    }

    /// Whether it watches `file`.
    pub fn watches(&self, file: FileId) -> bool {
        self.lock().watches.values().any(|w| w.file == file)
    }

    /// Reads whole events into `buf`: `EAGAIN` if there are none, `EINVAL`
    /// if the first does not fit.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut state = self.lock();
        let first = state.events.front().ok_or(Errno::EAGAIN)?;
        if first.size() > buf.len() {
            return Err(Errno::EINVAL);
        }
        let mut done = 0;
        while let Some(event) = state.events.front() {
            let size = event.size();
            if done + size > buf.len() {
                break;
            }
            event.write(&mut buf[done..done + size]);
            done += size;
            state.events.pop_front();
        }
        Ok(done)
    }

    /// How many bytes a read would take now (`FIONREAD`).
    pub fn available(&self) -> usize {
        self.lock().events.iter().map(Event::size).sum()
    }

    /// Its readiness, as `poll` reports it.
    pub fn poll(&self) -> u32 {
        readiness(&self.lock())
    }

    /// Wakes `waiter` when any of `wanted` may have happened, at once if
    /// one already has.
    pub fn wait(&self, waiter: &Arc<Waiter>, wanted: u32) {
        let mut state = self.lock();
        state.queue.add(waiter, wanted);
        if readiness(&state) & wanted != 0 {
            waiter.wake();
        }
    }

    /// Wakes `waiter` when any of `wanted` may happen from now on.
    pub fn watch(&self, waiter: &Arc<Waiter>, wanted: u32) {
        self.lock().queue.add(waiter, wanted);
    }
}

fn readiness(state: &State) -> u32 {
    if state.events.is_empty() { 0 } else { READABLE }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    const DIR: FileId = (1, 10);
    const FILE: FileId = (1, 11);

    /// The events read, as (wd, mask, cookie, name).
    fn read_all(inotify: &Inotify) -> Vec<(i32, u32, u32, Vec<u8>)> {
        let mut buf = vec![0u8; 4096];
        let Ok(len) = inotify.read(&mut buf) else {
            return Vec::new();
        };
        let mut events = Vec::new();
        let mut at = 0;
        let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        while at < len {
            let name_len = word(&buf, at + 12) as usize;
            let name = &buf[at + 16..at + 16 + name_len];
            let name = name.split(|&b| b == 0).next().unwrap().to_vec();
            events.push((
                word(&buf, at).cast_signed(),
                word(&buf, at + 4),
                word(&buf, at + 8),
                name,
            ));
            at += 16 + name_len;
        }
        events
    }

    #[test]
    fn a_watched_directory_hears_what_happens_in_it() {
        let inotify = Inotify::new();
        let wd = inotify.add_watch(DIR, IN_CREATE | IN_DELETE).unwrap();
        assert_eq!(wd, 1);
        assert_eq!(inotify.poll(), 0);
        inotify.notify(DIR, IN_CREATE, 0, b"event0");
        inotify.notify(DIR, IN_CREATE | IN_ISDIR, 0, b"sub");
        inotify.notify(DIR, IN_MOVED_TO, 7, b"not asked for");
        inotify.notify(FILE, IN_CREATE, 0, b"elsewhere");
        assert_eq!(inotify.poll(), events::IN | events::RDNORM);
        // A 6-byte name and its NUL take one 16-byte slot.
        assert_eq!(inotify.available(), 32 + 32);
        assert_eq!(
            read_all(&inotify),
            [
                (1, IN_CREATE, 0, b"event0".to_vec()),
                (1, IN_CREATE | IN_ISDIR, 0, b"sub".to_vec())
            ]
        );
        assert_eq!(inotify.read(&mut [0; 64]), Err(Errno::EAGAIN));
        assert_eq!(inotify.available(), 0);
    }

    #[test]
    fn reads_take_whole_events() {
        let inotify = Inotify::new();
        inotify.add_watch(DIR, IN_DELETE).unwrap();
        // A name of 15 bytes and its NUL fill one slot; 16 need two.
        inotify.notify(DIR, IN_DELETE, 0, &[b'a'; 15]);
        inotify.notify(DIR, IN_DELETE, 0, &[b'b'; 16]);
        assert_eq!(inotify.read(&mut [0; 31]), Err(Errno::EINVAL), "too small");
        let mut exact = [0u8; 32 + 48];
        assert_eq!(inotify.read(&mut exact[..32]), Ok(32), "just big enough");
        inotify.notify(DIR, IN_DELETE, 0, &[b'a'; 15]);
        assert_eq!(inotify.read(&mut exact), Ok(80), "both, filling it");
        inotify.notify(DIR, IN_DELETE, 0, &[b'a'; 15]);
        inotify.notify(DIR, IN_DELETE, 0, &[b'b'; 16]);
        let mut buf = [0xffu8; 40];
        assert_eq!(inotify.read(&mut buf), Ok(32), "the first only");
        assert_eq!(buf[12..16], 16u32.to_le_bytes());
        assert_eq!(buf[16 + 15], 0, "NUL-padded");
        assert_eq!(buf[32..], [0xff; 8], "nothing past it");
        assert_eq!(inotify.available(), 48);
        assert_eq!(read_all(&inotify), [(1, IN_DELETE, 0, vec![b'b'; 16])]);
    }

    #[test]
    fn watches_are_one_per_file_and_their_masks_change() {
        let inotify = Inotify::new();
        assert_eq!(inotify.add_watch(DIR, IN_CREATE), Ok(1));
        assert_eq!(inotify.add_watch(DIR, IN_DELETE), Ok(1), "replaced");
        inotify.notify(DIR, IN_CREATE, 0, b"x");
        assert!(read_all(&inotify).is_empty());
        assert_eq!(inotify.add_watch(DIR, IN_CREATE | IN_MASK_ADD), Ok(1));
        assert_eq!(
            inotify.add_watch(DIR, IN_CREATE | IN_MASK_ADD),
            Ok(1),
            "added again, kept"
        );
        inotify.notify(DIR, IN_CREATE, 0, b"x");
        inotify.notify(DIR, IN_DELETE, 0, b"x");
        assert_eq!(read_all(&inotify).len(), 2, "added to");
        assert_eq!(
            inotify.add_watch(DIR, IN_CREATE | IN_MASK_CREATE),
            Err(Errno::EEXIST)
        );
        assert_eq!(inotify.add_watch(FILE, IN_CREATE | IN_MASK_CREATE), Ok(2));
        assert!(inotify.watches(FILE) && !inotify.watches((2, 2)));
        for bad in [
            0,
            IN_ONLYDIR,
            IN_CREATE | 0x0000_1000,
            IN_CREATE | IN_MASK_ADD | IN_MASK_CREATE,
        ] {
            assert_eq!(
                inotify.add_watch((3, 3), bad),
                Err(Errno::EINVAL),
                "{bad:#x}"
            );
        }
    }

    #[test]
    fn removed_and_deleted_watches_are_ignored() {
        let inotify = Inotify::new();
        let dir = inotify.add_watch(DIR, IN_CREATE).unwrap();
        let file = inotify
            .add_watch(FILE, IN_DELETE_SELF | IN_MOVE_SELF)
            .unwrap();
        assert_eq!(inotify.rm_watch(dir), Ok(()));
        assert_eq!(inotify.rm_watch(dir), Err(Errno::EINVAL));
        inotify.notify(DIR, IN_CREATE, 0, b"x");
        inotify.notify(FILE, IN_MOVE_SELF, 0, b"");
        inotify.notify(FILE, IN_DELETE_SELF, 0, b"");
        assert_eq!(
            read_all(&inotify),
            [
                (dir, IN_IGNORED, 0, Vec::new()),
                (file, IN_MOVE_SELF, 0, Vec::new()),
                (file, IN_DELETE_SELF, 0, Vec::new()),
                (file, IN_IGNORED, 0, Vec::new()),
            ]
        );
        assert!(!inotify.watches(FILE), "gone with its file");
        // Deleted unasked, a watch still ends.
        let wd = inotify.add_watch(FILE, IN_CREATE).unwrap();
        inotify.notify(FILE, IN_DELETE_SELF, 0, b"");
        assert_eq!(read_all(&inotify), [(wd, IN_IGNORED, 0, Vec::new())]);
    }

    #[test]
    fn one_shot_watches_hear_once() {
        let inotify = Inotify::new();
        let wd = inotify.add_watch(DIR, IN_CREATE | IN_ONESHOT).unwrap();
        inotify.notify(DIR, IN_CREATE, 0, b"a");
        inotify.notify(DIR, IN_CREATE, 0, b"b");
        assert_eq!(
            read_all(&inotify),
            [
                (wd, IN_CREATE, 0, b"a".to_vec()),
                (wd, IN_IGNORED, 0, Vec::new())
            ]
        );
    }

    #[test]
    fn repeats_join_and_a_full_queue_overflows_once() {
        let inotify = Inotify::new();
        inotify.add_watch(DIR, IN_CREATE).unwrap();
        inotify.notify(DIR, IN_CREATE, 0, b"same");
        inotify.notify(DIR, IN_CREATE, 0, b"same");
        assert_eq!(read_all(&inotify).len(), 1, "joined");
        for n in 0..MAX_QUEUED + 5 {
            inotify.notify(DIR, IN_CREATE, 0, n.to_string().as_bytes());
        }
        let state = inotify.lock();
        assert_eq!(state.events.len(), MAX_QUEUED + 1);
        let last = state.events.back().unwrap();
        assert_eq!((last.wd, last.mask), (-1, IN_Q_OVERFLOW));
    }

    #[test]
    fn waiters_wake_for_events() {
        let inotify = Inotify::new();
        inotify.add_watch(DIR, IN_CREATE).unwrap();
        let waiter = Arc::new(Waiter::new());
        inotify.wait(&waiter, events::IN);
        assert_eq!(waiter.ended(), None);
        inotify.notify(DIR, IN_CREATE, 0, b"x");
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        let ready = Arc::new(Waiter::new());
        inotify.wait(&ready, events::IN);
        assert_eq!(ready.ended(), Some(WaitEnd::Woken), "already ready");
        let edge = Arc::new(Waiter::new());
        inotify.watch(&edge, events::IN);
        assert_eq!(edge.ended(), None, "only for what comes");
        inotify.notify(DIR, IN_CREATE, 0, b"y");
        assert_eq!(edge.ended(), Some(WaitEnd::Woken), "which came");
    }
}
