//! `epoll` instances (`epoll(7)`): an interest list of descriptors, polled
//! for readiness on each wait.
//!
//! Readiness is level-triggered, as by default on Linux: a ready descriptor
//! is reported on every wait until it is no longer ready, unless
//! `EPOLLONESHOT` disarmed it. Ready descriptors that did not fit in one
//! wait's buffer are reported first next time, as Linux's ready list does.
//!
//! An `EPOLLET` (edge-triggered) entry is reported once per change instead.
//! As Linux queues an entry when the file wakes its wait queue for the
//! events asked for (new data, room freed), each such entry keeps a waiter
//! in the file's queue; it is reported, if ready, when that waiter was woken
//! since it was last looked at. A timer does not wake its queue when it
//! expires, so its expiry since the last look counts as a change too.
//!
//! An entry belongs to the open file description, not the descriptor
//! number: like Linux, it lasts until the description is closed, even if
//! the descriptor it was added by is closed first.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Instant;

use super::description::Description;
use crate::errno::Errno;
use crate::wait::{WaitQueue, Waiter, events};

/// `EPOLLONESHOT`: disarm after one report.
pub const EPOLLONESHOT: u32 = 1 << 30;
/// `EPOLLET`: report changes, not states.
pub const EPOLLET: u32 = 1 << 31;

/// What an edge-triggered entry knows of its file's changes.
#[derive(Debug)]
struct Edge {
    /// In the file's wait queue; ended when the file changed since the
    /// last look.
    changed: Arc<Waiter>,
    /// When the file, a timer, next expires as of the last look.
    due: Option<Instant>,
}

impl Edge {
    /// Starts watching `file` for changes to `events`.
    fn new(file: &Description, events: u32) -> Self {
        let changed = Arc::new(Waiter::new());
        file.watch(&changed, events);
        Self {
            changed,
            due: file.next_instant(),
        }
    }

    /// What a new entry knows: that there is news, so that a file ready
    /// when added is reported once. The first look starts watching.
    fn fresh() -> Self {
        let changed = Arc::new(Waiter::new());
        changed.wake();
        Self { changed, due: None }
    }

    /// Whether the file changed since the last look.
    fn is_news(&self) -> bool {
        self.changed.ended().is_some() || self.due.is_some_and(|due| Instant::now() >= due)
    }
}

impl Drop for Edge {
    /// Ends the waiter, so that the file's queue forgets it.
    fn drop(&mut self) {
        self.changed.interrupt();
    }
}

#[derive(Debug)]
struct Item {
    /// The descriptor number it was added by, which with the description
    /// names it.
    fd: usize,
    file: Weak<Description>,
    /// The events asked for.
    events: u32,
    data: u64,
    /// False once a one-shot entry has been reported.
    armed: bool,
    /// For an edge-triggered entry, what it knows of the file's changes.
    edge: Option<Edge>,
}

impl Item {
    fn is(&self, fd: usize, file: &Arc<Description>) -> bool {
        self.fd == fd && std::ptr::eq(self.file.as_ptr(), Arc::as_ptr(file))
    }

    fn new(fd: usize, file: &Arc<Description>, events: u32, data: u64) -> Self {
        Self {
            fd,
            file: Arc::downgrade(file),
            events,
            data,
            armed: true,
            edge: (events & EPOLLET != 0).then(Edge::fresh),
        }
    }

    /// The events whose changes concern it: those asked for, and errors
    /// and hang-ups, which are always reported.
    fn watched(&self) -> u32 {
        events::watched(self.events)
    }

    /// The events to report, if armed: those watched that are ready, and,
    /// if edge-triggered, only if that is news.
    fn ready(&self, file: &Description) -> u32 {
        if !self.armed {
            return 0;
        }
        let ready = file.poll() & self.watched();
        match &self.edge {
            Some(edge) if !edge.is_news() => 0,
            _ => ready,
        }
    }

    /// Looks at `file` for a wait: the events to report, as
    /// [`Item::ready`], noting for an edge-triggered entry that they are no
    /// longer news.
    fn take(&mut self, file: &Description) -> u32 {
        if !self.armed {
            return 0;
        }
        let watched = self.watched();
        let Some(edge) = &mut self.edge else {
            return file.poll() & watched;
        };
        if !edge.is_news() {
            edge.due = file.next_instant();
            return 0;
        }
        // Watch for future changes before polling so a concurrent peer
        // transition either shows up in `poll()` or marks the new `Edge` as
        // news for the next wait.
        *edge = Edge::new(file, watched);
        file.poll() & watched
    }
}

#[derive(Debug, Default)]
struct State {
    items: Vec<Item>,
    /// Threads waiting on the instance, woken when the list changes.
    queue: WaitQueue,
}

/// An epoll instance.
#[derive(Debug, Default)]
pub struct Epoll {
    state: Mutex<State>,
}

impl Epoll {
    /// An instance with an empty interest list.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // Entries whose description was closed are gone.
        state.items.retain(|item| item.file.strong_count() > 0);
        state
    }

    /// Adds `file` (open as `fd`) for `events`, reported with `data`.
    pub fn add(
        &self,
        fd: usize,
        file: &Arc<Description>,
        events: u32,
        data: u64,
    ) -> Result<(), Errno> {
        let mut state = self.lock();
        if state.items.iter().any(|item| item.is(fd, file)) {
            return Err(Errno::EEXIST);
        }
        state.items.push(Item::new(fd, file, events, data));
        // A new entry may already be ready.
        state.queue.notify(u32::MAX);
        Ok(())
    }

    /// Changes the events and data of `file`'s entry, rearming it: like a
    /// new entry, it is reported if ready, edge-triggered or not.
    pub fn modify(
        &self,
        fd: usize,
        file: &Arc<Description>,
        events: u32,
        data: u64,
    ) -> Result<(), Errno> {
        let mut state = self.lock();
        let item = state
            .items
            .iter_mut()
            .find(|item| item.is(fd, file))
            .ok_or(Errno::ENOENT)?;
        *item = Item::new(fd, file, events, data);
        state.queue.notify(u32::MAX);
        Ok(())
    }

    /// Removes `file`'s entry.
    pub fn remove(&self, fd: usize, file: &Arc<Description>) -> Result<(), Errno> {
        let mut state = self.lock();
        let index = state
            .items
            .iter()
            .position(|item| item.is(fd, file))
            .ok_or(Errno::ENOENT)?;
        state.items.remove(index);
        Ok(())
    }

    /// Whether an entry is ready, as `poll` on the instance reports it.
    pub fn poll(&self) -> u32 {
        let state = self.lock();
        let ready = state.items.iter().any(|item| {
            item.file
                .upgrade()
                .is_some_and(|file| item.ready(&file) != 0)
        });
        if ready {
            events::IN | events::RDNORM
        } else {
            0
        }
    }

    /// Takes up to `max` ready entries, as `(events, data)`, disarming
    /// one-shot ones. Those reported go to the back of the list, so that
    /// ready entries past `max` come first next time.
    pub fn collect(&self, max: usize) -> Vec<(u32, u64)> {
        let mut state = self.lock();
        let mut ready = Vec::new();
        let mut reported = Vec::new();
        for (index, item) in state.items.iter_mut().enumerate() {
            if ready.len() == max {
                break;
            }
            let Some(file) = item.file.upgrade() else {
                continue;
            };
            let events = item.take(&file);
            if events == 0 {
                continue;
            }
            ready.push((events, item.data));
            reported.push(index);
            if item.events & EPOLLONESHOT != 0 {
                item.armed = false;
            }
        }
        for (moved, index) in reported.into_iter().enumerate() {
            let item = state.items.remove(index - moved);
            state.items.push(item);
        }
        ready
    }

    /// Wakes `waiter` when an entry may have become ready or the list
    /// changes, or at once if an entry is ready to report already: the
    /// caller looked before queueing it, and another process may have
    /// changed a file in between. Returns when the soonest timer among the
    /// entries expires, which nothing wakes it for.
    pub fn wait(&self, waiter: &Arc<Waiter>) -> Option<Instant> {
        let mut state = self.lock();
        state.queue.add(waiter, u32::MAX);
        let mut soonest = None;
        let mut ready = false;
        for item in state.items.iter().filter(|item| item.armed) {
            if let Some(file) = item.file.upgrade() {
                // Only what a wait would report wakes it: a ready
                // edge-triggered entry that is not news does not.
                file.watch(waiter, item.watched());
                ready |= item.ready(&file) != 0;
                soonest = earliest(soonest, file.next_instant());
            }
        }
        if ready {
            waiter.wake();
        }
        soonest
    }
}

/// The earlier of two optional instants, where `None` is never.
pub fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{EventFd, pipe};
    use crate::wait::WaitEnd;

    fn eventfd() -> Arc<Description> {
        Arc::new(Description::eventfd(EventFd::new(0, false), 0))
    }

    fn signal(file: &Description) {
        file.write(&1u64.to_le_bytes(), false).unwrap();
    }

    #[test]
    fn ready_entries_are_reported_while_they_stay_ready() {
        let epoll = Epoll::new();
        let (a, b) = (eventfd(), eventfd());
        epoll.add(3, &a, events::IN, 30).unwrap();
        epoll.add(4, &b, events::IN, 40).unwrap();
        assert_eq!(epoll.add(3, &a, events::IN, 0), Err(Errno::EEXIST));
        assert!(epoll.collect(8).is_empty());
        signal(&b);
        assert_eq!(epoll.collect(8), [(events::IN, 40)]);
        assert_eq!(epoll.collect(8), [(events::IN, 40)], "level-triggered");
        b.read(&mut [0; 8]).unwrap();
        assert!(epoll.collect(8).is_empty());
    }

    #[test]
    fn entries_past_the_buffer_come_first_next_time() {
        let epoll = Epoll::new();
        let files: Vec<_> = (0..3).map(|_| eventfd()).collect();
        for (fd, file) in files.iter().enumerate() {
            epoll.add(fd, file, events::IN, fd as u64).unwrap();
            signal(file);
        }
        assert_eq!(epoll.collect(2), [(events::IN, 0), (events::IN, 1)]);
        assert_eq!(epoll.collect(2), [(events::IN, 2), (events::IN, 0)]);
    }

    #[test]
    fn one_shot_entries_report_once_until_modified() {
        let epoll = Epoll::new();
        let file = eventfd();
        epoll.add(3, &file, events::IN | EPOLLONESHOT, 7).unwrap();
        signal(&file);
        assert_eq!(epoll.collect(8), [(events::IN, 7)]);
        assert!(epoll.collect(8).is_empty(), "disarmed");
        epoll.modify(3, &file, events::IN, 8).unwrap();
        assert_eq!(epoll.collect(8), [(events::IN, 8)]);
    }

    /// A pipe's ends, as descriptions.
    fn pipe_files() -> (Arc<Description>, Arc<Description>) {
        let (read, write) = pipe();
        (
            Arc::new(Description::pipe(read, 0)),
            Arc::new(Description::pipe(write, 0)),
        )
    }

    #[test]
    fn edge_triggered_entries_report_changes_not_states() {
        let epoll = Epoll::new();
        let (read, write) = pipe_files();
        epoll.add(3, &read, events::IN | EPOLLET, 1).unwrap();
        assert!(epoll.collect(8).is_empty());
        write.write(b"ab", false).unwrap();
        write.write(b"cd", false).unwrap();
        assert_eq!(
            epoll.collect(8),
            [(events::IN, 1)],
            "two writes, one report"
        );
        assert!(epoll.collect(8).is_empty(), "still ready, but not news");
        assert_eq!(epoll.poll(), 0, "nor for a poll of the instance");
        // Reading part of it changes nothing a reader waits for.
        read.read(&mut [0; 1]).unwrap();
        assert!(epoll.collect(8).is_empty());
        write.write(b"e", false).unwrap();
        assert_eq!(epoll.poll(), events::IN | events::RDNORM);
        assert_eq!(epoll.collect(8), [(events::IN, 1)], "new data");
        // The last writer leaving is news too.
        drop(write);
        assert_eq!(epoll.collect(8), [(events::IN | events::HUP, 1)]);
        assert!(epoll.collect(8).is_empty());
    }

    #[test]
    fn edge_triggered_entries_report_what_is_ready_when_added() {
        let epoll = Epoll::new();
        let (read, write) = pipe_files();
        write.write(b"x", false).unwrap();
        epoll.add(3, &read, events::IN | EPOLLET, 1).unwrap();
        // A pipe always has room at first.
        epoll.add(4, &write, events::OUT | EPOLLET, 2).unwrap();
        assert_eq!(epoll.collect(8), [(events::IN, 1), (events::OUT, 2)]);
        assert!(epoll.collect(8).is_empty());
        // Room freed by a read is news to the writer.
        read.read(&mut [0; 1]).unwrap();
        assert_eq!(epoll.collect(8), [(events::OUT, 2)]);
    }

    #[test]
    fn a_change_undone_before_the_wait_is_not_reported() {
        let epoll = Epoll::new();
        let (read, write) = pipe_files();
        epoll.add(3, &read, events::IN | EPOLLET, 1).unwrap();
        write.write(b"x", false).unwrap();
        read.read(&mut [0; 1]).unwrap();
        assert!(epoll.collect(8).is_empty(), "nothing is ready");
        write.write(b"y", false).unwrap();
        assert_eq!(epoll.collect(8), [(events::IN, 1)]);
    }

    #[test]
    fn edge_triggered_news_waits_for_room_in_the_buffer() {
        let epoll = Epoll::new();
        let files: Vec<_> = (0..3).map(|_| eventfd()).collect();
        for (fd, file) in files.iter().enumerate() {
            epoll
                .add(fd, file, events::IN | EPOLLET, fd as u64)
                .unwrap();
            signal(file);
        }
        assert_eq!(epoll.collect(2), [(events::IN, 0), (events::IN, 1)]);
        assert_eq!(epoll.collect(2), [(events::IN, 2)], "not yet looked at");
        assert!(epoll.collect(2).is_empty());
    }

    #[test]
    fn edge_triggered_one_shot_entries_rearm_when_modified() {
        let epoll = Epoll::new();
        let file = eventfd();
        let flags = events::IN | EPOLLET | EPOLLONESHOT;
        epoll.add(3, &file, flags, 1).unwrap();
        signal(&file);
        assert_eq!(epoll.collect(8), [(events::IN, 1)]);
        signal(&file);
        assert!(epoll.collect(8).is_empty(), "disarmed");
        // Modifying rearms it, and what is ready is reported once.
        epoll.modify(3, &file, flags, 2).unwrap();
        assert_eq!(epoll.collect(8), [(events::IN, 2)]);
        assert!(epoll.collect(8).is_empty());
        // Back to level-triggered.
        epoll.modify(3, &file, events::IN, 3).unwrap();
        assert_eq!(epoll.collect(8), [(events::IN, 3)]);
        assert_eq!(epoll.collect(8), [(events::IN, 3)]);
    }

    #[test]
    fn a_removed_entry_leaves_nothing_in_the_files_queue() {
        let epoll = Epoll::new();
        let file = eventfd();
        epoll.add(3, &file, events::IN | EPOLLET, 1).unwrap();
        // After a look, it waits for the next change.
        assert!(epoll.collect(8).is_empty());
        let changed = {
            let state = epoll.lock();
            let edge = state.items[0].edge.as_ref().expect("edge-triggered");
            Arc::downgrade(&edge.changed)
        };
        epoll.remove(3, &file).unwrap();
        // Its waiter has ended, so the queue drops it the next time it
        // changes, even for a waiter of other events.
        file.wait(&Arc::new(Waiter::new()), events::OUT);
        assert_eq!(changed.strong_count(), 0);
    }

    #[test]
    fn errors_and_hangups_are_always_reported() {
        let epoll = Epoll::new();
        let (read, write) = pipe();
        let read = Arc::new(Description::pipe(read, 0));
        // Interested only in writability, which a read end never has.
        epoll.add(3, &read, events::OUT, 1).unwrap();
        assert!(epoll.collect(8).is_empty());
        drop(write);
        assert_eq!(epoll.collect(8), [(events::HUP, 1)]);
    }

    #[test]
    fn entries_last_as_long_as_their_description() {
        let epoll = Epoll::new();
        let file = eventfd();
        epoll.add(3, &file, events::IN, 1).unwrap();
        assert_eq!(epoll.remove(4, &file), Err(Errno::ENOENT), "another number");
        assert_eq!(epoll.modify(4, &file, 0, 0), Err(Errno::ENOENT));
        signal(&file);
        drop(file);
        assert!(epoll.collect(8).is_empty(), "closed");
        let file = eventfd();
        epoll.add(3, &file, events::IN, 1).unwrap();
        epoll.remove(3, &file).unwrap();
        signal(&file);
        assert!(epoll.collect(8).is_empty(), "removed");
    }

    #[test]
    fn waiters_wake_for_entries_and_list_changes() {
        let epoll = Epoll::new();
        let file = eventfd();
        epoll.add(3, &file, events::IN, 1).unwrap();
        let waiter = Arc::new(Waiter::new());
        assert_eq!(epoll.wait(&waiter), None, "no timers");
        signal(&file);
        assert!(waiter.ended().is_some(), "the entry became ready");
        let waiter = Arc::new(Waiter::new());
        epoll.wait(&waiter);
        epoll.add(4, &eventfd(), events::IN, 2).unwrap();
        assert!(waiter.ended().is_some(), "the list changed");
    }

    #[test]
    fn a_wait_after_a_change_wakes_at_once_for_what_it_would_report() {
        let (read, write) = pipe_files();
        let level = Epoll::new();
        level.add(3, &read, events::IN, 1).unwrap();
        let edge = Epoll::new();
        edge.add(3, &read, events::IN | EPOLLET, 2).unwrap();
        assert!(edge.collect(8).is_empty());
        // Data arrives between a wait's look and its sleep.
        write.write(b"x", false).unwrap();
        let waiter = Arc::new(Waiter::new());
        level.wait(&waiter);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "level: ready");
        let waiter = Arc::new(Waiter::new());
        edge.wait(&waiter);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "edge: news");
        assert_eq!(edge.collect(8), [(events::IN, 2)]);
        // Still ready, but no longer news: an edge-triggered wait sleeps.
        let waiter = Arc::new(Waiter::new());
        edge.wait(&waiter);
        assert_eq!(waiter.ended(), None);
        write.write(b"y", false).unwrap();
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken), "new data");
    }

    #[test]
    fn edge_triggered_concurrent_writes_never_lose_a_wakeup() {
        let (read, write) = pipe_files();
        let epoll = Epoll::new();
        epoll.add(3, &read, events::IN | EPOLLET, 7).unwrap();
        let rounds = 200;
        let writer = std::thread::spawn(move || {
            for _ in 0..rounds {
                write.write(b"a", false).unwrap();
                std::thread::yield_now();
            }
        });
        let mut received = 0;
        let mut buf = [0u8; 64];
        while received < rounds {
            if !epoll.collect(8).is_empty() {
                loop {
                    match read.read(&mut buf) {
                        Ok(n) if n > 0 => received += n,
                        _ => break,
                    }
                }
                continue;
            }
            let waiter = Arc::new(Waiter::new());
            epoll.wait(&waiter);
            assert_eq!(
                waiter.wait(Some(Instant::now() + std::time::Duration::from_secs(2))),
                WaitEnd::Woken,
                "lost EPOLLET wakeup after {received}/{rounds} bytes"
            );
        }
        writer.join().unwrap();
    }
}
