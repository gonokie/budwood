//! `epoll` instances (`epoll(7)`): an interest list of descriptors, polled
//! for readiness on each wait.
//!
//! Readiness is level-triggered, as by default on Linux: a ready descriptor
//! is reported on every wait until it is no longer ready, unless
//! `EPOLLONESHOT` disarmed it. Ready descriptors that did not fit in one
//! wait's buffer are reported first next time, as Linux's ready list does.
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
}

impl Item {
    fn is(&self, fd: usize, file: &Arc<Description>) -> bool {
        self.fd == fd && std::ptr::eq(self.file.as_ptr(), Arc::as_ptr(file))
    }

    /// The events to report, if armed: those asked for that are ready, and
    /// errors and hang-ups, which are always reported.
    fn ready(&self, file: &Description) -> u32 {
        if !self.armed {
            return 0;
        }
        file.poll() & (self.events | events::ERR | events::HUP)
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
        state.items.push(Item {
            fd,
            file: Arc::downgrade(file),
            events,
            data,
            armed: true,
        });
        // A new entry may already be ready.
        state.queue.notify(u32::MAX);
        Ok(())
    }

    /// Changes the events and data of `file`'s entry, rearming it.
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
        (item.events, item.data, item.armed) = (events, data, true);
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
            let events = item.ready(&file);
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
    /// changes. Returns when the soonest timer among the entries expires,
    /// which nothing wakes it for.
    pub fn wait(&self, waiter: &Arc<Waiter>) -> Option<Instant> {
        let mut state = self.lock();
        state.queue.add(waiter, u32::MAX);
        let mut soonest = None;
        for item in state.items.iter().filter(|item| item.armed) {
            if let Some(file) = item.file.upgrade() {
                file.wait(waiter, item.events | events::ERR | events::HUP);
                soonest = earliest(soonest, file.next_instant());
            }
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
}
