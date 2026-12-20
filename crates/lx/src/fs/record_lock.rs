//! POSIX record locks: the byte-range locks of `fcntl`'s `F_SETLK` and
//! `F_OFD_SETLK`, which SQLite takes on every database it opens.
//!
//! The kernel keeps them, not the host: guest processes share one host
//! process, whose own `fcntl` locks would never conflict with each other.
//! A lock belongs to a process (`F_SETLK`), which loses all of its locks
//! on a file when it closes any descriptor of it, or to an open file
//! description (`F_OFD_SETLK`), which loses them when it goes. Locks of
//! one owner never conflict; read locks of different owners share.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use super::Description;
use crate::wait::{WaitQueue, Waiter};

/// Which file a lock is on: its host device and inode.
pub(crate) type FileId = (u64, u64);

/// The end of a lock that runs to the end of the file, however it grows.
pub(crate) const TO_END: u64 = u64::MAX;

/// What a lock lets others do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Others may read-lock too (`F_RDLCK`).
    Read,
    /// No one else may lock (`F_WRLCK`).
    Write,
}

/// Who holds a lock.
#[derive(Debug, Clone)]
pub(crate) enum Owner {
    /// A process, by ID (`F_SETLK`).
    Process(u32),
    /// An open file description (`F_OFD_SETLK`), held only as long as it
    /// lives.
    Description(Weak<Description>),
}

impl Owner {
    /// The owner of `file`'s open-file-description locks.
    pub(crate) fn description(file: &Arc<Description>) -> Self {
        Self::Description(Arc::downgrade(file))
    }

    fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Process(a), Self::Process(b)) => a == b,
            (Self::Description(a), Self::Description(b)) => a.ptr_eq(b),
            _ => false,
        }
    }

    fn lives(&self) -> bool {
        match self {
            Self::Process(_) => true,
            Self::Description(file) => file.strong_count() > 0,
        }
    }

    /// The process `F_GETLK` reports: -1 for a description's lock.
    pub(crate) fn pid(&self) -> i32 {
        match self {
            Self::Process(pid) => pid.cast_signed(),
            Self::Description(_) => -1,
        }
    }
}

/// A lock held on bytes `start..end` of a file.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    pub(crate) owner: Owner,
    pub(crate) kind: Kind,
    pub(crate) start: u64,
    pub(crate) end: u64,
}

impl Held {
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.start < end && start < self.end
    }
}

/// Every file's record locks, and the calls waiting for one to change.
#[derive(Debug, Default)]
pub(crate) struct RecordLocks {
    files: HashMap<FileId, Vec<Held>>,
    waiters: WaitQueue,
}

impl RecordLocks {
    /// A lock of another owner on `file` that a `kind` lock of `owner` on
    /// `start..end` would conflict with.
    pub(crate) fn conflict(
        &mut self,
        file: FileId,
        owner: &Owner,
        kind: Kind,
        start: u64,
        end: u64,
    ) -> Option<Held> {
        let held = self.files.get_mut(&file)?;
        held.retain(|h| h.owner.lives());
        held.iter()
            .find(|h| {
                !h.owner.is(owner)
                    && h.overlaps(start, end)
                    && (kind == Kind::Write || h.kind == Kind::Write)
            })
            .cloned()
    }

    /// Locks `start..end` of `file` for `owner` as `kind`, or unlocks it
    /// with `None`: whatever `owner` held there before is replaced. A lock
    /// another owner's conflicts with is not taken, and that one given.
    pub(crate) fn set(
        &mut self,
        file: FileId,
        owner: &Owner,
        kind: Option<Kind>,
        start: u64,
        end: u64,
    ) -> Result<(), Held> {
        if let Some(kind) = kind
            && let Some(other) = self.conflict(file, owner, kind, start, end)
        {
            return Err(other);
        }
        let held = self.files.entry(file).or_default();
        let mut kept = Vec::with_capacity(held.len() + 2);
        for h in held.drain(..) {
            if !h.owner.is(owner) || !h.overlaps(start, end) {
                kept.push(h);
                continue;
            }
            // What lies outside the range stays.
            if h.start < start {
                kept.push(Held {
                    end: start,
                    ..h.clone()
                });
            }
            if end < h.end {
                kept.push(Held { start: end, ..h });
            }
        }
        if let Some(kind) = kind {
            let mut new = Held {
                owner: owner.clone(),
                kind,
                start,
                end,
            };
            // Joined with the same owner's same locks it touches.
            kept.retain(|h| {
                let joins = h.owner.is(owner)
                    && h.kind == kind
                    && (h.end == new.start || new.end == h.start);
                if joins {
                    new.start = new.start.min(h.start);
                    new.end = new.end.max(h.end);
                }
                !joins
            });
            kept.push(new);
        }
        kept.sort_by_key(|h| h.start);
        if kept.is_empty() {
            self.files.remove(&file);
        } else {
            *held = kept;
        }
        // An unlock, or a write lock made a read lock, may let a waiter in.
        self.waiters.notify(u32::MAX);
        Ok(())
    }

    /// Whether process `pid` holds any lock, on any file.
    pub(crate) fn any_of(&self, pid: u32) -> bool {
        let owner = Owner::Process(pid);
        self.files.values().flatten().any(|h| h.owner.is(&owner))
    }

    /// Drops every lock of process `pid` on `file`, as closing any of its
    /// descriptors of the file does.
    pub(crate) fn release(&mut self, file: FileId, pid: u32) {
        let _ = self.set(file, &Owner::Process(pid), None, 0, TO_END);
    }

    /// Drops every lock of process `pid`, as its exit does.
    pub(crate) fn release_all(&mut self, pid: u32) {
        let owner = Owner::Process(pid);
        self.files.retain(|_, held| {
            held.retain(|h| !h.owner.is(&owner));
            !held.is_empty()
        });
        self.waiters.notify(u32::MAX);
    }

    /// Wakes `waiter` at the next change to any lock.
    pub(crate) fn wait(&mut self, waiter: &Arc<Waiter>) {
        self.waiters.add(waiter, u32::MAX);
    }

    #[cfg(test)]
    fn held(&self, file: FileId) -> Vec<(u32, Kind, u64, u64)> {
        let pid = |o: &Owner| u32::try_from(o.pid()).unwrap_or(0);
        self.files
            .get(&file)
            .into_iter()
            .flatten()
            .map(|h| (pid(&h.owner), h.kind, h.start, h.end))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wait::WaitEnd;

    const FILE: FileId = (1, 2);
    const A: Owner = Owner::Process(10);
    const B: Owner = Owner::Process(20);

    #[test]
    fn read_locks_share_and_write_locks_do_not() {
        let mut locks = RecordLocks::default();
        locks.set(FILE, &A, Some(Kind::Read), 0, 10).unwrap();
        locks.set(FILE, &B, Some(Kind::Read), 5, 15).unwrap();
        let other = locks.set(FILE, &B, Some(Kind::Write), 0, 1).unwrap_err();
        let other = (other.owner.pid(), other.kind, other.start, other.end);
        assert_eq!(other, (10, Kind::Read, 0, 10));
        assert!(
            locks.set(FILE, &A, Some(Kind::Write), 9, 10).is_err(),
            "B reads 9"
        );
        // A's ends before 10; B's own read there gives way to its write.
        locks.set(FILE, &B, Some(Kind::Write), 10, 20).unwrap();
        assert_eq!(
            locks.held(FILE),
            [
                (10, Kind::Read, 0, 10),
                (20, Kind::Read, 5, 10),
                (20, Kind::Write, 10, 20)
            ]
        );
        assert!(
            locks.conflict(FILE, &A, Kind::Read, 0, 10).is_none(),
            "reads share"
        );
        assert!(locks.conflict(FILE, &A, Kind::Read, 19, 20).is_some());
        assert!(locks.conflict(FILE, &A, Kind::Read, 20, TO_END).is_none());
        assert!(
            locks.conflict(FILE, &B, Kind::Write, 10, TO_END).is_none(),
            "its own"
        );
        assert!(
            locks.conflict((1, 3), &A, Kind::Write, 0, TO_END).is_none(),
            "another file"
        );
    }

    #[test]
    fn a_lock_replaces_the_owners_own_and_splits_them() {
        let mut locks = RecordLocks::default();
        locks.set(FILE, &A, Some(Kind::Write), 0, 100).unwrap();
        locks.set(FILE, &A, Some(Kind::Read), 40, 60).unwrap();
        assert_eq!(
            locks.held(FILE),
            [
                (10, Kind::Write, 0, 40),
                (10, Kind::Read, 40, 60),
                (10, Kind::Write, 60, 100)
            ]
        );
        locks.set(FILE, &A, None, 50, 70).unwrap();
        assert_eq!(
            locks.held(FILE),
            [
                (10, Kind::Write, 0, 40),
                (10, Kind::Read, 40, 50),
                (10, Kind::Write, 70, 100)
            ]
        );
        // Touching locks of the same kind join.
        locks.set(FILE, &A, Some(Kind::Write), 40, 70).unwrap();
        assert_eq!(locks.held(FILE), [(10, Kind::Write, 0, 100)]);
        locks.set(FILE, &A, Some(Kind::Write), 100, 101).unwrap();
        assert_eq!(locks.held(FILE), [(10, Kind::Write, 0, 101)]);
        locks.set(FILE, &A, Some(Kind::Write), 102, 103).unwrap();
        assert_eq!(locks.held(FILE).len(), 2, "not touching");
        locks.set(FILE, &A, None, 0, TO_END).unwrap();
        assert!(locks.held(FILE).is_empty());
        // Unlocked exactly, nothing is left at either end.
        locks.set(FILE, &A, Some(Kind::Read), 10, 20).unwrap();
        locks.set(FILE, &A, None, 10, 20).unwrap();
        assert!(locks.held(FILE).is_empty());
        assert!(locks.files.is_empty(), "no empty entry left");
    }

    #[test]
    fn locks_go_with_their_owner() {
        let mut locks = RecordLocks::default();
        assert!(!locks.any_of(10));
        locks.set(FILE, &A, Some(Kind::Write), 0, 1).unwrap();
        locks.set((1, 3), &A, Some(Kind::Write), 0, 1).unwrap();
        locks.set(FILE, &B, Some(Kind::Write), 1, 2).unwrap();
        assert!(locks.any_of(10) && !locks.any_of(30));
        locks.release(FILE, 10);
        assert_eq!(locks.held(FILE), [(20, Kind::Write, 1, 2)]);
        assert_eq!(locks.held((1, 3)).len(), 1, "another file's stays");
        locks.release_all(10);
        assert!(!locks.any_of(10));
        assert!(locks.held((1, 3)).is_empty());
        assert!(locks.any_of(20));

        let file = Arc::new(Description::pipe(crate::fs::pipe().0, 0));
        let own = Owner::description(&file);
        locks.set(FILE, &own, Some(Kind::Write), 5, 6).unwrap();
        assert!(locks.conflict(FILE, &A, Kind::Read, 5, 6).is_some());
        assert!(
            locks
                .conflict(FILE, &Owner::description(&file), Kind::Read, 5, 6)
                .is_none()
        );
        drop(file);
        assert!(
            locks.conflict(FILE, &A, Kind::Read, 5, 6).is_none(),
            "its description went"
        );
    }

    #[test]
    fn changes_wake_the_waiters() {
        let mut locks = RecordLocks::default();
        locks.set(FILE, &A, Some(Kind::Write), 0, 1).unwrap();
        let waiter = Arc::new(Waiter::new());
        locks.wait(&waiter);
        assert!(locks.set(FILE, &B, Some(Kind::Write), 0, 1).is_err());
        assert_eq!(waiter.ended(), None, "a refusal changes nothing");
        locks.release(FILE, 10);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
        let waiter = Arc::new(Waiter::new());
        locks.wait(&waiter);
        locks.release_all(20);
        assert_eq!(waiter.ended(), Some(WaitEnd::Woken));
    }
}
