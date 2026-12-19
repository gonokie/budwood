//! Binder (`/dev/binder`): Android's calls between processes.
//!
//! Each Binder device is a [`Context`] in the kernel, shared by every
//! process. Opening the device makes a [`Binder`]: Linux's `binder_proc`,
//! one per open description, which the process's threads use through
//! `ioctl` and whose receive buffer the process maps with `mmap`.
//!
//! The receive buffer is shared host memory. The guest maps it read-only
//! (even with `MAP_PRIVATE`, as libbinder does), so that the runtime can
//! write what is sent to the process straight into it and receiving never
//! copies through the guest. Like Linux's, the mapping is not inherited by
//! a forked child, only the process that opened the device may make it,
//! and only once. Unlike Linux's, it does not keep the device open: the
//! Binder process goes when its last descriptor closes, even if its buffer
//! is still mapped. libbinder keeps the device open as long as the process
//! lives, so only a program that closes it while mapped could tell.
//!
//! All of a device's state is under its one lock, as under Linux's
//! original global Binder lock: a call touches the caller and the callee
//! at once, and one lock keeps that simple. It is taken after the calling
//! process's lock, like every kernel lock.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;

/// The Binder protocol version (`BINDER_CURRENT_PROTOCOL_VERSION` for
/// 64-bit processes).
pub const PROTOCOL_VERSION: i32 = 8;

/// The devices there are, by guest path.
pub const DEVICES: [&[u8]; 1] = [b"/dev/binder"];

/// A Binder device: what its processes share.
#[derive(Debug)]
pub struct Context {
    /// The device's guest path.
    path: &'static [u8],
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The Binder process that is the context manager (handle 0), if any.
    manager: Option<u64>,
    /// The effective user ID of the first context manager: only that user
    /// may become one again, as on Linux.
    manager_uid: Option<u32>,
    /// The ID of the next Binder process.
    next_id: u64,
}

impl Context {
    /// The device at guest path `path`, one of [`DEVICES`].
    pub fn new(path: &'static [u8]) -> Arc<Self> {
        Arc::new(Self {
            path,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// An open Binder device: Linux's `binder_proc`.
#[derive(Debug)]
pub struct Binder {
    context: Arc<Context>,
    /// Its ID in the context.
    id: u64,
    /// The process that opened it, which alone may map its buffer.
    pid: u32,
    /// Whether the receive buffer has been mapped.
    mapped: AtomicBool,
}

impl Binder {
    /// Opens `context` for process `pid`.
    pub fn open(context: &Arc<Context>, pid: u32) -> Self {
        let id = {
            let mut state = context.lock();
            state.next_id += 1;
            state.next_id
        };
        Self {
            context: Arc::clone(context),
            id,
            pid,
            mapped: AtomicBool::new(false),
        }
    }

    /// The device's guest path.
    pub fn path(&self) -> &'static [u8] {
        self.context.path
    }

    /// Makes it the context manager, for a process with effective user ID
    /// `euid`: `EBUSY` if there is one already, `EPERM` if an earlier one
    /// belonged to another user.
    pub fn become_manager(&self, euid: u32) -> Result<(), Errno> {
        let mut state = self.context.lock();
        if state.manager.is_some() {
            return Err(Errno::EBUSY);
        }
        if state.manager_uid.is_some_and(|uid| uid != euid) {
            return Err(Errno::EPERM);
        }
        state.manager = Some(self.id);
        state.manager_uid = Some(euid);
        Ok(())
    }

    /// Whether process `pid` may map the receive buffer now: `EINVAL` for
    /// another process than the one that opened it, `EBUSY` once mapped.
    pub fn check_map(&self, pid: u32) -> Result<(), Errno> {
        if pid != self.pid {
            return Err(Errno::EINVAL);
        }
        if self.mapped.load(Ordering::Acquire) {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// Records that the receive buffer is mapped. Unmapping it later does
    /// not make room for another, as on Linux.
    pub fn set_mapped(&self) {
        self.mapped.store(true, Ordering::Release);
    }

    /// Its readiness, as `poll` reports it: nothing yet, as nothing is
    /// sent to a Binder process until transactions (#136).
    pub fn poll(&self) -> u32 {
        0
    }
}

impl Drop for Binder {
    /// The last descriptor closed: a context manager stops being one.
    fn drop(&mut self) {
        let mut state = self.context.lock();
        if state.manager == Some(self.id) {
            state.manager = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_context_manager_at_a_time_and_only_its_user() {
        let context = Context::new(DEVICES[0]);
        let first = Binder::open(&context, 10);
        let second = Binder::open(&context, 11);
        assert_eq!(first.path(), b"/dev/binder");
        assert_eq!(first.become_manager(1000), Ok(()));
        assert_eq!(first.become_manager(1000), Err(Errno::EBUSY), "twice");
        assert_eq!(second.become_manager(1000), Err(Errno::EBUSY));
        // Another process's closing leaves the manager be.
        drop(Binder::open(&context, 12));
        assert_eq!(second.become_manager(1000), Err(Errno::EBUSY));
        drop(first);
        assert_eq!(second.become_manager(0), Err(Errno::EPERM), "another user");
        assert_eq!(second.become_manager(1000), Ok(()), "the manager closed");
    }

    #[test]
    fn only_the_opener_maps_the_buffer_and_only_once() {
        let context = Context::new(DEVICES[0]);
        let binder = Binder::open(&context, 10);
        assert_eq!(binder.check_map(11), Err(Errno::EINVAL));
        assert_eq!(binder.check_map(10), Ok(()));
        binder.set_mapped();
        assert_eq!(binder.check_map(10), Err(Errno::EBUSY));
        assert_eq!(binder.poll(), 0);
    }
}
