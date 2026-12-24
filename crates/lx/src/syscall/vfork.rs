//! `vfork`: a child that borrows its parent's memory, while the thread that
//! made it sleeps, until the child runs a program or ends.
//!
//! The child here gets a copy, as `fork`'s does, whose pages are shared
//! until either side writes. So what it writes does not reach the parent,
//! which POSIX leaves undefined and Android's libc does not need. Some
//! others' `posix_spawn` tells the parent that way why a program did not
//! start: there it only sees the child's exit status.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{Block, SyscallResult};
use crate::process::Process;
use crate::wait::Waiter;

#[derive(Debug, Default)]
struct State {
    over: bool,
    /// What the parent's thread sleeps on.
    waiter: Option<Arc<Waiter>>,
}

/// A child's use of its parent's memory, as the parent sees it.
#[derive(Debug, Clone, Default)]
pub struct Borrow(Arc<Mutex<State>>);

impl Borrow {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The child's side of a [`Borrow`], which is over once this is dropped.
#[derive(Debug)]
pub(crate) struct Borrower(Borrow);

impl Drop for Borrower {
    fn drop(&mut self) {
        let waiter = {
            let mut state = self.0.lock();
            state.over = true;
            state.waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

impl Process {
    /// Makes this new process one that borrows its parent's memory.
    pub(super) fn borrow_memory(&mut self) {
        self.borrower = Some(Borrower(Borrow::default()));
    }

    /// This process's use of its parent's memory, if it borrows that.
    pub fn borrow(&self) -> Option<Borrow> {
        self.borrower.as_ref().map(|borrower| borrower.0.clone())
    }

    /// Ends the current thread's `vfork` of process `pid`: it sleeps until
    /// `borrow` is over, whatever signals come, unless they kill it.
    pub fn await_borrower(&mut self, borrow: Borrow, pid: u32) -> SyscallResult {
        let waiter = {
            let mut state = borrow.lock();
            if state.over {
                return SyscallResult::Return(pid.into());
            }
            let waiter = Arc::new(Waiter::new());
            state.waiter = Some(Arc::clone(&waiter));
            waiter
        };
        self.block_on(&waiter);
        let resume = Box::new(move |p: &mut Self, _| Ok(p.await_borrower(borrow, pid)));
        SyscallResult::Block(Block::for_retry(waiter, None, resume))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::Errno;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::wait::WaitEnd;

    /// What `vfork` passes to `clone`: `CLONE_VM | CLONE_VFORK | SIGCHLD`.
    const VFORK: u64 = 0x4111;

    fn vfork(p: &mut Process, flags: u64) -> (Process, u32) {
        let Ok(SyscallResult::Fork(made)) = p.syscall(nr::CLONE, [flags, 0, 0, 0, 0, 0]) else {
            panic!("no child");
        };
        (p.take_forked_child().unwrap(), made.pid)
    }

    #[test]
    fn a_parent_sleeps_until_its_child_ends() {
        let (mut p, _) = process();
        // Also without sharing memory.
        for flags in [VFORK, VFORK & !0x100] {
            let (mut child, pid) = vfork(&mut p, flags);
            let borrow = child.borrow().unwrap();
            let SyscallResult::Block(block) = p.await_borrower(borrow, pid) else {
                panic!("did not sleep");
            };
            // A signal does not end it.
            block.waiter().interrupt();
            let end = block.waiter().ended().unwrap();
            let SyscallResult::Block(block) = p.finish_block(&block, end) else {
                panic!("did not sleep on");
            };
            assert!(p.is_blocked(p.current_tid()));
            assert_eq!(block.waiter().ended(), None);
            child.close_files();
            assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
            let done = p.finish_block(&block, WaitEnd::Woken);
            assert_eq!(done, SyscallResult::Return(pid.into()));
            assert!(!p.is_blocked(p.current_tid()));
        }
    }

    #[test]
    fn a_child_that_is_done_first_is_not_waited_for() {
        let (mut p, _) = process();
        let (child, pid) = vfork(&mut p, VFORK);
        let borrow = child.borrow().unwrap();
        drop(child);
        let done = p.await_borrower(borrow, pid);
        assert_eq!(done, SyscallResult::Return(pid.into()));
        // A fork's child borrows nothing, not even from one that does.
        let (mut child, _) = vfork(&mut p, VFORK);
        let (grandchild, _) = vfork(&mut child, 17);
        assert!(grandchild.borrow().is_none());
    }

    #[test]
    fn what_else_a_child_would_share_is_reported() {
        let (mut p, _) = process();
        let files = p.syscall(nr::CLONE, [VFORK | 0x400, 0, 0, 0, 0, 0]);
        let Err(crate::syscall::SyscallError::Unsupported(what)) = files else {
            panic!("{files:?}");
        };
        assert_eq!(what, "clone flags 0x400 for a process");
        assert_eq!(
            p.syscall(nr::CLONE, [VFORK & !0x100 | 0x800, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(p.syscall(nr::GETPPID, [0; 6]), ret(p.ids().ppid.into()));
    }
}
