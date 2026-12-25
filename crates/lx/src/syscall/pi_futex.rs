//! Futexes the kernel hands from thread to thread (`FUTEX_LOCK_PI`), which
//! C libraries make mutexes with priority inheritance from.
//!
//! Such a futex's word is the ID of the thread that has it, or 0. Programs
//! take and give up a free one by themselves; a thread that finds it taken
//! asks the kernel, which marks the word so that the owner asks too when it
//! is done, and then makes the oldest waiter the owner.
//!
//! On Linux an owner runs at the priority of whoever waits for it. macOS
//! has no such thing to offer a thread of a virtual machine, so budwood's
//! run at their own: the mutex works, and a wait may last longer.
//!
//! Only a process's own futexes are done, not one in a shared mapping.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use super::thread::Block;
use super::{SysError, SyscallResult};
use crate::errno::Errno;
use crate::process::{Process, Tid};
use crate::wait::{WaitEnd, Waiter};

/// The bits of the word that are the owner's thread ID.
const TID_MASK: u32 = 0x3fff_ffff;
/// `FUTEX_OWNER_DIED`: it ended without giving the futex up.
const OWNER_DIED: u32 = 0x4000_0000;
/// `FUTEX_WAITERS`: the owner must ask the kernel to give it up.
const WAITERS: u32 = 0x8000_0000;

/// The threads waiting to own a futex, oldest first.
pub(crate) type PiQueue = VecDeque<(Arc<Waiter>, Tid)>;

impl Process {
    fn read_word(&mut self, addr: u64) -> Result<u32, Errno> {
        let mut word = [0; 4];
        self.mm.read_user(addr, &mut word)?;
        Ok(u32::from_le_bytes(word))
    }

    /// `FUTEX_LOCK_PI`: makes the thread the owner of the futex at `addr`,
    /// waiting until `deadline` for it, or not at all if it only `tries`.
    pub(super) fn pi_lock(
        &mut self,
        addr: u64,
        deadline: Option<Instant>,
        tries: bool,
    ) -> Result<SyscallResult, SysError> {
        let tid = self.current_tid();
        loop {
            let word = self.read_word(addr)?;
            let owner = word & TID_MASK;
            if owner == tid {
                return Err(Errno::EDEADLK.into());
            }
            // The program's other threads run on, and may change the word
            // at any time: every change is one only if nothing has.
            if owner == 0 {
                if self.mm.swap_user(addr, word, (word & OWNER_DIED) + tid)? {
                    return Ok(SyscallResult::Return(0));
                }
                continue;
            }
            if tries {
                return Err(Errno::EAGAIN.into());
            }
            if !self.has_thread(owner) {
                return Err(Errno::ESRCH.into());
            }
            if self.mm.swap_user(addr, word, word | WAITERS)? {
                break;
            }
        }
        // Like any sleep, it does not start with a signal due. It is not
        // one a handler ends, though: the call starts again after it.
        if self.has_deliverable_signal() {
            return Err(Errno::ERESTARTNOINTR.into());
        }
        let waiter = Arc::new(Waiter::new());
        let queue = self.pi_futexes.entry(addr).or_default();
        queue.push_back((Arc::clone(&waiter), tid));
        self.block_on(&waiter);
        let waiting = Arc::clone(&waiter);
        let resume = move |p: &mut Self, end| {
            let errno = match end {
                // The futex was given to it.
                WaitEnd::Woken => return Ok(SyscallResult::Return(0)),
                WaitEnd::TimedOut => Errno::ETIMEDOUT,
                WaitEnd::Interrupted => Errno::ERESTARTNOINTR,
            };
            if let Some(queue) = p.pi_futexes.get_mut(&addr) {
                queue.retain(|(waiter, _)| !Arc::ptr_eq(waiter, &waiting));
                if queue.is_empty() {
                    p.pi_futexes.remove(&addr);
                }
            }
            Err(errno.into())
        };
        let block = Block::for_retry(waiter, deadline, Box::new(resume));
        Ok(SyscallResult::Block(block))
    }

    /// `FUTEX_UNLOCK_PI`: gives the futex at `addr`, which must be the
    /// thread's, to the oldest waiter, or to no one.
    pub(super) fn pi_unlock(&mut self, addr: u64) -> Result<SyscallResult, SysError> {
        if self.read_word(addr)? & TID_MASK != self.current_tid() {
            return Err(Errno::EPERM.into());
        }
        self.pi_pass_on(addr, 0)?;
        Ok(SyscallResult::Return(0))
    }

    /// Makes the oldest waiter the owner of the futex at `addr`, or no one,
    /// with `flags` in the word too.
    fn pi_pass_on(&mut self, addr: u64, flags: u32) -> Result<(), Errno> {
        // One that timed out or was interrupted is gone already. The next
        // owner cannot run before this returns, so the word is its in time.
        let mut queue = self.pi_futexes.remove(&addr).unwrap_or_default();
        let next = loop {
            match queue.pop_front() {
                Some((waiter, tid)) if waiter.wake() => break Some(tid),
                Some(_) => {}
                None => break None,
            }
        };
        let mut owner = next.unwrap_or(0) + flags;
        if !queue.is_empty() {
            owner |= WAITERS;
            self.pi_futexes.insert(addr, queue);
        }
        // Nothing changes the word of a futex that is owned but a thread
        // that marks it as it begins to wait, which runs locked, as this does.
        self.mm.write_user(addr, &owner.to_le_bytes())
    }

    /// Passes on what the thread `tid`, which has ended, still owns that
    /// others wait for.
    pub(super) fn pi_owner_died(&mut self, tid: Tid) {
        let waited_for: Vec<u64> = self.pi_futexes.keys().copied().collect();
        for addr in waited_for {
            if self
                .read_word(addr)
                .is_ok_and(|word| word & TID_MASK == tid)
            {
                // The word could be read, and is written if it still can be.
                let _ = self.pi_pass_on(addr, OWNER_DIED);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process};

    const LOCK: u64 = 6 | 128;
    const UNLOCK: u64 = 7 | 128;
    const TRYLOCK: u64 = 8 | 128;
    const LOCK2: u64 = 13 | 128;
    const REALTIME: u64 = 256;

    /// A process with `N` more threads, their IDs with the first's before
    /// them, and an address for a futex.
    fn threads<const N: usize>() -> (Process, Vec<Tid>, u64) {
        let (mut p, scratch) = process();
        let mut tids = vec![p.current_tid()];
        tids.extend((0..N).map(|_| p.add_thread(0)));
        // Not a page's first word.
        (p, tids, scratch + 8)
    }

    /// The futex call `op` by thread `tid`, blocked.
    fn waits(p: &mut Process, tid: Tid, addr: u64, op: u64) -> Block {
        p.switch_to(tid);
        match p.syscall(nr::FUTEX, [addr, op, 0, 0, 0, 0]) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected the call to block, got {other:?}"),
        }
    }

    /// The futex call `op` by thread `tid`.
    fn call(p: &mut Process, tid: Tid, addr: u64, op: u64) -> Result<SyscallResult, Errno> {
        p.switch_to(tid);
        p.syscall(nr::FUTEX, [addr, op, 0, 0, 0, 0])
            .map_err(|e| panic!("unsupported: {e:?}"))
    }

    fn finish(p: &mut Process, tid: Tid, block: &Block, end: WaitEnd) -> SyscallResult {
        p.switch_to(tid);
        p.finish_block(block, end)
    }

    #[test]
    fn a_free_futex_is_taken_and_given_up() {
        let (mut p, tids, addr) = threads::<1>();
        for op in [LOCK, LOCK2, TRYLOCK] {
            assert_eq!(
                call(&mut p, tids[0], addr, op),
                Ok(SyscallResult::Return(0))
            );
            assert_eq!(p.read_word(addr), Ok(tids[0]));
            assert_eq!(
                p.syscall(nr::FUTEX, [addr, LOCK, 0, 0, 0, 0]),
                err(Errno::EDEADLK)
            );
            p.switch_to(tids[1]);
            assert_eq!(
                p.syscall(nr::FUTEX, [addr, TRYLOCK, 0, 0, 0, 0]),
                err(Errno::EAGAIN)
            );
            assert_eq!(
                p.syscall(nr::FUTEX, [addr, UNLOCK, 0, 0, 0, 0]),
                err(Errno::EPERM)
            );
            assert_eq!(
                call(&mut p, tids[0], addr, UNLOCK),
                Ok(SyscallResult::Return(0))
            );
            assert_eq!(p.read_word(addr), Ok(0));
        }
    }

    #[test]
    fn waiters_own_it_in_the_order_they_came() {
        let (mut p, tids, addr) = threads::<2>();
        call(&mut p, tids[0], addr, LOCK).unwrap();
        let first = waits(&mut p, tids[1], addr, LOCK);
        assert_eq!(p.read_word(addr), Ok(tids[0] | WAITERS));
        let second = waits(&mut p, tids[2], addr, LOCK2);
        assert_eq!(p.read_word(addr), Ok(tids[0] | WAITERS));
        call(&mut p, tids[0], addr, UNLOCK).unwrap();
        assert_eq!(p.read_word(addr), Ok(tids[1] | WAITERS));
        let ended = [&first, &second].map(|b| b.waiter().ended());
        assert_eq!(ended, [Some(WaitEnd::Woken), None]);
        let done = finish(&mut p, tids[1], &first, WaitEnd::Woken);
        assert_eq!(done, SyscallResult::Return(0));
        call(&mut p, tids[1], addr, UNLOCK).unwrap();
        assert_eq!(p.read_word(addr), Ok(tids[2]));
        assert!(p.pi_futexes.is_empty());
        call(&mut p, tids[2], addr, UNLOCK).unwrap();
        assert_eq!(p.read_word(addr), Ok(0));
    }

    #[test]
    fn a_waiter_that_stops_waiting_is_passed_over() {
        let (mut p, tids, addr) = threads::<3>();
        call(&mut p, tids[0], addr, LOCK).unwrap();
        let late = waits(&mut p, tids[1], addr, LOCK);
        let cut = waits(&mut p, tids[2], addr, LOCK);
        let waiting = waits(&mut p, tids[3], addr, LOCK);
        late.waiter().timeout();
        cut.waiter().interrupt();
        // One has left the queue, and the other is about to.
        assert_eq!(
            finish(&mut p, tids[1], &late, WaitEnd::TimedOut),
            SyscallResult::Return(Errno::ETIMEDOUT.as_syscall_return())
        );
        call(&mut p, tids[0], addr, UNLOCK).unwrap();
        assert_eq!(p.read_word(addr), Ok(tids[3]));
        assert_eq!(waiting.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            finish(&mut p, tids[2], &cut, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTNOINTR.as_syscall_return())
        );
        // The last to leave takes the queue with it.
        let alone = waits(&mut p, tids[1], addr, LOCK);
        alone.waiter().timeout();
        finish(&mut p, tids[1], &alone, WaitEnd::TimedOut);
        assert!(p.pi_futexes.is_empty());
        // The word says someone waits, and no one does.
        call(&mut p, tids[3], addr, UNLOCK).unwrap();
        assert_eq!(p.read_word(addr), Ok(0));
    }

    #[test]
    fn a_time_limit_is_by_the_clock_the_call_names() {
        let (mut p, tids, addr) = threads::<1>();
        call(&mut p, tids[0], addr, LOCK).unwrap();
        let limit = addr + 16;
        p.switch_to(tids[1]);
        let hour = 3600;
        for (op, clock) in [
            (LOCK, libc::CLOCK_REALTIME),
            (LOCK2, crate::clock::CLOCK_MONOTONIC),
            (LOCK2 | REALTIME, libc::CLOCK_REALTIME),
        ] {
            let at = crate::clock::now(clock).as_secs() + hour;
            let at = [at.to_le_bytes(), [0; 8]].concat();
            p.mm.write_user(limit, &at).unwrap();
            let result = p.syscall(nr::FUTEX, [addr, op, 0, limit, 0, 0]);
            let Ok(SyscallResult::Block(block)) = result else {
                panic!("expected the call to block, got {result:?}");
            };
            let left = block.deadline().unwrap() - Instant::now();
            let hour = Duration::from_secs(hour);
            assert!(left <= hour && left > hour - Duration::from_secs(60));
        }
        // Linux takes the flag for no other of these.
        for op in [LOCK, UNLOCK, TRYLOCK] {
            let args = [addr, op | REALTIME, 0, 0, 0, 0];
            assert_eq!(p.syscall(nr::FUTEX, args), err(Errno::ENOSYS));
        }
    }

    #[test]
    fn an_owner_that_ends_leaves_it_to_a_waiter() {
        let (mut p, tids, addr) = threads::<1>();
        call(&mut p, tids[1], addr, LOCK).unwrap();
        let waiting = waits(&mut p, tids[0], addr, LOCK);
        p.switch_to(tids[1]);
        p.syscall(nr::EXIT, [0; 6]).unwrap();
        assert_eq!(p.read_word(addr), Ok(tids[0] | OWNER_DIED));
        assert_eq!(waiting.waiter().ended(), Some(WaitEnd::Woken));
        // With no one waiting it stays as it was, and no one can own it.
        p.mm.write_user(addr, &tids[1].to_le_bytes()).unwrap();
        p.switch_to(tids[0]);
        assert_eq!(
            p.syscall(nr::FUTEX, [addr, LOCK, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        // One marked so with no owner is free, and stays marked.
        p.mm.write_user(addr, &OWNER_DIED.to_le_bytes()).unwrap();
        p.pi_lock(addr, None, false).unwrap();
        assert_eq!(p.read_word(addr), Ok(tids[0] | OWNER_DIED));
    }

    #[test]
    fn a_word_that_is_not_one_is_refused() {
        let (mut p, _, addr) = threads::<0>();
        for op in [LOCK, UNLOCK, TRYLOCK, LOCK2] {
            for (at, errno) in [(addr + 2, Errno::EINVAL), (0x1000, Errno::EFAULT)] {
                assert_eq!(p.syscall(nr::FUTEX, [at, op, 0, 0, 0, 0]), err(errno));
            }
        }
    }
}
