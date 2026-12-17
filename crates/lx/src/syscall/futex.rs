//! `futex`: waiting on and waking a word of memory.
//!
//! A wait checks the word and queues the thread while the process is
//! locked, so a wake from another thread, which also runs locked, either
//! comes before (and the value check fails) or finds the waiter queued.
//! Futexes are keyed by address: a process's threads share one address
//! space, and shared futexes between processes do not exist yet.

use super::thread::FutexWait;
use super::{SysError, SyscallResult};
use crate::clock::Deadline;
use crate::errno::Errno;
use crate::process::Process;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE_FLAG: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;

impl Process {
    pub(super) fn sys_futex(
        &mut self,
        addr: u64,
        op: u64,
        val: u64,
        timeout: u64,
        addr2: u64,
        val3: u64,
    ) -> Result<SyscallResult, SysError> {
        let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;
        if realtime && cmd != FUTEX_WAIT_BITSET {
            return Err(Errno::ENOSYS.into());
        }
        match cmd {
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                if cmd == FUTEX_WAKE_BITSET && val3 & 0xffff_ffff == 0 {
                    return Err(Errno::EINVAL.into());
                }
                // Linux checks only the alignment here.
                if !addr.is_multiple_of(4) {
                    return Err(Errno::EINVAL.into());
                }
                let bitset = if cmd == FUTEX_WAKE {
                    u32::MAX
                } else {
                    low_word(val3)
                };
                let count = low_word(val).cast_signed();
                Ok(SyscallResult::Return(self.futex_wake(addr, count, bitset)))
            }
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                if cmd == FUTEX_WAIT_BITSET && val3 & 0xffff_ffff == 0 {
                    return Err(Errno::EINVAL.into());
                }
                let deadline = if timeout == 0 {
                    None
                } else {
                    let at = self.read_timespec(timeout)?;
                    Some(match (cmd, realtime) {
                        (FUTEX_WAIT, _) => Deadline::After(at),
                        (_, true) => Deadline::At {
                            clock: libc::CLOCK_REALTIME,
                            time: at,
                        },
                        _ => Deadline::At {
                            clock: crate::clock::CLOCK_MONOTONIC,
                            time: at,
                        },
                    })
                };
                if !addr.is_multiple_of(4) {
                    return Err(Errno::EINVAL.into());
                }
                let wait = FutexWait {
                    addr,
                    val: low_word(val),
                    bitset: if cmd == FUTEX_WAIT {
                        u32::MAX
                    } else {
                        low_word(val3)
                    },
                    timed: deadline.is_some(),
                };
                // A deadline too far away to represent never comes.
                Ok(self.futex_wait(wait, deadline.and_then(Deadline::instant))?)
            }
            FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
                // The fourth argument is a count here, not a pointer.
                let (wake, requeue) =
                    (low_word(val).cast_signed(), low_word(timeout).cast_signed());
                let (Ok(wake), Ok(requeue)) = (u32::try_from(wake), u32::try_from(requeue)) else {
                    return Err(Errno::EINVAL.into());
                };
                if !addr.is_multiple_of(4) || !addr2.is_multiple_of(4) {
                    return Err(Errno::EINVAL.into());
                }
                if cmd == FUTEX_CMP_REQUEUE {
                    let mut word = [0u8; 4];
                    self.mm.read_user(addr, &mut word)?;
                    if u32::from_le_bytes(word) != low_word(val3) {
                        return Err(Errno::EAGAIN.into());
                    }
                }
                Ok(SyscallResult::Return(
                    self.futex_requeue(addr, addr2, wake, requeue),
                ))
            }
            _ => Err(SysError::Unsupported(format!("futex operation {cmd}"))),
        }
    }
}

/// The low 32 bits of an argument the kernel reads as a 32-bit value.
fn low_word(value: u64) -> u32 {
    (value & 0xffff_ffff) as u32
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::clock;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret, run_blocking};
    use crate::syscall::{Block, SyscallError};
    use crate::wait::WaitEnd;

    const PRIVATE_WAIT: u64 = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
    const PRIVATE_WAKE: u64 = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;

    /// The block a call returned.
    fn blocked(result: Result<SyscallResult, SyscallError>) -> Block {
        match result {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected the call to block, got {other:?}"),
        }
    }

    /// Runs a call as the runtime does: when it blocks, waits it out with
    /// nobody to wake it, then finishes it.
    fn run(p: &mut Process, args: [u64; 6]) -> Result<SyscallResult, SyscallError> {
        run_blocking(p, nr::FUTEX, args)
    }

    #[test]
    fn wakes_find_no_waiters() {
        let (mut p, scratch) = process();
        let wake = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, wake, i32::MAX as u64, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch + 2, wake, 1, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, FUTEX_WAKE_BITSET, 1, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(
                nr::FUTEX,
                [scratch, FUTEX_WAKE | FUTEX_CLOCK_REALTIME, 1, 0, 0, 0]
            ),
            err(Errno::ENOSYS)
        );
    }

    #[test]
    fn waits_check_the_value_first() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &7u32.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 8, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [0x10, PRIVATE_WAIT, 7, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch + 1, PRIVATE_WAIT, 7, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        let block = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, 0, 0, 0]));
        assert_eq!(block.deadline(), None, "no timeout");
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, 6, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("futex operation 6".into()))
        );
    }

    #[test]
    fn timed_waits_go_on_through_restart_syscall() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &7u32.to_le_bytes()).unwrap();
        let ts = scratch + 64;
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&10i64.to_le_bytes());
        p.mm.write_user(ts, &bytes).unwrap();
        let block = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]));
        let until = block.deadline();
        assert!(until.is_some());
        assert_eq!(
            p.finish_block(&block, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTART_RESTARTBLOCK.as_syscall_return())
        );
        assert!(p.futexes.is_empty());
        // The restart waits until the same deadline, not 10s more.
        let again = blocked(p.syscall(nr::RESTART_SYSCALL, [0; 6]));
        assert_eq!(again.deadline(), until);
        assert_eq!(p.futex_wake(scratch, 1, u32::MAX), 1, "queued as before");
        assert_eq!(
            p.finish_block(&again, WaitEnd::Woken),
            SyscallResult::Return(0)
        );
        // It checks the word again first.
        let block = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]));
        p.finish_block(&block, WaitEnd::Interrupted);
        p.mm.write_user(scratch, &8u32.to_le_bytes()).unwrap();
        assert_eq!(p.syscall(nr::RESTART_SYSCALL, [0; 6]), err(Errno::EAGAIN));
    }

    #[test]
    fn waits_time_out() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &7u32.to_le_bytes()).unwrap();
        let ts = scratch + 64;
        let write_ts = |p: &mut Process, sec: i64, nsec: i64| {
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&sec.to_le_bytes());
            bytes[8..].copy_from_slice(&nsec.to_le_bytes());
            p.mm.write_user(ts, &bytes).unwrap();
        };

        write_ts(&mut p, 0, 20_000_000);
        let start = Instant::now();
        assert_eq!(
            run(&mut p, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]),
            err(Errno::ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));

        // Absolute deadlines: one in the past returns at once.
        let now = clock::now(clock::CLOCK_MONOTONIC);
        write_ts(&mut p, i64::try_from(now.as_secs()).unwrap() - 1, 0);
        let start = Instant::now();
        let bitset = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
        assert_eq!(
            run(&mut p, [scratch, bitset, 7, ts, 0, u64::MAX]),
            err(Errno::ETIMEDOUT)
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        let realtime = bitset | FUTEX_CLOCK_REALTIME;
        let soon = clock::now(libc::CLOCK_REALTIME) + Duration::from_millis(20);
        write_ts(
            &mut p,
            i64::try_from(soon.as_secs()).unwrap(),
            i64::from(soon.subsec_nanos()),
        );
        let start = Instant::now();
        assert_eq!(
            run(&mut p, [scratch, realtime, 7, ts, 0, u64::MAX]),
            err(Errno::ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(10));

        write_ts(&mut p, 0, 1_000_000_000);
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]),
            err(Errno::EINVAL)
        );
        write_ts(&mut p, -1, 0);
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, bitset, 7, ts, 0, 0]),
            err(Errno::EINVAL),
            "empty bitset"
        );
    }

    #[test]
    fn wakes_take_waiters_in_order_and_respect_bitsets() {
        let (mut p, scratch) = process();
        let bitset_wait = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
        let wake_bitset = FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG;
        let first = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 0, 0, 0, 0]));
        let only_bit_2 = blocked(p.syscall(nr::FUTEX, [scratch, bitset_wait, 0, 0, 0, 0b10]));
        let third = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 0, 0, 0, 0]));
        let elsewhere = blocked(p.syscall(nr::FUTEX, [scratch + 4, PRIVATE_WAIT, 0, 0, 0, 0]));

        // A wake for bit 1 skips the waiter that wants only bit 2.
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, wake_bitset, 2, 0, 0, 0b01]),
            ret(2)
        );
        assert_eq!(first.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(third.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(only_bit_2.waiter().ended(), None);
        // A count of 0 still wakes one, as on Linux.
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAKE, 0, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(only_bit_2.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAKE, 1, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(elsewhere.waiter().ended(), None, "another address");
        for block in [first, only_bit_2, third] {
            assert_eq!(
                p.finish_block(&block, WaitEnd::Woken),
                SyscallResult::Return(0)
            );
        }
    }

    #[test]
    fn requeue_wakes_some_and_moves_the_rest_in_order() {
        let (mut p, scratch) = process();
        let (cond, mutex) = (scratch, scratch + 4);
        let cmp_requeue = FUTEX_CMP_REQUEUE | FUTEX_PRIVATE_FLAG;
        let waiters: Vec<Block> = (0..4)
            .map(|_| blocked(p.syscall(nr::FUTEX, [cond, PRIVATE_WAIT, 0, 0, 0, 0])))
            .collect();
        // The condition's value changed: nothing happens.
        assert_eq!(
            p.syscall(nr::FUTEX, [cond, cmp_requeue, 1, 2, mutex, 9]),
            err(Errno::EAGAIN)
        );
        // Wake one, move two, leave one.
        assert_eq!(
            p.syscall(nr::FUTEX, [cond, cmp_requeue, 1, 2, mutex, 0]),
            ret(3)
        );
        let ended: Vec<_> = waiters.iter().map(|b| b.waiter().ended()).collect();
        assert_eq!(ended, [Some(WaitEnd::Woken), None, None, None]);
        // The moved ones now wake through the mutex, oldest first.
        assert_eq!(
            p.syscall(nr::FUTEX, [mutex, PRIVATE_WAKE, 1, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(waiters[1].waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(waiters[2].waiter().ended(), None);
        // A moved waiter that times out leaves its new queue.
        assert_eq!(
            waiters[2].waiter().wait(Some(Instant::now())),
            WaitEnd::TimedOut
        );
        assert_eq!(
            p.finish_block(&waiters[2], WaitEnd::TimedOut),
            SyscallResult::Return(Errno::ETIMEDOUT.as_syscall_return())
        );
        assert!(!p.futexes.contains_key(&mutex));
        // Plain FUTEX_REQUEUE does not compare; a count of 0 wakes none.
        let requeue = FUTEX_REQUEUE | FUTEX_PRIVATE_FLAG;
        assert_eq!(
            p.syscall(nr::FUTEX, [cond, requeue, 0, 1, mutex, 0]),
            ret(1)
        );
        assert_eq!(waiters[3].waiter().ended(), None, "moved, not woken");
        assert_eq!(
            p.syscall(nr::FUTEX, [cond, requeue, 1, 1, mutex, 0]),
            ret(0),
            "empty"
        );
        for bad in [
            [cond, requeue, u64::from(u32::MAX), 0, mutex, 0],
            [cond, requeue, 0, 0, mutex + 2, 0],
        ] {
            assert_eq!(p.syscall(nr::FUTEX, bad), err(Errno::EINVAL));
        }
    }

    #[test]
    fn waiters_that_ended_are_not_counted() {
        let (mut p, scratch) = process();
        let late = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 0, 0, 0, 0]));
        let waiting = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 0, 0, 0, 0]));
        // The first waiter's deadline passes before anyone wakes it.
        assert_eq!(late.waiter().wait(Some(Instant::now())), WaitEnd::TimedOut);
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAKE, 1, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(waiting.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            p.finish_block(&late, WaitEnd::TimedOut),
            SyscallResult::Return(Errno::ETIMEDOUT.as_syscall_return())
        );
        // Interrupted waiters leave the queue too, to run again after a
        // handler with SA_RESTART.
        let interrupted = blocked(p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 0, 0, 0, 0]));
        p.interrupt_all();
        assert_eq!(interrupted.waiter().wait(None), WaitEnd::Interrupted);
        assert_eq!(
            p.finish_block(&interrupted, WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
        assert!(p.futexes.is_empty(), "no queue is left behind");
    }
}
