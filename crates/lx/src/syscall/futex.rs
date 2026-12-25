//! `futex`: waiting on and waking a word of memory.
//!
//! A wait checks the word and queues the thread while the process is
//! locked, so a wake from another thread, which also runs locked, either
//! comes before (and the value check fails) or finds the waiter queued.
//! Most futexes are keyed by address, as a process's threads share one
//! address space. One in a shared mapping (`MAP_SHARED`) without
//! `FUTEX_PRIVATE_FLAG` is keyed as Linux keys it, by the file and the
//! offset in it, and its waiters queue in the kernel, so any process that
//! maps the file, or the runtime, can wake them. A wait on one checks the
//! word under the kernel's lock on those queues instead.

use std::sync::Arc;

use super::thread::{FutexWait, wake_futex_queue};
use super::{SysError, SyscallResult};
use crate::clock::Deadline;
use crate::errno::Errno;
use crate::kernel::SharedFutex;
use crate::process::Process;
use crate::vma::Backing;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_LOCK_PI: u64 = 6;
const FUTEX_UNLOCK_PI: u64 = 7;
const FUTEX_TRYLOCK_PI: u64 = 8;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_LOCK_PI2: u64 = 13;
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
        let shared = if op & FUTEX_PRIVATE_FLAG == 0 {
            self.shared_futex(addr)
        } else {
            None
        };
        let realtime = op & FUTEX_CLOCK_REALTIME != 0;
        if realtime && ![FUTEX_WAIT_BITSET, FUTEX_LOCK_PI2].contains(&cmd) {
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
                let woken = match shared {
                    Some(key) => {
                        let kernel = Arc::clone(self.kernel());
                        wake_futex_queue(&mut *kernel.shared_futexes(), &key, count, bitset)
                    }
                    None => self.futex_wake(addr, count, bitset),
                };
                Ok(SyscallResult::Return(woken))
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
                    shared,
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
                if shared.is_some()
                    || (op & FUTEX_PRIVATE_FLAG == 0 && self.shared_futex(addr2).is_some())
                {
                    return Err(SysError::Unsupported(
                        "requeueing a futex in a shared mapping".into(),
                    ));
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
            FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_TRYLOCK_PI | FUTEX_UNLOCK_PI => {
                if !addr.is_multiple_of(4) {
                    return Err(Errno::EINVAL.into());
                }
                if shared.is_some() {
                    return Err(SysError::Unsupported(
                        "owning a futex in a shared mapping".into(),
                    ));
                }
                if cmd == FUTEX_UNLOCK_PI {
                    return self.pi_unlock(addr);
                }
                let tries = cmd == FUTEX_TRYLOCK_PI;
                // Only the newer call can use a clock no one sets.
                let clock = if realtime || cmd == FUTEX_LOCK_PI {
                    libc::CLOCK_REALTIME
                } else {
                    crate::clock::CLOCK_MONOTONIC
                };
                let deadline = if timeout == 0 || tries {
                    None
                } else {
                    let time = self.read_timespec(timeout)?;
                    Deadline::At { clock, time }.instant()
                };
                self.pi_lock(addr, deadline, tries)
            }
            _ => Err(SysError::Unsupported(format!("futex operation {cmd}"))),
        }
    }
}

impl Process {
    /// The shared futex at `addr`, if it is a word of a shared mapping:
    /// keyed by the file and the offset in it, as every process mapping the
    /// file sees it.
    fn shared_futex(&self, addr: u64) -> Option<SharedFutex> {
        let vma = self.mm.vma_at(addr)?;
        let Backing::Shared { window, offset, .. } = &vma.backing else {
            return None;
        };
        Some(SharedFutex {
            file: window.file().identity(),
            offset: offset + (addr - vma.start),
        })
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
    use crate::fs::testing::TempDir;
    use crate::fs::{OpenFile, OpenFlags, Resolved};
    use crate::kernel::Kernel;
    use crate::process::Identity;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, process_of, ret, run_blocking};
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

    const SHARED: u64 = 0x01; // MAP_SHARED
    const RW: u64 = 0x3;

    /// Two processes of one kernel, each mapping two pages of one file
    /// shared, from its second page: the processes and where each mapped it.
    fn sharing() -> (Arc<Kernel>, [(Process, u64); 2], TempDir) {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("data"), [0u8; 3 * 4096]).unwrap();
        let kernel = Kernel::new();
        let share = |pid| {
            let (mut p, _) = process_of(&kernel, Identity { pid, ..IDS }, dir.path());
            let resolved = Resolved {
                guest: b"/data".to_vec(),
                host: dir.path().join("data"),
                kept: None,
            };
            let file = OpenFile::open(&resolved, OpenFlags(OpenFlags::RDWR), 0).unwrap();
            let fd = p.fds.insert(Arc::new(file.into()), false).unwrap();
            let args = [0, 2 * 4096, RW, SHARED, fd as u64, 4096];
            let Ok(SyscallResult::Return(addr)) = p.syscall(nr::MMAP, args) else {
                panic!("mmap failed");
            };
            (p, addr)
        };
        let pair = [share(1000), share(1001)];
        (kernel, pair, dir)
    }

    #[test]
    fn a_futex_in_a_shared_mapping_is_its_file_and_offset() {
        let (_kernel, [(a, at_a), (b, at_b)], _dir) = sharing();
        let key = a.shared_futex(at_a + 4096 + 8).unwrap();
        assert_eq!(key.offset, 2 * 4096 + 8);
        assert_eq!(b.shared_futex(at_b + 4096 + 8), Some(key));
        assert_eq!(
            b.shared_futex(at_b),
            Some(SharedFutex {
                offset: 4096,
                ..key
            })
        );
        // Private memory, and no memory, have no shared futex.
        let (p, scratch) = process();
        assert_eq!(p.shared_futex(scratch), None);
        assert_eq!(p.shared_futex(0x10), None);
    }

    #[test]
    fn a_shared_futex_wakes_from_another_process() {
        let (kernel, [(mut a, at_a), (mut b, at_b)], _dir) = sharing();
        let first = blocked(a.syscall(nr::FUTEX, [at_a + 8, FUTEX_WAIT, 0, 0, 0, 0]));
        // A second waiter wants only bit 1.
        let bitset = [at_a + 8, FUTEX_WAIT_BITSET, 0, 0, 0, 2];
        let second = blocked(a.syscall(nr::FUTEX, bitset));
        // Another word, and the word's private futex, have no waiters.
        assert_eq!(
            b.syscall(nr::FUTEX, [at_b + 12, FUTEX_WAKE, 9, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            b.syscall(nr::FUTEX, [at_b + 8, PRIVATE_WAKE, 9, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            a.syscall(nr::FUTEX, [at_a + 8, PRIVATE_WAKE, 9, 0, 0, 0]),
            ret(0)
        );
        // A wake for bit 0 only finds the first.
        let wake = [at_b + 8, FUTEX_WAKE_BITSET, 9, 0, 0, 1];
        assert_eq!(b.syscall(nr::FUTEX, wake), ret(1));
        assert_eq!(first.waiter().ended(), Some(WaitEnd::Woken));
        assert_eq!(
            a.finish_block(&first, WaitEnd::Woken),
            SyscallResult::Return(0)
        );
        assert_eq!(second.waiter().ended(), None);
        // The runtime wakes the rest.
        let key = a.shared_futex(at_a + 8).unwrap();
        assert_eq!(kernel.wake_shared_futex(key), 1);
        assert_eq!(second.waiter().ended(), Some(WaitEnd::Woken));
        assert!(kernel.shared_futexes().is_empty());
        assert_eq!(kernel.wake_shared_futex(key), 0);
    }

    #[test]
    fn a_private_wait_on_a_shared_mapping_is_the_processs_own() {
        let (kernel, [(mut a, at_a), (mut b, at_b)], _dir) = sharing();
        let block = blocked(a.syscall(nr::FUTEX, [at_a, PRIVATE_WAIT, 0, 0, 0, 0]));
        assert!(kernel.shared_futexes().is_empty());
        assert_eq!(b.syscall(nr::FUTEX, [at_b, FUTEX_WAKE, 1, 0, 0, 0]), ret(0));
        assert_eq!(
            a.syscall(nr::FUTEX, [at_a, PRIVATE_WAKE, 1, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn a_shared_wait_that_ends_unwoken_leaves_the_queue() {
        let (kernel, [(mut a, at_a), _], _dir) = sharing();
        let key = a.shared_futex(at_a).unwrap();
        let wait = [at_a, FUTEX_WAIT, 0, 0, 0, 0];
        let gone = blocked(a.syscall(nr::FUTEX, wait));
        let kept = blocked(a.syscall(nr::FUTEX, wait));
        assert!(gone.waiter().wake());
        let _ = a.finish_block(&gone, WaitEnd::TimedOut);
        // The other stays, for a wake to find.
        assert_eq!(kernel.wake_shared_futex(key), 1);
        assert_eq!(kept.waiter().ended(), Some(WaitEnd::Woken));
        let cut = blocked(a.syscall(nr::FUTEX, wait));
        let _ = a.finish_block(&cut, WaitEnd::Interrupted);
        assert!(kernel.shared_futexes().is_empty());
        // A private waiter on the same address is not the shared one.
        let private = blocked(a.syscall(nr::FUTEX, [at_a, PRIVATE_WAIT, 0, 0, 0, 0]));
        let shared = blocked(a.syscall(nr::FUTEX, wait));
        let _ = a.finish_block(&private, WaitEnd::TimedOut);
        assert_eq!(kernel.shared_futexes()[&key].len(), 1);
        assert_eq!(kernel.wake_shared_futex(key), 1);
        assert_eq!(shared.waiter().ended(), Some(WaitEnd::Woken));
    }

    #[test]
    fn a_shared_wait_checks_the_word() {
        let (kernel, [(mut a, at_a), (mut b, at_b)], _dir) = sharing();
        b.mm.write_user(at_b, &5u32.to_le_bytes()).unwrap();
        assert_eq!(
            a.syscall(nr::FUTEX, [at_a, FUTEX_WAIT, 0, 0, 0, 0]),
            err(Errno::EAGAIN)
        );
        assert!(kernel.shared_futexes().is_empty());
    }

    #[test]
    fn private_futexes_in_a_shared_mapping_are_requeued() {
        let (kernel, [(mut a, at_a), _], _dir) = sharing();
        let block = blocked(a.syscall(nr::FUTEX, [at_a, PRIVATE_WAIT, 0, 0, 0, 0]));
        let requeue = FUTEX_REQUEUE | FUTEX_PRIVATE_FLAG;
        assert_eq!(
            a.syscall(nr::FUTEX, [at_a, requeue, 0, 1, at_a + 4, 0]),
            ret(1)
        );
        assert_eq!(
            a.syscall(nr::FUTEX, [at_a + 4, PRIVATE_WAKE, 1, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Woken));
        assert!(kernel.shared_futexes().is_empty());
    }

    #[test]
    fn shared_futexes_are_not_requeued() {
        let (_kernel, [(mut a, at_a), _], _dir) = sharing();
        // Neither from nor to a shared futex.
        for (from, to) in [(at_a, at_a + 4), (at_a + 4096 * 4, at_a)] {
            let requeue = a.syscall(nr::FUTEX, [from, FUTEX_REQUEUE, 1, 1, to, 0]);
            assert!(
                matches!(requeue, Err(SyscallError::Unsupported(_))),
                "{requeue:?}"
            );
        }
    }

    #[test]
    fn shared_futexes_are_not_owned() {
        let (_kernel, [(mut a, at_a), _], _dir) = sharing();
        for op in [
            FUTEX_LOCK_PI,
            FUTEX_LOCK_PI2,
            FUTEX_TRYLOCK_PI,
            FUTEX_UNLOCK_PI,
        ] {
            let owned = a.syscall(nr::FUTEX, [at_a, op, 0, 0, 0, 0]);
            assert!(
                matches!(owned, Err(SyscallError::Unsupported(_))),
                "{owned:?}"
            );
        }
        // Private to the process, it can be, in shared memory too.
        let lock = [at_a, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, 0, 0, 0];
        assert_eq!(a.syscall(nr::FUTEX, lock), ret(0));
        let word = &mut [0; 4];
        a.mm.read_user(at_a, word).unwrap();
        assert_eq!(u32::from_le_bytes(*word), a.current_tid());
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
            p.syscall(nr::FUTEX, [scratch, 5, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("futex operation 5".into()))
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
