//! `futex`, for a process with one thread.
//!
//! With no other thread, nothing waits on a futex and nothing can change
//! one while the caller sleeps: a wake finds no waiters, and a wait either
//! fails because the value differs or sleeps until its timeout. A wait with
//! no timeout would hang forever, so it is reported as unsupported until
//! threads exist.

use std::time::{Duration, Instant, SystemTime};

use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::process::Process;

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE_FLAG: u64 = 128;
const FUTEX_CLOCK_REALTIME: u64 = 256;
const NSEC_PER_SEC: u64 = 1_000_000_000;

/// When a wait ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deadline {
    /// After this long (`FUTEX_WAIT`'s timeout is relative).
    After(Duration),
    /// At this `CLOCK_MONOTONIC` time (`FUTEX_WAIT_BITSET`).
    Monotonic(Duration),
    /// At this `CLOCK_REALTIME` time (with `FUTEX_CLOCK_REALTIME`).
    Realtime(Duration),
}

impl Deadline {
    /// How long from now until the deadline.
    fn remaining(self) -> Duration {
        match self {
            Self::After(d) => d,
            Self::Monotonic(at) => at.saturating_sub(monotonic_now()),
            Self::Realtime(at) => at.saturating_sub(
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default(),
            ),
        }
    }
}

/// The time on the clock the guest's `CLOCK_MONOTONIC` reads.
fn monotonic_now() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer; this clock always exists.
    unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut ts) };
    Duration::new(
        u64::try_from(ts.tv_sec).unwrap_or(0),
        u32::try_from(ts.tv_nsec).unwrap_or(0),
    )
}

impl Process {
    pub(super) fn sys_futex(
        &mut self,
        addr: u64,
        op: u64,
        val: u64,
        timeout: u64,
        val3: u64,
    ) -> SysResult {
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
                Ok(0)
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
                        (_, true) => Deadline::Realtime(at),
                        _ => Deadline::Monotonic(at),
                    })
                };
                if !addr.is_multiple_of(4) {
                    return Err(Errno::EINVAL.into());
                }
                let mut word = [0u8; 4];
                self.mm.read_user(addr, &mut word)?;
                if u64::from(u32::from_le_bytes(word)) != val & 0xffff_ffff {
                    return Err(Errno::EAGAIN.into());
                }
                let Some(deadline) = deadline else {
                    return Err(SysError::Unsupported(
                        "futex wait with no timeout and no other thread to wake it".into(),
                    ));
                };
                sleep_until(deadline);
                Err(Errno::ETIMEDOUT.into())
            }
            _ => Err(SysError::Unsupported(format!("futex operation {cmd}"))),
        }
    }

    /// Reads a `struct timespec`, which must be valid and not negative.
    fn read_timespec(&mut self, addr: u64) -> Result<Duration, Errno> {
        let mut ts = [0u8; 16];
        self.mm.read_user(addr, &mut ts)?;
        let sec = i64::from_le_bytes(ts[..8].try_into().expect("8 bytes"));
        let nsec = i64::from_le_bytes(ts[8..].try_into().expect("8 bytes"));
        let sec = u64::try_from(sec).map_err(|_| Errno::EINVAL)?;
        let nsec = u64::try_from(nsec)
            .ok()
            .filter(|&n| n < NSEC_PER_SEC)
            .ok_or(Errno::EINVAL)?;
        Ok(Duration::from_secs(sec) + Duration::from_nanos(nsec))
    }
}

/// Sleeps until `deadline`, through spurious early wakeups.
fn sleep_until(deadline: Deadline) {
    let end = Instant::now().checked_add(deadline.remaining());
    loop {
        let left = end.map_or(Duration::MAX, |end| {
            end.saturating_duration_since(Instant::now())
        });
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    const PRIVATE_WAIT: u64 = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;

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
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, 0, 0, 0]),
            Err(SyscallError::Unsupported(
                "futex wait with no timeout and no other thread to wake it".into()
            ))
        );
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, 5, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("futex operation 5".into()))
        );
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
            p.syscall(nr::FUTEX, [scratch, PRIVATE_WAIT, 7, ts, 0, 0]),
            err(Errno::ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));

        // Absolute deadlines: one in the past returns at once.
        let now = monotonic_now();
        write_ts(&mut p, i64::try_from(now.as_secs()).unwrap() - 1, 0);
        let start = Instant::now();
        let bitset = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG;
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, bitset, 7, ts, 0, u64::MAX]),
            err(Errno::ETIMEDOUT)
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        let realtime = bitset | FUTEX_CLOCK_REALTIME;
        let soon = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            + Duration::from_millis(20);
        write_ts(
            &mut p,
            i64::try_from(soon.as_secs()).unwrap(),
            i64::from(soon.subsec_nanos()),
        );
        let start = Instant::now();
        assert_eq!(
            p.syscall(nr::FUTEX, [scratch, realtime, 7, ts, 0, u64::MAX]),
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
}
