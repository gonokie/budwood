//! Resource limits and usage: `prlimit64`, `getrlimit`, `setrlimit` and
//! `getrusage`.

use super::SysResult;
use crate::errno::Errno;
use crate::fs::MAX_FDS;
use crate::layout::STACK_SIZE;
use crate::process::Process;

/// `getrusage`'s `who`.
const RUSAGE_SELF: u64 = 0;
const RUSAGE_CHILDREN: u64 = (-1i64).cast_unsigned();
const RUSAGE_THREAD: u64 = 1;
/// The size of `struct rusage`: two `timeval`s, then 14 longs.
const RUSAGE_SIZE: usize = 144;

/// `RLIM_INFINITY`.
const INFINITY: u64 = u64::MAX;

const RLIMIT_STACK: usize = 3;
const RLIMIT_CORE: usize = 4;
const RLIMIT_NOFILE: usize = 7;
const RLIMIT_MEMLOCK: usize = 8;
const RLIMIT_NICE: usize = 13;
const RLIMIT_RTPRIO: usize = 14;
/// `RLIM_NLIMITS`.
const COUNT: usize = 16;

/// One limit: soft (`rlim_cur`) and hard (`rlim_max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limit {
    /// What the kernel enforces.
    soft: u64,
    /// The ceiling for the soft limit.
    hard: u64,
}

impl Limit {
    const UNLIMITED: Self = Self {
        soft: INFINITY,
        hard: INFINITY,
    };

    fn decode(bytes: [u8; 16]) -> Self {
        let (soft, hard) = bytes.split_at(8);
        Self {
            soft: u64::from_le_bytes(soft.try_into().expect("8 bytes")),
            hard: u64::from_le_bytes(hard.try_into().expect("8 bytes")),
        }
    }

    fn encode(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.soft.to_le_bytes());
        out[8..].copy_from_slice(&self.hard.to_le_bytes());
        out
    }
}

/// A process's resource limits, starting from what Android's init gives
/// its children: Linux's defaults, with as many descriptors as the runtime
/// allows.
#[derive(Debug, Clone)]
pub(crate) struct Limits([Limit; COUNT]);

impl Default for Limits {
    fn default() -> Self {
        let mut limits = [Limit::UNLIMITED; COUNT];
        limits[RLIMIT_STACK].soft = STACK_SIZE;
        limits[RLIMIT_CORE].soft = 0;
        let fds = u64::try_from(MAX_FDS).expect("small");
        limits[RLIMIT_NOFILE] = Limit {
            soft: fds,
            hard: fds,
        };
        let memlock = 64 << 10;
        limits[RLIMIT_MEMLOCK] = Limit {
            soft: memlock,
            hard: memlock,
        };
        limits[RLIMIT_NICE] = Limit { soft: 0, hard: 0 };
        limits[RLIMIT_RTPRIO] = Limit { soft: 0, hard: 0 };
        Self(limits)
    }
}

impl Limits {
    /// The soft `RLIMIT_NOFILE`: how many descriptors may be open.
    pub(crate) fn open_files(&self) -> u64 {
        self.0[RLIMIT_NOFILE].soft
    }

    /// Whether the soft `RLIMIT_NICE` lets a nice value be lowered to
    /// `nice`: it holds 20 less the lowest (`can_nice`).
    pub(crate) fn allow_nice(&self, nice: i32) -> bool {
        u64::try_from(20 - nice).is_ok_and(|least| least <= self.0[RLIMIT_NICE].soft)
    }

    /// The soft `RLIMIT_RTPRIO`: the highest real-time priority to be had
    /// without privilege.
    pub(crate) fn real_time_priority(&self) -> u64 {
        self.0[RLIMIT_RTPRIO].soft
    }

    /// The soft `RLIMIT_MEMLOCK`: how many bytes may be locked.
    pub(crate) fn locked_memory(&self) -> u64 {
        self.0[RLIMIT_MEMLOCK].soft
    }
}

impl Process {
    /// `getrusage(who, usage)`: CPU time, all of it as user time, and the most
    /// memory the process had. Nothing gathers what children used. The other
    /// fields are 0.
    pub(super) fn sys_getrusage(&mut self, who: u64, usage: u64) -> SysResult {
        let time = self.cpu_time();
        time.count();
        let used = match who {
            RUSAGE_SELF => time.process(),
            RUSAGE_THREAD => time.thread(),
            RUSAGE_CHILDREN => std::time::Duration::ZERO,
            _ => return Err(Errno::EINVAL.into()),
        };
        let most = if who == RUSAGE_CHILDREN {
            0
        } else {
            self.mm.peak_resident_bytes()
        };
        self.mm.write_user(usage, &encode_rusage(used, most))?;
        Ok(0)
    }

    /// Sets limit `resource` (an `RLIMIT_*`) whatever it was, as Android's
    /// init sets a service's before starting it. Fails with `EINVAL` if
    /// there is no such limit or `soft` is above `hard`. Descriptors stay
    /// within what the runtime can hold.
    pub fn set_limit(&mut self, resource: usize, soft: u64, hard: u64) -> Result<(), Errno> {
        if resource >= COUNT || soft > hard {
            return Err(Errno::EINVAL);
        }
        let most = if resource == RLIMIT_NOFILE {
            u64::try_from(MAX_FDS).expect("small")
        } else {
            INFINITY
        };
        self.limits.0[resource] = Limit {
            soft: soft.min(most),
            hard: hard.min(most),
        };
        Ok(())
    }

    pub(super) fn sys_prlimit64(
        &mut self,
        pid: u64,
        resource: u64,
        new: u64,
        old: u64,
    ) -> SysResult {
        // Linux checks the resource before looking for the process.
        let index = usize::try_from(resource)
            .ok()
            .filter(|&r| r < COUNT)
            .ok_or(Errno::EINVAL)?;
        self.check_self(pid)?;
        let replacement = if new == 0 {
            None
        } else {
            let mut bytes = [0u8; 16];
            self.mm.read_user(new, &mut bytes)?;
            let limit = Limit::decode(bytes);
            if limit.soft > limit.hard {
                return Err(Errno::EINVAL.into());
            }
            let current = self.limits.0[index];
            // Raising a hard limit takes CAP_SYS_RESOURCE, which only root has.
            if limit.hard > current.hard
                && !self.credentials().capable(crate::creds::cap::SYS_RESOURCE)
            {
                return Err(Errno::EPERM.into());
            }
            // The runtime cannot hold more descriptors than this.
            if index == RLIMIT_NOFILE && limit.hard > u64::try_from(MAX_FDS).expect("small") {
                return Err(Errno::EPERM.into());
            }
            Some(limit)
        };
        if old != 0 {
            self.mm.write_user(old, &self.limits.0[index].encode())?;
        }
        if let Some(limit) = replacement {
            self.limits.0[index] = limit;
        }
        Ok(0)
    }
}

/// A `struct rusage` with `user` as its user time, `most` bytes of memory at
/// most, and nothing else.
fn encode_rusage(user: std::time::Duration, most: u64) -> [u8; RUSAGE_SIZE] {
    let mut out = [0u8; RUSAGE_SIZE];
    out[0..8].copy_from_slice(&user.as_secs().to_le_bytes());
    out[8..16].copy_from_slice(&u64::from(user.subsec_micros()).to_le_bytes());
    out[32..40].copy_from_slice(&(most / 1024).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    fn read_limit(p: &mut Process, addr: u64) -> Limit {
        let mut bytes = [0u8; 16];
        p.mm.read_user(addr, &mut bytes).unwrap();
        Limit::decode(bytes)
    }

    /// The user time a `struct rusage` at `addr` holds, and the most memory in
    /// KiB, after checking the rest is 0.
    fn used(p: &mut Process, addr: u64) -> (std::time::Duration, u64) {
        let mut bytes = [0u8; RUSAGE_SIZE];
        p.mm.read_user(addr, &mut bytes).unwrap();
        assert!(bytes[16..32].iter().chain(&bytes[40..]).all(|&b| b == 0));
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        assert!(word(8) < 1_000_000, "microseconds");
        let time =
            std::time::Duration::from_secs(word(0)) + std::time::Duration::from_micros(word(8));
        (time, word(32))
    }

    #[test]
    fn rusage_reports_cpu_time_and_memory() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &[0xff; RUSAGE_SIZE + 8]).unwrap();
        assert_eq!(
            p.syscall(nr::GETRUSAGE, [RUSAGE_CHILDREN, scratch, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(used(&mut p, scratch), (std::time::Duration::ZERO, 0));
        let mut after = [0u8; 8];
        p.mm.read_user(scratch + RUSAGE_SIZE as u64, &mut after)
            .unwrap();
        assert_eq!(after, [0xff; 8], "nothing past the struct");
        // Spin for CPU time to show.
        let start = std::time::Instant::now();
        let mut spun = 0u64;
        while start.elapsed() < std::time::Duration::from_millis(20) {
            spun = std::hint::black_box(spun.wrapping_add(1));
        }
        for who in [RUSAGE_SELF, RUSAGE_THREAD] {
            assert_eq!(p.syscall(nr::GETRUSAGE, [who, scratch, 0, 0, 0, 0]), ret(0));
            let (used, most) = used(&mut p, scratch);
            assert_eq!(most, p.mm.peak_resident_bytes() / 1024);
            assert!(most > 0);
            assert!(
                used >= std::time::Duration::from_millis(5),
                "{who}: {used:?}"
            );
            let host = crate::clock::now(libc::CLOCK_THREAD_CPUTIME_ID);
            assert!(used <= host, "{who}: {used:?}");
        }
        // Another thread, new, has used little; the process as much as before.
        let before = p.cpu_time().process();
        let worker = p.add_thread(0);
        p.switch_to(worker);
        for (who, is_all) in [(RUSAGE_THREAD, false), (RUSAGE_SELF, true)] {
            assert_eq!(p.syscall(nr::GETRUSAGE, [who, scratch, 0, 0, 0, 0]), ret(0));
            let (used, _) = used(&mut p, scratch);
            assert_eq!(used + std::time::Duration::from_micros(1) >= before, is_all);
        }
        for (clock, is_all) in [(3, false), (2, true)] {
            assert_eq!(
                p.syscall(nr::CLOCK_GETTIME, [clock, scratch, 0, 0, 0, 0]),
                ret(0)
            );
            let mut bytes = [0; 16];
            p.mm.read_user(scratch, &mut bytes).unwrap();
            let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let time = std::time::Duration::new(word(0), u32::try_from(word(8)).unwrap());
            assert_eq!(time >= before, is_all, "{clock}: {time:?}");
        }
        assert_eq!(
            p.syscall(nr::GETRUSAGE, [2, scratch, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::GETRUSAGE, [0, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn rusage_encodes_seconds_and_microseconds() {
        let bytes = encode_rusage(std::time::Duration::new(3, 456_789_123), 5 << 20);
        assert_eq!(bytes[0..8], 3u64.to_le_bytes());
        assert_eq!(bytes[8..16], 456_789u64.to_le_bytes());
        assert_eq!(bytes[32..40], 5120u64.to_le_bytes(), "in KiB");
        assert!(bytes[16..32].iter().chain(&bytes[40..]).all(|&b| b == 0));
    }

    #[test]
    fn defaults() {
        let (mut p, scratch) = process();
        assert_eq!(p.syscall(nr::GETRLIMIT, [3, scratch, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            read_limit(&mut p, scratch),
            Limit {
                soft: 8 << 20,
                hard: INFINITY
            }
        );
        assert_eq!(p.syscall(nr::GETRLIMIT, [7, scratch, 0, 0, 0, 0]), ret(0));
        assert_eq!(read_limit(&mut p, scratch).soft, 32768);
        assert_eq!(
            p.syscall(nr::GETRLIMIT, [16, scratch, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::GETRLIMIT, [3, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn init_sets_limits_whatever_they_were() {
        let (mut p, _) = process();
        assert_eq!(p.set_limit(RLIMIT_MEMLOCK, 1 << 20, INFINITY), Ok(()));
        assert_eq!(p.limits.locked_memory(), 1 << 20);
        assert_eq!(p.limits.0[RLIMIT_MEMLOCK].hard, INFINITY);
        assert_eq!(p.set_limit(RLIMIT_NOFILE, INFINITY, INFINITY), Ok(()));
        assert_eq!(p.limits.open_files(), MAX_FDS as u64);
        assert_eq!(p.set_limit(RLIMIT_MEMLOCK, 2, 1), Err(Errno::EINVAL));
        assert_eq!(p.set_limit(COUNT, 1, 1), Err(Errno::EINVAL));
        assert_eq!(p.set_limit(COUNT - 1, 1, 1), Ok(()));
    }

    #[test]
    fn setting_limits() {
        let (mut p, scratch) = process();
        let new = scratch + 64;
        p.mm.write_user(
            new,
            &Limit {
                soft: 1 << 20,
                hard: 16 << 20,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(p.syscall(nr::PRLIMIT64, [0, 3, new, scratch, 0, 0]), ret(0));
        assert_eq!(read_limit(&mut p, scratch).soft, 8 << 20, "the old limit");
        let stack = Limit {
            soft: 1 << 20,
            hard: 16 << 20,
        };
        assert_eq!(p.limits.0[RLIMIT_STACK], stack);
        // Raising the hard limit again needs root; the test process is uid 501.
        p.mm.write_user(
            new,
            &Limit {
                soft: 1 << 20,
                hard: 32 << 20,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(
            p.syscall(nr::SETRLIMIT, [3, new, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        // Keeping the hard limit needs nothing.
        p.mm.write_user(
            new,
            &Limit {
                soft: 2 << 20,
                hard: 16 << 20,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(p.syscall(nr::SETRLIMIT, [3, new, 0, 0, 0, 0]), ret(0));
        p.mm.write_user(new, &Limit { soft: 2, hard: 1 }.encode())
            .unwrap();
        assert_eq!(
            p.syscall(nr::SETRLIMIT, [3, new, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PRLIMIT64, [7, 3, 0, scratch, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::PRLIMIT64, [4242, 99, 0, scratch, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn root_may_raise_hard_limits_up_to_what_the_runtime_holds() {
        let (mut p, scratch) = process();
        p.set_ids_for_test(0);
        p.mm.write_user(
            scratch,
            &Limit {
                soft: 1,
                hard: INFINITY,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(p.syscall(nr::SETRLIMIT, [4, scratch, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::SETRLIMIT, [7, scratch, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        // Root only as the real user isn't privileged.
        p.mm.write_user(
            scratch,
            &Limit {
                soft: 1,
                hard: 1 << 20,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(p.syscall(nr::SETRLIMIT, [3, scratch, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::SETREUID, [0, 9999, 0, 0, 0, 0]), ret(0));
        p.mm.write_user(
            scratch,
            &Limit {
                soft: 1,
                hard: 2 << 20,
            }
            .encode(),
        )
        .unwrap();
        assert_eq!(
            p.syscall(nr::SETRLIMIT, [3, scratch, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
    }
}
