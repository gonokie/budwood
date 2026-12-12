//! Resource limits: `prlimit64`, `getrlimit` and `setrlimit`.

use super::SysResult;
use crate::errno::Errno;
use crate::fs::MAX_FDS;
use crate::layout::STACK_SIZE;
use crate::process::Process;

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
}

impl Process {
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
        let pid = ((pid & 0xffff_ffff) as u32).cast_signed();
        if pid < 0 {
            return Err(Errno::EINVAL.into());
        }
        if pid != 0 && pid.cast_unsigned() != self.ids().pid {
            return Err(Errno::ESRCH.into());
        }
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
            if limit.hard > current.hard && self.ids().uid != 0 {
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
    }
}
