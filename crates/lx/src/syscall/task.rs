//! Process attributes: `prctl` and scheduling queries.

use std::sync::Arc;

use super::{SysError, SysResult};
use crate::creds::cap;
use crate::errno::Errno;
use crate::process::{Process, Scheduling, Thread, Tid};

const PRIO_PROCESS: u64 = 0;
const PRIO_PGRP: u64 = 1;
const PRIO_USER: u64 = 2;
const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const PR_SET_NAME: u64 = 15;
const PR_GET_NAME: u64 = 16;
const PR_GET_SECCOMP: u64 = 21;
const PR_SET_SECCOMP: u64 = 22;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_SET_TAGGED_ADDR_CTRL: u64 = 55;
const PR_GET_TAGGED_ADDR_CTRL: u64 = 56;
/// `PR_SET_VMA` ("SVMA"), for naming anonymous mappings.
const PR_SET_VMA: u64 = 0x5356_4d41;
/// `PR_SET_PTRACER` ("Yama"), for letting another process trace this one.
const PR_SET_PTRACER: u64 = 0x5961_6d61;
const PR_SET_VMA_ANON_NAME: u64 = 0;
/// The longest anonymous VMA name, with its NUL.
const ANON_VMA_NAME_MAX_LEN: usize = 80;

const SCHED_OTHER: u64 = 0;
const SCHED_FIFO: u64 = 1;
const SCHED_RR: u64 = 2;
const SCHED_BATCH: u64 = 3;
const SCHED_IDLE: u64 = 5;
const SCHED_DEADLINE: u64 = 6;
/// Added to a policy: `SCHED_RESET_ON_FORK`.
const SCHED_RESET_ON_FORK: u64 = 0x4000_0000;
/// The guest's CPU mask is one `unsigned long`: at most 64 CPUs.
const CPUMASK_SIZE: u64 = 8;

/// The CPUs the guest may run on: as many as the host has, up to 64.
fn cpu_mask() -> u64 {
    let cpus = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(64);
    u64::MAX >> (64 - cpus)
}

impl Process {
    pub(super) fn sys_prctl(
        &mut self,
        option: u64,
        arg2: u64,
        arg3: u64,
        arg4: u64,
        arg5: u64,
    ) -> SysResult {
        if let Some(result) = self.capability_prctl(option, [arg2, arg3, arg4, arg5]) {
            return result;
        }
        match option {
            PR_GET_DUMPABLE => Ok(1),
            PR_SET_DUMPABLE => {
                if arg2 > 1 {
                    return Err(Errno::EINVAL.into());
                }
                Ok(0)
            }
            PR_SET_NAME => {
                let mut name = [0u8; 16];
                // Linux copies up to 16 bytes and terminates at the 16th.
                let given = self.read_bounded_string(arg2, 15)?;
                name[..given.len()].copy_from_slice(&given);
                self.name_thread(name);
                Ok(0)
            }
            PR_GET_NAME => {
                let name = self.thread().name;
                self.mm.write_user(arg2, &name)?;
                Ok(0)
            }
            PR_GET_SECCOMP => Ok(self.thread().filters.mode()),
            PR_SET_SECCOMP => self.set_seccomp_mode(arg2, arg3),
            PR_SET_NO_NEW_PRIVS => {
                if arg2 != 1 || arg3 | arg4 | arg5 != 0 {
                    return Err(Errno::EINVAL.into());
                }
                self.thread_mut().no_new_privs = true;
                Ok(0)
            }
            PR_GET_NO_NEW_PRIVS => {
                if arg2 | arg3 | arg4 | arg5 != 0 {
                    return Err(Errno::EINVAL.into());
                }
                Ok(u64::from(self.thread().no_new_privs))
            }
            PR_SET_VMA if arg2 == PR_SET_VMA_ANON_NAME => self.set_vma_name(arg3, arg4, arg5),
            // Other PR_SET_VMA attributes do not exist. For the tagged
            // address calls, EINVAL is what a kernel without the tagged
            // address ABI answers; Bionic then leaves heap pointers untagged.
            // As one without Yama, whose restriction it lifts: Android's
            // crash handler then goes on without.
            PR_SET_VMA | PR_SET_PTRACER | PR_SET_TAGGED_ADDR_CTRL | PR_GET_TAGGED_ADDR_CTRL => {
                Err(Errno::EINVAL.into())
            }
            _ => Err(SysError::Unsupported(format!("prctl option {option}"))),
        }
    }

    fn set_vma_name(&mut self, addr: u64, len: u64, name: u64) -> SysResult {
        let name = if name == 0 {
            None
        } else {
            let bytes = self.read_bounded_string(name, ANON_VMA_NAME_MAX_LEN)?;
            // Linux refuses names that would make /proc/self/maps ambiguous.
            if bytes.len() == ANON_VMA_NAME_MAX_LEN
                || bytes
                    .iter()
                    .any(|&b| !(0x20..0x7f).contains(&b) || b"\\`$[]".contains(&b))
            {
                return Err(Errno::EINVAL.into());
            }
            Some(Arc::<str>::from(
                String::from_utf8(bytes).expect("printable ASCII"),
            ))
        };
        self.mm.name_anonymous(addr, len, name.as_ref())?;
        Ok(0)
    }

    /// Reads at most `max` bytes of a NUL-terminated string.
    fn read_bounded_string(&mut self, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        for i in 0..max as u64 {
            let mut byte = [0u8];
            self.mm
                .read_user(addr.checked_add(i).ok_or(Errno::EFAULT)?, &mut byte)?;
            if byte[0] == 0 {
                break;
            }
            out.push(byte[0]);
        }
        Ok(out)
    }

    pub(super) fn sys_sched_getscheduler(&mut self, pid: u64) -> SysResult {
        let Scheduling {
            policy,
            reset_on_fork,
            ..
        } = self.scheduled(pid)?.scheduling;
        let flag = if reset_on_fork {
            SCHED_RESET_ON_FORK
        } else {
            0
        };
        Ok(policy + flag)
    }

    /// The thread `pid` names for the scheduling calls, 0 for the caller.
    fn scheduled(&mut self, pid: u64) -> Result<&mut Thread, Errno> {
        self.check_self(pid)?;
        let tid = match pid & 0xffff_ffff {
            0 => self.current_tid(),
            tid => u32::try_from(tid).expect("32 bits"),
        };
        Ok(self.thread_by_tid_mut(tid))
    }

    /// `sched_setscheduler(pid, policy, param)`, or `sched_setparam(pid,
    /// param)` without a policy, which keeps the one there is.
    pub(super) fn sys_sched_setscheduler(
        &mut self,
        pid: u64,
        policy: Option<u64>,
        param: u64,
    ) -> SysResult {
        let negative = |int: u64| int >> 31 & 1 != 0;
        let given = policy.map(|policy| policy & 0xffff_ffff);
        if param == 0 || given.is_some_and(negative) || negative(pid) {
            return Err(Errno::EINVAL.into());
        }
        let mut priority = [0; 4];
        self.mm.read_user(param, &mut priority)?;
        let priority = u32::from_le_bytes(priority);
        let thread = self.scheduled(pid)?;
        let (old, nice) = (thread.scheduling, thread.nice);
        let new = Scheduling {
            policy: given.map_or(old.policy, |policy| policy & !SCHED_RESET_ON_FORK),
            priority,
            reset_on_fork: given.map_or(old.reset_on_fork, |p| p & SCHED_RESET_ON_FORK != 0),
        };
        let fits = match new.policy {
            SCHED_FIFO | SCHED_RR => (1..=99).contains(&priority),
            SCHED_OTHER | SCHED_BATCH | SCHED_IDLE => priority == 0,
            // Deadlines are not among what this call can say.
            _ => false,
        };
        if !fits {
            return Err(Errno::EINVAL.into());
        }
        // What takes `CAP_SYS_NICE`, as `user_check_sched_setscheduler` has it.
        let limit = self.limits.real_time_priority();
        let raised = priority > 0
            && (new.policy != old.policy && limit == 0
                || priority > old.priority && u64::from(priority) > limit);
        let left_idle =
            old.policy == SCHED_IDLE && new.policy != SCHED_IDLE && !self.limits.allow_nice(nice);
        let unmarked = old.reset_on_fork && !new.reset_on_fork;
        if (raised || left_idle || unmarked) && !self.credentials().capable(cap::SYS_NICE) {
            return Err(Errno::EPERM.into());
        }
        self.scheduled(pid)?.scheduling = new;
        Ok(0)
    }

    /// `sched_get_priority_min(policy)`, or `max` with `highest`.
    pub(super) fn sys_sched_get_priority(policy: u64, highest: bool) -> SysResult {
        match policy & 0xffff_ffff {
            SCHED_FIFO | SCHED_RR => Ok(if highest { 99 } else { 1 }),
            SCHED_OTHER | SCHED_BATCH | SCHED_IDLE | SCHED_DEADLINE => Ok(0),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// `getcpu(cpu, node)`. Which of the Mac's CPUs a thread runs on is not
    /// known, and changes. Programs ask so as to keep threads out of each
    /// other's way, for which each thread has a CPU here.
    pub(super) fn sys_getcpu(&mut self, cpu: u64, node: u64) -> SysResult {
        let of_thread = self.current_tid() % cpu_mask().count_ones();
        for (at, value) in [(cpu, of_thread), (node, 0)] {
            if at != 0 {
                self.mm.write_user(at, &value.to_le_bytes())?;
            }
        }
        Ok(0)
    }

    pub(super) fn sys_sched_getparam(&mut self, pid: u64, param: u64) -> SysResult {
        // `struct sched_param`: only the priority.
        let priority = self.scheduled(pid)?.scheduling.priority;
        self.mm.write_user(param, &priority.to_le_bytes())?;
        Ok(0)
    }

    pub(super) fn sys_sched_getaffinity(&mut self, pid: u64, len: u64, mask: u64) -> SysResult {
        self.check_self(pid)?;
        if len < CPUMASK_SIZE || !len.is_multiple_of(CPUMASK_SIZE) {
            return Err(Errno::EINVAL.into());
        }
        self.mm.write_user(mask, &cpu_mask().to_le_bytes())?;
        // Linux copies only its own mask's size and returns that.
        Ok(CPUMASK_SIZE)
    }

    /// Accepts 0 or this process's ID, the only process there is.
    /// Whether `(which, who)` names this process for `getpriority(2)` and
    /// `setpriority(2)`: the process, its group (which it leads) or its
    /// user, 0 meaning the caller's own.
    /// The threads `which` and `who` name, as `getpriority` and
    /// `setpriority` take them. With `PRIO_PROCESS`, `who` is one thread: 0
    /// for the caller, or a thread ID (the process ID names the main
    /// thread). The process is its own group and its user's only process,
    /// so `PRIO_PGRP` and `PRIO_USER` name every thread.
    fn priority_targets(&self, which: u64, who: u64) -> Result<Vec<Tid>, Errno> {
        let ids = self.ids();
        let who = (who & 0xffff_ffff) as u32;
        let own = match which {
            PRIO_PROCESS => {
                let tid = if who == 0 { self.current_tid() } else { who };
                return if self.has_thread(tid) {
                    Ok(vec![tid])
                } else {
                    Err(Errno::ESRCH)
                };
            }
            PRIO_PGRP => ids.pid,
            PRIO_USER => ids.uid,
            _ => return Err(Errno::EINVAL),
        };
        if who == 0 || who == own {
            Ok(self.tids().collect())
        } else {
            Err(Errno::ESRCH)
        }
    }

    pub(super) fn sys_getpriority(&mut self, which: u64, who: u64) -> SysResult {
        // The best (lowest) nice value of the threads named.
        let nice = self
            .priority_targets(which, who)?
            .into_iter()
            .map(|tid| self.thread_by_tid(tid).nice)
            .min()
            .expect("priority_targets names at least one thread");
        // The kernel returns 20 - nice so that the result is never negative;
        // Bionic converts it back.
        Ok(u64::try_from(20 - nice).expect("nice is at most 19"))
    }

    pub(super) fn sys_setpriority(&mut self, which: u64, who: u64, nice: u64) -> SysResult {
        let targets = self.priority_targets(which, who)?;
        let nice = ((nice & 0xffff_ffff) as u32).cast_signed().clamp(-20, 19);
        let may_lower = self.limits.allow_nice(nice) || self.credentials().capable(cap::SYS_NICE);
        // Each thread is set on its own, as Linux does: lowering a thread's
        // nice value takes RLIMIT_NICE or CAP_SYS_NICE, and a refusal leaves
        // the others set.
        let mut result = Ok(0);
        for tid in targets {
            let thread = self.thread_by_tid_mut(tid);
            if nice < thread.nice && !may_lower {
                result = Err(Errno::EACCES.into());
            } else {
                thread.nice = nice;
            }
        }
        result
    }

    /// Checks that `pid` is `0` or names a live thread of this process.
    pub(super) fn check_self(&self, pid: u64) -> Result<(), Errno> {
        let pid = ((pid & 0xffff_ffff) as u32).cast_signed();
        if pid < 0 {
            return Err(Errno::EINVAL);
        }
        if pid != 0 && !self.has_thread(pid.cast_unsigned()) {
            return Err(Errno::ESRCH);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::creds::Credentials;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    #[test]
    fn names() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, b"a-very-long-thread-name\0")
            .unwrap();
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_NAME, scratch, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_GET_NAME, scratch + 64, 0, 0, 0, 0]),
            ret(0)
        );
        let mut name = [0u8; 16];
        p.mm.read_user(scratch + 64, &mut name).unwrap();
        assert_eq!(&name, b"a-very-long-thr\0", "truncated to 15 bytes");
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_NAME, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn no_new_privs() {
        let (mut p, _) = process();
        let get = |p: &mut Process, args: [u64; 4]| {
            p.syscall(
                nr::PRCTL,
                [PR_GET_NO_NEW_PRIVS, args[0], args[1], args[2], args[3], 0],
            )
        };
        assert_eq!(get(&mut p, [0; 4]), ret(0));
        // Every unused argument must be 0, and only 1 sets the flag. The
        // pairs of equal non-zero arguments catch a check that combines
        // them with anything but OR.
        for args in [
            [1, 0, 0, 0],
            [0, 1, 0, 0],
            [0, 0, 1, 0],
            [0, 0, 0, 1],
            [1, 1, 0, 0],
            [0, 1, 1, 0],
            [0, 0, 1, 1],
        ] {
            assert_eq!(get(&mut p, args), err(Errno::EINVAL), "get {args:?}");
        }
        for args in [
            [0, 0, 0, 0],
            [2, 0, 0, 0],
            [1, 1, 0, 0],
            [1, 0, 1, 0],
            [1, 0, 0, 1],
            [1, 1, 1, 0],
            [1, 0, 1, 1],
        ] {
            assert_eq!(
                p.syscall(
                    nr::PRCTL,
                    [PR_SET_NO_NEW_PRIVS, args[0], args[1], args[2], args[3], 0]
                ),
                err(Errno::EINVAL),
                "set {args:?}"
            );
        }
        assert_eq!(get(&mut p, [0; 4]), ret(0));

        // A thread made before the flag is set keeps its own, clear.
        let before = p.add_thread(0);
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(get(&mut p, [0; 4]), ret(1));
        // Setting it again is allowed; there is no way to clear it.
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0]),
            ret(0)
        );
        // A thread made after inherits it.
        let after = p.add_thread(0);
        p.switch_to(after);
        assert_eq!(get(&mut p, [0; 4]), ret(1));
        p.switch_to(before);
        assert_eq!(get(&mut p, [0; 4]), ret(0));
    }

    #[test]
    fn options() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_GET_DUMPABLE, 0, 0, 0, 0, 0]),
            ret(1)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_DUMPABLE, 0, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_DUMPABLE, 2, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_VMA, 1, 0x1000, 0x1000, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_TAGGED_ADDR_CTRL, 1, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_PTRACER, u64::MAX, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [1, 0, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("prctl option 1".into()))
        );
    }

    #[test]
    fn anonymous_vma_names() {
        let (mut p, scratch) = process();
        let name = |p: &Process, addr: u64| {
            p.mm.vmas()
                .find(|v| v.start <= addr && addr < v.end)
                .and_then(|v| v.name.clone())
        };
        let set = |p: &mut Process, addr: u64, len: u64, text: u64| {
            p.syscall(
                nr::PRCTL,
                [PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, len, text, 0],
            )
        };
        p.mm.write_user(scratch, b"abort message\0").unwrap();
        let page = scratch + 4096;
        assert_eq!(
            set(&mut p, page, 0x71, scratch),
            ret(0),
            "the length is rounded up"
        );
        assert_eq!(name(&p, page).as_deref(), Some("abort message"));
        assert_eq!(name(&p, page + 4096), None, "only that page");
        assert_eq!(set(&mut p, page, 4096, 0), ret(0));
        assert_eq!(name(&p, page), None, "cleared");

        p.mm.write_user(scratch + 64, b"bad[name]\0").unwrap();
        assert_eq!(set(&mut p, page, 4096, scratch + 64), err(Errno::EINVAL));
        p.mm.write_user(scratch + 64, &[b'x'; 100]).unwrap();
        assert_eq!(
            set(&mut p, page, 4096, scratch + 64),
            err(Errno::EINVAL),
            "too long"
        );
        assert_eq!(set(&mut p, page + 1, 4096, scratch), err(Errno::EINVAL));
        assert_eq!(
            set(&mut p, 0x1000, 4096, scratch),
            err(Errno::ENOMEM),
            "unmapped"
        );
        assert_eq!(set(&mut p, page, 4096, 0x10), err(Errno::EFAULT));
    }

    #[test]
    fn priorities() {
        let (mut p, _) = process();
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [PRIO_PROCESS, 0, 0, 0, 0, 0]),
            ret(20)
        );
        assert_eq!(
            p.syscall(nr::SETPRIORITY, [PRIO_PROCESS, 4242, 10, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [PRIO_PGRP, 4242, 0, 0, 0, 0]),
            ret(10)
        );
        assert_eq!(
            p.syscall(nr::SETPRIORITY, [PRIO_USER, 501, 99, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [PRIO_USER, 0, 0, 0, 0, 0]),
            ret(1),
            "clamped to 19"
        );
        // Only root may lower the nice value; the test process is uid 501.
        let minus_five = (-5i32).cast_unsigned().into();
        assert_eq!(
            p.syscall(nr::SETPRIORITY, [PRIO_PROCESS, 0, minus_five, 0, 0, 0]),
            err(Errno::EACCES)
        );
        p.set_ids_for_test(0);
        assert_eq!(
            p.syscall(nr::SETPRIORITY, [PRIO_PROCESS, 0, minus_five, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [PRIO_PROCESS, 0, 0, 0, 0, 0]),
            ret(25)
        );
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [PRIO_PROCESS, 7, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::GETPRIORITY, [3, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn the_nice_limit_says_how_far_a_value_goes_down() {
        const RLIMIT_NICE: usize = 13;
        let (mut p, _) = process();
        for (soft, nice, result) in [
            (40, -20, ret(0)),
            (39, -20, err(Errno::EACCES)),
            (30, -10, ret(0)),
            (29, -10, err(Errno::EACCES)),
            (0, 18, err(Errno::EACCES)),
        ] {
            p.set_limit(RLIMIT_NICE, soft, 40).unwrap();
            let mut set = |nice: i32| {
                let nice = nice.cast_unsigned().into();
                p.syscall(nr::SETPRIORITY, [PRIO_PROCESS, 0, nice, 0, 0, 0])
            };
            assert_eq!(set(19), ret(0), "anyone may raise it");
            assert_eq!(set(nice), result, "{nice} within {soft}");
        }
    }

    #[test]
    fn thread_priorities() {
        let (mut p, _) = process();
        let get = |p: &mut Process, which: u64, who: u64| {
            p.syscall(nr::GETPRIORITY, [which, who, 0, 0, 0, 0])
        };
        let set = |p: &mut Process, which: u64, who: u64, nice: i32| {
            let nice = nice.cast_unsigned().into();
            p.syscall(nr::SETPRIORITY, [which, who, nice, 0, 0, 0])
        };
        let main = p.current_tid();
        let worker = p.add_thread(0);
        let worker_who = u64::from(worker);

        // Another thread, by its ID, as ART sets its threads' priorities.
        assert_eq!(set(&mut p, PRIO_PROCESS, worker_who, 9), ret(0));
        assert_eq!(get(&mut p, PRIO_PROCESS, worker_who), ret(11));
        assert_eq!(get(&mut p, PRIO_PROCESS, 0), ret(20), "the caller's own");
        // 0 is the calling thread, and the process ID the main thread.
        p.switch_to(worker);
        assert_eq!(get(&mut p, PRIO_PROCESS, 0), ret(11));
        assert_eq!(get(&mut p, PRIO_PROCESS, u64::from(main)), ret(20));
        assert_eq!(set(&mut p, PRIO_PROCESS, 0, 12), ret(0));
        assert_eq!(get(&mut p, PRIO_PROCESS, worker_who), ret(8));
        // A thread made now starts with its creator's value.
        let child = p.add_thread(0);
        assert_eq!(get(&mut p, PRIO_PROCESS, u64::from(child)), ret(8));
        // An ID that is not one of the process's threads.
        assert_eq!(
            get(&mut p, PRIO_PROCESS, u64::from(child) + 1),
            err(Errno::ESRCH)
        );

        // The group and the user name every thread: getpriority reports
        // the best of them.
        assert_eq!(get(&mut p, PRIO_PGRP, 0), ret(20));
        assert_eq!(get(&mut p, PRIO_USER, 501), ret(20));
        assert_eq!(set(&mut p, PRIO_PGRP, 0, 15), ret(0));
        for tid in [main, worker, child] {
            assert_eq!(get(&mut p, PRIO_PROCESS, u64::from(tid)), ret(5));
        }
        // Without privilege, a thread whose value would drop keeps it, the
        // others are set, and the call fails.
        assert_eq!(set(&mut p, PRIO_PROCESS, worker_who, 19), ret(0));
        assert_eq!(
            set(&mut p, PRIO_PROCESS, worker_who, 19),
            ret(0),
            "unchanged"
        );
        assert_eq!(set(&mut p, PRIO_USER, 0, 17), err(Errno::EACCES));
        assert_eq!(get(&mut p, PRIO_PROCESS, worker_who), ret(1));
        assert_eq!(get(&mut p, PRIO_PROCESS, u64::from(main)), ret(3));
        assert_eq!(get(&mut p, PRIO_PROCESS, u64::from(child)), ret(3));
    }

    #[test]
    fn a_thread_keeps_the_scheduling_it_asks_for() {
        let (mut p, scratch) = process();
        let main = u64::from(p.current_tid());
        let set = |p: &mut Process, pid: u64, policy: u64, priority: u32| {
            p.mm.write_user(scratch, &priority.to_le_bytes()).unwrap();
            p.syscall(nr::SCHED_SETSCHEDULER, [pid, policy, scratch, 0, 0, 0])
        };
        let get = |p: &mut Process, pid: u64| {
            assert_eq!(
                p.syscall(nr::SCHED_GETPARAM, [pid, scratch + 8, 0, 0, 0, 0]),
                ret(0)
            );
            let mut priority = [0; 4];
            p.mm.read_user(scratch + 8, &mut priority).unwrap();
            let policy = p.syscall(nr::SCHED_GETSCHEDULER, [pid, 0, 0, 0, 0, 0]);
            (policy, u32::from_le_bytes(priority))
        };
        let user = Credentials::new(1000, 1000);
        let root = Credentials::new(0, 0);
        p.set_credentials(root);

        for (policy, priority) in [(3, 0), (5, 0), (1, 1), (2, 99), (0, 0)] {
            assert_eq!(set(&mut p, 0, policy, priority), ret(0), "{policy}");
            assert_eq!(get(&mut p, main), (ret(policy), priority));
        }
        // Another thread's is its own.
        let worker = u64::from(p.add_thread(0));
        assert_eq!(set(&mut p, worker, SCHED_FIFO, 7), ret(0));
        assert_eq!(get(&mut p, worker), (ret(SCHED_FIFO), 7));
        assert_eq!(get(&mut p, 0), (ret(SCHED_OTHER), 0));

        for (policy, priority) in [
            (0, 1),
            (1, 0),
            (2, 100),
            (1, u32::MAX),
            (4, 0),
            (6, 0),
            (7, 0),
        ] {
            let done = set(&mut p, 0, policy, priority);
            assert_eq!(done, err(Errno::EINVAL), "{policy} {priority}");
        }
        assert_eq!(set(&mut p, 7, 0, 0), err(Errno::ESRCH));
        assert_eq!(set(&mut p, u64::MAX, 0, 0), err(Errno::EINVAL));
        assert_eq!(set(&mut p, 0, 1 << 31, 0), err(Errno::EINVAL));
        let at = |p: &mut Process, param| p.syscall(nr::SCHED_SETSCHEDULER, [0, 0, param, 0, 0, 0]);
        assert_eq!(at(&mut p, 0), err(Errno::EINVAL));
        assert_eq!(at(&mut p, 0x10), err(Errno::EFAULT));
        // A negative ID is refused before what is asked is read.
        let args = [u64::MAX, 0, 0x10, 0, 0, 0];
        let done = p.syscall(nr::SCHED_SETSCHEDULER, args);
        assert_eq!(done, err(Errno::EINVAL));

        // `sched_setparam` changes only the priority.
        let param = |p: &mut Process, pid: u64, priority: u32| {
            p.mm.write_user(scratch, &priority.to_le_bytes()).unwrap();
            p.syscall(nr::SCHED_SETPARAM, [pid, scratch, 0, 0, 0, 0])
        };
        let marked = SCHED_FIFO | SCHED_RESET_ON_FORK;
        assert_eq!(set(&mut p, worker, marked, 7), ret(0));
        assert_eq!(param(&mut p, worker, 9), ret(0));
        assert_eq!(get(&mut p, worker), (ret(marked), 9));
        assert_eq!(param(&mut p, worker, 0), err(Errno::EINVAL));

        // An ordinary user may only go down.
        p.set_credentials(user);
        assert_eq!(set(&mut p, worker, marked, 9), ret(0));
        assert_eq!(set(&mut p, worker, marked, 8), ret(0));
        assert_eq!(set(&mut p, worker, marked, 9), err(Errno::EPERM));
        assert_eq!(set(&mut p, worker, SCHED_FIFO, 8), err(Errno::EPERM));
        let changed = SCHED_RR | SCHED_RESET_ON_FORK;
        assert_eq!(set(&mut p, worker, changed, 8), err(Errno::EPERM));
        assert_eq!(set(&mut p, 0, SCHED_BATCH, 0), ret(0));
        assert_eq!(set(&mut p, 0, SCHED_IDLE, 0), ret(0));
        assert_eq!(set(&mut p, 0, SCHED_IDLE, 0), ret(0));
        assert_eq!(set(&mut p, 0, SCHED_OTHER, 0), err(Errno::EPERM));
        // Or as far as `RLIMIT_RTPRIO` and `RLIMIT_NICE` let it.
        p.set_credentials(Credentials::new(0, 0));
        for (resource, limit) in [(14, 10u64), (13, 20)] {
            let limits = [limit.to_le_bytes(); 2].concat();
            p.mm.write_user(scratch + 16, &limits).unwrap();
            let args = [0, resource, scratch + 16, 0, 0, 0];
            assert_eq!(p.syscall(nr::PRLIMIT64, args), ret(0));
        }
        p.set_credentials(Credentials::new(1000, 1000));
        assert_eq!(set(&mut p, 0, SCHED_OTHER, 0), ret(0));
        assert_eq!(set(&mut p, 0, SCHED_RR, 10), ret(0));
        assert_eq!(set(&mut p, 0, SCHED_RR, 11), err(Errno::EPERM));
    }

    #[test]
    fn new_threads_inherit_the_scheduling_unless_it_is_to_be_reset() {
        let (mut p, _) = process();
        let real_time = Scheduling {
            policy: SCHED_FIFO,
            priority: 4,
            reset_on_fork: false,
        };
        let batch = Scheduling {
            policy: SCHED_BATCH,
            ..Scheduling::default()
        };
        let reset = |scheduling| Scheduling {
            reset_on_fork: true,
            ..scheduling
        };
        for (parent, nice, child, child_nice) in [
            (real_time, -5, real_time, -5),
            (batch, 3, batch, 3),
            (reset(real_time), 5, Scheduling::default(), 0),
            (reset(batch), -5, batch, 0),
            (reset(batch), 5, batch, 5),
        ] {
            let thread = p.thread_mut();
            (thread.scheduling, thread.nice) = (parent, nice);
            let new = p.add_thread(0);
            let new = p.thread_by_tid(new);
            assert_eq!((new.scheduling, new.nice), (child, child_nice));
            let forked = p.fork_process(None, 0).unwrap();
            let new = forked.thread();
            assert_eq!((new.scheduling, new.nice), (child, child_nice));
        }
    }

    #[test]
    fn scheduling() {
        let (mut p, scratch) = process();
        assert_eq!(
            p.syscall(nr::SCHED_GETSCHEDULER, [0, 0, 0, 0, 0, 0]),
            ret(SCHED_OTHER)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETSCHEDULER, [4242, 0, 0, 0, 0, 0]),
            ret(SCHED_OTHER)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETSCHEDULER, [7, 0, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETSCHEDULER, [u64::MAX, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        p.mm.write_user(scratch, &[0xff; 4]).unwrap();
        assert_eq!(
            p.syscall(nr::SCHED_GETPARAM, [0, scratch, 0, 0, 0, 0]),
            ret(0)
        );
        let mut priority = [0xffu8; 4];
        p.mm.read_user(scratch, &mut priority).unwrap();
        assert_eq!(priority, [0; 4]);

        // Worker thread IDs are accepted as well as the process ID.
        let worker = p.add_thread(0);
        let worker_pid = u64::from(worker);
        assert_eq!(
            p.syscall(nr::SCHED_GETSCHEDULER, [worker_pid, 0, 0, 0, 0, 0]),
            ret(SCHED_OTHER)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETPARAM, [worker_pid, scratch, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [worker_pid, 8, scratch, 0, 0, 0]),
            ret(8)
        );
        assert_eq!(
            p.syscall(nr::PRLIMIT64, [worker_pid, 3, 0, scratch, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn affinity() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &[0xaa; 16]).unwrap();
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [0, 128, scratch, 0, 0, 0]),
            ret(8)
        );
        let mut mask = [0u8; 16];
        p.mm.read_user(scratch, &mut mask).unwrap();
        let cpus = u64::from_le_bytes(mask[..8].try_into().unwrap());
        assert_eq!(cpus, cpu_mask());
        assert!(cpus & 1 == 1 && (cpus + 1).is_power_of_two() || cpus == u64::MAX);
        assert_eq!(
            mask[8..],
            [0xaa; 8],
            "only the kernel's mask size is written"
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [0, 4, scratch, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [0, 12, scratch, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [9, 8, scratch, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::SCHED_GETAFFINITY, [0, 8, 0x10, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn policies_have_their_priorities() {
        let (mut p, _) = process();
        let mut range = |policy: u64| {
            let args = [policy, 0, 0, 0, 0, 0];
            [nr::SCHED_GET_PRIORITY_MIN, nr::SCHED_GET_PRIORITY_MAX].map(|n| p.syscall(n, args))
        };
        for policy in [0, 3, 5, 6] {
            assert_eq!(range(policy), [ret(0), ret(0)], "{policy}");
        }
        for policy in [1, 2] {
            assert_eq!(range(policy), [ret(1), ret(99)], "{policy}");
        }
        for policy in [4, 99, u64::MAX] {
            assert_eq!(range(policy), [err(Errno::EINVAL), err(Errno::EINVAL)]);
        }
    }

    #[test]
    fn a_thread_has_a_cpu() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &[0xff; 12]).unwrap();
        let call = |p: &mut Process, cpu, node| p.syscall(nr::GETCPU, [cpu, node, 0, 0, 0, 0]);
        assert_eq!(call(&mut p, scratch, scratch + 4), ret(0));
        let mut out = [0; 12];
        p.mm.read_user(scratch, &mut out).unwrap();
        let cpu = u32::from_le_bytes(out[..4].try_into().unwrap());
        assert_eq!(cpu, p.current_tid() % cpu_mask().count_ones());
        assert_eq!(out[4..], [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(call(&mut p, 0, 0), ret(0));
        assert_eq!(call(&mut p, 0x10, 0), err(Errno::EFAULT));
    }
}
