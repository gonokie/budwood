//! Process attributes: `prctl` and scheduling queries.

use std::sync::{Arc, PoisonError};

use super::{SysError, SysResult, SyscallResult};
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::process::{Process, Scheduling, Tid};
use crate::vendor::{Later, Rest};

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
const PR_SET_THP_DISABLE: u64 = 41;
const PR_GET_THP_DISABLE: u64 = 42;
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

/// What a call asks of one thread's scheduling.
#[derive(Debug, Clone, Copy)]
enum Ask {
    Nice,
    SetNice(i32),
    Policy,
    /// The policy, if it is to change, and the priority.
    Schedule(Option<u64>, u32),
    /// The CPUs to run on.
    SetCpus(u64),
}

/// An [`Ask`] of another process's thread.
#[derive(Debug)]
struct Elsewhere {
    kernel: Arc<Kernel>,
    /// Who asks.
    caller: Credentials,
    tid: Tid,
    ask: Ask,
}

impl Elsewhere {
    fn result(&self) -> Result<u64, Errno> {
        let pid = self.kernel.process_of_thread(self.tid);
        let process = pid.and_then(|pid| self.kernel.process(pid));
        let process = process.ok_or(Errno::ESRCH)?;
        let mut process = process.lock().unwrap_or_else(PoisonError::into_inner);
        // It may have ended meanwhile.
        if !process.has_thread(self.tid) {
            return Err(Errno::ESRCH);
        }
        let changes = matches!(
            self.ask,
            Ask::SetNice(_) | Ask::Schedule(..) | Ask::SetCpus(_)
        );
        let user = process.credentials().uid;
        let same = [user.real, user.effective].contains(&self.caller.uid.effective);
        if changes && !same && !self.caller.capable(cap::SYS_NICE) {
            return Err(Errno::EPERM);
        }
        process.answer_ask(self.tid, self.ask, &self.caller)
    }
}

impl Later for Elsewhere {
    fn run(&self) -> u64 {
        self.result().unwrap_or_else(Errno::as_syscall_return)
    }
}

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
            PR_SET_THP_DISABLE => {
                if [arg3, arg4, arg5] != [0; 3] {
                    return Err(Errno::EINVAL.into());
                }
                self.thp_disable = arg2 != 0;
                Ok(0)
            }
            PR_GET_THP_DISABLE => {
                if [arg2, arg3, arg4, arg5] != [0; 4] {
                    return Err(Errno::EINVAL.into());
                }
                Ok(u64::from(self.thp_disable))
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

    pub(super) fn sys_sched_getscheduler(&mut self, pid: u64) -> Result<SyscallResult, SysError> {
        self.ask_thread(pid, Ask::Policy)
    }

    /// Asks thread `tid`, 0 for the caller, which may be another process's.
    fn ask_thread(&mut self, tid: u64, ask: Ask) -> Result<SyscallResult, SysError> {
        let tid = match (tid & 0xffff_ffff) as u32 {
            0 => self.current_tid(),
            tid if i32::try_from(tid).is_err() => return Err(Errno::EINVAL.into()),
            tid => tid,
        };
        let caller = self.credentials().clone();
        if self.has_thread(tid) {
            return Ok(SyscallResult::Return(self.answer_ask(tid, ask, &caller)?));
        }
        if self.kernel().process_of_thread(tid).is_none() {
            return Err(Errno::ESRCH.into());
        }
        // The other's lock is not to be waited for with this one's held.
        Ok(SyscallResult::Wait(Rest(Arc::new(Elsewhere {
            kernel: Arc::clone(self.kernel()),
            caller,
            tid,
            ask,
        }))))
    }

    /// Does what `caller`, who may, asks of this process's thread `tid`.
    fn answer_ask(&mut self, tid: Tid, ask: Ask, caller: &Credentials) -> Result<u64, Errno> {
        match ask {
            // The kernel returns 20 - nice so that the result is never
            // negative; Bionic converts it back.
            Ask::Nice => {
                let nice = self.thread_by_tid(tid).nice;
                Ok(u64::try_from(20 - nice).expect("nice is at most 19"))
            }
            Ask::SetNice(nice) => self.set_nice(tid, nice, caller).map(|()| 0),
            Ask::Policy => {
                let Scheduling {
                    policy,
                    reset_on_fork,
                    ..
                } = self.thread_by_tid(tid).scheduling;
                let flag = if reset_on_fork {
                    SCHED_RESET_ON_FORK
                } else {
                    0
                };
                Ok(policy + flag)
            }
            Ask::Schedule(policy, priority) => {
                self.schedule(tid, policy, priority, caller).map(|()| 0)
            }
            Ask::SetCpus(cpus) => {
                // Those the Mac does not have are left out.
                let cpus = cpus & cpu_mask();
                if cpus == 0 {
                    return Err(Errno::EINVAL);
                }
                self.thread_by_tid_mut(tid).cpus = cpus;
                Ok(0)
            }
        }
    }

    /// Lowering a thread's nice value takes its `RLIMIT_NICE`, or
    /// `CAP_SYS_NICE`.
    fn set_nice(&mut self, tid: Tid, nice: i32, caller: &Credentials) -> Result<(), Errno> {
        let may_lower = self.limits.allow_nice(nice) || caller.capable(cap::SYS_NICE);
        let thread = self.thread_by_tid_mut(tid);
        if nice < thread.nice && !may_lower {
            return Err(Errno::EACCES);
        }
        thread.nice = nice;
        Ok(())
    }

    /// `sched_setscheduler(pid, policy, param)`, or `sched_setparam(pid,
    /// param)` without a policy, which keeps the one there is.
    pub(super) fn sys_sched_setscheduler(
        &mut self,
        pid: u64,
        policy: Option<u64>,
        param: u64,
    ) -> Result<SyscallResult, SysError> {
        let negative = |int: u64| int >> 31 & 1 != 0;
        let policy = policy.map(|policy| policy & 0xffff_ffff);
        if param == 0 || policy.is_some_and(negative) || negative(pid) {
            return Err(Errno::EINVAL.into());
        }
        let mut priority = [0; 4];
        self.mm.read_user(param, &mut priority)?;
        self.ask_thread(pid, Ask::Schedule(policy, u32::from_le_bytes(priority)))
    }

    fn schedule(
        &mut self,
        tid: Tid,
        given: Option<u64>,
        priority: u32,
        caller: &Credentials,
    ) -> Result<(), Errno> {
        let thread = self.thread_by_tid(tid);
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
            return Err(Errno::EINVAL);
        }
        // What takes `CAP_SYS_NICE`, as `user_check_sched_setscheduler` has it.
        let limit = self.limits.real_time_priority();
        let raised = priority > 0
            && (new.policy != old.policy && limit == 0
                || priority > old.priority && u64::from(priority) > limit);
        let left_idle =
            old.policy == SCHED_IDLE && new.policy != SCHED_IDLE && !self.limits.allow_nice(nice);
        let unmarked = old.reset_on_fork && !new.reset_on_fork;
        if (raised || left_idle || unmarked) && !caller.capable(cap::SYS_NICE) {
            return Err(Errno::EPERM);
        }
        self.thread_by_tid_mut(tid).scheduling = new;
        Ok(())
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
    /// other's way, for which each thread has a CPU here, of those it asked
    /// to run on.
    pub(super) fn sys_getcpu(&mut self, cpu: u64, node: u64) -> SysResult {
        let cpus = self.thread().cpus & cpu_mask();
        let skipped = self.current_tid() % cpus.count_ones();
        // Without its lowest ones, the next is.
        let rest = (0..skipped).fold(cpus, |cpus, _| cpus & (cpus - 1));
        let of_thread = rest.trailing_zeros();
        for (at, value) in [(cpu, of_thread), (node, 0)] {
            if at != 0 {
                self.mm.write_user(at, &value.to_le_bytes())?;
            }
        }
        Ok(0)
    }

    pub(super) fn sys_sched_getparam(&mut self, pid: u64, param: u64) -> SysResult {
        // `struct sched_param`: only the priority.
        self.check_self(pid)?;
        let tid = match (pid & 0xffff_ffff) as u32 {
            0 => self.current_tid(),
            tid => tid,
        };
        let priority = self.thread_by_tid(tid).scheduling.priority;
        self.mm.write_user(param, &priority.to_le_bytes())?;
        Ok(0)
    }

    pub(super) fn sys_sched_getaffinity(&mut self, pid: u64, len: u64, mask: u64) -> SysResult {
        self.check_self(pid)?;
        if len < CPUMASK_SIZE || !len.is_multiple_of(CPUMASK_SIZE) {
            return Err(Errno::EINVAL.into());
        }
        let tid = match (pid & 0xffff_ffff) as u32 {
            0 => self.current_tid(),
            tid => tid,
        };
        let cpus = self.thread_by_tid(tid).cpus & cpu_mask();
        self.mm.write_user(mask, &cpus.to_le_bytes())?;
        // Linux copies only its own mask's size and returns that.
        Ok(CPUMASK_SIZE)
    }

    /// `sched_setaffinity(pid, len, mask)`. A thread is told of the CPUs it
    /// asked for, but macOS still chooses.
    pub(super) fn sys_sched_setaffinity(
        &mut self,
        pid: u64,
        len: u64,
        mask: u64,
    ) -> Result<SyscallResult, SysError> {
        let mut cpus = [0; 8];
        // A shorter mask has no more CPUs, and what is after is ignored.
        // The length is an `unsigned int`.
        let len = usize::try_from((len & 0xffff_ffff).min(CPUMASK_SIZE)).expect("at most 8");
        self.mm.read_user(mask, &mut cpus[..len])?;
        self.ask_priority(pid, Ask::SetCpus(u64::from_le_bytes(cpus)))
    }

    /// The threads `which` and `who` name, as `getpriority` and
    /// `setpriority` take them, but for `PRIO_PROCESS`, which names one: 0
    /// for `who` is the caller's own. The process is taken to be the
    /// only one of its group and its user, so both name every thread.
    fn priority_targets(&self, which: u64, who: u64) -> Result<Vec<Tid>, Errno> {
        let ids = self.ids();
        let who = (who & 0xffff_ffff) as u32;
        let own = match which {
            PRIO_PGRP => self.pgid(),
            PRIO_USER => ids.uid,
            _ => return Err(Errno::EINVAL),
        };
        if who == 0 || who == own {
            Ok(self.tids().collect())
        } else {
            Err(Errno::ESRCH)
        }
    }

    pub(super) fn sys_getpriority(
        &mut self,
        which: u64,
        who: u64,
    ) -> Result<SyscallResult, SysError> {
        if which == PRIO_PROCESS {
            return self.ask_priority(who, Ask::Nice);
        }
        // The best (lowest) nice value of the threads named.
        let nice = self
            .priority_targets(which, who)?
            .into_iter()
            .map(|tid| self.thread_by_tid(tid).nice)
            .min()
            .expect("priority_targets names at least one thread");
        let value = u64::try_from(20 - nice).expect("nice is at most 19");
        Ok(SyscallResult::Return(value))
    }

    pub(super) fn sys_setpriority(
        &mut self,
        which: u64,
        who: u64,
        nice: u64,
    ) -> Result<SyscallResult, SysError> {
        let nice = ((nice & 0xffff_ffff) as u32).cast_signed().clamp(-20, 19);
        if which == PRIO_PROCESS {
            return self.ask_priority(who, Ask::SetNice(nice));
        }
        // Each thread is set on its own, as Linux does: a refusal leaves
        // the others set.
        let caller = self.credentials().clone();
        let mut result = Ok(SyscallResult::Return(0));
        for tid in self.priority_targets(which, who)? {
            if let Err(errno) = self.set_nice(tid, nice, &caller) {
                result = Err(errno.into());
            }
        }
        result
    }

    /// [`Self::ask_thread`] for the priority and affinity calls, which know no
    /// thread by a negative ID, where the scheduling calls refuse it.
    fn ask_priority(&mut self, who: u64, ask: Ask) -> Result<SyscallResult, SysError> {
        if who >> 31 & 1 != 0 {
            return Err(Errno::ESRCH.into());
        }
        self.ask_thread(who, ask)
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
    use crate::syscall::testing::{IDS, err, process, process_of, ret};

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
            p.syscall(nr::PRCTL, [PR_GET_THP_DISABLE, 0, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_THP_DISABLE, 1, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_GET_THP_DISABLE, 0, 0, 0, 0, 0]),
            ret(1)
        );
        for bad in [
            [PR_SET_THP_DISABLE, 0, 1, 0, 0, 0],
            [PR_SET_THP_DISABLE, 0, 0, 1, 0, 0],
            [PR_SET_THP_DISABLE, 0, 0, 0, 1, 0],
            [PR_GET_THP_DISABLE, 1, 0, 0, 0, 0],
            [PR_GET_THP_DISABLE, 0, 1, 0, 0, 0],
            [PR_GET_THP_DISABLE, 0, 0, 1, 0, 0],
            [PR_GET_THP_DISABLE, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(p.syscall(nr::PRCTL, bad), err(Errno::EINVAL), "{bad:?}");
        }
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_SET_THP_DISABLE, 0, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::PRCTL, [PR_GET_THP_DISABLE, 0, 0, 0, 0, 0]),
            ret(0)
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
    fn a_group_is_named_by_its_own_id() {
        let (mut p, _) = process();
        p.set_session(77, 77);
        let ask = |p: &mut Process, who| p.syscall(nr::GETPRIORITY, [PRIO_PGRP, who, 0, 0, 0, 0]);
        assert_eq!(ask(&mut p, 77), ret(20));
        assert_eq!(ask(&mut p, 0), ret(20));
        assert_eq!(ask(&mut p, 4242), err(Errno::ESRCH));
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

    /// What `p`'s call returns, once done, if another process has a part in it.
    fn done(p: &mut Process, number: u64, args: [u64; 3]) -> i64 {
        let [a, b, c] = args;
        match p.syscall(number, [a, b, c, 0, 0, 0]) {
            Ok(SyscallResult::Return(value)) => value.cast_signed(),
            Ok(SyscallResult::Wait(rest)) => rest.run().cast_signed(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn another_processs_threads_can_be_scheduled() {
        const PID: u32 = 77;
        const EPERM: i64 = -1;
        const ESRCH: i64 = -3;
        const EACCES: i64 = -13;

        let kernel = Kernel::new();
        let dir = crate::fs::testing::TempDir::new();
        let (mut p, scratch) = process_of(&kernel, IDS, dir.path());
        let ids = crate::process::Identity { pid: PID, ..IDS };
        let (mut other, _) = process_of(&kernel, ids, dir.path());
        let tid = other.add_thread(0);
        let other = kernel.add(other).unwrap();
        let who = u64::from(tid);
        let nice = |tid| other.lock().unwrap().thread_by_tid(tid).nice;

        // As a user that may do nothing special.
        let plain = Credentials::new(IDS.uid, IDS.gid);
        p.set_credentials(plain.clone());
        other.lock().unwrap().set_credentials(plain);
        let five = [PRIO_PROCESS, who, 5];
        assert_eq!(done(&mut p, nr::SETPRIORITY, five), 0);
        assert_eq!((nice(tid), nice(PID)), (5, 0), "only the thread named");
        assert_eq!(done(&mut p, nr::GETPRIORITY, five), 15);
        let lower = [PRIO_PROCESS, who, 4];
        assert_eq!(done(&mut p, nr::SETPRIORITY, lower), EACCES);
        p.mm.write_user(scratch, &[0; 4]).unwrap();
        let batch = [who, SCHED_BATCH, scratch];
        assert_eq!(done(&mut p, nr::SCHED_SETSCHEDULER, batch), 0);
        assert_eq!(done(&mut p, nr::SCHED_GETSCHEDULER, [who, 0, 0]), 3);
        p.mm.write_user(scratch + 8, &1_u64.to_le_bytes()).unwrap();
        let first = [who, 8, scratch + 8];
        assert_eq!(done(&mut p, nr::SCHED_SETAFFINITY, first), 0);
        assert_eq!(other.lock().unwrap().thread_by_tid(tid).cpus, 1);

        let negative = [PRIO_PROCESS, 0xffff_ffff, 0];
        assert_eq!(done(&mut p, nr::GETPRIORITY, negative), ESRCH);
        assert_eq!(
            done(&mut p, nr::SCHED_GETSCHEDULER, [0xffff_ffff, 0, 0]),
            -22
        );

        // Another user's can be looked at, but not changed.
        let theirs = Credentials::new(IDS.uid + 1, IDS.gid);
        other.lock().unwrap().set_credentials(theirs);
        let six = [PRIO_PROCESS, who, 6];
        assert_eq!(done(&mut p, nr::SETPRIORITY, six), EPERM);
        assert_eq!(done(&mut p, nr::SCHED_SETSCHEDULER, batch), EPERM);
        assert_eq!(done(&mut p, nr::SCHED_SETAFFINITY, first), EPERM);
        assert_eq!(done(&mut p, nr::GETPRIORITY, six), 15);
        p.set_credentials(Credentials::new(0, 0));
        assert_eq!(done(&mut p, nr::SETPRIORITY, lower), 0, "root may");
        assert_eq!(nice(tid), 4);

        // One that ends between the call and its answer.
        let asked = p.syscall(nr::GETPRIORITY, [PRIO_PROCESS, who, 0, 0, 0, 0]);
        let Ok(SyscallResult::Wait(rest)) = asked else {
            panic!("{asked:?}");
        };
        other.lock().unwrap().abandon_thread(tid);
        assert_eq!(rest.run().cast_signed(), ESRCH);
        assert_eq!(done(&mut p, nr::GETPRIORITY, six), ESRCH);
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
            assert_eq!(p.is_real_time(), priority > 0);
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
    fn a_thread_keeps_the_cpus_it_asked_for() {
        let (mut p, scratch) = process();
        let all = cpu_mask();
        let set = |p: &mut Process, pid: u64, len: u64, cpus: u64| {
            p.mm.write_user(scratch, &cpus.to_le_bytes()).unwrap();
            p.syscall(nr::SCHED_SETAFFINITY, [pid, len, scratch, 0, 0, 0])
        };
        let get = |p: &mut Process, pid: u64| {
            let args = [pid, 8, scratch, 0, 0, 0];
            assert_eq!(p.syscall(nr::SCHED_GETAFFINITY, args), ret(8));
            let mut cpus = [0; 8];
            p.mm.read_user(scratch, &mut cpus).unwrap();
            u64::from_le_bytes(cpus)
        };
        // What it was told, given back, as .NET does.
        assert_eq!(set(&mut p, 0, 8, all), ret(0));
        assert_eq!(get(&mut p, 0), all);
        assert_eq!(set(&mut p, 0, 128, u64::MAX), ret(0));
        assert_eq!(get(&mut p, 0), all, "only those there are");

        let older = u64::from(p.add_thread(0));
        assert_eq!(set(&mut p, 0, 1, 0xff01), ret(0));
        assert_eq!(get(&mut p, 0), 1, "of a short mask, no more than it has");
        assert_eq!(get(&mut p, older), all, "another thread's stay");
        let newer = u64::from(p.add_thread(0));
        assert_eq!(get(&mut p, newer), 1, "a new thread has its creator's");
        assert_eq!(set(&mut p, older, 8, 1), ret(0));
        assert_eq!(get(&mut p, older), 1);

        for (len, cpus) in [(8, 0), (0, 1), (1, 0x100)] {
            let none = err(Errno::EINVAL);
            assert_eq!(set(&mut p, 0, len, cpus), none, "{len} {cpus:x}");
        }
        if all != u64::MAX {
            assert_eq!(set(&mut p, 0, 8, !all), err(Errno::EINVAL));
        }
        assert_eq!(get(&mut p, 0), 1, "a refusal changes nothing");
        for pid in [7, u64::MAX] {
            assert_eq!(set(&mut p, pid, 8, 1), err(Errno::ESRCH));
        }
        let nowhere = [0, 8, 0x10, 0, 0, 0];
        assert_eq!(
            p.syscall(nr::SCHED_SETAFFINITY, nowhere),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn a_thread_is_on_a_cpu_it_asked_for() {
        let (mut p, scratch) = process();
        let all = cpu_mask();
        for cpu in 0..all.count_ones() {
            for more in [0, 1, 1 << (all.count_ones() - 1)] {
                let cpus = 1_u64 << cpu | more;
                p.thread_mut().cpus = cpus;
                let args = [scratch, 0, 0, 0, 0, 0];
                assert_eq!(p.syscall(nr::GETCPU, args), ret(0));
                let mut on = [0; 4];
                p.mm.read_user(scratch, &mut on).unwrap();
                let on = u32::from_le_bytes(on);
                assert!(cpus >> on & 1 == 1, "{on} is not of {cpus:b}");
                let ones = (cpus & ((1 << on) - 1)).count_ones();
                assert_eq!(ones, p.current_tid() % cpus.count_ones());
            }
        }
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
