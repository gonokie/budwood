//! `seccomp`, `prctl`'s way to the same, and what filters do to calls.

use super::{SigInfo, SysError, SysResult, SyscallResult, gralloc};
use crate::creds::cap;
use crate::errno::Errno;
use crate::process::Process;
use crate::seccomp::{Action, Call, INSTRUCTION_SIZE, Program};
use crate::signal::Signal;
use crate::syscall::signal::{SIG_DFL, SIG_IGN};
use crate::vendor;

/// `prctl`'s modes.
const MODE_STRICT: u64 = 1;
const MODE_FILTER: u64 = 2;

/// `seccomp`'s operations.
const SET_MODE_STRICT: u64 = 0;
const SET_MODE_FILTER: u64 = 1;
const GET_ACTION_AVAIL: u64 = 2;
const GET_NOTIF_SIZES: u64 = 3;

/// `SECCOMP_FILTER_FLAG_LOG` and `SECCOMP_FILTER_FLAG_SPEC_ALLOW`, which
/// change nothing here.
const HARMLESS_FLAGS: u64 = 2 | 4;

/// `SECCOMP_FILTER_FLAG_TSYNC`: for every thread.
const TSYNC: u64 = 1;

/// The highest error a filter can give (`MAX_ERRNO`).
const MAX_ERRNO: u16 = 4095;

impl Process {
    /// Whether the current thread has filters, which the runtime then asks
    /// about each call ([`Process::filter_call`]).
    pub fn has_filters(&self) -> bool {
        self.thread().filters.count() > 0
    }

    /// Shows the current thread's filters a call, made just before `pc`.
    /// Gives what comes of it instead of the call, or `None` if the call is
    /// to be made. The runtime's own calls are not the filters' to judge.
    pub fn filter_call(&mut self, pc: u64, number: u64, args: [u64; 6]) -> Option<SyscallResult> {
        if vendor::call(number).is_some() || gralloc::Call::of(number).is_some() {
            return None;
        }
        // The call's number is `w8`.
        let number = u32::try_from(number & u64::from(u32::MAX)).expect("32 bits");
        let call = Call { number, pc, args };
        let killed = Some(SyscallResult::Killed(Signal::SIGSYS));
        match self.thread().filters.check(&call) {
            Action::Allow => None,
            Action::Ask => Some(SyscallResult::Return(Errno::ENOSYS.as_syscall_return())),
            Action::Errno(error) => Some(SyscallResult::Return(
                u64::from(error.min(MAX_ERRNO)).wrapping_neg(),
            )),
            Action::Trap(data) => {
                let handler = self.signals.action(Signal::SIGSYS).handler;
                let signals = &mut self.thread_mut().signals;
                let blocked = signals.mask & Signal::SIGSYS.mask_bit() != 0;
                if blocked || matches!(handler, SIG_DFL | SIG_IGN) {
                    return killed;
                }
                signals.pending.add(SigInfo::filtered(&call, data));
                // The registers stay as they were for the call.
                Some(SyscallResult::Return(args[0]))
            }
            Action::KillThread if self.thread_count() > 1 => Some(self.sys_exit(0)),
            Action::KillThread | Action::KillProcess => killed,
        }
    }

    /// `prctl(PR_SET_SECCOMP, mode, program)`.
    pub(super) fn set_seccomp_mode(&mut self, mode: u64, program: u64) -> SysResult {
        match mode {
            MODE_STRICT => self.sys_seccomp(SET_MODE_STRICT, 0, 0),
            MODE_FILTER => self.sys_seccomp(SET_MODE_FILTER, 0, program),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// `seccomp(operation, flags, args)`.
    pub(super) fn sys_seccomp(&mut self, operation: u64, flags: u64, args: u64) -> SysResult {
        match operation {
            // How programs see whether the call is there.
            SET_MODE_STRICT if flags != 0 || args != 0 => Err(Errno::EINVAL.into()),
            SET_MODE_FILTER if flags & !(HARMLESS_FLAGS + TSYNC) == 0 => {
                self.add_filter(args, flags & TSYNC != 0)
            }
            GET_ACTION_AVAIL if flags == 0 => {
                let mut action = [0; 4];
                self.mm.read_user(args, &mut action)?;
                let action = u32::from_le_bytes(action);
                let unknown = Action::of(action) == Action::KillProcess && action != 0x8000_0000;
                if unknown || action & 0xffff != 0 {
                    return Err(Errno::EOPNOTSUPP.into());
                }
                Ok(0)
            }
            SET_MODE_STRICT | SET_MODE_FILTER | GET_NOTIF_SIZES => Err(SysError::Unsupported(
                format!("seccomp operation {operation} with flags {flags:#x}"),
            )),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// Adds the filter a `struct sock_fprog` at `at` names. With `to_all`,
    /// every thread then has the caller's filters, unless one has some that
    /// the caller lacks: that one's ID is given, and nothing changes.
    fn add_filter(&mut self, at: u64, to_all: bool) -> SysResult {
        let mut header = [0; 16];
        self.mm.read_user(at, &mut header)?;
        let count = usize::from(u16::from_le_bytes([header[0], header[1]]));
        let start = u64::from_le_bytes(header[8..].try_into().expect("8 bytes"));
        // Or a program it runs could gain privileges and be misled.
        if !self.thread().no_new_privs && !self.credentials().capable(cap::SYS_ADMIN) {
            return Err(Errno::EACCES.into());
        }
        let mut bytes = vec![0; count * INSTRUCTION_SIZE];
        self.mm.read_user(start, &mut bytes)?;
        let program = Program::new(&bytes)?;
        if to_all {
            let own = &self.thread().filters;
            let mut threads = self.threads_with_ids();
            if let Some((other, _)) = threads.find(|(_, t)| !own.start_with(&t.filters)) {
                return Ok(other.into());
            }
        }
        self.thread_mut().filters.add(program)?;
        if to_all {
            let filters = self.thread().filters.clone();
            let no_new_privs = self.thread().no_new_privs;
            for thread in self.threads_mut() {
                thread.filters = filters.clone();
                thread.no_new_privs |= no_new_privs;
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{err, process, ret};
    use super::*;
    use crate::creds::Credentials;
    use crate::seccomp::testing::program;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;

    const PR_GET_SECCOMP: u64 = 21;
    const PR_SET_SECCOMP: u64 = 22;
    const PC: u64 = 0x5000;

    /// Writes a filter that gives `result` for `getppid` and allows the
    /// rest, and returns where its `struct sock_fprog` is.
    fn write_filter(p: &mut Process, at: u64, result: u32) -> u64 {
        let getppid = u32::try_from(nr::GETPPID).unwrap();
        let code = program(&[
            (0x20, 0, 0, 0),
            (0x15, 0, 1, getppid),
            (0x06, 0, 0, result),
            (0x06, 0, 0, 0x7fff_0000),
        ]);
        p.mm.write_user(at + 16, &code).unwrap();
        p.mm.write_user(at, &4u64.to_le_bytes()).unwrap();
        p.mm.write_user(at + 8, &(at + 16).to_le_bytes()).unwrap();
        at
    }

    fn filtered(result: u32) -> (Process, u64) {
        let (mut p, scratch) = process();
        p.thread_mut().no_new_privs = true;
        let at = write_filter(&mut p, scratch, result);
        assert_eq!(p.syscall(nr::SECCOMP, [1, 0, at, 0, 0, 0]), ret(0));
        assert_eq!(p.filter_call(PC, nr::GETPID, [0; 6]), None);
        (p, scratch)
    }

    #[test]
    fn a_filter_is_added_and_stays() {
        let (mut p, scratch) = process();
        p.set_credentials(Credentials::service(1000, 1000, &[], None));
        let at = write_filter(&mut p, scratch, 0);
        let set =
            |p: &mut Process, mode, at| p.syscall(nr::PRCTL, [PR_SET_SECCOMP, mode, at, 0, 0, 0]);
        let get = |p: &mut Process| p.syscall(nr::PRCTL, [PR_GET_SECCOMP, 0, 0, 0, 0, 0]);
        assert_eq!(set(&mut p, 2, at), err(Errno::EACCES));
        assert!(!p.has_filters());
        assert_eq!(get(&mut p), ret(0));
        let status = |p: &Process| {
            let text = p.generated_file(b"/proc/self/status").unwrap();
            let text = String::from_utf8(text).unwrap();
            let lines = text.lines().filter(|l| l.starts_with("Seccomp"));
            lines.collect::<Vec<_>>().join(" ")
        };
        assert_eq!(status(&p), "Seccomp:\t0 Seccomp_filters:\t0");
        p.thread_mut().no_new_privs = true;
        assert_eq!(set(&mut p, 3, at), err(Errno::EINVAL));
        assert_eq!(set(&mut p, 2, 0x10), err(Errno::EFAULT));
        assert_eq!(set(&mut p, 2, at), ret(0));
        assert!(p.has_filters());
        assert_eq!(get(&mut p), ret(2));
        assert_eq!(status(&p), "Seccomp:\t2 Seccomp_filters:\t1");
        // A new thread has it too.
        let tid = p.add_thread(0);
        p.switch_to(tid);
        assert!(p.has_filters());
        // Privilege does as well as no new ones.
        let (mut p, scratch) = process();
        p.set_credentials(Credentials::service(0, 0, &[], Some(1 << cap::SYS_ADMIN)));
        let at = write_filter(&mut p, scratch, 0);
        assert_eq!(set(&mut p, 2, at), ret(0));
    }

    #[test]
    fn bad_programs_and_operations_are_refused() {
        let (mut p, scratch) = process();
        p.thread_mut().no_new_privs = true;
        let at = write_filter(&mut p, scratch, 0);
        let seccomp = |p: &mut Process, args: [u64; 3]| {
            p.syscall(nr::SECCOMP, [args[0], args[1], args[2], 0, 0, 0])
        };
        for count in [0u64, 5] {
            // The fifth instruction, all zeros, returns nothing.
            p.mm.write_user(at, &count.to_le_bytes()).unwrap();
            assert_eq!(seccomp(&mut p, [1, 0, at]), err(Errno::EINVAL), "{count}");
        }
        assert_eq!(seccomp(&mut p, [4, 0, at]), err(Errno::EINVAL));
        assert_eq!(seccomp(&mut p, [2, 1, at]), err(Errno::EINVAL));
        // Strict mode takes neither flags nor an argument.
        assert_eq!(seccomp(&mut p, [0, 1, 0]), err(Errno::EINVAL));
        assert_eq!(seccomp(&mut p, [0, 0, at]), err(Errno::EINVAL));
        assert!(matches!(
            seccomp(&mut p, [0, 0, 0]),
            Err(SyscallError::Unsupported(_))
        ));
        // How programs see that filters can go to every thread.
        assert_eq!(seccomp(&mut p, [1, 1, 0]), err(Errno::EFAULT));
        assert!(matches!(
            p.syscall(nr::PRCTL, [PR_SET_SECCOMP, 1, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported(_))
        ));
        for (operation, flags) in [(1, 8), (1, 16), (3, 0)] {
            assert!(
                matches!(
                    seccomp(&mut p, [operation, flags, at]),
                    Err(SyscallError::Unsupported(_))
                ),
                "{operation} {flags}"
            );
        }
        write_filter(&mut p, scratch, 0);
        assert!(!p.has_filters());
        assert_eq!(seccomp(&mut p, [1, 6, at]), ret(0));
        assert!(p.has_filters());
        for (action, known) in [
            (0x8000_0000u32, true),
            (0, true),
            (0x7fff_0000, true),
            (0x0005_0001, false),
            (0x1234_0000, false),
        ] {
            p.mm.write_user(scratch, &action.to_le_bytes()).unwrap();
            let expected = if known {
                ret(0)
            } else {
                err(Errno::EOPNOTSUPP)
            };
            assert_eq!(seccomp(&mut p, [2, 0, scratch]), expected, "{action:#x}");
        }
        assert_eq!(seccomp(&mut p, [2, 0, 0x10]), err(Errno::EFAULT));
    }

    #[test]
    fn filters_fail_calls_and_end_threads() {
        let result = |action: u32| {
            let (mut p, _) = filtered(action);
            p.filter_call(PC, nr::GETPPID, [0; 6])
        };
        let failed = |code: i64| Some(SyscallResult::Return(code.cast_unsigned()));
        assert_eq!(result(0x7fff_0000), None);
        assert_eq!(result(0x0005_000d), failed(-13));
        assert_eq!(result(0x0005_0000), failed(0));
        assert_eq!(result(0x0005_ffff), failed(-4095));
        assert_eq!(result(0x7ff0_0000), failed(-38), "no tracer");
        let killed = Some(SyscallResult::Killed(Signal::SIGSYS));
        assert_eq!(result(0x8000_0000), killed);
        assert_eq!(result(0), killed, "the only thread");
        let (mut p, _) = filtered(0);
        let tid = p.add_thread(0);
        p.switch_to(tid);
        assert_eq!(
            p.filter_call(PC, nr::GETPPID, [0; 6]),
            Some(SyscallResult::ThreadExit)
        );
        assert_eq!(p.thread_count(), 1);
        // The high half of `x8` is no part of the number.
        let (mut p, _) = filtered(0x8000_0000);
        assert_eq!(p.filter_call(PC, nr::GETPPID | 1 << 32, [0; 6]), killed);
    }

    #[test]
    fn the_runtimes_own_calls_are_not_filtered() {
        let (mut p, scratch) = process();
        p.thread_mut().no_new_privs = true;
        let at = write_filter(&mut p, scratch, 0);
        // One instruction, which ends the process.
        p.mm.write_user(at, &1u64.to_le_bytes()).unwrap();
        p.mm.write_user(at + 16, &program(&[(6, 0, 0, 0x8000_0000)]))
            .unwrap();
        assert_eq!(p.syscall(nr::SECCOMP, [1, 0, at, 0, 0, 0]), ret(0));
        assert!(p.filter_call(PC, nr::GETPID, [0; 6]).is_some());
        for own in [gralloc::FIRST, vendor::FIRST] {
            assert_eq!(p.filter_call(PC, own.into(), [0; 6]), None);
        }
    }

    #[test]
    fn a_trapped_call_sends_the_thread_a_signal() {
        let args = [11, 12, 13, 14, 15, 16];
        let killed = Some(SyscallResult::Killed(Signal::SIGSYS));
        let (mut p, scratch) = filtered(0x0003_0007);
        assert_eq!(p.filter_call(PC, nr::GETPPID, args), killed, "no handler");
        let mut action = [0; 32];
        action[..8].copy_from_slice(&0x7000u64.to_le_bytes());
        p.mm.write_user(scratch, &action).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [31, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        p.thread_mut().signals.mask = Signal::SIGSYS.mask_bit();
        assert_eq!(p.filter_call(PC, nr::GETPPID, args), killed, "blocked");
        p.thread_mut().signals.mask = 0;
        assert_eq!(p.thread().signals.pending.set(), 0);
        assert_eq!(
            p.filter_call(PC, nr::GETPPID, args),
            Some(SyscallResult::Return(11)),
            "x0 as it was"
        );
        assert_eq!(p.thread().signals.pending.set(), Signal::SIGSYS.mask_bit());
        let info = SigInfo::filtered(
            &Call {
                number: 173,
                pc: PC,
                args,
            },
            7,
        );
        let word = |at: usize| u32::from_le_bytes(info.bytes()[at..at + 4].try_into().unwrap());
        assert_eq!([word(0), word(4), word(8)], [31, 7, 1]);
        assert_eq!([word(16), word(20)], [0x5000, 0]);
        assert_eq!([word(24), word(28)], [173, crate::seccomp::ARCH]);
    }

    #[test]
    fn a_filter_can_go_to_every_thread() {
        const TSYNC: u64 = 1;
        let (mut p, scratch) = process();
        let own = p.current_tid();
        let at = write_filter(&mut p, scratch, 0x0005_0001);
        let add = |p: &mut Process, flags| p.syscall(nr::SECCOMP, [1, flags, at, 0, 0, 0]);
        // pthread_create's flags.
        let ids = scratch + 4096;
        let Ok(SyscallResult::Spawn(thread)) =
            p.syscall(nr::CLONE, [0x3d_0f00, ids, ids, 0, ids, 0])
        else {
            panic!("clone");
        };
        let count = |p: &Process, tid| {
            let mut threads = p.threads_with_ids();
            let (_, thread) = threads.find(|&(id, _)| id == tid).unwrap();
            (thread.filters.count(), thread.no_new_privs)
        };
        p.thread_mut().no_new_privs = true;
        assert_eq!(add(&mut p, 0), ret(0));
        assert_eq!(
            (count(&p, own), count(&p, thread.tid)),
            ((1, true), (0, false))
        );
        assert_eq!(add(&mut p, TSYNC), ret(0));
        assert_eq!(
            (count(&p, own), count(&p, thread.tid)),
            ((2, true), (2, true))
        );
        // One with a filter of its own is in the way.
        p.switch_to(thread.tid);
        assert_eq!(add(&mut p, 0), ret(0));
        p.switch_to(own);
        assert_eq!(add(&mut p, TSYNC), ret(thread.tid.into()));
        assert_eq!((count(&p, own).0, count(&p, thread.tid).0), (2, 3));
    }
}
