//! Descriptors of processes: `pidfd_open` and `pidfd_send_signal`. They can
//! be waited for too, with `waitid`, and `poll` finds them readable once
//! their process has ended.

use std::sync::Arc;

use super::pending::{SI_TKILL, Sender};
use super::signal::Target;
use super::{ExternalSignal, SignalOutcome, SysError, SysResult, SyscallResult};
use crate::errno::Errno;
use crate::fs::{Description, Ending, Object, OpenFlags, fd_arg};
use crate::process::Process;
use crate::sigframe::SIGINFO_SIZE;
use crate::signal::Signal;

/// The process `file` refers to, or `EBADF` if it is no pidfd.
fn ending_of(file: &Description) -> Result<&Arc<Ending>, Errno> {
    match file.object_ref() {
        Some(Object::Pid(ending)) => Ok(ending),
        _ => Err(Errno::EBADF),
    }
}

/// The ID of the process `file` refers to, or `EBADF` if it is no pidfd.
pub(super) fn pid_of(file: &Description) -> Result<u32, Errno> {
    ending_of(file).map(|ending| ending.pid())
}

impl Process {
    /// `pidfd_open(pid, flags)`.
    pub(super) fn sys_pidfd_open(&mut self, pid: u64, flags: u64) -> SysResult {
        let flags = u32::try_from(flags & 0xffff_ffff).expect("32 bits");
        let pid = ((pid & 0xffff_ffff) as u32).cast_signed();
        if flags & !OpenFlags::NONBLOCK != 0 || pid <= 0 {
            return Err(Errno::EINVAL.into());
        }
        let pid = pid.cast_unsigned();
        let Some(ending) = self.kernel().ending(pid) else {
            // Only a process's first thread stands for it.
            let thread = self.has_thread(pid);
            return Err(if thread { Errno::EINVAL } else { Errno::ESRCH }.into());
        };
        let file = Arc::new(Description::pid(ending, flags));
        Ok(self.fds.insert(file, true)? as u64)
    }

    /// `pidfd_send_signal(pidfd, signal, info, flags)`.
    pub(super) fn sys_pidfd_send_signal(
        &mut self,
        pidfd: u64,
        signal: u64,
        info: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        if flags & 0xffff_ffff != 0 {
            return Err(Errno::EINVAL.into());
        }
        let file = Arc::clone(self.fds.get(fd_arg(pidfd)?)?);
        let ending = ending_of(&file)?;
        let gone = ending.poll() != 0;
        let pid = ending.pid();
        if info == 0 {
            if gone {
                return Err(Errno::ESRCH.into());
            }
            return self.sys_kill(pid.into(), signal);
        }
        let mut bytes = [0; SIGINFO_SIZE];
        self.mm.read_user(info, &mut bytes)?;
        let word = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        if u64::from(word(0).cast_unsigned()) != signal & 0xffff_ffff {
            return Err(Errno::EINVAL.into());
        }
        let own = pid == self.ids().pid;
        // Only to itself may a process pass a signal off as the kernel's.
        if !own && (word(8) >= 0 || word(8) == SI_TKILL) {
            return Err(Errno::EPERM.into());
        }
        if gone {
            return Err(Errno::ESRCH.into());
        }
        let sender = Sender::Queue(Box::new(bytes));
        if own {
            return self.send_self(signal, Some(Target::Process), sender);
        }
        let named = Signal::from_number(signal);
        if signal != 0 && named.is_none() {
            return Err(Errno::EINVAL.into());
        }
        if !self.may_signal(pid, named) {
            return Err(Errno::EPERM.into());
        }
        let Some(signal) = named else {
            return Ok(SyscallResult::Return(0));
        };
        Ok(SyscallResult::Signal(ExternalSignal {
            targets: vec![pid],
            self_outcome: SignalOutcome::Delivered,
            info: self.siginfo(signal, sender),
            timer: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Mutex, PoisonError};

    use super::*;
    use crate::creds::{Credentials, cap};
    use crate::kernel::{ExitStatus, Kernel};
    use crate::process::Identity;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process_of, ret};
    use crate::wait::{WaitEnd, Waiter, events};

    const OTHER: u32 = IDS.pid + 1;

    /// A process, its scratch memory, and a child of it.
    fn family() -> (Arc<Mutex<Process>>, u64, Arc<Mutex<Process>>) {
        let kernel = Kernel::new();
        let (parent, scratch) = process_of(&kernel, IDS, Path::new("/"));
        let ids = Identity {
            pid: OTHER,
            ppid: IDS.pid,
            ..IDS
        };
        let (child, _) = process_of(&kernel, ids, Path::new("/"));
        let parent = kernel.add(parent).unwrap();
        (parent, scratch, kernel.add(child).unwrap())
    }

    fn open(p: &mut Process, pid: u32, flags: u32) -> u64 {
        match p.syscall(nr::PIDFD_OPEN, [pid.into(), flags.into(), 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
            other => panic!("pidfd_open: {other:?}"),
        }
    }

    #[test]
    fn a_pidfd_is_readable_once_its_process_ends() {
        let (parent, _, _child) = family();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let fd = open(&mut p, OTHER, 0);
        let file = Arc::clone(p.fds.get(fd_arg(fd).unwrap()).unwrap());
        assert!(p.fds.cloexec(fd_arg(fd).unwrap()).unwrap());
        assert_eq!(file.path(), b"anon_inode:[pidfd]");
        assert_eq!(file.poll(), 0);
        assert_eq!(file.read(&mut [0; 8]), Err(Errno::EINVAL));
        assert_eq!(file.write(&[0; 8], false), Err(Errno::EINVAL));
        let [early, edge, late] = [(); 3].map(|()| Arc::new(Waiter::new()));
        file.wait(&early, events::IN);
        file.watch(&edge, events::IN);
        assert_eq!((early.ended(), edge.ended()), (None, None));
        p.kernel().record_exit(OTHER, ExitStatus::Exited(3));
        assert_eq!(early.ended(), Some(WaitEnd::Woken));
        assert_eq!(edge.ended(), Some(WaitEnd::Woken));
        assert_eq!(file.poll(), events::IN | events::RDNORM);
        file.wait(&late, events::OUT);
        assert_eq!(late.ended(), None);
        file.wait(&late, events::IN);
        assert_eq!(late.ended(), Some(WaitEnd::Woken));
        // One opened now, of what is left of the process, too.
        let fd = open(&mut p, OTHER, 0);
        assert_ne!(p.fds.get(fd_arg(fd).unwrap()).unwrap().poll(), 0);
    }

    #[test]
    fn a_process_never_run_ends_for_its_pidfds_too() {
        let (parent, _, child) = family();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let fd = open(&mut p, OTHER, 0);
        p.kernel().drop_unexited(OTHER);
        assert_ne!(p.fds.get(fd_arg(fd).unwrap()).unwrap().poll(), 0);
        drop(child);
    }

    #[test]
    fn only_processes_have_pidfds() {
        let (parent, scratch, _child) = family();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let call =
            |p: &mut Process, pid: u64, flags| p.syscall(nr::PIDFD_OPEN, [pid, flags, 0, 0, 0, 0]);
        assert_eq!(call(&mut p, 999, 0), err(Errno::ESRCH));
        for pid in [0, u64::MAX, 1 << 31] {
            assert_eq!(call(&mut p, pid, 0), err(Errno::EINVAL));
        }
        assert_eq!(call(&mut p, OTHER.into(), 1), err(Errno::EINVAL));
        let Ok(SyscallResult::Spawn(thread)) =
            p.syscall(nr::CLONE, [0x3d_0f00, scratch, scratch, 0, scratch, 0])
        else {
            panic!("clone");
        };
        assert_eq!(call(&mut p, thread.tid.into(), 0), err(Errno::EINVAL));
        assert_eq!(p.thread_ids(), [IDS.pid, thread.tid]);
    }

    #[test]
    fn signals_go_to_the_process_a_pidfd_names() {
        let (parent, scratch, _child) = family();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let (own, other) = (open(&mut p, IDS.pid, 0), open(&mut p, OTHER, 0));
        let send = |p: &mut Process, fd, signal, info, flags| {
            p.syscall(nr::PIDFD_SEND_SIGNAL, [fd, signal, info, flags, 0, 0])
        };
        let to = |result: Result<SyscallResult, SyscallError>| match result {
            Ok(SyscallResult::Signal(signal)) => (signal.targets, signal.info),
            other => panic!("a signal, not {other:?}"),
        };
        let info = |p: &mut Process, signal: i32, code: i32| {
            let mut bytes = [0; SIGINFO_SIZE];
            bytes[..4].copy_from_slice(&signal.to_le_bytes());
            bytes[8..12].copy_from_slice(&code.to_le_bytes());
            bytes[24] = 0x5a;
            p.mm.write_user(scratch, &bytes).unwrap();
        };
        assert_eq!(send(&mut p, other, 0, 0, 0), ret(0));
        assert_eq!(send(&mut p, own, 0, 0, 0), ret(0));
        assert_eq!(to(send(&mut p, other, 9, 0, 0)).0, [OTHER]);
        assert_eq!(send(&mut p, other, 65, 0, 0), err(Errno::EINVAL));
        assert_eq!(send(&mut p, other, 9, 0, 1), err(Errno::EINVAL));
        assert_eq!(send(&mut p, 0, 9, 0, 0), err(Errno::EBADF));
        assert_eq!(send(&mut p, 99, 9, 0, 0), err(Errno::EBADF));
        // With what comes with it (`SI_QUEUE`), but not as the kernel's.
        info(&mut p, 10, -1);
        let (targets, sent) = to(send(&mut p, other, 10, scratch, 0));
        assert_eq!((targets, sent.bytes()[24]), (vec![OTHER], 0x5a));
        assert_eq!(send(&mut p, other, 12, scratch, 0), err(Errno::EINVAL));
        info(&mut p, 0, -1);
        assert_eq!(send(&mut p, other, 0, scratch, 0), ret(0));
        info(&mut p, 65, -1);
        assert_eq!(send(&mut p, other, 65, scratch, 0), err(Errno::EINVAL));
        for code in [0, 1, -6] {
            info(&mut p, 28, code);
            assert_eq!(send(&mut p, other, 28, scratch, 0), err(Errno::EPERM));
            // SIGWINCH, which it ignores.
            assert_eq!(send(&mut p, own, 28, scratch, 0), ret(0));
        }
        p.kernel().record_exit(OTHER, ExitStatus::Exited(0));
        assert_eq!(send(&mut p, other, 9, 0, 0), err(Errno::ESRCH));
        info(&mut p, 9, -1);
        assert_eq!(send(&mut p, other, 9, scratch, 0), err(Errno::ESRCH));
    }

    #[test]
    fn signals_go_to_processes_of_the_same_user() {
        const SIGCONT: u64 = 18;
        let (parent, scratch, child) = family();
        let lock = |p: &Arc<Mutex<Process>>, creds| {
            let mut p = p.lock().unwrap_or_else(PoisonError::into_inner);
            p.set_credentials(creds);
        };
        let fd = open(&mut parent.lock().unwrap(), OTHER, 0);
        let check = |case: &str, own: Credentials, other: Credentials, signal: u64, may: bool| {
            let what = format!("{case}, signal {signal}");
            lock(&parent, own);
            lock(&child, other);
            let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
            let mut bytes = [0; SIGINFO_SIZE];
            bytes[0] = signal.to_le_bytes()[0];
            bytes[8..12].copy_from_slice(&(-1_i32).to_le_bytes());
            p.mm.write_user(scratch, &bytes).unwrap();
            let mut results = [
                (nr::KILL, [OTHER.into(), signal, 0]),
                (nr::PIDFD_SEND_SIGNAL, [fd, signal, 0]),
                (nr::PIDFD_SEND_SIGNAL, [fd, signal, scratch]),
            ]
            .map(|(number, [a, b, c])| p.syscall(number, [a, b, c, 0, 0, 0]))
            .into_iter();
            if !may {
                assert!(results.all(|r| r == err(Errno::EPERM)), "{what}");
            } else if signal == 0 {
                assert!(results.all(|r| r == ret(0)), "{what}");
            } else {
                assert!(
                    results
                        .all(|r| matches!(r, Ok(SyscallResult::Signal(s)) if s.targets == [OTHER])),
                    "{what}"
                );
            }
            // Whether or not it may, it is told of what does not exist.
            let kill = |p: &mut Process, pid: u32, signal| {
                p.syscall(nr::KILL, [pid.into(), signal, 0, 0, 0, 0])
            };
            assert_eq!(kill(&mut p, 999, signal), err(Errno::ESRCH));
            assert_eq!(kill(&mut p, OTHER, 65), err(Errno::EINVAL));
        };
        let user = |id| Credentials::new(id, id);
        // An app and another; and itself, whatever the group.
        for signal in [0, 9, SIGCONT - 1] {
            check("another app", user(10001), user(10002), signal, false);
            check("root's", user(10001), user(0), signal, false);
            check(
                "its own",
                user(10001),
                Credentials::new(10001, 7),
                signal,
                true,
            );
            check("from root", user(0), user(10002), signal, true);
        }
        // By its real or effective ID, to the real or saved one.
        let ids = |real, effective, saved| {
            let mut creds = user(5);
            (creds.uid.real, creds.uid.effective, creds.uid.saved) = (real, effective, saved);
            creds
        };
        for (case, own, other, may) in [
            ("real to real", ids(1, 5, 5), ids(1, 6, 7), true),
            ("real to saved", ids(1, 5, 5), ids(6, 7, 1), true),
            ("effective to real", ids(5, 1, 5), ids(1, 6, 7), true),
            ("effective to saved", ids(5, 1, 5), ids(6, 7, 1), true),
            ("from the saved one", ids(5, 5, 1), ids(1, 1, 1), false),
            ("to the effective one", ids(1, 1, 1), ids(5, 1, 5), false),
        ] {
            check(case, own, other, 9, may);
        }
        // With the capability, whoever it is.
        let service = Credentials::service(1000, 1000, &[], Some(1 << cap::KILL));
        check("with the capability", service, user(10002), 9, true);
        let service = Credentials::service(1000, 1000, &[], Some(!(1 << cap::KILL)));
        check("with all others", service, user(10002), 9, false);
        // To go on, only to its session's.
        check("another session", user(10001), user(10002), SIGCONT, false);
    }

    #[test]
    fn a_group_gets_a_signal_as_far_as_it_may() {
        const SIGCONT: u64 = 18;
        let kernel = Kernel::new();
        let (parent, _) = process_of(&kernel, IDS, Path::new("/"));
        let parent = kernel.add(parent).unwrap();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let mut fork = || {
            p.syscall(nr::CLONE, [17, 0, 0, 0, 0, 0]).unwrap();
            let child = p.take_forked_child().unwrap();
            (child.ids().pid, kernel.add(child).unwrap())
        };
        let ((same, first), (other, second)) = (fork(), fork());
        // They have a group of their own.
        kernel.setpgid(IDS.pid, same, same).unwrap();
        kernel.setpgid(IDS.pid, other, same).unwrap();
        let app = |id| Credentials::new(id, id);
        for (process, id) in [(&first, 10001), (&second, 10002)] {
            process.lock().unwrap().set_credentials(app(id));
        }
        p.set_credentials(app(10001));
        let kill = |p: &mut Process, to: i64, signal| match p
            .syscall(nr::KILL, [to.cast_unsigned(), signal, 0, 0, 0, 0])
        {
            Ok(SyscallResult::Signal(signal)) => signal.targets,
            failed if failed == err(Errno::EPERM) => vec![],
            other => panic!("{other:?}"),
        };
        let group = -i64::from(same);
        assert_eq!(kill(&mut p, group, 15), [same]);
        // Any of its session's may be told to go on.
        assert_eq!(kill(&mut p, group, SIGCONT), [same, other]);
        assert_eq!(kill(&mut p, other.into(), SIGCONT), [other]);
        p.set_credentials(app(10003));
        assert_eq!(kill(&mut p, group, 15), [0; 0], "EPERM");
        // Its own group has itself, whom it may always signal.
        kernel.setpgid(IDS.pid, other, IDS.pid).unwrap();
        let own = p.syscall(nr::KILL, [0, 15, 0, 0, 0, 0]);
        assert_eq!(
            own,
            Ok(SyscallResult::Killed(Signal::from_number(15).unwrap()))
        );
    }

    #[test]
    fn waitid_waits_for_the_process_a_pidfd_names() {
        const P_PIDFD: u64 = 3;
        const WNOHANG: u64 = 1;
        const WEXITED: u64 = 4;
        let (parent, scratch, _child) = family();
        let mut p = parent.lock().unwrap_or_else(PoisonError::into_inner);
        let (waits, never) = (
            open(&mut p, OTHER, 0),
            open(&mut p, OTHER, OpenFlags::NONBLOCK),
        );
        let wait = |p: &mut Process, fd, options| {
            p.syscall(nr::WAITID, [P_PIDFD, fd, scratch, options, 0, 0])
        };
        assert_eq!(wait(&mut p, 0, WEXITED), err(Errno::EBADF));
        assert!(matches!(
            wait(&mut p, waits, WEXITED),
            Ok(SyscallResult::Block(_))
        ));
        assert_eq!(wait(&mut p, never, WEXITED), err(Errno::EAGAIN));
        assert_eq!(wait(&mut p, never, WEXITED | WNOHANG), ret(0));
        p.kernel().record_exit(OTHER, ExitStatus::Exited(3));
        assert_eq!(wait(&mut p, never, WEXITED), ret(0));
        let mut info = [0; SIGINFO_SIZE];
        p.mm.read_user(scratch, &mut info).unwrap();
        assert_eq!((&info[16..20], info[24]), (&OTHER.to_le_bytes()[..], 3));
        assert_eq!(wait(&mut p, waits, WEXITED), err(Errno::ECHILD));
    }
}
