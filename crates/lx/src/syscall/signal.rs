//! Signal dispositions, the signal mask, the alternate signal stack, and
//! signals a process sends itself.
//!
//! The runtime records dispositions exactly as Linux validates them, so
//! programs that install handlers (as Bionic and ART do at startup) see
//! consistent state. Blocked signals wait (see [`super::pending`]). Running
//! handlers is not implemented yet: a fault still terminates the process,
//! and a signal that would run a handler is reported as unsupported.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::pending::{Pending, Sender};
use super::{SysError, SysResult, SyscallResult};
use crate::errno::Errno;
use crate::process::{Process, Tid};
use crate::signal::{DefaultAction, Signal};
use crate::wait::Waiter;

const NSIG: usize = Signal::MAX as usize;
/// Size of the kernel's `sigset_t`.
pub(super) const SIGSET_SIZE: u64 = 8;
/// SIGKILL and SIGSTOP can be neither caught nor blocked.
pub(super) const UNBLOCKABLE: u64 = Signal::SIGKILL.mask_bit() | Signal::SIGSTOP.mask_bit();
pub(super) const SIG_DFL: u64 = 0;
pub(super) const SIG_IGN: u64 = 1;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;

/// Who a signal is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Target {
    /// The whole process.
    Process,
    /// One thread.
    Thread(Tid),
}

/// A process or thread ID argument, which must be positive.
fn positive_id(id: u64) -> Result<Tid, Errno> {
    let id = ((id & 0xffff_ffff) as u32).cast_signed();
    if id <= 0 {
        return Err(Errno::EINVAL);
    }
    Ok(id.cast_unsigned())
}

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
/// Linux's `MINSIGSTKSZ` on arm64.
const MINSIGSTKSZ: u64 = 5120;

/// A `struct sigaction` as the arm64 kernel lays it out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SigAction {
    /// `sa_handler` / `sa_sigaction` (0 is `SIG_DFL`, 1 is `SIG_IGN`).
    pub handler: u64,
    /// `sa_flags`.
    pub flags: u64,
    /// `sa_restorer`.
    pub restorer: u64,
    /// `sa_mask`.
    pub mask: u64,
}

impl SigAction {
    const SIZE: usize = 32;

    fn decode(bytes: &[u8; Self::SIZE]) -> Self {
        let word =
            |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        Self {
            handler: word(0),
            flags: word(1),
            restorer: word(2),
            mask: word(3),
        }
    }

    fn encode(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        for (i, word) in [self.handler, self.flags, self.restorer, self.mask]
            .into_iter()
            .enumerate()
        {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// A `stack_t`: the alternate signal stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AltStack {
    sp: u64,
    flags: u32,
    size: u64,
}

impl Default for AltStack {
    fn default() -> Self {
        Self {
            sp: 0,
            flags: SS_DISABLE,
            size: 0,
        }
    }
}

impl AltStack {
    const SIZE: usize = 24;

    fn encode(self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[..8].copy_from_slice(&self.sp.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[16..].copy_from_slice(&self.size.to_le_bytes());
        out
    }
}

/// What a process's threads share about signals: dispositions, signals
/// pending for the whole process, and who waits in `rt_sigtimedwait`.
#[derive(Debug, Clone)]
pub struct SignalState {
    actions: [SigAction; NSIG],
    pub(crate) pending: Pending,
    /// Threads in `rt_sigtimedwait`, with the signals they wait for.
    pub(crate) waiters: BTreeMap<Tid, (u64, Arc<Waiter>)>,
}

impl Default for SignalState {
    fn default() -> Self {
        Self {
            actions: [SigAction::default(); NSIG],
            pending: Pending::default(),
            waiters: BTreeMap::new(),
        }
    }
}

/// A thread's own signal state.
#[derive(Debug, Clone, Default)]
pub(crate) struct ThreadSignals {
    /// The blocked-signal mask.
    pub(crate) mask: u64,
    altstack: AltStack,
    /// Signals sent to this thread that wait for it to take them.
    pub(crate) pending: Pending,
}

impl ThreadSignals {
    /// A new thread's: its creator's mask, and no alternate stack (Linux
    /// clears it for a thread that shares the address space, which must not
    /// share its creator's stack).
    pub(crate) fn inherit(&self) -> Self {
        Self {
            mask: self.mask,
            altstack: AltStack::default(),
            pending: Pending::default(),
        }
    }
}

impl SignalState {
    /// The disposition of `signal`.
    pub fn action(&self, signal: Signal) -> SigAction {
        self.actions[usize::from(signal.number() - 1)]
    }

    /// The signals whose disposition is `handler` (`SIG_DFL`, `SIG_IGN`) or,
    /// with `None`, a function: a mask like `/proc/self/stat` shows.
    pub fn with_handler(&self, handler: Option<u64>) -> u64 {
        let mut mask = 0;
        for (bit, action) in self.actions.iter().enumerate() {
            let matches = match handler {
                Some(h) => action.handler == h,
                None => action.handler > SIG_IGN,
            };
            if matches {
                mask |= 1 << bit;
            }
        }
        mask
    }
}

impl Process {
    pub(super) fn sys_rt_sigaction(
        &mut self,
        signal: u64,
        act: u64,
        old: u64,
        setsize: u64,
    ) -> SysResult {
        let signal = Signal::from_number(signal).ok_or(Errno::EINVAL)?;
        if setsize != SIGSET_SIZE {
            return Err(Errno::EINVAL.into());
        }
        let index = usize::from(signal.number() - 1);
        let new = if act == 0 {
            None
        } else {
            if signal.mask_bit() & UNBLOCKABLE != 0 {
                return Err(Errno::EINVAL.into());
            }
            let mut bytes = [0u8; SigAction::SIZE];
            self.mm.read_user(act, &mut bytes)?;
            Some(SigAction::decode(&bytes))
        };
        if old != 0 {
            let previous = self.signals.actions[index].encode();
            self.mm.write_user(old, &previous)?;
        }
        if let Some(mut new) = new {
            new.mask &= !UNBLOCKABLE;
            self.signals.actions[index] = new;
        }
        Ok(0)
    }

    pub(super) fn sys_rt_sigprocmask(
        &mut self,
        how: u64,
        set: u64,
        old: u64,
        setsize: u64,
    ) -> Result<SyscallResult, SysError> {
        if setsize != SIGSET_SIZE {
            return Err(Errno::EINVAL.into());
        }
        let new = if set == 0 {
            None
        } else {
            let mut bytes = [0u8; 8];
            self.mm.read_user(set, &mut bytes)?;
            Some(u64::from_le_bytes(bytes))
        };
        if new.is_some() && !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
            return Err(Errno::EINVAL.into());
        }
        if old != 0 {
            self.mm
                .write_user(old, &self.thread().signals.mask.to_le_bytes())?;
        }
        if let Some(set) = new {
            let mask = match how {
                SIG_BLOCK => self.thread().signals.mask | set,
                SIG_UNBLOCK => self.thread().signals.mask & !set,
                _ => set,
            };
            self.thread_mut().signals.mask = mask & !UNBLOCKABLE;
            return self.deliver_unblocked();
        }
        Ok(SyscallResult::Return(0))
    }

    /// `kill`, `tkill`, `tgkill` and `rt_tgsigqueueinfo` aimed at this
    /// process or one of its threads. Linux looks for the target before it
    /// checks the signal number.
    pub(super) fn send_self(
        &mut self,
        signal: u64,
        target: Option<Target>,
        sender: Sender,
    ) -> Result<SyscallResult, SysError> {
        let Some(target) = target else {
            return Err(Errno::ESRCH.into());
        };
        if signal == 0 {
            // Only checks that the target exists.
            return Ok(SyscallResult::Return(0));
        }
        let signal = Signal::from_number(signal).ok_or(Errno::EINVAL)?;
        let info = self.siginfo(signal, sender);
        // A blocked signal waits, even one that would be ignored: the
        // disposition may change before it is unblocked.
        if self.queue_if_blocked(target, info) {
            return Ok(SyscallResult::Return(0));
        }
        match self.signals.action(signal).handler {
            SIG_IGN => Ok(SyscallResult::Return(0)),
            SIG_DFL => match signal.default_action() {
                // Whichever thread receives it, the whole process dies.
                DefaultAction::Terminate => Ok(SyscallResult::Killed(signal)),
                DefaultAction::Ignore | DefaultAction::Continue => Ok(SyscallResult::Return(0)),
                DefaultAction::Stop => Err(SysError::Unsupported(format!(
                    "stopping on {}",
                    signal.name()
                ))),
            },
            _ => Err(SysError::Unsupported(format!(
                "a handler for {}",
                signal.name()
            ))),
        }
    }

    pub(super) fn sys_rt_tgsigqueueinfo(
        &mut self,
        tgid: u64,
        tid: u64,
        signal: u64,
        info: u64,
    ) -> Result<SyscallResult, SysError> {
        let target = self.tgkill_target(tgid, tid)?;
        // A process may queue any `siginfo_t` contents to itself.
        let mut siginfo = [0u8; 128];
        self.mm.read_user(info, &mut siginfo)?;
        self.send_self(signal, target, Sender::Queue(Box::new(siginfo)))
    }

    /// The target of `kill(pid)`, if it includes this process: itself, its
    /// process group (0 or its negated ID, as it leads its own group), or
    /// every process (-1).
    pub(super) fn kill_target(&self, pid: u64) -> Option<Target> {
        let pid = i64::from(((pid & 0xffff_ffff) as u32).cast_signed());
        let own = i64::from(self.ids().pid);
        (pid == own || pid == 0 || pid == -1 || pid == -own).then_some(Target::Process)
    }

    /// The target of `tkill(tid)`: one of this process's threads.
    pub(super) fn tkill_target(&self, tid: u64) -> Result<Option<Target>, Errno> {
        let tid = positive_id(tid)?;
        Ok(self.has_thread(tid).then_some(Target::Thread(tid)))
    }

    /// The target of `tgkill(tgid, tid)`: a thread of this process.
    pub(super) fn tgkill_target(&self, tgid: u64, tid: u64) -> Result<Option<Target>, Errno> {
        let tgid = positive_id(tgid)?;
        let target = self.tkill_target(tid)?;
        Ok(target.filter(|_| tgid == self.ids().pid))
    }

    pub(super) fn sys_sigaltstack(&mut self, new: u64, old: u64) -> SysResult {
        let replacement = if new == 0 {
            None
        } else {
            let mut bytes = [0u8; AltStack::SIZE];
            self.mm.read_user(new, &mut bytes)?;
            let sp = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
            let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
            let size = u64::from_le_bytes(bytes[16..].try_into().expect("8 bytes"));
            match flags {
                SS_DISABLE => Some(AltStack::default()),
                0 if size < MINSIGSTKSZ => return Err(Errno::ENOMEM.into()),
                0 => Some(AltStack { sp, flags: 0, size }),
                _ => return Err(Errno::EINVAL.into()),
            }
        };
        if old != 0 {
            self.mm
                .write_user(old, &self.thread().signals.altstack.encode())?;
        }
        if let Some(stack) = replacement {
            // No handler ever runs yet, so the stack is never in use
            // (SS_ONSTACK) and may always be replaced.
            debug_assert_eq!(self.thread().signals.altstack.flags & SS_ONSTACK, 0);
            self.thread_mut().signals.altstack = stack;
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    #[test]
    fn sigaction_round_trip() {
        let (mut p, scratch) = process();
        let act = SigAction {
            handler: 0x40_1000,
            flags: 0x0400_0004, // SA_RESTORER | SA_SIGINFO
            restorer: 0x40_2000,
            mask: u64::MAX,
        };
        p.mm.write_user(scratch, &act.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [11, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [11, 0, scratch + 64, 8, 0, 0]),
            ret(0)
        );
        let mut bytes = [0u8; SigAction::SIZE];
        p.mm.read_user(scratch + 64, &mut bytes).unwrap();
        let stored = SigAction::decode(&bytes);
        assert_eq!(stored.handler, act.handler);
        assert_eq!(
            stored.mask, !UNBLOCKABLE,
            "SIGKILL and SIGSTOP cannot be blocked"
        );
        assert_eq!(p.signals.action(Signal::SIGSEGV), stored);
    }

    #[test]
    fn sigaction_validation() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch, &SigAction::default().encode())
            .unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [0, scratch, 0, 8, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [65, scratch, 0, 8, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [9, scratch, 0, 8, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [9, 0, scratch, 8, 0, 0]),
            ret(0),
            "reading is fine"
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [2, scratch, 0, 16, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [2, 0x10, 0, 8, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    fn install(p: &mut Process, scratch: u64, signal: u64, handler: u64) {
        let act = SigAction {
            handler,
            ..SigAction::default()
        };
        p.mm.write_user(scratch, &act.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [signal, scratch, 0, 8, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn signals_to_self_follow_their_disposition() {
        let (mut p, scratch) = process();
        let pid = u64::from(p.ids().pid);
        assert_eq!(
            p.syscall(nr::KILL, [pid, 6, 0, 0, 0, 0]),
            Ok(SyscallResult::Killed(Signal::SIGABRT))
        );
        assert_eq!(
            p.syscall(nr::KILL, [pid, 17, 0, 0, 0, 0]),
            ret(0),
            "SIGCHLD is ignored"
        );
        assert_eq!(
            p.syscall(nr::KILL, [pid, 0, 0, 0, 0, 0]),
            ret(0),
            "existence check"
        );
        install(&mut p, scratch, 15, SIG_IGN);
        assert_eq!(p.syscall(nr::TKILL, [pid, 15, 0, 0, 0, 0]), ret(0));
        install(&mut p, scratch, 15, 0x40_1000);
        assert_eq!(
            p.syscall(nr::TGKILL, [pid, pid, 15, 0, 0, 0]),
            Err(SyscallError::Unsupported("a handler for SIGTERM".into()))
        );
        p.mm.write_user(scratch, &Signal::SIGABRT.mask_bit().to_le_bytes())
            .unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [SIG_BLOCK, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::KILL, [0, 6, 0, 0, 0, 0]),
            ret(0),
            "blocked, so it waits"
        );
        assert_eq!(p.signals.pending.set(), Signal::SIGABRT.mask_bit());
        assert_eq!(
            p.syscall(nr::KILL, [pid, 19, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("stopping on SIGSTOP".into()))
        );
        assert_eq!(
            p.syscall(nr::RT_TGSIGQUEUEINFO, [pid, pid, 9, scratch, 0, 0]),
            Ok(SyscallResult::Killed(Signal::SIGKILL))
        );
    }

    #[test]
    fn kill_targets_and_errors() {
        let (mut p, scratch) = process();
        let pid = u64::from(p.ids().pid);
        let negated = u64::from((-i32::try_from(pid).unwrap()).cast_unsigned());
        for target in [0, u64::from(u32::MAX), negated] {
            assert_eq!(
                p.syscall(nr::KILL, [target, 0, 0, 0, 0, 0]),
                ret(0),
                "{target:#x}"
            );
        }
        assert_eq!(
            p.syscall(nr::KILL, [pid + 1, 0, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::KILL, [pid + 1, 99, 0, 0, 0, 0]),
            err(Errno::ESRCH),
            "target first"
        );
        assert_eq!(
            p.syscall(nr::KILL, [pid, 65, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(p.syscall(nr::TKILL, [0, 6, 0, 0, 0, 0]), err(Errno::EINVAL));
        assert_eq!(
            p.syscall(nr::TKILL, [pid + 1, 6, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::TGKILL, [pid, pid + 1, 6, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        assert_eq!(
            p.syscall(nr::TGKILL, [u64::from(u32::MAX), pid, 6, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_TGSIGQUEUEINFO, [pid, pid, 6, 0x10, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::RT_TGSIGQUEUEINFO, [pid, pid, 0, scratch, 0, 0]),
            ret(0)
        );
    }

    #[test]
    fn sigprocmask() {
        let (mut p, scratch) = process();
        let set =
            |p: &mut Process, mask: u64| p.mm.write_user(scratch, &mask.to_le_bytes()).unwrap();
        set(&mut p, 0b1010);
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [SIG_BLOCK, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        set(&mut p, 0b0011);
        assert_eq!(
            p.syscall(
                nr::RT_SIGPROCMASK,
                [SIG_UNBLOCK, scratch, scratch + 8, 8, 0, 0]
            ),
            ret(0)
        );
        assert_eq!(p.thread().signals.mask, 0b1000);
        let mut old = [0u8; 8];
        p.mm.read_user(scratch + 8, &mut old).unwrap();
        assert_eq!(
            u64::from_le_bytes(old),
            0b1010,
            "the mask before the change"
        );
        set(&mut p, u64::MAX);
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [SIG_SETMASK, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(p.thread().signals.mask, !UNBLOCKABLE);
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [7, scratch, 0, 8, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [7, 0, 0, 8, 0, 0]),
            ret(0),
            "how is ignored without a set"
        );
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [SIG_BLOCK, scratch, 0, 4, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn alternate_stack() {
        let (mut p, scratch) = process();
        // Initially disabled.
        assert_eq!(p.syscall(nr::SIGALTSTACK, [0, scratch, 0, 0, 0, 0]), ret(0));
        let mut old = [0u8; AltStack::SIZE];
        p.mm.read_user(scratch, &mut old).unwrap();
        assert_eq!(old, AltStack::default().encode());

        let stack = AltStack {
            sp: 0x7000_0000,
            flags: 0,
            size: 64 * 1024,
        };
        p.mm.write_user(scratch, &stack.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::SIGALTSTACK, [scratch, scratch + 32, 0, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.thread().signals.altstack, stack);
        let small = AltStack {
            size: 1024,
            ..stack
        };
        p.mm.write_user(scratch, &small.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
            err(Errno::ENOMEM)
        );
        let bad = AltStack { flags: 8, ..stack };
        p.mm.write_user(scratch, &bad.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        p.mm.write_user(scratch, &AltStack::default().encode())
            .unwrap();
        assert_eq!(p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.thread().signals.altstack, AltStack::default());
    }
}
