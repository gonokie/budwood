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

use super::pending::{Pending, Sender, SigInfo};
use super::{SysError, SysResult, SyscallResult};
use crate::alarm::Due;
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::process::{Process, Tid};
use crate::signal::{DefaultAction, Signal};
use crate::wait::Waiter;

/// The code of a signal the kernel itself sends.
pub(super) const SI_KERNEL: i32 = 0x80;

const NSIG: usize = Signal::MAX as usize;
/// Size of the kernel's `sigset_t`.
pub(super) const SIGSET_SIZE: u64 = 8;
/// SIGKILL and SIGSTOP can be neither caught nor blocked.
pub(super) const UNBLOCKABLE: u64 = Signal::SIGKILL.mask_bit() | Signal::SIGSTOP.mask_bit();
pub(super) const SIG_DFL: u64 = 0;
pub(super) const SIG_IGN: u64 = 1;

/// `sa_flags` bits the runtime acts on.
pub(super) const SA_NOCLDSTOP: u64 = 0x0000_0001;
pub(super) const SA_NOCLDWAIT: u64 = 0x0000_0002;
pub(super) const SA_ONSTACK: u64 = 0x0800_0000;
pub(super) const SA_RESTORER: u64 = 0x0400_0000;
pub(super) const SA_RESTART: u64 = 0x1000_0000;
pub(super) const SA_NODEFER: u64 = 0x4000_0000;
pub(super) const SA_RESETHAND: u64 = 0x8000_0000;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;

/// The result of delivering a signal to a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalOutcome {
    /// Queued, ignored, or scheduled for a handler (check `take_kicks()`).
    Delivered,
    /// The signal's default action terminated the process.
    Killed(Signal),
    /// A job-control stop signal stopped the process until `SIGCONT`.
    Stopped(Signal),
    /// `SIGCONT` continued the process (and may also have queued a handler).
    Continued,
}

/// Signals aimed at other processes, to be delivered by the runtime after
/// dropping the sender's process lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSignal {
    /// Process IDs to deliver the signal to (never includes the caller).
    pub targets: Vec<u32>,
    /// Outcome for the calling process when it was also targeted (e.g. `kill(0, sig)`).
    pub self_outcome: SignalOutcome,
    pub(crate) info: SigInfo,
    /// The timer it comes from, if a process made it, and the thread it is
    /// for if not the process.
    pub(super) timer: Option<(i32, Option<Tid>)>,
}

impl ExternalSignal {
    /// `signal`, sent to `targets` from outside every process, as by init:
    /// a `kill` from process 0, user root.
    pub fn from_outside(targets: Vec<u32>, signal: Signal) -> Self {
        Self {
            targets,
            self_outcome: SignalOutcome::Delivered,
            info: SigInfo::sent(signal, super::pending::SI_USER, 0, 0),
            timer: None,
        }
    }

    /// The signal of a timer that went off: `SIGALRM` from the kernel, or
    /// what the process made the timer with.
    pub fn alarm(due: &Due) -> Self {
        let info = match &due.made {
            None => SigInfo::sent(Signal::SIGALRM, SI_KERNEL, 0, 0),
            Some((id, event)) => SigInfo::timer(*id, event, due.missed),
        };
        Self {
            targets: vec![due.pid],
            self_outcome: SignalOutcome::Delivered,
            info,
            timer: due.made.map(|(id, event)| (id, event.thread)),
        }
    }

    /// Delivers this signal to `target` (caller must not hold the sender's lock).
    pub fn deliver(&self, target: &mut Process) -> SignalOutcome {
        match self.timer {
            None => target.receive_signal(self.info.clone()),
            Some((id, thread)) => target.receive_timer(id, thread, self.info.clone()),
        }
    }
}

/// Where a signal comes from, which decides how its thread notices it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Origin {
    /// A thread of the process itself, which is running the call that
    /// sends it and notices the signal when the call returns.
    Inside,
    /// Another process or the kernel: no thread of the process is in a
    /// call, so even the current one may be asleep or running guest code.
    Outside,
}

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
use crate::sigframe::STACK_T_SIZE;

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

    pub(super) fn encode(self) -> [u8; Self::SIZE] {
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

/// A thread's alternate signal stack: `size` bytes from `base`, or none if
/// `size` is 0, as Linux records it. Whether the thread is on it depends on
/// its stack pointer, so `stack_t`s are encoded for one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AltStack {
    base: u64,
    size: u64,
}

impl AltStack {
    /// Whether `sp` is on the stack (Linux's `on_sig_stack`).
    fn contains(self, sp: u64) -> bool {
        sp > self.base && sp - self.base <= self.size
    }

    /// Whether a handler asking for the stack gets it: it is set up and
    /// not already in use.
    pub(super) fn is_usable_at(self, sp: u64) -> bool {
        self.size != 0 && !self.contains(sp)
    }

    /// Its highest address, where frames on it start.
    pub(super) fn top(self) -> u64 {
        self.base.wrapping_add(self.size)
    }

    /// The `stack_t` describing it to a thread whose stack pointer is `sp`.
    pub(super) fn encode_at(self, sp: u64) -> [u8; STACK_T_SIZE] {
        let flags = if self.size == 0 {
            SS_DISABLE
        } else if self.contains(sp) {
            SS_ONSTACK
        } else {
            0
        };
        stack_t(self.base, flags, self.size)
    }
}

/// A `stack_t`: `ss_sp`, `ss_flags` (and padding), `ss_size`.
fn stack_t(sp: u64, flags: u32, size: u64) -> [u8; STACK_T_SIZE] {
    let mut out = [0u8; STACK_T_SIZE];
    out[..8].copy_from_slice(&sp.to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    out[16..].copy_from_slice(&size.to_le_bytes());
    out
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
    /// The mask `rt_sigsuspend` replaced while it waits: the one the
    /// handler that ends the wait saves in its frame, or that comes back
    /// if no handler runs.
    pub(crate) saved_mask: Option<u64>,
    pub(crate) altstack: AltStack,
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
            saved_mask: None,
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

    /// Resets `signal` to its default action, as `SA_RESETHAND` does.
    pub(super) fn reset(&mut self, signal: Signal) {
        self.actions[usize::from(signal.number() - 1)] = SigAction::default();
    }

    /// Clones signal dispositions for a forked child, clearing pending signals
    /// and waiters as Linux does.
    pub(crate) fn fork(&self) -> Self {
        Self {
            actions: self.actions,
            pending: Pending::default(),
            waiters: BTreeMap::new(),
        }
    }

    /// Resets caught signal handlers to `SIG_DFL` on `execve`, keeping
    /// `SIG_IGN` and pending signals as POSIX and Linux specify.
    pub(crate) fn reset_for_exec(&mut self) {
        for action in &mut self.actions {
            if action.handler > SIG_IGN {
                *action = SigAction::default();
            }
        }
        self.waiters.clear();
    }

    /// Whether `SIGCHLD` is set to `SIG_IGN` or `SA_NOCLDWAIT` (auto-reaping
    /// exited children without leaving zombies).
    pub(crate) fn auto_reap(&self) -> bool {
        let action = self.action(Signal::SIGCHLD);
        action.handler == SIG_IGN || action.flags & SA_NOCLDWAIT != 0
    }

    /// Whether `SIGCHLD` has `SA_NOCLDSTOP` (suppressing `SIGCHLD` when
    /// children stop or continue).
    pub(crate) fn no_cldstop(&self) -> bool {
        self.action(Signal::SIGCHLD).flags & SA_NOCLDSTOP != 0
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
            if signal == Signal::SIGCHLD {
                self.kernel().set_sigchld_flags(
                    self.ids().pid,
                    self.signals.auto_reap(),
                    self.signals.no_cldstop(),
                );
            }
        }
        Ok(0)
    }

    pub(super) fn sys_rt_sigprocmask(
        &mut self,
        how: u64,
        set: u64,
        old: u64,
        setsize: u64,
    ) -> SysResult {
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
            // Signals it unblocks are acted on before it returns to the
            // program (see `deliver_signal`).
            self.thread_mut().signals.mask = mask & !UNBLOCKABLE;
        }
        Ok(0)
    }

    /// Applies a generated signal `info` to `target` in this process,
    /// handling job-control discard rules (`SIGCONT` vs stop signals).
    pub(super) fn deliver_to_target(
        &mut self,
        target: Target,
        info: SigInfo,
        origin: Origin,
    ) -> SignalOutcome {
        let signal = info.signal();
        if signal == Signal::SIGCONT {
            self.discard_pending(Signal::STOP_MASK);
            if !self.queue_if_blocked(target, info.clone())
                && self.signals.action(signal).handler > SIG_IGN
            {
                self.queue_for_handler(target, info, origin);
            }
            return SignalOutcome::Continued;
        }
        if signal.default_action() == DefaultAction::Stop {
            self.discard_pending(Signal::SIGCONT.mask_bit());
        }
        // A blocked signal waits, even one that would be ignored: the
        // disposition may change before it is unblocked.
        if self.queue_if_blocked(target, info.clone()) {
            return SignalOutcome::Delivered;
        }
        match self.signals.action(signal).handler {
            SIG_IGN => SignalOutcome::Delivered,
            SIG_DFL => match signal.default_action() {
                DefaultAction::Terminate => SignalOutcome::Killed(signal),
                DefaultAction::Ignore | DefaultAction::Continue => SignalOutcome::Delivered,
                DefaultAction::Stop => SignalOutcome::Stopped(signal),
            },
            _ => {
                self.queue_for_handler(target, info, origin);
                SignalOutcome::Delivered
            }
        }
    }

    /// Delivers a signal sent from another process or the kernel (such as
    /// cross-process `kill` or `SIGCHLD` on child exit).
    pub(crate) fn receive_signal(&mut self, info: SigInfo) -> SignalOutcome {
        self.deliver_to_target(Target::Process, info, Origin::Outside)
    }

    /// `kill(pid, sig)` supporting self, another process, a process group
    /// (`0` or `-pgid`), or all processes (`-1`).
    pub(super) fn sys_kill(&mut self, pid: u64, signal: u64) -> Result<SyscallResult, SysError> {
        let raw = i64::from(((pid & 0xffff_ffff) as u32).cast_signed());
        let own = self.ids().pid;
        let (include_self, mut others) = self.resolve_kill_targets(raw, own);
        if !include_self && others.is_empty() {
            return Err(Errno::ESRCH.into());
        }
        let sig = Signal::from_number(signal);
        if signal != 0 && sig.is_none() {
            return Err(Errno::EINVAL.into());
        }
        // Of several, it goes to those it may go to.
        others.retain(|&pid| self.may_signal(pid, sig));
        if !include_self && others.is_empty() {
            return Err(Errno::EPERM.into());
        }
        // 0 only asks whether it could be sent.
        let Some(sig) = sig else {
            return Ok(SyscallResult::Return(0));
        };
        if others.is_empty() {
            return self.send_self(signal, Some(Target::Process), Sender::Kill);
        }
        let info = self.siginfo(sig, Sender::Kill);
        let self_outcome = if include_self {
            self.deliver_to_target(Target::Process, info.clone(), Origin::Inside)
        } else {
            SignalOutcome::Delivered
        };
        Ok(SyscallResult::Signal(ExternalSignal {
            targets: others,
            self_outcome,
            info,
            timer: None,
        }))
    }

    /// Whether this process may send `signal`, or one that is not named, to
    /// process `pid`, which is another: Linux's `check_kill_permission`.
    pub(super) fn may_signal(&self, pid: u32, signal: Option<Signal>) -> bool {
        let own = self.credentials();
        let same_user = |other: Credentials| {
            let theirs = [other.uid.real, other.uid.saved];
            theirs.contains(&own.uid.effective) || theirs.contains(&own.uid.real)
        };
        own.capable(cap::KILL)
            || self.kernel().credentials_of(pid).is_some_and(same_user)
            // A shell's jobs, whoever they became.
            || signal == Some(Signal::SIGCONT) && self.kernel().sid(pid) == Some(self.sid())
    }

    fn resolve_kill_targets(&self, raw: i64, own: u32) -> (bool, Vec<u32>) {
        if raw > 0 {
            let target = u32::try_from(raw).expect("positive i32");
            if target == own {
                return (true, Vec::new());
            }
            let exists = self.kernel().process(target).is_some();
            return (false, if exists { vec![target] } else { Vec::new() });
        }
        let (mut pids, fallback_self) = match raw {
            0 => (self.kernel().pids_in_pgid(self.pgid()), true),
            -1 => (
                self.kernel()
                    .all_live_pids()
                    .into_iter()
                    .filter(|&p| p != 1)
                    .collect(),
                own != 1,
            ),
            _ => {
                let pgid = u32::try_from(-raw).unwrap_or(0);
                (self.kernel().pids_in_pgid(pgid), pgid == self.pgid())
            }
        };
        let include_self = pids.contains(&own) || fallback_self;
        pids.retain(|&p| p != own);
        (include_self, pids)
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
        match self.deliver_to_target(target, info, Origin::Inside) {
            SignalOutcome::Delivered | SignalOutcome::Continued => Ok(SyscallResult::Return(0)),
            SignalOutcome::Killed(sig) => Ok(SyscallResult::Killed(sig)),
            SignalOutcome::Stopped(sig) => Ok(SyscallResult::Stopped(sig)),
        }
    }

    /// Queues a signal with a handler for a thread that does not block it,
    /// and makes that thread notice. A signal for the process goes to the
    /// sender if it can take it, else to the first thread that can.
    fn queue_for_handler(&mut self, target: Target, info: SigInfo, origin: Origin) {
        let bit = info.signal().mask_bit();
        let tid = match target {
            Target::Thread(tid) => {
                self.thread_by_tid_mut(tid).signals.pending.add(info);
                tid
            }
            Target::Process => {
                self.signals.pending.add(info);
                let current = self.current_tid();
                // The current thread may have exited, if the signal comes
                // from another process.
                self.threads_with_ids()
                    .filter(|(_, t)| t.signals.mask & bit == 0)
                    .map(|(tid, _)| tid)
                    .min_by_key(|&tid| tid != current)
                    .expect("queue_if_blocked found a thread not blocking it")
            }
        };
        self.notify(tid, origin);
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

    /// `sigaltstack(new, old)` from a thread whose stack pointer is `sp`.
    pub(super) fn sys_sigaltstack(&mut self, new: u64, old: u64, sp: u64) -> SysResult {
        let replacement = if new == 0 {
            None
        } else {
            let mut bytes = [0u8; STACK_T_SIZE];
            self.mm.read_user(new, &mut bytes)?;
            Some(bytes)
        };
        if old != 0 {
            let current = self.thread().signals.altstack.encode_at(sp);
            self.mm.write_user(old, &current)?;
        }
        if let Some(bytes) = replacement {
            self.set_altstack(&bytes, sp)?;
        }
        Ok(0)
    }

    /// Replaces the current thread's alternate stack with a `stack_t`'s, as
    /// `sigaltstack` and `rt_sigreturn` do. A stack in use cannot change.
    pub(super) fn set_altstack(
        &mut self,
        bytes: &[u8; STACK_T_SIZE],
        sp: u64,
    ) -> Result<(), SysError> {
        /// `SS_AUTODISARM`, which Linux accepts with either mode.
        const SS_AUTODISARM: u32 = 1 << 31;
        let base = u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"));
        let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
        let size = u64::from_le_bytes(bytes[16..].try_into().expect("8 bytes"));
        if self.thread().signals.altstack.contains(sp) {
            return Err(Errno::EPERM.into());
        }
        if flags & SS_AUTODISARM != 0 {
            return Err(SysError::Unsupported("SS_AUTODISARM".into()));
        }
        let stack = match flags {
            SS_DISABLE => AltStack::default(),
            // SS_ONSTACK is accepted as 0, for old programs.
            0 | SS_ONSTACK if size < MINSIGSTKSZ => return Err(Errno::ENOMEM.into()),
            0 | SS_ONSTACK => AltStack { base, size },
            _ => return Err(Errno::EINVAL.into()),
        };
        self.thread_mut().signals.altstack = stack;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};

    #[test]
    fn a_signal_from_outside_is_killed_with_as_init_sends_it() {
        let (mut p, _) = process();
        let pid = p.ids().pid;
        let kill = ExternalSignal::from_outside(vec![pid], Signal::SIGKILL);
        assert_eq!(kill.targets, [pid]);
        assert_eq!(kill.self_outcome, SignalOutcome::Delivered);
        // From process 0, user root, by `kill`.
        let bytes = kill.info.bytes();
        let word = |at: usize| i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!([word(0), word(8), word(16), word(20)], [9, 0, 0, 0]);
        assert_eq!(kill.deliver(&mut p), SignalOutcome::Killed(Signal::SIGKILL));
    }

    #[test]
    fn a_new_thread_has_its_creators_mask_alone() {
        let creator = ThreadSignals {
            mask: 0b1010,
            saved_mask: Some(0b1),
            altstack: AltStack {
                base: 0x1000,
                size: 0x2000,
            },
            ..ThreadSignals::default()
        };
        let new = creator.inherit();
        assert_eq!(new.mask, 0b1010);
        assert_eq!(new.saved_mask, None, "not waiting in rt_sigsuspend");
        assert_eq!(new.altstack, AltStack::default());
    }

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
        // A handler runs once the call returns (see `deliver`).
        assert_eq!(p.syscall(nr::TGKILL, [pid, pid, 15, 0, 0, 0]), ret(0));
        assert!(p.has_deliverable_signal());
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
            Ok(SyscallResult::Stopped(Signal::SIGSTOP))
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
        let mut old = [0u8; STACK_T_SIZE];
        p.mm.read_user(scratch, &mut old).unwrap();
        assert_eq!(old, stack_t(0, SS_DISABLE, 0));

        let (base, size) = (0x7000_0000, 64 * 1024);
        for flags in [0, SS_ONSTACK] {
            p.mm.write_user(scratch, &stack_t(base, flags, size))
                .unwrap();
            assert_eq!(
                p.syscall(nr::SIGALTSTACK, [scratch, scratch + 32, 0, 0, 0, 0]),
                ret(0)
            );
            assert_eq!(p.thread().signals.altstack, AltStack { base, size });
        }
        // Read back, off the stack and on it.
        assert_eq!(
            p.syscall(nr::SIGALTSTACK, [0, scratch + 32, 0, 0, 0, 0]),
            ret(0)
        );
        p.mm.read_user(scratch + 32, &mut old).unwrap();
        assert_eq!(old, stack_t(base, 0, size));
        let on = base + 0x100;
        assert_eq!(
            p.syscall_at(on, nr::SIGALTSTACK, [0, scratch + 32, 0, 0, 0, 0]),
            ret(0)
        );
        p.mm.read_user(scratch + 32, &mut old).unwrap();
        assert_eq!(old, stack_t(base, SS_ONSTACK, size));
        assert_eq!(
            p.syscall_at(on, nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );

        for (bad, errno) in [
            (stack_t(base, 0, 1024), Errno::ENOMEM),
            (stack_t(base, 8, size), Errno::EINVAL),
        ] {
            p.mm.write_user(scratch, &bad).unwrap();
            assert_eq!(
                p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
                err(errno)
            );
        }
        p.mm.write_user(scratch, &stack_t(base, 1 << 31, size))
            .unwrap();
        assert_eq!(
            p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
            Err(SyscallError::Unsupported("SS_AUTODISARM".into()))
        );
        p.mm.write_user(scratch, &stack_t(0, SS_DISABLE, 0))
            .unwrap();
        assert_eq!(p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.thread().signals.altstack, AltStack::default());
    }

    /// The thread that last made a call may be gone when another process
    /// sends a signal.
    #[test]
    fn a_signal_from_outside_finds_a_thread_that_is_left() {
        let (mut p, scratch) = process();
        let mut action = [0; 32];
        action[..8].copy_from_slice(&0x7000u64.to_le_bytes());
        p.mm.write_user(scratch, &action).unwrap();
        let sigchld = u64::from(Signal::SIGCHLD.number());
        let set = [sigchld, scratch, 0, 8, 0, 0];
        assert_eq!(p.syscall(nr::RT_SIGACTION, set), ret(0));
        let leader = p.current_tid();
        let gone = p.add_thread(0);
        p.switch_to(gone);
        let info = SigInfo::sent(Signal::SIGCHLD, 0, 7, 0);
        assert_eq!(p.receive_signal(info.clone()), SignalOutcome::Delivered);
        assert_eq!(p.take_kicks(), [gone], "while it is there");
        p.signals.pending.discard(u64::MAX);
        assert_eq!(p.syscall(nr::EXIT, [0; 6]), Ok(SyscallResult::ThreadExit));
        assert_eq!(p.receive_signal(info), SignalOutcome::Delivered);
        assert_eq!(p.take_kicks(), [leader]);
    }
}
