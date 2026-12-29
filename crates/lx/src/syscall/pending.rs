//! Pending signals: signals sent but not yet acted on, either because every
//! thread that could take them blocks them or because the thread that will
//! run their handler has not got to it yet (see [`super::deliver`]), and
//! `rt_sigtimedwait`, which takes them synchronously.
//!
//! As on Linux, each thread has its own queue for signals aimed at it, and
//! the process has one for signals aimed at the whole process. Standard
//! signals are pending at most once; real-time signals queue every instance.
//! A thread waiting in `rt_sigtimedwait` counts as not blocking the signals
//! it waits for, so a signal sent to the process goes to it first.

use std::sync::Arc;
use std::time::Instant;

use super::signal::{Origin, SIGSET_SIZE, SignalOutcome, Target, UNBLOCKABLE};
use super::thread::Block;
use super::{SysError, SyscallResult};
use crate::alarm::Event;
use crate::errno::Errno;
use crate::process::{Process, Tid};
use crate::seccomp::{self, Call};
use crate::sigframe::SIGINFO_SIZE;
use crate::signal::Signal;
use crate::wait::{WaitEnd, Waiter};

/// `si_code` for `kill`.
pub(super) const SI_USER: i32 = 0;
/// `si_code` for timers that the process made.
pub(super) const SI_TIMER: i32 = -2;
/// `si_code` for `tkill` and `tgkill`.
pub(super) const SI_TKILL: i32 = -6;

/// A `siginfo_t` for a queued signal.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SigInfo([u8; SIGINFO_SIZE]);

impl core::fmt::Debug for SigInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigInfo")
            .field("signo", &self.signo())
            .field("code", &self.code())
            .finish_non_exhaustive()
    }
}

impl SigInfo {
    /// What `kill` (`SI_USER`) or `tkill` and `tgkill` (`SI_TKILL`) record:
    /// the signal, and the sender's process and user IDs.
    pub(super) fn sent(signal: Signal, code: i32, pid: u32, uid: u32) -> Self {
        let mut bytes = [0u8; SIGINFO_SIZE];
        bytes[..4].copy_from_slice(&i32::from(signal.number()).to_le_bytes());
        bytes[8..12].copy_from_slice(&code.to_le_bytes());
        bytes[16..20].copy_from_slice(&pid.to_le_bytes());
        bytes[20..24].copy_from_slice(&uid.to_le_bytes());
        Self(bytes)
    }

    /// What `rt_tgsigqueueinfo` queues: the caller's `siginfo_t`, with the
    /// signal number the call names, as Linux sets it.
    fn queued(signal: Signal, mut bytes: [u8; SIGINFO_SIZE]) -> Self {
        bytes[..4].copy_from_slice(&i32::from(signal.number()).to_le_bytes());
        Self(bytes)
    }

    /// What a fault records: the signal, its code, and the address.
    pub(super) fn fault(signal: Signal, code: i32, addr: u64) -> Self {
        let mut bytes = [0u8; SIGINFO_SIZE];
        bytes[..4].copy_from_slice(&i32::from(signal.number()).to_le_bytes());
        bytes[8..12].copy_from_slice(&code.to_le_bytes());
        bytes[16..24].copy_from_slice(&addr.to_le_bytes());
        Self(bytes)
    }

    /// What a call that a filter trapped records (`SYS_SECCOMP`): the
    /// filter's `data`, where the call was, and which.
    pub(super) fn filtered(call: &Call, data: u16) -> Self {
        let Self(mut bytes) = Self::fault(Signal::SIGSYS, 1, call.pc);
        bytes[4..8].copy_from_slice(&u32::from(data).to_le_bytes());
        bytes[24..28].copy_from_slice(&call.number.to_le_bytes());
        bytes[28..32].copy_from_slice(&seccomp::ARCH.to_le_bytes());
        Self(bytes)
    }

    /// What timer `id` records that the process made to send `event`, and
    /// which went off `overrun` times besides.
    pub(super) fn timer(id: i32, event: &Event, overrun: i32) -> Self {
        let mut bytes = [0u8; SIGINFO_SIZE];
        bytes[..4].copy_from_slice(&i32::from(event.signal.number()).to_le_bytes());
        bytes[8..12].copy_from_slice(&SI_TIMER.to_le_bytes());
        bytes[16..20].copy_from_slice(&id.to_le_bytes());
        bytes[20..24].copy_from_slice(&overrun.to_le_bytes());
        let value = event.value.unwrap_or(u64::from(id.cast_unsigned()));
        bytes[24..32].copy_from_slice(&value.to_le_bytes());
        Self(bytes)
    }

    /// The timer it comes from, if that is one the process made, and how
    /// often that went off besides.
    pub(super) fn of_timer(&self) -> Option<(i32, i32)> {
        let word = |at: usize| i32::from_le_bytes(self.0[at..at + 4].try_into().expect("4 bytes"));
        (self.code() == SI_TIMER).then(|| (word(16), word(20)))
    }

    /// What `SIGCHLD` and `waitid` record for an exited child.
    pub(crate) fn child(signal: Signal, pid: u32, uid: u32, code: i32, status: i32) -> Self {
        let mut bytes = [0u8; SIGINFO_SIZE];
        bytes[..4].copy_from_slice(&i32::from(signal.number()).to_le_bytes());
        bytes[8..12].copy_from_slice(&code.to_le_bytes());
        bytes[16..20].copy_from_slice(&pid.to_le_bytes());
        bytes[20..24].copy_from_slice(&uid.to_le_bytes());
        bytes[24..28].copy_from_slice(&status.to_le_bytes());
        Self(bytes)
    }

    pub(crate) fn bytes(&self) -> &[u8; SIGINFO_SIZE] {
        &self.0
    }

    fn signo(&self) -> u8 {
        self.0[0]
    }

    fn code(&self) -> i32 {
        i32::from_le_bytes(self.0[8..12].try_into().expect("4 bytes"))
    }

    pub(super) fn signal(&self) -> Signal {
        Signal::from_number(self.signo().into()).expect("queued signals are valid")
    }
}

/// Signals waiting to be taken, in arrival order.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pending(pub(super) Vec<SigInfo>);

impl Pending {
    /// The pending signals, as a mask.
    pub(crate) fn set(&self) -> u64 {
        self.0
            .iter()
            .fold(0, |set, info| set | info.signal().mask_bit())
    }

    /// Queues a signal. A standard signal already pending is not queued
    /// twice, but for one of a timer: each has its own.
    pub(super) fn add(&mut self, info: SigInfo) {
        let signal = info.signal();
        if signal.number() < Signal::FIRST_REALTIME
            && info.of_timer().is_none()
            && self.set() & signal.mask_bit() != 0
        {
            return;
        }
        self.0.push(info);
    }

    /// Takes the lowest-numbered pending signal in `set`, the oldest
    /// instance first.
    fn take(&mut self, set: u64) -> Option<SigInfo> {
        let wanted = self.set() & set;
        if wanted == 0 {
            return None;
        }
        let lowest = u8::try_from(wanted.trailing_zeros() + 1).expect("at most 64");
        let index = self.0.iter().position(|info| info.signo() == lowest)?;
        Some(self.0.remove(index))
    }

    /// Counts in the signal of timer `id` that waits, if one does, that the
    /// timer went off `times` more. Returns whether one waits.
    fn overrun(&mut self, id: i32, times: i32) -> bool {
        for info in &mut self.0 {
            if let Some((of, overrun)) = info.of_timer()
                && of == id
            {
                let overrun = overrun.saturating_add(times);
                info.0[20..24].copy_from_slice(&overrun.to_le_bytes());
                return true;
            }
        }
        false
    }

    /// Discards the signals of timer `id`, or of every timer.
    fn forget_timers(&mut self, id: Option<i32>) {
        self.0.retain(|info| match info.of_timer() {
            Some((of, _)) => id.is_some_and(|id| of != id),
            None => true,
        });
    }

    /// Discards every queued signal whose bit is set in `set`.
    pub(super) fn discard(&mut self, set: u64) {
        self.0.retain(|info| info.signal().mask_bit() & set == 0);
    }
}

/// How a signal was sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Sender {
    /// `kill`.
    Kill,
    /// `tkill` or `tgkill`.
    Tkill,
    /// `rt_tgsigqueueinfo`, with the caller's `siginfo_t`.
    Queue(Box<[u8; SIGINFO_SIZE]>),
}

impl Process {
    /// The `siginfo_t` for a signal this process sends itself.
    pub(super) fn siginfo(&self, signal: Signal, sender: Sender) -> SigInfo {
        let ids = self.ids();
        match sender {
            Sender::Kill => SigInfo::sent(signal, SI_USER, ids.pid, ids.uid),
            Sender::Tkill => SigInfo::sent(signal, SI_TKILL, ids.pid, ids.uid),
            Sender::Queue(bytes) => SigInfo::queued(signal, *bytes),
        }
    }

    /// Queues a signal for `target` if a thread waits for it or every
    /// thread that could take it blocks it, waking a waiting thread. Returns
    /// whether it was queued; otherwise it is to be acted on now.
    pub(super) fn queue_if_blocked(&mut self, target: Target, info: SigInfo) -> bool {
        let bit = info.signal().mask_bit();
        let waiting = match target {
            Target::Process => self
                .signals
                .waiters
                .iter()
                .find(|(_, (set, _))| set & bit != 0)
                .map(|(&tid, _)| tid),
            Target::Thread(tid) => self
                .signals
                .waiters
                .get(&tid)
                .filter(|(set, _)| set & bit != 0)
                .map(|_| tid),
        };
        if let Some(tid) = waiting {
            self.thread_by_tid_mut(tid).signals.pending.add(info);
            let (_, waiter) = &self.signals.waiters[&tid];
            waiter.wake();
            return true;
        }
        match target {
            Target::Process if self.threads().all(|t| t.signals.mask & bit != 0) => {
                self.signals.pending.add(info);
                true
            }
            Target::Thread(tid) if self.thread_by_tid(tid).signals.mask & bit != 0 => {
                self.thread_by_tid_mut(tid).signals.pending.add(info);
                true
            }
            _ => false,
        }
    }

    /// Takes the lowest pending signal in `set` for the current thread: its
    /// own first, then the process's.
    pub(super) fn take_pending(&mut self, set: u64) -> Option<SigInfo> {
        let own = self.thread_mut().signals.pending.take(set);
        let taken = own.or_else(|| self.signals.pending.take(set))?;
        if let Some((id, overrun)) = taken.of_timer() {
            let timer = (self.ids().pid, id);
            self.kernel().alarms().taken(timer, overrun);
        }
        Some(taken)
    }

    /// Delivers `info` of the process's timer `id` to `thread`, or to the
    /// process. As on Linux, a timer has at most one signal waiting, which
    /// counts how often it went off meanwhile.
    pub(super) fn receive_timer(
        &mut self,
        id: i32,
        thread: Option<Tid>,
        info: SigInfo,
    ) -> SignalOutcome {
        // It was deleted, by the process or for the program it runs now, while
        // this was on its way.
        if (self.kernel().alarms())
            .overrun((self.ids().pid, id))
            .is_none()
        {
            return SignalOutcome::Delivered;
        }
        let times = info
            .of_timer()
            .map_or(1, |(_, more)| more.saturating_add(1));
        if self.signals.pending.overrun(id, times)
            || (self.threads_mut()).any(|t| t.signals.pending.overrun(id, times))
        {
            return SignalOutcome::Delivered;
        }
        let target = match thread {
            // Its thread ended.
            Some(tid) if !self.has_thread(tid) => return SignalOutcome::Delivered,
            Some(tid) => Target::Thread(tid),
            None => Target::Process,
        };
        self.deliver_to_target(target, info, Origin::Outside)
    }

    /// Discards what waits of timer `id`, which was deleted, or of all.
    pub(crate) fn forget_timers(&mut self, id: Option<i32>) {
        self.signals.pending.forget_timers(id);
        for thread in self.threads_mut() {
            thread.signals.pending.forget_timers(id);
        }
    }

    /// Discards pending signals in `set` from the process queue and every
    /// thread queue (e.g. `SIGCONT` discards pending stop signals, and vice
    /// versa).
    pub(super) fn discard_pending(&mut self, set: u64) {
        self.signals.pending.discard(set);
        for thread in self.threads_mut() {
            thread.signals.pending.discard(set);
        }
    }

    /// `rt_sigtimedwait(set, info, timeout, sigsetsize)`.
    pub(super) fn sys_rt_sigtimedwait(
        &mut self,
        set: u64,
        info: u64,
        timeout: u64,
        setsize: u64,
    ) -> Result<SyscallResult, SysError> {
        // SIGKILL and SIGSTOP cannot be waited for.
        let set = self.read_signal_set(set, setsize)?;
        let timeout = if timeout == 0 {
            None
        } else {
            Some(self.read_timespec(timeout)?)
        };
        if let Some(found) = self.take_pending(set) {
            return Ok(self.report(&found, info));
        }
        if timeout.is_some_and(|t| t.is_zero()) {
            return Err(Errno::EAGAIN.into());
        }
        // Like any sleep, it does not start with a handler due to run.
        if self.has_deliverable_signal() {
            return Err(Errno::EINTR.into());
        }
        let waiter = Arc::new(Waiter::new());
        let tid = self.current_tid();
        self.signals.waiters.insert(tid, (set, Arc::clone(&waiter)));
        self.block_on(&waiter);
        // A deadline too far away to represent never comes.
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        Ok(SyscallResult::Block(Block::for_signals(
            waiter, deadline, set, info,
        )))
    }

    /// The signal set of `setsize` bytes at `set`, without the signals
    /// that cannot be blocked or waited for.
    fn read_signal_set(&mut self, set: u64, setsize: u64) -> Result<u64, Errno> {
        if setsize != SIGSET_SIZE {
            return Err(Errno::EINVAL);
        }
        let mut bytes = [0u8; 8];
        self.mm.read_user(set, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes) & !UNBLOCKABLE)
    }

    /// `rt_sigsuspend(mask, sigsetsize)`: waits with `mask` blocked until
    /// a signal is acted on. It fails with `EINTR` once a handler runs, as
    /// on Linux, and the handler's frame keeps the mask from before, which
    /// `rt_sigreturn` restores. A signal acted on without a handler (one
    /// ignored) restores the mask and starts the call again.
    pub(super) fn sys_rt_sigsuspend(
        &mut self,
        set: u64,
        setsize: u64,
    ) -> Result<SyscallResult, SysError> {
        // SIGKILL and SIGSTOP cannot be blocked.
        let mask = self.read_signal_set(set, setsize)?;
        let signals = &mut self.thread_mut().signals;
        signals.saved_mask.get_or_insert(signals.mask);
        signals.mask = mask;
        self.suspend()
    }

    /// Sleeps in `rt_sigsuspend` until a signal can be acted on.
    fn suspend(&mut self) -> Result<SyscallResult, SysError> {
        if self.has_deliverable_signal() {
            return Err(Errno::ERESTARTNOHAND.into());
        }
        let waiter = Arc::new(Waiter::new());
        self.block_on(&waiter);
        Ok(SyscallResult::Block(Block::for_retry(
            waiter,
            None,
            Box::new(|p, _| p.suspend()),
        )))
    }

    /// Ends an `rt_sigtimedwait` that slept.
    pub(super) fn finish_signal_wait(
        &mut self,
        set: u64,
        info: u64,
        end: WaitEnd,
    ) -> SyscallResult {
        let tid: Tid = self.current_tid();
        self.signals.waiters.remove(&tid);
        // A signal may have arrived just as the wait timed out.
        if let Some(found) = self.take_pending(set) {
            return self.report(&found, info);
        }
        let errno = match end {
            WaitEnd::TimedOut => Errno::EAGAIN,
            WaitEnd::Woken | WaitEnd::Interrupted => Errno::EINTR,
        };
        SyscallResult::Return(errno.as_syscall_return())
    }

    /// Returns a signal taken by `rt_sigtimedwait`, storing its `siginfo_t`
    /// at `info` if that is not null.
    fn report(&mut self, found: &SigInfo, info: u64) -> SyscallResult {
        if info != 0 && self.mm.write_user(info, &found.0).is_err() {
            return SyscallResult::Return(Errno::EFAULT.as_syscall_return());
        }
        SyscallResult::Return(found.signo().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, ret};

    const SIGUSR1: u64 = 10;
    const SIGQUIT: u64 = 3;
    const SIGRTMIN: u64 = 32;

    fn bit(signal: u64) -> u64 {
        1 << (signal - 1)
    }

    fn block(p: &mut Process, scratch: u64, set: u64) {
        p.mm.write_user(scratch, &set.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [0, scratch, 0, 8, 0, 0]),
            ret(0)
        );
    }

    fn sigtimedwait(
        p: &mut Process,
        scratch: u64,
        set: u64,
        info: u64,
        timeout: u64,
    ) -> Result<SyscallResult, crate::syscall::SyscallError> {
        p.mm.write_user(scratch, &set.to_le_bytes()).unwrap();
        p.syscall(nr::RT_SIGTIMEDWAIT, [scratch, info, timeout, 8, 0, 0])
    }

    #[test]
    fn blocked_signals_wait_until_taken() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        block(&mut p, scratch, bit(SIGQUIT) | bit(SIGUSR1) | bit(SIGRTMIN));
        // Blocked: queued instead of acted on, even fatal ones.
        assert_eq!(p.syscall(nr::KILL, [pid, SIGQUIT, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::TGKILL, [pid, pid, SIGUSR1, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::TGKILL, [pid, pid, SIGUSR1, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::TGKILL, [pid, pid, SIGRTMIN, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::TGKILL, [pid, pid, SIGRTMIN, 0, 0, 0]), ret(0));

        // The thread's own signals first, then the process's, as Linux
        // takes them; lowest number first in each. A standard signal pends
        // once, a real-time one each time it is sent.
        let info = scratch + 0x100;
        let all = bit(SIGQUIT) | bit(SIGUSR1) | bit(SIGRTMIN);
        assert_eq!(sigtimedwait(&mut p, scratch, all, info, 0), ret(SIGUSR1));
        let mut siginfo = [0u8; SIGINFO_SIZE];
        p.mm.read_user(info, &mut siginfo).unwrap();
        let taken = SigInfo(siginfo);
        assert_eq!((taken.signo(), taken.code()), (10, SI_TKILL));
        assert_eq!(&siginfo[16..20], &IDS.pid.to_le_bytes(), "si_pid");
        assert_eq!(sigtimedwait(&mut p, scratch, all, 0, 0), ret(SIGRTMIN));
        assert_eq!(sigtimedwait(&mut p, scratch, all, 0, 0), ret(SIGRTMIN));
        assert_eq!(sigtimedwait(&mut p, scratch, all, info, 0), ret(SIGQUIT));
        p.mm.read_user(info, &mut siginfo).unwrap();
        assert_eq!(SigInfo(siginfo).code(), SI_USER);

        // Nothing left: a zero timeout polls.
        let timeout = scratch + 0x200;
        p.mm.write_user(timeout, &[0; 16]).unwrap();
        assert_eq!(
            sigtimedwait(&mut p, scratch, all, 0, timeout),
            err(Errno::EAGAIN)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGTIMEDWAIT, [scratch, 0, 0, 4, 0, 0]),
            err(Errno::EINVAL)
        );
    }

    #[test]
    fn a_waiting_thread_takes_the_signal_and_wakes() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        block(&mut p, scratch, bit(SIGQUIT));
        let catcher = match p.syscall(nr::CLONE, [0x5_0f00, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Spawn(thread)) => thread.tid,
            other => panic!("{other:?}"),
        };
        p.switch_to(catcher);
        let info = scratch + 0x100;
        let waiting = match sigtimedwait(&mut p, scratch, bit(SIGQUIT), info, 0) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected to block, got {other:?}"),
        };
        // From the main thread: every thread blocks SIGQUIT, but the
        // catcher waits for it, so it goes there.
        p.switch_to(IDS.pid);
        assert_eq!(p.syscall(nr::KILL, [pid, SIGQUIT, 0, 0, 0, 0]), ret(0));
        assert_eq!(waiting.waiter().ended(), Some(WaitEnd::Woken));
        p.switch_to(catcher);
        assert_eq!(
            p.finish_block(&waiting, WaitEnd::Woken),
            SyscallResult::Return(SIGQUIT)
        );
        assert!(p.signals.waiters.is_empty());

        // A wait that times out or is interrupted returns EAGAIN or EINTR.
        let waiting = match sigtimedwait(&mut p, scratch, bit(SIGQUIT), 0, 0) {
            Ok(SyscallResult::Block(block)) => block,
            other => panic!("expected to block, got {other:?}"),
        };
        p.interrupt_all();
        assert_eq!(
            p.finish_block(&waiting, waiting.waiter().wait(None)),
            SyscallResult::Return(Errno::EINTR.as_syscall_return())
        );
    }

    #[test]
    fn unblocking_acts_on_what_is_pending() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        block(&mut p, scratch, bit(SIGUSR1) | bit(28));
        assert_eq!(
            p.syscall(nr::KILL, [pid, 28, 0, 0, 0, 0]),
            ret(0),
            "SIGWINCH"
        );
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        assert!(!p.has_deliverable_signal());
        // Unblocked, they are acted on before the thread returns to the
        // program: SIGWINCH is ignored by default; SIGUSR1 terminates.
        p.mm.write_user(scratch, &0u64.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [2, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert!(p.has_deliverable_signal());
        assert_eq!(
            p.deliver_signal(&mut crate::sigframe::UserRegs::default(), None),
            crate::syscall::Delivery::Killed(Signal::from_number(SIGUSR1).unwrap())
        );
    }

    #[test]
    fn standard_signals_pend_once() {
        let mut pending = Pending::default();
        let usr1 = Signal::from_number(SIGUSR1).unwrap();
        pending.add(SigInfo::sent(usr1, SI_USER, 1, 0));
        pending.add(SigInfo::sent(usr1, SI_USER, 2, 0));
        assert_eq!(pending.set(), bit(SIGUSR1));
        assert!(pending.take(bit(SIGUSR1)).is_some());
        assert!(pending.take(bit(SIGUSR1)).is_none());
        assert!(pending.take(0).is_none());
    }
}
