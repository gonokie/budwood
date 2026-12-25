//! Running signal handlers: what a thread does with its signals on its way
//! back to user code, and `rt_sigreturn`.
//!
//! The runtime asks [`Process::deliver_signal`] whenever a thread is about
//! to resume after a system call, after `rt_sigreturn`, and after another
//! thread signalled it (see [`Process::take_kicks`]). A handler runs on a
//! frame pushed on the thread's stack ([`crate::sigframe`]); a signal whose
//! action is to terminate ends the process.
//!
//! A call a signal cut short returns one of Linux's restart codes, and
//! delivery decides what the program sees, as Linux's `do_signal` does:
//! the call runs again (its `svc` once more, with its first argument
//! back), or fails with `EINTR` if a handler runs and the code or the
//! handler's lack of `SA_RESTART` says so. A sleep with a time limit goes
//! on through `restart_syscall` with what is left of it.
//!
//! Differences from Linux, none of which Android relies on:
//! - If the frame cannot be written, the process dies of `SIGSEGV`; Linux
//!   would first try a `SIGSEGV` handler.

use super::pending::SigInfo;
use super::signal::{
    Origin, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_RESTORER, SI_KERNEL, SIG_DFL,
    SIG_IGN, SigAction, UNBLOCKABLE,
};
use super::table::nr;
use crate::errno::Errno;
use crate::process::{Process, Tid};
use crate::sigframe::{
    self, FRAME_SIZE, FrameContents, PSTATE_BTYPE, RECORD_SIZE, UCONTEXT, UserRegs,
};
use crate::signal::{DefaultAction, Signal};

/// What became of a thread's signals on its way back to user code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Nothing to do: the thread resumes where it was.
    Nothing,
    /// No handler ran, and the interrupted call runs again: the registers
    /// now point at its `svc`.
    Restart,
    /// The registers now enter a handler.
    Handler,
    /// The signal's action ends the process.
    Killed(Signal),
    /// The signal's default action stops the process until `SIGCONT`.
    Stopped(Signal),
    /// Running a handler for the signal needed a frame on a stack that
    /// cannot take it, so the process dies of `SIGSEGV`.
    BadStack(Signal),
}

/// The size of the `svc` instruction a restarted call runs again.
const SVC_SIZE: u64 = 4;

/// Whether a call cut short with restart code `code` fails with `EINTR`
/// when a handler with `flags` runs, rather than running again after it.
fn fails_under_handler(code: Errno, flags: u64) -> bool {
    match code {
        Errno::ERESTARTSYS => flags & SA_RESTART == 0,
        Errno::ERESTARTNOINTR => false,
        _ => true,
    }
}

/// A fault the thread cannot continue past, as a signal: what Linux sends
/// with `force_sig_fault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    /// The signal.
    pub signal: Signal,
    /// Its `si_code`, such as `SEGV_MAPERR`.
    pub code: i32,
    /// The faulting address (`si_addr`): the data address, or the
    /// instruction for faults that have none.
    pub addr: u64,
}

impl Process {
    /// Whether the current thread has a signal to act on: one pending for
    /// it or for the process that it does not block. Being to stop for a
    /// tracer counts, as it ends sleeping calls the same way.
    pub fn has_deliverable_signal(&self) -> bool {
        let pending = self.thread().signals.pending.set() | self.signals.pending.set();
        pending & !self.thread().signals.mask != 0 || self.stops_for_tracer()
    }

    /// Threads other than the current one that were sent a signal to act
    /// on while running: the runtime stops their vCPUs so that they do.
    pub fn take_kicks(&mut self) -> Vec<Tid> {
        std::mem::take(&mut self.kicks)
    }

    /// Makes thread `tid` notice a signal it was sent from `origin`: a
    /// sleeping call ends early; a running thread is kicked. From inside
    /// the process, the current thread is the sender, which notices when
    /// its call returns; from outside, it is only the thread that ran
    /// last, and is asleep or running like any other.
    pub(super) fn notify(&mut self, tid: Tid, origin: Origin) {
        // The thread running a call never sleeps in it, so a sleeping one
        // is woken whoever it is.
        if self.interrupt(tid) {
            return;
        }
        let sender = origin == Origin::Inside && tid == self.current_tid();
        if !sender && !self.kicks.contains(&tid) {
            self.kicks.push(tid);
        }
    }

    /// Acts on the current thread's deliverable signals, lowest first:
    /// discards ignored ones and enters a handler for the first that has
    /// one, changing `regs` to run it.
    ///
    /// `syscall` is the first argument of the system call the thread is
    /// returning from, if it is: a restart code in `x0` then makes the call
    /// run again or fail with `EINTR`.
    pub fn deliver_signal(&mut self, regs: &mut UserRegs, syscall: Option<u64>) -> Delivery {
        let restart = syscall.and_then(|first_argument| {
            let code = Errno::from_syscall_return(regs.x[0]).filter(|e| e.is_restart())?;
            regs.x[0] = first_argument;
            regs.pc -= SVC_SIZE;
            Some(code)
        });
        while let Some(info) = self.take_pending(!self.thread().signals.mask) {
            let signal = info.signal();
            let action = self.signals.action(signal);
            match action.handler {
                SIG_IGN => {}
                SIG_DFL => match signal.default_action() {
                    DefaultAction::Terminate => return Delivery::Killed(signal),
                    DefaultAction::Stop => {
                        if restart == Some(Errno::ERESTART_RESTARTBLOCK) {
                            regs.x[8] = nr::RESTART_SYSCALL;
                        }
                        self.restore_saved_mask();
                        return Delivery::Stopped(signal);
                    }
                    DefaultAction::Ignore | DefaultAction::Continue => {}
                },
                _ => {
                    if let Some(code) = restart
                        && fails_under_handler(code, action.flags)
                    {
                        regs.x[0] = Errno::EINTR.as_syscall_return();
                        regs.pc += SVC_SIZE;
                    }
                    return self.enter_handler(regs, &info, action, 0);
                }
            }
        }
        // No handler ran: an `rt_sigsuspend`'s mask comes back, and the
        // call starts again with it.
        self.restore_saved_mask();
        match restart {
            None => Delivery::Nothing,
            Some(code) => {
                if code == Errno::ERESTART_RESTARTBLOCK {
                    regs.x[8] = nr::RESTART_SYSCALL;
                }
                Delivery::Restart
            }
        }
    }

    /// Puts back the mask an `rt_sigsuspend` replaced, if one did.
    fn restore_saved_mask(&mut self) {
        let signals = &mut self.thread_mut().signals;
        if let Some(saved) = signals.saved_mask.take() {
            signals.mask = saved;
        }
    }

    /// Delivers a fault to the current thread at once. As on Linux, a fault
    /// that is blocked or has no handler ends the process: it cannot be
    /// ignored, and retrying the instruction would fault again.
    pub fn deliver_fault(&mut self, regs: &mut UserRegs, fault: Fault) -> Delivery {
        let action = self.signals.action(fault.signal);
        let blocked = self.thread().signals.mask & fault.signal.mask_bit() != 0;
        if blocked || matches!(action.handler, SIG_DFL | SIG_IGN) {
            return Delivery::Killed(fault.signal);
        }
        let info = SigInfo::fault(fault.signal, fault.code, fault.addr);
        self.enter_handler(regs, &info, action, fault.addr)
    }

    /// Pushes a frame for `info` and points `regs` at the handler, as
    /// Linux's `setup_rt_frame` does.
    fn enter_handler(
        &mut self,
        regs: &mut UserRegs,
        info: &SigInfo,
        action: SigAction,
        fault_address: u64,
    ) -> Delivery {
        let signal = info.signal();
        let altstack = self.thread().signals.altstack;
        // The handler runs on the alternate stack if it asked to and the
        // thread is not on it already (a nested signal stays there).
        let top = if action.flags & SA_ONSTACK != 0 && altstack.is_usable_at(regs.sp) {
            altstack.top()
        } else {
            regs.sp
        };
        let Some(record) = top.checked_sub(RECORD_SIZE).map(|r| r & !15) else {
            return Delivery::BadStack(signal);
        };
        let Some(frame) = record.checked_sub(FRAME_SIZE) else {
            return Delivery::BadStack(signal);
        };
        let contents = FrameContents {
            info: info.bytes(),
            stack: altstack.encode_at(regs.sp),
            mask: self
                .thread()
                .signals
                .saved_mask
                .unwrap_or(self.thread().signals.mask),
            fault_address,
        };
        let mut frame_record = [0u8; 16];
        frame_record[..8].copy_from_slice(&regs.x[29].to_le_bytes());
        frame_record[8..].copy_from_slice(&regs.x[30].to_le_bytes());
        let written = self
            .mm
            .write_user(frame, &sigframe::encode(regs, &contents))
            .and_then(|()| self.mm.write_user(record, &frame_record));
        if written.is_err() {
            return Delivery::BadStack(signal);
        }

        regs.x[0] = signal.number().into();
        regs.x[1] = frame;
        regs.x[2] = frame + UCONTEXT as u64;
        regs.x[29] = record;
        regs.x[30] = if action.flags & SA_RESTORER != 0 {
            action.restorer
        } else {
            self.sigreturn_trampoline()
        };
        regs.sp = frame;
        regs.pc = action.handler;
        regs.pstate &= !PSTATE_BTYPE;

        let mut blocked = action.mask;
        if action.flags & SA_NODEFER == 0 {
            blocked |= signal.mask_bit();
        }
        let signals = &mut self.thread_mut().signals;
        // The frame keeps the mask from before an `rt_sigsuspend`, which
        // rt_sigreturn restores; the handler runs with the one it waited
        // with, and its own.
        signals.saved_mask = None;
        signals.mask |= blocked & !UNBLOCKABLE;
        if action.flags & SA_RESETHAND != 0 {
            self.signals.reset(signal);
        }
        Delivery::Handler
    }

    /// `rt_sigreturn`: restores the registers, signal mask and alternate
    /// stack from the frame at `regs.sp`. A frame that cannot be read or
    /// restored is a fault (`SIGSEGV`), as on Linux.
    pub fn sigreturn(&mut self, regs: &mut UserRegs) -> Delivery {
        let bad = |process: &mut Self, regs: &mut UserRegs| {
            let fault = Fault {
                signal: Signal::SIGSEGV,
                code: SI_KERNEL,
                addr: 0,
            };
            process.deliver_fault(regs, fault)
        };
        if !regs.sp.is_multiple_of(16) {
            return bad(self, regs);
        }
        let mut frame = vec![0u8; crate::layout::to_usize(FRAME_SIZE)];
        if self.mm.read_user(regs.sp, &mut frame).is_err() {
            return bad(self, regs);
        }
        let Ok(restored) = sigframe::decode(&frame) else {
            return bad(self, regs);
        };
        *regs = restored.regs;
        self.thread_mut().signals.mask = restored.mask & !UNBLOCKABLE;
        // As on Linux, a restart_syscall after this fails with EINTR.
        self.thread_mut().restart = None;
        // Linux ignores a stack it cannot restore, too.
        let _ = self.set_altstack(&restored.stack, regs.sp);
        Delivery::Nothing
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, err, process, ret};

    const SIGUSR1: u64 = 10;
    const SIGUSR2: u64 = 12;
    const SA_SIGINFO: u64 = 4;
    const HANDLER: u64 = 0x40_1000;
    const RESTORER: u64 = 0x40_2000;

    fn install(p: &mut Process, scratch: u64, signal: u64, flags: u64, mask: u64) {
        let act = SigAction {
            handler: HANDLER,
            flags: flags | SA_RESTORER,
            restorer: RESTORER,
            mask,
        };
        p.mm.write_user(scratch, &act.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [signal, scratch, 0, 8, 0, 0]),
            ret(0)
        );
    }

    /// Registers as a thread would have them, its stack in the scratch
    /// mapping.
    fn regs(stack_top: u64) -> UserRegs {
        let mut regs = UserRegs::default();
        for (i, x) in regs.x.iter_mut().enumerate() {
            *x = 0x100 + i as u64;
        }
        regs.v[31] = 0xfeed;
        regs.sp = stack_top;
        regs.pc = 0x40_0800;
        regs.pstate = 0x2000_0000 | PSTATE_BTYPE;
        regs
    }

    fn mask(p: &Process) -> u64 {
        p.thread().signals.mask
    }

    #[test]
    fn a_signal_sent_to_a_thread_and_its_process_is_pending() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        install(&mut p, scratch, SIGUSR1, SA_SIGINFO, 0);
        for (number, args) in [
            (nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]),
            (nr::TGKILL, [pid, pid, SIGUSR1, 0, 0, 0]),
        ] {
            assert_eq!(p.syscall(number, args), ret(0));
            assert!(p.has_deliverable_signal());
        }
    }

    #[test]
    fn a_handler_runs_on_a_frame_and_returns() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        install(&mut p, scratch, SIGUSR1, SA_SIGINFO, 1 << (SIGUSR2 - 1));
        // Sending it to itself: the call returns, then the handler runs.
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        assert!(p.has_deliverable_signal());
        let stack_top = scratch + 0x8000;
        let before = regs(stack_top);
        let mut regs = before.clone();
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Handler);
        assert!(!p.has_deliverable_signal());

        let frame = regs.sp;
        assert_eq!(frame % 16, 0);
        assert_eq!(frame + FRAME_SIZE, (stack_top - RECORD_SIZE) & !15);
        assert_eq!(
            (regs.pc, regs.x[0], regs.x[1], regs.x[2]),
            (HANDLER, SIGUSR1, frame, frame + 128)
        );
        assert_eq!(regs.x[30], RESTORER);
        assert_eq!(regs.x[29], frame + FRAME_SIZE);
        assert_eq!(regs.pstate, 0x2000_0000, "BTYPE cleared");
        // The signal itself and sa_mask are blocked while it runs.
        assert_eq!(mask(&p), 1 << (SIGUSR1 - 1) | 1 << (SIGUSR2 - 1));
        // The frame record links to the interrupted code's frame.
        let mut record = [0u8; 16];
        p.mm.read_user(frame + FRAME_SIZE, &mut record).unwrap();
        assert_eq!(record[..8], before.x[29].to_le_bytes());
        assert_eq!(record[8..], before.x[30].to_le_bytes());
        // siginfo: the signal, SI_USER, and the sender.
        let mut info = [0u8; 24];
        p.mm.read_user(frame, &mut info).unwrap();
        assert_eq!(info[0], 10);
        assert_eq!(info[16..20], IDS.pid.to_le_bytes());

        // The handler changes a register in its context, then returns.
        let x0_slot = frame + 128 + 176 + 8;
        p.mm.write_user(x0_slot, &42u64.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGRETURN, [0; 6]),
            Ok(SyscallResult::SigReturn)
        );
        assert_eq!(p.sigreturn(&mut regs), Delivery::Nothing);
        let mut expected = before;
        expected.x[0] = 42;
        assert!(regs == expected, "{regs:?}");
        assert_eq!(mask(&p), 0);
    }

    /// What the program sees after a call that returned restart code
    /// `code` (as Linux's `do_signal` decides): `None` for no handler, or
    /// a handler with `SA_RESTART` or without. Returns the registers the
    /// thread goes on with once any handler has returned.
    fn after_interrupted_call(code: Errno, handler: Option<bool>) -> (Delivery, UserRegs) {
        let (mut p, scratch) = process();
        let first_argument = 7;
        let mut regs = regs(scratch + 0x8000);
        regs.x[0] = code.as_syscall_return();
        regs.x[8] = nr::READ;
        p.thread_mut().restart = None;
        if let Some(restart) = handler {
            install(
                &mut p,
                scratch,
                SIGUSR1,
                if restart { SA_RESTART } else { 0 },
                0,
            );
            let pid = u64::from(IDS.pid);
            assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        }
        let delivery = p.deliver_signal(&mut regs, Some(first_argument));
        if delivery == Delivery::Handler {
            assert_eq!(regs.pc, HANDLER);
            assert_eq!(p.sigreturn(&mut regs), Delivery::Nothing);
        }
        (delivery, regs)
    }

    #[test]
    fn interrupted_calls_restart_or_fail_as_on_linux() {
        const AFTER_SVC: u64 = 0x40_0800;
        const SVC: u64 = AFTER_SVC - 4;
        let eintr = Errno::EINTR.as_syscall_return();
        let restarts = (SVC, 7, nr::READ);
        let fails = (AFTER_SVC, eintr, nr::READ);
        // Each code against: no handler, a handler without SA_RESTART, and
        // one with it.
        let cases = [
            (Errno::ERESTARTSYS, [restarts, fails, restarts]),
            (Errno::ERESTARTNOINTR, [restarts, restarts, restarts]),
            (Errno::ERESTARTNOHAND, [restarts, fails, fails]),
            (
                Errno::ERESTART_RESTARTBLOCK,
                [(SVC, 7, nr::RESTART_SYSCALL), fails, fails],
            ),
        ];
        for (code, expected) in cases {
            for (handler, want) in [None, Some(false), Some(true)].into_iter().zip(expected) {
                let (delivery, regs) = after_interrupted_call(code, handler);
                let expected_delivery = if handler.is_some() {
                    Delivery::Handler
                } else {
                    Delivery::Restart
                };
                assert_eq!(delivery, expected_delivery, "{code:?} {handler:?}");
                assert_eq!(
                    (regs.pc, regs.x[0], regs.x[8]),
                    want,
                    "{code:?} with handler {handler:?}"
                );
            }
        }
    }

    #[test]
    fn only_restart_codes_from_system_calls_are_acted_on() {
        let (mut p, scratch) = process();
        let before = {
            let mut regs = regs(scratch + 0x8000);
            regs.x[0] = Errno::ERESTARTSYS.as_syscall_return();
            regs
        };
        // Not returning from a call (a kicked thread, rt_sigreturn): x0 is
        // the program's own.
        let mut regs = before.clone();
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Nothing);
        assert!(regs == before);
        // An ordinary error, or a result, is left alone.
        for value in [Errno::EINTR.as_syscall_return(), 5] {
            let mut regs = before.clone();
            regs.x[0] = value;
            assert_eq!(p.deliver_signal(&mut regs, Some(7)), Delivery::Nothing);
            assert_eq!((regs.pc, regs.x[0]), (before.pc, value));
        }
    }

    #[test]
    fn a_returning_handler_cancels_restart_syscall() {
        let (mut p, scratch) = process();
        install(&mut p, scratch, SIGUSR1, 0, 0);
        assert_eq!(
            p.syscall(nr::KILL, [u64::from(IDS.pid), SIGUSR1, 0, 0, 0, 0]),
            ret(0)
        );
        let mut regs = regs(scratch + 0x8000);
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Handler);
        p.thread_mut().restart = Some(crate::syscall::RestartBlock::Sleep {
            until: None,
            rem: 0,
        });
        assert_eq!(p.sigreturn(&mut regs), Delivery::Nothing);
        assert_eq!(p.syscall(nr::RESTART_SYSCALL, [0; 6]), err(Errno::EINTR));
    }

    #[test]
    fn flags_change_masking_and_reset_the_handler() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        install(&mut p, scratch, SIGUSR1, SA_NODEFER | SA_RESETHAND, 0);
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        let mut regs = regs(scratch + 0x8000);
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Handler);
        assert_eq!(mask(&p), 0, "SA_NODEFER");
        assert_eq!(
            p.signals
                .action(Signal::from_number(SIGUSR1).unwrap())
                .handler,
            SIG_DFL
        );
        // Now at its default action, a second one is fatal.
        assert_eq!(
            p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]),
            Ok(SyscallResult::Killed(Signal::from_number(SIGUSR1).unwrap()))
        );
    }

    #[test]
    fn handlers_on_the_alternate_stack() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        let (alt, alt_size) = (scratch + 0x8000, 0x4000u64);
        let mut stack_t = [0u8; 24];
        stack_t[..8].copy_from_slice(&alt.to_le_bytes());
        stack_t[16..].copy_from_slice(&alt_size.to_le_bytes());
        p.mm.write_user(scratch, &stack_t).unwrap();
        assert_eq!(p.syscall(nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]), ret(0));
        install(&mut p, scratch, SIGUSR1, SA_ONSTACK | SA_NODEFER, 0);

        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        let mut regs = regs(scratch + 0x4000);
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Handler);
        let first = regs.sp;
        assert!(
            first > alt && first < alt + alt_size,
            "on the alternate stack"
        );
        // On it, sigaltstack reports SS_ONSTACK and refuses changes.
        assert_eq!(
            p.syscall_at(regs.sp, nr::SIGALTSTACK, [0, scratch + 0x100, 0, 0, 0, 0]),
            ret(0)
        );
        let mut flags = [0u8; 4];
        p.mm.read_user(scratch + 0x108, &mut flags).unwrap();
        assert_eq!(u32::from_le_bytes(flags), 1, "SS_ONSTACK");
        assert_eq!(
            p.syscall_at(regs.sp, nr::SIGALTSTACK, [scratch, 0, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        // A nested signal stays on the alternate stack, below the first.
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.deliver_signal(&mut regs, None), Delivery::Handler);
        assert!(regs.sp < first && regs.sp > alt);
    }

    #[test]
    fn faults_run_handlers_or_end_the_process() {
        let (mut p, scratch) = process();
        let segv = Fault {
            signal: Signal::SIGSEGV,
            code: 1,
            addr: 0xdead_0000,
        };
        let mut regs = regs(scratch + 0x8000);
        assert_eq!(
            p.deliver_fault(&mut regs, segv),
            Delivery::Killed(Signal::SIGSEGV)
        );

        install(&mut p, scratch, 11, SA_SIGINFO, 0);
        assert_eq!(p.deliver_fault(&mut regs, segv), Delivery::Handler);
        let mut info = [0u8; 24];
        p.mm.read_user(regs.sp, &mut info).unwrap();
        assert_eq!(info[8..12], 1i32.to_le_bytes(), "si_code");
        assert_eq!(info[16..24], 0xdead_0000u64.to_le_bytes(), "si_addr");
        let mut fault_address = [0u8; 8];
        p.mm.read_user(regs.sp + 128 + 176, &mut fault_address)
            .unwrap();
        assert_eq!(u64::from_le_bytes(fault_address), 0xdead_0000);
        // A second fault inside the handler, with SIGSEGV blocked, is fatal.
        assert_eq!(
            p.deliver_fault(&mut regs, segv),
            Delivery::Killed(Signal::SIGSEGV)
        );
    }

    #[test]
    fn frames_that_do_not_fit_or_do_not_restore() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        install(&mut p, scratch, SIGUSR1, 0, 0);
        install(&mut p, scratch, 11, 0, 0);
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        // A stack pointer into unmapped memory.
        let mut regs = regs(0x1000);
        assert_eq!(
            p.deliver_signal(&mut regs, None),
            Delivery::BadStack(Signal::from_number(SIGUSR1).unwrap())
        );
        // rt_sigreturn with garbage on the stack is a SIGSEGV, which has a
        // handler here.
        let mut regs = regs_at(scratch + 0x2000);
        p.mm.write_user(regs.sp + 128 + 176 + 272, &5u64.to_le_bytes())
            .unwrap();
        assert_eq!(p.sigreturn(&mut regs), Delivery::Handler);
        assert_eq!(regs.x[0], 11);
        regs.sp += 8;
        assert_eq!(
            p.sigreturn(&mut regs),
            Delivery::Killed(Signal::SIGSEGV),
            "misaligned, and SIGSEGV is blocked"
        );
    }

    fn regs_at(sp: u64) -> UserRegs {
        let mut regs = regs(sp);
        regs.sp = sp;
        regs
    }

    #[test]
    fn signals_for_other_threads_wake_or_kick_them() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        install(&mut p, scratch, SIGUSR1, 0, 0);
        let spawn = |p: &mut Process| match p.syscall(nr::CLONE, [0x5_0f00, 0, 0, 0, 0, 0]) {
            Ok(SyscallResult::Spawn(thread)) => thread.tid,
            other => panic!("{other:?}"),
        };
        let (running, sleeping) = (spawn(&mut p), spawn(&mut p));
        p.switch_to(sleeping);
        let futex = scratch + 0x100;
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::FUTEX, [futex, 0x80, 0, 0, 0, 0])
        else {
            panic!("expected to sleep");
        };
        p.switch_to(IDS.pid);
        assert_eq!(
            p.syscall(nr::TGKILL, [pid, u64::from(running), SIGUSR1, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(
            p.syscall(nr::TGKILL, [pid, u64::from(sleeping), SIGUSR1, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.take_kicks(), [running], "the running thread is kicked");
        assert!(p.take_kicks().is_empty());
        assert_eq!(
            block.waiter().ended(),
            Some(crate::wait::WaitEnd::Interrupted)
        );
        assert!(!p.has_deliverable_signal(), "not for the main thread");
        p.switch_to(sleeping);
        assert_eq!(
            p.finish_block(&block, crate::wait::WaitEnd::Interrupted),
            SyscallResult::Return(Errno::ERESTARTSYS.as_syscall_return())
        );
        assert!(p.has_deliverable_signal());

        // A signal for the process goes to a thread that does not block it,
        // the sender first.
        p.switch_to(IDS.pid);
        let block_usr1 = 1u64 << (SIGUSR1 - 1);
        p.mm.write_user(scratch, &block_usr1.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGPROCMASK, [0, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.take_kicks(), [running]);
    }

    #[test]
    fn a_signal_from_another_process_wakes_or_kicks_even_the_current_thread() {
        use crate::syscall::pending::SigInfo;
        use crate::wait::WaitEnd;
        let (mut p, scratch) = process();
        install(&mut p, scratch, SIGUSR1, 0, 0);
        let from_outside = || SigInfo::child(Signal::from_number(SIGUSR1).unwrap(), 7, 0, 0, 0);

        // The thread that ran last sleeps in a call: the signal ends it.
        let futex = scratch + 0x100;
        let Ok(SyscallResult::Block(block)) = p.syscall(nr::FUTEX, [futex, 0x80, 0, 0, 0, 0])
        else {
            panic!("expected to sleep");
        };
        p.receive_signal(from_outside());
        assert_eq!(block.waiter().ended(), Some(WaitEnd::Interrupted));
        assert!(p.take_kicks().is_empty(), "woken, not kicked");
        p.finish_block(&block, WaitEnd::Interrupted);

        // Running guest code instead: it is kicked.
        p.receive_signal(from_outside());
        assert_eq!(p.take_kicks(), [IDS.pid]);

        // Sent by the thread itself, it notices when its call returns.
        let pid = u64::from(IDS.pid);
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        assert!(p.take_kicks().is_empty());
    }

    #[test]
    fn sigsuspend_waits_with_its_mask_and_the_frame_keeps_the_old() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        let (usr1, usr2) = (1 << (SIGUSR1 - 1), 1 << (SIGUSR2 - 1));
        install(&mut p, scratch, SIGUSR1, SA_SIGINFO, 0);
        p.thread_mut().signals.mask = usr1;
        let set = scratch + 0x100;
        p.mm.write_user(set, &u64::to_le_bytes(usr2)).unwrap();
        let suspend = |p: &mut Process, size| p.syscall(nr::RT_SIGSUSPEND, [set, size, 0, 0, 0, 0]);
        assert_eq!(suspend(&mut p, 4), err(Errno::EINVAL));
        let unmapped = p.syscall(nr::RT_SIGSUSPEND, [8, 8, 0, 0, 0, 0]);
        assert_eq!(unmapped, err(Errno::EFAULT));
        assert_eq!((mask(&p), p.thread().signals.saved_mask), (usr1, None));

        // Nothing it can take: it sleeps, with its mask.
        assert!(matches!(suspend(&mut p, 8), Ok(SyscallResult::Block(_))));
        assert_eq!(
            (mask(&p), p.thread().signals.saved_mask),
            (usr2, Some(usr1))
        );
        // Then the signal comes: the call ends for its handler, which runs
        // with the mask it waited with, and its frame keeps the old one.
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        let mut regs = regs(scratch + 0x8000);
        regs.x[0] = Errno::ERESTARTNOHAND.as_syscall_return();
        assert_eq!(p.deliver_signal(&mut regs, Some(set)), Delivery::Handler);
        assert_eq!(
            (mask(&p), p.thread().signals.saved_mask),
            (usr1 | usr2, None)
        );
        assert_eq!(
            p.syscall(nr::RT_SIGRETURN, [0; 6]),
            Ok(SyscallResult::SigReturn)
        );
        assert_eq!(p.sigreturn(&mut regs), Delivery::Nothing);
        assert_eq!(mask(&p), usr1, "the mask from before");
        assert_eq!(regs.x[0], Errno::EINTR.as_syscall_return(), "not restarted");
    }

    #[test]
    fn sigsuspend_ends_at_once_for_a_signal_due_and_restarts_without_a_handler() {
        let (mut p, scratch) = process();
        let pid = u64::from(IDS.pid);
        let usr1 = 1 << (SIGUSR1 - 1);
        p.thread_mut().signals.mask = usr1;
        // Pending, blocked, and unblocked by the call's mask: due at once.
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        let set = scratch + 0x100;
        p.mm.write_user(set, &0u64.to_le_bytes()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGSUSPEND, [set, 8, 0, 0, 0, 0]),
            err(Errno::ERESTARTNOHAND)
        );
        // Its default is to terminate; ignored instead, no handler runs:
        // the old mask comes back and the call starts again.
        let ignore = SigAction {
            handler: SIG_IGN,
            ..SigAction::default()
        };
        p.mm.write_user(scratch, &ignore.encode()).unwrap();
        assert_eq!(
            p.syscall(nr::RT_SIGACTION, [SIGUSR1, scratch, 0, 8, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::KILL, [pid, SIGUSR1, 0, 0, 0, 0]), ret(0));
        let mut regs = regs(scratch + 0x8000);
        regs.x[0] = Errno::ERESTARTNOHAND.as_syscall_return();
        assert_eq!(p.deliver_signal(&mut regs, Some(set)), Delivery::Restart);
        assert_eq!((mask(&p), p.thread().signals.saved_mask), (usr1, None));
    }
}
