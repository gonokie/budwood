//! `ptrace`, as far as a program that reports another's crash needs it: to
//! stop its threads, read their registers and memory, follow what they
//! clone, and let them go on. There are no breakpoints, steps or stops at
//! system calls and signals, and nothing can be changed.
//!
//! A thread stops as it is about to return to the program, and sleeps on a
//! [`Waiter`] like any other until its tracer resumes it. Tracers are whole
//! processes here, where on Linux they are threads.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::process_vm::may_access;
use super::{SysError, SyscallResult};
use crate::creds::Credentials;
use crate::errno::Errno;
use crate::kernel::Kernel;
use crate::layout::to_usize;
use crate::process::{Process, Tid};
use crate::sigframe::UserRegs;
use crate::vendor::{Later, Rest};
use crate::wait::Waiter;

const PTRACE_PEEKTEXT: u64 = 1;
const PTRACE_PEEKDATA: u64 = 2;
const PTRACE_CONT: u64 = 7;
const PTRACE_DETACH: u64 = 17;
const PTRACE_PEEKMTETAGS: u64 = 33;
const PTRACE_SETOPTIONS: u64 = 0x4200;
const PTRACE_GETEVENTMSG: u64 = 0x4201;
const PTRACE_GETREGSET: u64 = 0x4204;
const PTRACE_SEIZE: u64 = 0x4206;
const PTRACE_INTERRUPT: u64 = 0x4207;

const PTRACE_EVENT_FORK: u8 = 1;
const PTRACE_EVENT_VFORK: u8 = 2;
const PTRACE_EVENT_CLONE: u8 = 3;
const PTRACE_EVENT_STOP: u8 = 128;

/// `PTRACE_O_TRACEFORK`, `PTRACE_O_TRACEVFORK` and `PTRACE_O_TRACECLONE`:
/// 1 shifted by the event.
const OPTIONS: u64 = 0b1110;

const NT_PRSTATUS: u64 = 1;
const NT_PRFPREG: u64 = 2;
const NT_ARM_TLS: u64 = 0x401;

/// What a traced thread keeps of it.
#[derive(Debug, Clone)]
pub(crate) struct Tracee {
    /// The process that traces it.
    tracer: u32,
    /// `PTRACE_O_*`.
    options: u64,
    /// The events it is still to stop for, in order.
    due: Vec<u8>,
    /// What it stopped with, while it is.
    held: Option<Held>,
    /// What `PTRACE_GETEVENTMSG` gives.
    message: u64,
}

#[derive(Debug, Clone)]
struct Held {
    regs: Box<UserRegs>,
    tls: u64,
    waiter: Arc<Waiter>,
}

impl Tracee {
    pub(crate) fn new(tracer: u32, options: u64) -> Self {
        Self {
            tracer,
            options,
            due: Vec::new(),
            held: None,
            message: 0,
        }
    }

    pub(crate) fn tracer(&self) -> u32 {
        self.tracer
    }

    /// The register set `kind`, as `PTRACE_GETREGSET` gives it.
    fn registers(held: &Held, kind: u64) -> Result<Vec<u8>, Errno> {
        let regs = &held.regs;
        Ok(match kind {
            NT_PRSTATUS => {
                let rest = [regs.sp, regs.pc, regs.pstate];
                let all = regs.x.iter().chain(&rest);
                all.flat_map(|value| value.to_le_bytes()).collect()
            }
            NT_PRFPREG => {
                let mut bytes: Vec<u8> = regs.v.iter().flat_map(|v| v.to_le_bytes()).collect();
                for status in [regs.fpsr, regs.fpcr] {
                    bytes.extend(&status.to_le_bytes()[..4]);
                }
                bytes.resize(528, 0);
                bytes
            }
            NT_ARM_TLS => held.tls.to_le_bytes().to_vec(),
            _ => return Err(Errno::EINVAL),
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Seize(u64),
    Interrupt,
    Continue,
    Detach,
    SetOptions(u64),
    /// Where to write it.
    EventMessage(u64),
    /// Which, where the `iovec` is, and the buffer it names.
    Registers(u64, u64, (u64, u64)),
    /// What address, and where to write what is there.
    Peek(u64, u64),
}

/// A `ptrace` call, done with the caller unlocked.
#[derive(Debug)]
struct Trace {
    kernel: Arc<Kernel>,
    caller: Credentials,
    /// The caller's process.
    tracer: u32,
    tid: Tid,
    op: Op,
}

fn lock(process: &Mutex<Process>) -> MutexGuard<'_, Process> {
    process.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Trace {
    /// Does it to the thread, and gives what to write to the caller's memory.
    fn act(&self) -> Result<Vec<(u64, Vec<u8>)>, Errno> {
        let tid = self.tid;
        let pid = self.kernel.process_of_thread(tid).ok_or(Errno::ESRCH)?;
        let process = self.kernel.process(pid).ok_or(Errno::ESRCH)?;
        let mut process = lock(&process);
        if !process.has_thread(tid) {
            return Err(Errno::ESRCH);
        }
        if let Op::Seize(options) = self.op {
            let traced = process.thread_by_tid(tid).tracee.is_some();
            if pid == self.tracer || traced || !may_access(&self.caller, process.credentials()) {
                return Err(Errno::EPERM);
            }
            process.thread_by_tid_mut(tid).tracee =
                Some(Box::new(Tracee::new(self.tracer, options)));
            self.kernel.trace(tid, self.tracer);
            // If the caller ended meanwhile, it has let go of its own already.
            if self.kernel.process(self.tracer).is_none() {
                process.end_trace(tid);
            }
            return Ok(Vec::new());
        }
        let thread = process.thread_by_tid_mut(tid);
        let tracee = thread.tracee.as_deref_mut();
        let tracee = tracee.filter(|tracee| tracee.tracer == self.tracer);
        let tracee = tracee.ok_or(Errno::ESRCH)?;
        if matches!(self.op, Op::Interrupt) {
            if !tracee.due.contains(&PTRACE_EVENT_STOP) {
                tracee.due.push(PTRACE_EVENT_STOP);
            }
            if tracee.held.is_none() {
                process.interrupt(tid);
            }
            return Ok(Vec::new());
        }
        // The others are only for one that is stopped.
        let held = tracee.held.as_ref().ok_or(Errno::ESRCH)?;
        match self.op {
            Op::Continue => {
                held.waiter.wake();
                tracee.held = None;
                self.kernel.trace_event(tid, None);
            }
            Op::Detach => process.end_trace(tid),
            Op::SetOptions(options) => tracee.options = options,
            Op::EventMessage(to) => return Ok(vec![(to, tracee.message.to_le_bytes().to_vec())]),
            Op::Registers(kind, iovec, (to, len)) => {
                let mut bytes = Tracee::registers(held, kind)?;
                bytes.truncate(to_usize(len));
                let len = (bytes.len() as u64).to_le_bytes().to_vec();
                return Ok(vec![(to, bytes), (iovec + 8, len)]);
            }
            Op::Peek(at, to) => {
                let mut word = vec![0; 8];
                let read = process.mm.read_user(at, &mut word);
                read.map_err(|_| Errno::EIO)?;
                return Ok(vec![(to, word)]);
            }
            Op::Seize(_) | Op::Interrupt => unreachable!("done above"),
        }
        Ok(Vec::new())
    }

    fn result(&self) -> Result<(), Errno> {
        let writes = self.act()?;
        if !writes.is_empty() {
            let own = self.kernel.process(self.tracer).ok_or(Errno::ESRCH)?;
            let mut own = lock(&own);
            for (to, bytes) in writes {
                own.mm.write_user(to, &bytes)?;
            }
        }
        Ok(())
    }
}

impl Later for Trace {
    fn run(&self) -> u64 {
        self.result().map_or_else(Errno::as_syscall_return, |()| 0)
    }

    fn disturbs(&self) -> Option<u32> {
        let interrupts = matches!(self.op, Op::Interrupt);
        interrupts.then(|| self.kernel.process_of_thread(self.tid))?
    }
}

impl Kernel {
    /// Lets go of every thread that process `pid`, which ended, traced. Must
    /// not be called with any process lock held.
    pub fn end_tracing(&self, pid: u32) {
        for tid in self.traced_by(pid) {
            let owner = self.process_of_thread(tid);
            if let Some(process) = owner.and_then(|owner| self.process(owner)) {
                let mut process = lock(&process);
                if process.has_thread(tid) {
                    process.end_trace(tid);
                }
            }
        }
    }
}

impl Process {
    /// `ptrace(request, tid, addr, data)`.
    pub(super) fn sys_ptrace(
        &mut self,
        [request, tid, addr, data]: [u64; 4],
    ) -> Result<SyscallResult, SysError> {
        let options = |options: u64, wrong| {
            if options & !OPTIONS == 0 {
                Ok(options)
            } else {
                Err(wrong)
            }
        };
        let op = match request {
            PTRACE_SEIZE if addr != 0 => return Err(Errno::EIO.into()),
            PTRACE_SEIZE => Op::Seize(options(data, Errno::EIO)?),
            PTRACE_SETOPTIONS => Op::SetOptions(options(data, Errno::EINVAL)?),
            PTRACE_INTERRUPT => Op::Interrupt,
            // As on a CPU without memory tags.
            PTRACE_PEEKMTETAGS => return Err(Errno::EIO.into()),
            // The stops there are take no signal to go on with.
            PTRACE_CONT => Op::Continue,
            PTRACE_DETACH => Op::Detach,
            PTRACE_GETEVENTMSG => Op::EventMessage(data),
            PTRACE_PEEKTEXT | PTRACE_PEEKDATA => Op::Peek(addr, data),
            PTRACE_GETREGSET => {
                let buffer = self.read_iovecs(data, 1)?[0];
                if !buffer.1.is_multiple_of(8) {
                    return Err(Errno::EINVAL.into());
                }
                Op::Registers(addr, data, buffer)
            }
            _ => {
                return Err(SysError::Unsupported(format!(
                    "ptrace request {request:#x}"
                )));
            }
        };
        Ok(SyscallResult::Wait(Rest(Arc::new(Trace {
            kernel: Arc::clone(self.kernel()),
            caller: self.credentials().clone(),
            tracer: self.ids().pid,
            tid: (tid & 0xffff_ffff) as u32,
            op,
        }))))
    }

    /// Whether the current thread is to stop for its tracer, or has and was
    /// not resumed.
    pub fn stops_for_tracer(&self) -> bool {
        let tracee = self.thread().tracee.as_deref();
        tracee.is_some_and(|tracee| tracee.held.is_some() || !tracee.due.is_empty())
    }

    /// Whether the current thread has stopped for its tracer.
    pub fn is_held_by_tracer(&self) -> bool {
        let tracee = self.thread().tracee.as_deref();
        tracee.is_some_and(|tracee| tracee.held.is_some())
    }

    /// Stops the current thread, which [`Self::stops_for_tracer`], with
    /// `regs` and thread pointer `tls`. It is to sleep until the waiter
    /// ends, and then look again.
    pub fn stop_for_tracer(&mut self, regs: &UserRegs, tls: u64) -> Arc<Waiter> {
        let waiter = Arc::new(Waiter::new());
        self.block_on(&waiter);
        let tid = self.current_tid();
        let tracee = self.thread_mut().tracee.as_deref_mut();
        let tracee = tracee.expect("only a traced thread stops");
        let stopped_before = tracee.held.is_some();
        tracee.held = Some(Held {
            regs: Box::new(regs.clone()),
            tls,
            waiter: Arc::clone(&waiter),
        });
        if !stopped_before {
            let event = tracee.due.remove(0);
            self.kernel().trace_event(tid, Some(event));
        }
        waiter
    }

    /// Ends the tracing of thread `tid`, which goes on if it was stopped.
    fn end_trace(&mut self, tid: Tid) {
        if let Some(tracee) = self.thread_by_tid_mut(tid).tracee.take() {
            if let Some(held) = tracee.held {
                held.waiter.wake();
            }
            self.kernel().untrace(tid);
        }
    }

    /// The tracing that `child`, which the current thread makes, starts
    /// with: its tracer may want to follow it. Then both stop. `ends_with`
    /// is the signal its end sends, if it is a process.
    pub(super) fn follow(
        &mut self,
        child: Tid,
        vfork: bool,
        ends_with: u64,
    ) -> Option<Box<Tracee>> {
        let sigchld = u64::from(crate::signal::Signal::SIGCHLD.number());
        let event = if vfork {
            PTRACE_EVENT_VFORK
        } else if ends_with == sigchld {
            PTRACE_EVENT_FORK
        } else {
            PTRACE_EVENT_CLONE
        };
        let tracee = self.thread_mut().tracee.as_deref_mut()?;
        if tracee.options >> event & 1 == 0 {
            return None;
        }
        tracee.due.push(event);
        tracee.message = child.into();
        let mut follows = Tracee::new(tracee.tracer, tracee.options);
        follows.due.push(PTRACE_EVENT_STOP);
        self.kernel().trace(child, follows.tracer);
        Some(Box::new(follows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kernel::{ReapedChild, WaitEvents, WaitStatus, WaitTarget};
    use crate::process::Identity;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, process_of};

    const OTHER: u32 = IDS.pid + 1;
    const EPERM: i64 = -1;
    const ESRCH: i64 = -3;
    const EIO: i64 = -5;
    const ECHILD: Errno = Errno::ECHILD;
    const EINVAL: i64 = -22;
    const TRACECLONE: u64 = 8;

    struct Pair {
        kernel: Arc<Kernel>,
        own: Arc<Mutex<Process>>,
        at: u64,
        other: Arc<Mutex<Process>>,
        there: u64,
    }

    fn pair() -> Pair {
        let kernel = Kernel::new();
        let root = std::path::Path::new("/");
        let (own, at) = process_of(&kernel, IDS, root);
        let ids = Identity { pid: OTHER, ..IDS };
        let (other, there) = process_of(&kernel, ids, root);
        let plain = Credentials::new(IDS.uid, IDS.gid);
        let add = |mut process: Process| {
            process.set_credentials(plain.clone());
            kernel.add(process).unwrap()
        };
        Pair {
            own: add(own),
            at,
            other: add(other),
            there,
            kernel,
        }
    }

    impl Pair {
        fn call(&self, request: u64, tid: u32, addr: u64, data: u64) -> i64 {
            let args = [request, tid.into(), addr, data, 0, 0];
            let result = lock(&self.own).syscall(nr::PTRACE, args);
            match result {
                Ok(SyscallResult::Wait(rest)) => {
                    let interrupts = request == PTRACE_INTERRUPT;
                    assert_eq!(rest.disturbs(), interrupts.then_some(OTHER));
                    rest.run().cast_signed()
                }
                Ok(SyscallResult::Return(value)) => value.cast_signed(),
                other => panic!("{other:?}"),
            }
        }

        /// What a wait for `tid` finds.
        fn waits(&self, tid: u32) -> Result<Option<WaitStatus>, Errno> {
            let target = WaitTarget::Pid(tid);
            let child = |child: ReapedChild| {
                assert_eq!(child.pid, tid);
                child.status
            };
            let found = self
                .kernel
                .reap_child(IDS.pid, target, WaitEvents::EXITED, true)?;
            Ok(found.map(child))
        }

        /// Has the other process's current thread look, as the runtime does.
        fn stops(&self) -> Option<Arc<Waiter>> {
            let mut other = lock(&self.other);
            let mut regs = UserRegs::default();
            regs.x[0] = 10;
            regs.x[30] = 30;
            (regs.sp, regs.pc, regs.pstate) = (31, 32, 33);
            regs.v[31] = 7;
            (regs.fpsr, regs.fpcr) = (8, 9);
            other
                .stops_for_tracer()
                .then(|| other.stop_for_tracer(&regs, 0x715))
        }

        fn read(&self, at: u64, len: usize) -> Vec<u8> {
            let mut bytes = vec![0; len];
            lock(&self.own).mm.read_user(at, &mut bytes).unwrap();
            bytes
        }

        /// The register set `kind`, into a buffer of `len` bytes.
        fn registers(&self, kind: u64, len: u64) -> Result<Vec<u8>, i64> {
            let (iovec, to) = (self.at, self.at + 64);
            let words = [to, len].map(u64::to_le_bytes).concat();
            lock(&self.own).mm.write_user(iovec, &words).unwrap();
            let result = self.call(PTRACE_GETREGSET, OTHER, kind, iovec);
            if result != 0 {
                return Err(result);
            }
            let len = self.read(iovec + 8, 8).try_into().unwrap();
            Ok(self.read(to, to_usize(u64::from_le_bytes(len))))
        }
    }

    fn word(bytes: &[u8], n: usize) -> u64 {
        u64::from_le_bytes(bytes[8 * n..][..8].try_into().unwrap())
    }

    #[test]
    fn a_thread_is_stopped_read_and_let_go() {
        let p = pair();
        assert_eq!(p.waits(OTHER), Err(ECHILD), "not a child");
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 0), 0);
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 0), EPERM, "once");
        assert_eq!(p.waits(OTHER), Ok(None), "it goes on");
        assert!(p.stops().is_none());
        for request in [PTRACE_CONT, PTRACE_DETACH, PTRACE_SETOPTIONS] {
            assert_eq!(p.call(request, OTHER, 0, 0), ESRCH, "it is not stopped");
        }

        // Interrupting twice is once.
        assert_eq!(p.call(PTRACE_INTERRUPT, OTHER, 0, 0), 0);
        assert_eq!(p.call(PTRACE_INTERRUPT, OTHER, 0, 0), 0);
        assert!(lock(&p.other).has_deliverable_signal(), "sleeps end");
        assert!(!lock(&p.other).is_held_by_tracer());
        let first = p.stops().unwrap();
        assert!(lock(&p.other).is_held_by_tracer());
        assert_eq!(p.waits(OTHER), Ok(Some(WaitStatus::Traced(128))));
        assert_eq!(p.waits(OTHER), Ok(None), "told once");
        // Something else wakes it: it stops again, of which nobody is told.
        first.interrupt();
        let second = p.stops().unwrap();
        assert_eq!(p.waits(OTHER), Ok(None));

        let general = p.registers(NT_PRSTATUS, 4096).unwrap();
        assert_eq!(general.len(), 34 * 8);
        let some = [0, 1, 30, 31, 32, 33].map(|n| word(&general, n));
        assert_eq!(some, [10, 0, 30, 31, 32, 33]);
        assert_eq!(p.registers(NT_PRSTATUS, 16).unwrap().len(), 16);
        assert_eq!(p.registers(NT_PRSTATUS, 12), Err(EINVAL));
        let float = p.registers(NT_PRFPREG, 4096).unwrap();
        assert_eq!(float.len(), 528);
        assert_eq!((word(&float, 62), word(&float, 64)), (7, 9 << 32 | 8));
        assert_eq!(word(&p.registers(NT_ARM_TLS, 8).unwrap(), 0), 0x715);
        assert_eq!(p.registers(0x405, 8), Err(EINVAL));

        let text = *b"in there";
        lock(&p.other).mm.write_user(p.there, &text).unwrap();
        assert_eq!(p.call(PTRACE_PEEKDATA, OTHER, p.there, p.at), 0);
        assert_eq!(p.read(p.at, 8), text);
        assert_eq!(p.call(PTRACE_PEEKTEXT, OTHER, 0x10, p.at), EIO);

        assert_eq!(second.ended(), None);
        assert_eq!(p.call(PTRACE_CONT, OTHER, 0, 0), 0);
        assert!(second.ended().is_some());
        assert!(p.stops().is_none());

        // Letting go of a stopped one resumes it too.
        p.call(PTRACE_INTERRUPT, OTHER, 0, 0);
        let last = p.stops().unwrap();
        assert_eq!(p.call(PTRACE_DETACH, OTHER, 0, 0), 0);
        assert!(last.ended().is_some());
        assert_eq!(p.waits(OTHER), Err(ECHILD));
        assert_eq!(p.call(PTRACE_INTERRUPT, OTHER, 0, 0), ESRCH);
    }

    #[test]
    fn only_what_a_process_may_use_is_traced() {
        let p = pair();
        assert_eq!(p.call(PTRACE_SEIZE, IDS.pid, 0, 0), EPERM, "itself");
        assert_eq!(p.call(PTRACE_SEIZE, 9999, 0, 0), ESRCH);
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 1, 0), EIO);
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 1), EIO);
        let theirs = Credentials::new(IDS.uid + 1, IDS.gid);
        lock(&p.other).set_credentials(theirs);
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 0), EPERM);
        lock(&p.own).set_credentials(Credentials::new(0, 0));
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 0), 0, "root may");
        assert_eq!(p.call(PTRACE_PEEKMTETAGS, OTHER, 0, 0), EIO);
        let attach = lock(&p.own).syscall(nr::PTRACE, [16, OTHER.into(), 0, 0, 0, 0]);
        let unsupported = crate::syscall::SyscallError::Unsupported("ptrace request 0x10".into());
        assert_eq!(attach, Err(unsupported));
    }

    #[test]
    fn what_a_traced_thread_makes_is_followed_if_asked() {
        let p = pair();
        let follow = |vfork, signal| lock(&p.other).follow(9000, vfork, signal);
        assert!(follow(false, 0).is_none(), "not traced");
        p.call(PTRACE_SEIZE, OTHER, 0, TRACECLONE);
        assert!(follow(false, 17).is_none(), "a fork, not a clone");
        assert!(follow(true, 0).is_none());
        assert!(!lock(&p.other).stops_for_tracer());

        // A thread made as pthread_create does, which starts by stopping.
        let tid = {
            let mut other = lock(&p.other);
            let flags = 0x10f00;
            let made = other.syscall(nr::CLONE, [flags, 0, 0, 0, 0, 0]);
            let Ok(SyscallResult::Spawn(thread)) = made else {
                panic!("{made:?}");
            };
            thread.tid
        };
        p.stops().unwrap();
        assert_eq!(p.waits(OTHER), Ok(Some(WaitStatus::Traced(3))));
        assert_eq!(p.call(PTRACE_GETEVENTMSG, OTHER, 0, p.at), 0);
        assert_eq!(word(&p.read(p.at, 8), 0), tid.into());
        assert_eq!(p.waits(tid), Ok(None), "not yet");
        lock(&p.other).switch_to(tid);
        p.stops().unwrap();
        assert_eq!(p.waits(tid), Ok(Some(WaitStatus::Traced(128))));

        let all = 0b1110;
        assert_eq!(p.call(PTRACE_SETOPTIONS, tid, 0, 1), EINVAL);
        assert_eq!(p.call(PTRACE_SETOPTIONS, tid, 0, all), 0);
        p.call(PTRACE_CONT, tid, 0, 0);
        for (vfork, signal, event) in [(false, 17, 1), (true, 17, 2), (false, 0, 3)] {
            let made = lock(&p.other).follow(9000, vfork, signal).unwrap();
            assert_eq!((made.options, made.tracer), (all, IDS.pid));
            p.stops().unwrap();
            assert_eq!(p.waits(tid), Ok(Some(WaitStatus::Traced(event))));
            p.call(PTRACE_CONT, tid, 0, 0);
        }

        // Which it is, clone's flags say.
        let vfork_only = 1 << PTRACE_EVENT_VFORK;
        p.call(PTRACE_INTERRUPT, tid, 0, 0);
        p.stops().unwrap();
        assert_eq!(p.call(PTRACE_SETOPTIONS, tid, 0, vfork_only), 0);
        p.call(PTRACE_CONT, tid, 0, 0);
        for (flags, followed) in [(17, false), (0x4100 | 17, true)] {
            let mut other = lock(&p.other);
            let made = other.syscall(nr::CLONE, [flags, 0, 0, 0, 0, 0]);
            assert!(matches!(made, Ok(SyscallResult::Fork(_))), "{made:?}");
            let child = other.take_forked_child().unwrap();
            assert_eq!(child.thread().tracee.is_some(), followed, "{flags:#x}");
        }

        // Nothing is left to wait for once it ends.
        lock(&p.other).remove_current_thread();
        assert_eq!(p.waits(tid), Err(ECHILD));
    }

    #[test]
    fn a_tracer_that_ends_lets_go() {
        let p = pair();
        p.call(PTRACE_SEIZE, OTHER, 0, 0);
        p.call(PTRACE_INTERRUPT, OTHER, 0, 0);
        let stopped = p.stops().unwrap();
        p.kernel.end_tracing(OTHER);
        assert_eq!(stopped.ended(), None, "another's end");
        p.kernel.end_tracing(IDS.pid);
        assert!(stopped.ended().is_some());
        assert!(!lock(&p.other).stops_for_tracer());
        assert_eq!(p.call(PTRACE_SEIZE, OTHER, 0, 0), 0, "and it is free");
    }
}
