//! Runs a loaded program: VM setup, one vCPU and host thread per guest
//! thread, and the exit loop that turns guest exceptions into system calls,
//! page faults and signals.
//!
//! Threads share the process behind one lock (see [`lx::process`]); a call
//! that sleeps is waited out with the lock released. The program ends with
//! the first of `exit_group`, a fatal signal, its last thread's `exit` or a
//! runtime error: that outcome is kept, every vCPU is stopped and every
//! sleeping call interrupted.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::Scope;

use hvf::{MemFlags, Reg, SysReg, Vcpu, VcpuExit, VcpuHandle, Vm};
use lx::arch::{esr, sysreg};
use lx::errno::Errno;
use lx::exception::{self, Trap};
use lx::fs::{IdMap, Root};
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
use lx::loader::LoadError;
use lx::mem::{GuestRam, OutOfMemory};
use lx::mm::{AddressSpace, FaultOutcome, Flush};
use lx::process::{ExecArgs, Identity, Process, Tid};
use lx::signal::Signal;
use lx::syscall::{self, NewThread, SyscallError, SyscallResult};
use lx::wait::WaitEnd;

use crate::shim;

/// How to run the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Guest RAM in bytes.
    pub ram_size: u64,
    /// Print every system call to stderr.
    pub trace: bool,
    /// Return `ENOSYS` for unimplemented system calls instead of stopping.
    pub permissive: bool,
}

/// `AT_HWCAP` bits for FP and Advanced SIMD, which every Apple Silicon CPU
/// has. Finer feature reporting comes later.
const HWCAP_FP_ASIMD: u64 = 0b11;

/// What to run, and where.
#[derive(Debug)]
pub struct Launch<'a> {
    /// The host directory that is the guest's `/`.
    pub root: &'a std::path::Path,
    /// The guest's starting directory.
    pub cwd: &'a [u8],
    /// The program's guest path.
    pub program: &'a [u8],
    /// `argv`, including `argv[0]`.
    pub args: &'a [Vec<u8>],
    /// `envp`.
    pub env: &'a [Vec<u8>],
    /// Process and user IDs.
    pub ids: Identity,
    /// How host file owners appear in the guest.
    pub owners: IdMap,
    /// Read-only files to provide at these guest paths.
    pub provided: Vec<(Vec<u8>, Arc<[u8]>)>,
    /// The bytes `AT_RANDOM` points to.
    pub random: [u8; 16],
}

/// How the program ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// It called `exit` or `exit_group`.
    Exited(u8),
    /// It was killed by a signal.
    Signaled {
        /// The signal.
        signal: Signal,
        /// What caused it, with addresses.
        detail: String,
        /// The message the program recorded before aborting, if any.
        abort_message: Option<String>,
    },
}

impl Outcome {
    /// Killed by `signal`; the abort message is filled in on the way out.
    fn signaled(signal: Signal, detail: String) -> Self {
        Self::Signaled {
            signal,
            detail,
            abort_message: None,
        }
    }
}

/// Why the runtime could not run the program to completion.
#[derive(Debug)]
pub enum RunError {
    /// Setting up guest memory failed.
    Memory(io::Error),
    /// The root or working directory is unusable.
    Root(Errno),
    /// The program could not be loaded.
    Load {
        /// Its guest path.
        program: String,
        /// Why.
        error: LoadError,
    },
    /// Hypervisor.framework refused an operation.
    Hypervisor(hvf::Error),
    /// The program made a system call the runtime cannot perform (strict
    /// mode).
    Syscall {
        /// The call number.
        number: u64,
        /// Its arguments.
        args: [u64; 6],
        /// The program counter after the `svc`.
        pc: u64,
        /// What is missing.
        error: SyscallError,
    },
    /// Guest RAM ran out.
    OutOfMemory,
    /// The vCPU stopped in a way that indicates a runtime bug.
    Internal(String),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Memory(e) => write!(f, "cannot allocate guest memory: {e}"),
            Self::Root(errno) => write!(f, "cannot use the root or working directory: {errno:?}"),
            Self::Load { program, error } => write!(f, "cannot load {program}: {error}"),
            Self::Hypervisor(e) => write!(f, "hypervisor: {e}"),
            Self::Syscall {
                number,
                args,
                pc,
                error,
            } => {
                let name = syscall::name(*number).unwrap_or("unknown");
                write!(
                    f,
                    "system call {name} ({number}) {error}, called at pc {pc:#x} with args {args:#x?}; \
                     rerun with --permissive to return ENOSYS instead"
                )
            }
            Self::OutOfMemory => write!(f, "guest RAM exhausted (raise it with --memory)"),
            Self::Internal(what) => write!(f, "internal error: {what}"),
        }
    }
}

impl std::error::Error for RunError {}

impl From<hvf::Error> for RunError {
    fn from(e: hvf::Error) -> Self {
        Self::Hypervisor(e)
    }
}

impl From<OutOfMemory> for RunError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

/// Loads the program and runs it to completion.
pub fn run(config: &Config, launch: &Launch<'_>) -> Result<Outcome, RunError> {
    // Declaration order is drop order in reverse: the VM is destroyed (each
    // vCPU with its thread, before that) before the memory it maps is
    // released.
    let mut shim_memory = GuestRam::new(KERNEL_BASE, KERNEL_SIZE).map_err(RunError::Memory)?;
    shim_memory.write(KERNEL_BASE, &shim::assemble());

    let ram = GuestRam::new(RAM_IPA_BASE, config.ram_size).map_err(RunError::Memory)?;
    let mut mm = AddressSpace::new(ram)?;
    let shim_code_len = HOST_PAGE_SIZE;
    mm.map_reserved(KERNEL_BASE, shim_code_len, KERNEL_SIZE - shim_code_len)
        .map_err(|e| RunError::Internal(format!("cannot map the shim: {e:?}")))?;
    let root = Root::new(launch.root).with_ids(launch.owners);
    let mut process = Process::new(mm, launch.ids, root, launch.cwd).map_err(RunError::Root)?;
    for (path, contents) in &launch.provided {
        process.provide_file(path, Arc::clone(contents));
    }
    let exec = ExecArgs {
        args: launch.args,
        env: launch.env,
        hwcap: HWCAP_FP_ASIMD,
        random: launch.random,
    };
    let loaded = process
        .execve(launch.program, &exec)
        .map_err(|error| RunError::Load {
            program: String::from_utf8_lossy(launch.program).into_owned(),
            error,
        })?;
    // No vCPU has run, so nothing can hold a stale translation.
    if let Some(flush) = process.mm.take_flush_request() {
        process.mm.finish_flush(flush);
    }
    let main_tid = process.ids().pid;
    let process = Mutex::new(process);

    let vm = Vm::new()?;
    map_guest_memory(&vm, lock(&process).mm.ram(), &shim_memory)?;
    let ipa_bits = Vm::default_ipa_bits()?;
    let shared = Shared {
        config,
        vm: &vm,
        process: &process,
        tcr: sysreg::tcr_el1(sysreg::ips_for_ipa_bits(ipa_bits).ok_or_else(|| {
            RunError::Internal(format!("unexpected IPA size of {ipa_bits} bits"))
        })?),
        vcpus: Mutex::new(HashMap::new()),
        stopping: AtomicBool::new(false),
        outcome: Mutex::new(None),
        warned: Mutex::new(HashSet::new()),
    };
    let start = Start::Main {
        entry: loaded.entry,
        stack_pointer: loaded.stack_pointer,
    };
    // The program's main thread runs on this thread; `clone` adds others.
    std::thread::scope(|scope| run_thread(&shared, scope, main_tid, &start));

    let outcome = shared
        .outcome
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    let mut outcome = outcome.unwrap_or_else(|| {
        Err(RunError::Internal(
            "every thread stopped without an outcome".into(),
        ))
    })?;
    if let Outcome::Signaled { abort_message, .. } = &mut outcome {
        *abort_message = lock(&process).abort_message();
    }
    Ok(outcome)
}

fn map_guest_memory(vm: &Vm, ram: &GuestRam, shim: &GuestRam) -> Result<(), RunError> {
    let size =
        |region: &GuestRam| usize::try_from(region.len()).expect("mapped regions fit in usize");
    let rwx = MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC;
    // SAFETY: `run` declares both regions before the VM, so they outlive it,
    // and `GuestRam` regions are 16 KiB aligned.
    unsafe { vm.map(ram.host_base(), ram.ipa_base(), size(ram), rwx) }?;
    // SAFETY: as above.
    unsafe { vm.map(shim.host_base(), shim.ipa_base(), size(shim), rwx) }?;
    Ok(())
}

/// Locks a mutex, even one a panicking thread held: the runtime then stops,
/// and it only reads what it needs to report.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What every thread of the running program shares.
struct Shared<'a> {
    config: &'a Config,
    vm: &'a Vm,
    process: &'a Mutex<Process>,
    /// `TCR_EL1`, the same for every vCPU.
    tcr: u64,
    /// The vCPU of each live thread, for stopping them all.
    vcpus: Mutex<HashMap<Tid, VcpuHandle>>,
    /// Set once the program has ended; threads stop at their next exit.
    stopping: AtomicBool,
    /// How the program ended: the first outcome wins.
    outcome: Mutex<Option<Result<Outcome, RunError>>>,
    /// System calls already warned about in permissive mode.
    warned: Mutex<HashSet<u64>>,
}

impl Shared<'_> {
    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// Ends the program with `result`, unless it has already ended: stops
    /// every vCPU and interrupts every sleeping call. Must not be called
    /// with the process locked.
    fn finish(&self, result: Result<Outcome, RunError>) {
        {
            let mut outcome = lock(&self.outcome);
            if outcome.is_some() {
                return;
            }
            *outcome = Some(result);
        }
        // Threads check the flag after registering a vCPU or a sleep, so
        // each either sees it or is reached below.
        self.stopping.store(true, Ordering::SeqCst);
        lock(self.process).interrupt_all();
        let vcpus = lock(&self.vcpus);
        let handles: Vec<VcpuHandle> = vcpus.values().copied().collect();
        // Holding the lock keeps every vCPU alive until it is told to exit.
        if let Err(error) = self.vm.exit_vcpus(&handles) {
            // Best effort: the outcome is already decided.
            let _ = writeln!(
                io::stderr(),
                "budwood: cannot stop the other threads: {error}"
            );
        }
    }
}

/// The registers a new thread copies from the thread that created it.
#[derive(Debug, Clone)]
struct Registers {
    x: [u64; 31],
    v: [u128; hvf::SIMD_FP_REGS as usize],
    fpcr: u64,
    fpsr: u64,
    sp_el0: u64,
    elr_el1: u64,
    spsr_el1: u64,
    tpidr_el0: u64,
}

impl Registers {
    fn read(vcpu: &Vcpu<'_>) -> Result<Self, hvf::Error> {
        let mut x = [0; 31];
        for (n, value) in (0u8..).zip(x.iter_mut()) {
            *value = vcpu.reg(Reg::x(n))?;
        }
        let mut v = [0; hvf::SIMD_FP_REGS as usize];
        for (n, value) in (0u8..).zip(v.iter_mut()) {
            *value = vcpu.simd_fp_reg(n)?;
        }
        Ok(Self {
            x,
            v,
            fpcr: vcpu.reg(Reg::FPCR)?,
            fpsr: vcpu.reg(Reg::FPSR)?,
            sp_el0: vcpu.sys_reg(SysReg::SP_EL0)?,
            elr_el1: vcpu.sys_reg(SysReg::ELR_EL1)?,
            spsr_el1: vcpu.sys_reg(SysReg::SPSR_EL1)?,
            tpidr_el0: vcpu.sys_reg(SysReg::TPIDR_EL0)?,
        })
    }
}

/// How a thread starts.
#[derive(Debug)]
enum Start {
    /// At the program's entry point, with every register zero.
    Main { entry: u64, stack_pointer: u64 },
    /// As a copy of its creator just after the `clone` call, which returns
    /// 0 to it.
    Clone {
        registers: Box<Registers>,
        thread: NewThread,
    },
}

fn configure_vcpu(
    vcpu: &mut Vcpu<'_>,
    shared: &Shared<'_>,
    ttbr: u64,
    start: &Start,
) -> Result<(), RunError> {
    let common = [
        (SysReg::VBAR_EL1, KERNEL_BASE + shim::VECTORS_OFFSET),
        (SysReg::MAIR_EL1, sysreg::MAIR_EL1),
        (SysReg::TCR_EL1, shared.tcr),
        (SysReg::TTBR0_EL1, ttbr),
        (SysReg::TTBR1_EL1, 0),
        (SysReg::CPACR_EL1, sysreg::CPACR_EL1_FP_ENABLED),
        (SysReg::CNTKCTL_EL1, sysreg::CNTKCTL_EL1_EL0_COUNTERS),
        (SysReg::SCTLR_EL1, sysreg::sctlr_el1(false)),
        (SysReg::SP_EL1, KERNEL_BASE + KERNEL_SIZE),
    ];
    for (reg, value) in common {
        vcpu.set_sys_reg(reg, value)?;
    }
    match start {
        Start::Main {
            entry,
            stack_pointer,
        } => {
            vcpu.set_sys_reg(SysReg::ELR_EL1, *entry)?;
            vcpu.set_sys_reg(SysReg::SPSR_EL1, sysreg::SPSR_EL0T)?;
            vcpu.set_sys_reg(SysReg::SP_EL0, *stack_pointer)?;
            vcpu.set_sys_reg(SysReg::TPIDR_EL0, 0)?;
            for n in 1..=30 {
                vcpu.set_reg(Reg::x(n), 0)?;
            }
        }
        Start::Clone { registers, thread } => {
            vcpu.set_sys_reg(SysReg::ELR_EL1, registers.elr_el1)?;
            vcpu.set_sys_reg(SysReg::SPSR_EL1, registers.spsr_el1)?;
            let sp = thread.stack.unwrap_or(registers.sp_el0);
            vcpu.set_sys_reg(SysReg::SP_EL0, sp)?;
            let tls = thread.tls.unwrap_or(registers.tpidr_el0);
            vcpu.set_sys_reg(SysReg::TPIDR_EL0, tls)?;
            for (n, &value) in (0u8..).zip(&registers.x).skip(1) {
                vcpu.set_reg(Reg::x(n), value)?;
            }
            for (n, &value) in (0u8..).zip(&registers.v) {
                vcpu.set_simd_fp_reg(n, value)?;
            }
            vcpu.set_reg(Reg::FPCR, registers.fpcr)?;
            vcpu.set_reg(Reg::FPSR, registers.fpsr)?;
        }
    }
    // The boot code installs SCTLR_EL1 from x0, then zeroes x0: the
    // program's first register, and a new thread's `clone` result.
    vcpu.set_reg(Reg::x(0), sysreg::sctlr_el1(true))?;
    vcpu.set_reg(Reg::PC, KERNEL_BASE + shim::BOOT_OFFSET)?;
    vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
    Ok(())
}

/// Ends the program if a runtime thread panics, so that the others stop
/// instead of running on without it.
struct PanicGuard<'a>(&'a Shared<'a>);

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0
                .finish(Err(RunError::Internal("a runtime thread panicked".into())));
        }
    }
}

/// Runs guest thread `tid` on a new vCPU on the calling host thread until it
/// exits or the program ends.
fn run_thread<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    tid: Tid,
    start: &Start,
) {
    let _guard = PanicGuard(shared);
    let result = drive_thread(shared, scope, tid, start);
    match result {
        Ok(Some(outcome)) => shared.finish(Ok(outcome)),
        Ok(None) => {}
        Err(error) => shared.finish(Err(error)),
    }
}

fn drive_thread<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    tid: Tid,
    start: &Start,
) -> Result<Option<Outcome>, RunError> {
    let mut vcpu = Vcpu::new(shared.vm)?;
    let ttbr = lock(shared.process).mm.translation_table_base();
    configure_vcpu(&mut vcpu, shared, ttbr, start)?;
    lock(&shared.vcpus).insert(tid, vcpu.handle());
    let result = ExitLoop {
        shared,
        scope,
        tid,
        vcpu: &mut vcpu,
        flush: None,
    }
    .run();
    // Unregistered before it is destroyed, so `finish` never stops a
    // vCPU that no longer exists.
    lock(&shared.vcpus).remove(&tid);
    result
}

struct ExitLoop<'a, 'scope, 'env, 'vm> {
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    tid: Tid,
    vcpu: &'a mut Vcpu<'vm>,
    /// A flush this vCPU was sent to perform; its frames are freed once the
    /// vCPU exits again, which proves the flush ran.
    flush: Option<Flush>,
}

/// What to do after handling an exit.
enum Next {
    /// Run the guest thread again.
    Resume,
    /// The guest thread exited, or the program is ending without it.
    Leave,
    /// The program ended.
    Stop(Outcome),
}

impl<'env> ExitLoop<'_, '_, 'env, '_> {
    fn run(mut self) -> Result<Option<Outcome>, RunError> {
        loop {
            if self.shared.stopping() {
                return Ok(None);
            }
            match self.handle_exit()? {
                Next::Resume => {}
                Next::Leave => return Ok(None),
                Next::Stop(outcome) => return Ok(Some(outcome)),
            }
        }
    }

    fn handle_exit(&mut self) -> Result<Next, RunError> {
        let exit = self.vcpu.run()?;
        let syndrome = match exit {
            // `finish` stopped it; the loop sees why.
            VcpuExit::Canceled => return Ok(Next::Resume),
            VcpuExit::Exception {
                syndrome,
                virtual_address,
                physical_address,
            } if esr::ec(syndrome) != esr::EC_HVC64 => {
                // Only the shim's HVCs should reach the host; anything else
                // (a stage-2 fault, say) is a runtime bug.
                return Err(RunError::Internal(format!(
                    "vCPU exception to EL2: ESR {syndrome:#x}, address {virtual_address:#x} \
                     (IPA {physical_address:#x}), pc {:#x}",
                    self.vcpu.reg(Reg::PC)?
                )));
            }
            VcpuExit::Exception { syndrome, .. } => syndrome,
            other => {
                return Err(RunError::Internal(format!(
                    "unexpected vCPU exit {other:?}"
                )));
            }
        };
        let vector = esr::hvc_immediate(syndrome);
        let esr_el1 = self.vcpu.sys_reg(SysReg::ESR_EL1)?;
        if vector != shim::VECTOR_LOWER_EL_SYNC {
            return Err(RunError::Internal(format!(
                "unexpected exception vector {vector}: ESR_EL1 {esr_el1:#x}, ELR_EL1 {:#x}, FAR_EL1 {:#x}",
                self.vcpu.sys_reg(SysReg::ELR_EL1)?,
                self.vcpu.sys_reg(SysReg::FAR_EL1)?
            )));
        }
        let is_abort = matches!(esr::ec(esr_el1), esr::EC_DABT_LOWER | esr::EC_IABT_LOWER);
        let far = if is_abort {
            self.vcpu.sys_reg(SysReg::FAR_EL1)?
        } else {
            0
        };

        let mut process = lock(self.shared.process);
        process.switch_to(self.tid);
        // The guest ran since the last flush request, so it performed it.
        if let Some(flush) = self.flush.take() {
            process.mm.finish_flush(flush);
        }
        match exception::classify(esr_el1, far) {
            Trap::Syscall => self.syscall(process),
            Trap::PageFault { addr, access } => match process.mm.handle_fault(addr, access)? {
                FaultOutcome::Resolved => self.resume(&mut process),
                FaultOutcome::Segv(code) => {
                    let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                    Ok(Next::Stop(Outcome::signaled(
                        Signal::SIGSEGV,
                        format!("{access:?} access to {addr:#x} at pc {pc:#x} ({code:?})"),
                    )))
                }
                FaultOutcome::Bus => {
                    let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                    Ok(Next::Stop(Outcome::signaled(
                        Signal::SIGBUS,
                        format!(
                            "{access:?} access to {addr:#x} at pc {pc:#x}, past the end of the mapped file"
                        ),
                    )))
                }
            },
            Trap::Signal { signal, cause } => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                Ok(Next::Stop(Outcome::signaled(
                    signal,
                    format!("{cause} at pc {pc:#x}"),
                )))
            }
        }
    }

    /// Resumes the guest thread, first having it invalidate stale
    /// translations if the call or fault asked for that.
    fn resume(&mut self, process: &mut Process) -> Result<Next, RunError> {
        if let Some(flush) = process.mm.take_flush_request() {
            self.vcpu
                .set_reg(Reg::PC, KERNEL_BASE + shim::FLUSH_OFFSET)?;
            self.flush = Some(flush);
        }
        Ok(Next::Resume)
    }

    fn syscall(&mut self, mut process: MutexGuard<'env, Process>) -> Result<Next, RunError> {
        let number = self.vcpu.reg(Reg::x(8))?;
        let mut args = [0u64; 6];
        for (n, arg) in (0u8..).zip(args.iter_mut()) {
            *arg = self.vcpu.reg(Reg::x(n))?;
        }
        let call = self
            .shared
            .config
            .trace
            .then(|| process.describe_call(number, &args));
        let mut result = process.syscall(number, args);
        if let Ok(SyscallResult::Block(block)) = &result {
            // Sleep with the process unlocked. The call registered the
            // sleep while locked, before `finish` could interrupt it, or
            // after `finish` set the flag checked here.
            let block = block.clone();
            drop(process);
            let end = if self.shared.stopping() {
                WaitEnd::Interrupted
            } else {
                block.waiter().wait(block.deadline())
            };
            process = lock(self.shared.process);
            process.switch_to(self.tid);
            result = Ok(process.finish_block(&block, end));
            if self.shared.stopping() {
                return Ok(Next::Leave);
            }
        }
        if let Some(call) = call {
            let thread = (self.tid != process.ids().pid).then_some(self.tid);
            trace(thread, &call, &result);
        }
        let value = match result {
            Ok(SyscallResult::Return(value)) => value,
            Ok(SyscallResult::Exit(status)) => return Ok(Next::Stop(Outcome::Exited(status))),
            // Any flush the thread's last calls requested is left for the
            // next thread that resumes: the invalidation is broadcast.
            Ok(SyscallResult::ThreadExit) => return Ok(Next::Leave),
            Ok(SyscallResult::Killed(signal)) => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                return Ok(Next::Stop(Outcome::signaled(
                    signal,
                    format!("sent by the program itself at pc {pc:#x}"),
                )));
            }
            Ok(SyscallResult::Spawn(thread)) => self.spawn(&mut process, thread)?,
            Ok(SyscallResult::Block(_)) => unreachable!("blocks are finished above"),
            Err(error) if self.shared.config.permissive => {
                if lock(&self.shared.warned).insert(number) {
                    let name = syscall::name(number).unwrap_or("unknown");
                    // Best effort, like tracing.
                    let _ = writeln!(
                        io::stderr(),
                        "budwood: warning: system call {name} ({number}) {error}; returning ENOSYS"
                    );
                }
                Errno::ENOSYS.as_syscall_return()
            }
            Err(error) => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                return Err(RunError::Syscall {
                    number,
                    args,
                    pc,
                    error,
                });
            }
        };
        self.vcpu.set_reg(Reg::x(0), value)?;
        self.resume(&mut process)
    }

    /// Starts a thread `clone` created on a new host thread, as a copy of
    /// this one. Returns the creator's `clone` result.
    fn spawn(&mut self, process: &mut Process, thread: NewThread) -> Result<u64, RunError> {
        let start = Start::Clone {
            registers: Box::new(Registers::read(self.vcpu)?),
            thread,
        };
        let (shared, scope, tid) = (self.shared, self.scope, thread.tid);
        let spawned = std::thread::Builder::new()
            .name(format!("budwood-{tid}"))
            .spawn_scoped(scope, move || run_thread(shared, scope, tid, &start));
        Ok(match spawned {
            Ok(_) => tid.into(),
            Err(_) => {
                process.abandon_thread(tid);
                Errno::EAGAIN.as_syscall_return()
            }
        })
    }
}

/// Formats a call for `--trace`, as [`Process::describe_call`] described
/// it, and its result, strace style. Calls from threads other than the main
/// one name the thread.
fn format_trace(
    thread: Option<Tid>,
    call: &str,
    result: &Result<SyscallResult, SyscallError>,
) -> String {
    let outcome = match result {
        Ok(SyscallResult::Return(value)) => match Errno::from_syscall_return(*value) {
            Some(errno) => format!("-{} {errno:?}", -value.cast_signed()),
            None => format!("{value:#x}"),
        },
        Ok(SyscallResult::Exit(status)) => format!("exit {status}"),
        Ok(SyscallResult::ThreadExit) => "thread exit".into(),
        Ok(SyscallResult::Killed(signal)) => format!("killed by {signal}"),
        Ok(SyscallResult::Spawn(thread)) => format!("{:#x} (new thread)", thread.tid),
        Ok(SyscallResult::Block(_)) => "blocked".into(),
        Err(error) => error.to_string(),
    };
    match thread {
        Some(tid) => format!("[tid {tid}] {call} = {outcome}"),
        None => format!("{call} = {outcome}"),
    }
}

fn trace(thread: Option<Tid>, call: &str, result: &Result<SyscallResult, SyscallError>) {
    // Tracing is best effort: a closed stderr must not stop the guest.
    let _ = writeln!(
        io::stderr(),
        "[budwood] {}",
        format_trace(thread, call, result)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use lx::syscall::table::nr;

    #[test]
    fn trace_formats_results() {
        let call = "write(0x1, 0x1000, 0x5, 0x0, 0x0, 0x0)";
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Return(5))),
            format!("{call} = 0x5")
        );
        assert_eq!(
            format_trace(
                None,
                call,
                &Ok(SyscallResult::Return(Errno::EFAULT.as_syscall_return()))
            ),
            format!("{call} = -14 EFAULT")
        );
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Killed(Signal::SIGABRT))),
            format!("{call} = killed by SIGABRT (6)")
        );
        assert_eq!(
            format_trace(None, call, &Err(SyscallError::Unimplemented)),
            format!("{call} = not implemented")
        );
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Exit(3))),
            format!("{call} = exit 3")
        );
        assert_eq!(
            format_trace(Some(77), call, &Ok(SyscallResult::ThreadExit)),
            format!("[tid 77] {call} = thread exit")
        );
        let thread = NewThread {
            tid: 0x50,
            stack: None,
            tls: None,
        };
        assert_eq!(
            format_trace(None, call, &Ok(SyscallResult::Spawn(thread))),
            format!("{call} = 0x50 (new thread)")
        );
    }

    #[test]
    fn strict_mode_error_explains_the_way_out() {
        let error = RunError::Syscall {
            number: nr::CLONE3,
            args: [0; 6],
            pc: 0x40_1000,
            error: SyscallError::Unimplemented,
        };
        let message = error.to_string();
        assert!(
            message.contains("clone3 (435) not implemented"),
            "{message}"
        );
        assert!(message.contains("--permissive"), "{message}");
    }
}
