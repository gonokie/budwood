//! Runs a loaded program: VM setup, one vCPU and host thread per guest
//! thread, and the exit loop that turns guest exceptions into system calls,
//! page faults and signals.
//!
//! Threads share the process behind one lock (see [`lx::process`]); a call
//! that sleeps is waited out with the lock released. Before a thread
//! returns to the program it acts on its signals, which may enter a
//! handler; a thread sent a signal while it runs is stopped with
//! `hv_vcpus_exit` so that it does. The program ends with
//! the first of `exit_group`, a fatal signal, its last thread's `exit` or a
//! runtime error: that outcome is kept, every vCPU is stopped and every
//! sleeping call interrupted.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write as _};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::Scope;

use hvf::{MemFlags, Reg, Stage2, SysReg, Vcpu, VcpuExit, VcpuHandle, Vm};
use lx::arch::{esr, sysreg};
use lx::errno::Errno;
use lx::exception::{self, SignalAddress, Trap};
use lx::fs::{DatagramService, IdMap, Root};
use lx::kernel::{Kernel, PidInUse};
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
use lx::loader::LoadError;
use lx::mem::{GuestRam, OutOfMemory};
use lx::mm::{AddressSpace, FaultOutcome, Flush, SegvCode};
use lx::process::{ExecArgs, Identity, Process, Tid};
use lx::shared::{IpaMapper, WindowSpace};
use lx::sigframe::UserRegs;
use lx::signal::Signal;
use lx::syscall::{self, Delivery, Fault, NewThread, SyscallError, SyscallResult};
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
    /// Services taking the datagrams sent to these socket paths.
    pub services: Vec<(Vec<u8>, Arc<dyn DatagramService>)>,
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
    let shim_memory = GuestRam::new(KERNEL_BASE, KERNEL_SIZE).map_err(RunError::Memory)?;
    shim_memory.write(KERNEL_BASE, &shim::assemble());

    let ram = GuestRam::new(RAM_IPA_BASE, config.ram_size).map_err(RunError::Memory)?;
    let mut mm = AddressSpace::new(Arc::new(ram))?;
    // Tag the process with a non-zero 16-bit ASID so `TLBI ASIDE1IS` scopes
    // invalidations to this address space (ASID 0 is left unassigned).
    mm.set_asid(1);
    let shim_code_len = HOST_PAGE_SIZE;
    mm.map_reserved(KERNEL_BASE, shim_code_len, KERNEL_SIZE - shim_code_len)
        .map_err(|e| RunError::Internal(format!("cannot map the shim: {e:?}")))?;
    let kernel = Kernel::new();
    for (path, contents) in &launch.provided {
        kernel.provide_file(path, Arc::clone(contents));
    }
    for (path, service) in &launch.services {
        kernel.serve_datagrams(path, Arc::clone(service));
    }
    let root = Root::new(launch.root).with_ids(launch.owners);
    let mut process =
        Process::new(&kernel, mm, launch.ids, root, launch.cwd).map_err(RunError::Root)?;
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
    let process = kernel
        .add(process)
        .map_err(|PidInUse(pid)| RunError::Internal(format!("process {pid} already exists")))?;

    let vm = Vm::new()?;
    map_guest_memory(&vm, lock(&process).mm.ram(), &shim_memory)?;
    lock(&process)
        .mm
        .set_window_space(WindowSpace::new(Box::new(Windows(vm.stage2()))));
    // Declared after the VM, so dropped before it.
    let _windows = CloseWindows(&process);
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

/// Puts windows on shared files into the VM.
#[derive(Debug)]
struct Windows(Stage2);

impl IpaMapper for Windows {
    unsafe fn map(
        &self,
        host: NonNull<u8>,
        ipa: u64,
        len: u64,
        writable: bool,
    ) -> Result<(), Errno> {
        let mut flags = MemFlags::READ | MemFlags::EXEC;
        if writable {
            flags = flags | MemFlags::WRITE;
        }
        let len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
        // SAFETY: the caller keeps the host memory mapped until `unmap`.
        unsafe { self.0.map(host, ipa, len, flags) }.map_err(|_| Errno::ENOMEM)
    }

    fn unmap(&self, ipa: u64, len: u64) {
        let len = usize::try_from(len).expect("it was mapped");
        let unmapped = self.0.unmap(ipa, len);
        debug_assert!(unmapped.is_ok(), "{unmapped:?}");
    }
}

/// Takes the windows out of the VM when dropped, while the VM still exists:
/// the stage-2 handle must not outlive it.
struct CloseWindows<'a>(&'a Mutex<Process>);

impl Drop for CloseWindows<'_> {
    fn drop(&mut self) {
        lock(self.0).mm.close_windows();
    }
}

/// Locks a mutex, even one a panicking thread held: the runtime then stops,
/// and it only reads what it needs to report.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// `si_code` values for memory faults (`include/uapi/asm-generic/siginfo.h`).
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRERR: i32 = 2;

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

/// Reads a thread's user registers, which the vCPU holds in `ELR_EL1`
/// (pc), `SPSR_EL1` (pstate) and `SP_EL0` while the shim runs.
fn read_user_regs(vcpu: &Vcpu<'_>) -> Result<UserRegs, hvf::Error> {
    let mut regs = UserRegs::default();
    for (n, value) in (0u8..).zip(regs.x.iter_mut()) {
        *value = vcpu.reg(Reg::x(n))?;
    }
    for (n, value) in (0u8..).zip(regs.v.iter_mut()) {
        *value = vcpu.simd_fp_reg(n)?;
    }
    regs.fpcr = vcpu.reg(Reg::FPCR)?;
    regs.fpsr = vcpu.reg(Reg::FPSR)?;
    regs.sp = vcpu.sys_reg(SysReg::SP_EL0)?;
    regs.pc = vcpu.sys_reg(SysReg::ELR_EL1)?;
    regs.pstate = vcpu.sys_reg(SysReg::SPSR_EL1)?;
    Ok(regs)
}

/// Writes back what [`read_user_regs`] read.
fn write_user_regs(vcpu: &mut Vcpu<'_>, regs: &UserRegs) -> Result<(), hvf::Error> {
    for (n, &value) in (0u8..).zip(&regs.x) {
        vcpu.set_reg(Reg::x(n), value)?;
    }
    for (n, &value) in (0u8..).zip(&regs.v) {
        vcpu.set_simd_fp_reg(n, value)?;
    }
    vcpu.set_reg(Reg::FPCR, regs.fpcr)?;
    vcpu.set_reg(Reg::FPSR, regs.fpsr)?;
    vcpu.set_sys_reg(SysReg::SP_EL0, regs.sp)?;
    vcpu.set_sys_reg(SysReg::ELR_EL1, regs.pc)?;
    vcpu.set_sys_reg(SysReg::SPSR_EL1, regs.pstate)?;
    Ok(())
}

/// How a thread starts.
#[derive(Debug)]
enum Start {
    /// At the program's entry point, with every register zero.
    Main { entry: u64, stack_pointer: u64 },
    /// As a copy of its creator just after the `clone` call, which returns
    /// 0 to it.
    Clone {
        registers: Box<UserRegs>,
        tpidr_el0: u64,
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
        Start::Clone {
            registers,
            tpidr_el0,
            thread,
        } => {
            write_user_regs(vcpu, registers)?;
            if let Some(stack) = thread.stack {
                vcpu.set_sys_reg(SysReg::SP_EL0, stack)?;
            }
            vcpu.set_sys_reg(SysReg::TPIDR_EL0, thread.tls.unwrap_or(*tpidr_el0))?;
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

/// Runs `shim::BOOT` so the MMU is enabled and `x0` is zeroed before the vCPU
/// is registered for cross-thread kicks.
fn boot_vcpu(vcpu: &mut Vcpu<'_>) -> Result<(), RunError> {
    match vcpu.run()? {
        VcpuExit::Exception { syndrome, .. }
            if esr::ec(syndrome) == esr::EC_HVC64
                && esr::hvc_immediate(syndrome) == shim::VECTOR_BOOT_DONE =>
        {
            Ok(())
        }
        other => Err(RunError::Internal(format!(
            "unexpected exit during vCPU boot: {other:?}"
        ))),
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
    boot_vcpu(&mut vcpu)?;
    lock(&shared.vcpus).insert(tid, vcpu.handle());
    let mut exit_loop = ExitLoop {
        shared,
        scope,
        tid,
        vcpu: &mut vcpu,
        flush: None,
    };
    let result = exit_loop.run();
    if let Some(flush) = exit_loop.flush.take() {
        lock(shared.process).mm.return_flush(flush);
    }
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
    fn run(&mut self) -> Result<Option<Outcome>, RunError> {
        if !self.shared.stopping() {
            // Deliver any signal that arrived before this vCPU registered.
            let mut process = lock(self.shared.process);
            process.switch_to(self.tid);
            if let Some(outcome) = self.deliver_signals(&mut process, None)? {
                return Ok(Some(outcome));
            }
            self.resume(&mut process)?;
        }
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
            // `finish` stopped it, and the loop sees that, or another
            // thread sent it a signal.
            VcpuExit::Canceled => return self.kicked(),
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
                    let fault = Fault {
                        signal: Signal::SIGSEGV,
                        code: match code {
                            SegvCode::MapErr => SEGV_MAPERR,
                            SegvCode::AccErr => SEGV_ACCERR,
                        },
                        addr,
                    };
                    self.fault(&mut process, fault, |pc| {
                        format!("{access:?} access to {addr:#x} at pc {pc:#x} ({code:?})")
                    })
                }
                FaultOutcome::Bus => {
                    let fault = Fault {
                        signal: Signal::SIGBUS,
                        code: BUS_ADRERR,
                        addr,
                    };
                    self.fault(&mut process, fault, |pc| {
                        format!(
                            "{access:?} access to {addr:#x} at pc {pc:#x}, a page past the end \
                             of its file or left to a userfaultfd"
                        )
                    })
                }
                FaultOutcome::Userfault(uffd) => {
                    let waiter = process.wait_for_page(&uffd, addr, access);
                    // Closing the context while this thread sleeps frees
                    // it, which wakes the thread.
                    drop(uffd);
                    if let Some(waiter) = waiter {
                        drop(process);
                        if !self.shared.stopping() {
                            waiter.wait(None);
                        }
                        process = lock(self.shared.process);
                        process.switch_to(self.tid);
                        process.end_page_wait();
                        if self.shared.stopping() {
                            return Ok(Next::Leave);
                        }
                    }
                    // The access runs again, after any signal's handler.
                    let regs = read_user_regs(self.vcpu)?;
                    self.return_to_program(process, Delivery::Nothing, &regs, None)
                }
            },
            Trap::Signal {
                signal,
                code,
                addr,
                cause,
            } => {
                let addr = match addr {
                    SignalAddress::Fault(addr) => addr,
                    SignalAddress::Pc => self.vcpu.sys_reg(SysReg::ELR_EL1)?,
                    SignalAddress::Sp => self.vcpu.sys_reg(SysReg::SP_EL0)?,
                };
                let fault = Fault { signal, code, addr };
                self.fault(&mut process, fault, |pc| format!("{cause} at pc {pc:#x}"))
            }
        }
    }

    /// Delivers a fault: its handler runs, or the process ends with
    /// `detail`, given the faulting pc.
    fn fault(
        &mut self,
        process: &mut Process,
        fault: Fault,
        detail: impl FnOnce(u64) -> String,
    ) -> Result<Next, RunError> {
        let mut regs = read_user_regs(self.vcpu)?;
        let pc = regs.pc;
        match process.deliver_fault(&mut regs, fault) {
            Delivery::Killed(signal) => Ok(Next::Stop(Outcome::signaled(signal, detail(pc)))),
            delivery => match self.enter(delivery, &regs)? {
                Some(outcome) => Ok(Next::Stop(outcome)),
                None => self.resume(process),
            },
        }
    }

    /// Carries out a delivery whose registers are `regs`: writes them back
    /// for a handler, or says how the process ended.
    fn enter(&mut self, delivery: Delivery, regs: &UserRegs) -> Result<Option<Outcome>, RunError> {
        Ok(match delivery {
            Delivery::Nothing => None,
            Delivery::Handler | Delivery::Restart => {
                write_user_regs(self.vcpu, regs)?;
                None
            }
            Delivery::Killed(signal) => Some(Outcome::signaled(
                signal,
                format!("sent by the program itself, pending at pc {:#x}", regs.pc),
            )),
            Delivery::BadStack(signal) => Some(Outcome::signaled(
                Signal::SIGSEGV,
                format!(
                    "no room for a {} handler's frame below sp {:#x}",
                    signal.name(),
                    regs.sp
                ),
            )),
        })
    }

    /// Acts on the current thread's signals before it returns to the
    /// program, from a system call whose first argument was `syscall`, if
    /// it is: one a signal cut short runs again or fails with `EINTR`.
    fn deliver_signals(
        &mut self,
        process: &mut Process,
        syscall: Option<u64>,
    ) -> Result<Option<Outcome>, RunError> {
        let restarting = syscall.is_some()
            && Errno::from_syscall_return(self.vcpu.reg(Reg::x(0))?).is_some_and(Errno::is_restart);
        if !restarting && !process.has_deliverable_signal() {
            return Ok(None);
        }
        let mut regs = read_user_regs(self.vcpu)?;
        let delivery = process.deliver_signal(&mut regs, syscall);
        self.enter(delivery, &regs)
    }

    /// Handles a `Canceled` exit: unless the program is ending, another
    /// thread sent this one a signal.
    fn kicked(&mut self) -> Result<Next, RunError> {
        if self.shared.stopping() {
            return Ok(Next::Resume);
        }
        let mut process = lock(self.shared.process);
        process.switch_to(self.tid);
        if !process.has_deliverable_signal() {
            return Ok(Next::Resume);
        }
        self.enter_shim()?;
        // Any flush stays with `self.flush` or the address space: this exit
        // proves nothing about it.
        match self.deliver_signals(&mut process, None)? {
            Some(outcome) => Ok(Next::Stop(outcome)),
            None => self.resume(&mut process),
        }
    }

    /// Makes the vCPU hold the program's registers the way an exception
    /// leaves them, if it was stopped in the program rather than in the
    /// shim: pc and pstate go to `ELR_EL1` and `SPSR_EL1`, and it resumes
    /// at an `eret`. If it was stopped inside a flush routine while guest
    /// `x0` was parked in `TPIDR_EL1`, restores `x0` and rewinds `PC` to
    /// the start of the flush routine so signal delivery sees the real `x0`.
    fn enter_shim(&mut self) -> Result<(), RunError> {
        let cpsr = self.vcpu.reg(Reg::CPSR)?;
        let pc = self.vcpu.reg(Reg::PC)?;
        if cpsr & sysreg::PSTATE_MODE == sysreg::SPSR_EL0T {
            self.vcpu.set_sys_reg(SysReg::ELR_EL1, pc)?;
            self.vcpu.set_sys_reg(SysReg::SPSR_EL1, cpsr)?;
            self.vcpu
                .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
            self.vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
        } else if let Some(offset) = pc.checked_sub(KERNEL_BASE)
            && let Some(restart) = shim::flush_scratch_start(offset)
        {
            let saved_x0 = self.vcpu.sys_reg(SysReg::TPIDR_EL1)?;
            self.vcpu.set_reg(Reg::x(0), saved_x0)?;
            self.vcpu.set_reg(Reg::PC, KERNEL_BASE + restart)?;
        }
        Ok(())
    }

    /// Stops the vCPUs of threads that were sent a signal while running.
    fn kick(&self, threads: &[Tid]) -> Result<(), RunError> {
        if threads.is_empty() {
            return Ok(());
        }
        let vcpus = lock(&self.shared.vcpus);
        // A thread that has exited since has nothing to act on.
        let handles: Vec<VcpuHandle> = threads
            .iter()
            .filter_map(|t| vcpus.get(t))
            .copied()
            .collect();
        // Holding the lock keeps each vCPU alive until it is told to exit.
        self.shared.vm.exit_vcpus(&handles)?;
        Ok(())
    }

    /// Resumes the guest thread, first having it invalidate stale
    /// translations (and the I-cache when new code became executable) if the
    /// call or fault asked for that.
    fn resume(&mut self, process: &mut Process) -> Result<Next, RunError> {
        if let Some(flush) = process.mm.take_flush_request() {
            let needs_icache = match &mut self.flush {
                Some(existing) => {
                    existing.extend(flush);
                    existing.needs_icache()
                }
                None => {
                    let icache = flush.needs_icache();
                    self.flush = Some(flush);
                    icache
                }
            };
            let offset = if needs_icache {
                shim::FLUSH_ICACHE_OFFSET
            } else {
                shim::FLUSH_TLB_OFFSET
            };
            self.vcpu.set_reg(Reg::PC, KERNEL_BASE + offset)?;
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
        let sp = self.vcpu.sys_reg(SysReg::SP_EL0)?;
        let mut result = process.syscall_at(sp, number, args);
        // A finished sleep may start another: a write that filled the pipe
        // again, or a wait woken spuriously.
        while let Ok(SyscallResult::Block(block)) = &result {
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
            Ok(SyscallResult::Block(_)) => unreachable!("sleeps are finished above"),
            Ok(SyscallResult::SigReturn) => {
                let mut regs = read_user_regs(self.vcpu)?;
                let delivery = process.sigreturn(&mut regs);
                // Restored registers, or a handler for a bad frame.
                write_user_regs(self.vcpu, &regs)?;
                return self.return_to_program(process, delivery, &regs, None);
            }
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
        self.return_to_program(
            process,
            Delivery::Nothing,
            &UserRegs::default(),
            Some(args[0]),
        )
    }

    /// Finishes a system call whose first argument was `syscall` (`None`
    /// for `rt_sigreturn`, which no signal restarts): signals it sent to
    /// running threads reach them, and this thread acts on its own (after
    /// `delivery`, which `rt_sigreturn` may have made) before it resumes.
    fn return_to_program(
        &mut self,
        mut process: MutexGuard<'env, Process>,
        delivery: Delivery,
        regs: &UserRegs,
        syscall: Option<u64>,
    ) -> Result<Next, RunError> {
        self.kick(&process.take_kicks())?;
        if let Delivery::Killed(_) | Delivery::BadStack(_) = delivery
            && let Some(outcome) = self.enter(delivery, regs)?
        {
            return Ok(Next::Stop(outcome));
        }
        if let Some(outcome) = self.deliver_signals(&mut process, syscall)? {
            return Ok(Next::Stop(outcome));
        }
        self.resume(&mut process)
    }

    /// Starts a thread `clone` created on a new host thread, as a copy of
    /// this one. Returns the creator's `clone` result.
    fn spawn(&mut self, process: &mut Process, thread: NewThread) -> Result<u64, RunError> {
        let start = Start::Clone {
            registers: Box::new(read_user_regs(self.vcpu)?),
            tpidr_el0: self.vcpu.sys_reg(SysReg::TPIDR_EL0)?,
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
        Ok(SyscallResult::SigReturn) => "registers restored".into(),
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
