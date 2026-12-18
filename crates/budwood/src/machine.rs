//! Runs a loaded program: VM setup, a pool of persistent vCPU worker threads
//! multiplexing guest threads M:N, and the exit loop that turns guest
//! exceptions into system calls, page faults and signals.
//!
//! Threads share the process behind one lock (see [`lx::process`]); a call
//! that sleeps parks its guest thread's register context on its waiter
//! callback and frees the vCPU for another runnable thread. Before a thread
//! returns to the program it acts on its signals, which may enter a
//! handler; a thread sent a signal while it runs on a vCPU is stopped with
//! `hv_vcpus_exit` so that it does. The program ends with the first of
//! `exit_group`, a fatal signal, its last thread's `exit` or a runtime error:
//! that outcome is kept, every worker vCPU is stopped and every sleeping call
//! interrupted.

use core::fmt;
use std::collections::HashSet;
use std::io::{self, Write as _};
use std::num::NonZeroUsize;
use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::Scope;

use hvf::{MemFlags, Reg, Stage2, SysReg, Vcpu, VcpuExit, Vm};
use lx::arch::{esr, sysreg};
use lx::errno::Errno;
use lx::exception::{self, SignalAddress, Trap};
use lx::fs::{DatagramService, Follow, IdMap, Root};
use lx::kernel::{Kernel, PidInUse};
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
use lx::loader::LoadError;
use lx::mem::{GuestRam, OutOfMemory};
use lx::mm::{AddressSpace, FaultOutcome, Flush, SegvCode};
use lx::process::{ExecArgs, Identity, Process, Tid};
use lx::shared::{IpaMapper, WindowSpace};
use lx::sigframe::UserRegs;
use lx::signal::Signal;
use lx::syscall::{self, Block, Delivery, Fault, NewThread, SyscallError, SyscallResult};
use lx::wait::Waiter;

use crate::scheduler::{Ready, Scheduler, ThreadContext};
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
    pub root: &'a Path,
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
    clean_dev_socket(launch.root, &root);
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
    let host_cpus = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    let vcpu_cap = usize::try_from(Vm::max_vcpu_count()?).unwrap_or(usize::MAX);
    let scheduler = Scheduler::new(host_cpus.min(vcpu_cap).max(1));
    let initial_ttbr = lock(&process).mm.translation_table_base();
    let main_regs = Box::new(UserRegs {
        pc: loaded.entry,
        sp: loaded.stack_pointer,
        pstate: sysreg::SPSR_EL0T,
        ..UserRegs::default()
    });
    scheduler.add_thread(Ready::Run(ThreadContext {
        tid: main_tid,
        regs: main_regs,
        tpidr_el0: 0,
        ttbr0: initial_ttbr,
    }));
    let shared = Shared {
        config,
        vm: &vm,
        process: &process,
        tcr: sysreg::tcr_el1(sysreg::ips_for_ipa_bits(ipa_bits).ok_or_else(|| {
            RunError::Internal(format!("unexpected IPA size of {ipa_bits} bits"))
        })?),
        scheduler,
        outcome: Mutex::new(None),
        warned: Mutex::new(HashSet::new()),
    };
    // The calling thread serves as worker 0; `clone` spawns more workers up to
    // the pool cap, and one timer thread drives deadlines and preemption.
    std::thread::scope(|scope| {
        let timer_shared = &shared;
        let timer = std::thread::Builder::new()
            .name("budwood-timer".into())
            .spawn_scoped(scope, move || {
                let _guard = PanicGuard(timer_shared);
                timer_shared.scheduler.run_timer(timer_shared.vm);
            });
        if let Err(error) = timer {
            shared.finish(Err(RunError::Internal(format!(
                "cannot start scheduler timer: {error}"
            ))));
            return;
        }
        run_worker(&shared, scope, initial_ttbr);
    });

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

/// Removes stale Unix socket files left under `/dev/socket` by earlier runs
/// of a rooted guest (matching Android's init starting with a fresh tmpfs for
/// `/dev/socket`). Non-socket entries and the host root `/` are never touched.
fn clean_dev_socket(root_path: &Path, root: &Root) {
    if root_path == Path::new("/") {
        return;
    }
    let Ok(resolved) = root.resolve(b"/", b"/dev/socket", Follow::No) else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(&resolved.host) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&resolved.host) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_socket()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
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

/// What every worker thread of the running program shares.
struct Shared<'a> {
    config: &'a Config,
    vm: &'a Vm,
    process: &'a Mutex<Process>,
    /// `TCR_EL1`, the same for every vCPU.
    tcr: u64,
    /// M:N thread scheduler, running vCPU registry, and deadline/preempt timer.
    scheduler: Arc<Scheduler>,
    /// How the program ended: the first outcome wins.
    outcome: Mutex<Option<Result<Outcome, RunError>>>,
    /// System calls already warned about in permissive mode.
    warned: Mutex<HashSet<u64>>,
}

impl Shared<'_> {
    fn stopping(&self) -> bool {
        self.scheduler.is_stopping()
    }

    /// Ends the program with `result`, unless it has already ended: stops
    /// every worker vCPU and interrupts every sleeping call. Must not be
    /// called with the process locked.
    fn finish(&self, result: Result<Outcome, RunError>) {
        {
            let mut outcome = lock(&self.outcome);
            if outcome.is_some() {
                return;
            }
            *outcome = Some(result);
        }
        // Mark stopping and stop every worker vCPU before waking sleepers so
        // woken callbacks drop cleanly instead of re-entering the run queue.
        if let Err(error) = self.scheduler.stop(self.vm) {
            // Best effort: the outcome is already decided.
            let _ = writeln!(
                io::stderr(),
                "budwood: cannot stop the other threads: {error}"
            );
        }
        lock(self.process).interrupt_all();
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

/// Configures a worker's persistent vCPU before booting its MMU via `shim::BOOT`.
fn configure_worker_vcpu(
    vcpu: &mut Vcpu<'_>,
    shared: &Shared<'_>,
    boot_ttbr: u64,
) -> Result<(), RunError> {
    let common = [
        (SysReg::VBAR_EL1, KERNEL_BASE + shim::VECTORS_OFFSET),
        (SysReg::MAIR_EL1, sysreg::MAIR_EL1),
        (SysReg::TCR_EL1, shared.tcr),
        (SysReg::TTBR0_EL1, boot_ttbr),
        (SysReg::TTBR1_EL1, 0),
        (SysReg::CPACR_EL1, sysreg::CPACR_EL1_FP_ENABLED),
        (SysReg::CNTKCTL_EL1, sysreg::CNTKCTL_EL1_EL0_COUNTERS),
        (SysReg::SCTLR_EL1, sysreg::sctlr_el1(false)),
        (SysReg::SP_EL1, KERNEL_BASE + KERNEL_SIZE),
        (SysReg::ELR_EL1, 0),
        (SysReg::SPSR_EL1, sysreg::SPSR_EL0T),
        (SysReg::SP_EL0, 0),
        (SysReg::TPIDR_EL0, 0),
    ];
    for (reg, value) in common {
        vcpu.set_sys_reg(reg, value)?;
    }
    // The boot code installs SCTLR_EL1 from x0, clears x0, and exits via
    // VECTOR_BOOT_DONE right before `eret`.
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

/// Runs a persistent vCPU worker on the calling host thread until the program
/// ends or every guest thread exits.
fn run_worker<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    boot_ttbr: u64,
) {
    let _guard = PanicGuard(shared);
    match drive_worker(shared, scope, boot_ttbr) {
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

fn drive_worker<'scope, 'env>(
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    boot_ttbr: u64,
) -> Result<Option<Outcome>, RunError> {
    let mut vcpu = Vcpu::new(shared.vm)?;
    configure_worker_vcpu(&mut vcpu, shared, boot_ttbr)?;
    boot_vcpu(&mut vcpu)?;
    let handle = vcpu.handle();
    shared.scheduler.register_worker(handle);
    let mut worker = Worker {
        shared,
        scope,
        vcpu: &mut vcpu,
        loaded_ttbr: boot_ttbr,
    };
    let result = worker.run();
    // Unregistered before it is destroyed, so `stop` never targets a vCPU
    // that no longer exists.
    shared.scheduler.unregister_worker(handle);
    result
}

/// Parks a guest thread blocked on a syscall `block` until its [`Waiter`]
/// wakes, times out, or is interrupted, freeing the worker's vCPU immediately.
fn park_syscall(
    scheduler: &Arc<Scheduler>,
    ctx: ThreadContext,
    block: Block,
    arg0: u64,
    call: Option<String>,
) {
    let waiter = block.waiter_arc();
    let deadline = block.deadline();
    let sched = Arc::clone(scheduler);
    waiter.on_end(move |end| {
        sched.enqueue(Ready::FinishSyscall {
            ctx,
            block,
            end,
            arg0,
            call,
        });
    });
    if let Some(deadline) = deadline {
        scheduler.register_deadline(deadline, waiter);
    }
}

/// Parks a guest thread blocked on a `userfaultfd` page wait until `waiter`
/// ends, freeing the worker's vCPU immediately.
fn park_page_wait(scheduler: &Arc<Scheduler>, ctx: ThreadContext, waiter: &Waiter) {
    let sched = Arc::clone(scheduler);
    waiter.on_end(move |_end| {
        sched.enqueue(Ready::FinishPageWait { ctx });
    });
}

struct Worker<'a, 'scope, 'env, 'vm> {
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    vcpu: &'a mut Vcpu<'vm>,
    /// The `TTBR0_EL1` currently programmed in `self.vcpu`.
    loaded_ttbr: u64,
}

impl<'scope, 'env> Worker<'_, 'scope, 'env, '_> {
    fn run(&mut self) -> Result<Option<Outcome>, RunError> {
        while let Some(ready) = self.shared.scheduler.next_ready() {
            if let Some(outcome) = self.run_ready(ready)? {
                return Ok(Some(outcome));
            }
        }
        Ok(None)
    }

    fn load_context(&mut self, ctx: &ThreadContext) -> Result<(), RunError> {
        write_user_regs(self.vcpu, &ctx.regs)?;
        self.vcpu.set_sys_reg(SysReg::TPIDR_EL0, ctx.tpidr_el0)?;
        if ctx.ttbr0 != self.loaded_ttbr {
            self.vcpu.set_sys_reg(SysReg::TTBR0_EL1, ctx.ttbr0)?;
            self.loaded_ttbr = ctx.ttbr0;
        }
        self.vcpu
            .set_reg(Reg::PC, KERNEL_BASE + shim::RETURN_OFFSET)?;
        self.vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
        Ok(())
    }

    fn run_ready(&mut self, ready: Ready) -> Result<Option<Outcome>, RunError> {
        match ready {
            Ready::Run(ctx) => {
                let tid = ctx.tid;
                self.load_context(&ctx)?;
                let mut exit_loop =
                    ExitLoop::new(self.shared, self.scope, tid, self.vcpu, self.loaded_ttbr);
                let res = exit_loop.run_loaded();
                exit_loop.cleanup();
                res
            }
            Ready::FinishSyscall {
                mut ctx,
                block,
                end,
                arg0,
                call,
            } => {
                let tid = ctx.tid;
                let mut process = lock(self.shared.process);
                process.switch_to(tid);
                let result = Ok(process.finish_block(&block, end));
                if self.shared.stopping() {
                    return Ok(None);
                }
                if let Ok(SyscallResult::Block(next_block)) = result {
                    drop(process);
                    park_syscall(&self.shared.scheduler, ctx, next_block, arg0, call);
                    return Ok(None);
                }
                if let Some(call) = &call {
                    let thread = (tid != process.ids().pid).then_some(tid);
                    trace(thread, call, &result);
                }
                let value = match result {
                    Ok(SyscallResult::Return(value)) => value,
                    Ok(SyscallResult::Exit(status)) => return Ok(Some(Outcome::Exited(status))),
                    Ok(SyscallResult::ThreadExit) => {
                        self.shared.scheduler.finish_thread();
                        return Ok(None);
                    }
                    Ok(SyscallResult::Killed(signal)) => {
                        return Ok(Some(Outcome::signaled(
                            signal,
                            format!("sent by the program itself at pc {:#x}", ctx.regs.pc),
                        )));
                    }
                    Ok(SyscallResult::Block(_)) => unreachable!("handled above"),
                    Ok(
                        SyscallResult::Spawn(_)
                        | SyscallResult::SigReturn
                        | SyscallResult::Membarrier
                        | SyscallResult::Fork(_)
                        | SyscallResult::Exec(_)
                        | SyscallResult::Signal(_),
                    )
                    | Err(_) => {
                        unreachable!(
                            "finish_block only returns Return, Exit, ThreadExit, Killed, or Block"
                        )
                    }
                };
                ctx.regs.x[0] = value;
                self.load_context(&ctx)?;
                let mut exit_loop =
                    ExitLoop::new(self.shared, self.scope, tid, self.vcpu, self.loaded_ttbr);
                let res = exit_loop.run_after_block(process, Some(arg0));
                exit_loop.cleanup();
                res
            }
            Ready::FinishPageWait { ctx } => {
                let tid = ctx.tid;
                let mut process = lock(self.shared.process);
                process.switch_to(tid);
                process.end_page_wait();
                if self.shared.stopping() {
                    return Ok(None);
                }
                self.load_context(&ctx)?;
                let mut exit_loop =
                    ExitLoop::new(self.shared, self.scope, tid, self.vcpu, self.loaded_ttbr);
                let res = exit_loop.run_after_block(process, None);
                exit_loop.cleanup();
                res
            }
        }
    }
}

struct ExitLoop<'a, 'scope, 'env, 'vm> {
    shared: &'env Shared<'env>,
    scope: &'scope Scope<'scope, 'env>,
    tid: Tid,
    vcpu: &'a mut Vcpu<'vm>,
    loaded_ttbr: u64,
    /// A flush this vCPU was sent to perform; its frames are freed once the
    /// vCPU exits again, which proves the flush ran.
    flush: Option<Flush>,
    /// Whether `self.tid` is currently registered in `scheduler.running`.
    registered_running: bool,
}

/// What to do after handling an exit.
enum Next {
    /// Run the guest thread again on this vCPU.
    Resume,
    /// The guest thread exited, parked on a waiter, yielded its vCPU, or the
    /// program is ending: return this vCPU to the worker pool.
    Leave,
    /// The program ended.
    Stop(Outcome),
}

impl<'a, 'scope, 'env, 'vm> ExitLoop<'a, 'scope, 'env, 'vm> {
    fn new(
        shared: &'env Shared<'env>,
        scope: &'scope Scope<'scope, 'env>,
        tid: Tid,
        vcpu: &'a mut Vcpu<'vm>,
        loaded_ttbr: u64,
    ) -> Self {
        Self {
            shared,
            scope,
            tid,
            vcpu,
            loaded_ttbr,
            flush: None,
            registered_running: false,
        }
    }

    fn mark_running(&mut self) {
        if !self.registered_running {
            self.shared
                .scheduler
                .begin_running(self.tid, self.vcpu.handle());
            self.registered_running = true;
        }
    }

    fn unmark_running(&mut self) {
        if self.registered_running {
            self.shared.scheduler.end_running(self.tid);
            self.registered_running = false;
        }
    }

    fn cleanup(&mut self) {
        self.unmark_running();
        if let Some(flush) = self.flush.take() {
            lock(self.shared.process).mm.return_flush(flush);
        }
    }

    fn save_context(&self) -> Result<ThreadContext, RunError> {
        Ok(ThreadContext {
            tid: self.tid,
            regs: Box::new(read_user_regs(self.vcpu)?),
            tpidr_el0: self.vcpu.sys_reg(SysReg::TPIDR_EL0)?,
            ttbr0: self.loaded_ttbr,
        })
    }

    fn run_loaded(&mut self) -> Result<Option<Outcome>, RunError> {
        if self.shared.stopping() {
            return Ok(None);
        }
        // Register in `running` before checking signals so any signal sent
        // after we unlock `process` is guaranteed to kick this vCPU.
        self.mark_running();
        {
            let mut process = lock(self.shared.process);
            process.switch_to(self.tid);
            if let Some(outcome) = self.deliver_signals(&mut process, None)? {
                return Ok(Some(outcome));
            }
            self.resume(&mut process)?;
        }
        self.run_loop()
    }

    fn run_after_block(
        &mut self,
        process: MutexGuard<'env, Process>,
        syscall: Option<u64>,
    ) -> Result<Option<Outcome>, RunError> {
        self.mark_running();
        match self.return_to_program(process, Delivery::Nothing, &UserRegs::default(), syscall)? {
            Next::Resume => self.run_loop(),
            Next::Leave => Ok(None),
            Next::Stop(outcome) => Ok(Some(outcome)),
        }
    }

    fn run_loop(&mut self) -> Result<Option<Outcome>, RunError> {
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
        self.shared.scheduler.ack_exit(self.tid);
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
                        self.unmark_running();
                        drop(process);
                        let ctx = self.save_context()?;
                        park_page_wait(&self.shared.scheduler, ctx, &waiter);
                        return Ok(Next::Leave);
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
    /// thread sent this one a signal or the scheduler preempted it so a
    /// waiting thread can run.
    fn kicked(&mut self) -> Result<Next, RunError> {
        if self.shared.stopping() {
            return Ok(Next::Leave);
        }
        let mut process = lock(self.shared.process);
        process.switch_to(self.tid);
        let has_signal = process.has_deliverable_signal();
        let yield_vcpu = self.shared.scheduler.should_yield(self.tid);
        if !has_signal && !yield_vcpu {
            return Ok(Next::Resume);
        }
        self.enter_shim()?;
        // Any flush stays with `self.flush` or the address space: this exit
        // proves nothing about it.
        if has_signal && let Some(outcome) = self.deliver_signals(&mut process, None)? {
            return Ok(Next::Stop(outcome));
        }
        if yield_vcpu {
            if let Some(flush) = self.flush.take() {
                process.mm.return_flush(flush);
            }
            self.unmark_running();
            drop(process);
            let ctx = self.save_context()?;
            self.shared.scheduler.enqueue(Ready::Run(ctx));
            return Ok(Next::Leave);
        }
        self.resume(&mut process)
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
        self.shared
            .scheduler
            .kick_threads(self.shared.vm, threads)?;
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
        let result = process.syscall_at(sp, number, args);
        if let Ok(SyscallResult::Block(block)) = result {
            self.unmark_running();
            drop(process);
            let ctx = self.save_context()?;
            park_syscall(&self.shared.scheduler, ctx, block, args[0], call);
            return Ok(Next::Leave);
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
            Ok(SyscallResult::ThreadExit) => {
                self.unmark_running();
                self.shared.scheduler.finish_thread();
                return Ok(Next::Leave);
            }
            Ok(SyscallResult::Killed(signal)) => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                return Ok(Next::Stop(Outcome::signaled(
                    signal,
                    format!("sent by the program itself at pc {pc:#x}"),
                )));
            }
            Ok(SyscallResult::Spawn(thread)) => self.spawn(&process, thread)?,
            Ok(SyscallResult::Block(_)) => unreachable!("sleeps are parked above"),
            Ok(SyscallResult::SigReturn) => {
                let mut regs = read_user_regs(self.vcpu)?;
                let delivery = process.sigreturn(&mut regs);
                // Restored registers, or a handler for a bad frame.
                write_user_regs(self.vcpu, &regs)?;
                return self.return_to_program(process, delivery, &regs, None);
            }
            Ok(SyscallResult::Membarrier) => {
                // Leave `running` and drop the process lock before kicking and
                // waiting for peer vCPUs so concurrent `membarrier` callers
                // never wait on each other.
                self.unmark_running();
                drop(process);
                self.shared.scheduler.membarrier(self.shared.vm, self.tid)?;
                self.mark_running();
                process = lock(self.shared.process);
                process.switch_to(self.tid);
                if self.shared.stopping() {
                    return Ok(Next::Leave);
                }
                0
            }
            Ok(SyscallResult::Fork(_) | SyscallResult::Exec(_) | SyscallResult::Signal(_)) => {
                return Err(RunError::Internal(
                    "multi-process execution is not wired into the VM runtime yet".into(),
                ));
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

    /// Enqueues a thread `clone` created as a copy of this one, growing the
    /// worker vCPU pool up to its cap if needed. Returns the creator's
    /// `clone` result.
    fn spawn(&mut self, process: &Process, thread: NewThread) -> Result<u64, RunError> {
        let mut regs = Box::new(read_user_regs(self.vcpu)?);
        // `clone` returns 0 in the new thread.
        regs.x[0] = 0;
        if let Some(stack) = thread.stack {
            regs.sp = stack;
        }
        let tpidr_el0 = thread.tls.unwrap_or(self.vcpu.sys_reg(SysReg::TPIDR_EL0)?);
        let ttbr0 = process.mm.translation_table_base();
        let tid = thread.tid;
        self.shared.scheduler.add_thread(Ready::Run(ThreadContext {
            tid,
            regs,
            tpidr_el0,
            ttbr0,
        }));
        if self.shared.scheduler.try_claim_worker_slot() {
            let (shared, scope) = (self.shared, self.scope);
            let spawned = std::thread::Builder::new()
                .name("budwood-worker".into())
                .spawn_scoped(scope, move || run_worker(shared, scope, ttbr0));
            if spawned.is_err() {
                // Worker 0 is already running, so the queued thread still runs.
                self.shared.scheduler.release_worker_slot();
            }
        }
        Ok(tid.into())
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
        Ok(SyscallResult::Membarrier | SyscallResult::Signal(_)) => "0x0".into(),
        Ok(SyscallResult::Fork(child)) => format!("{:#x} (new process)", child.pid),
        Ok(SyscallResult::Exec(loaded)) => format!("exec entry {:#x}", loaded.entry),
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
