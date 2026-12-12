//! Runs a loaded program on a vCPU: VM setup, vCPU configuration and the
//! exit loop that turns guest exceptions into system calls, page faults and
//! signals.

use core::fmt;
use std::collections::HashSet;
use std::io::{self, Write as _};

use hvf::{MemFlags, Reg, SysReg, Vcpu, VcpuExit, Vm};
use lx::arch::{esr, sysreg};
use lx::errno::Errno;
use lx::exception::{self, Trap};
use lx::layout::{HOST_PAGE_SIZE, KERNEL_BASE, KERNEL_SIZE, RAM_IPA_BASE};
use lx::loader::{self, Exec, LoadError};
use lx::mem::{GuestRam, OutOfMemory};
use lx::mm::{AddressSpace, FaultOutcome};
use lx::process::Process;
use lx::signal::Signal;
use lx::syscall::{self, SyscallError, SyscallResult};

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
    },
}

/// Why the runtime could not run the program to completion.
#[derive(Debug)]
pub enum RunError {
    /// Setting up guest memory failed.
    Memory(io::Error),
    /// The program could not be loaded.
    Load(LoadError),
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
            Self::Load(e) => write!(f, "cannot load program: {e}"),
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

/// Loads `exec` and runs it to completion.
pub fn run(config: &Config, exec: &Exec<'_>) -> Result<Outcome, RunError> {
    // Declaration order is drop order in reverse: the vCPU and VM are
    // destroyed before the memory they map is released.
    let mut shim_memory = GuestRam::new(KERNEL_BASE, KERNEL_SIZE).map_err(RunError::Memory)?;
    shim_memory.write(KERNEL_BASE, &shim::assemble());

    let ram = GuestRam::new(RAM_IPA_BASE, config.ram_size).map_err(RunError::Memory)?;
    let mut mm = AddressSpace::new(ram)?;
    let shim_code_len = HOST_PAGE_SIZE;
    mm.map_reserved(KERNEL_BASE, shim_code_len, KERNEL_SIZE - shim_code_len)
        .map_err(|e| RunError::Internal(format!("cannot map the shim: {e:?}")))?;
    let loaded = loader::load(&mut mm, exec).map_err(RunError::Load)?;
    let mut process = Process::new(mm, std::process::id(), parent_pid());

    let vm = Vm::new()?;
    map_guest_memory(&vm, process.mm.ram(), &shim_memory)?;
    let mut vcpu = Vcpu::new(&vm)?;
    configure_vcpu(&mut vcpu, &process, loaded.entry, loaded.stack_pointer)?;
    // Mappings made while loading are fresh; the boot code needs no flush.
    process.mm.take_flush_request();

    ExitLoop {
        config,
        process: &mut process,
        vcpu: &mut vcpu,
        warned: HashSet::new(),
    }
    .run()
}

fn parent_pid() -> u32 {
    // SAFETY: getppid has no preconditions.
    let ppid = unsafe { libc::getppid() };
    u32::try_from(ppid).unwrap_or(0)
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

fn configure_vcpu(
    vcpu: &mut Vcpu<'_>,
    process: &Process,
    entry: u64,
    stack_pointer: u64,
) -> Result<(), RunError> {
    let ipa_bits = Vm::default_ipa_bits()?;
    let ips = sysreg::ips_for_ipa_bits(ipa_bits)
        .ok_or_else(|| RunError::Internal(format!("unexpected IPA size of {ipa_bits} bits")))?;
    let system = [
        (SysReg::VBAR_EL1, KERNEL_BASE + shim::VECTORS_OFFSET),
        (SysReg::MAIR_EL1, sysreg::MAIR_EL1),
        (SysReg::TCR_EL1, sysreg::tcr_el1(ips)),
        (SysReg::TTBR0_EL1, process.mm.translation_table_base()),
        (SysReg::TTBR1_EL1, 0),
        (SysReg::CPACR_EL1, sysreg::CPACR_EL1_FP_ENABLED),
        (SysReg::CNTKCTL_EL1, sysreg::CNTKCTL_EL1_EL0_COUNTERS),
        (SysReg::SCTLR_EL1, sysreg::sctlr_el1(false)),
        (SysReg::ELR_EL1, entry),
        (SysReg::SPSR_EL1, sysreg::SPSR_EL0T),
        (SysReg::SP_EL0, stack_pointer),
        (SysReg::SP_EL1, KERNEL_BASE + KERNEL_SIZE),
        (SysReg::TPIDR_EL0, 0),
    ];
    for (reg, value) in system {
        vcpu.set_sys_reg(reg, value)?;
    }
    vcpu.set_reg(Reg::x(0), sysreg::sctlr_el1(true))?;
    for n in 1..=30 {
        vcpu.set_reg(Reg::x(n), 0)?;
    }
    vcpu.set_reg(Reg::PC, KERNEL_BASE + shim::BOOT_OFFSET)?;
    vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
    Ok(())
}

struct ExitLoop<'a, 'vm> {
    config: &'a Config,
    process: &'a mut Process,
    vcpu: &'a mut Vcpu<'vm>,
    /// System calls already warned about in permissive mode.
    warned: HashSet<u64>,
}

/// What to do after handling an exit.
enum Next {
    Resume,
    Stop(Outcome),
}

impl ExitLoop<'_, '_> {
    fn run(mut self) -> Result<Outcome, RunError> {
        loop {
            if let Next::Stop(outcome) = self.handle_exit()? {
                return Ok(outcome);
            }
            if self.process.mm.take_flush_request() {
                self.vcpu
                    .set_reg(Reg::PC, KERNEL_BASE + shim::FLUSH_OFFSET)?;
            }
        }
    }

    fn handle_exit(&mut self) -> Result<Next, RunError> {
        let exit = self.vcpu.run()?;
        let VcpuExit::Exception {
            syndrome,
            virtual_address,
            physical_address,
        } = exit
        else {
            return Err(RunError::Internal(format!("unexpected vCPU exit {exit:?}")));
        };
        if esr::ec(syndrome) != esr::EC_HVC64 {
            // Only the shim's HVCs should reach the host; anything else (a
            // stage-2 fault, say) is a runtime bug.
            return Err(RunError::Internal(format!(
                "vCPU exception to EL2: ESR {syndrome:#x}, address {virtual_address:#x} (IPA {physical_address:#x}), \
                 pc {:#x}",
                self.vcpu.reg(Reg::PC)?
            )));
        }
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
        match exception::classify(esr_el1, far) {
            Trap::Syscall => self.syscall(),
            Trap::PageFault { addr, access } => match self.process.mm.handle_fault(addr, access)? {
                FaultOutcome::Resolved => Ok(Next::Resume),
                FaultOutcome::Segv(code) => {
                    let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                    Ok(Next::Stop(Outcome::Signaled {
                        signal: Signal::SIGSEGV,
                        detail: format!("{access:?} access to {addr:#x} at pc {pc:#x} ({code:?})"),
                    }))
                }
            },
            Trap::Signal { signal, cause } => {
                let pc = self.vcpu.sys_reg(SysReg::ELR_EL1)?;
                Ok(Next::Stop(Outcome::Signaled {
                    signal,
                    detail: format!("{cause} at pc {pc:#x}"),
                }))
            }
        }
    }

    fn syscall(&mut self) -> Result<Next, RunError> {
        let number = self.vcpu.reg(Reg::x(8))?;
        let mut args = [0u64; 6];
        for (n, arg) in (0u8..).zip(args.iter_mut()) {
            *arg = self.vcpu.reg(Reg::x(n))?;
        }
        let result = self.process.syscall(number, args);
        if self.config.trace {
            trace(number, &args, &result);
        }
        let value = match result {
            Ok(SyscallResult::Return(value)) => value,
            Ok(SyscallResult::Exit(status)) => return Ok(Next::Stop(Outcome::Exited(status))),
            Err(error) if self.config.permissive => {
                if self.warned.insert(number) {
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
        Ok(Next::Resume)
    }
}

/// Formats one system call for `--trace`, strace style.
fn format_trace(
    number: u64,
    args: &[u64; 6],
    result: &Result<SyscallResult, SyscallError>,
) -> String {
    let name = syscall::name(number).map_or_else(|| format!("syscall_{number}"), str::to_owned);
    let args = args
        .iter()
        .map(|a| format!("{a:#x}"))
        .collect::<Vec<_>>()
        .join(", ");
    let outcome = match result {
        Ok(SyscallResult::Return(value)) => {
            let signed = value.cast_signed();
            if (-4095..0).contains(&signed) {
                format!("-{}", -signed)
            } else {
                format!("{value:#x}")
            }
        }
        Ok(SyscallResult::Exit(status)) => format!("exit {status}"),
        Err(error) => error.to_string(),
    };
    format!("{name}({args}) = {outcome}")
}

fn trace(number: u64, args: &[u64; 6], result: &Result<SyscallResult, SyscallError>) {
    // Tracing is best effort: a closed stderr must not stop the guest.
    let _ = writeln!(
        io::stderr(),
        "[budwood] {}",
        format_trace(number, args, result)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use lx::syscall::table::nr;

    #[test]
    fn trace_formats_values_and_errors() {
        let args = [1, 0x1000, 5, 0, 0, 0];
        assert_eq!(
            format_trace(nr::WRITE, &args, &Ok(SyscallResult::Return(5))),
            "write(0x1, 0x1000, 0x5, 0x0, 0x0, 0x0) = 0x5"
        );
        assert_eq!(
            format_trace(
                nr::WRITE,
                &args,
                &Ok(SyscallResult::Return(Errno::EFAULT.as_syscall_return()))
            ),
            "write(0x1, 0x1000, 0x5, 0x0, 0x0, 0x0) = -14"
        );
        assert_eq!(
            format_trace(9999, &[0; 6], &Err(SyscallError::Unimplemented)),
            "syscall_9999(0x0, 0x0, 0x0, 0x0, 0x0, 0x0) = not implemented"
        );
        assert!(
            format_trace(
                nr::EXIT_GROUP,
                &[3, 0, 0, 0, 0, 0],
                &Ok(SyscallResult::Exit(3))
            )
            .ends_with("= exit 3")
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
