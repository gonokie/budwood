//! A worker: one host process with one VM and one vCPU, which runs the
//! commands the coordinator writes to its standard input, one per line, and
//! answers each with one line: `ok` and its results, or `err` and why.
//!
//! - `ram LEN IPA`: maps LEN bytes of private memory read-write at IPA.
//! - `map FD OFFSET LEN IPA PERMS`: maps part of an inherited shared memory
//!   object; PERMS is a subset of `rwx`. Answers the `hv_vm_map` time.
//! - `map-entry INDEX LEN IPA PERMS`: maps the memory entry the parent
//!   passed at INDEX. Answers the `mach_vm_map` and `hv_vm_map` times.
//! - `unmap IPA`: unmaps what is at IPA, from the VM and the process.
//! - `close FD`: closes an inherited descriptor.
//! - `snapshot IPA`: sends a copy-on-write snapshot of what is at IPA to
//!   the coordinator's port. Answers the time it took.
//! - `run ENTRY X1 X2 X3 X4`: runs a guest entry. Answers how the guest
//!   stopped (`hvc`, `dabt` for a data abort, `iabt` for an instruction
//!   abort, or `ec=N`), x0, and the time it ran.
//!
//! Numbers are decimal or `0x` hexadecimal.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use hvf::{MemFlags, Reg, SysReg, Vcpu, VcpuExit, Vm};
use lx::arch::{esr, sysreg};

use crate::guest::{BOOT_IPA, BOOT_SIZE, Entry, TTBR0, boot_image};
use crate::mach;
use crate::memory::Mapping;

/// Runs the commands on standard input until it ends.
pub(crate) fn main() -> Result<(), String> {
    // Declared before the VM, so dropped after it: guest memory must
    // outlive its stage-2 mappings.
    let mut regions: BTreeMap<u64, Mapping> = BTreeMap::new();
    let vm = Vm::new().map_err(|e| e.to_string())?;
    let boot = Mapping::anonymous(BOOT_SIZE).map_err(|e| e.to_string())?;
    boot.write(0, &boot_image());
    // SAFETY: `boot` lives in `regions` until the VM is gone.
    unsafe {
        vm.map(
            boot.start(),
            BOOT_IPA,
            BOOT_SIZE,
            MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC,
        )
    }
    .map_err(|e| e.to_string())?;
    regions.insert(BOOT_IPA, boot);
    let mut vcpu = Vcpu::new(&vm).map_err(|e| e.to_string())?;
    configure(&mut vcpu).map_err(|e| e.to_string())?;

    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let reply = match command(&vm, &mut vcpu, &mut regions, &line) {
            Ok(results) => format!("ok{results}"),
            Err(why) => format!("err {why}"),
        };
        writeln!(out, "{reply}")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn configure(vcpu: &mut Vcpu<'_>) -> hvf::Result<()> {
    let bits = Vm::default_ipa_bits()?;
    let ips = sysreg::ips_for_ipa_bits(bits).unwrap_or(1);
    vcpu.set_sys_reg(SysReg::MAIR_EL1, sysreg::MAIR_EL1)?;
    vcpu.set_sys_reg(SysReg::TCR_EL1, sysreg::tcr_el1(ips))?;
    vcpu.set_sys_reg(SysReg::TTBR0_EL1, TTBR0)?;
    vcpu.set_sys_reg(SysReg::TTBR1_EL1, 0)?;
    vcpu.set_sys_reg(SysReg::SCTLR_EL1, sysreg::sctlr_el1(false))
}

type Regions = BTreeMap<u64, Mapping>;

fn command(
    vm: &Vm,
    vcpu: &mut Vcpu<'_>,
    regions: &mut Regions,
    line: &str,
) -> Result<String, String> {
    let mut words = line.split_whitespace();
    let name = words.next().ok_or("empty command")?;
    let args: Vec<&str> = words.collect();
    let num = |i: usize| -> Result<u64, String> {
        let word = args.get(i).ok_or(format!("{name}: argument {i} missing"))?;
        parse(word).ok_or(format!("{name}: bad number {word}"))
    };
    let size = |i: usize| num(i).and_then(|n| usize::try_from(n).map_err(|e| e.to_string()));
    let fd = |i: usize| num(i).and_then(|n| RawFd::try_from(n).map_err(|e| e.to_string()));
    match name {
        "ram" => {
            let memory = Mapping::anonymous(size(0)?).map_err(|e| e.to_string())?;
            add(vm, regions, num(1)?, memory, "rw").map(|_| String::new())
        }
        "map" => {
            let memory = Mapping::shared(fd(0)?, size(1)?, size(2)?).map_err(|e| e.to_string())?;
            let took = add(
                vm,
                regions,
                num(3)?,
                memory,
                args.get(4).copied().unwrap_or(""),
            )?;
            Ok(format!(" {}", took.as_nanos()))
        }
        "map-entry" => {
            let entry = mach::inherited(size(0)?).map_err(|e| e.to_string())?;
            let start = Instant::now();
            let memory = mach::map_entry(entry, size(1)?).map_err(|e| e.to_string())?;
            let mapped = start.elapsed();
            mach::release(entry);
            let took = add(
                vm,
                regions,
                num(2)?,
                memory,
                args.get(3).copied().unwrap_or(""),
            )?;
            Ok(format!(" {} {}", mapped.as_nanos(), took.as_nanos()))
        }
        "unmap" => {
            let ipa = num(0)?;
            let memory = regions.remove(&ipa).ok_or(format!("nothing at {ipa:#x}"))?;
            vm.unmap(ipa, memory.len()).map_err(|e| e.to_string())?;
            drop(memory);
            Ok(String::new())
        }
        "close" => {
            // SAFETY: closes an inherited descriptor nothing here owns.
            match unsafe { libc::close(fd(0)?) } {
                0 => Ok(String::new()),
                _ => Err(io::Error::last_os_error().to_string()),
            }
        }
        "snapshot" => {
            let ipa = num(0)?;
            let memory = regions.get(&ipa).ok_or(format!("nothing at {ipa:#x}"))?;
            let start = Instant::now();
            let entry = mach::snapshot(memory).map_err(|e| e.to_string())?;
            let took = start.elapsed();
            let coordinator = mach::inherited(0).map_err(|e| e.to_string())?;
            mach::send_port(coordinator, entry).map_err(|e| e.to_string())?;
            Ok(format!(" {}", took.as_nanos()))
        }
        "run" => {
            let entry = args
                .first()
                .and_then(|n| Entry::from_name(n))
                .ok_or("run: no such entry")?;
            let (stop, x0, took) = run(vcpu, entry, [num(1)?, num(2)?, num(3)?, num(4)?])
                .map_err(|e| e.to_string())?;
            Ok(format!(" {stop} {x0} {}", took.as_nanos()))
        }
        _ => Err(format!("unknown command {name}")),
    }
}

/// Maps `memory` into the VM at `ipa` with the permissions `perms`, and
/// keeps it. Returns how long `hv_vm_map` took.
fn add(
    vm: &Vm,
    regions: &mut Regions,
    ipa: u64,
    memory: Mapping,
    perms: &str,
) -> Result<Duration, String> {
    if regions.contains_key(&ipa) {
        return Err(format!("{ipa:#x} is in use"));
    }
    let flags = flags(perms).ok_or(format!("bad permissions {perms}"))?;
    let start = Instant::now();
    // SAFETY: `memory` stays in `regions` until it is unmapped from the VM
    // (`unmap`) or the VM is gone.
    unsafe { vm.map(memory.start(), ipa, memory.len(), flags) }.map_err(|e| e.to_string())?;
    let took = start.elapsed();
    regions.insert(ipa, memory);
    Ok(took)
}

/// The stage-2 permissions `perms` names: a nonempty subset of `rwx`.
fn flags(perms: &str) -> Option<MemFlags> {
    let mut flags = None;
    for c in perms.chars() {
        let flag = match c {
            'r' => MemFlags::READ,
            'w' => MemFlags::WRITE,
            'x' => MemFlags::EXEC,
            _ => return None,
        };
        flags = Some(flags.map_or(flag, |f| f | flag));
    }
    flags
}

fn parse(word: &str) -> Option<u64> {
    match word.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => word.parse().ok(),
    }
}

/// Runs `entry` with `args` in x1-x4 until the guest stops.
fn run(vcpu: &mut Vcpu<'_>, entry: Entry, args: [u64; 4]) -> hvf::Result<(String, u64, Duration)> {
    vcpu.set_reg(Reg::x(20), sysreg::sctlr_el1(true))?;
    for (n, value) in (1..).zip(args) {
        vcpu.set_reg(Reg::x(n), value)?;
    }
    vcpu.set_reg(Reg::PC, BOOT_IPA + entry.offset())?;
    vcpu.set_reg(Reg::CPSR, sysreg::CPSR_EL1H_MASKED)?;
    let start = Instant::now();
    let exit = vcpu.run()?;
    let took = start.elapsed();
    let stop = match exit {
        VcpuExit::Exception { syndrome, .. } => match esr::ec(syndrome) {
            esr::EC_HVC64 => "hvc".to_owned(),
            esr::EC_DABT_LOWER => "dabt".to_owned(),
            esr::EC_IABT_LOWER => "iabt".to_owned(),
            ec => format!("ec={ec:#x}"),
        },
        other => format!("{other:?}").to_lowercase(),
    };
    Ok((stop, vcpu.reg(Reg::x(0))?, took))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(parse("42"), Some(42));
        assert_eq!(parse("0x1000"), Some(0x1000));
        assert_eq!(parse("0xg"), None);
        assert_eq!(parse("-1"), None);
    }

    #[test]
    fn permissions() {
        assert_eq!(flags("r"), Some(MemFlags::READ));
        assert_eq!(flags("rw"), Some(MemFlags::READ | MemFlags::WRITE));
        assert_eq!(flags("rx"), Some(MemFlags::READ | MemFlags::EXEC));
        assert_eq!(
            flags("rwx"),
            Some(MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC)
        );
        assert_eq!(flags(""), None);
        assert_eq!(flags("rz"), None);
    }
}
