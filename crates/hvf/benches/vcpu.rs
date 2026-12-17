//! Measures Hypervisor.framework's vCPU limit for one VM, the cost of
//! creating and destroying a vCPU, and the cost of switching a guest thread's
//! registers on a reused vCPU.
//!
//! Run with `cargo bench -p hvf --bench vcpu`. Set `BUDWOOD_BENCH_ROUNDS` to
//! change the sample count (default 2000).

#![allow(clippy::print_stdout, reason = "the report is the benchmark's output")]

use core::ptr::NonNull;
use std::sync::{Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use hvf::{Error, MemFlags, Reg, SIMD_FP_REGS, SysReg, Vcpu, VcpuExit, Vm};

/// Default number of measured rounds per timing check.
const DEFAULT_ROUNDS: usize = 2000;
/// Warm-up rounds discarded before timing so clocks settle.
const WARMUP: usize = 200;

/// Host page size on Apple Silicon (16 KiB).
const HOST_PAGE: usize = 16 * 1024;
/// Guest physical address of the single-instruction guest page.
const CODE_IPA: u64 = 0x1_0000;
/// `hvc #0`
const HVC_0: u32 = 0xd400_0002;
/// EL1h with D, A, I and F masked.
const CPSR_EL1H_MASKED: u64 = 0x3c5;

/// System registers belonging to a guest thread's EL0/EL1 context.
const THREAD_SYS_REGS: [SysReg; 5] = [
    SysReg::SP_EL0,
    SysReg::ELR_EL1,
    SysReg::SPSR_EL1,
    SysReg::TPIDR_EL0,
    SysReg::TTBR0_EL1,
];

/// Special registers saved alongside X0–X30.
const SPECIAL_REGS: [Reg; 2] = [Reg::FPCR, Reg::FPSR];

/// One 16 KiB-aligned page holding a minimal guest program.
#[repr(C, align(16384))]
struct AlignedPage([u32; HOST_PAGE / 4]);

impl AlignedPage {
    fn new(code: &[u32]) -> Box<Self> {
        let mut page = Box::new(Self([0; HOST_PAGE / 4]));
        page.0[..code.len()].copy_from_slice(code);
        page
    }

    fn as_non_null(&mut self) -> NonNull<u8> {
        NonNull::from(self).cast()
    }
}

/// Holds a signal to release parked threads holding live vCPUs.
struct Gate {
    released: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn new() -> Self {
        Self {
            released: Mutex::new(false),
            changed: Condvar::new(),
        }
    }

    fn wait(&self) {
        let mut released = self.released.lock().expect("gate lock");
        while !*released {
            released = self.changed.wait(released).expect("gate wait");
        }
    }

    fn release(&self) {
        *self.released.lock().expect("gate lock") = true;
        self.changed.notify_all();
    }
}

/// Summary statistics over a sorted sample of durations.
struct Summary {
    median: Duration,
    p95: Duration,
    p99: Duration,
}

impl Summary {
    fn from_samples(mut samples: Vec<Duration>) -> Self {
        samples.sort_unstable();
        let last = samples.len() - 1;
        Self {
            median: samples[samples.len() / 2],
            p95: samples[(last * 95) / 100],
            p99: samples[(last * 99) / 100],
        }
    }
}

/// Spawns one host thread per vCPU until creation fails (or reaches the probe
/// cap) and checks whether dropping one vCPU frees its slot immediately.
fn measure_concurrent_limit(vm: &Vm, reported: u32) {
    let probe_limit = usize::try_from(reported).expect("u32 fits usize") + 8;
    let first_gate = Gate::new();
    let rest_gate = Gate::new();
    let mut created = 0usize;
    let mut failure: Option<Error> = None;
    let mut reused_after_drop = None;

    std::thread::scope(|scope| {
        let mut first_handle = None;
        for index in 0..probe_limit {
            let (tx, rx) = mpsc::channel();
            let gate = if index == 0 { &first_gate } else { &rest_gate };
            let handle = scope.spawn(move || match Vcpu::new(vm) {
                Ok(vcpu) => {
                    tx.send(Ok(())).expect("send creation result");
                    gate.wait();
                    drop(vcpu);
                }
                Err(err) => {
                    tx.send(Err(err)).expect("send creation error");
                }
            });
            match rx.recv().expect("receive creation result") {
                Ok(()) => {
                    created += 1;
                    if index == 0 {
                        first_handle = Some(handle);
                    }
                }
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }
        }

        if let Some(handle) = first_handle {
            first_gate.release();
            handle.join().expect("join released thread");
            let replacement = scope
                .spawn(|| Vcpu::new(vm).map(drop))
                .join()
                .expect("join replacement thread");
            reused_after_drop = Some(replacement);
        }

        rest_gate.release();
    });

    println!("reported max vCPUs (hv_vm_get_max_vcpu_count): {reported}");
    println!("concurrent vCPUs created in one VM:            {created}");
    match failure {
        Some(err) => println!("next hv_vcpu_create failed with:               {err}"),
        None => println!("reached probe cap ({probe_limit}) without error"),
    }
    if let Some(result) = reused_after_drop {
        match result {
            Ok(()) => println!("creating a vCPU after dropping one:            succeeded"),
            Err(err) => println!("creating a vCPU after dropping one:            failed ({err})"),
        }
    }
}

/// Runs the mapped `hvc #0` instruction once on `vcpu`.
fn run_once(vcpu: &mut Vcpu<'_>) {
    vcpu.set_reg(Reg::PC, CODE_IPA).expect("set PC");
    vcpu.set_reg(Reg::CPSR, CPSR_EL1H_MASKED).expect("set CPSR");
    let exit = vcpu.run().expect("run vCPU");
    assert!(
        matches!(exit, VcpuExit::Exception { .. }),
        "unexpected exit {exit:?}"
    );
}

/// Measures `Vcpu::new`, first `Vcpu::run`, and `Drop` latency.
fn measure_create_destroy(vm: &Vm, rounds: usize) {
    for _ in 0..WARMUP {
        let mut vcpu = Vcpu::new(vm).expect("warm-up vCPU");
        run_once(&mut vcpu);
    }

    let mut create = Vec::with_capacity(rounds);
    let mut destroy = Vec::with_capacity(rounds);
    let mut both = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let vcpu = Vcpu::new(vm).expect("create vCPU");
        let t1 = Instant::now();
        drop(vcpu);
        let t2 = Instant::now();
        create.push(t1 - t0);
        destroy.push(t2 - t1);
        both.push(t2 - t0);
    }

    let mut first_run = Vec::with_capacity(rounds);
    let mut full_lifecycle = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let mut vcpu = Vcpu::new(vm).expect("create vCPU");
        let t1 = Instant::now();
        run_once(&mut vcpu);
        let t2 = Instant::now();
        drop(vcpu);
        let t3 = Instant::now();
        first_run.push(t2 - t1);
        full_lifecycle.push(t3 - t0);
    }

    let create = Summary::from_samples(create);
    let destroy = Summary::from_samples(destroy);
    let both = Summary::from_samples(both);
    let first_run = Summary::from_samples(first_run);
    let full_lifecycle = Summary::from_samples(full_lifecycle);
    println!();
    println!("vCPU lifecycle ({rounds} rounds):");
    println!(
        "  hv_vcpu_create:           median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        create.median, create.p95, create.p99
    );
    println!(
        "  hv_vcpu_destroy:          median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        destroy.median, destroy.p95, destroy.p99
    );
    println!(
        "  create + destroy:         median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        both.median, both.p95, both.p99
    );
    println!(
        "  first run on fresh vCPU:  median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        first_run.median, first_run.p95, first_run.p99
    );
    println!(
        "  create + run + destroy:   median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        full_lifecycle.median, full_lifecycle.p95, full_lifecycle.p99
    );
}

/// Reads all GPRs, special registers and thread system registers from `vcpu`.
fn save_core_regs(
    vcpu: &Vcpu<'_>,
    gprs: &mut [u64; 31],
    special: &mut [u64; 2],
    sys: &mut [u64; 5],
) {
    for (i, slot) in gprs.iter_mut().enumerate() {
        let n = u8::try_from(i).expect("0..31");
        *slot = vcpu.reg(Reg::x(n)).expect("read GPR");
    }
    for (slot, reg) in special.iter_mut().zip(SPECIAL_REGS) {
        *slot = vcpu.reg(reg).expect("read special reg");
    }
    for (slot, reg) in sys.iter_mut().zip(THREAD_SYS_REGS) {
        *slot = vcpu.sys_reg(reg).expect("read sys reg");
    }
}

/// Writes all GPRs, special registers and thread system registers to `vcpu`.
fn restore_core_regs(vcpu: &mut Vcpu<'_>, gprs: &[u64; 31], special: &[u64; 2], sys: &[u64; 5]) {
    for (i, &val) in gprs.iter().enumerate() {
        let n = u8::try_from(i).expect("0..31");
        vcpu.set_reg(Reg::x(n), val).expect("write GPR");
    }
    for (&val, reg) in special.iter().zip(SPECIAL_REGS) {
        vcpu.set_reg(reg, val).expect("write special reg");
    }
    for (&val, reg) in sys.iter().zip(THREAD_SYS_REGS) {
        vcpu.set_sys_reg(reg, val).expect("write sys reg");
    }
}

/// Reads all 32 SIMD/FP vector registers from `vcpu`.
fn save_simd_regs(vcpu: &Vcpu<'_>, simd: &mut [u128; 32]) {
    for n in 0..SIMD_FP_REGS {
        simd[usize::from(n)] = vcpu.simd_fp_reg(n).expect("read SIMD reg");
    }
}

/// Writes all 32 SIMD/FP vector registers to `vcpu`.
fn restore_simd_regs(vcpu: &mut Vcpu<'_>, simd: &[u128; 32]) {
    for n in 0..SIMD_FP_REGS {
        vcpu.set_simd_fp_reg(n, simd[usize::from(n)])
            .expect("write SIMD reg");
    }
}

/// Measures saving and restoring thread register state on an existing vCPU,
/// separating integer/system registers from SIMD/FP registers, plus a warm run.
fn measure_register_switch(vm: &Vm, rounds: usize) {
    let mut vcpu = Vcpu::new(vm).expect("vCPU for register timing");
    let mut gprs = [0u64; 31];
    let mut special = [0u64; 2];
    let mut sys = [0u64; 5];
    let mut simd = [0u128; 32];

    for _ in 0..WARMUP {
        save_core_regs(&vcpu, &mut gprs, &mut special, &mut sys);
        save_simd_regs(&vcpu, &mut simd);
        restore_core_regs(&mut vcpu, &gprs, &special, &sys);
        restore_simd_regs(&mut vcpu, &simd);
        run_once(&mut vcpu);
    }

    let mut core_save = Vec::with_capacity(rounds);
    let mut core_restore = Vec::with_capacity(rounds);
    let mut simd_save = Vec::with_capacity(rounds);
    let mut simd_restore = Vec::with_capacity(rounds);
    let mut full_switch = Vec::with_capacity(rounds);
    let mut warm_run = Vec::with_capacity(rounds);

    for _ in 0..rounds {
        let t0 = Instant::now();
        save_core_regs(&vcpu, &mut gprs, &mut special, &mut sys);
        let t1 = Instant::now();
        save_simd_regs(&vcpu, &mut simd);
        let t2 = Instant::now();
        restore_core_regs(&mut vcpu, &gprs, &special, &sys);
        let t3 = Instant::now();
        restore_simd_regs(&mut vcpu, &simd);
        let t4 = Instant::now();
        run_once(&mut vcpu);
        let t5 = Instant::now();

        core_save.push(t1 - t0);
        simd_save.push(t2 - t1);
        core_restore.push(t3 - t2);
        simd_restore.push(t4 - t3);
        full_switch.push(t4 - t0);
        warm_run.push(t5 - t4);
    }

    let core_save = Summary::from_samples(core_save);
    let core_restore = Summary::from_samples(core_restore);
    let simd_save = Summary::from_samples(simd_save);
    let simd_restore = Summary::from_samples(simd_restore);
    let full_switch = Summary::from_samples(full_switch);
    let warm_run = Summary::from_samples(warm_run);

    println!();
    println!("register context switch on a reused vCPU ({rounds} rounds):");
    println!(
        "  save core (38 regs):      median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        core_save.median, core_save.p95, core_save.p99
    );
    println!(
        "  restore core (38):        median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        core_restore.median, core_restore.p95, core_restore.p99
    );
    println!(
        "  save SIMD (32 regs):      median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        simd_save.median, simd_save.p95, simd_save.p99
    );
    println!(
        "  restore SIMD (32):        median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        simd_restore.median, simd_restore.p95, simd_restore.p99
    );
    println!(
        "  full save + restore:      median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        full_switch.median, full_switch.p95, full_switch.p99
    );
    println!(
        "  warm hvc run:             median {:>8.2?}  p95 {:>8.2?}  p99 {:>8.2?}",
        warm_run.median, warm_run.p95, warm_run.p99
    );
}

fn main() {
    let rounds: usize = std::env::var("BUDWOOD_BENCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_ROUNDS);
    let reported = Vm::max_vcpu_count().expect("query max vCPU count");
    // Declared before `vm` so it outlives the mapping.
    let mut page = AlignedPage::new(&[HVC_0]);
    let vm = Vm::new().expect("create VM");
    // SAFETY: `page` outlives `vm` and is 16 KiB aligned.
    unsafe {
        vm.map(
            page.as_non_null(),
            CODE_IPA,
            HOST_PAGE,
            MemFlags::READ | MemFlags::WRITE | MemFlags::EXEC,
        )
    }
    .expect("map guest page");

    measure_concurrent_limit(&vm, reported);
    measure_create_destroy(&vm, rounds);
    measure_register_switch(&vm, rounds);
}
