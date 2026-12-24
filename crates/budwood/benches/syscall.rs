//! M0's go/no-go measurement: the round-trip cost of one guest system call
//! and one demand-paging fault, next to a native macOS system call.
//!
//! Run with `cargo bench -p budwood`. Set `BUDWOOD_BENCH_ITERATIONS` to change
//! the iteration count (default 200000).

#![allow(clippy::print_stdout, reason = "the report is the benchmark's output")]

#[path = "../tests/support/mod.rs"]
mod support;

use std::time::Instant;

fn native_getppid_ns(iterations: u32) -> f64 {
    for _ in 0..1000 {
        // SAFETY: getppid has no preconditions.
        std::hint::black_box(unsafe { libc::getppid() });
    }
    let start = Instant::now();
    for _ in 0..iterations {
        // SAFETY: as above.
        std::hint::black_box(unsafe { libc::getppid() });
    }
    start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations)
}

fn field(stdout: &str, name: &str) -> f64 {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no {name} in benchmark output:\n{stdout}"))
}

fn main() {
    let iterations: u32 = std::env::var("BUDWOOD_BENCH_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let exe = support::guest("bench", support::Link::Static);
    let iterations_arg = iterations.to_string();
    // Enough RAM for one page per iteration plus page tables.
    let memory_mib = ((u64::from(iterations) * 4096 * 2) >> 20)
        .max(64)
        .to_string();
    let run = support::run(&["--memory", &memory_mib], &exe, &[&iterations_arg]).success();

    let guest_syscall = field(&run.stdout, "syscall_ns");
    let guest_clock = field(&run.stdout, "clock_ns");
    let guest_fault = field(&run.stdout, "fault_ns");
    let native = native_getppid_ns(iterations);
    println!("iterations:                {iterations}");
    println!("native macOS getppid:      {native:8.1} ns");
    println!(
        "guest getppid round trip:  {guest_syscall:8.1} ns  ({:.1}x native)",
        guest_syscall / native
    );
    println!("guest vDSO clock_gettime:  {guest_clock:8.1} ns");
    println!("guest page fault:          {guest_fault:8.1} ns");
}
