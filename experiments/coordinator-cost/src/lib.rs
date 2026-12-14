//! Experiment #77: what does a coordinator cost? In design C for multiple
//! processes (see `docs/design/0001-multiple-processes.md`), operations on
//! kernel objects that processes share go through a coordinator process.
//! This measures pipe, futex and Binder-style round trips through one,
//! over a Unix socket and over shared memory, against the same operations
//! in one process.
//!
//! `coordinator-cost` runs every measurement and prints a report;
//! `--quick` runs fewer rounds. The workers are this program too, started
//! fresh (`coordinator-cost worker ...`).

mod bench;
mod objects;
mod transport;

/// Runs `coordinator-cost` with `args`, its arguments after the program
/// name.
pub fn run(args: &[String]) -> Result<(), String> {
    match args.split_first() {
        Some((first, rest)) if first == "worker" => bench::worker(rest),
        None => bench::main(bench::Rounds {
            timed: 20_000,
            warmup: 2_000,
        }),
        Some((first, [])) if first == "--quick" => bench::main(bench::Rounds {
            timed: 300,
            warmup: 30,
        }),
        _ => Err("usage: coordinator-cost [--quick]".to_owned()),
    }
}
