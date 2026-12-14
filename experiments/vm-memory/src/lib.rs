//! Experiment #76: can worker processes, each with its own VM, share guest
//! memory and hand it off copy-on-write, as design C for multiple processes
//! needs (see `docs/design/0001-multiple-processes.md`)?
//!
//! `vm-memory` runs every check and prints a report; `--quick` runs each
//! check smaller. The workers are this program too, started fresh with
//! `posix_spawn` (`vm-memory worker`), never forked.

mod coordinator;
mod guest;
mod mach;
pub mod memory;
mod worker;

/// Runs `vm-memory` with `args`, its arguments after the program name.
pub fn run(args: &[String]) -> Result<(), String> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["worker"] => worker::main(),
        [] => coordinator::main(&coordinator::Sizes::full()),
        ["--quick"] => coordinator::main(&coordinator::Sizes::quick()),
        _ => Err("usage: vm-memory [--quick]".to_owned()),
    }
}
