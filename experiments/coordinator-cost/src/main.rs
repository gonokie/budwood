//! `coordinator-cost`: see the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match coordinator_cost::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("coordinator-cost: {why}");
            ExitCode::FAILURE
        }
    }
}
