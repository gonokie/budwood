//! The `budwood` command.

#![allow(clippy::print_stdout, reason = "--help and --version print to stdout")]

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::process::ExitCode;

use budwood::cli::{self, Command};
use budwood::machine::{self, Outcome};
use lx::loader::{AuxInfo, Exec};

/// Exit status when budwood itself fails, as `env` and `timeout` use.
const EXIT_RUNTIME_ERROR: u8 = 125;
/// Exit status for usage errors.
const EXIT_USAGE: u8 = 2;
/// `AT_HWCAP` bits for FP and Advanced SIMD, which every Apple Silicon CPU
/// has. Finer feature reporting arrives with dynamically linked programs.
const HWCAP_FP_ASIMD: u64 = 0b11;

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Command::Run {
            config,
            program,
            args,
        }) => run(&config, &program, &args),
        Ok(Command::Help) => {
            println!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("budwood {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("budwood: {message}\n\n{}", cli::USAGE);
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn run(config: &machine::Config, program: &OsString, args: &[OsString]) -> ExitCode {
    let image = match std::fs::read(program) {
        Ok(image) => image,
        Err(e) => {
            eprintln!("budwood: cannot read {}: {e}", program.to_string_lossy());
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
    };
    let args: Vec<Vec<u8>> = args.iter().map(|a| a.as_bytes().to_vec()).collect();
    let env: Vec<Vec<u8>> = std::env::vars_os()
        .map(|(key, value)| [key.as_bytes(), b"=", value.as_bytes()].concat())
        .collect();
    let mut random = [0u8; 16];
    // SAFETY: `random` is valid for 16 bytes, within getentropy's limit.
    if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
        eprintln!(
            "budwood: getentropy failed: {}",
            std::io::Error::last_os_error()
        );
        return ExitCode::from(EXIT_RUNTIME_ERROR);
    }
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    // SAFETY: getgid has no preconditions.
    let gid = unsafe { libc::getgid() };
    let exec = Exec {
        image: &image,
        path: program.as_bytes(),
        args: &args,
        env: &env,
        aux: AuxInfo {
            uid,
            gid,
            hwcap: HWCAP_FP_ASIMD,
        },
        random,
    };
    match machine::run(config, &exec) {
        Ok(Outcome::Exited(status)) => ExitCode::from(status),
        Ok(Outcome::Signaled { signal, detail }) => {
            eprintln!("budwood: program killed by {signal}: {detail}");
            ExitCode::from(128 + signal.number())
        }
        Err(e) => {
            eprintln!("budwood: {e}");
            ExitCode::from(EXIT_RUNTIME_ERROR)
        }
    }
}
