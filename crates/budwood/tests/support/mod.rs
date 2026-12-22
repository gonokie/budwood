//! Shared by the integration tests and the benchmark: building guest
//! programs and running them under a signed `budwood`.

#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test target uses a different subset"
)]

pub mod dex;

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How to link a guest program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// A static executable at a fixed address (ET_EXEC).
    Static,
    /// A position-independent executable without an interpreter (ET_DYN),
    /// loaded at a randomised-style bias. Guests must not need relocations.
    Pie,
}

const GUEST_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/guest");
const DEFAULT_CC: &str = "/opt/homebrew/opt/llvm/bin/clang";
const DEFAULT_LD: &str = "/opt/homebrew/opt/lld/bin/ld.lld";

fn tool(var: &str, default: &str) -> PathBuf {
    let path = std::env::var_os(var).map_or_else(|| PathBuf::from(default), PathBuf::from);
    assert!(
        path.exists(),
        "{} not found; install it (brew install llvm lld) or set {var} to a clang/ld.lld that targets aarch64 Linux",
        path.display()
    );
    path
}

fn check(what: &str, output: &Output) {
    assert!(
        output.status.success(),
        "{what} failed ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Compiles and links `tests/guest/<name>.c`, returning the executable.
/// Each is built once per process, one at a time, so tests can call this
/// freely: linking again would take the file from under a test running it.
pub fn guest(name: &str, link: Link) -> PathBuf {
    static BUILT: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
    let mut built = BUILT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let out_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("guest");
    std::fs::create_dir_all(&out_dir).expect("create guest output directory");
    let suffix = match link {
        Link::Static => "",
        Link::Pie => "-pie",
    };
    let exe = out_dir.join(format!("{name}{suffix}"));
    if built.contains(&exe) {
        return exe;
    }
    let object = out_dir.join(format!("{name}{suffix}.o"));
    let source = Path::new(GUEST_DIR).join(format!("{name}.c"));

    let pic = match link {
        Link::Static => "-fno-pic",
        Link::Pie => "-fPIE",
    };
    let compile = Command::new(tool("BUDWOOD_GUEST_CC", DEFAULT_CC))
        .args([
            "--target=aarch64-linux-gnu",
            "-std=c11",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
        ])
        .args([
            "-ffreestanding",
            "-nostdlib",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
        ])
        .args(["-ffixed-x18", pic, "-c", "-o"])
        .arg(&object)
        .arg(&source)
        .output()
        .expect("run the guest C compiler");
    check(&format!("compiling {}", source.display()), &compile);

    let mut ld = Command::new(tool("BUDWOOD_GUEST_LD", DEFAULT_LD));
    match link {
        Link::Static => ld.arg("-static"),
        Link::Pie => ld.args(["-pie", "--no-dynamic-linker", "-z", "text"]),
    };
    let linked = ld
        .args(["-e", "_start", "-o"])
        .arg(&exe)
        .arg(&object)
        .output()
        .expect("run the guest linker");
    check(&format!("linking {name}"), &linked);
    built.insert(exe.clone());
    exe
}

/// Compiles `tests/guest/android/<name>.c` and links it to the libraries
/// at `libraries` in `root`, as the NDK would, into the file `exe`.
pub fn android_guest(root: &Path, name: &str, libraries: &[&str], exe: &Path) {
    let object = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.android.o"));
    let source = Path::new(GUEST_DIR).join(format!("android/{name}.c"));
    let compile = Command::new(tool("BUDWOOD_GUEST_CC", DEFAULT_CC))
        .args(["--target=aarch64-linux-android36", "-std=c11", "-O2"])
        .args(["-Wall", "-Wextra", "-Werror", "-ffreestanding", "-nostdlib"])
        .args(["-fno-stack-protector", "-fPIE", "-c", "-o"])
        .arg(&object)
        .arg(&source)
        .output()
        .expect("run the guest C compiler");
    check(&format!("compiling {}", source.display()), &compile);
    let linked = Command::new(tool("BUDWOOD_GUEST_LD", DEFAULT_LD))
        .args(["-pie", "--dynamic-linker", "/system/bin/linker64"])
        .args(["--allow-shlib-undefined", "-e", "_start", "-o"])
        .arg(exe)
        .arg(&object)
        .args(libraries.iter().map(|library| root.join(library)))
        .output()
        .expect("run the guest linker");
    check(&format!("linking {name}"), &linked);
}

/// The `budwood` binary, ad-hoc signed with the hypervisor entitlement.
pub fn budwood() -> &'static Path {
    static SIGNED: OnceLock<PathBuf> = OnceLock::new();
    SIGNED.get_or_init(|| {
        let exe = PathBuf::from(env!("CARGO_BIN_EXE_budwood"));
        let entitlements = concat!(env!("CARGO_MANIFEST_DIR"), "/../../entitlements.plist");
        let output = Command::new("codesign")
            .args(["--force", "--sign", "-", "--entitlements", entitlements])
            .arg(&exe)
            .output()
            .expect("run codesign");
        check("codesign", &output);
        exe
    })
}

/// The result of one `budwood` invocation.
#[derive(Debug)]
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `budwood [options] <program> [args]`.
pub fn run(options: &[&str], program: &Path, args: &[&str]) -> Run {
    run_with(options, program, args, |_| {})
}

/// Like [`run`], with a chance to adjust the command (environment, say).
pub fn run_with(
    options: &[&str],
    program: &Path,
    args: &[&str],
    adjust: impl FnOnce(&mut Command),
) -> Run {
    let mut command = Command::new(budwood());
    command
        .args(options)
        .arg(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    adjust(&mut command);
    let mut child = command.spawn().expect("spawn budwood");
    // Drain both pipes concurrently so a chatty guest cannot block on a full
    // pipe while we wait for it.
    let stdout = drain(child.stdout.take().expect("piped stdout"));
    let stderr = drain(child.stderr.take().expect("piped stderr"));

    let deadline = Instant::now() + timeout();
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for budwood") {
            break status;
        }
        if Instant::now() >= deadline {
            // Best effort: the child may exit between the check and the kill.
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "budwood {options:?} {} {args:?} did not finish within {:?}",
                program.display(),
                timeout()
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    Run {
        code: status
            .code()
            .expect("budwood exited normally, not by a host signal"),
        stdout: String::from_utf8(stdout.join().expect("stdout reader")).expect("UTF-8 stdout"),
        stderr: String::from_utf8(stderr.join().expect("stderr reader")).expect("UTF-8 stderr"),
    }
}

/// How long one guest may run: `BUDWOOD_TEST_TIMEOUT` seconds, default 60.
fn timeout() -> Duration {
    let seconds = std::env::var("BUDWOOD_TEST_TIMEOUT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60);
    Duration::from_secs(seconds)
}

fn drain(mut pipe: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("read budwood output");
        bytes
    })
}

impl Run {
    /// Asserts a clean exit with status 0.
    #[track_caller]
    pub fn success(self) -> Self {
        assert_eq!(
            self.code, 0,
            "expected success\nstdout: {}\nstderr: {}",
            self.stdout, self.stderr
        );
        self
    }
}
