<p align="center"><img src="docs/assets/budwood.svg" width="128" height="128" alt="budwood logo: a line-drawn B with a green bud growing from the top of its stem"></p>

# budwood

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Run Android's userspace on Apple silicon Macs, without an Android or Linux
kernel.** budwood gives each Linux program a Hypervisor.framework VM of its
own, with no kernel inside, and implements the Linux system calls in Rust on
the host. The goal is APKs that run as ordinary macOS processes.

![budwood running a Linux program, with its system-call trace, then Android 16's toybox, then ART running Java code from a DEX file](docs/demo/demo.gif)

<sub>Recorded with [VHS](https://github.com/charmbracelet/vhs) from
[`docs/demo/demo.tape`](docs/demo/demo.tape); the Android programs come from
Google's Android 16 emulator image, unmodified. Run them yourself with
[the commands below](#run-androids-programs).</sub>

The name comes from grafting: budwood is the cutting of the variety you want
to grow, joined onto a sturdy rootstock. Here Android is the budwood and
macOS is the rootstock.

## Status

**Alpha**: for trying out and contributing, not yet for real use. budwood
grows one system call at a time, and today runs:

- AArch64 Linux programs, static or position-independent;
- Android's own programs, unmodified, through Android's dynamic linker
  (`linker64`), such as `toybox`;
- ART (`dalvikvm64`) running DEX files, including its compacting garbage
  collector.

Not yet: APKs, Binder, graphics, input, networking, and more than one
process (`fork`, `execve`). An unimplemented system call stops the program
with a message naming it. See the [roadmap](#roadmap) and the
[open issues](https://github.com/gonokie/budwood/issues).

## Install

On an Apple silicon Mac, with [Homebrew](https://brew.sh):

```
brew install gonokie/tap/budwood
```

The formula builds budwood from source and signs it with the
hypervisor entitlement. Each [release](https://github.com/gonokie/budwood/releases)
also has a signed binary for `aarch64-apple-darwin`, a SHA-256 checksum, and
a build provenance attestation:

```
gh attestation verify budwood-*-aarch64-apple-darwin.tar.gz --repo gonokie/budwood
```

The binary is signed ad hoc, not notarized. Download it with `curl` or
`gh release download`: macOS blocks a copy downloaded in a browser. To build
from source, see [Building and testing](#building-and-testing).

## Run Android's programs

budwood runs Android's own binaries straight from a system image. With
budwood [installed](#install), build an Android root: Android 16's files,
unpacked the way a device presents them, with the setup init does at boot
(which runs under budwood). The script downloads Google's arm64 emulator
image (810 MB, checked against its SHA-1) and unpacks it to about 1.4 GB:

```sh
brew install sevenzip e2fsprogs erofs-utils
git clone https://github.com/gonokie/budwood && cd budwood
scripts/android-rootfs.py ~/android-root
```

Every command below runs from the `budwood` checkout.

### linker64: Android's dynamic linker

`linker64` loads every Android program and its libraries, from `/system` and
from the APEX modules under `/apex`, following the namespaces in
`/linkerconfig`.

![linker64 listing toybox's libraries, then loading toybox itself](docs/demo/linker64.gif)

```sh
budwood --root ~/android-root /system/bin/linker64 --list /system/bin/toybox
budwood --root ~/android-root /system/bin/linker64 /system/bin/toybox echo hello from linker64
```

### toybox and other system tools

`toybox` is Android's command-line toolbox. `getprop` reads Android's system
properties, which budwood serves from the image's `build.prop` files.

![toybox running uname, ls and sha256sum, then getprop reading system properties](docs/demo/toybox.gif)

```sh
budwood --root ~/android-root /system/bin/toybox uname -a
budwood --root ~/android-root /system/bin/toybox ls /apex | head -5
budwood --root ~/android-root /system/bin/toybox sha256sum /system/build.prop
budwood --root ~/android-root /system/bin/getprop ro.build.version.release
budwood --root ~/android-root /system/bin/getprop ro.product.cpu.abi
```

### dalvikvm64: ART running Java

ART, Android's Java runtime, runs a DEX file: compiled Java, as in an APK.
[`docs/demo/Hello.dex`](docs/demo/Hello.dex) is a 676-byte class whose `main`
prints a line; a test checks it against the generator the tests use. ART
needs the environment init gives every program (`BOOTCLASSPATH` and the
others), which the `export` line reads from the root.

![ART running Hello.dex and printing "Hello from Java, running on budwood"](docs/demo/dalvikvm64.gif)

```sh
cp docs/demo/Hello.dex ~/android-root/data/local/tmp/
export $(sed -n 's/^ *export \([^ ]*\) \(.*\)/\1=\2/p' ~/android-root/init.environ.rc ~/android-root/data/system/environ/classpath)
time budwood --root ~/android-root /apex/com.android.art/bin/dalvikvm64 -cp /data/local/tmp/Hello.dex Hello 2>/dev/null
```

ART logs its start-up to standard error, which `2>/dev/null` hides; leave it
off to see it. `time` shows how long the whole run takes, VM and ART
start-up included. Each recording is made with
[VHS](https://github.com/charmbracelet/vhs) from the `.tape` file of the same
name in [`docs/demo`](docs/demo), typing exactly these commands.

## How it compares

| | Runs on | Runs | Kernel in the guest | Linux system calls handled by |
|---|---|---|---|---|
| **budwood** | macOS, Apple silicon | AArch64 Linux and Android programs | None | Rust code on the host, one VM per program |
| [Android Emulator](https://developer.android.com/studio/run/emulator) | macOS, Linux, Windows | A whole Android device | Android's Linux kernel | The guest kernel, in a QEMU-based VM |
| [Waydroid](https://waydro.id) | Linux | A whole Android system, in a container | None: the host's | The host's Linux kernel, with Binder enabled |
| [Lima](https://lima-vm.io), [UTM](https://mac.getutm.app), [OrbStack](https://orbstack.dev) | macOS | A Linux distribution | Linux | The guest kernel, in a VM |
| [WSL 1](https://learn.microsoft.com/windows/wsl/compare-versions) | Windows | Linux programs | None | The Windows kernel |
| [gVisor](https://gvisor.dev) | Linux | Linux containers, sandboxed | None | gVisor's Sentry, a kernel in user space, written in Go |
| [noah](https://github.com/linux-noah/noah) | macOS, Intel | x86-64 Linux programs | None | The host process, through Hypervisor.framework |

What budwood's approach gives:

- **No system to boot.** A program starts straight away: creating the VM,
  loading a static program and running it to exit takes about 6 ms on an
  M3 Max.
- **The Mac's own files.** Programs see a host directory (`--root`) as `/`,
  with no disk image to build or keep in sync.
- **Ordinary processes.** Each program is one macOS process, which Activity
  Monitor and `kill` see like any other, and its memory is only what the
  program itself uses.

What it gives up:

- **Every system call is written by hand.** Programs that need a call
  budwood lacks stop until it is added; compatibility grows issue by issue.
- **What a kernel brings for free has to be built:** Binder, graphics and
  input, networking (#1) and multiple processes (#6); see the
  [roadmap](#roadmap).
- **It is not a sandbox.** Programs act with your permissions; see
  [SECURITY.md](SECURITY.md).

## Why a hypervisor and no kernel

Android's userspace collides with macOS in four ways that cannot be patched
around in a native process:

| Linux/Android needs | macOS native process |
|---|---|
| Memory below 4 GiB (ART's compressed references) | `__PAGEZERO` reserves it; shrinking it gets the process killed |
| `TPIDR_EL0` as the thread pointer | The kernel resets it on context switch |
| `x18` (shadow call stack) | Reserved by the platform ABI |
| `svc #0` with Linux numbers | Traps into XNU |

Inside a VM, the program runs at EL0 with its own stage-1 page tables, so it
owns the whole 48-bit address space and every register.

```mermaid
flowchart TB
    subgraph proc["One macOS process: budwood"]
        direction TB
        subgraph vm["A Hypervisor.framework VM, with no kernel inside"]
            direction LR
            prog["<b>EL0: the program</b><br/>unmodified AArch64 Linux or Android code"]
            shim["<b>EL1: the shim</b><br/>every exception vector is hvc, then eret"]
            prog -- "system calls, faults" --> shim
        end
        subgraph host["Host threads: one per guest thread, each running a vCPU"]
            direction LR
            exits["<b>Exit loop</b><br/>crates/budwood"]
            lx["<b>Linux personality</b><br/>crates/lx: system calls, memory,<br/>signals, files, futexes"]
            exits --> lx
        end
        shim -- "hvc exits to the host" --> exits
        exits -- "registers, resume" --> vm
    end
    lx --> macos["macOS: files, sockets, clocks, threads"]
```
 A ~40-instruction EL1
shim forwards each exception to the host, where Rust code implements the
Linux system call ABI. The design follows
[gVisor's KVM platform](https://gvisor.dev/docs/architecture_guide/platforms/),
[noah](https://github.com/linux-noah/noah),
[elfuse](https://github.com/sysprog21/elfuse) and
[hyper-linux](https://github.com/zw3rk/hyper-linux).

## Layout

| Crate | What it holds |
|---|---|
| `crates/hvf` | Safe bindings to Hypervisor.framework (VM, memory, vCPU) |
| `crates/lx` | The Linux personality: guest RAM, page tables, VMAs, ELF loader, initial stack, exception classification, system calls. It never calls the hypervisor, so it is unit-tested on its own |
| `crates/budwood` | The EL1 shim, vCPU setup, the exit loop and the CLI |

How a system call works:

```mermaid
sequenceDiagram
    participant P as Program (EL0)
    participant S as Shim (EL1)
    participant H as Host thread
    participant L as crates/lx
    P->>S: svc: number in x8, arguments in x0 to x5
    S->>H: hvc stops the vCPU
    H->>L: ESR_EL1 and the registers
    Note over L: runs the call under the process lock, which a sleeping call releases
    L-->>H: result
    H->>S: writes x0, resumes the vCPU
    S->>P: eret, just past the svc
```

1. The guest executes `svc #0` at EL0. The exception goes to the shim's vector, `hvc #8; eret`.
2. The `hvc` exits to the host. The host reads `ESR_EL1` and `x8`/`x0`–`x5`, runs the call, and writes `x0`.
3. The vCPU resumes at `eret` and is back in the program. Nothing else in the guest is saved or restored.

If the host removed or weakened a mapping, it resumes the vCPU at a flush
routine instead, which invalidates the TLB and I-cache before the `eret`.

## Measured cost (M3 Max)

| | Time |
|---|---|
| Start a static program and run it to exit, VM included | ~6 ms |
| Native macOS `getppid` | ~78 ns |
| Guest `getppid` round trip | ~0.82 µs |
| Guest demand-paging fault | ~1.26 µs |

Run `cargo bench -p budwood` to measure on your machine.

## Building and testing

Requirements:
- An Apple Silicon Mac.
- Rust 1.88 or newer.
- For the guest test programs, `brew install llvm lld`. To use other tools, set `BUDWOOD_GUEST_CC` and `BUDWOOD_GUEST_LD`.

```
scripts/check.sh          # fmt, clippy -D warnings, all tests
cargo run -- [--trace] [--permissive] [--memory MIB] <program> [args...]
```

Signing:
- Hypervisor.framework requires the `com.apple.security.hypervisor` entitlement.
- `cargo run` and `cargo test` ad-hoc sign binaries automatically through `scripts/codesign-run.sh`.
- A binary built some other way needs `codesign --sign - --entitlements entitlements.plist <binary>`.

Unimplemented system calls stop the program with a clear message (strict
mode). `--permissive` returns `ENOSYS` for them instead and warns once per
call.

Tests:
- `crates/budwood/tests/guest/` holds small freestanding C programs. Each one checks one behaviour against Linux semantics: startup state, register preservation across syscalls and faults, memory management, the low 4 GiB, faults turning into signals, and so on.
- `crates/budwood/tests/guests.rs` runs each of them under `budwood`.
- `crates/budwood/tests/android.rs` runs unmodified Android programs from an Android root filesystem: `toybox` through the dynamic linker, and ART running DEX files the test writes itself, including one that makes ART's compacting collector run. The root is not in the repository, so these tests run only when `BUDWOOD_ANDROID_ROOT` points at one (an arm64 system image with its APEXes unpacked under `/apex`); otherwise they skip.

## Roadmap

- **M0**:
  1. ✅ Run static AArch64 Linux programs and measure the syscall round trip.
  2. ✅ Run Android's `linker64` and `dalvikvm64` unmodified, logging every system call.
  3. ✅ Print "hello" from a DEX file.
- **M1** ✅: the system calls Android's runtime needs, listed below.
- **M2**: Android's framework and a first APK, in four steps, each ending
  with something you can run:
  - [**M2a: Processes**](https://github.com/gonokie/budwood/milestone/1):
    `fork`, `execve` and `wait4`, more than 64 threads, job control. Done
    when Android's `sh` runs scripts and pipelines.
  - [**M2b: Binder**](https://github.com/gonokie/budwood/milestone/2):
    Android's inter-process messaging. Done when `servicemanager` runs and
    two processes talk through it.
  - [**M2c: Framework without a screen**](https://github.com/gonokie/budwood/milestone/3):
    Zygote and `system_server` start, and a first APK runs its `onCreate`.
  - [**M2d: Screen and input**](https://github.com/gonokie/budwood/milestone/4):
    graphics through gfxstream, and input. Done when an APK draws a window
    on the Mac and responds to clicks.

### What M1 implements

- **Files** and Android's `/system` image.
- **Threads** (`clone`) and **futexes**.
- **Signals:** handlers, fault handlers, alternate stacks,
  `rt_sigtimedwait`, `SA_RESTART` and `restart_syscall`.
- **Sleeps, pipes, eventfds, timerfds**, `ppoll`, and **epoll**
  (level- and edge-triggered, one-shot).
- **Unix domain sockets:** streams, datagrams, sequenced packets and
  descriptor passing. Android's log messages are printed to stderr as
  `logcat` lines.
- **`userfaultfd`:** missing-page faults, as signals or waits, which ART's
  compacting collector uses.
- **Shared memory:** `MAP_SHARED` mappings of files and anonymous memory are
  the host file's own pages, mapped into the VM. `memfd_create` with seals,
  which ART's JIT uses for its dual-view code cache.
- **Storage:** `fsync` and `fdatasync` (to stable storage, with
  `F_FULLFSYNC`), `msync`, `fallocate` (allocating, punching holes, zeroing
  ranges), `flock`, `ftruncate`, `pwrite64`, `preadv`/`pwritev` and their
  `2` variants, `sendfile` and `copy_file_range`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose and test a change, [SECURITY.md](SECURITY.md) for reporting vulnerabilities and what budwood isolates, and the [code of conduct](CODE_OF_CONDUCT.md).

Bugs and limitations are tracked as GitHub issues; each change lands through a pull request that closes one, and merges once CI passes:

- **Lint**: `rustfmt`, clippy and rustdoc, warnings as errors.
- **Test**: unit tests, run once under coverage; at least 80% of the core lines a pull request adds to `lx` must be covered. Then a build of every test and benchmark, and a check with the minimum Rust version (the `rust-version` in `Cargo.toml`). Hosted runners have no Hypervisor.framework, so the VM tests (hvf, guest programs, Android) run only where it is available.
- **Guest programs**: every guest test program built and put through clang's static analyzer.
- **Mutation testing**: the lines a pull request changes in `lx`, with [cargo-mutants](https://mutants.rs); a surviving mutant fails the check. The few mutants no test can tell apart are listed, with the reason, in `.cargo/mutants.toml`.
- **Scripts** (ShellCheck, Ruff), **Dependencies** ([cargo-deny](https://embarkstudios.github.io/cargo-deny/): licences, advisories, sources) and **Dependency review**.
- **Duplication**: at most 3% of the new lines duplicated ([jscpd](https://github.com/kucherenko/jscpd)). This and the coverage gate follow SonarCloud's default gate, through [`scripts/new_code.py`](scripts/new_code.py); changes under 20 new lines are not gated.
- **Unused dependencies** ([cargo-machete](https://github.com/bnjbvr/cargo-machete)); unused code already fails clippy.
- **CodeQL**: security and quality analysis of the Rust, C, Python and workflows; new errors and high-severity alerts block merging.

Run `scripts/check.sh` on Apple silicon before opening a pull request: it runs the same checks and the VM tests.

## License

Apache-2.0. See [LICENSE](LICENSE).
