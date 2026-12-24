<p align="center"><img src="docs/assets/budwood.svg" width="128" height="128" alt="budwood logo: a line-drawn B with a green bud growing from the top of its stem"></p>

# budwood

[![CI](https://github.com/gonokie/budwood/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/ci.yml)
[![CodeQL](https://github.com/gonokie/budwood/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/gonokie/budwood/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/release/gonokie/budwood?include_prereleases&sort=semver)](https://github.com/gonokie/budwood/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Run Android's userspace on Apple silicon Macs, without an Android or Linux
kernel.** budwood runs AArch64 Linux and Android programs inside a
Hypervisor.framework VM with no guest kernel, implementing Linux system calls
in Rust on the host. The goal is APKs running as ordinary macOS apps and
processes, without booting a virtual phone.

<p align="center"><img src="docs/demo/android.webp" width="320" alt="Android 16 in a macOS window: the app drawer, Settings, this repository's page and Wikipedia in a browser, and the clock"></p>

<p align="center"><sub>Android 16 on budwood, on an M3 Max: Google's emulator image, with no Android
or Linux kernel. Drawn by the Mac's GPU, online through the Mac's network. Driven by
a script; pauses are cut short, nothing is sped up.
<a href="#run-android-in-a-window">Run it yourself</a>.</sub></p>

The name comes from grafting: budwood is the cutting of the variety you want
to grow, joined onto a sturdy rootstock. Here Android is the budwood and
macOS is the rootstock.

## Status

**Alpha**: for trying out and contributing, not yet for everyday app use.
budwood grows one milestone and system call at a time, and today runs:

- **Android 16 in a macOS window**, from Google's emulator image: Zygote,
  `system_server`, SystemUI, the launcher and the image's apps, such as
  Settings, Contacts, Gallery, Clock and a WebView browser;
- Graphics on the Mac's GPU, through [MoltenVK](https://github.com/KhronosGroup/MoltenVK)
  (`--vulkan`), and the mouse and keyboard as Android's touchscreen and keys;
- The internet, with `--network`: TCP and UDP, the Mac's name lookups, and
  Android's `INTERNET` permission, which budwood enforces. A
  [benchmark](docs/design/0003-networking.md#steps) compares its speed with a
  native program's;
- APKs: Android's own installer installs them. A large third-party app starts,
  gets online and reaches its main screen, but ends soon after ([#391](https://github.com/gonokie/budwood/issues/391));
- AArch64 Linux programs, static or position-independent;
- Android's own binaries, unmodified, through Android's dynamic linker
  (`linker64`): `toybox`, `getprop`, and `/system/bin/sh` running scripts and
  pipelines;
- Multiple guest processes (`fork` with copy-on-write, `execve`/`execveat`,
  `wait4`/`waitid`, process groups/sessions, pipes and Unix sockets across
  processes, cross-process `memfd` seals, job control) and >64 guest threads on
  an M:N vCPU worker pool;
- ART (`dalvikvm64`) running DEX files, including its `userfaultfd` compacting
  garbage collector and dual-view JIT (`memfd` seals);
- Binder (`/dev/binder`) and Android's `servicemanager`, with system
  properties that programs set and wait for, so Android's `service` tool
  finds and calls services through it.

Not yet:

- **A Mac window for each app.** Android's whole screen is in one window, with
  its launcher and navigation bar ([#107](https://github.com/gonokie/budwood/issues/107)).
- **An easy way to install an APK.** It takes a script inside Android.
- **Google Play services**, which the image does not have, so apps that need
  them do not work ([#340](https://github.com/gonokie/budwood/issues/340)).
- **Sound, a camera and Wi-Fi.** Apps find no audio device, and a wired
  network rather than Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)).
- **Most third-party apps and games** are untested. Expect many to stop at
  something budwood lacks.

An unimplemented system call stops the program with a message naming it (or
returns `ENOSYS` under `--permissive`). See the [roadmap](#roadmap) and the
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

![budwood running a Linux program, with its system-call trace, then Android 16's toybox, then ART running Java code from a DEX file](docs/demo/demo.gif)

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

## Run Android in a window

This starts all of Android: its services, then the launcher, in a window. It
needs the Android root from [above](#run-androids-programs), MoltenVK, which
draws on the Mac's GPU, and a budwood built from `main`, as the release is
older ([what a build needs](#building-and-testing)):

```sh
brew install molten-vk
cargo build --release -p budwood
codesign --force --sign - --entitlements entitlements.plist target/release/budwood
root=~/android-root
env -i $(sed -n 's/^ *export \([^ ]*\) \(.*\)/\1=\2/p' $root/init.environ.rc $root/data/system/environ/classpath) \
  target/release/budwood --root $root --window --vulkan "$(brew --prefix)/lib/libMoltenVK.dylib" --network \
  --permissive --stdio null --socket zygote --socket usap_pool_primary:seqpacket \
  /system/bin/app_process64 -Xzygote /system/bin --zygote --start-system-server --socket-name=zygote
```

The mouse is a finger: drag up for the app drawer. Escape is Back. Leave out
`--network` to keep Android offline. Close the window or
press Ctrl-C to stop it.

Android keeps its data in the root, so use a copy of it to try something out.
Apps act with your Mac user's permissions, and budwood is
[not a sandbox](SECURITY.md): do not run an APK you do not trust.

## How it compares

| | Runs on | Runs | Kernel in the guest | Linux system calls handled by |
|---|---|---|---|---|
| **budwood** | macOS, Apple silicon | AArch64 Linux and Android programs | None | Rust code on the host, in one Hypervisor.framework VM per guest session |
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
- **Ordinary processes.** Each guest session is one macOS process, which
  Activity Monitor and `kill` see like any other, and its memory is only what
  the guest processes use.

What it gives up:

- **Every system call is written by hand.** Programs that need a call
  budwood lacks stop until it is added; compatibility grows issue by issue.
- **What a kernel brings for free has to be built:** Binder
  ([#8](https://github.com/gonokie/budwood/issues/8)), Android's compositor, a Vulkan driver, input and
  networking have been; sound and Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)) are still to come. See the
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
            prog["<b>EL0: guest processes</b><br/>unmodified AArch64 Linux or Android code<br/>(separate ASID-tagged stage-1 page tables)"]
            shim["<b>EL1: the shim</b><br/>exception vectors forward to EL2 + TLB/I-cache flush"]
            prog -- "system calls, faults" --> shim
        end
        subgraph host["Persistent vCPU worker pool (M:N scheduler)"]
            direction LR
            exits["<b>Scheduler & exit loop</b><br/>crates/budwood"]
            lx["<b>Linux personality</b><br/>crates/lx: kernel, processes, memory,<br/>signals, files, sockets, futexes"]
            exits --> lx
        end
        shim -- "hvc exits to the host" --> exits
        exits -- "registers, resume" --> vm
    end
    lx --> macos["macOS: files, sockets, clocks, threads"]
```
 A small EL1 shim forwards each exception to the host, where Rust code
implements the Linux system call ABI. Multiple guest processes share the VM's
guest RAM and stage-2 windows while isolating virtual memory via separate
16-bit ASID-tagged stage-1 page tables (see
[`docs/design/0001-multiple-processes.md`](docs/design/0001-multiple-processes.md)).
Guest threads are multiplexed M:N onto a pool of persistent vCPU workers so
sleeping threads hold no vCPUs. The design follows
[gVisor's KVM platform](https://gvisor.dev/docs/architecture_guide/platforms/),
[noah](https://github.com/linux-noah/noah),
[elfuse](https://github.com/sysprog21/elfuse) and
[hyper-linux](https://github.com/zw3rk/hyper-linux).

## Layout

| Crate | What it holds |
|---|---|
| `crates/hvf` | Safe bindings to Hypervisor.framework (VM, stage-2 memory, vCPUs) |
| `crates/lx` | The Linux personality: kernel process tree, ASID/PID allocators, guest RAM, page tables, VMAs, ELF loader, initial stack, exception classification, system calls. It never calls the hypervisor, so it is unit-tested and mutation-tested on its own |
| `crates/budwood` | The EL1 shim, M:N vCPU worker scheduler, exit loop, Android property/logd support, and the CLI |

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
scripts/check.sh          # fmt, clippy -D warnings, docs, guest analyzer, all workspace tests
scripts/check.sh --fast   # same checks for budwood/hvf/lx only (skips experiment crates)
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

The path from running a single Linux binary to running Android APKs in native
macOS windows is split into concrete milestones. Each milestone ends with a
verifiable program or workload you can run.

| Milestone | Status | Goal ("done when...") | Tracking |
|---|---|---|---|
| **M0: Proof of concept** | ✅ Done | Static AArch64 binaries, `linker64`, and `dalvikvm64` print from a DEX file | Completed |
| **M1: ART & single-process Linux ABI** | ✅ Done | Unmodified `toybox`, `getprop`, and ART (including compacting GC and JIT) run end to end | Completed |
| **M2a: Processes & scheduling** | ✅ Done | Multi-process `fork`/`execve`/`wait4`, >64 threads, job control, and Android `/system/bin/sh` pipelines work | [Milestone 1](https://github.com/gonokie/budwood/milestone/1) |
| **M2b: Binder** | ✅ Done | `servicemanager` runs and Android's `service` tool finds and calls services through it; guest processes register, call and watch services of their own through `/dev/binder` | [Milestone 2](https://github.com/gonokie/budwood/milestone/2) |
| **M2c: Framework without a screen** | ✅ Goal met | Zygote and `system_server` start, and a first APK runs its `onCreate`. Follow-ups are open | [Milestone 3](https://github.com/gonokie/budwood/milestone/3) |
| **M2d: Screen, input & native windows** | 🚧 In progress | An APK draws into a native macOS window and responds to mouse and keyboard input. Works for Android's whole screen; a window for each app is next | [Milestone 4](https://github.com/gonokie/budwood/milestone/4) |

### Completed milestones

<details>
<summary><strong>M0 &amp; M1: Proof of concept, ART, and single-process Linux ABI (✅ Done)</strong></summary>

- **Execution &amp; loading:** static and PIE AArch64 ELF binaries, Android `linker64`, APEX namespaces, system properties from `build.prop`.
- **Files &amp; storage:** host-backed `--root` filesystem, `fsync`/`fdatasync` (`F_BARRIERFSYNC`: in order, but a power cut can lose the last saves; one `F_FULLFSYNC` as budwood exits), `msync`, `fallocate` (allocate, punch hole, zero range), `flock`, `ftruncate`, `pwrite64`, `preadv`/`pwritev` (`2` variants), `sendfile`, `copy_file_range`.
- **Threads &amp; synchronization:** `clone` threads, futexes (wait, wake, requeue, bitset).
- **Signals:** handlers, fault handlers, alternate stacks, `rt_sigtimedwait`, `SA_RESTART`, `restart_syscall`.
- **I/O &amp; IPC:** sleeps, pipes, `eventfd`, `timerfd`, `ppoll`, `epoll` (level/edge-triggered, one-shot), Unix domain sockets (stream, datagram, seqpacket, `SCM_RIGHTS`), and `logd` messages formatted as `logcat` lines on stderr.
- **Memory &amp; ART runtime support:** `userfaultfd` missing-page faults (for ART's compacting GC), `MAP_SHARED` file and anonymous windows, and `memfd_create` with seals (for ART's dual-view JIT code cache).

</details>

<details>
<summary><strong>M2a: Processes &amp; scheduling (✅ Done)</strong></summary>

- **Address spaces &amp; TLB isolation:** 16-bit ASID-tagged stage-1 page tables and split ASID-scoped TLB vs I-cache flushes ([#102](https://github.com/gonokie/budwood/issues/102)).
- **M:N scheduler:** persistent vCPU worker pool with preemption and shared deadline timer, supporting >64 guest threads ([#37](https://github.com/gonokie/budwood/issues/37)) and cross-vCPU `membarrier` synchronization ([#99](https://github.com/gonokie/budwood/issues/99)).
- **Multiple processes:** `fork` (`clone` without `CLONE_VM`) and `vfork` with copy-on-write, `execve`/`execveat` (including `#!` shebang resolution and `O_CLOEXEC`), `wait4`/`waitid`, `SIGCHLD` and `SA_NOCLDWAIT`, process groups and sessions (`setpgid`, `setsid`), cross-process `kill`, and pipes/Unix sockets crossing processes ([#6](https://github.com/gonokie/budwood/issues/6)).
- **Cross-process `memfd` seals:** seals and live writable `MAP_SHARED` mapping counts shared across `fork`, `SCM_RIGHTS`, and `/proc/self/fd` reopens ([#11](https://github.com/gonokie/budwood/issues/11)).
- **Job control &amp; startup hygiene:** stopping and continuing thread groups on `SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`/`SIGCONT` with `WUNTRACED`/`WSTOPPED`/`WCONTINUED` and `SA_NOCLDSTOP` ([#26](https://github.com/gonokie/budwood/issues/26)), plus stale `/dev/socket` cleanup on rooted startup ([#7](https://github.com/gonokie/budwood/issues/7)).

</details>

<details>
<summary><strong>M2b: Binder (✅ Done)</strong></summary>

- **`/dev/binder`:** `BINDER_VERSION`, `BINDER_SET_MAX_THREADS`, the mmap'd receive buffer, the context manager and looper ([#135](https://github.com/gonokie/budwood/issues/135)); calls, replies and one-way calls ([#136](https://github.com/gonokie/budwood/issues/136)); nodes, handles, reference counts, file descriptors and security contexts ([#137](https://github.com/gonokie/budwood/issues/137)); death notifications ([#138](https://github.com/gonokie/budwood/issues/138)).
- **Android's `servicemanager`:** runs with SELinux shown as present and permissive, and Android's `service` tool lists and finds services through it ([#139](https://github.com/gonokie/budwood/issues/139)).
- **System properties:** Android's property service, so programs set properties and wait for them across processes ([#151](https://github.com/gonokie/budwood/issues/151)), on futexes shared between processes ([#152](https://github.com/gonokie/budwood/issues/152)).
- **Along the way:** `rt_sigsuspend` ([#149](https://github.com/gonokie/budwood/issues/149)) and `getrusage` ([#155](https://github.com/gonokie/budwood/issues/155)) for Android's shell.

</details>

<details open>
<summary><strong>M2c, M2d &amp; networking: what works so far</strong></summary>

- **Android's framework:** Zygote and `system_server` ([#68](https://github.com/gonokie/budwood/issues/68)), with budwood answering for the daemons and hardware a phone would have, and the guest's own users, permissions, capabilities, mounts, control groups and `seccomp` filters.
- **Screen:** a compositor that draws every program's layers in a macOS window at 60 frames a second ([#300](https://github.com/gonokie/budwood/issues/300), [#312](https://github.com/gonokie/budwood/issues/312)), and a Vulkan driver for Android on the Mac's GPU ([#286](https://github.com/gonokie/budwood/issues/286)).
- **Input:** the Mac's mouse and keyboard ([#304](https://github.com/gonokie/budwood/issues/304)).
- **Shared storage:** photos and files, with Android's media service deciding who may open what ([#336](https://github.com/gonokie/budwood/issues/336)).
- **Networking:** sockets, a loopback of the guests' own, name lookups and Android's view of the network ([#376](https://github.com/gonokie/budwood/issues/376), [#377](https://github.com/gonokie/budwood/issues/377), [#378](https://github.com/gonokie/budwood/issues/378), [#379](https://github.com/gonokie/budwood/issues/379)); see [design record 3](docs/design/0003-networking.md).

</details>

### Up next

- Turn the network on by default for Android ([#390](https://github.com/gonokie/budwood/issues/390)).
- Find out why a large third-party app ends once it has its feed ([#391](https://github.com/gonokie/budwood/issues/391)).
- **M2d:** each app in its own macOS window, drawn only when something changes, rather than a virtual phone's screen ([#107](https://github.com/gonokie/budwood/issues/107)).
- **M2c's follow-ups:** a test that builds an APK and runs it ([#69](https://github.com/gonokie/budwood/issues/69)), and starting apps from a saved Zygote, so that one opens in well under a second ([#158](https://github.com/gonokie/budwood/issues/158)).
- **Later:** Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)) and apps that need Google's services ([#340](https://github.com/gonokie/budwood/issues/340)).

### Apple Silicon performance and ergonomics track

Alongside the Android milestones, a separate track targets Apple Silicon
performance and developer ergonomics directly.

Done:

- ✅ **Per-vCPU EL1 register save slot**: the fast system call and fault paths pass guest registers through a per-vCPU slot in guest memory instead of Hypervisor.framework register calls ([#105](https://github.com/gonokie/budwood/issues/105)).
- ✅ **Guest RAM reclamation**: whole free 16 KiB host pages go back to macOS in 1 MiB batches, so the footprint drops when a guest process exits or unmaps memory instead of staying at its peak. VM-mapped guest RAM is counted once in the footprint, not twice ([#106](https://github.com/gonokie/budwood/issues/106)).
- ✅ **Arm64 vDSO**: programs read `CLOCK_MONOTONIC` without leaving the VM ([#104](https://github.com/gonokie/budwood/issues/104)).

Open:

- **Native 16 KiB guest page tables** (`TCR_EL1.TG0 = 16 KiB`) to match Apple Silicon hardware and cut page-table walks ([#103](https://github.com/gonokie/budwood/issues/103)).
- **Direct EROFS and ext4 image mounting** alongside `--root`, removing the need to unpack Android system images ([#108](https://github.com/gonokie/budwood/issues/108)).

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

Run `scripts/check.sh` (or `scripts/check.sh --fast` during iteration) on Apple silicon before opening a pull request: it runs the same checks and the VM tests.

## License

Apache-2.0. See [LICENSE](LICENSE).
