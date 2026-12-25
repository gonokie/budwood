# Roadmap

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
| **M2d: Screen, input & native windows** | 🚧 In progress | An APK draws into a native macOS window and responds to mouse and keyboard input. Works for Android's whole screen, and for apps in windows of their own and as Mac apps | [Milestone 4](https://github.com/gonokie/budwood/milestone/4) |

## Completed milestones

<details>
<summary><strong>M0 &amp; M1: Proof of concept, ART, and single-process Linux ABI (✅ Done)</strong></summary>

- **Execution &amp; loading:** static and PIE AArch64 ELF binaries, Android `linker64`, APEX namespaces, system properties from `build.prop`.
- **Files &amp; storage:** host-backed `--root` filesystem, `fsync`/`fdatasync` (`F_BARRIERFSYNC`: in order, but a power cut can lose the last saves; one `F_FULLFSYNC` as budwood exits), `msync`, `fallocate` (allocate, punch hole, zero range), `flock`, `ftruncate`, `pwrite64`, `preadv`/`pwritev` (`2` variants), `sendfile`, `copy_file_range`.
- **Threads &amp; synchronization:** `clone` threads, futexes (wait, wake, requeue, bitset, owned).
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
- **Apps as Mac apps:** a window for each app ([#427](https://github.com/gonokie/budwood/issues/427)), with no phone around it ([#428](https://github.com/gonokie/budwood/issues/428)), and Mac apps made of them ([#436](https://github.com/gonokie/budwood/issues/436)) that share one Android ([#438](https://github.com/gonokie/budwood/issues/438)), in windows of the shape each wants ([#454](https://github.com/gonokie/budwood/issues/454)).
- **An engine for other programs:** `budwood::desk` shows, opens and installs apps ([#439](https://github.com/gonokie/budwood/issues/439)) and says what each may do ([#452](https://github.com/gonokie/budwood/issues/452)), and `budwood::prepare` sets Android up ([#450](https://github.com/gonokie/budwood/issues/450)).
- **Input:** the Mac's mouse and keyboard ([#304](https://github.com/gonokie/budwood/issues/304)), and the trackpad's gestures ([#414](https://github.com/gonokie/budwood/issues/414)).
- **Sound:** what apps play ([#410](https://github.com/gonokie/budwood/issues/410)).
- **Shared storage:** photos and files, with Android's media service deciding who may open what ([#336](https://github.com/gonokie/budwood/issues/336)).
- **Networking:** sockets, a loopback of the guests' own, name lookups and Android's view of the network ([#376](https://github.com/gonokie/budwood/issues/376), [#377](https://github.com/gonokie/budwood/issues/377), [#378](https://github.com/gonokie/budwood/issues/378), [#379](https://github.com/gonokie/budwood/issues/379)); see [design record 3](design/0003-networking.md).

</details>

## Up next

- **The budwood app:** a Mac app, for people who do not use a terminal, that sets Android up, installs tested apps and manages what they may do. It is in development, and [not open source](../README.md#two-ways-to-use-it).
- **M2d:** Rotate for apps' windows ([#456](https://github.com/gonokie/budwood/issues/456)), copy and paste with the Mac, and close to no work while nothing moves ([#107](https://github.com/gonokie/budwood/issues/107)).
- **M2c's follow-ups:** a test that builds an APK and runs it ([#69](https://github.com/gonokie/budwood/issues/69)), and starting apps from a saved Zygote, so that one opens in well under a second ([#158](https://github.com/gonokie/budwood/issues/158)).
- **Later:** Wi-Fi ([#285](https://github.com/gonokie/budwood/issues/285)) and apps that need Google's services ([#340](https://github.com/gonokie/budwood/issues/340)).

## Apple Silicon performance and ergonomics track

Alongside the Android milestones, a separate track targets Apple Silicon
performance and developer ergonomics directly.

Done:

- ✅ **Per-vCPU EL1 register save slot**: the fast system call and fault paths pass guest registers through a per-vCPU slot in guest memory instead of Hypervisor.framework register calls ([#105](https://github.com/gonokie/budwood/issues/105)).
- ✅ **Guest RAM reclamation**: whole free 16 KiB host pages go back to macOS in 1 MiB batches, so the footprint drops when a guest process exits or unmaps memory instead of staying at its peak. VM-mapped guest RAM is counted once in the footprint, not twice ([#106](https://github.com/gonokie/budwood/issues/106)).
- ✅ **Arm64 vDSO**: programs read `CLOCK_MONOTONIC` without leaving the VM ([#104](https://github.com/gonokie/budwood/issues/104)).

Open:

- **Native 16 KiB guest page tables** (`TCR_EL1.TG0 = 16 KiB`) to match Apple Silicon hardware and cut page-table walks ([#103](https://github.com/gonokie/budwood/issues/103)).
- **Direct EROFS and ext4 image mounting** alongside `--root`, removing the need to unpack Android system images ([#108](https://github.com/gonokie/budwood/issues/108)).
