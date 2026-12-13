# budwood

Run unmodified AArch64 Linux programs on Apple Silicon Macs, one
Hypervisor.framework VM per process and no guest kernel. The long-term goal
is running Android's userspace (`linker64`, ART) unmodified, so that APKs run
natively on macOS.

The name comes from grafting: budwood is the cutting of the variety you want
to grow, joined onto a sturdy rootstock. Here Android is the budwood and
macOS is the rootstock.

```
$ budwood ./hello
hello from the guest
```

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
owns the whole 48-bit address space and every register. A ~40-instruction EL1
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

1. The guest executes `svc #0` at EL0. The exception goes to the shim's vector, `hvc #8; eret`.
2. The `hvc` exits to the host. The host reads `ESR_EL1` and `x8`/`x0`–`x5`, runs the call, and writes `x0`.
3. The vCPU resumes at `eret` and is back in the program. Nothing else in the guest is saved or restored.

If the host removed or weakened a mapping, it resumes the vCPU at a flush
routine instead, which invalidates the TLB and I-cache before the `eret`.

## Measured cost (M3 Max)

| | Time |
|---|---|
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
- **M1**: files and `/system` image ✅, threads (`clone`) ✅, futexes ✅, signals ✅ (handlers, fault handlers, alternate stacks, `rt_sigtimedwait`, `SA_RESTART` and `restart_syscall`), sleeps ✅, pipes, eventfds, timerfds, `ppoll` and epoll ✅ (level- and edge-triggered, one-shot), Unix domain sockets ✅ (streams, datagrams, sequenced packets, descriptor passing; Android's log messages are printed to stderr as `logcat` lines), `userfaultfd` ✅ (missing-page faults, as signals or waits, which ART's compacting collector uses), shared memory ✅ (`MAP_SHARED` mappings of files and anonymous memory are the host file's own pages, mapped into the VM; `memfd_create` with seals, which ART's JIT uses for its dual-view code cache; `ftruncate`, `pwrite64`). Storage ✅: `fsync` and `fdatasync` (to stable storage, with `F_FULLFSYNC`), `msync`, `fallocate` (allocating, punching holes, zeroing ranges), `flock`, `preadv`/`pwritev` and their `2` variants, `sendfile` and `copy_file_range`.
- **M2**: Binder, graphics (gfxstream), input; a first APK.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to propose and test a change, [SECURITY.md](SECURITY.md) for reporting vulnerabilities and what budwood isolates, and the [code of conduct](CODE_OF_CONDUCT.md).

Bugs and limitations are tracked as GitHub issues; each change lands through a pull request that closes one, and merges once CI passes:

- **Lint**: `rustfmt`, clippy and rustdoc, warnings as errors.
- **Test**: unit tests, and a build of every test and benchmark. Hosted runners have no Hypervisor.framework, so the VM tests (hvf, guest programs, Android) run only where it is available.
- **Guest programs**: every guest test program built and put through clang's static analyzer.
- **Minimum Rust version**: the `rust-version` in `Cargo.toml`.
- **Mutation testing**: the lines a pull request changes in `lx`, with [cargo-mutants](https://mutants.rs); a surviving mutant fails the check. The few mutants no test can tell apart are listed, with the reason, in `.cargo/mutants.toml`.
- **Scripts** (ShellCheck, Ruff), **Dependencies** ([cargo-deny](https://embarkstudios.github.io/cargo-deny/): licences, advisories, sources) and **Dependency review**.
- **Coverage**: at least 80% of the core lines a pull request adds to `lx` covered by unit tests, and **Duplication**: at most 3% of the new lines duplicated ([jscpd](https://github.com/kucherenko/jscpd)). Both follow SonarCloud's default gate, through [`scripts/new_code.py`](scripts/new_code.py); changes under 20 new lines are not gated.
- **Unused dependencies** ([cargo-machete](https://github.com/bnjbvr/cargo-machete)); unused code already fails clippy.
- **CodeQL**: security and quality analysis of the Rust, C, Python and workflows; new errors and high-severity alerts block merging.

Run `scripts/check.sh` on Apple silicon before opening a pull request: it runs the same checks and the VM tests.

## License

Apache-2.0. See [LICENSE](LICENSE).
