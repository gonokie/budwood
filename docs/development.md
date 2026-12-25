# Development

How to build and test budwood. [CONTRIBUTING.md](../CONTRIBUTING.md) says how to
propose a change, and what CI checks.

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
- `crates/budwood/tests/android.rs` runs unmodified Android programs from an Android root filesystem: `toybox` through the dynamic linker, and ART running DEX files the test writes itself, including one that makes ART's compacting collector run. The root is not in the repository, so these tests run only when `BUDWOOD_ANDROID_ROOT` points at one (an arm64 system image with its APEXes unpacked under `/apex`); otherwise they skip. `budwood --prepare DIR` makes one; see [Run Android](android.md#build-an-android-root). Use a copy that you do not use otherwise. Those that draw need MoltenVK, from Homebrew or where `BUDWOOD_VULKAN` says.
