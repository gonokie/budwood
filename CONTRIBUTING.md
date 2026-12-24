# Contributing to budwood

Thank you for helping. budwood runs Linux and Android programs on Apple
silicon by implementing the Linux system calls itself, so most work is one of
these:

- making a system call behave as Linux does;
- finding a program that budwood runs differently from Linux.

By taking part you agree to follow the [code of conduct](CODE_OF_CONDUCT.md).
Report security problems privately, as [SECURITY.md](SECURITY.md) describes,
not in an issue.

## Start with an issue

Every change starts as an issue, and every pull request closes one:

- **Bug**: budwood does something Linux would not. Use the *Bug* template,
  with the program (or a minimal guest program), what happened, and what Linux
  does.
- **Limitation**: something budwood does not do yet, such as a system call,
  flag or device. Use the *Limitation* template.

For anything larger than a fix, say how you plan to do it in the issue
before writing much code, so the approach can be agreed first.

## Setting up

You need:

- an Apple silicon Mac (the VM tests need Hypervisor.framework);
- Rust 1.88 or newer;
- `brew install llvm lld`, to build the guest test programs (or set
  `BUDWOOD_GUEST_CC` and `BUDWOOD_GUEST_LD` to other tools).

`cargo run` and `cargo test` sign the binaries with the hypervisor
entitlement themselves. [docs/development.md](docs/development.md) has the
details.

## Making a change

1. Branch from `main`. Keep one change per pull request.
2. Write tests with the code:
   - **Unit tests** in `lx`, next to the code, for each behaviour and each
     error a call can return. Check against Linux: the man pages, and the
     kernel source where they are silent.
   - **Guest tests** in `crates/budwood/tests/guest/`, for behaviour that
     needs a real VM: small freestanding C programs that `guests.rs` runs.
   - **Android tests** in `crates/budwood/tests/android.rs`, if the change is
     for Android. They run when `BUDWOOD_ANDROID_ROOT` points at an Android
     root file system; `scripts/android-rootfs.py DIR` builds one.
   - **A regression test** for every bug fix, which fails without the fix.
3. Run `scripts/check.sh`. It runs what CI runs, plus the VM tests, which CI
   cannot run (hosted runners have no Hypervisor.framework). Run them on
   Apple silicon before you open the pull request.
4. Open a pull request with `Fixes #N` and fill in the template.

## What CI checks

Every pull request must pass these checks, and they all block merging:

- **Lint**: `rustfmt`, clippy and rustdoc, with warnings as errors. Unused
  code fails clippy.
- **Test**: the unit tests, run once under coverage, with at least 80% of
  the core lines you add to `lx` covered; a build of every test and
  benchmark; and a check with the minimum Rust version (`rust-version` in
  `Cargo.toml`).
- **Guest programs**: every guest program, built static and PIE, and put
  through clang's static analyzer.
- **Mutation testing**: every mutant of the lines you change in `lx` must be
  caught by a test. A mutant that no test could tell apart from the original
  goes in `.cargo/mutants.toml`, with the reason.
- **Duplication**: at most 3% of the new lines duplicated. This and the
  coverage gate follow SonarCloud's default gate, and leave out changes under
  20 new lines.
- **Dependencies**: licences, advisories and sources (cargo-deny), dependency
  review, and unused dependencies (cargo-machete).
- **Scripts**: ShellCheck, Ruff, and the scripts' own tests.
- **CodeQL**: for Rust, C, Python and the workflows.

To run the gates locally, see `scripts/new_code.py --help` and the
`coverage` and `duplication` jobs in `.github/workflows/ci.yml`.

## Style

- Follow the code around you. Comments and documentation say why, and what
  Linux does, in plain sentences.
- `unsafe` blocks need a `// SAFETY:` comment saying why they are sound.
- Write commit subjects in the imperative, under about 70 characters: "Add
  the storage system calls", "Restart interrupted calls as Linux does". The
  body says what changed and why. Pull requests are squashed or rebased onto
  `main`, so keep the history readable.
- New dependencies need a reason. Licences must be ones `deny.toml` allows.

## Licence

budwood is licensed under Apache-2.0. As section 5 of the
[licence](LICENSE) says, anything you submit for inclusion is licensed the
same way, unless you say otherwise.
