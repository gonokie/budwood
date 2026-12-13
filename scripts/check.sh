#!/bin/sh
# What CI checks, run locally: formatting, lints, documentation, the guest
# programs and the full test suite, including the VM tests hosted CI runners
# cannot run. Dependency, script and mutation checks run in CI
# (.github/workflows/ci.yml).
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
scripts/check-guests.sh
cargo test --workspace
