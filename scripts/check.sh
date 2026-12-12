#!/bin/sh
# Everything CI should run: formatting, lints and the full test suite.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
