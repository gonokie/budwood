#!/bin/sh
# What CI checks, run locally: formatting, lints, documentation, the guest
# programs and the full test suite, including the VM tests hosted CI runners
# cannot run. Pass --fast to skip the frozen experiments/ crates during
# iteration. Dependency, script and mutation checks run in CI
# (.github/workflows/ci.yml).
set -eu
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--fast" ] && [ "$#" -eq 1 ]; then
    set -- -p hvf -p lx -p vulkan -p budwood
elif [ "$#" -gt 0 ]; then
    echo "usage: scripts/check.sh [--fast]" >&2
    exit 2
else
    set -- --workspace
fi

cargo fmt --all --check
cargo clippy "$@" --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc "$@" --no-deps --document-private-items
scripts/check-guests.sh
cargo test "$@"
