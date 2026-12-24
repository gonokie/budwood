# Sourced, hidden, at the start of every tape in this directory (through
# common.tape). Builds and signs budwood, and makes a scratch home whose
# ~/android-root links to the Android root at BUDWOOD_ANDROID_ROOT, built by
# scripts/android-rootfs.py, so the tapes type exactly docs/android.md's
# commands. The scratch directory holds the hello guest (from
# cargo test -p budwood --test guests) and a link to the repository's docs.
# shellcheck shell=bash

: "${BUDWOOD_ANDROID_ROOT:?point BUDWOOD_ANDROID_ROOT at an Android root}"
repo=$(git rev-parse --show-toplevel)
cargo build --quiet --release --package budwood --manifest-path "$repo/Cargo.toml" || return
codesign --force --sign - --entitlements "$repo/entitlements.plist" \
    "$repo/target/release/budwood" 2>/dev/null || return
export PATH="$repo/target/release:$PATH"
# A newly signed binary's first launch is slow while macOS checks it.
budwood "$repo/target/tmp/guest/hello" >/dev/null || return

demo=$(mktemp -d)
cp "$repo/target/tmp/guest/hello" "$demo/"
ln -s "$repo/docs" "$demo/docs"
ln -s "$BUDWOOD_ANDROID_ROOT" "$demo/android-root"
export HOME="$demo"
cd "$demo" || return
PS1='$ '
