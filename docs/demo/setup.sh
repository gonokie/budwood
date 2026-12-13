# Sourced, hidden, at the start of demo.tape: a scratch directory holding
# the hello guest and a link to an Android root, a copy of the tests'
# hello.dex at the root's /data/local/tmp, and the environment that
# Android's init gives every program (init.environ.rc's exports and the
# classpaths derive_classpath wrote). Builds and signs budwood. Needs the
# guest test programs (cargo test -p budwood --test guests) and an Android
# root at BUDWOOD_ANDROID_ROOT that the Android tests have passed against
# (cargo test -p budwood --test android), which writes hello.dex and the
# classpath file into it. Until #56 is fixed, a fresh root from
# scripts/android-rootfs.py needs the two steps that issue describes first.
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
ln -s "$BUDWOOD_ANDROID_ROOT" "$demo/android"
cp "$BUDWOOD_ANDROID_ROOT/data/local/tmp/budwood-tests/hello.dex" \
    "$BUDWOOD_ANDROID_ROOT/data/local/tmp/hello.dex"

while read -r _ name value; do
    export "$name=$value"
done < <(grep -h '^ *export ' "$BUDWOOD_ANDROID_ROOT/init.environ.rc" \
    "$BUDWOOD_ANDROID_ROOT/data/system/environ/classpath")

cd "$demo" || return
PS1='$ '
