#!/bin/sh
# Builds every guest test program as the tests do (static and PIE), and runs
# clang's static analyzer over them with warnings as errors. Needs a clang
# and ld.lld that target aarch64 Linux: brew install llvm lld, or set
# BUDWOOD_GUEST_CC and BUDWOOD_GUEST_LD as for the tests. With
# COMPILE_COMMANDS set to a path, also writes a compilation database there
# for other analyzers.
set -eu
cd "$(dirname "$0")/.."
cc=${BUDWOOD_GUEST_CC:-/opt/homebrew/opt/llvm/bin/clang}
ld=${BUDWOOD_GUEST_LD:-/opt/homebrew/opt/lld/bin/ld.lld}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# Keep in step with `guest` in crates/budwood/tests/support/mod.rs.
flags="--target=aarch64-linux-gnu -std=c11 -O2 -g -Wall -Wextra -Werror
       -ffreestanding -nostdlib -fno-stack-protector
       -fno-asynchronous-unwind-tables -ffixed-x18"

commands=""
for source in crates/budwood/tests/guest/*.c; do
    name=$(basename "$source" .c)
    # shellcheck disable=SC2086 # $flags is a list of words
    arguments=$(printf '"%s", ' "$cc" $flags -fno-pic -c)
    commands="$commands{\"directory\": \"$PWD\", \"file\": \"$PWD/$source\", \"arguments\": [$arguments\"$PWD/$source\"]},
"
    # shellcheck disable=SC2086
    "$cc" $flags -fno-pic -c -o "$out/$name.o" "$source"
    "$ld" -static -e _start -o "$out/$name" "$out/$name.o"
    # shellcheck disable=SC2086
    "$cc" $flags -fPIE -c -o "$out/$name-pie.o" "$source"
    "$ld" -pie --no-dynamic-linker -z text -e _start -o "$out/$name-pie" "$out/$name-pie.o"
    # shellcheck disable=SC2086
    "$cc" $flags -fno-pic --analyze -Xclang -analyzer-werror -o /dev/null "$source"
    echo "ok $name"
done

if [ -n "${COMPILE_COMMANDS:-}" ]; then
    printf '[\n%s]\n' "$(printf '%s' "$commands" | sed '$ s/},$/}/')" >"$COMPILE_COMMANDS"
fi
