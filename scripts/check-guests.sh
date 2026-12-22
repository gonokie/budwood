#!/bin/sh
# Builds every guest test program as the tests do (static and PIE, or for
# Android, whose libraries are only in an image, without them), and runs
# clang's static analyzer over them with warnings as errors. Needs a clang
# and ld.lld that target aarch64 Linux: brew install llvm lld, or set
# BUDWOOD_GUEST_CC and BUDWOOD_GUEST_LD as for the tests.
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

# Keep in step with `android_guest` there.
android_flags="--target=aarch64-linux-android36 -std=c11 -O2 -Wall -Wextra
               -Werror -ffreestanding -nostdlib -fno-stack-protector -fPIE"

analyze_flags=""
if "$cc" -cc1 -analyzer-checker-help 2>/dev/null | grep -Eq '^[[:space:]]+core\.FixedAddressDereference([[:space:]]|$)'; then
    # Guest tests intentionally dereference fixed addresses (low4g, faults).
    analyze_flags="-Xclang -analyzer-disable-checker -Xclang core.FixedAddressDereference"
fi

set --
for source in crates/budwood/tests/guest/*.c; do
    (
        name=$(basename "$source" .c)
        # shellcheck disable=SC2086 # $flags is a list of words
        "$cc" $flags -fno-pic -c -o "$out/$name.o" "$source"
        "$ld" -static -e _start -o "$out/$name" "$out/$name.o"
        # shellcheck disable=SC2086
        "$cc" $flags -fPIE -c -o "$out/$name-pie.o" "$source"
        "$ld" -pie --no-dynamic-linker -z text -e _start -o "$out/$name-pie" "$out/$name-pie.o"
        # shellcheck disable=SC2086
        "$cc" $flags $analyze_flags -fno-pic --analyze -Xclang -analyzer-werror -o /dev/null "$source"
        echo "ok $name"
    ) &
    set -- "$@" "$!"
done
for source in crates/budwood/tests/guest/android/*.c; do
    (
        name=$(basename "$source" .c)
        # shellcheck disable=SC2086 # $android_flags is a list of words
        "$cc" $android_flags -c -o "$out/$name.android.o" "$source"
        "$ld" -pie --dynamic-linker /system/bin/linker64 \
            --unresolved-symbols=ignore-all -e _start \
            -o "$out/$name.android" "$out/$name.android.o"
        # shellcheck disable=SC2086
        "$cc" $android_flags $analyze_flags --analyze -Xclang -analyzer-werror -o /dev/null "$source"
        echo "ok android/$name"
    ) &
    set -- "$@" "$!"
done

status=0
for pid do
    if ! wait "$pid"; then
        status=1
    fi
done
exit "$status"
