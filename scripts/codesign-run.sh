#!/bin/sh
# Ad-hoc sign a binary with the hypervisor entitlement, then exec it.
# Used as cargo's target runner (see .cargo/config.toml).
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <binary> [args...]" >&2
    exit 2
fi

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
if ! out=$(codesign --force --sign - --entitlements "$root/entitlements.plist" "$1" 2>&1); then
    echo "$out" >&2
    exit 1
fi
exec "$@"
