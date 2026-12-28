#!/usr/bin/env bash
# Verify pack generation across filesystems on Linux.
# Run after cargo build. Arguments are existing writable directories.
set -euo pipefail

bin=$(realpath "${CARGO_TARGET_DIR:-target}/debug/git-gpgpack")
src_parent=${1:-.}
tmp_parent=${2:-/tmp}

# Confirm Git must cross a mount boundary to reach the scratch directory.
if [[ $(stat -c %d "$src_parent") == $(stat -c %d "$tmp_parent") ]]; then
    echo 'Test requires two different filesystem devices' >&2
    exit 1
fi

# Place the source and scratch directories on the selected devices.
src=$(mktemp -d "$src_parent/gpgpack-source.XXXXXXXX")
scratch=$(mktemp -d "$tmp_parent/gpgpack-scratch.XXXXXXXX")
trap 'rm -rf -- "$src" "$scratch"' EXIT
export TMPDIR=$(realpath "$scratch")

# Build a history with one incompressible blob per commit.
git init -q "$src"

for n in 1 2 3; do
    dd if=/dev/urandom of="$src/$n" bs=640K count=1 status=none
    git -C "$src" add "$n"
    git -C "$src" -c user.name=Test -c user.email=test@example.invalid \
        -c commit.gpgSign=false -c core.hooksPath=/dev/null commit -qm fixture
done

# Compare the full pack plan with a single-commit increment.
(cd "$src" && "$bin" plan --target-mib 1 HEAD) | grep 'Packs: 3 '
(cd "$src" && "$bin" plan --target-mib 1 HEAD ^HEAD~1) | grep 'Packs: 1 '

# Check for leftover temporary files or changes to the source.
test -z "$(ls -A "$scratch")"
test -z "$(git -C "$src" status --porcelain)"
