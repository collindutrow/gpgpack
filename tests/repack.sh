#!/usr/bin/env bash
# Repack an existing backup without relying on local refs or source objects.
set -euo pipefail

project=$PWD
export PATH="$project/target/debug:$PATH"
root=$(mktemp -d)
export GNUPGHOME="$root/keys" GIT_CONFIG_GLOBAL="$root/config" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf -- "$root"' EXIT

# Generate a disposable writer and point Git at an empty local backing store.
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Repack <repack@example.invalid>' default default 0
key=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !n++{print $10}')
git config --global gpgpack.key "$key"
git config --global user.name Fixture
git config --global user.email repack@example.invalid
git init -q --bare "$root/store"
store(){ git -C "$root/store" "$@"; }

# Publish multiple refs and a commit with a message body.
git init -q -b main "$root/source"
cd "$root/source"
git remote add origin "gpgpack::file://$root/store"
if git gpgpack repack origin; then exit 1; fi

# Use a numeric block size accepted by both BSD and GNU dd.
for n in 1 2 3; do
    dd if=/dev/urandom of="sample$n" bs=1048576 count=2
done

git add sample*
git commit -qm 'Private fixture subject' -m 'Private fixture body'
git branch next
git tag -a first -m 'Annotated tag'
git push origin main next --tags
old=$(store rev-parse master)
test "$(store ls-tree master | wc -l)" -eq 2

# Repack from an unrelated repository with an unpublished commit.
git init -q -b main "$root/operator"
cd "$root/operator"
git remote add origin "gpgpack::file://$root/store"
git commit -qm 'Unpublished' --allow-empty
local_tip=$(git rev-parse HEAD)
git config remote.origin.gpgpackcheckpoint "$old"

# Refuse an indivisible object over the file limit before staging any data.
git config gpgpack.maxFileMiB 2
if git gpgpack repack origin 2>"$root/size"; then exit 1; fi
grep 'limit 2 MiB' "$root/size"
test "$(store rev-parse master)" = "$old"
test -z "$(store tag -l)"
git config --unset gpgpack.maxFileMiB

# Stop after a batch, then resume the same proposal without re-encrypting.
git config gpgpack.batchMiB 4
if GPGPACK_MAX_BATCHES=1 git gpgpack repack origin 2>"$root/staged"; then exit 1; fi
grep 'Transfer paused' "$root/staged"
test "$(store rev-parse master)" = "$old"
test "$(store tag -l 'gpgpack-stage-*' | wc -l)" -eq 1
if git gpgpack repack origin; then exit 1; fi
git gpgpack resume origin

# Check that only the encrypted backing snapshot changed.
test "$(store rev-parse master)" != "$old"
test "$(store ls-tree master | wc -l)" -gt 2
test "$(store log -1 --format=%s master)" = 'Initial commit'
test -z "$(store tag -l)"
test "$(git rev-parse HEAD)" = "$local_tip"
test -z "$(git status --porcelain)"
test "$(git for-each-ref --format='%(refname)')" = refs/heads/main

# Confirm signed continuity from the original checkout and independent recovery.
git -C "$root/source" ls-remote origin | grep 'refs/heads/next'
git -c gcrypt.participants="$key" clone -b main "gcrypt::$root/store" "$root/restored"
bash "$project/tests/compare-recovery.sh" "$root/source" "$root/restored"

# Compare the full commit object, including the message body and author metadata.
cmp <(git -C "$root/source" cat-file commit main) <(git -C "$root/restored" cat-file commit main)
