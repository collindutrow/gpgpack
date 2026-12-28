#!/usr/bin/env bash
# Opt-in, disk-intensive regression. Use a trusted TMPDIR with >= 24 GiB free.
set -euo pipefail

project=$PWD
export PATH="$project/target/debug:$PATH"
root=$(mktemp -d)
export TMPDIR="$root" GNUPGHOME="$root/keys" GIT_CONFIG_GLOBAL="$root/config" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf -- "$root"' EXIT

# Create a disposable signing and encryption key for this run.
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'GPGPack size test <size@example.invalid>' default default 0
key=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !seen++{print $10}')

# Apply the receive limit to a local bare repository and redirect Git to it.
url=https://example.invalid/large
git init --bare -q "$root/store"
git -C "$root/store" config receive.maxInputSize 2147483648
git -C "$root/store" config pack.window 0
git -C "$root/store" config pack.compression 0
git config --global "url.file://$root/store.insteadOf" "$url"

# Configure the source to avoid compressing the synthetic payload.
git init -q -b main "$root/source"
cd "$root/source"
git config core.compression 0
git remote add encrypted "gpgpack::$url"
git config remote.encrypted.gpgpackkey "$key"

# Commit enough random data to exceed the single-push limit.
for n in {1..33}; do dd if=/dev/urandom of="fixture-$n" bs=1M count=64 status=none; done
git add fixture-*
git -c user.name=Fixture -c user.email=size@example.invalid commit -qm '2112 MiB test'

# Stop after two batches and check that only the staging tag is visible.
if GPGPACK_MAX_BATCHES=2 git push encrypted main > "$root/stage.log" 2>&1; then exit 1; fi
grep 'Transfer paused' "$root/stage.log"
test "$(git -C "$root/store" tag -l 'gpgpack-stage-*' | wc -l)" = 1
if git -C "$root/store" show-ref --verify --quiet refs/heads/master; then exit 1; fi

# Resume the saved plan and check that Git skips the accepted batches.
git gpgpack resume encrypted > "$root/resume.log" 2>&1 || { tail -c 1200 "$root/resume.log"; exit 1; }
grep 'Resuming after 2 accepted batches' "$root/resume.log"
tr '\r' '\n' < "$root/resume.log" | grep -E 'Uploading encrypted batch|Writing objects.*done'

# Inspect the final backing tree and enforce the per-file size limit.
test -z "$(git -C "$root/store" tag -l)"
test "$(git -C "$root/store" rev-list --count master)" = 1
git -C "$root/store" ls-tree -l master | awk '{sum+=$4; if($4>95*1048576)exit 1} END{if(sum<=2147483648) exit 1; print sum,"encrypted bytes"}'

# Recover with git-remote-gcrypt and compare both history and file contents.
git -c gcrypt.participants="$key" clone -b main "gcrypt::$url" "$root/restored" > "$root/recover.log" 2>&1 || { tail -c 1200 "$root/recover.log"; exit 1; }
bash "$project/tests/compare-recovery.sh" . "$root/restored"
sha256sum fixture-* | (cd "$root/restored" && sha256sum -c -) | grep -c ': OK'
