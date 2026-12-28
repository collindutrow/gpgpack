#!/usr/bin/env bash
# Two physically separate keyrings. Only public keys cross between writers.
set -euo pipefail

project=$PWD
export PATH="$PWD/target/debug:$PATH"
root=$(mktemp -d)
export GIT_CONFIG_GLOBAL="$root/config" GIT_CONFIG_NOSYSTEM=1
trap 'for who in a b; do GNUPGHOME="$root/key-$who" gpgconf --kill gpg-agent; done; rm -rf -- "$root"' EXIT

# Redirect the test URL to a bare repository that supports filtered fetches.
url=https://example.invalid/team
git init --bare -q "$root/store"
git -C "$root/store" config uploadpack.allowFilter true
git -C "$root/store" config uploadpack.allowReachableSHA1InWant true
git config --global "url.file://$root/store.insteadOf" "$url"

manifest=91bd0c092128cf2e60e1a608c31e92caf1f9c1595f83f2890ef17c0e4881aa0a
store(){ git -C "$root/store" "$@"; }

# Inspect the recipient packets without decrypting the manifest.
ids(){
    store cat-file blob "master:$manifest" | gpg --no-options --batch --list-only --list-packets |
        awk '/^:pubkey enc packet:/ {print $NF}' | sort
}

# Exclude the manifest when comparing encrypted pack identities.
packs(){ store ls-tree master | grep -v "$manifest"; }
writer(){ export GNUPGHOME="$root/key-$1"; cd "$root/$1"; }

# Create separate Git checkouts and keyrings for the two writers.
for who in a b; do
    git init -q -b main "$root/$who"
    mkdir -m700 "$root/key-$who"
    writer "$who"
    git config user.name "$who"
    git config user.email "$who@example.invalid"
    git remote add shared "gpgpack::$url"

    # Generate a local identity and export its public key for the other writer.
    gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "Fixture $who <$who@example.invalid>" default default 0
    gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !seen++{print $10}' > "$root/$who.id"
    gpg --export > "$root/$who.pub"
    git config remote.shared.gpgpackkey "$(cat "$root/$who.id")"
done

# Import the peer key without authorizing it as a writer yet.
writer a
gpg --batch --import "$root/b.pub"
git config remote.shared.gpgpackcheckpoint empty

# Verify that the first push hides its sole recipient.
echo a > README
git add README
git commit -qm Initial
git push shared main
zero=0000000000000000
test "$(ids)" = "$zero"

# Republish with disclosure enabled and compare the encryption subkey ID.
git config remote.shared.gpgpackPublishParticipants true
git gpgpack enroll shared
test "$(ids)" = "$(gpg --with-colons --list-keys "$(cat "$root/a.id")" | awk -F: '/^sub:/ && $12 ~ /e/ {print $5}')"
git config --unset remote.shared.gpgpackPublishParticipants

# Enroll the second writer and verify both recipient IDs are hidden.
git config remote.shared.gpgpackpeers "$(cat "$root/b.id")"
git gpgpack enroll shared
hidden=$(printf '%s\n%s' "$zero" "$zero")
test "$(ids)" = "$hidden"
start=$(git -C "$root/store" rev-parse master)

# Import the signer’s public key into the second keyring.
writer b
gpg --batch --import "$root/a.pub"

# Being able to decrypt and having A's public key do not authorize A.
if git ls-remote shared 2>"$root/untrusted"; then exit 1; fi
grep -F 'signer verification failed' "$root/untrusted"
test -z "$(git -C "$(echo .git/gpgpack-*)" for-each-ref refs/heads/confirmed)"

# Authorize the signer and fetch from an independently supplied checkpoint.
git config remote.shared.gpgpackpeers "$(cat "$root/a.id")"
git config remote.shared.gpgpackcheckpoint "$start"
git fetch shared
git merge --ff-only shared/main

# Publish an increment signed by the second writer.
echo b >> README
git commit -qam 'B contribution'
git push shared main

# Fast-forward the first writer before testing concurrent updates.
writer a
git fetch shared
git merge --ff-only shared/main

# Resolve each setting independently and reserve room for encryption.
target(){ git gpgpack plan | grep -F "target $1 MiB"; }
git config --global gpgpack.packMiB 24
target 24
git config gpgpack.packMiB 16
target 16

git config --global gpgpack.maxFileMiB 10
target 9
git config gpgpack.maxFileMiB 8
target 7

git config --global gpgpack.batchMiB 6
target 5
git config gpgpack.batchMiB 4
target 3
git gpgpack plan --target-mib 12 | grep -F 'target 12 MiB'

# Remove each local override and confirm the inherited target.
git config --unset gpgpack.packMiB
git config --unset gpgpack.maxFileMiB
git config --unset gpgpack.batchMiB
target 5

# Reject zero at each scope-specific size setting.
for setting in packMiB maxFileMiB batchMiB; do
    git config "gpgpack.$setting" 0
    if git gpgpack plan; then exit 1; fi
    git config --unset "gpgpack.$setting"
done

# Force a staged transfer with several incompressible blobs.
git config --global gpgpack.batchMiB 4

# Use a numeric block size accepted by both BSD and GNU dd.
for n in 1 2 3; do
    dd if=/dev/urandom of="sample$n" bs=1048576 count=2
done

git add sample*
git commit -qm 'Staged transfer'

# Verify that an encrypted file over the limit leaves no partial publication.
git config --global gpgpack.maxFileMiB 2
before=$(store rev-parse master)
if git push shared main 2>"$root/size-error"; then exit 1; fi
grep -F 'limit 2 MiB' "$root/size-error"
test "$(store rev-parse master)" = "$before"
test -z "$(store tag -l)"

# Raise the local file limit and pause after one accepted batch.
git config gpgpack.maxFileMiB 8
if GPGPACK_MAX_BATCHES=1 git push shared main; then exit 1; fi
test "$(git -C "$root/store" tag -l 'gpgpack-stage-*' | wc -l)" -eq 1

# Changing the recipient policy must prevent resuming an older proposal.
paused=$(store rev-parse master)
git config gpgpack.publishParticipants true
if git gpgpack resume shared; then exit 1; fi
test "$(store rev-parse master)" = "$paused"
git config --unset gpgpack.publishParticipants

# Restore the transfer budget for the first writer only.
git config --global --unset gpgpack.maxFileMiB
git config --global --unset gpgpack.batchMiB
git config gpgpack.batchMiB 4

# Let the second writer publish while the first transfer is paused.
writer b
echo race > race
git add race
git commit -qm 'Concurrent edit'
git push shared main
winner=$(git rev-parse HEAD)

# Reject the stale resume, discard its staging tag and rebase onto the winner.
writer a
if git gpgpack resume shared; then exit 1; fi
git gpgpack abort shared
git fetch shared
test "$(git rev-parse shared/main)" = "$winner"
git rebase shared/main

# Pause a new proposal based on the updated history.
if GPGPACK_MAX_BATCHES=1 git push shared main; then exit 1; fi

# A saved transfer retains its original batches after a settings change.
git config gpgpack.batchMiB 512

# Let the server accept staging updates but reject final publication.
cat > "$root/store/hooks/pre-receive" <<'HOOK'
#!/bin/sh
while read -r old new name; do
    if test "$name" = refs/heads/master; then exit 1; fi
done
HOOK
chmod +x "$root/store/hooks/pre-receive"

# Check that rejection preserves the previous snapshot and the resumable tag.
before=$(git -C "$root/store" rev-parse master)
if git gpgpack resume shared; then exit 1; fi
test "$(git -C "$root/store" rev-parse master)" = "$before"
test "$(git -C "$root/store" tag -l 'gpgpack-stage-*' | wc -l)" -eq 1

# Remove the rejection hook and complete the saved transfer.
rm "$root/store/hooks/pre-receive"
git gpgpack resume shared
test -z "$(git -C "$root/store" tag -l)"

# Compare both branch tips after the second writer fetches.
writer b
git fetch shared
git merge --ff-only shared/main
test "$(git rev-parse HEAD)" = "$(git -C "$root/a" rev-parse HEAD)"

# Publish an annotated tag without a new branch commit.
writer a
git tag -a release -m release
git push shared refs/tags/release

# Fetch and compare the tag object itself across both repositories.
writer b
git fetch shared
test "$(git rev-parse --verify refs/tags/release)" = "$(git -C "$root/a" rev-parse refs/tags/release)"

# Restore with the upstream client using both trusted fingerprints.
recover(){
    git -c gcrypt.participants="$(cat "$root/a.id") $(cat "$root/b.id")" clone -b main "gcrypt::$url" "$root/$1"
    bash "$project/tests/compare-recovery.sh" . "$root/$1"
}

test "$(ids)" = "$hidden"

# Some GPG versions exit nonzero when trying another hidden ECDH packet first.
if ! store cat-file blob "master:$manifest" | gpg --no-options --batch --decrypt >/dev/null 2>/dev/null; then
    writer a
fi
recover hidden

# Check that the remote privacy setting overrides the repository default.
writer b
old=$(packs)
git config gpgpack.publishParticipants true
git config remote.shared.gpgpackPublishParticipants false
git gpgpack enroll shared
test "$(ids)" = "$hidden"

# Reject an invalid visibility setting before publishing.
git config remote.shared.gpgpackPublishParticipants invalid
if git gpgpack enroll shared; then exit 1; fi

# Fall back to repository disclosure and confirm that pack IDs stay fixed.
git config --unset remote.shared.gpgpackPublishParticipants
git gpgpack enroll shared
test "$(ids)" = "$(gpg --with-colons --list-keys | awk -F: '/^sub:/ && $12 ~ /e/ {print $5}' | sort)"
test "$(packs)" = "$old"

# Recover independently with each writer’s private key.
recover visible-b
writer a
recover visible-a

# Return to hidden IDs and confirm the same ciphertext is still in use.
git gpgpack enroll shared
test "$(ids)" = "$hidden"
test "$(packs)" = "$old"
