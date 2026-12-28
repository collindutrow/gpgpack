#!/usr/bin/env bash
# Exercise the actual helper protocol with no external network or user keys.
set -euo pipefail

project=$PWD
export PATH="$PWD/target/debug:$PATH"
fixture=$(mktemp -d)
export GNUPGHOME="$fixture/keys" GIT_CONFIG_GLOBAL="$fixture/config" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf -- "$fixture"' EXIT

# Generate a temporary key and read its primary fingerprint.
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'GPGPack Test <fixture@example.invalid>' default default 0
key=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !seen++ {print $10}')

# Route the test URL to a local bare repository.
url=https://example.invalid/fixture
git init -q --bare "$fixture/store"
git config --global "url.file://$fixture/store.insteadOf" "$url"

# Configure plain git push to use the encrypted remote and global signing key.
git init -q -b main "$fixture/source"
cd "$fixture/source"
git config user.name Fixture
git config user.email fixture@example.invalid
git remote add encrypted "gpgpack::$url"
git config --global gpgpack.key "$key"
git config remote.pushDefault encrypted
git config push.default current

# Invalid pins and pins for missing backups must never initialize a remote.
git config remote.encrypted.gpgpackcheckpoint ""
if git ls-remote encrypted; then exit 1; fi

git config remote.encrypted.gpgpackcheckpoint 1111111111111111111111111111111111111111
if git ls-remote encrypted; then exit 1; fi
git config --unset remote.encrypted.gpgpackcheckpoint

# Publish small increments until automatic pack consolidation runs.
for n in {1..6}; do
    echo "$n" >> README
    git add README
    git commit -qm "Round $n"

    if [[ $n == 1 ]]; then
        # Occupy the destination with a plain branch and verify initialization stops.
        git push "file://$fixture/store" HEAD:refs/heads/main
        if git push encrypted main; then exit 1; fi
        git -C "$fixture/store" update-ref -d refs/heads/main "$(git rev-parse HEAD)"
        test -z "$(git -C "$fixture/store" for-each-ref)"
    fi

    if [[ $n == 2 ]]; then
        # Confirm that a dry run leaves no pending publication.
        git push --dry-run
        cache=$(echo .git/gpgpack-*)
        old=$(git -C "$fixture/store" rev-parse master)
        test "$old" = "$(git -C "$cache" rev-parse refs/heads/confirmed)"
        ! git -C "$cache" show-ref --verify --quiet refs/heads/pending

        # Reject the push on the server after the helper saves its proposal.
        printf '#!/bin/sh\nexit 1\n' > "$fixture/store/hooks/pre-receive"
        chmod +x "$fixture/store/hooks/pre-receive"
        if git push encrypted main; then exit 1; fi
        pending=$(git --git-dir="$(echo .git/gpgpack-*)" rev-parse refs/heads/pending)
        rm "$fixture/store/hooks/pre-receive"

        # Retry the saved proposal and compare its ID with the published tip.
        git gpgpack resume "$url" "$key"
        test "$pending" = "$(git -C "$fixture/store" rev-parse master)"
    else
        git push
    fi

    if [[ $n == 2 ]]; then
        # Recreate a crash between successful remote publication and local confirmation.
        git -C "$cache" update-ref refs/heads/confirmed "$old"
        git -C "$cache" update-ref refs/heads/pending "$pending"
        git gpgpack resume "$url" "$key"
        test "$(git -C "$cache" rev-parse refs/heads/confirmed)" = "$pending"
        ! git -C "$cache" show-ref --verify --quiet refs/heads/pending
    fi

    # Check that each snapshot is parentless and small packs are consolidated.
    test "$(git -C "$fixture/store" rev-list --count master)" = 1
    if [[ $n == 5 ]]; then test "$(git -C "$fixture/store" ls-tree master | wc -l)" -eq 2; fi
done

# Publish an annotated tag and repeat the unchanged branch push.
git tag -a v1 -m v1
git push encrypted refs/tags/v1
git push encrypted main

# Use the independent gcrypt client to verify the entire history.
git -c gcrypt.participants="$key" clone -b main "gcrypt::$url" "$fixture/restored"
bash "$project/tests/compare-recovery.sh" . "$fixture/restored"

# No forced rewinds, unexpected deletions, rollback or signer substitution.
tip=$(git -C "$fixture/store" rev-parse master)

# Explicit first-contact constraints still take precedence.
(
    git init -q "$fixture/second"
    cd "$fixture/second"
    git remote add origin "gpgpack::$url"

    # Require an unused destination even though a snapshot already exists.
    git config remote.origin.gpgpackcheckpoint empty
    if git ls-remote origin; then exit 1; fi

    # Try a stale pin before supplying the known current commit.
    git config remote.origin.gpgpackcheckpoint "$old"
    if git ls-remote origin; then exit 1; fi

    git config remote.origin.gpgpackcheckpoint "$tip"
    git ls-remote origin | grep 'refs/heads/main'
)

# A fresh checkout can fetch without a pin, and remembers the verified tip.
(
    git init -q "$fixture/tofu"
    cd "$fixture/tofu"
    git remote add origin "gpgpack::$url"

    # Fetch into the empty checkout and inspect the recorded checkpoint.
    git fetch origin 2>first
    grep -F "Trusted first verified snapshot $tip" first
    test "$(git rev-parse origin/main)" = "$(git -C "$fixture/source" rev-parse main)"
    test "$(git -C "$(echo .git/gpgpack-*)" rev-parse refs/heads/confirmed)" = "$tip"

    # Confirm a second lookup reuses the checkpoint.
    git ls-remote origin 2>again
    if grep -F 'Trusted first verified snapshot' again; then exit 1; fi

    # A conflicting explicit pin must also fail with a populated cache.
    git config remote.origin.gpgpackcheckpoint 1111111111111111111111111111111111111111
    if git ls-remote origin; then exit 1; fi
    git config --unset remote.origin.gpgpackcheckpoint
)

# Try a forced rewind and deletion, then check the backing tip.
if git push encrypted +HEAD~1:refs/heads/main; then exit 1; fi
if git push encrypted :refs/tags/v1; then exit 1; fi
test "$(git -C "$fixture/store" rev-parse master)" = "$tip"

# Replay an older snapshot against both previously synchronized checkouts.
git -C "$fixture/store" update-ref refs/heads/master "$old"
if git ls-remote encrypted; then exit 1; fi
if git -C "$fixture/tofu" ls-remote origin 2>rollback; then exit 1; fi
grep -F 'Refusing rollback' rollback
git -C "$fixture/store" update-ref refs/heads/master "$tip"
git config remote.encrypted.gpgpackcheckpoint "$tip"

# Repository override beats global, remote override beats both.
wrong_key=1111111111111111111111111111111111111111
git config --global gpgpack.key "$wrong_key"
git config --local gpgpack.key "$key"
git ls-remote encrypted

git config --global gpgpack.key "$key"
git config --local gpgpack.key "$wrong_key"
if git ls-remote encrypted; then exit 1; fi
git config remote.encrypted.gpgpackkey "$key"
git ls-remote encrypted
git config --unset gpgpack.key

# Reject invalid local identities even when the global key is usable.
for invalid in "" bad "$key $wrong_key"; do
    git config remote.encrypted.gpgpackkey "$invalid"
    if git ls-remote encrypted; then exit 1; fi
done

# Ensure two configured values cannot silently select a signer.
git config remote.encrypted.gpgpackkey "$key"
git config --add remote.encrypted.gpgpackkey "$key"
if git ls-remote encrypted; then exit 1; fi
git config --unset-all remote.encrypted.gpgpackkey

# Check that an unrelated key cannot read the backup.
git config remote.encrypted.gpgpackkey "$wrong_key"
if git ls-remote encrypted; then exit 1; fi
git config remote.encrypted.gpgpackkey "$key"
git ls-remote encrypted

# Swap a ciphertext blob, retaining its signed name and the original manifest.
store() { git -C "$fixture/store" "$@"; }
wrong=$(printf 'wrong ciphertext' | store hash-object -w --stdin)
manifest=91bd0c092128cf2e60e1a608c31e92caf1f9c1595f83f2890ef17c0e4881aa0a
tree=$(store ls-tree master | awk -v m="$manifest" -v bad="$wrong" '$4!=m&&!done {sub($3,bad);done=1} {print}' | store mktree)
tampered=$(store -c user.name=Test -c user.email=test@example.invalid commit-tree "$tree" -m tamper)
store update-ref refs/heads/master "$tampered"

# Verify that a fresh cache never records the corrupted snapshot.
git init -q "$fixture/clean"
cd "$fixture/clean"
git remote add encrypted "gpgpack::$url"
if git ls-remote encrypted 2>failure; then exit 1; fi
grep 'Ciphertext digest mismatch' failure
cache=$(echo .git/gpgpack-*)
test -z "$(git -C "$cache" for-each-ref refs/heads/confirmed)"

# Restore the genuine tip and retry from the same cache.
store update-ref refs/heads/master "$tip"
git ls-remote encrypted | grep 'refs/heads/main'
test "$(git -C "$cache" rev-parse refs/heads/confirmed)" = "$tip"
