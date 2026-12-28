#!/usr/bin/env bash
# Each source format must survive either ciphertext storage format.
set -euo pipefail

project=$PWD
export PATH="$project/target/debug:$PATH"
root=$(mktemp -d)
export GNUPGHOME="$root/keys" GIT_CONFIG_GLOBAL="$root/config" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf -- "$root"' EXIT

# Create one disposable identity for all four independent backups.
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Formats <formats@example.invalid>' default default 0
key=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !seen++ {print $10}')
git config --global gpgpack.key "$key"
git config --global user.name Fixture
git config --global user.email formats@example.invalid

check(){
    local source=$1 storage=$2 other=$3
    local dir="$root/$source-$storage"
    local tip n

    echo "Testing $source source with $storage backing"

    # Enable partial fetch so missing blob IDs exercise both index widths.
    git init -q --bare --object-format="$storage" "$dir/store"
    git -C "$dir/store" config uploadpack.allowFilter true
    git -C "$dir/store" config uploadpack.allowReachableSHA1InWant true
    git init -q -b main --object-format="$source" "$dir/src"
    cd "$dir/src"
    git remote add origin "gpgpack::file://$dir/store"

    # Preserve an annotated tag and a branch at the initial revision.
    echo first > README
    git add README
    git commit -qm initial
    git branch next
    git tag -am first v1
    git gpgpack plan
    git push origin main next --tags

    # Force clone to negotiate the format against the opposite local default.
    GIT_DEFAULT_HASH="$other" git clone -b main "gpgpack::file://$dir/store" "$dir/clone"
    test "$(git -C "$dir/clone" rev-parse --show-object-format)" = "$source"
    cmp README "$dir/clone/README"
    bash "$project/tests/compare-recovery.sh" . "$dir/clone"

    # Drive automatic small-pack consolidation, then fetch into the original clone.
    for n in 1 2 3 4; do
        echo "$n" >> README
        git commit -qam "change $n"
        git push origin main
    done

    git -C "$dir/clone" fetch origin --tags
    bash "$project/tests/compare-recovery.sh" . "$dir/clone"

    # A client with the wrong source format must never publish a mixed snapshot.
    git init -q -b unrelated --object-format="$other" "$dir/wrong"
    git -C "$dir/wrong" remote add origin "gpgpack::file://$dir/store"
    git -C "$dir/wrong" commit -qm unrelated --allow-empty
    tip=$(git -C "$dir/store" rev-parse master)

    if git -C "$dir/wrong" push origin unrelated 2>"$dir/rejected"; then exit 1; fi
    grep 'different source object formats' "$dir/rejected"
    test "$(git -C "$dir/store" rev-parse master)" = "$tip"

    # Reject a pin from a different object format before publishing.
    if [[ $storage == sha1 ]]; then
        git config remote.origin.gpgpackcheckpoint "$(printf '%064d' 1)"
    else
        git config remote.origin.gpgpackcheckpoint "$(printf '%040d' 1)"
    fi

    if git ls-remote origin 2>"$dir/pin"; then exit 1; fi
    grep 'Checkpoint length differs' "$dir/pin"

    # Pin the backing tip and force a multi-batch push using incompressible blobs.
    git config remote.origin.gpgpackcheckpoint "$tip"
    git config gpgpack.batchMiB 4

    for n in 1 2 3; do
        dd if=/dev/urandom of="sample$n" bs=1048576 count=2
    done

    git add sample*
    git commit -qm staged

    # The visible snapshot must stay unchanged until resume finishes publication.
    if GPGPACK_MAX_BATCHES=1 git push origin main 2>"$dir/paused"; then exit 1; fi
    grep 'Transfer paused' "$dir/paused"
    test "$(git -C "$dir/store" rev-parse master)" = "$tip"
    test "$(git -C "$dir/store" tag -l 'gpgpack-stage-*' | wc -l)" -eq 1

    git gpgpack resume origin
    test -z "$(git -C "$dir/store" tag -l 'gpgpack-stage-*')"
    git -C "$dir/clone" pull --ff-only
    cmp sample1 "$dir/clone/sample1"

    # The same cache must survive clone's switch to the advertised format.
    test "$(find "$dir/clone/.git" -name 'gpgpack-*' -type d | wc -l)" -eq 1

    # Rebuild all packs and verify every ref and reachable object after cloning.
    git gpgpack repack origin
    git clone -b main "gpgpack::file://$dir/store" "$dir/restored"
    bash "$project/tests/compare-recovery.sh" . "$dir/restored"
    cmp README "$dir/restored/README"
    cmp sample3 "$dir/restored/sample3"

    # Exercise the standalone publisher and its explicit backing checkpoint.
    git init -q --bare --object-format="$storage" "$dir/standalone"
    git gpgpack push-new "$dir/standalone" "$key"
    tip=$(git -C "$dir/standalone" rev-parse master)
    git commit -qm final --allow-empty
    git gpgpack push "$dir/standalone" "$key" "$tip"
    git clone -b main "gpgpack::$dir/standalone" "$dir/final"
    bash "$project/tests/compare-recovery.sh" . "$dir/final"
}

check sha256 sha1 sha1
check sha256 sha256 sha1
check sha1 sha256 sha256
check sha1 sha1 sha256
