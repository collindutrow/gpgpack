#!/usr/bin/env bash
# Exercise Git's remote-helper URL parsing, cache location and push/fetch.
set -euo pipefail

export PATH="$PWD/target/debug:$PATH"
root=$(mktemp -d)
export GNUPGHOME="$root/keys" GIT_CONFIG_GLOBAL="$root/config" GIT_CONFIG_NOSYSTEM=1
mkdir -m700 "$GNUPGHOME"
trap 'gpgconf --kill gpg-agent; rm -rf -- "$root"' EXIT

# Generate a signing key in the isolated fixture keyring.
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Fixture <test@example.invalid>' default default 0
key=$(gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !n++{print $10}')
git config --global gpgpack.key "$key"

# Create the source repository with a fixture-only author identity.
git init -q -b main "$root/source"
cd "$root/source"
git config user.name Fixture
git config user.email test@example.invalid

# Prepare an initial commit and a subdirectory for testing relative paths.
mkdir sub
echo initial > README
git add README
git commit -qm initial

check(){
    local name=$1 url=$2
    echo "Testing $name"

    # Push from a subdirectory to test how Git resolves the destination.
    git init -q --bare "$root/$name.git"
    git remote add "$name" "gpgpack::$url"
    (cd sub && git push "$name" main)
    git -C "$root/$name.git" rev-parse --verify refs/heads/master

    # The plaintext source commit must be absent from the backing object store.
    if git -C "$root/$name.git" cat-file -e "$(git rev-parse HEAD)"; then
        echo "Unexpected plaintext commit in $name" >&2
        exit 1
    fi

    # Publish a second snapshot over the same transport.
    echo "$name" >> README
    git commit -qam "$name"
    git push "$name" main

    # Fetch independently and verify the recovered tip and object database.
    git init -q "$root/restore-$name"
    git -C "$root/restore-$name" remote add origin "gpgpack::$url"
    # Keep background repacking from replacing the pack indexes during fsck.
    git -C "$root/restore-$name" fetch --no-auto-maintenance origin
    test "$(git -C "$root/restore-$name" rev-parse origin/main)" = "$(git rev-parse HEAD)"
    git -C "$root/restore-$name" fsck --strict --full
}

# Use a relative path for a directory whose name starts with a dash.
git init -q --bare "$root/source/-destination.git"
git remote add dash 'gpgpack::./-destination.git'
git push dash main
git -C ./-destination.git rev-parse --verify refs/heads/master

# Exercise each supported filesystem spelling through the remote helper.
check absolute "$root/absolute.git"
check relative ../relative.git
check file "file://$root/file.git"

# Keep a path containing spaces intact as a single destination.
git init -q --bare "$root/path with spaces.git"
git remote add spaces "gpgpack::$root/path with spaces.git"
git push spaces main
git -C "$root/path with spaces.git" rev-parse --verify refs/heads/master

# Exercise the SSH transport without a server or any real credentials.
cat >"$root/ssh" <<'SSH'
#!/usr/bin/env bash
set -eu
test "$1" = git@fixture.invalid
for repo in "$TEST_ROOT/ssh.git" "$TEST_ROOT/scp.git"; do
    case "$2" in
        "git-upload-pack '$repo'") exec git upload-pack "$repo" ;;
        "git-receive-pack '$repo'") exec git receive-pack "$repo" ;;
    esac
done
exit 1
SSH

# Use the local SSH stand-in for both URL spellings.
chmod +x "$root/ssh"
export TEST_ROOT="$root" GIT_SSH="$root/ssh" GIT_SSH_VARIANT=simple

check ssh "ssh://git@fixture.invalid$root/ssh.git"
check scp "git@fixture.invalid:$root/scp.git"
