#!/usr/bin/env bash
# Run under native Git Bash with the built helper and bundled gpg on PATH.
# No network traffic. This replicates the Wine interoperability fixture.
set -euo pipefail

case "$(uname -s)" in MINGW*|MSYS*) ;; *) echo "Use Git Bash on Windows" >&2; exit 2;; esac

# Git Bash cannot reliably apply POSIX modes on NTFS. Create a private
# root with an inheritable Windows ACL before generating any test keys.
root=$(powershell.exe -NoProfile -NonInteractive -Command '
    $ErrorActionPreference = "Stop"
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $user, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow"))
    $path = [IO.Path]::Combine([IO.Path]::GetTempPath(), [IO.Path]::GetRandomFileName())
    [IO.Directory]::CreateDirectory($path, $acl).FullName
' | tr -d '\r')
test -n "$root" && test -d "$root" || exit 1

# Convert the native temporary directory to a Git Bash path.
root=$(cygpath -u "$root")
export GIT_CONFIG_GLOBAL="$(cygpath -m "$root/config")" GIT_CONFIG_NOSYSTEM=1

# Keep the bundled MSYS GPG home in /c/... form across native Git and Rust.
# A drive-letter home is interpreted relative to the writer by this GPG.
export MSYS2_ENV_CONV_EXCL="GNUPGHOME=${MSYS2_ENV_CONV_EXCL:+;$MSYS2_ENV_CONV_EXCL}"
trap 'for who in a b; do GNUPGHOME="$root/key-$who" gpgconf --kill gpg-agent || true; done; rm -rf -- "$root"' EXIT

# Use a local Git server that supports fetching individual blobs.
url=https://example.invalid/windows-test
git init --bare -q "$root/store"
test "$(git -C "$root/store" rev-parse --show-object-format)" = "${GIT_DEFAULT_HASH:-sha1}"
git -C "$root/store" config uploadpack.allowFilter true
git -C "$root/store" config uploadpack.allowReachableSHA1InWant true
git config --global "url.file:///$(cygpath -m "$root/store").insteadOf" "$url"

writer(){ export GNUPGHOME="$root/key-$1"; cd "$root/writer $1"; }

# Set up separate working directories and keyrings for each writer.
for who in a b; do
    mkdir "$root/key-$who"
    git init -q -b main "$root/writer $who"
    writer "$who"

    # Check the value after crossing the same MSYS-to-native boundary as Git.
    native_home=$(powershell.exe -NoProfile -NonInteractive -Command '$env:GNUPGHOME' | tr -d '\r')

    if [[ "$native_home" != "$GNUPGHOME" ]]; then
        echo "Git Bash converted GNUPGHOME to '$native_home', expected '$GNUPGHOME'" >&2
        exit 1
    fi

    git config user.name Fixture
    git config user.email "$who@example.invalid"

    # Export only the public key for the other writer to import.
    gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "Fixture $who <$who@example.invalid>" default default 0
    gpg --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !seen++ {print $10}' > "$root/$who.id"
    gpg --export > "$root/$who.pub"

    # Select the local writer by full fingerprint.
    git remote add encrypted "gpgpack::$url"
    git config remote.encrypted.gpgpackkey "$(cat "$root/$who.id")"
done

# Authorize the second writer before publishing the first snapshot.
writer a
gpg --batch --import "$root/b.pub"
git config remote.encrypted.gpgpackpeers "$(cat "$root/b.id")"
git config gpgpack.batchMiB 4

# Create enough random data to force multiple batches.
for i in 1 2 3; do dd if=/dev/urandom of="fixture$i" bs=1M count=2 status=none; done
git add fixture*
git commit -qm Initial

# Pause the first upload and verify that resume removes its staging tag.
if GPGPACK_MAX_BATCHES=1 git push encrypted main; then exit 1; fi
test "$(git -C "$root/store" tag -l 'gpgpack-stage-*' | wc -l)" = 1
git gpgpack resume encrypted
test -z "$(git -C "$root/store" tag -l)"

# Fetch with the second key and compare the restored bytes with the source.
writer b
gpg --batch --import "$root/a.pub"
git config remote.encrypted.gpgpackpeers "$(cat "$root/a.id")"
git config remote.encrypted.gpgpackcheckpoint "$(git -C "$root/store" rev-parse master)"
git fetch encrypted
git merge --ff-only encrypted/main
sha256sum fixture* | (cd "$root/writer a" && sha256sum -c -)

# Publish a change signed by the second writer.
echo writerB > README
git add README
git commit -qm WriterB
git push encrypted main

# Fetch back into the first checkout and verify both histories agree.
writer a
git fetch encrypted
git merge --ff-only encrypted/main
git fsck --strict
test "$(git rev-parse HEAD)" = "$(git -C "$root/writer b" rev-parse HEAD)"
