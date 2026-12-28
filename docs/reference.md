# GPGPack reference

See the [quick start](../README.md) for installation, push, and clone.

## Git destinations

Prefix a Git URL or path with `gpgpack::`. Git handles authentication.

```sh
git remote add origin gpgpack::git@example.com:team/repo.git
```

Use a dedicated, empty repository. Local destinations must be bare.
Relative paths start at the source repository root. Keep credentials in
user-level Git or SSH configuration.

The server must allow atomic pushes, leased replacements of `master`, and
temporary `gpgpack-stage-*` tags. Exclude those tags from release automation.
The backing commit reads `Initial commit`. Decryption restores the original history.

## Object formats

GPGPack detects SHA-1 and SHA-256 automatically. The source and backing
repository can use different formats. Clones preserve the source format
and commit IDs. For an existing checkout, check the format with
`git rev-parse --show-object-format`.

Use recent Git with SHA-256 support. If either repository uses SHA-256,
[clone with GPGPack](../README.md#clone). Independent recovery with
`git-remote-gcrypt` 1.5 requires SHA-1 on both sides.

## Keys

Use one 40-character primary fingerprint. The first configured setting wins.

| Scope | Setting |
| --- | --- |
| Remote (local) | `remote.origin.gpgpackkey` |
| Repository | `gpgpack.key` |
| Global | `gpgpack.key` |

## First-use trust

GPGPack remembers the first verified snapshot, even on `git ls-remote`.
A new cache, URL, or signing key starts trust over. A server could present
an older signed snapshot on first use.

To pin the starting snapshot, independently verify the full backing commit
ID (40 or 64 hex digits) and set it before connecting. Use `empty` to require an unused remote.

```sh
git config --local remote.origin.gpgpackcheckpoint "$BACKING_COMMIT"
```

Later snapshots must continue the signed history. If your checkpoint falls
outside the last 128 predecessors, verify a current ID and pin it in a fresh checkout.

## Push and resume

```sh
git push origin main next
git push origin --tags
git gpgpack resume origin
```

Only fast-forward branch updates and new tags are accepted. Resume uses
the saved snapshot and skips completed batches. Keep the cache until done.
To change a pending plan, run `git gpgpack abort origin` and push again.
Abort preserves local commits. If another writer pushed first, fetch and
merge their changes before retrying.

To publish **all local branches and tags** directly, use the raw Git URL
with one of these commands.

```sh
git gpgpack push-new "$URL" "$FINGERPRINT"
git gpgpack push "$URL" "$FINGERPRINT" "$EXPECTED_BACKING_COMMIT"
```

## Size settings

Use whole MiB. Repository settings override global defaults.

| Setting | Default | Range | Controls |
| --- | ---: | ---: | --- |
| `gpgpack.packMiB` | 48 | 1–95 | Target before encryption |
| `gpgpack.maxFileMiB` | 95 | 2–95 | Maximum new encrypted file |
| `gpgpack.batchMiB` | 512 | 4–1024 | Encrypted pack payload per push |

```sh
git config --global gpgpack.packMiB 32
git config --local gpgpack.packMiB 16
git gpgpack plan main next
git gpgpack plan --target-mib 64 main ^origin/main
```

The planner measures local packs before encryption. It defaults to `HEAD`.
A single object can exceed the target. Push stops if an encrypted pack
exceeds the file or batch limit. Allow extra space for protocol overhead
and the manifest (7 MiB plaintext, 8 MiB encrypted).

## Repack an existing backup

Size changes apply to new packs. To rebuild all published branches and
tags under the current limits, run

```sh
git gpgpack repack origin
```

Finish or abort pending transfers first. Repacking verifies refs and
objects before uploading all replacement packs. It excludes unpublished
work. The host may retain previous snapshots.

## Team setup

Each writer needs hosting access and a signing and encryption key.
Exchange verified public keys. Every writer can read the entire history
and publish updates. Configure all other fingerprints as one space-separated
list (32 writers total).

On the existing writer’s checkout, add the second writer and publish the roster.

```sh
git config --local remote.origin.gpgpackpeers "$B_FINGERPRINT"
git gpgpack enroll origin
```

On the second writer’s machine, start in an empty directory.

```sh
git init -b main
git remote add origin "gpgpack::$URL"
git config --local remote.origin.gpgpackkey "$B_FINGERPRINT"
git config --local remote.origin.gpgpackpeers "$A_FINGERPRINT"
git fetch origin --tags
git merge --ff-only origin/main
```

Coordinate roster changes across checkouts. Removing a compromised
recipient requires a new repository and fresh encryption keys.

## Recipient privacy

Recipient key IDs are hidden by default. The host can still observe
recipient counts, sizes, and timing. To disclose IDs, run

```sh
git config --local remote.origin.gpgpackPublishParticipants true
git gpgpack enroll origin
```

Set `false` and enroll again to hide IDs on future snapshots. Configure
each writer separately. The remote setting overrides `gpgpack.publishParticipants`.

## Cache and independent recovery

GPGPack caches encrypted packs and trust records in Git’s common directory.
Fetch and repack need space for the full decrypted snapshot. Use a private
encrypted volume for temporary files (`TMPDIR` on Unix, `TEMP` on Windows).
A crash can leave plaintext behind.

For SHA-1 recovery with `git-remote-gcrypt`, set `URL` to the raw Git URL and `PARTICIPANTS`
to the trusted fingerprints separated by spaces. Use `git-remote-gcrypt`
only for recovery. Its pushes omit GPGPack’s signed ancestry and writer list.

```sh
git -c gcrypt.participants="$PARTICIPANTS" clone -b main "gcrypt::$URL" restored
git -C restored fsck --full --strict
```

Test each key. GnuPG 2.4.9 can fail during independent recovery with
multiple hidden ECDH recipients.

Back up uncommitted work, LFS content, and submodule repositories separately.
GPGPack has not undergone an independent security audit.

## Windows

For a custom Git Bash `GNUPGHOME`, use a path like `/c/Users/me/keys` and
disable automatic conversion before running Git.

```sh
export MSYS2_ENV_CONV_EXCL="GNUPGHOME=${MSYS2_ENV_CONV_EXCL:+;$MSYS2_ENV_CONV_EXCL}"
```
