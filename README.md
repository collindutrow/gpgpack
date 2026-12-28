# GPGPack

Encrypt Git repositories with GnuPG. GPGPack splits large pushes into
batches, reuses unchanged packs, and resumes interrupted uploads.
The [default sizes](https://github.com/collindutrow/gpgpack/blob/main/docs/reference.md#size-settings) are tuned for GitHub.

## Install

Requires Git, GnuPG, and stable Rust.

```sh
cargo install gpgpack --locked
```

To install from a source checkout, run `cargo install --path . --locked`.

## Push

Use a complete repository and an empty, dedicated remote. GPGPack detects
SHA-1 and SHA-256 independently for each. Replace
`FINGERPRINT` with your primary key fingerprint from `gpg --list-secret-keys`.
If `origin` is taken, choose another remote name.

```sh
git config --global gpgpack.key FINGERPRINT
git remote add origin gpgpack::https://git.example.com/OWNER/REPO.git
git push -u origin main
```

## Clone

With your private key available and `gpgpack.key` configured, run

```sh
git clone -b main gpgpack::https://git.example.com/OWNER/REPO.git
```

Keep the `gpgpack::` prefix. Without it, Git clones the encrypted files.
After cloning, use `git pull` and `git push` as usual.

[Reference](https://github.com/collindutrow/gpgpack/blob/main/docs/reference.md) ·
[Recovery](https://github.com/collindutrow/gpgpack/blob/main/docs/reference.md#cache-and-independent-recovery) ·
[Team setup](https://github.com/collindutrow/gpgpack/blob/main/docs/reference.md#team-setup)

## Notice

GPGPack is provided without warranty under the [MIT License](https://github.com/collindutrow/gpgpack/blob/main/LICENSE).
Keep an independent backup and test recovery.
