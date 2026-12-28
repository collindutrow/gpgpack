//! Consolidate a bounded group of small packs without rewriting large ones.

use super::{MIB, Result, Scratch, Snapshot, backing, gpg, pipe};
use std::{collections::BTreeSet, fs, path::Path, process::Stdio};

fn verify_cipher(repo: &Path, oid: &str, digest: &str) -> Result<()> {
    // Stream the cached ciphertext directly from Git into the digest check.
    let mut blob = backing(repo)
        .args(["cat-file", "blob", oid])
        .stdout(Stdio::piped())
        .spawn()?;

    // Have GPG compute SHA-256 for comparison with the signed manifest.
    let output = gpg()
        .args(["--with-colons", "--print-md", "SHA256"])
        .stdin(blob.stdout.take().unwrap())
        .output()?;

    if !blob.wait()?.success()
        || !output.status.success()
        || !String::from_utf8(output.stdout)?
            .split(':')
            .any(|v| v.eq_ignore_ascii_case(digest))
    {
        return Err("Ciphertext digest mismatch".into());
    }

    Ok(())
}

pub(super) fn verify_new(
    repo: &Path,
    snapshot: &Snapshot,
    previous: Option<&Snapshot>,
) -> Result<()> {
    // Compare whole tree lines. A familiar digest filename paired with a
    // different Git blob must be checked again.
    let known: BTreeSet<_> = previous.into_iter().flat_map(|s| s.tree.lines()).collect();

    for line in snapshot.tree.lines() {
        if known.contains(line) {
            continue;
        }

        let (meta, name) = line.split_once('\t').ok_or("Invalid tree entry")?;
        verify_cipher(repo, &meta[12..], name)?;
    }

    Ok(())
}

pub(super) fn compact(repo: &Path, temp: &Scratch, state: &mut Snapshot) -> Result<Vec<String>> {
    let mut candidates = Vec::new();
    let mut total = 0;

    for line in state.tree.lines() {
        let (meta, name) = line.split_once('\t').ok_or("Invalid tree entry")?;
        let oid = &meta[12..];

        // Read the encrypted size without extracting the pack.
        let size = pipe(backing(repo).args(["cat-file", "-s", oid]), "")?.parse::<u64>()?;

        if size < 8 * MIB && total + size <= 48 * MIB {
            total += size;
            candidates.push((oid.to_string(), name.to_string()));
            if candidates.len() == 8 {
                break;
            }
        }
    }

    if candidates.len() < 4 {
        return Ok(vec![]);
    }

    // A retired pack may contain objects reachable only from older refs.
    // Enumerate its index so the replacement preserves every object.
    let format = state.format()?;
    let mut ids = BTreeSet::new();

    for (oid, name) in &candidates {
        let plain = decrypt(repo, temp, state, oid, name)?;
        let prefix = format!("pack :SHA256:{name} ");

        // Build a temporary Git index for the decrypted pack.
        pipe(crate::git().arg("index-pack").arg(&plain), "")?;

        // List individual object IDs for the replacement pack.
        let listing = pipe(
            crate::git()
                .args(["verify-pack", "-v"])
                .arg(format!("--object-format={}", format.name()))
                .arg(&plain),
            "",
        )?;

        for row in listing.lines() {
            if let Some(id) = row.split_whitespace().next()
                && format.accepts(id)
            {
                ids.insert(id.to_owned());
            }
        }

        for file in [plain.with_extension("idx"), plain] {
            fs::remove_file(file)?;
        }

        state.records = state
            .records
            .lines()
            .filter(|l| !l.starts_with(&prefix))
            .map(|l| format!("{l}\n"))
            .collect();
        state.tree = state
            .tree
            .lines()
            .filter(|l| !l.ends_with(name))
            .map(|l| format!("{l}\n"))
            .collect();
    }

    if ids.is_empty() {
        return Err("No objects in selected packs".into());
    }

    eprintln!(
        "Consolidating {} small packs ({} objects)",
        candidates.len(),
        ids.len()
    );

    Ok(ids.into_iter().collect())
}

pub(super) fn decrypt(
    repo: &Path,
    temp: &Scratch,
    state: &Snapshot,
    oid: &str,
    name: &str,
) -> Result<std::path::PathBuf> {
    verify_cipher(repo, oid, name)?;

    let prefix = format!("pack :SHA256:{name} ");
    let secret = state
        .records
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .ok_or("Missing pack key")?;

    let cipher = temp.0.join("compact.gpg");
    let plain = temp.0.join("compact.pack");

    // Extract the verified ciphertext to a private file for GPG.
    let status = backing(repo)
        .args(["cat-file", "blob", oid])
        .stdout(fs::File::create_new(&cipher)?)
        .status()?;

    if !status.success() {
        return Err("Cannot extract encrypted pack".into());
    }

    // Decrypt with the manifest secret on stdin and bound the plaintext output.
    pipe(
        gpg()
            .args([
                "--no-symkey-cache",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--max-output",
                "100663296",
                "--output",
            ])
            .arg(&plain)
            .arg("--decrypt")
            .arg(&cipher),
        &format!("{secret}\n"),
    )?;

    fs::remove_file(cipher)?;
    Ok(plain)
}
