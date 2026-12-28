//! Authenticate a backing snapshot before reusing any ciphertext.

use super::{Format, Writers};
use super::{MANIFEST, Result, backing, gpg, pipe};
use std::{collections::BTreeMap, path::Path, process::Stdio};

#[derive(Default)]
pub(super) struct Snapshot {
    pub tree: String,
    pub identity: String,
    pub history: Vec<String>,
    pub roster: String,
    pub disclosed: bool,
    pub peeled: BTreeMap<String, String>,
    pub records: String,
    pub refs: BTreeMap<String, String>,
}

pub(super) fn references(lines: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut format = None;

    for line in lines.lines() {
        let (id, name) = line.split_once(' ').ok_or("Malformed reference")?;

        // All refs in a signed snapshot belong to one Git object database.
        let kind = Format::from_id(id)?;

        // Check ref names with Git before advertising them to a client.
        if *format.get_or_insert(kind) != kind
            || !(name.starts_with("refs/heads/") || name.starts_with("refs/tags/"))
            || !crate::git()
                .args(["check-ref-format", name])
                .status()?
                .success()
            || map.insert(name.to_owned(), id.to_owned()).is_some()
        {
            return Err("Invalid or duplicate reference".into());
        }
    }

    Ok(map)
}

fn authenticate(repo: &Path, commit: &str, key: &Writers) -> Result<(String, bool)> {
    // Read the encrypted manifest directly from the selected backing commit.
    let blob = backing(repo)
        .args(["cat-file", "blob", &format!("{commit}:{MANIFEST}")])
        .output()?;

    if !blob.status.success() {
        return Err("Cannot read encrypted manifest".into());
    }

    let envelope = super::recipients::Envelope::parse(&blob.stdout)?;
    let temp = crate::Scratch::create()?;
    let path = temp.0.join("manifest.gpg");

    for first in 0..envelope.count() {
        let status_path = temp.0.join(format!("status-{first}"));
        envelope.write(first, std::fs::File::create(&path)?)?;

        // Decrypt with GPG and keep machine-readable signature status separate from plaintext.
        let result = gpg()
            .arg("--status-file")
            .arg(&status_path)
            .args([
                "--max-output",
                "8388608",
                "--no-auto-key-retrieve",
                "--try-secret-key",
                &key.local,
                "--decrypt",
            ])
            .stdin(Stdio::from(std::fs::File::open(&path)?))
            .output()?;
        let status = std::fs::read_to_string(status_path)?;

        if !valid_signature(&status, key) {
            break;
        }
        if result.status.success() {
            return Ok((String::from_utf8(result.stdout)?, envelope.disclosed));
        }

        // Discard all failed output. Retry only the anonymous-recipient
        // case after successful integrity, decryption and signer checks.
        if envelope.disclosed
            || !status
                .lines()
                .any(|s| s == "[GNUPG:] NO_SECKEY 0000000000000000")
            || !status.lines().any(|s| s == "[GNUPG:] GOODMDC")
        {
            break;
        }
    }

    Err("Encrypted manifest or signer verification failed".into())
}

fn valid_signature(status: &str, key: &Writers) -> bool {
    // VALIDSIG ends with the primary fingerprint when a signing subkey
    // was used. The local allowlist contains primary fingerprints.
    let signed = status.lines().any(|line| {
        line.starts_with("[GNUPG:] VALIDSIG ")
            && line
                .split_whitespace()
                .last()
                .is_some_and(|s| key.trusted.contains(&s.to_ascii_uppercase()))
    });

    signed
        && status
            .lines()
            .filter(|s| s.starts_with("[GNUPG:] VALIDSIG "))
            .count()
            == 1
        && status
            .lines()
            .filter(|s| s.starts_with("[GNUPG:] PLAINTEXT "))
            .count()
            == 1
        && status
            .lines()
            .any(|s| s.starts_with("[GNUPG:] DECRYPTION_OKAY"))
        && !status.lines().any(|s| {
            s.starts_with("[GNUPG:] EXPSIG ")
                || s.starts_with("[GNUPG:] EXPKEYSIG ")
                || s.starts_with("[GNUPG:] REVKEYSIG ")
        })
}

impl Snapshot {
    pub fn format(&self) -> Result<Format> {
        Format::from_id(self.refs.values().next().ok_or("Missing snapshot refs")?)
    }

    pub fn read(repo: &Path, commit: &str, key: &Writers) -> Result<Self> {
        let backing_format = Format::repository(repo)?;

        if !backing_format.accepts(commit) {
            return Err("Expected full backing commit ID".into());
        }

        // Check the blob size before loading the manifest into memory.
        let size = pipe(
            backing(repo).args(["cat-file", "-s", &format!("{commit}:{MANIFEST}")]),
            "",
        )?
        .parse::<u64>()?;

        if size > 8 * crate::MIB {
            return Err("Manifest exceeds 8 MiB".into());
        }

        let (manifest, disclosed) = authenticate(repo, commit, key)?;

        // List the backing tree to match each ciphertext blob to a signed pack record.
        let listing = pipe(backing(repo).args(["ls-tree", commit]), "")?;
        let mut blobs = BTreeMap::new();

        for line in listing.lines() {
            let (meta, name) = line.split_once('\t').ok_or("Invalid tree entry")?;

            if !meta
                .strip_prefix("100644 blob ")
                .is_some_and(|id| backing_format.accepts(id))
                || name.len() != 64
                || !name.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("Unexpected backing tree mode".into());
            }

            if name != MANIFEST {
                blobs.insert(name, line);
            }
        }

        let mut state = Self {
            disclosed,
            ..Self::default()
        };
        let mut refs = String::new();
        let mut identity = false;

        for line in manifest.lines().filter(|s| !s.is_empty()) {
            if let Some(rest) = line.strip_prefix("extn gpgpack-peeled ") {
                let (id, name) = rest.split_once(' ').ok_or("Invalid peeled tag")?;

                if !name.starts_with("refs/tags/")
                    || state
                        .peeled
                        .insert(name.to_owned(), id.to_owned())
                        .is_some()
                {
                    return Err("Invalid peeled tag".into());
                }
                continue;
            }

            if let Some(rest) = line.strip_prefix("extn gpgpack-parents ") {
                let parents: Vec<_> = rest.split_whitespace().map(str::to_owned).collect();

                if !state.history.is_empty()
                    || parents.is_empty()
                    || parents.len() > 128
                    || parents.iter().any(|p| !backing_format.accepts(p))
                {
                    return Err("Invalid signed history".into());
                }

                state.history = parents;
                continue;
            }

            if let Some(rest) = line.strip_prefix("extn gpgpack-writers ") {
                let roster = Writers::parse(rest)?;

                if !state.roster.is_empty() || !roster.trusted.is_subset(&key.trusted) {
                    return Err("Signed writers differ from locally authorized identities".into());
                }

                state.roster = roster.roster();
                continue;
            }

            if let Some(pack) = line.strip_prefix("pack :SHA256:") {
                let (digest, secret) = pack.split_once(' ').ok_or("Malformed pack record")?;

                if digest.len() != 64
                    || !digest.bytes().all(|b| b.is_ascii_hexdigit())
                    || secret.len() != 84
                    || !secret
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
                {
                    return Err("Invalid pack record".into());
                }

                // Consume each entry once. This catches repeated records
                // here and leaves any unsigned extra blobs for the final check.
                let entry = blobs
                    .remove(digest)
                    .ok_or("Missing or repeated encrypted pack")?;
                state.tree += entry;
                state.tree.push('\n');
            } else if line.strip_prefix("repo :id:").is_some_and(|id| {
                id.len() == 20
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
            }) && !identity
            {
                identity = true;
                state.identity = line.to_owned();
            } else {
                refs += line;
                refs.push('\n');
                continue;
            }

            state.records += line;
            state.records.push('\n');
        }

        state.refs = references(&refs)?;

        let source = state.format()?;

        if state
            .peeled
            .iter()
            .any(|(name, id)| !source.accepts(id) || !state.refs.contains_key(name))
        {
            return Err("Missing annotated tag".into());
        }
        if !identity || !blobs.is_empty() || state.tree.is_empty() || state.refs.is_empty() {
            return Err("Incomplete or unsupported snapshot".into());
        }

        Ok(state)
    }

    // Git interprets ^OID as an exclusion. Previously published tips
    // exclude their reachable history from the next incremental pack.
    pub fn revisions(&self, current: &BTreeMap<String, String>) -> Result<Vec<String>> {
        let mut ids: Vec<_> = current.values().cloned().collect();

        for (name, old) in &self.refs {
            let new = current.get(name).ok_or("Ref deletion is unsupported")?;

            // Use Git ancestry to allow branch fast-forwards while keeping existing tags fixed.
            if old != new
                && (name.starts_with("refs/tags/")
                    || !crate::git()
                        .args(["merge-base", "--is-ancestor", old, new])
                        .status()?
                        .success())
            {
                return Err(format!("Refusing replacement of {name}").into());
            }

            ids.push(format!("^{old}"));
        }

        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_mixed_or_incomplete_source_ids() {
        let sha1 = "a".repeat(40);
        let sha256 = "b".repeat(64);

        assert!(references(&format!("{sha256} refs/heads/main")).is_ok());
        assert!(references(&format!("{sha1} refs/heads/main\n{sha256} refs/tags/v1")).is_err());
        assert!(references(&format!("{} refs/heads/main", &sha256[..63])).is_err());
        assert!(references(&format!("{}z refs/heads/main", &sha256[..63])).is_err());
    }

    #[test]
    fn preserve_existing_history_and_exclude_it_from_packing() {
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        let refs = references(&format!("{old} refs/heads/main\n{old} refs/tags/v1")).unwrap();
        let snapshot = Snapshot {
            refs,
            ..Default::default()
        };

        let mut current = snapshot.refs.clone();
        current.insert("refs/heads/extra".into(), new.clone());
        let ids = snapshot.revisions(&current).unwrap();

        assert!(ids.contains(&format!("^{old}")));
        assert!(ids.contains(&new));

        current.insert("refs/tags/v1".into(), new);
        assert!(snapshot.revisions(&current).is_err());
        assert!(snapshot.revisions(&BTreeMap::new()).is_err());
    }

    #[test]
    fn reject_duplicate_refs_and_unknown_records() {
        let line = format!("{} refs/heads/main", "a".repeat(40));

        assert!(references(&format!("{line}\n{line}")).is_err());
        assert!(references("extn unknown").is_err());
    }
}
