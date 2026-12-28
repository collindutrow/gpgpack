//! Replace the published packs using only the authenticated backing snapshot.

use super::{Cache, Result, Scratch, Snapshot, backing, encrypt, fetch, pipe, transfer};
use crate::sizes::Sizes;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn inventory(repo: &Path, path: &Path) -> Result<String> {
    // Git emits sorted, unique IDs, including objects outside the current refs.
    // Stream the list to disk so memory use stays bounded for large histories.
    let status = backing(repo)
        .args([
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname)",
        ])
        .stdout(fs::File::create_new(path)?)
        .status()?;

    if !status.success() || fs::metadata(path)?.len() == 0 {
        return Err("Cannot enumerate the complete snapshot".into());
    }

    // Fingerprint the inventory without storing it as a repository object.
    pipe(
        backing(repo)
            .args(["hash-object", "--no-filters"])
            .arg(path),
        "",
    )
}

fn build(repo: &Path, ids: &Path, scratch: &Scratch, target: u64) -> Result<Vec<PathBuf>> {
    // Restore normal pack compression here. The cache disables it for ciphertext.
    // Giving Git object IDs directly also retains any unreferenced objects.
    let output = backing(repo)
        .args([
            "-c",
            "pack.compression=-1",
            "-c",
            "pack.window=10",
            "-c",
            "core.bigFileThreshold=32m",
            "pack-objects",
            "--non-empty",
            "--quiet",
            "--no-write-bitmap-index",
        ])
        .arg(format!("--max-pack-size={target}m"))
        .arg(scratch.0.join("replacement"))
        .stdin(fs::File::open(ids)?)
        .output()?;

    if !output.status.success() {
        return Err(format!(
            "Cannot rebuild packs: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }

    // pack-objects prints the checksum suffix of each generated pack.
    let format = super::Format::repository(repo)?;
    let mut packs = Vec::new();

    for id in std::str::from_utf8(&output.stdout)?.lines() {
        if !format.accepts(id) {
            return Err("Unexpected pack checksum".into());
        }

        packs.push(scratch.0.join(format!("replacement-{id}.pack")));
    }

    if packs.is_empty() {
        return Err("No replacement packs generated".into());
    }

    Ok(packs)
}

pub(super) fn run(cache: &Cache) -> Result<()> {
    if !cache.pending.is_empty() {
        return Err("Resume or abort the pending transfer before repacking".into());
    }
    if cache.base.is_empty() {
        return Err("Publish an initial branch before repacking".into());
    }

    let sizes = Sizes::read()?;
    let original = cache.snapshot()?;

    // Repacking must not implicitly enroll a writer or change recipient visibility.
    if original.roster != cache.key.roster() || original.disclosed != cache.disclose {
        return Err("Match the published recipient settings or run enroll before repacking".into());
    }

    let scratch = Scratch::create()?;
    let ids = scratch.0.join("original.ids");
    let count = original.tree.lines().count();
    eprintln!("Verifying {count} published packs before repacking");

    // Drop the original plaintext repository before checking the replacement.
    let (expected, packs) = {
        let temp = Scratch::create()?;
        let repo = fetch::quarantine(cache, &original, &temp)?;
        let expected = inventory(&repo, &ids)?;
        let packs = build(&repo, &ids, &scratch, sizes.target)?;

        (expected, packs)
    };

    // Preserve published refs verbatim, including tags absent from this checkout.
    let mut refs = String::new();

    for (name, id) in &original.refs {
        refs += &format!("{id} {name}\n");
    }
    for (name, id) in &original.peeled {
        refs += &format!("extn gpgpack-peeled {id} {name}\n");
    }

    // Carry the original repository identity and ancestry into a fresh pack list.
    let seed = Snapshot {
        records: format!("{}\n", original.identity),
        history: original.history.clone(),
        ..Snapshot::default()
    };

    eprintln!(
        "Replacing {count} encrypted packs with {} new packs",
        packs.len()
    );
    let tree = encrypt(&cache.dir, &packs, refs, cache, seed, &scratch, sizes.file)?;
    let commit = transfer::commit(&cache.dir, &tree, None)?;
    drop(scratch);

    // Read back the signed manifest exactly as a fresh client would.
    let next = Snapshot::read(&cache.dir, &commit, &cache.key)?;

    if next.identity != original.identity
        || next.refs != original.refs
        || next.peeled != original.peeled
        || next.roster != original.roster
        || next.disclosed != original.disclosed
        || next.history.first() != Some(&cache.base)
    {
        return Err("Repack changed published metadata".into());
    }

    // Decrypt and check the new packs in isolation before staging any upload.
    let temp = Scratch::create()?;
    let repo = fetch::quarantine(cache, &next, &temp)?;

    if inventory(&repo, &temp.0.join("replacement.ids"))? != expected {
        return Err("Repack changed the Git object inventory".into());
    }
    drop(temp);

    // Use the normal resumable transfer and its lease on the original backing tip.
    cache.prepare(&commit, sizes.batch)?;
    cache.send(&commit)
}
