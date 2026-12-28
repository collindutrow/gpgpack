//! Quarantine decrypted objects until Git proves the signed snapshot complete.

use super::{Cache, Result, Scratch, Snapshot, backing, maintenance, pipe};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};

fn index(mut git: Command, path: &Path) -> Result<()> {
    // Feed the pack to index-pack so Git installs it in the selected object store.
    let status = git
        .args(["index-pack", "--stdin"])
        .stdin(fs::File::open(path)?)
        .stdout(Stdio::null())
        .status()?;

    if !status.success() {
        return Err("Pack import failed".into());
    }

    Ok(())
}

pub(super) fn quarantine(
    cache: &Cache,
    snapshot: &Snapshot,
    temp: &Scratch,
) -> Result<std::path::PathBuf> {
    let isolated = temp.0.join("quarantine");
    fs::create_dir(&isolated)?;

    // Create a temporary bare repository to validate the complete snapshot.
    snapshot.format()?.init(&isolated)?;

    for line in snapshot.tree.lines() {
        let (meta, name) = line.split_once('\t').ok_or("Malformed tree")?;
        let plain = maintenance::decrypt(&cache.dir, temp, snapshot, &meta[12..], name)?;
        index(backing(&isolated), &plain)?;
        fs::remove_file(plain)?;
    }

    // Give fsck the signed refs as roots. A valid pack can still be missing
    // objects needed by a commit in a different pack.
    let refs = snapshot
        .refs
        .iter()
        .map(|(name, id)| format!("create {name} {id}\n"))
        .collect::<String>();

    // Install the advertised refs together in the temporary repository.
    pipe(backing(&isolated).args(["update-ref", "--stdin"]), &refs)?;

    // Check object integrity and reachability across all decrypted packs.
    pipe(
        backing(&isolated).args(["fsck", "--strict", "--full", "--no-dangling"]),
        "",
    )?;

    Ok(isolated)
}

pub(super) fn import(cache: &Cache, snapshot: &Snapshot) -> Result<()> {
    if super::Format::local()? != snapshot.format()? {
        return Err(
            "Local Git object format differs from snapshot. Clone into a new directory.".into(),
        );
    }

    let temp = Scratch::create()?;
    let isolated = quarantine(cache, snapshot, &temp)?;

    // Only verified packs enter the source repository. Git updates its
    // tracking refs after the helper reports a successful fetch.
    for file in fs::read_dir(isolated.join("objects/pack"))? {
        let path = file?.path();

        if path.extension().is_some_and(|ext| ext == "pack") {
            index(crate::git(), &path)?;
        }
    }

    Ok(())
}
