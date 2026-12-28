//! Deterministic encrypted batch commits. One leased temporary tag checkpoints
//! the accepted prefix. Publication and tag removal are one atomic transaction.

use super::transport::transport;
use super::{Cache, MANIFEST, MIB, Result, backing, pipe};
use std::{collections::BTreeSet, path::Path};

pub(super) const PLAN: &str = "refs/gpgpack/transfer";

pub(super) fn commit(repo: &Path, tree: &str, parent: Option<&str>) -> Result<String> {
    // Fixed metadata gives identical trees and parents reproducible IDs.
    // The signed manifest carries the writer identity.
    // Create a commit from the encrypted tree without a checkout or index.
    pipe(
        backing(repo)
            .args([
                "-c",
                "user.name=root",
                "-c",
                "user.email=root@localhost",
                "commit-tree",
                tree,
            ])
            .args(parent.into_iter().flat_map(|p| ["-p", p]))
            .env("GIT_AUTHOR_DATE", "1356994801 -0400")
            .env("GIT_COMMITTER_DATE", "1356994801 -0400"),
        "Initial commit\n",
    )
}

fn group(entries: Vec<(String, u64)>, limit: u64) -> Result<Vec<String>> {
    let mut batches = Vec::new();
    let mut used = 0;
    let mut current = String::new();

    for (line, len) in entries {
        if len > limit {
            return Err("One ciphertext exceeds the configured batch budget".into());
        }

        if used + len > limit {
            batches.push(std::mem::take(&mut current));
            used = 0;
        }

        used += len;
        current += &line;
        current.push('\n');
    }

    if !current.is_empty() {
        batches.push(current);
    }

    Ok(batches)
}

impl Cache {
    pub(super) fn plan(&self, id: &str, batch_mib: u64) -> Result<String> {
        let mut known = BTreeSet::new();

        if !self.base.is_empty() {
            // List the confirmed tree to exclude unchanged packs from the upload.
            let listing = pipe(backing(&self.dir).args(["ls-tree", &self.base]), "")?;
            known.extend(listing.lines().map(str::to_owned));
        }

        // Stage only new ciphertext. The manifest travels with the final
        // snapshot so readers never see a partially published update.
        let listing = pipe(backing(&self.dir).args(["ls-tree", id]), "")?;
        let mut entries = Vec::new();

        for line in listing.lines() {
            if known.contains(line) || line.ends_with(MANIFEST) {
                continue;
            }

            let oid = line.split_whitespace().nth(2).ok_or("Missing blob")?;

            // Measure the stored ciphertext when assigning packs to batches.
            let size =
                pipe(backing(&self.dir).args(["cat-file", "-s", oid]), "")?.parse::<u64>()?;
            entries.push((line.to_owned(), size));
        }

        let batches = group(entries, batch_mib * MIB)?;
        let mut parent = None;

        if batches.len() > 1 {
            // Link temporary commits so one tag keeps all accepted batches
            // reachable until the final push removes it.
            for batch in batches {
                // Build a Git tree containing just this batch of ciphertext.
                let tree = pipe(backing(&self.dir).arg("mktree"), &batch)?;
                parent = Some(commit(&self.dir, &tree, parent.as_deref())?);
            }
        }

        Ok(parent.unwrap_or_default())
    }

    fn progress(&self, id: &str) -> Result<(String, String, Vec<String>)> {
        let tag = format!("refs/tags/gpgpack-stage-{id}");

        // Find the last planned stage in the local cache.
        let tip = pipe(
            backing(&self.dir).args(["for-each-ref", "--format=%(objectname)", PLAN]),
            "",
        )?;

        if tip.is_empty() {
            return Ok((tag, String::new(), vec![]));
        }

        // The tag names the last accepted stage. The saved chain recovers
        // the original order even if the configured batch size has changed.
        let stages = pipe(backing(&self.dir).args(["rev-list", "--reverse", &tip]), "")?;
        let stages: Vec<String> = stages.lines().map(String::from).collect();

        // Read the server’s staging tag to determine which batches it accepted.
        let observed = pipe(
            transport(&self.dir)?.args(["ls-remote", "--refs", "--", &self.url, &tag]),
            "",
        )?;
        let accepted = observed.split_whitespace().next().unwrap_or("").to_owned();

        if !accepted.is_empty() && !stages.contains(&accepted) {
            return Err("Unrecognized transfer checkpoint".into());
        }

        Ok((tag, accepted, stages))
    }

    pub(super) fn abort(&self) -> Result<()> {
        if self.pending.is_empty() {
            eprintln!("No pending publication");
            return Ok(());
        }

        let (tag, accepted, _) = self.progress(&self.pending)?;

        if !accepted.is_empty() {
            // Remove only the staging tag still pointing to the observed commit.
            pipe(
                transport(&self.dir)?.args([
                    "push",
                    &format!("--force-with-lease={tag}:{accepted}"),
                    "--",
                    &self.url,
                    &format!(":{tag}"),
                ]),
                "",
            )?;
        }

        // Discard the local proposal and transfer plan together after remote cleanup.
        pipe(
            backing(&self.dir).args(["update-ref", "--stdin"]),
            &format!(
                "delete refs/heads/pending {}\ndelete {PLAN}\n",
                self.pending
            ),
        )?;

        eprintln!(
            "Discarded pending publication {}; source refs unchanged",
            self.pending
        );
        Ok(())
    }

    pub(super) fn upload(&self, id: &str) -> Result<()> {
        let (tag, mut accepted, stages) = self.progress(id)?;
        let skip = stages
            .iter()
            .position(|s| s == &accepted)
            .map_or(0, |i| i + 1);

        let max = std::env::var("GPGPACK_MAX_BATCHES")
            .ok()
            .map(|v| v.parse::<usize>())
            .transpose()?
            .unwrap_or(usize::MAX);

        if skip > 0 {
            eprintln!("Resuming after {skip} accepted batches");
        }

        for (index, stage) in stages.iter().enumerate().skip(skip) {
            if index - skip >= max {
                return Err(
                    "Transfer paused at requested batch limit; resume the saved push".into(),
                );
            }

            eprintln!("Uploading encrypted batch {}/{}", index + 1, stages.len());

            // Advance the staging tag only if it still names the preceding batch.
            pipe(
                transport(&self.dir)?.args([
                    "push",
                    "--progress",
                    &format!("--force-with-lease={tag}:{accepted}"),
                    "--",
                    &self.url,
                    &format!("{stage}:{tag}"),
                ]),
                "",
            )?;
            accepted = stage.clone();
        }

        // The lease fails if another writer advanced master during staging.
        // Publish master and remove our temporary tag in one transaction.
        let mut cmd = transport(&self.dir)?;
        cmd.args([
            "-c",
            "push.useBitmaps=true",
            "push",
            "--progress",
            &format!("--force-with-lease=refs/heads/master:{}", self.base),
        ]);

        if !accepted.is_empty() {
            cmd.args(["--atomic", &format!("--force-with-lease={tag}:{accepted}")]);
        }
        cmd.args(["--", &self.url, &format!("{id}:refs/heads/master")]);
        if !accepted.is_empty() {
            cmd.arg(format!(":{tag}"));
        }

        // Send the completed snapshot and any staging-tag deletion in one push.
        pipe(&mut cmd, "")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_even_across_two_gib() {
        let entries = (0..33).map(|i| (format!("blob{i}"), 64 * MIB)).collect();
        let stages = group(entries, 512 * MIB).unwrap();

        assert_eq!(
            stages.iter().map(|s| s.lines().count()).collect::<Vec<_>>(),
            [8, 8, 8, 8, 1]
        );

        assert!(group(vec![("big".into(), 9)], 8).is_err());
    }
}
