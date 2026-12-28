//! Private ciphertext object store. Ref transactions journal publication.

use super::transfer::PLAN;
use super::transport::transport;
use super::{Format, Writers};
use super::{Result, Snapshot, backing, pipe};
use crate::{private_dir, query};
use std::{fs, path::PathBuf};

// TIP is the last confirmed snapshot. PENDING and PLAN survive a crash
// together and are cleared in the same ref transaction that advances TIP.
const TIP: &str = "refs/heads/confirmed";
const PENDING: &str = "refs/heads/pending";

pub(super) enum FirstUse {
    Verify,
    Empty,
    Pinned(String),
}

pub(super) struct Cache {
    pub dir: PathBuf,
    pub url: String,
    pub key: Writers,
    pub disclose: bool,
    pub base: String,
    pub pending: String,
    _lock: fs::File,
}

fn valid_id(s: &str) -> bool {
    Format::from_id(s).is_ok()
}

impl Cache {
    pub fn open(url: &str, key: &str, expected: Option<&str>, automatic: bool) -> Result<Self> {
        let policy = expected.map_or(FirstUse::Empty, |id| FirstUse::Pinned(id.to_owned()));
        Self::connect(url, key, policy, automatic, false, None)
    }

    pub fn connect(
        url: &str,
        key: &str,
        policy: FirstUse,
        automatic: bool,
        abort: bool,
        remote_name: Option<&str>,
    ) -> Result<Self> {
        let expected = match &policy {
            FirstUse::Pinned(id) => Some(id.as_str()),
            _ => None,
        };

        if let Some(id) = expected
            && !valid_id(id)
        {
            return Err("Expected full backing commit".into());
        }

        let disclose = super::recipients::disclosure(remote_name)?;
        let key = Writers::parse(key)?;

        // During clone Git may switch the source format after discovery.
        // Hash outside any repository to retain the original SHA-1 cache key.
        let scratch = crate::Scratch::create()?;
        let name = pipe(
            backing(&scratch.0)
                .env(
                    "GIT_CEILING_DIRECTORIES",
                    scratch.0.parent().ok_or("Missing scratch parent")?,
                )
                .args(["hash-object", "--stdin"]),
            &format!("{url}\n{}", key.local),
        )?;

        // Locate the shared Git directory so linked worktrees use the same cache.
        let dir = PathBuf::from(query(&[
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ])?)
        .join(format!("gpgpack-{name}"));

        if !dir.try_exists()? {
            private_dir(&dir)?;
        }
        if !dir.symlink_metadata()?.is_dir() {
            return Err("Unsafe cache directory".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if dir.metadata()?.permissions().mode() & 0o077 != 0 {
                return Err("Cache must be private to the current user".into());
            }
        }

        let lock = fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("session.lock"))?;
        lock.try_lock()
            .map_err(|_| "Another GPGPack operation holds this cache")?;

        // Discover the backing format before initializing the ciphertext store.
        let advertised = pipe(
            transport(&dir)?.args(["ls-remote", "--refs", "--", url]),
            "",
        )?;

        if !dir.join("HEAD").try_exists()? {
            super::format::initialize_cache(&dir, url, &advertised)?;
        }

        let format = Format::repository(&dir)?;

        if expected.is_some_and(|pin| !format.accepts(pin)) {
            return Err("Checkpoint length differs from the backing repository format".into());
        }

        if advertised.lines().any(|line| {
            !line
                .split_once('\t')
                .is_some_and(|(id, _)| format.accepts(id))
        }) {
            return Err("Remote object format differs from the encrypted cache".into());
        }

        let read = |name: &str| {
            // Read the cached commit ID, returning an empty string for an absent ref.
            pipe(
                backing(&dir).args(["for-each-ref", "--format=%(objectname)", name]),
                "",
            )
        };
        let mut base = read(TIP)?;
        let mut pending = read(PENDING)?;

        let mut remote = "";

        for line in advertised.lines() {
            if let Some(id) = line.strip_suffix("\trefs/heads/master") {
                remote = id;
            }
        }

        // A push can reach the server just before the client loses its
        // connection. The saved commit ID tells us whether it took effect.
        let recovered = !pending.is_empty() && remote == pending;

        if recovered {
            Snapshot::read(&dir, &pending, &key)?;
            Self::confirm(&dir, &pending)?;
            base = std::mem::take(&mut pending);
            eprintln!("Recovered acknowledged snapshot {base}");
        }

        if abort {
            return Ok(Self {
                dir,
                url: url.into(),
                key,
                base,
                pending,
                disclose,
                _lock: lock,
            });
        }

        if !base.is_empty() && !automatic && !recovered && expected != Some(&base) {
            return Err(format!("Expected current checkpoint {base}").into());
        }

        // A verified pin anchors later successors. A newly configured pin
        // must match the confirmed or incoming snapshot even on a warm cache.
        let anchor = dir.join("verified-checkpoint");

        if remote_name.is_some()
            && let Some(pin) = expected
            && !base.is_empty()
            && pin != base
            && pin != remote
            && fs::read_to_string(&anchor).as_deref().ok() != Some(pin)
        {
            return Err("Configured checkpoint differs from the verified backup".into());
        }

        let first_use = base.is_empty() && matches!(policy, FirstUse::Verify);

        if remote != base {
            if !pending.is_empty() {
                return Err("Concurrent publication. Abort the stale transfer, fetch and reconcile before retrying.".into());
            }

            if remote.is_empty()
                || !valid_id(remote)
                || (base.is_empty() && !first_use && expected != Some(remote))
                || (!automatic && !base.is_empty())
            {
                return Err("Missing or unexpected remote checkpoint".into());
            }

            let old = if base.is_empty() {
                None
            } else {
                Some(Snapshot::read(&dir, &base, &key)?)
            };

            eprintln!("Synchronizing encrypted cache");

            // Fetch the backing commit and tree first. Request blobs separately when supported.
            pipe(
                transport(&dir)?.args([
                    "fetch",
                    "--quiet",
                    "--no-tags",
                    "--filter=blob:none",
                    "--no-recurse-submodules",
                    "--",
                    url,
                    "refs/heads/master",
                ]),
                "",
            )?;

            // Discovery and fetch are separate requests. Reject a concurrent
            // update before using the fetched tree as the advertised snapshot.
            if pipe(backing(&dir).args(["rev-parse", "FETCH_HEAD"]), "")? != remote {
                return Err("Remote changed during synchronization".into());
            }

            // Resolve the manifest blob ID from the exact commit observed during discovery.
            let manifest = pipe(
                backing(&dir).args([
                    "rev-parse",
                    "--verify",
                    &format!("{remote}:{}", super::MANIFEST),
                ]),
                "",
            )?;
            fetch_missing(&dir, url, [manifest.as_str()])?;
            let next = Snapshot::read(&dir, remote, &key)?;

            if let Some(prior) = &old
                && (prior.identity != next.identity
                    || prior.format()? != next.format()?
                    || !next.history.contains(&base)
                    || prior.refs.iter().any(|(name, id)| {
                        !next.refs.contains_key(name)
                            || name.starts_with("refs/tags/") && next.refs[name] != *id
                    }))
            {
                return Err(
                    "Refusing rollback, unrelated history, or changed repository identity".into(),
                );
            }

            // Only advance trust after every new pack matches its signed digest.
            fetch_missing(
                &dir,
                url,
                next.tree
                    .lines()
                    .map(|line| line.split_whitespace().nth(2).unwrap_or_default()),
            )?;
            super::maintenance::verify_new(&dir, &next, old.as_ref())?;

            // Advance the confirmed ref only if it still points to the previous snapshot.
            pipe(backing(&dir).args(["update-ref", TIP, remote, &base]), "")?;

            if first_use {
                eprintln!(
                    "Trusted first verified snapshot {remote}. Without a checkpoint, an older or different backup signed by a trusted key cannot be ruled out."
                );
            }

            base = remote.to_owned();
        } else if base.is_empty() {
            // An interrupted initial upload has no master yet. Its own
            // staging tag is the only ref we expect on an empty destination.
            let stage = format!("refs/tags/gpgpack-stage-{pending}");

            if expected.is_some()
                || advertised
                    .lines()
                    .any(|l| pending.is_empty() || l.split_whitespace().nth(1) != Some(&stage))
            {
                return Err("Expected repository missing or destination already occupied".into());
            }
        }

        if remote_name.is_some()
            && let Some(pin) = expected
        {
            // Persist the explicit anchor only after successful verification.
            if fs::read_to_string(&anchor).as_deref().ok() != Some(pin) {
                fs::write(anchor, pin)?;
            }
        }

        Ok(Self {
            dir,
            url: url.into(),
            key,
            base,
            pending,
            disclose,
            _lock: lock,
        })
    }

    pub fn validate_pending(&self, saved: &Snapshot) -> Result<()> {
        if saved.disclosed != self.disclose || saved.roster != self.key.roster() {
            return Err(
                "Saved recipient policy differs. Abort and prepare a new publication.".into(),
            );
        }

        Ok(())
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        if self.base.is_empty() {
            Ok(Snapshot::default())
        } else {
            Snapshot::read(&self.dir, &self.base, &self.key)
        }
    }

    fn confirm(dir: &std::path::Path, id: &str) -> Result<()> {
        // Record success and clear both pending refs in one Git transaction.
        pipe(
            backing(dir).args(["update-ref", "--stdin"]),
            &format!("update {TIP} {id}\ndelete {PENDING} {id}\ndelete {PLAN}\n"),
        )?;

        Ok(())
    }

    pub fn prepare(&self, id: &str, batch_mib: u64) -> Result<()> {
        let plan = self.plan(id, batch_mib)?;
        let mut transaction = format!("create {PENDING} {id}\n");

        if !plan.is_empty() {
            transaction += &format!("create {PLAN} {plan}\n");
        }

        // Save the proposed snapshot and any staged batches before starting the upload.
        pipe(
            backing(&self.dir).args(["update-ref", "--stdin"]),
            &transaction,
        )?;

        Ok(())
    }

    pub fn send(&self, id: &str) -> Result<()> {
        let repo = &self.dir;

        // Bitmaps let send-pack subtract the remote tree even when the new
        // snapshot has no parent. Pack only new loose ciphertext locally.
        pipe(
            backing(repo).args(["repack", "-d", "--no-write-bitmap-index"]),
            "",
        )?;

        // Index objects across cache packs so Git can identify ciphertext the server already has.
        pipe(
            backing(repo).args(["multi-pack-index", "write", "--bitmap"]),
            "",
        )?;

        self.upload(id)?;

        // Read back the published tip before retiring the local recovery state.
        if !pipe(
            transport(repo)?.args(["ls-remote", "--", &self.url, "refs/heads/master"]),
            "",
        )?
        .starts_with(id)
        {
            return Err("Cannot confirm publication; retry with the same source refs".into());
        }

        Self::confirm(repo, id)?;

        // Only this private cache is maintained. No source repository GC.
        let packs = repo.join("objects/pack");

        // Consolidate the private cache when incremental repacks leave too many files.
        if let Ok(files) = fs::read_dir(packs)
            && files
                .flatten()
                .filter(|f| f.path().extension().is_some_and(|s| s == "pack"))
                .count()
                > 32
            && pipe(
                backing(repo).args(["repack", "-ad", "--no-write-bitmap-index"]),
                "",
            )
            .is_err()
        {
            eprintln!("Published successfully; encrypted cache maintenance deferred");
        }

        eprintln!("Confirmed backing snapshot {id}");
        Ok(())
    }
}

// Fetch only authenticated tree entries absent from this cache. Servers
// ignoring the filter have already delivered them with the tree.
fn fetch_missing<'a>(
    dir: &std::path::Path,
    url: &str,
    ids: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut missing = Vec::new();

    for id in ids {
        if !valid_id(id) {
            return Err("Invalid backing blob ID".into());
        }

        // Check for a local copy without reading the blob into memory.
        if !backing(dir)
            .args(["cat-file", "-e", id])
            .status()?
            .success()
        {
            missing.push(id);
        }
    }

    for batch in missing.chunks(8) {
        eprintln!("Fetching {} missing encrypted objects", batch.len());

        // Fetch missing objects by ID in small batches to bound each request.
        pipe(
            transport(dir)?
                .args([
                    "fetch",
                    "--no-write-fetch-head",
                    "--quiet",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--",
                    url,
                ])
                .args(batch),
            "",
        )?;
    }

    Ok(())
}
