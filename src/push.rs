//! Publish encrypted snapshots using an explicit expected backing ref.

mod cache;
mod fetch;
mod format;
mod maintenance;
mod protocol;
mod recipients;
mod repack;
mod snapshot;
mod transfer;
mod transport;
mod writers;

use super::{MIB, Scratch, generate_with, query, sizes::Sizes};
use cache::Cache;
use format::Format;
pub(crate) use protocol::remote;
use snapshot::Snapshot;
use std::{
    error::Error,
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use writers::Writers;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// git-remote-gcrypt locates the encrypted manifest by this fixed tree name.
const MANIFEST: &str = "91bd0c092128cf2e60e1a608c31e92caf1f9c1595f83f2890ef17c0e4881aa0a";

fn pipe(cmd: &mut Command, input: &str) -> Result<String> {
    // Pipe input to the child and close stdin so it can finish reading.
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input.as_bytes());
    let result = child.wait_with_output()?;

    if !result.status.success() {
        return Err(format!(
            "{} failed: {}",
            cmd.get_program().to_string_lossy(),
            result.status
        )
        .into());
    }

    sent?;
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn gpg() -> Command {
    // Use consistent batch settings and skip recompression of Git pack data.
    let mut c = Command::new("gpg");
    c.args([
        "--no-options",
        "--batch",
        "--no-tty",
        "--compress-algo",
        "none",
    ]);

    c
}

fn random(bytes: &str) -> Result<String> {
    // Base64 encodes each group of three random bytes as four characters.
    // The manifest stores the result as a single whitespace-delimited field.
    let expected = bytes.parse::<usize>()?.div_ceil(3) * 4;

    // Ask GPG for fresh random bytes encoded as a single printable value.
    let value = pipe(gpg().args(["--armor", "--gen-random", "1", bytes]), "")?;

    if value.len() != expected || value.contains(char::is_whitespace) {
        return Err("Invalid random key output".into());
    }

    Ok(value)
}

fn backing(dir: &Path) -> Command {
    let mut c = Command::new("git");

    // The remote helper inherits the source Git environment. Changing
    // directories alone would still let GIT_DIR redirect backing writes.
    for (k, _) in std::env::vars_os() {
        if matches!(
            k.to_str(),
            Some(
                "GIT_DIR"
                    | "GIT_WORK_TREE"
                    | "GIT_COMMON_DIR"
                    | "GIT_OBJECT_DIRECTORY"
                    | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
                    | "GIT_INDEX_FILE"
                    | "GIT_NAMESPACE"
                    | "GIT_AUTHOR_NAME"
                    | "GIT_AUTHOR_EMAIL"
                    | "GIT_COMMITTER_NAME"
                    | "GIT_COMMITTER_EMAIL"
            )
        ) {
            c.env_remove(k);
        }
    }

    c.env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .current_dir(dir)
        .args([
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "gc.auto=0",
            "-c",
            "pack.compression=0",
            "-c",
            "pack.window=0",
            "-c",
            "pack.threads=2",
            "-c",
            "commit.gpgSign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "push.followTags=false",
            "-c",
            "push.gpgSign=false",
        ]);

    c
}

fn store(repo: &Path, path: &Path, name: &str, limit: u64) -> Result<String> {
    let size = fs::metadata(path)?.len();

    if size == 0 || size > limit * MIB {
        return Err(format!(
            "Encrypted file outside size bounds ({size} bytes, limit {limit} MiB)"
        )
        .into());
    }

    eprintln!("Encrypted {name}: {size} bytes");

    // Write the exact ciphertext to the cache without applying Git content filters.
    let blob = pipe(
        backing(repo)
            .args(["hash-object", "-w", "--no-filters"])
            .arg(path),
        "",
    )?;

    Ok(format!("100644 blob {blob}\t{name}\n"))
}

fn encrypt(
    repo: &Path,
    packs: &[std::path::PathBuf],
    mut manifest: String,
    cache: &Cache,
    previous: Snapshot,
    scratch: &Scratch,
    file_limit: u64,
) -> Result<String> {
    // Reuse both halves of every unchanged pack: its encrypted blob in
    // the backing tree and its decryption secret in the signed manifest.
    let mut tree = previous.tree;
    manifest += &format!("extn gpgpack-writers {}\n", cache.key.roster());

    if !cache.base.is_empty() {
        let history = std::iter::once(cache.base.as_str())
            .chain(previous.history.iter().map(String::as_str))
            .take(128)
            .collect::<Vec<_>>();
        manifest += &format!("extn gpgpack-parents {}\n", history.join(" "));
    }

    manifest += &previous.records;

    for path in packs {
        // Each pack gets its own secret. Enrolling a writer only requires
        // sharing those secrets through a newly encrypted manifest.
        let secret = random("63")?;
        let cipher = path.with_extension("gpg");

        // Encrypt with AES-256. Feed the secret through stdin to keep it out of process arguments.
        pipe(
            gpg()
                .args([
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--no-symkey-cache",
                    "--cipher-algo",
                    "AES256",
                    "--output",
                ])
                .arg(&cipher)
                .arg("--symmetric")
                .arg(path),
            &format!("{secret}\n"),
        )?;

        // Hash the ciphertext so readers can verify a pack before decrypting it.
        let hash = pipe(
            gpg()
                .args(["--with-colons", "--print-md", "SHA256"])
                .arg(&cipher),
            "",
        )?;

        // Extract the digest from the colon-delimited output and normalize its case.
        let digest = hash
            .split(':')
            .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("Missing SHA256")?
            .to_ascii_lowercase();

        // Use the digest as the blob name and pair it with the secret in the manifest.
        tree += &store(repo, &cipher, &digest, file_limit)?;
        manifest += &format!("pack :SHA256:{digest} {secret}\n");
    }

    // Give a new backup a stable identity that later snapshots must preserve.
    if previous.records.is_empty() {
        manifest += &format!("repo :id:{}\n", random("15")?);
    }

    // Leave room under the 8 MiB encrypted limit for the signature and recipient packets.
    if manifest.len() > 7 * MIB as usize {
        return Err("Manifest too large".into());
    }

    // Sign with the local key. The configured fingerprints determine recipient trust.
    let file = scratch.0.join("manifest.gpg");
    let mut sign = gpg();
    sign.args([
        "--local-user",
        &cache.key.local,
        "--trust-model",
        "always",
        "--digest-algo",
        "SHA256",
    ]);

    // Select whether GPG exposes each recipient’s key ID in the encrypted envelope.
    for recipient in &cache.key.trusted {
        let flag = if cache.disclose {
            "--recipient"
        } else {
            "--hidden-recipient"
        };
        sign.args([flag, recipient]);
    }

    // Sign the manifest and encrypt it for every configured writer.
    pipe(
        sign.arg("--output")
            .arg(&file)
            .args(["--sign", "--encrypt"]),
        &manifest,
    )?;

    // Check what GPG actually emitted before adding it to the backing tree.
    let bytes = fs::read(&file)?;
    let envelope = recipients::Envelope::parse(&bytes)?;

    if envelope.disclosed != cache.disclose || envelope.count() != cache.key.trusted.len() {
        return Err("GPG output differs from the requested recipient visibility or count".into());
    }
    if fs::metadata(&file)?.len() > 8 * MIB {
        return Err("Encrypted manifest too large".into());
    }

    tree += &store(repo, &file, MANIFEST, file_limit)?;
    fs::remove_file(file)?;

    // Build the backing Git tree from the encrypted packs and manifest.
    pipe(backing(repo).arg("mktree"), &tree)
}

pub fn publish(url: &str, key: &str, expected: Option<&str>) -> Result<()> {
    let cache = Cache::open(url, key, expected, false)?;
    let previous = cache.snapshot()?;

    // Collect all local branches and tags for the standalone push command.
    let refs = query(&[
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/heads",
        "refs/tags",
    ])?;

    if refs.is_empty() {
        return Err("Expected a nonempty repository".into());
    }

    let current = snapshot::references(&refs)?;
    publish_refs(&cache, previous, current)
}

fn publish_refs(
    cache: &Cache,
    mut previous: Snapshot,
    current: std::collections::BTreeMap<String, String>,
) -> Result<()> {
    let repo = &cache.dir;
    let format = Format::local()?;

    if current.values().any(|id| !format.accepts(id))
        || (!previous.refs.is_empty() && previous.format()? != format)
    {
        return Err("Source object format differs from the published repository".into());
    }

    // Re-encrypting would change blob IDs and invalidate the saved batches.
    if !cache.pending.is_empty() {
        let saved = Snapshot::read(repo, &cache.pending, &cache.key)?;

        if saved.refs != current {
            return Err("Interrupted publication differs from requested refs. Use git gpgpack resume REMOTE to finish the saved push.".into());
        }

        cache.validate_pending(&saved)?;
        return cache.send(&cache.pending);
    }

    if previous.refs == current
        && previous.roster == cache.key.roster()
        && previous.disclosed == cache.disclose
    {
        eprintln!("Up to date");
        return Ok(());
    }

    let temp = Scratch::create()?;
    let mut refs = current
        .iter()
        .map(|(name, id)| format!("{id} {name}\n"))
        .collect::<String>();
    let ids = previous.revisions(&current)?;

    for (name, id) in current
        .iter()
        .filter(|(name, _)| name.starts_with("refs/tags/"))
    {
        // Resolve annotated tags to the underlying object Git advertises alongside each tag.
        let peeled = query(&["rev-parse", "--verify", &format!("{id}^{{}}")])?;

        if &peeled != id {
            refs += &format!("extn gpgpack-peeled {peeled} {name}\n");
        }
    }

    let sizes = Sizes::read()?;
    let extra = if previous.refs == current {
        vec![]
    } else {
        maintenance::compact(repo, &temp, &mut previous)?
    };

    let packs = generate_with(&temp, sizes.target, ids, &extra)?;
    eprintln!(
        "Reusing {} encrypted packs; adding {}",
        previous.tree.lines().count(),
        packs.len()
    );

    let tree = encrypt(repo, &packs, refs, cache, previous, &temp, sizes.file)?;
    let commit = transfer::commit(repo, &tree, None)?;
    let proposed = Snapshot::read(repo, &commit, &cache.key)?;

    if proposed.refs != current || proposed.roster != cache.key.roster() {
        return Err("Prepared snapshot refs differ".into());
    }

    cache.prepare(&commit, sizes.batch)?;
    cache.send(&commit)
}

pub fn resume(url: &str, key: &str) -> Result<()> {
    resume_cache(Cache::open(url, key, None, true)?)
}

pub fn manage(name: &str, action: &str) -> Result<()> {
    if name.starts_with('-') {
        return Err("Invalid remote name".into());
    }

    // Use the push destination even when the remote has a separate fetch URL.
    let raw = query(&["remote", "get-url", "--push", name])?;
    let url = raw
        .strip_prefix("gpgpack::")
        .ok_or("Expected a configured GPGPack remote")?;
    let cache = protocol::connect(name, url, action == "abort")?;

    match action {
        "abort" => cache.abort(),
        "repack" => repack::run(&cache),
        "enroll" => {
            let snapshot = cache.snapshot()?;

            if snapshot.refs.is_empty() {
                return Err("Publish an initial branch first".into());
            }

            let current = snapshot.refs.clone();
            publish_refs(&cache, snapshot, current)
        }
        _ => resume_cache(cache),
    }
}

fn resume_cache(cache: Cache) -> Result<()> {
    if cache.pending.is_empty() {
        eprintln!("No pending publication");
        return Ok(());
    }

    let saved = Snapshot::read(&cache.dir, &cache.pending, &cache.key)?;
    cache.validate_pending(&saved)?;
    cache.snapshot()?.revisions(&saved.refs)?;

    cache.send(&cache.pending)
}
