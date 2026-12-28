//! Git remote-helper push protocol. stdout belongs exclusively to Git.

use super::{Cache, Format, Result, cache::FirstUse, publish_refs};
use crate::{git, query};
use std::io::{self, BufRead, Write};

pub(crate) fn remote() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let name = args.next().ok_or("Missing remote name")?;
    let url = args.next().ok_or("Missing Git destination")?;

    let mut report_format = false;
    let mut dry_run = false;
    let mut session = None;
    let mut lines = io::stdin().lock().lines();

    while let Some(command) = lines.next() {
        match command?.as_str() {
            "" => break,
            "capabilities" => println!("push\nfetch\noption\nobject-format\n"),
            "option object-format true" => {
                report_format = true;
                println!("ok");
            }
            command @ ("list for-push" | "list") => {
                let cache = connect(&name, &url, false)?;
                let snapshot = cache.snapshot()?;

                // Clone needs the signed source format before parsing the first ref.
                let format = if snapshot.refs.is_empty() {
                    Format::local()?
                } else {
                    snapshot.format()?
                };

                if command == "list for-push" && format != Format::local()? {
                    return Err("Cannot push across different source object formats".into());
                }

                if report_format {
                    println!(":object-format {}", format.name());
                } else if command == "list" && format == Format::Sha256 {
                    return Err("Git must support object-format negotiation for SHA-256".into());
                }

                for (name, id) in &snapshot.refs {
                    println!("{id} {name}");
                    if let Some(target) = snapshot.peeled.get(name) {
                        println!("{target} {name}^{{}}");
                    }
                }

                println!();
                session = Some((cache, snapshot));
            }
            line if line.starts_with("fetch ") => {
                let (cache, snapshot) = session.as_ref().ok_or("Missing remote discovery")?;
                let mut request = line.to_owned();

                loop {
                    let (oid, name) = request
                        .strip_prefix("fetch ")
                        .and_then(|s| s.split_once(' '))
                        .ok_or("Invalid fetch batch")?;

                    if !snapshot.refs.get(name).is_some_and(|id| id == oid) {
                        return Err("Unadvertised fetch".into());
                    }

                    request = lines.next().ok_or("Truncated fetch batch")??;
                    if request.is_empty() {
                        break;
                    }
                }

                super::fetch::import(cache, snapshot)?;
                println!();
            }
            "option dry-run true" => {
                dry_run = true;
                println!("ok");
            }
            option if option.starts_with("option ") => println!("unsupported"),
            line if line.starts_with("push ") => {
                let (cache, snapshot) = session.take().ok_or("Missing remote discovery")?;

                // Git sends only the requested updates. Carry forward every
                // other branch and tag when building the replacement snapshot.
                let mut refs = snapshot.refs.clone();
                let mut updates = vec![line.to_owned()];

                loop {
                    let more = lines.next().ok_or("Truncated push batch")?;
                    let more = more?;

                    if more.is_empty() {
                        break;
                    }
                    updates.push(more);
                }

                let mut dests = std::collections::BTreeSet::new();

                for update in updates {
                    let pair = update.strip_prefix("push ").ok_or("Invalid push batch")?;
                    let (src, dst) = pair.split_once(':').ok_or("Missing destination")?;

                    // Let Git validate the destination ref name before including it in the batch.
                    if src.is_empty()
                        || src.starts_with('+')
                        || !(dst.starts_with("refs/heads/") || dst.starts_with("refs/tags/"))
                        || !git().args(["check-ref-format", dst]).status()?.success()
                        || !dests.insert(dst.to_owned())
                    {
                        return Err("Only non-forced branch and tag updates are supported".into());
                    }

                    // Resolve the requested source to an object ID without peeling annotated tags.
                    let id = query(&[
                        "rev-parse",
                        "--verify",
                        "--end-of-options",
                        &format!("{src}^{{object}}"),
                    ])?;

                    // Check the object type because branch tips must point to commits.
                    if dst.starts_with("refs/heads/")
                        && query(&["cat-file", "-t", &id])? != "commit"
                    {
                        return Err("Branch requires a commit".into());
                    }

                    refs.insert(dst.to_owned(), id);
                }

                // One backing commit publishes the whole batch, so every
                // destination receives the same success or failure status.
                let result = if dry_run {
                    snapshot.revisions(&refs).map(|_| ())
                } else {
                    publish_refs(&cache, snapshot, refs)
                };

                for dst in dests {
                    if result.is_ok() {
                        println!("ok {dst}");
                    } else {
                        println!("error {dst} publication failed");
                    }
                }

                println!();
                io::stdout().flush()?;
                result?;
            }
            _ => return Err("Unsupported Git remote helper request".into()),
        }

        io::stdout().flush()?;
    }

    Ok(())
}

// Only an absent setting permits fallback. Never treat a second fingerprint
// as an implicit peer or silently replace a broken local identity.
fn signing_key(name: &str) -> Result<String> {
    let remote = format!("remote.{name}.gpgpackkey");

    for (scope, field) in [
        ("--local", remote.as_str()),
        ("--local", "gpgpack.key"),
        ("--global", "gpgpack.key"),
    ] {
        // Read all values at this scope so duplicate signing keys cannot go unnoticed.
        let result = git()
            .args(["config", scope, "--null", "--get-all", field])
            .output()?;

        if result.status.code() == Some(1) && result.stderr.is_empty() {
            continue;
        }
        if !result.status.success() {
            return Err(format!("Cannot read {scope} {field}").into());
        }

        let key = result.stdout.strip_suffix(&[0]).unwrap_or_default();

        if key.len() != 40 || !key.iter().all(u8::is_ascii_hexdigit) {
            return Err(format!("Set {scope} {field} to one 40-character GPG fingerprint").into());
        }

        return Ok(std::str::from_utf8(key)?.to_owned());
    }

    Err(format!("Configure git config --global gpgpack.key <fingerprint> or git config --local {remote} <fingerprint>").into())
}

pub(super) fn connect(name: &str, url: &str, abort: bool) -> Result<Cache> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Configure a named Git remote".into());
    }

    let mut key = signing_key(name)?;

    // Read the peer allowlist only from this repository’s remote configuration.
    let peers = git()
        .args([
            "config",
            "--local",
            "--get",
            &format!("remote.{name}.gpgpackpeers"),
        ])
        .output()?;

    if peers.status.success() {
        key.push(' ');
        key += std::str::from_utf8(&peers.stdout)?.trim();
    } else if peers.status.code() != Some(1) {
        return Err("Cannot read peer configuration".into());
    }

    let field = format!("remote.{name}.gpgpackcheckpoint");

    // Distinguish an absent checkpoint from an explicit pin or an empty-only policy.
    let result = git()
        .args(["config", "--local", "--null", "--get-all", &field])
        .output()?;

    let policy = match result.status.code() {
        Some(1) if result.stderr.is_empty() => FirstUse::Verify,
        Some(0) => {
            let value = std::str::from_utf8(&result.stdout)?
                .strip_suffix('\0')
                .ok_or("Invalid checkpoint configuration")?;

            match value {
                "empty" => FirstUse::Empty,
                _ if Format::from_id(value).is_ok() => FirstUse::Pinned(value.to_ascii_lowercase()),
                _ => {
                    return Err(
                        format!("Set {field} to one trusted backing commit or 'empty'").into(),
                    );
                }
            }
        }
        _ => return Err(format!("Cannot read {field}").into()),
    };

    Cache::connect(url, &key, policy, true, abort, Some(name))
}
