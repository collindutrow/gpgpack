mod push;
mod sizes;

use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
};

const MIB: u64 = 1024 * 1024;
const HELP: &str = "git gpgpack (resume|abort|enroll|repack) REMOTE\ngit gpgpack resume DESTINATION FINGERPRINT\ngit gpgpack push DESTINATION FINGERPRINT EXPECTED_BACKING_COMMIT\n\
git gpgpack push-new DESTINATION FINGERPRINT (all local branches and tags)\n\
git gpgpack plan [--target-mib 1..95] [REF ...]\n\
Measure local Git packs before encryption. Defaults to HEAD and configured sizes (48 MiB pack target).\n\
Use ^REF to exclude reachable history. No network or remote changes.";

struct Scratch(PathBuf);

impl Scratch {
    fn create() -> Result<Self, String> {
        // Git for Windows cannot resolve alternates through verbatim UNC device paths.
        let parent = std::path::absolute(env::temp_dir()).map_err(|e| e.to_string())?;

        for n in 0..100 {
            let dir = parent.join(format!("gpgpack-{}-{n}", std::process::id()));

            match private_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }

        Err("Cannot allocate a private temporary directory".into())
    }
}

#[cfg(unix)]
fn private_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::private_dir;

pub fn helper() -> ExitCode {
    match push::remote() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gpgpack: {e}");
            ExitCode::FAILURE
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "Warning: plaintext scratch cleanup failed at {:?}: {e}",
                self.0
            );
        }
    }
}

// Source-side commands must stay local, including in partial clones.
// Network transfers use the separate backing repository in push.rs.
fn git() -> Command {
    let mut cmd = Command::new("git");
    cmd.env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ALLOW_PROTOCOL", "");

    cmd
}

fn query(args: &[&str]) -> Result<String, String> {
    // Capture Git output for parsing and keep diagnostics on the error path.
    let output = git().args(args).output().map_err(|e| e.to_string())?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }

    Ok(String::from_utf8(output.stdout)
        .map_err(|e| e.to_string())?
        .trim()
        .to_owned())
}

fn generate(temp: &Scratch, target: u64, refs: Vec<String>) -> Result<Vec<PathBuf>, String> {
    generate_with(temp, target, refs, &[])
}

fn generate_with(
    temp: &Scratch,
    target: u64,
    refs: Vec<String>,
    extra: &[String],
) -> Result<Vec<PathBuf>, String> {
    // Check for missing ancestors before calculating the objects to publish.
    if query(&["rev-parse", "--is-shallow-repository"])? != "false" {
        return Err("A shallow repository cannot establish full history coverage".into());
    }

    let mut revisions = String::new();

    for name in refs {
        let rev = name.strip_prefix('^').unwrap_or(&name);

        // Resolve the revision to a full object ID before passing it to pack-objects.
        let oid = query(&[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{object}}"),
        ])?;

        if rev != name {
            revisions.push('^');
        }
        revisions.push_str(&oid);
        revisions.push('\n');
    }

    // Git finalizes packs by renaming files from its object directory.
    // Keep those writes on the scratch filesystem, even across mounts.
    // Locate the source object store for read access through Git alternates.
    let source = query(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "objects",
    ])?;

    if !std::path::Path::new(&source).is_absolute() || source.contains(['\n', '\r']) {
        return Err("Unsupported object directory path".into());
    }

    let objects = temp.0.join("objects");
    fs::create_dir_all(objects.join("info")).map_err(|e| e.to_string())?;
    fs::write(objects.join("info/alternates"), format!("{source}\n")).map_err(|e| e.to_string())?;

    // Compaction supplies individual objects from packs we are retiring.
    // Expand the new revisions first so pack-objects receives one flat list
    // and does not walk the entire history of each extra commit.
    let mut mode = vec!["--revs"];

    if !extra.is_empty() {
        mode.clear();

        // Ask rev-list for object IDs only, omitting the path names it normally prints.
        let mut list = git()
            .args(["rev-list", "--objects", "--no-object-names", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let stdin = list.stdin.take().unwrap();

        // Drain stdout while feeding stdin. Either pipe can fill first.
        let writer = std::thread::spawn(move || {
            let mut stream = stdin;
            stream.write_all(revisions.as_bytes())
        });

        let result = list.wait_with_output().map_err(|e| e.to_string())?;
        writer
            .join()
            .map_err(|_| "revision writer failed")?
            .map_err(|e| e.to_string())?;

        if !result.status.success() {
            return Err("Cannot enumerate new objects".into());
        }

        revisions = String::from_utf8(result.stdout).map_err(|e| e.to_string())?;
        revisions += &extra.join("\n");
        revisions.push('\n');
    }

    // Have Git write size-bounded packs and their indexes under the scratch root.
    let mut child = git()
        .env("GIT_OBJECT_DIRECTORY", &objects)
        .args(["-c", "core.bigFileThreshold=32m"])
        .args([
            "pack-objects",
            "--non-empty",
            "--quiet",
            "--no-write-bitmap-index",
        ])
        .args(mode)
        .arg(format!("--max-pack-size={target}m"))
        .arg(temp.0.join("candidate"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;

    let input = child.stdin.take().unwrap().write_all(revisions.as_bytes());
    let status = child.wait().map_err(|e| e.to_string())?;

    if !status.success() {
        return Err("Git pack generation failed".into());
    }
    input.map_err(|e| e.to_string())?;

    let format = query(&["rev-parse", "--show-object-format"])?;
    let mut packs = Vec::new();

    for entry in fs::read_dir(&temp.0).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();

        if path.extension().is_some_and(|ext| ext == "pack") {
            // Check each pack against its index before using it for planning or encryption.
            let status = git()
                .arg("verify-pack")
                .arg(format!("--object-format={format}"))
                .arg(path.with_extension("idx"))
                .status()
                .map_err(|e| e.to_string())?;

            if !status.success() {
                return Err("Pack verification failed".into());
            }

            packs.push(path);
        }
    }

    Ok(packs)
}

fn plan(target: u64, refs: Vec<String>) -> Result<(), String> {
    let temp = Scratch::create()?;
    let mut sizes = generate(&temp, target, refs)?
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()))
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| e.to_string())?;
    sizes.sort_unstable_by(|a, b| b.cmp(a));

    println!("Before encryption | target {target} MiB");
    for (i, size) in sizes.iter().enumerate() {
        println!(
            "Pack {}  {:.2} MiB  ({size} bytes)",
            i + 1,
            *size as f64 / MIB as f64
        );
    }

    println!(
        "Packs: {} | Total: {} bytes",
        sizes.len(),
        sizes.iter().sum::<u64>()
    );

    if sizes.first().is_some_and(|size| *size > target * MIB) {
        return Err("Git produced a pack above target. A single object may be too large.".into());
    }

    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);

    match args.next().as_deref() {
        Some("plan") => {}
        Some(action @ ("resume" | "abort" | "enroll" | "repack")) if args.len() == 1 => {
            return push::manage(&args.next().ok_or(HELP)?, action).map_err(|e| e.to_string());
        }
        Some(action @ ("push-new" | "push" | "resume")) => {
            let url = args.next().ok_or(HELP)?;
            let key = args.next().ok_or(HELP)?;
            let expected = if action == "push" {
                Some(args.next().ok_or(HELP)?)
            } else {
                None
            };

            if args.next().is_some() {
                return Err(HELP.into());
            }

            if action == "resume" {
                return push::resume(&url, &key).map_err(|e| e.to_string());
            }

            return push::publish(&url, &key, expected.as_deref()).map_err(|e| e.to_string());
        }
        None | Some("--help" | "-h") => {
            println!("{HELP}");
            return Ok(());
        }
        _ => return Err(HELP.into()),
    }

    let mut target = None;
    let mut refs = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--target-mib" => {
                target = Some(
                    args.next()
                        .and_then(|s| s.parse().ok())
                        .filter(|n| (1..=sizes::MAX_FILE_MIB).contains(n))
                        .ok_or("Expected a target of 1 to 95 MiB")?,
                )
            }
            s if s.starts_with('-') => return Err(HELP.into()),
            _ => refs.push(arg),
        }
    }

    if refs.is_empty() {
        refs.push("HEAD".into());
    }

    if refs.iter().all(|r| r.starts_with('^')) {
        return Err("Include at least one positive ref".into());
    }

    let target = match target {
        Some(value) => value,
        None => sizes::Sizes::read()?.target,
    };

    plan(target, refs)
}

pub fn cli() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gpgpack: {e}");
            ExitCode::FAILURE
        }
    }
}
