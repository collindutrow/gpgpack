#![cfg(unix)]

use std::{fs, path::Path, process::Command};

fn snapshot(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files = Vec::new();

    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();

        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            files.push((path.clone(), fs::read(path).unwrap()));
        }
    }

    files.sort();
    files
}

#[test]
fn plans_without_changing_source() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("gpgpack-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let repo = root.join("source");
    fs::create_dir(&repo).unwrap();

    // Run fixture Git commands without relying on a developer identity or signing key.
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(&repo)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgSign=false",
                    "-c",
                    "core.hooksPath=/dev/null"
                ])
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };

    // Initialize the source repository whose files must survive planning unchanged.
    git(&["init", "-q"]);

    let mut seed = 101_u32;

    for i in 0..4 {
        let data: Vec<u8> = (0..if i == 3 { 1_300_000 } else { 610_000 })
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();

        fs::write(repo.join(format!("file-{i}")), data).unwrap();

        // Commit each fixture separately so the planner can exclude earlier revisions.
        git(&["add", "."]);
        git(&["commit", "-qm", "fixture"]);
    }

    let before = snapshot(&repo);

    // Measure the default target independently of the user’s global Git settings.
    let default_plan = Command::new(env!("CARGO_BIN_EXE_git-gpgpack"))
        .current_dir(&repo)
        .env("GIT_CONFIG_GLOBAL", root.join("no-global"))
        .arg("plan")
        .output()
        .unwrap();

    assert!(default_plan.status.success());
    assert!(
        String::from_utf8(default_plan.stdout)
            .unwrap()
            .contains("target 48 MiB")
    );

    let plan = |args: &[&str], success: bool| {
        // Run the planner with a small explicit target to exercise splitting and rejection.
        let out = Command::new(env!("CARGO_BIN_EXE_git-gpgpack"))
            .current_dir(&repo)
            .env("TMPDIR", &root)
            .args(["plan", "--target-mib", "1"])
            .args(args)
            .output()
            .unwrap();

        assert_eq!(out.status.success(), success, "{out:?}");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        String::from_utf8(out.stdout).unwrap()
    };

    assert!(plan(&["HEAD~1"], true).matches("Pack ").count() >= 3);
    assert!(plan(&["HEAD~1", "^HEAD~2"], true).contains("Packs: 1 "));
    assert!(plan(&["HEAD", "^HEAD"], true).contains("Packs: 0 "));
    assert!(plan(&["HEAD"], false).contains("Before encryption"));
    plan(&["missing-ref"], false);
    plan(&["--target-mib", "100"], false);

    assert_eq!(before, snapshot(&repo));
    fs::remove_dir_all(root).unwrap();
}
