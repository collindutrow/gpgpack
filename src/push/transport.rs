//! Git resolves the destination from the source repository, while all
//! network operations use only the encrypted cache as their Git directory.

use super::{Result, backing};
use std::{path::Path, process::Command};

pub(super) fn transport(cache: &Path) -> Result<Command> {
    // Ask Git where relative destinations start. Bare repositories have no worktree.
    let root = if crate::query(&["rev-parse", "--is-bare-repository"])? == "true" {
        crate::query(&["rev-parse", "--absolute-git-dir"])?
    } else {
        crate::query(&["rev-parse", "--show-toplevel"])?
    };

    let mut cmd = backing(cache);
    cmd.current_dir(root).env("GIT_DIR", cache);

    Ok(cmd)
}
