//! Resolve publication sizes once per new push or planning run.

use crate::git;

pub(crate) const MAX_FILE_MIB: u64 = 95;

pub(crate) struct Sizes {
    pub target: u64,
    pub file: u64,
    pub batch: u64,
}

fn setting(field: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    for scope in ["--local", "--global"] {
        // Read each Git scope separately so local values override only this setting.
        let result = git()
            .args(["config", scope, "--get-all", field])
            .output()
            .map_err(|e| e.to_string())?;

        if result.status.code() == Some(1) && result.stderr.is_empty() {
            continue;
        }
        if !result.status.success() {
            return Err(format!("Cannot read {scope} {field}"));
        }

        return std::str::from_utf8(&result.stdout)
            .ok()
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|v| (min..=max).contains(v))
            .ok_or_else(|| format!("Set {scope} {field} to one integer from {min} to {max}"));
    }

    Ok(default)
}

impl Sizes {
    pub fn read() -> Result<Self, String> {
        let file = setting("gpgpack.maxFileMiB", MAX_FILE_MIB, 2, MAX_FILE_MIB)?;
        let batch = setting("gpgpack.batchMiB", 512, 4, 1024)?;
        let target = setting("gpgpack.packMiB", 48, 1, MAX_FILE_MIB)?;

        // Leave room for encryption even when a local limit is smaller
        // than the inherited pack target. Check actual ciphertext separately.
        Ok(Self {
            target: target.min(file.min(batch) - 1),
            file,
            batch,
        })
    }
}
