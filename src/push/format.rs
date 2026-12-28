//! Source packs and the Git repository storing ciphertext have independent formats.

use super::{Result, Scratch, backing, pipe, transport::transport};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Format {
    Sha1,
    Sha256,
}

impl Format {
    fn parse(name: &str) -> Result<Self> {
        match name {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            _ => Err(format!("Unsupported Git object format: {name}").into()),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub fn from_id(id: &str) -> Result<Self> {
        match id.len() {
            40 if id.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(Self::Sha1),
            64 if id.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(Self::Sha256),
            _ => Err("Expected a full SHA-1 or SHA-256 Git object ID".into()),
        }
    }

    pub fn accepts(self, id: &str) -> bool {
        Self::from_id(id).is_ok_and(|format| format == self)
    }

    pub fn local() -> Result<Self> {
        // Ask Git for the active repository's storage format.
        Self::parse(&crate::query(&["rev-parse", "--show-object-format"])?)
    }

    pub fn repository(dir: &Path) -> Result<Self> {
        // Read the repository format independently of the caller's Git environment.
        Self::parse(&pipe(
            backing(dir).args(["rev-parse", "--show-object-format"]),
            "",
        )?)
    }

    pub fn init(self, dir: &Path) -> Result<()> {
        // Explicitly override init.defaultObjectFormat for isolated object stores.
        pipe(
            backing(dir)
                .args(["init", "--quiet", "--bare"])
                .arg(format!("--object-format={}", self.name())),
            "",
        )?;

        Ok(())
    }
}

pub(super) fn initialize_cache(dir: &Path, url: &str, refs: &str) -> Result<()> {
    let format = if let Some(id) = refs.split_whitespace().next() {
        Format::from_id(id)?
    } else {
        // Empty remotes have no IDs in ls-remote. Let clone negotiate the
        // server's object-format capability without inheriting the source GIT_DIR.
        let scratch = Scratch::create()?;
        let probe = scratch.0.join("probe");
        let result = transport(dir)?
            .env_remove("GIT_DIR")
            .args([
                "clone",
                "--quiet",
                "--bare",
                "--no-local",
                "--no-tags",
                "--single-branch",
                "--",
                url,
            ])
            .arg(&probe)
            .output()?;

        if !result.status.success() {
            return Err(format!(
                "Cannot determine remote object format: {}",
                String::from_utf8_lossy(&result.stderr)
            )
            .into());
        }

        Format::repository(&probe)?
    };

    format.init(dir)
}
