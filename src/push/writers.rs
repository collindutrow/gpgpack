//! Explicit per-remote writer trust. The first fingerprint signs, all receive.

use super::Result;
use std::collections::BTreeSet;

#[derive(Debug)]
pub(super) struct Writers {
    pub local: String,
    pub trusted: BTreeSet<String>,
}

impl Writers {
    pub fn parse(keys: &str) -> Result<Self> {
        let mut trusted = BTreeSet::new();
        let mut local = String::new();

        for key in keys.split_whitespace() {
            let key = key.to_ascii_uppercase();

            if key.len() != 40
                || !key.bytes().all(|b| b.is_ascii_hexdigit())
                || !trusted.insert(key.clone())
            {
                return Err("Expected unique full GPG fingerprints".into());
            }

            if local.is_empty() {
                local = key;
            }
        }

        if trusted.is_empty() || trusted.len() > 32 {
            return Err("Expected 1 to 32 writer identities".into());
        }

        Ok(Self { local, trusted })
    }

    // Sorted fingerprints make the roster identical across writers even
    // though each writer places their own signing key first in config.
    pub fn roster(&self) -> String {
        self.trusted.iter().cloned().collect::<Vec<_>>().join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signer_is_local_and_roster_order_is_stable() {
        let a = "A".repeat(40);
        let b = "B".repeat(40);

        let left = Writers::parse(&format!("{a} {b}")).unwrap();
        let right = Writers::parse(&format!("{b} {a}")).unwrap();

        assert_eq!(left.roster(), right.roster());
        assert_eq!(left.local, a);
        assert_eq!(right.local, b);

        assert!(Writers::parse(&format!("{a} {}", a.to_lowercase())).is_err());
        assert!(Writers::parse("12345678").is_err());
    }
}
