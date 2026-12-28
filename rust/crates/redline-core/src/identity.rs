//! Deterministic, content-addressed identifiers.

use sha2::{Digest, Sha256};

use crate::sanitize::sanitize_before_hash;

/// Lower-case hexadecimal SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Hashes fields with a domain tag and length prefixes, so that moving a
/// separator between fields can never produce the same identifier.
fn tagged_hash(domain: &str, fields: &[&str]) -> String {
    let mut preimage = format!("oxi-redline:{domain}:v1\n").into_bytes();
    for field in fields {
        preimage.extend_from_slice(field.len().to_string().as_bytes());
        preimage.push(b':');
        preimage.extend_from_slice(field.as_bytes());
        preimage.push(b'\n');
    }
    sha256_hex(&preimage)
}

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\r', '\n'])
}

/// Normalized identity of a finding. Building it always sanitizes first, so a
/// secret can neither reach the hash nor influence it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FindingIdentity {
    pub attack_class: String,
    pub asset: String,
    pub location: String,
    pub normalized_payload: String,
}

impl FindingIdentity {
    pub fn new(attack_class: &str, asset: &str, location: &str, payload: &str) -> Self {
        let unix_lines = payload.replace("\r\n", "\n").replace('\r', "\n");
        Self {
            attack_class: trim(attack_class).to_ascii_lowercase(),
            asset: trim(&sanitize_before_hash(asset)).to_ascii_lowercase(),
            location: trim(&sanitize_before_hash(location)).to_owned(),
            normalized_payload: trim(&sanitize_before_hash(&unix_lines)).to_owned(),
        }
    }

    pub fn finding_id(&self) -> String {
        tagged_hash(
            "finding-id",
            &[
                &self.attack_class,
                &self.asset,
                &self.location,
                &self.normalized_payload,
            ],
        )
    }

    /// Groups payload variants of the same weakness.
    pub fn dedup_key(&self) -> String {
        tagged_hash(
            "dedup-key",
            &[&self.attack_class, &self.asset, &self.location],
        )
    }
}
