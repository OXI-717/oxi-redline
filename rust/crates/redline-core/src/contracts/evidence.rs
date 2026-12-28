use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, ContractError, counter, ensure, length, matches, matches_opt, nullable,
    timestamp, version, wire_enum,
};
use crate::identity::sha256_hex;
use crate::sanitize::{MAX_SLICE_BYTES, base64_decode, sanitize_bytes};
use crate::time::parse_date;

wire_enum!(SliceEncoding { Utf8 = "utf-8", Base64 = "base64" });

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub schema_version: String,
    pub evidence_id: String,
    pub run_id: String,
    pub source_tool: String,
    pub source_version: String,
    pub environment_fingerprint: EnvironmentFingerprint,
    pub command_argv_sanitized: Vec<String>,
    pub slice_encoding: SliceEncoding,
    pub verbatim_slice: String,
    pub slice_start: u64,
    pub slice_end: u64,
    #[serde(deserialize_with = "nullable")]
    pub full_artifact_ref: Option<ArtifactRef>,
    pub redacted_sha256: String,
    pub raw_sha256: String,
    pub captured_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFingerprint {
    pub tool_semver: String,
    #[serde(deserialize_with = "nullable")]
    pub target_revision: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub template_sha256: Option<String>,
    pub captured_on: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

impl EvidenceRecord {
    /// Decoded bytes of the slice.
    pub fn slice_bytes(&self) -> Result<Vec<u8>, ContractError> {
        match self.slice_encoding {
            SliceEncoding::Utf8 => Ok(self.verbatim_slice.clone().into_bytes()),
            SliceEncoding::Base64 => base64_decode(&self.verbatim_slice)
                .ok_or_else(|| ContractError::new("verbatim_slice is not canonical base64")),
        }
    }
}

impl Contract for EvidenceRecord {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("evidence_id", Pattern::EvidenceId, &self.evidence_id)?;
        matches("run_id", Pattern::RunId, &self.run_id)?;
        matches("source_tool", Pattern::Identifier, &self.source_tool)?;
        length("source_version", &self.source_version, 1, 64)?;
        let fingerprint = &self.environment_fingerprint;
        matches("tool_semver", Pattern::Semver, &fingerprint.tool_semver)?;
        length("tool_semver", &fingerprint.tool_semver, 1, 64)?;
        if let Some(revision) = &fingerprint.target_revision {
            length("target_revision", revision, 1, 128)?;
        }
        matches_opt(
            "template_sha256",
            Pattern::Sha256,
            fingerprint.template_sha256.as_ref(),
        )?;
        ensure(
            parse_date(&fingerprint.captured_on).is_some(),
            "captured_on is not a valid date",
        )?;
        ensure(self.command_argv_sanitized.len() <= 256, "argv is too long")?;
        for argument in &self.command_argv_sanitized {
            length("command_argv_sanitized", argument, 0, 4096)?;
        }
        ensure(
            self.verbatim_slice.len() <= MAX_SLICE_BYTES,
            "verbatim_slice exceeds 65536 bytes",
        )?;
        matches("redacted_sha256", Pattern::Sha256, &self.redacted_sha256)?;
        matches("raw_sha256", Pattern::Sha256, &self.raw_sha256)?;
        if let Some(artifact) = &self.full_artifact_ref {
            length("full_artifact_ref.path", &artifact.path, 1, 512)?;
            matches(
                "full_artifact_ref.path",
                Pattern::ArtifactPath,
                &artifact.path,
            )?;
            matches(
                "full_artifact_ref.sha256",
                Pattern::Sha256,
                &artifact.sha256,
            )?;
            counter("full_artifact_ref.bytes", artifact.bytes)?;
        }
        let bytes = self.slice_bytes()?;
        counter("slice_end", self.slice_end)?;
        ensure(
            self.slice_start.checked_add(bytes.len() as u64) == Some(self.slice_end),
            "slice_end must equal slice_start plus the slice length",
        )?;
        // Hashing comes last: the public hash must never cover a secret.
        ensure(
            sanitize_bytes(&bytes) == bytes,
            "verbatim_slice is not sanitized",
        )?;
        ensure(
            sha256_hex(&bytes) == self.redacted_sha256,
            "redacted_sha256 does not match the slice",
        )?;
        timestamp("captured_at", &self.captured_at).map(|_| ())
    }
}
