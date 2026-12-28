use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, MAX_COUNTER, ensure, items, length, matches, range, timestamp, version,
    wire_enum,
};

wire_enum!(Channel { Stable = "stable", Current = "current" });
wire_enum!(BinaryName {
    RedlineEngine = "redline-engine",
    OutpostAgent = "outpost-agent",
});
wire_enum!(TargetTriple {
    LinuxX64 = "x86_64-unknown-linux-musl",
    LinuxArm64 = "aarch64-unknown-linux-musl",
    MacArm64 = "aarch64-apple-darwin",
    WindowsX64 = "x86_64-pc-windows-msvc",
});

/// `binaries.json` of a release. Trust it only after its Cosign signature was
/// verified against `workflow_identity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinariesManifest {
    pub schema_version: String,
    pub release: String,
    pub channel: Channel,
    pub minimum_version: String,
    pub source_commit: String,
    pub workflow_identity: String,
    pub generated_at: String,
    pub artifacts: Vec<BinaryArtifact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryArtifact {
    pub name: BinaryName,
    pub target: TargetTriple,
    pub file: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Numeric `major.minor.patch`, ignoring pre-release and build suffixes.
fn release_numbers(text: &str) -> Option<[u64; 3]> {
    let core = text.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|part| part.parse().ok());
    Some([parts.next()??, parts.next()??, parts.next()??])
}

impl Contract for BinariesManifest {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        length("release", &self.release, 1, 64)?;
        matches("release", Pattern::ReleaseTag, &self.release)?;
        matches("minimum_version", Pattern::Semver, &self.minimum_version)?;
        length("minimum_version", &self.minimum_version, 1, 64)?;
        matches("source_commit", Pattern::Commit, &self.source_commit)?;
        length("workflow_identity", &self.workflow_identity, 1, 512)?;
        matches(
            "workflow_identity",
            Pattern::WorkflowIdentity,
            &self.workflow_identity,
        )?;
        timestamp("generated_at", &self.generated_at)?;
        ensure(
            self.workflow_identity
                .ends_with(&format!("refs/tags/{}", self.release)),
            "workflow_identity belongs to another release",
        )?;
        let minimum = release_numbers(&self.minimum_version);
        let current = release_numbers(self.release.trim_start_matches('v'));
        ensure(
            minimum.is_some() && current.is_some() && minimum <= current,
            "minimum_version is above the release",
        )?;
        ensure(
            (1..=32).contains(&self.artifacts.len()),
            "artifacts must have 1 to 32 items",
        )?;
        for artifact in &self.artifacts {
            matches("file", Pattern::ArtifactFile, &artifact.file)?;
            range("bytes", artifact.bytes, 1, MAX_COUNTER)?;
            matches("sha256", Pattern::Sha256, &artifact.sha256)?;
        }
        let keys: Vec<_> = self
            .artifacts
            .iter()
            .map(|artifact| (artifact.name, artifact.target))
            .collect();
        items("artifacts", &keys, 1, 32)?;
        let files: Vec<_> = self
            .artifacts
            .iter()
            .map(|artifact| &artifact.file)
            .collect();
        items("artifact files", &files, 1, 32)
    }
}
