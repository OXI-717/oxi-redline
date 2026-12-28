//! Regular expressions of the contracts. A test proves each one equal to the
//! pattern at its place in the JSON Schemas.

use std::sync::LazyLock;

use regex::Regex;

macro_rules! patterns {
    ($($name:ident = $regex:literal, $file:literal, $pointer:literal;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Pattern {
            $($name),+
        }

        impl Pattern {
            /// Pattern, schema file and JSON pointer, for the parity test.
            pub const SOURCES: &'static [(&'static str, &'static str, &'static str)] =
                &[$(($regex, $file, $pointer)),+];

            pub fn is_match(self, value: &str) -> bool {
                static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
                    Pattern::SOURCES
                        .iter()
                        .map(|(regex, _, _)| {
                            Regex::new(regex).expect("built-in pattern is valid")
                        })
                        .collect()
                });
                COMPILED[self as usize].is_match(value)
            }
        }
    };
}

patterns! {
    Semver = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$", "common", "/$defs/semver/pattern";
    Sha256 = r"^[0-9a-f]{64}$", "common", "/$defs/sha256/pattern";
    RunId = r"^run_[a-z0-9]{8,64}$", "common", "/$defs/run_id/pattern";
    SpanId = r"^[0-9a-f]{16}$", "common", "/$defs/span_id/pattern";
    EvidenceId = r"^evd_[a-z0-9]{8,64}$", "common", "/$defs/evidence_id/pattern";
    ResumeToken = r"^rt_[0-9a-f]{64}$", "common", "/$defs/resume_token/pattern";
    Source = r"^[a-z0-9][a-z0-9._-]{0,63}$", "common", "/$defs/source/pattern";
    Identifier = r"^[a-z0-9][a-z0-9._-]{0,127}$", "common", "/$defs/identifier/pattern";
    HostName = r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", "common", "/$defs/host/anyOf/0/pattern";
    HostWildcard = r"^\*\.([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", "common", "/$defs/host/anyOf/1/pattern";
    HostIpv4 = r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$", "common", "/$defs/host/anyOf/2/pattern";
    Localhost = r"(^|\.)localhost$", "common", "/$defs/host/not/pattern";
    CidrText = r"^[0-9a-f:.]+/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$", "target-manifest", "/properties/allowed_ip_cidrs/items/pattern";
    ExcludedPath = r"^/[^ \t\r\n]*$", "target-manifest", "/properties/excluded_paths/items/pattern";
    Revision = r"^[0-9a-f]{7,64}$", "run-state", "/properties/code_revision/pattern";
    AttackClass = r"^[a-z0-9][a-z0-9._/-]{0,127}$", "finding", "/properties/attack_class/pattern";
    ArtifactPath = r"^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$", "evidence-record", "/properties/full_artifact_ref/anyOf/0/properties/path/pattern";
    CoverageRef = r"^(file|route|host|module):[^\r\n]+$", "coverage-ledger", "/properties/coverage_ref/pattern";
    Capability = r"^(handshake|proxy-dast-passthrough|proxy-dast-mitm|proxy-load|load-http2|load-websocket|tls-probe|watchdog|outpost-check|outpost-self-test|x-[a-z0-9]+(-[a-z0-9]+)+)$", "provider-protocol", "/$defs/capability/pattern";
    ParameterName = r"^[a-z][a-z0-9_]{0,63}$", "provider-protocol", "/$defs/run_start/properties/parameters/propertyNames/pattern";
    ExecPath = r"^(/|[A-Za-z]:\\)[^\u0000\r\n]+$", "provider-protocol", "/$defs/provider_descriptor/properties/exec/properties/path/pattern";
    ExecArg = r"^[^\u0000\r\n]*$", "provider-protocol", "/$defs/provider_descriptor/properties/exec/properties/args/items/pattern";
    EnvName = r"^[A-Z][A-Z0-9_]{0,63}$", "provider-protocol", "/$defs/provider_descriptor/properties/exec/properties/env_allowlist/items/pattern";
    ReleaseTag = r"^v[0-9]+\.[0-9]+\.[0-9]+$", "provider-protocol", "/$defs/binaries_manifest/properties/release/pattern";
    Commit = r"^[0-9a-f]{40}$", "provider-protocol", "/$defs/binaries_manifest/properties/source_commit/pattern";
    WorkflowIdentity = r"^https://github\.com/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$", "provider-protocol", "/$defs/binaries_manifest/properties/workflow_identity/pattern";
    ArtifactFile = r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$", "provider-protocol", "/$defs/binaries_manifest/properties/artifacts/items/properties/file/pattern";
}
