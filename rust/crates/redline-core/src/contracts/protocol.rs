use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, CoverageEntry, EvidenceRecord, Finding, Level, MAX_COUNTER, SCHEMA_VERSION,
    TargetManifest, counter, ensure, items, length, matches, matches_opt, nullable, range,
    timestamp, version, wire_enum,
};
use crate::ndjson::MAX_LINE_BYTES;
use crate::sanitize::{sanitize_argv, sanitize_before_hash};

/// Built-in capability names. The position is the bit in `capability_bitmap`.
pub mod capability {
    pub const BUILT_IN: &[&str] = &[
        HANDSHAKE,
        PROXY_DAST_PASSTHROUGH,
        PROXY_DAST_MITM,
        PROXY_LOAD,
        LOAD_HTTP2,
        LOAD_WEBSOCKET,
        TLS_PROBE,
        WATCHDOG,
        OUTPOST_CHECK,
        OUTPOST_SELF_TEST,
    ];
    pub const HANDSHAKE: &str = "handshake";
    pub const PROXY_DAST_PASSTHROUGH: &str = "proxy-dast-passthrough";
    pub const PROXY_DAST_MITM: &str = "proxy-dast-mitm";
    pub const PROXY_LOAD: &str = "proxy-load";
    pub const LOAD_HTTP2: &str = "load-http2";
    pub const LOAD_WEBSOCKET: &str = "load-websocket";
    pub const TLS_PROBE: &str = "tls-probe";
    pub const WATCHDOG: &str = "watchdog";
    pub const OUTPOST_CHECK: &str = "outpost-check";
    pub const OUTPOST_SELF_TEST: &str = "outpost-self-test";
}

wire_enum!(CapabilityState {
    Available = "available",
    ContractOnly = "contract-only",
});
wire_enum!(CommitOutcome {
    Completed = "completed",
    Drained = "drained",
    Aborted = "aborted",
});
wire_enum!(
    /// Host variables a provider may receive. None of them carries a secret.
    EnvName {
        Lang = "LANG",
        LcAll = "LC_ALL",
        LcCtype = "LC_CTYPE",
        Tz = "TZ",
        SslCertFile = "SSL_CERT_FILE",
        SslCertDir = "SSL_CERT_DIR",
    }
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub name: String,
    pub version: String,
}

impl Component {
    fn validate(&self) -> Check {
        matches("name", Pattern::Identifier, &self.name)?;
        matches("version", Pattern::Semver, &self.version)?;
        length("version", &self.version, 1, 64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityEntry {
    pub name: String,
    pub state: CapabilityState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitCounts {
    pub evidence: u64,
    pub findings: u64,
    pub coverage: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Scalar {
    Bool(bool),
    Number(serde_json::Number),
    Text(String),
}

/// Declares message structs that all carry the correlation envelope.
macro_rules! messages {
    ($($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident: $type:ty),* $(,)? })+) => {
        $(
            $(#[$meta])*
            #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
            #[serde(deny_unknown_fields)]
            pub struct $name {
                pub schema_version: String,
                pub run_id: String,
                pub span_id: String,
                pub source: String,
                pub seq: u64,
                $($(#[$field_meta])* pub $field: $type),*
            }

            impl $name {
                fn envelope(&self) -> Check {
                    version(&self.schema_version)?;
                    matches("run_id", Pattern::RunId, &self.run_id)?;
                    matches("span_id", Pattern::SpanId, &self.span_id)?;
                    matches("source", Pattern::Source, &self.source)?;
                    counter("seq", self.seq)
                }
            }
        )+
    };
}

messages! {
    Hello {
        host: Component,
        supported_schema_versions: Vec<String>,
        required_capabilities: Vec<String>,
        max_line_bytes: usize,
    }
    Welcome {
        provider: Component,
        accepted_schema_version: String,
        capabilities: Vec<CapabilityEntry>,
        capability_bitmap: u32,
        max_line_bytes: usize,
    }
    RunStart {
        target_manifest: TargetManifest,
        level: Level,
        #[serde(deserialize_with = "nullable")]
        resume_token: Option<String>,
        resume_from_seq: u64,
        deadline_utc: String,
        parameters: BTreeMap<String, Scalar>,
    }
    OnProgress {
        phase: String,
        completed: u64,
        #[serde(deserialize_with = "nullable")]
        total: Option<u64>,
        #[serde(deserialize_with = "nullable")]
        message: Option<String>,
    }
    OnMetric {
        name: String,
        unit: String,
        value: f64,
        window_ms: u32,
        labels: BTreeMap<String, String>,
        metrics_dropped: u64,
    }
    OnEvidence { evidence: EvidenceRecord }
    OnFinding { finding: Finding }
    OnCoverage { coverage: CoverageEntry }
    Ping {}
    Pong { ping_seq: u64 }
    Commit { outcome: CommitOutcome, counts: CommitCounts }
    ErrorMessage { code: String, message: String, fatal: bool, retryable: bool }
}

/// One NDJSON line of the provider protocol.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Hello(Hello),
    Welcome(Welcome),
    RunStart(Box<RunStart>),
    OnProgress(OnProgress),
    OnMetric(OnMetric),
    OnEvidence(Box<OnEvidence>),
    OnFinding(Box<OnFinding>),
    OnCoverage(OnCoverage),
    Ping(Ping),
    Pong(Pong),
    Commit(Commit),
    Error(ErrorMessage),
}

fn capabilities(field: &str, names: &[String]) -> Check {
    items(field, names, 0, 64)?;
    names
        .iter()
        .try_for_each(|name| matches(field, Pattern::Capability, name))
}

fn map_keys<T>(field: &str, map: &BTreeMap<String, T>, max: usize) -> Check {
    ensure(map.len() <= max, &format!("{field} has too many entries"))?;
    map.keys()
        .try_for_each(|name| matches(field, Pattern::ParameterName, name))
}

/// Integers beyond 2^53 mean different values in different readers.
fn is_portable(number: &serde_json::Number) -> bool {
    if let Some(value) = number.as_u64() {
        return value <= MAX_COUNTER;
    }
    if let Some(value) = number.as_i64() {
        return value.unsigned_abs() <= MAX_COUNTER;
    }
    number
        .as_f64()
        .is_some_and(|value| value.fract() != 0.0 || value.abs() <= MAX_COUNTER as f64)
}

fn line_limit(value: usize) -> Check {
    ensure(value == MAX_LINE_BYTES, "max_line_bytes must be 1048576")
}

fn handshake_seq(value: u64) -> Check {
    ensure(value == 0, "seq of a handshake frame must be 0")
}

fn same_run(outer: &str, inner: &str) -> Check {
    ensure(outer == inner, "the nested record belongs to another run")
}

/// Bitmap of the available built-in capabilities.
fn bitmap(entries: &[CapabilityEntry]) -> u32 {
    entries
        .iter()
        .filter(|entry| entry.state == CapabilityState::Available)
        .filter_map(|entry| {
            capability::BUILT_IN
                .iter()
                .position(|name| *name == entry.name)
        })
        .fold(0, |bits, position| bits | 1 << position)
}

impl Hello {
    fn validate(&self) -> Check {
        self.envelope()?;
        handshake_seq(self.seq)?;
        self.host.validate()?;
        items(
            "supported_schema_versions",
            &self.supported_schema_versions,
            1,
            8,
        )?;
        for value in &self.supported_schema_versions {
            matches("supported_schema_versions", Pattern::Semver, value)?;
            length("supported_schema_versions", value, 1, 64)?;
        }
        capabilities("required_capabilities", &self.required_capabilities)?;
        line_limit(self.max_line_bytes)
    }
}

impl Welcome {
    /// Answers a handshake for a provider with the given capabilities.
    pub fn answer(
        hello: &Hello,
        source: &str,
        provider_version: &str,
        entries: &[(&str, CapabilityState)],
    ) -> Self {
        let capabilities: Vec<_> = entries
            .iter()
            .map(|(name, state)| CapabilityEntry {
                name: (*name).to_owned(),
                state: *state,
            })
            .collect();
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            run_id: hello.run_id.clone(),
            span_id: hello.span_id.clone(),
            source: source.to_owned(),
            seq: 0,
            provider: Component {
                name: source.to_owned(),
                version: provider_version.to_owned(),
            },
            accepted_schema_version: SCHEMA_VERSION.to_owned(),
            capability_bitmap: bitmap(&capabilities),
            capabilities,
            max_line_bytes: MAX_LINE_BYTES,
        }
    }

    fn validate(&self) -> Check {
        self.envelope()?;
        handshake_seq(self.seq)?;
        self.provider.validate()?;
        version(&self.accepted_schema_version)?;
        let names: Vec<_> = self
            .capabilities
            .iter()
            .map(|entry| entry.name.clone())
            .collect();
        ensure(!names.is_empty(), "capabilities must not be empty")?;
        capabilities("capabilities", &names)?;
        ensure(
            self.capability_bitmap == bitmap(&self.capabilities),
            "capability_bitmap does not match capabilities",
        )?;
        line_limit(self.max_line_bytes)
    }
}

impl RunStart {
    fn validate(&self) -> Check {
        self.envelope()?;
        self.target_manifest.validate()?;
        ensure(
            self.level <= self.target_manifest.max_level,
            "level exceeds max_level of the manifest",
        )?;
        self.target_manifest.network_profile.permits(self.level)?;
        matches_opt(
            "resume_token",
            Pattern::ResumeToken,
            self.resume_token.as_ref(),
        )?;
        counter("resume_from_seq", self.resume_from_seq)?;
        timestamp("deadline_utc", &self.deadline_utc)?;
        map_keys("parameters", &self.parameters, 64)?;
        for value in self.parameters.values() {
            match value {
                Scalar::Text(text) => length("parameters", text, 0, 4096)?,
                Scalar::Number(number) => {
                    ensure(is_portable(number), "an integral parameter is out of range")?
                }
                Scalar::Bool(_) => {}
            }
        }
        Ok(())
    }
}

impl OnProgress {
    fn validate(&self) -> Check {
        self.envelope()?;
        matches("phase", Pattern::Identifier, &self.phase)?;
        counter("completed", self.completed)?;
        counter("total", self.total.unwrap_or(0))?;
        self.message
            .as_ref()
            .map_or(Ok(()), |text| length("message", text, 1, 1024))
    }
}

impl OnMetric {
    fn validate(&self) -> Check {
        self.envelope()?;
        matches("name", Pattern::Identifier, &self.name)?;
        matches("unit", Pattern::Identifier, &self.unit)?;
        range("window_ms", self.window_ms, 100, 3_600_000)?;
        map_keys("labels", &self.labels, 16)?;
        for value in self.labels.values() {
            length("labels", value, 1, 128)?;
        }
        counter("metrics_dropped", self.metrics_dropped)
    }
}

impl ErrorMessage {
    fn validate(&self) -> Check {
        self.envelope()?;
        matches("code", Pattern::Identifier, &self.code)?;
        length("message", &self.message, 1, 4096)
    }
}

impl Message {
    pub const TYPES: &'static [&'static str] = &[
        "hello",
        "welcome",
        "run_start",
        "on_progress",
        "on_metric",
        "on_evidence",
        "on_finding",
        "on_coverage",
        "ping",
        "pong",
        "commit",
        "error",
    ];
}

impl Contract for Message {
    fn validate(&self) -> Check {
        match self {
            Self::Hello(message) => message.validate(),
            Self::Welcome(message) => message.validate(),
            Self::RunStart(message) => message.validate(),
            Self::OnProgress(message) => message.validate(),
            Self::OnMetric(message) => message.validate(),
            Self::OnEvidence(message) => {
                message.envelope()?;
                same_run(&message.run_id, &message.evidence.run_id)?;
                message.evidence.validate()
            }
            Self::OnFinding(message) => {
                message.envelope()?;
                same_run(&message.run_id, &message.finding.run_id)?;
                message.finding.validate()
            }
            Self::OnCoverage(message) => {
                message.envelope()?;
                same_run(&message.run_id, &message.coverage.run_id)?;
                message.coverage.validate()
            }
            Self::Ping(message) => message.envelope(),
            Self::Pong(message) => {
                message.envelope()?;
                counter("ping_seq", message.ping_seq)
            }
            Self::Commit(message) => {
                message.envelope()?;
                counter("counts.evidence", message.counts.evidence)?;
                counter("counts.findings", message.counts.findings)?;
                counter("counts.coverage", message.counts.coverage)
            }
            Self::Error(message) => message.validate(),
        }
    }
}

/// Parsed `plugin.toml` of a provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderDescriptor {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub license: String,
    pub exec: ExecSpec,
    pub limits: Limits,
    pub required_capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSpec {
    pub path: String,
    pub args: Vec<String>,
    pub sha256: String,
    pub env_allowlist: Vec<EnvName>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub handshake_timeout_ms: u32,
    pub idle_timeout_ms: u32,
    pub kill_grace_ms: u32,
}

impl Contract for ProviderDescriptor {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("id", Pattern::Source, &self.id)?;
        length("name", &self.name, 1, 64)?;
        matches("version", Pattern::Semver, &self.version)?;
        length("version", &self.version, 1, 64)?;
        length("license", &self.license, 1, 64)?;
        length("exec.path", &self.exec.path, 1, 1024)?;
        matches("exec.path", Pattern::ExecPath, &self.exec.path)?;
        ensure(self.exec.args.len() <= 64, "exec.args is too long")?;
        for argument in &self.exec.args {
            length("exec.args", argument, 0, 1024)?;
            matches("exec.args", Pattern::ExecArg, argument)?;
        }
        matches("exec.sha256", Pattern::Sha256, &self.exec.sha256)?;
        items("exec.env_allowlist", &self.exec.env_allowlist, 0, 32)?;
        range(
            "handshake_timeout_ms",
            self.limits.handshake_timeout_ms,
            100,
            60_000,
        )?;
        range(
            "idle_timeout_ms",
            self.limits.idle_timeout_ms,
            1_000,
            600_000,
        )?;
        range("kill_grace_ms", self.limits.kill_grace_ms, 0, 10_000)?;
        capabilities("required_capabilities", &self.required_capabilities)?;
        self.refuse_secrets()
    }
}

impl ProviderDescriptor {
    /// A descriptor is stored, shown for approval and started: a secret must
    /// not get that far. Reported by field, never by value.
    fn refuse_secrets(&self) -> Check {
        let refuse = |field: &str, clean: bool| {
            ensure(clean, &format!("{field} contains a recognizable secret"))
        };
        // Build metadata such as +20260115103000 is not a phone number.
        let version = self.version.replace('+', " ");
        let texts = [
            ("id", &self.id),
            ("name", &self.name),
            ("version", &version),
            ("license", &self.license),
            ("exec.path", &self.exec.path),
        ];
        let capabilities = self
            .required_capabilities
            .iter()
            .map(|name| ("required_capabilities", name));
        for (field, text) in texts.into_iter().chain(capabilities) {
            refuse(field, sanitize_before_hash(text) == *text)?;
        }
        refuse(
            "exec.args",
            sanitize_argv(&self.exec.args) == self.exec.args,
        )
    }
}
