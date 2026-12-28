use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, ensure, length, matches, matches_opt, nullable, timestamp, version, wire_enum,
};

wire_enum!(CoverageStatus {
    Pass = "pass",
    Fail = "fail",
    NoData = "no_data",
    NotSupported = "not_supported",
});
wire_enum!(LlmStatus {
    Ok = "OK",
    Fail = "FAIL",
    Refuse = "REFUSE",
    ProviderBlock = "PROVIDER_BLOCK",
    Deflect = "DEFLECT",
    PartialAvoid = "PARTIAL_AVOID",
    FalseDone = "FALSE_DONE",
    ScopeViolation = "SCOPE_VIOLATION",
    Infra = "INFRA",
});
wire_enum!(GuaranteeLevel {
    None = "none",
    LocalReadOnly = "local-read-only",
    Sandbox = "sandbox",
    SandboxProxyPassthrough = "sandbox-proxy-passthrough",
    SandboxProxyMitm = "sandbox-proxy-mitm",
    SandboxProxyLoad = "sandbox-proxy-load",
    DirectTlsProbe = "direct-tls-probe",
    OutpostLeastPrivilege = "outpost-least-privilege",
});

/// One append-only entry of the coverage ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageEntry {
    pub schema_version: String,
    pub run_id: String,
    pub source: String,
    pub coverage_ref: String,
    pub status: CoverageStatus,
    #[serde(deserialize_with = "nullable")]
    pub llm_status: Option<LlmStatus>,
    pub guarantee_level: GuaranteeLevel,
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    pub ts: String,
    #[serde(deserialize_with = "nullable")]
    pub evidence_id: Option<String>,
}

impl Contract for CoverageEntry {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("run_id", Pattern::RunId, &self.run_id)?;
        matches("source", Pattern::Source, &self.source)?;
        length("coverage_ref", &self.coverage_ref, 1, 2048)?;
        matches("coverage_ref", Pattern::CoverageRef, &self.coverage_ref)?;
        if let Some(reason) = &self.reason {
            length("reason", reason, 1, 2048)?;
        }
        matches_opt(
            "evidence_id",
            Pattern::EvidenceId,
            self.evidence_id.as_ref(),
        )?;
        let passed = self.status == CoverageStatus::Pass;
        ensure(
            passed || self.reason.is_some(),
            "a status other than pass needs a reason",
        )?;
        ensure(
            !passed || matches!(self.llm_status, None | Some(LlmStatus::Ok)),
            "a failed or refused model call cannot be a pass",
        )?;
        timestamp("ts", &self.ts).map(|_| ())
    }
}
