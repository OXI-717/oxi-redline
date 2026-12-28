use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, counter, ensure, matches, matches_opt, nullable, range, timestamp, version,
    wire_enum,
};

wire_enum!(RunPhase {
    Scheduled = "scheduled",
    Running = "running",
    Suspended = "suspended",
    Draining = "draining",
    Completed = "completed",
    Crashed = "crashed",
});

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunState {
    pub schema_version: String,
    pub run_id: String,
    pub target_id: String,
    pub state: RunPhase,
    #[serde(deserialize_with = "nullable")]
    pub resume_token: Option<String>,
    pub last_seq: u64,
    #[serde(deserialize_with = "nullable")]
    pub final_balances: Option<FinalBalances>,
    pub code_revision: String,
    pub token_budget_usd: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalBalances {
    pub findings: u64,
    pub evidence: u64,
    pub coverage: CoverageBalances,
    pub spent_usd: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageBalances {
    pub pass: u64,
    pub fail: u64,
    pub no_data: u64,
    pub not_supported: u64,
}

impl Contract for RunState {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("run_id", Pattern::RunId, &self.run_id)?;
        matches("target_id", Pattern::Identifier, &self.target_id)?;
        matches_opt(
            "resume_token",
            Pattern::ResumeToken,
            self.resume_token.as_ref(),
        )?;
        counter("last_seq", self.last_seq)?;
        matches("code_revision", Pattern::Revision, &self.code_revision)?;
        range("token_budget_usd", self.token_budget_usd, 0.0, 1_000_000.0)?;
        if let Some(balances) = &self.final_balances {
            for value in [
                balances.findings,
                balances.evidence,
                balances.coverage.pass,
                balances.coverage.fail,
                balances.coverage.no_data,
                balances.coverage.not_supported,
            ] {
                counter("final_balances", value)?;
            }
            range("spent_usd", balances.spent_usd, 0.0, 1_000_000.0)?;
        }
        ensure(
            self.final_balances.is_some() == (self.state == RunPhase::Completed),
            "final_balances belong to completed runs only",
        )?;
        ensure(
            match self.state {
                RunPhase::Completed => self.resume_token.is_none(),
                RunPhase::Scheduled => true,
                _ => self.resume_token.is_some(),
            },
            "resume_token does not match the state",
        )?;
        ensure(
            timestamp("created_at", &self.created_at)?
                <= timestamp("updated_at", &self.updated_at)?,
            "updated_at is before created_at",
        )
    }
}
