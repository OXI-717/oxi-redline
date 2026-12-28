//! Structured answer of subcommands whose interface is frozen but whose
//! behavior is not part of this build.

use serde::Serialize;

use crate::contracts::SCHEMA_VERSION;

/// Exit code for a valid call of a command that this build does not implement.
/// It is never zero, so a caller cannot mistake it for a completed check.
pub const EXIT_CONTRACT_ONLY: u8 = 3;
/// Exit code for rejected input.
pub const EXIT_REJECTED: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReadinessState {
    /// Input is valid; the behavior is not available in this build.
    ContractOnly,
    /// Input was refused.
    Rejected,
}

#[derive(Clone, Debug, Serialize)]
pub struct Readiness<A> {
    schema_version: &'static str,
    component: &'static str,
    version: &'static str,
    command: &'static str,
    state: ReadinessState,
    /// Status a caller must record in the coverage ledger.
    coverage_status: &'static str,
    reason: String,
    arguments: Option<A>,
}

impl<A: Serialize> Readiness<A> {
    pub fn contract_only(
        component: &'static str,
        version: &'static str,
        command: &'static str,
        arguments: A,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            component,
            version,
            command,
            state: ReadinessState::ContractOnly,
            coverage_status: "not_supported",
            reason: format!("{command} is not implemented in this build"),
            arguments: Some(arguments),
        }
    }

    pub fn rejected(
        component: &'static str,
        version: &'static str,
        command: &'static str,
        reason: String,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            component,
            version,
            command,
            state: ReadinessState::Rejected,
            coverage_status: "no_data",
            reason: crate::sanitize::sanitize_before_hash(&reason),
            arguments: None,
        }
    }

    /// Exit code that matches the state.
    pub fn exit_code(&self) -> u8 {
        match self.state {
            ReadinessState::ContractOnly => EXIT_CONTRACT_ONLY,
            ReadinessState::Rejected => EXIT_REJECTED,
        }
    }
}
