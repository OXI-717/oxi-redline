//! Strict Rust mirror of `schemas/v1/`.
//!
//! [`Contract::from_json`] is the only supported way to read external data: it
//! rejects unknown fields, missing nullable fields and semantic violations.

mod binaries;
mod coverage;
mod evidence;
mod finding;
mod manifest;
pub mod patterns;
mod protocol;
mod run_state;

use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};

pub use binaries::{BinariesManifest, BinaryArtifact, BinaryName, Channel, TargetTriple};
pub use coverage::{CoverageEntry, CoverageStatus, GuaranteeLevel, LlmStatus};
pub use evidence::{ArtifactRef, EnvironmentFingerprint, EvidenceRecord, SliceEncoding};
pub use finding::{
    Finding, FindingStatus, Refutation, RefuterKind, ReproducerKind, Reproduction, Severity,
};
pub use manifest::{
    ContactChannel, Contour, EmergencyContact, HttpMethod, Level, NetworkProfile, OwnershipCheck,
    OwnershipMethod, OwnershipProof, PrivacyClass, TargetManifest, Window,
};
pub use protocol::{
    CapabilityEntry, CapabilityState, Commit, CommitCounts, CommitOutcome, Component, EnvName,
    ErrorMessage, ExecSpec, Hello, Limits, Message, OnCoverage, OnEvidence, OnFinding, OnMetric,
    OnProgress, Ping, Pong, ProviderDescriptor, RunStart, Scalar, Welcome, capability,
};
pub use run_state::{CoverageBalances, FinalBalances, RunPhase, RunState};

use crate::json::normalize;
use crate::time::{UtcInstant, parse_utc};
use patterns::Pattern;

/// The only contract version this build reads and writes.
pub const SCHEMA_VERSION: &str = "1.0.0";

/// Largest integer that every JSON implementation represents exactly.
pub const MAX_COUNTER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractError(String);

impl ContractError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ContractError {}

pub(crate) type Check = Result<(), ContractError>;

pub trait Contract: DeserializeOwned + Serialize {
    /// Checks everything the type system does not: patterns, bounds and
    /// relations between fields.
    fn validate(&self) -> Result<(), ContractError>;

    fn from_json(text: &str) -> Result<Self, ContractError> {
        let value: Self = serde_json::from_str(&normalize(text)?)
            .map_err(|error| ContractError::new(error.to_string()))?;
        value.validate()?;
        Ok(value)
    }
}

/// Makes a nullable field mandatory: serde treats a plain `Option` as optional.
pub(crate) fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

pub(crate) fn ensure(condition: bool, message: &str) -> Check {
    if condition {
        Ok(())
    } else {
        Err(ContractError::new(message))
    }
}

pub(crate) fn version(value: &str) -> Check {
    ensure(value == SCHEMA_VERSION, "unsupported schema_version")
}

pub(crate) fn matches(field: &str, pattern: Pattern, value: &str) -> Check {
    ensure(
        pattern.is_match(value),
        &format!("{field} has an invalid format"),
    )
}

pub(crate) fn matches_opt(field: &str, pattern: Pattern, value: Option<&String>) -> Check {
    value.map_or(Ok(()), |value| matches(field, pattern, value))
}

/// Length in Unicode code points, as JSON Schema counts it.
pub(crate) fn length(field: &str, value: &str, min: usize, max: usize) -> Check {
    let count = value.chars().count();
    ensure(
        (min..=max).contains(&count),
        &format!("{field} must have {min} to {max} characters"),
    )
}

pub(crate) fn range<T: PartialOrd>(field: &str, value: T, min: T, max: T) -> Check {
    ensure(
        value >= min && value <= max,
        &format!("{field} is out of range"),
    )
}

pub(crate) fn counter(field: &str, value: u64) -> Check {
    range(field, value, 0, MAX_COUNTER)
}

pub(crate) fn items<T: PartialEq>(field: &str, values: &[T], min: usize, max: usize) -> Check {
    ensure(
        (min..=max).contains(&values.len()),
        &format!("{field} must have {min} to {max} items"),
    )?;
    let unique = values
        .iter()
        .enumerate()
        .all(|(index, value)| !values[..index].contains(value));
    ensure(unique, &format!("{field} must not contain duplicates"))
}

pub(crate) fn timestamp(field: &str, value: &str) -> Result<UtcInstant, ContractError> {
    parse_utc(value)
        .ok_or_else(|| ContractError::new(format!("{field} is not a valid UTC timestamp")))
}

/// Declares an enum together with its wire names, which the parity test
/// compares with the schema.
macro_rules! wire_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $wire:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
        pub enum $name {
            $(#[serde(rename = $wire)] $variant),+
        }

        impl $name {
            pub const WIRE: &'static [&'static str] = &[$($wire),+];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }
    };
}
pub(crate) use wire_enum;
