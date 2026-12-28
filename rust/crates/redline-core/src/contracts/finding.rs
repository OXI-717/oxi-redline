use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, ensure, items, length, matches, nullable, timestamp, version, wire_enum,
};
use crate::identity::FindingIdentity;

wire_enum!(Severity {
    Info = "info",
    Low = "low",
    Medium = "medium",
    High = "high",
    Critical = "critical",
});
wire_enum!(FindingStatus {
    Candidate = "candidate",
    Reproduced = "reproduced",
    Blocked = "blocked",
    Refuted = "refuted",
    NotTested = "not_tested",
});
wire_enum!(RefuterKind {
    Llm = "llm",
    Human = "human",
    DeterministicCheck = "deterministic_check",
});
wire_enum!(ReproducerKind {
    DeterministicReexecutor = "deterministic_reexecutor",
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub schema_version: String,
    pub finding_id: String,
    pub dedup_key: String,
    pub run_id: String,
    pub attack_class: String,
    pub asset: String,
    pub location: String,
    pub normalized_payload: String,
    pub title: String,
    pub severity: Severity,
    pub status: FindingStatus,
    #[serde(deserialize_with = "nullable")]
    pub reproduced_by: Option<Reproduction>,
    #[serde(deserialize_with = "nullable")]
    pub refuted_by: Option<Refutation>,
    pub evidence_ids: Vec<String>,
    #[serde(deserialize_with = "nullable")]
    pub remediation: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub regression_test_ref: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reproduction {
    pub kind: ReproducerKind,
    pub version: String,
    pub evidence_id: String,
    pub ts: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refutation {
    pub kind: RefuterKind,
    pub actor: String,
    pub reason: String,
    pub ts: String,
}

impl Finding {
    /// A refutation hides a finding only when a human or a deterministic check
    /// made it. The word of a language model is recorded but changes nothing.
    pub fn is_hidden(&self) -> bool {
        self.refuted_by
            .as_ref()
            .is_some_and(|refutation| refutation.kind != RefuterKind::Llm)
    }

    pub fn identity(&self) -> FindingIdentity {
        FindingIdentity::new(
            &self.attack_class,
            &self.asset,
            &self.location,
            &self.normalized_payload,
        )
    }
}

impl Contract for Finding {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("finding_id", Pattern::Sha256, &self.finding_id)?;
        matches("dedup_key", Pattern::Sha256, &self.dedup_key)?;
        matches("run_id", Pattern::RunId, &self.run_id)?;
        matches("attack_class", Pattern::AttackClass, &self.attack_class)?;
        length("asset", &self.asset, 1, 512)?;
        length("location", &self.location, 1, 4096)?;
        length("normalized_payload", &self.normalized_payload, 0, 8192)?;
        length("title", &self.title, 1, 256)?;
        items("evidence_ids", &self.evidence_ids, 0, 1024)?;
        for id in &self.evidence_ids {
            matches("evidence_ids", Pattern::EvidenceId, id)?;
        }
        if let Some(text) = &self.remediation {
            length("remediation", text, 1, 16_384)?;
        }
        if let Some(text) = &self.regression_test_ref {
            length("regression_test_ref", text, 1, 1024)?;
        }
        ensure(
            self.reproduced_by.is_some() == (self.status == FindingStatus::Reproduced),
            "status reproduced and reproduced_by belong together",
        )?;
        ensure(
            self.refuted_by.is_some() == (self.status == FindingStatus::Refuted),
            "status refuted and refuted_by belong together",
        )?;
        if let Some(proof) = &self.reproduced_by {
            matches("reproduced_by.version", Pattern::Semver, &proof.version)?;
            length("reproduced_by.version", &proof.version, 1, 64)?;
            timestamp("reproduced_by.ts", &proof.ts)?;
            ensure(
                self.evidence_ids.contains(&proof.evidence_id),
                "the proof must be listed in evidence_ids",
            )?;
        }
        if let Some(refutation) = &self.refuted_by {
            matches("refuted_by.actor", Pattern::Identifier, &refutation.actor)?;
            length("refuted_by.reason", &refutation.reason, 1, 4096)?;
            timestamp("refuted_by.ts", &refutation.ts)?;
        }
        let identity = self.identity();
        ensure(
            self.finding_id == identity.finding_id() && self.dedup_key == identity.dedup_key(),
            "finding_id or dedup_key does not match the content",
        )?;
        ensure(
            timestamp("created_at", &self.created_at)?
                <= timestamp("updated_at", &self.updated_at)?,
            "updated_at is before created_at",
        )
    }
}
