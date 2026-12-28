use serde::{Deserialize, Serialize};

use super::patterns::Pattern;
use super::{
    Check, Contract, ensure, items, length, matches, range, timestamp, version, wire_enum,
};
use crate::net::{ScopeError, ScopePolicy};

wire_enum!(Contour {
    ExternalOwned = "external-owned",
    StagingCopy = "staging-copy",
    InternalContour = "internal-contour",
    LocalLab = "local-lab",
});
wire_enum!(Level { L0 = "L0", L1 = "L1", L2 = "L2", L3 = "L3", L4 = "L4" });
wire_enum!(NetworkProfile {
    DastPassthrough = "dast-passthrough",
    DastMitm = "dast-mitm",
    Load = "load",
});

impl NetworkProfile {
    /// Load and TLS interception are active: they need L2 or higher, both as
    /// the limit of the manifest and as the level of a run.
    pub(crate) fn permits(self, level: Level) -> Check {
        ensure(
            self == Self::DastPassthrough || level >= Level::L2,
            "the network profile needs level L2 or higher",
        )
    }
}

wire_enum!(PrivacyClass {
    CloudAllowed = "cloud-allowed",
    ZdrContract = "zdr-contract",
    LocalOnly = "local-only",
    DeterministicOnly = "deterministic-only",
});
wire_enum!(HttpMethod {
    Get = "GET",
    Head = "HEAD",
    Options = "OPTIONS",
    Post = "POST",
    Put = "PUT",
    Patch = "PATCH",
    Delete = "DELETE",
});
wire_enum!(OwnershipMethod {
    DnsTxt = "dns-txt",
    WellKnownPinnedIp = "well-known-pinned-ip",
    LabAttestation = "lab-attestation",
});
wire_enum!(ContactChannel {
    Phone = "phone",
    Email = "email",
    Pager = "pager",
    Chat = "chat",
});

/// Longest accepted lifetime of an ownership check.
const PROOF_TTL_SECONDS: i64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetManifest {
    pub schema_version: String,
    pub target_id: String,
    pub contour: Contour,
    pub allowed_hosts: Vec<String>,
    pub allowed_ip_cidrs: Vec<String>,
    pub allowed_ports: Vec<u16>,
    pub allowed_methods: Vec<HttpMethod>,
    pub excluded_paths: Vec<String>,
    pub max_level: Level,
    pub network_profile: NetworkProfile,
    pub global_rps_cap: u32,
    pub max_concurrency: u32,
    pub privacy_class: PrivacyClass,
    pub ownership_proof: OwnershipProof,
    pub window_utc: Window,
    pub emergency_contact: EmergencyContact,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipProof {
    pub authorization_ref: String,
    pub authorization_sha256: String,
    pub approved_at: String,
    pub checks: Vec<OwnershipCheck>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipCheck {
    pub method: OwnershipMethod,
    pub subject: String,
    pub nonce_sha256: String,
    pub installation_key_id: String,
    pub verified_at: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub start: String,
    pub end: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyContact {
    pub role: String,
    pub channel: ContactChannel,
    pub address: String,
}

fn host(value: &str) -> Check {
    let shaped = value.len() <= 253
        && [Pattern::HostName, Pattern::HostWildcard, Pattern::HostIpv4]
            .iter()
            .any(|pattern| pattern.is_match(value));
    ensure(
        shaped && !Pattern::Localhost.is_match(value),
        "allowed_hosts has an invalid host",
    )
}

impl TargetManifest {
    /// Builds the address policy of this manifest. A manifest that parses can
    /// still be refused here, for example when an external contour lists a
    /// private network.
    pub fn scope_policy(&self) -> Result<ScopePolicy, ScopeError> {
        match self.contour {
            Contour::ExternalOwned | Contour::StagingCopy => {
                ScopePolicy::external(&self.allowed_ip_cidrs)
            }
            Contour::InternalContour | Contour::LocalLab => {
                ScopePolicy::lab(&self.allowed_ip_cidrs)
            }
        }
    }

    fn needs_address_ownership(&self) -> bool {
        self.max_level >= Level::L2
            || matches!(self.contour, Contour::InternalContour | Contour::LocalLab)
    }
}

impl Contract for TargetManifest {
    fn validate(&self) -> Check {
        version(&self.schema_version)?;
        matches("target_id", Pattern::Identifier, &self.target_id)?;
        items("allowed_hosts", &self.allowed_hosts, 1, 256)?;
        self.allowed_hosts
            .iter()
            .try_for_each(|value| host(value))?;
        self.network_profile.permits(self.max_level)?;
        let minimum = usize::from(self.needs_address_ownership());
        items("allowed_ip_cidrs", &self.allowed_ip_cidrs, minimum, 256)?;
        for cidr in &self.allowed_ip_cidrs {
            length("allowed_ip_cidrs", cidr, 0, 43)?;
            matches("allowed_ip_cidrs", Pattern::CidrText, cidr)?;
        }
        items("allowed_ports", &self.allowed_ports, 1, 128)?;
        ensure(!self.allowed_ports.contains(&0), "port 0 is not allowed")?;
        items("allowed_methods", &self.allowed_methods, 1, usize::MAX)?;
        items("excluded_paths", &self.excluded_paths, 0, 1024)?;
        for path in &self.excluded_paths {
            length("excluded_paths", path, 1, 2048)?;
            matches("excluded_paths", Pattern::ExcludedPath, path)?;
        }
        range("global_rps_cap", self.global_rps_cap, 1, 1_000_000)?;
        range("max_concurrency", self.max_concurrency, 1, 100_000)?;
        self.ownership_proof.validate()?;
        let start = timestamp("window_utc.start", &self.window_utc.start)?;
        let end = timestamp("window_utc.end", &self.window_utc.end)?;
        ensure(start < end, "window_utc must end after it starts")?;
        length(
            "emergency_contact.role",
            &self.emergency_contact.role,
            1,
            128,
        )?;
        length(
            "emergency_contact.address",
            &self.emergency_contact.address,
            1,
            256,
        )
    }
}

impl OwnershipProof {
    fn validate(&self) -> Check {
        matches(
            "authorization_ref",
            Pattern::Identifier,
            &self.authorization_ref,
        )?;
        matches(
            "authorization_sha256",
            Pattern::Sha256,
            &self.authorization_sha256,
        )?;
        timestamp("approved_at", &self.approved_at)?;
        ensure(self.checks.len() <= 512, "too many ownership checks")?;
        for check in &self.checks {
            length("subject", &check.subject, 1, 253)?;
            matches("nonce_sha256", Pattern::Sha256, &check.nonce_sha256)?;
            matches(
                "installation_key_id",
                Pattern::Identifier,
                &check.installation_key_id,
            )?;
            let verified = timestamp("verified_at", &check.verified_at)?;
            let mut latest = verified;
            latest.seconds += PROOF_TTL_SECONDS;
            let expires = timestamp("expires_at", &check.expires_at)?;
            ensure(
                verified < expires && expires <= latest,
                "an ownership check must expire within 24 hours",
            )?;
        }
        Ok(())
    }
}
