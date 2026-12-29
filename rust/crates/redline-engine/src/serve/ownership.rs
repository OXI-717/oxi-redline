//! `action=ownership_verify`: are the ownership proofs of the manifest ready
//! for a run, checked against the network where the contour needs it.

use redline_core::contracts::{CommitOutcome, CoverageStatus, GuaranteeLevel, Level};
use redline_core::session::{CoverageInput, clean_text};
use serde_json::json;

use crate::NAME;
use crate::scope_gate::{NetworkVerifier, now_instant};

use super::{Failure, Job};

pub(super) async fn run(job: &Job) -> Result<CommitOutcome, Failure> {
    job.only_parameters(&[])?;
    job.session
        .progress("ownership", 0, Some(1), None)
        .map_err(Failure::output)?;
    // Level L0 permits no traffic, so nothing is looked up.
    let verified = if job.run.level == Level::L0 {
        None
    } else {
        let gate = job.gate.clone();
        let result = tokio::task::spawn_blocking(move || {
            gate.verify_ownership_pinned(&mut NetworkVerifier::new(), now_instant())
        })
        .await
        .map_err(|_| Failure::new("internal", "ownership verification failed"))?;
        Some(result.map_err(|error| clean_text(&error.to_string(), 1024)))
    };

    let manifest = job.gate.manifest();
    let now = now_instant();
    let hosts: Vec<(&str, CoverageStatus, Option<String>)> = manifest
        .allowed_hosts
        .iter()
        .map(|host| {
            let declared = manifest
                .ownership_proof
                .checks
                .iter()
                .any(|check| check.subject.eq_ignore_ascii_case(host));
            let (status, reason) = match &verified {
                None => (
                    CoverageStatus::NoData,
                    Some("level L0 permits no traffic".to_owned()),
                ),
                Some(Err(error)) => (CoverageStatus::Fail, Some(error.clone())),
                Some(Ok(_)) if host.starts_with("*.") => (
                    CoverageStatus::NoData,
                    Some("a wildcard names no host".to_owned()),
                ),
                Some(Ok(_)) if !declared => (
                    CoverageStatus::NoData,
                    Some("no ownership check is declared; nothing was verified".to_owned()),
                ),
                Some(Ok(_)) => match job.gate.authorize(&[host], now, now) {
                    Ok(()) => (CoverageStatus::Pass, None),
                    Err(error) => (CoverageStatus::Fail, Some(error.to_string())),
                },
            };
            (host.as_str(), status, reason)
        })
        .collect();

    let summary = json!({
        "target_id": manifest.target_id,
        "contour": manifest.contour.as_str(),
        "level": job.run.level.as_str(),
        "checks_declared": manifest.ownership_proof.checks.len(),
        "hosts": hosts.iter().map(|(host, status, reason)| {
            let pinned = match &verified {
                Some(Ok(pins)) => pins.pinned_addresses(host).map(<[_]>::to_vec),
                _ => None,
            };
            json!({
                "host": host, "status": status.as_str(), "reason": reason,
                "pinned_addresses": pinned,
            })
        }).collect::<Vec<_>>(),
    });
    let evidence_id = job
        .session
        .evidence(
            &[NAME, "serve", "--stdio", "ownership_verify"],
            summary.to_string().as_bytes(),
        )
        .map_err(Failure::output)?;
    for (host, status, reason) in &hosts {
        job.session
            .coverage(CoverageInput {
                coverage_ref: &format!("host:{host}#ownership"),
                status: *status,
                guarantee_level: GuaranteeLevel::None,
                reason: reason.as_deref(),
                evidence_id: Some(&evidence_id),
            })
            .map_err(Failure::output)?;
    }
    job.session
        .progress("ownership", 1, Some(1), None)
        .map_err(Failure::output)?;
    Ok(CommitOutcome::Completed)
}
