//! `action=tls_probe`: the direct certificate and protocol audit of one host.

use std::sync::Arc;

use redline_core::contracts::{CommitOutcome, CoverageStatus, GuaranteeLevel, Level, Severity};
use redline_core::session::{CoverageInput, FindingInput};

use crate::NAME;
use crate::proxy::PinnedResolver;
use crate::scope_gate::{NetworkVerifier, now_instant};
use crate::tls_probe::{ProbeOptions, TlsProbeReport, probe_tls};

use super::{Failure, Job, integer, text};

/// A certificate that expires sooner than this is reported.
const EXPIRY_WARNING_DAYS: i64 = 14;

pub(super) async fn run(job: &Job) -> Result<CommitOutcome, Failure> {
    job.only_parameters(&["host", "port"])?;
    job.require_level(Level::L1)?;
    let parameters = &job.run.parameters;
    let host = text(parameters, "host")?
        .ok_or_else(|| Failure::parameters("tls_probe needs a host"))?
        .to_owned();
    let port = u16::try_from(integer(parameters, "port")?.unwrap_or(443))
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| Failure::parameters("port is out of range"))?;
    let manifest = job.gate.manifest();
    if host.starts_with("*.") || !manifest.allowed_hosts.contains(&host) {
        return Err(Failure::scope("host is not listed in the manifest"));
    }
    if !manifest.allowed_ports.contains(&port) {
        return Err(Failure::scope("port is not listed in the manifest"));
    }
    let now = now_instant();
    job.gate.authorize(&[&host], now, now)?;

    let target = format!("{host}:{port}");
    job.session
        .progress("tls-probe", 0, Some(1), Some(&format!("probing {target}")))
        .map_err(Failure::output)?;
    // The DNS and HTTPS lookups of the verifier block.
    let gate = job.gate.clone();
    let pins = tokio::task::spawn_blocking(move || {
        gate.verify_ownership_pinned(&mut NetworkVerifier::new(), now_instant())
    })
    .await
    .map_err(|_| Failure::new("internal", "ownership verification failed"))??;

    let mut options = ProbeOptions::production();
    for root in job.options.extra_roots() {
        options
            .roots
            .add(root)
            .map_err(|_| Failure::new("internal", "invalid trust root"))?;
    }
    options.resolver = Arc::new(PinnedResolver::for_gate(
        &job.gate,
        pins,
        job.options.resolver(),
    ));
    let report = probe_tls(&job.gate, &host, port, options).await?;
    publish(job, &target, &report)?;
    job.session
        .progress("tls-probe", 1, Some(1), None)
        .map_err(Failure::output)?;
    Ok(CommitOutcome::Completed)
}

fn publish(job: &Job, target: &str, report: &TlsProbeReport) -> Result<(), Failure> {
    let artifact = serde_json::to_vec(report)
        .map_err(|_| Failure::new("internal", "the report cannot be encoded"))?;
    let evidence_id = job
        .session
        .evidence(&[NAME, "serve", "--stdio", "tls_probe", target], &artifact)
        .map_err(Failure::output)?;
    let cover = |check: &str, status: CoverageStatus, reason: Option<&str>| {
        job.session
            .coverage(CoverageInput {
                coverage_ref: &format!("host:{target}#{check}"),
                status,
                guarantee_level: GuaranteeLevel::DirectTlsProbe,
                reason,
                evidence_id: Some(&evidence_id),
            })
            .map_err(Failure::output)
    };
    let find = |class: &str, severity: Severity, title: &str| {
        job.session
            .finding(FindingInput {
                attack_class: class,
                asset: target,
                location: &format!("tls://{target}"),
                payload: "",
                title,
                severity,
                evidence_ids: vec![evidence_id.clone()],
            })
            .map_err(Failure::output)
    };

    let failure = report
        .error
        .as_deref()
        .unwrap_or("no TLS session was established");
    let unknown = (CoverageStatus::NoData, Some(failure));
    let (status, reason) = if report.tls_supported {
        (CoverageStatus::Pass, None)
    } else {
        unknown
    };
    cover("tls-handshake", status, reason)?;

    let (status, reason) = if !report.tls_supported {
        unknown
    } else if report.chain_valid {
        (CoverageStatus::Pass, None)
    } else {
        find(
            "tls/chain-invalid",
            Severity::High,
            "The certificate chain does not verify",
        )?;
        let reason = report.verification_error.as_deref();
        (
            CoverageStatus::Fail,
            reason.or(Some("the chain does not verify")),
        )
    };
    cover("certificate-chain", status, reason)?;

    let (status, reason) = match &report.certificate {
        None => unknown,
        Some(certificate) if certificate.expired => {
            find(
                "tls/certificate-expired",
                Severity::High,
                "The certificate has expired",
            )?;
            (CoverageStatus::Fail, Some("the certificate has expired"))
        }
        Some(certificate) => {
            if certificate.days_remaining < EXPIRY_WARNING_DAYS {
                find(
                    "tls/certificate-expiring",
                    Severity::Low,
                    "The certificate expires within 14 days",
                )?;
            }
            (CoverageStatus::Pass, None)
        }
    };
    cover("certificate-expiry", status, reason)?;

    let supports = |version: &str| {
        report
            .protocols
            .iter()
            .any(|attempt| attempt.version == version && attempt.supported)
    };
    let (status, reason) = if supports("TLSv1.3") {
        (CoverageStatus::Pass, None)
    } else if supports("TLSv1.2") {
        find("tls/no-tls13", Severity::Info, "TLS 1.3 is not offered")?;
        (CoverageStatus::Pass, None)
    } else {
        unknown
    };
    cover("protocol-versions", status, reason)?;
    cover(
        "legacy-protocols",
        CoverageStatus::NotSupported,
        Some("TLS 1.1 and older are not probed by this build"),
    )
}
