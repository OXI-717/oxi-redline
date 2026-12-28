//! Read-only Active Directory posture from normalized evidence.
//!
//! The parser never accepts or requests the password attributes of LAPS. Only
//! `ms-Mcs-AdmPwdExpirationTime` (and its expiry values) may appear.

use std::collections::BTreeMap;

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::util::{DAY, is_name, is_token, number};

const MAX_LAPS_ROTATION_DAYS: u64 = 90;

/// True when the text names a LAPS password attribute instead of an expiration
/// timestamp. The expiration attribute contains the first token as a prefix.
pub fn requests_laps_password_attribute(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for (forbidden, allow_expiration_suffix) in [
        ("ms-mcs-admpwd", true),
        ("mslaps-password", false),
        ("mslaps-encryptedpassword", false),
    ] {
        let mut rest = lower.as_str();
        while let Some(position) = rest.find(forbidden) {
            let after = &rest[position + forbidden.len()..];
            let expiration = allow_expiration_suffix && after.starts_with("expirationtime");
            if !expiration {
                return true;
            }
            rest = after;
        }
    }
    false
}

struct Evidence {
    os: Option<String>,
    domain_joined: Option<bool>,
    delegation_unconstrained: Option<u64>,
    adcs: Vec<(String, bool)>,
    smb_signing: Option<String>,
    ldap_signing: Option<String>,
    laps_coverage: Option<(u64, u64)>,
    laps_expirations: Vec<(String, u64)>,
}

fn signing_result(name: &str, value: Option<&String>, missing: &'static str) -> RuleResult {
    match value.map(String::as_str) {
        None => RuleResult::new(name, Status::NoData, missing),
        Some("required") => RuleResult::new(name, Status::Pass, "signing_required"),
        Some(_) => RuleResult::new(name, Status::Fail, "signing_weak"),
    }
}

pub fn check(lines: &[String], now: u64) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut evidence = Evidence {
        os: None,
        domain_joined: None,
        delegation_unconstrained: None,
        adcs: Vec::new(),
        smb_signing: None,
        ldap_signing: None,
        laps_coverage: None,
        laps_expirations: Vec::new(),
    };
    let mut adcs_names = BTreeMap::new();
    let mut laps_hosts = BTreeMap::new();

    for line in lines {
        if line.contains(['\n', '\r']) || requests_laps_password_attribute(line) {
            return Err(());
        }
        if snapshot.feed(line)? {
            continue;
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["os", value] => {
                if !is_token(value, 64) || evidence.os.is_some() {
                    return Err(());
                }
                evidence.os = Some((*value).to_owned());
            }
            ["domain_joined", value] => match *value {
                "yes" => {
                    if evidence.domain_joined.is_some() {
                        return Err(());
                    }
                    evidence.domain_joined = Some(true);
                }
                "no" => {
                    if evidence.domain_joined.is_some() {
                        return Err(());
                    }
                    evidence.domain_joined = Some(false);
                }
                _ => return Err(()),
            },
            ["delegation", "unconstrained", count] => {
                if evidence.delegation_unconstrained.is_some() {
                    return Err(());
                }
                evidence.delegation_unconstrained = Some(number(count)?);
            }
            ["delegation", "constrained", _] | ["delegation", "none", _] => {
                let _ = number(tokens[2])?;
            }
            ["adcs", name, state] => {
                if !is_name(name, 64) || adcs_names.insert(*name, ()).is_some() {
                    return Err(());
                }
                let vulnerable = match *state {
                    "safe" => false,
                    "vulnerable" => true,
                    _ => return Err(()),
                };
                evidence.adcs.push(((*name).to_owned(), vulnerable));
            }
            ["smb_signing", value] if matches!(*value, "required" | "optional" | "disabled") => {
                if evidence.smb_signing.is_some() {
                    return Err(());
                }
                evidence.smb_signing = Some((*value).to_owned());
            }
            ["ldap_signing", value] if matches!(*value, "required" | "optional" | "disabled") => {
                if evidence.ldap_signing.is_some() {
                    return Err(());
                }
                evidence.ldap_signing = Some((*value).to_owned());
            }
            ["laps_coverage", covered, total] => {
                let covered = number(covered)?;
                let total = number(total)?;
                if covered > total || evidence.laps_coverage.is_some() {
                    return Err(());
                }
                evidence.laps_coverage = Some((covered, total));
            }
            ["laps_expiration", host, expiry] => {
                if !is_name(host, 64) || laps_hosts.insert(*host, ()).is_some() {
                    return Err(());
                }
                evidence
                    .laps_expirations
                    .push(((*host).to_owned(), number(expiry)?));
            }
            _ => return Err(()),
        }
    }

    let snapshot_results = snapshot.evaluate(now);
    let mut results = Vec::new();
    let Some(os) = evidence.os.as_deref() else {
        results.push(RuleResult::new("os", Status::NoData, "os_missing"));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("active-directory", now, results));
    };
    if !os.starts_with("windows") {
        results.push(RuleResult::new(
            "os",
            Status::NotSupported,
            "unsupported_os",
        ));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("active-directory", now, results));
    }
    match evidence.domain_joined {
        None => {
            results.push(RuleResult::new(
                "domain_joined",
                Status::NoData,
                "domain_joined_missing",
            ));
            results.extend(snapshot_results);
            return Ok(ModuleReport::from_results("active-directory", now, results));
        }
        Some(false) => {
            results.push(RuleResult::new(
                "domain_joined",
                Status::NotSupported,
                "not_domain_joined",
            ));
            results.extend(snapshot_results);
            return Ok(ModuleReport::from_results("active-directory", now, results));
        }
        Some(true) => {}
    }

    // Privileged group sizes and GPO content hashes arrive as shared snapshot
    // `obs` lines: without a `ref` they are `no_data`, never a pass.
    results.extend(snapshot_results);
    // Drift facts that were never collected are not a clean result.
    for (prefix, rule, reason) in [
        (
            "privileged_",
            "privileged_groups",
            "privileged_groups_missing",
        ),
        ("gpo_", "gpo_inventory", "gpo_missing"),
    ] {
        if !snapshot.observes(prefix) {
            results.push(RuleResult::new(rule, Status::NoData, reason));
        }
    }
    results.push(RuleResult::new(
        "os_supported",
        Status::Pass,
        "windows_supported",
    ));
    results.push(RuleResult::new("domain_joined", Status::Pass, "joined"));
    match evidence.delegation_unconstrained {
        None => results.push(RuleResult::new(
            "delegation",
            Status::NoData,
            "delegation_missing",
        )),
        Some(0) => results.push(RuleResult::new(
            "delegation",
            Status::Pass,
            "no_unconstrained",
        )),
        Some(_) => results.push(RuleResult::new(
            "delegation",
            Status::Fail,
            "unconstrained_delegation",
        )),
    }
    if evidence.adcs.is_empty() {
        results.push(RuleResult::new(
            "adcs_templates",
            Status::NoData,
            "adcs_missing",
        ));
    } else if evidence.adcs.iter().any(|(_, vulnerable)| *vulnerable) {
        results.push(RuleResult::new(
            "adcs_templates",
            Status::Fail,
            "vulnerable_template",
        ));
    } else {
        results.push(RuleResult::new(
            "adcs_templates",
            Status::Pass,
            "templates_checked",
        ));
    }
    results.push(signing_result(
        "smb_signing",
        evidence.smb_signing.as_ref(),
        "smb_signing_missing",
    ));
    results.push(signing_result(
        "ldap_signing",
        evidence.ldap_signing.as_ref(),
        "ldap_signing_missing",
    ));
    match evidence.laps_coverage {
        None => results.push(RuleResult::new(
            "laps_coverage",
            Status::NoData,
            "laps_missing",
        )),
        Some((covered, total)) if total == 0 || covered == 0 => {
            results.push(RuleResult::new(
                "laps_coverage",
                Status::Fail,
                "laps_not_deployed",
            ));
        }
        Some((covered, total)) if covered < total => {
            results.push(RuleResult::new(
                "laps_coverage",
                Status::Fail,
                "laps_incomplete",
            ));
        }
        Some(_) => results.push(RuleResult::new(
            "laps_coverage",
            Status::Pass,
            "laps_deployed",
        )),
    }
    if evidence.laps_expirations.is_empty() {
        results.push(RuleResult::new(
            "laps_rotation",
            Status::NoData,
            "laps_expiration_missing",
        ));
    } else if evidence
        .laps_expirations
        .iter()
        .any(|(_, expiry)| *expiry <= now)
    {
        results.push(RuleResult::new(
            "laps_rotation",
            Status::Fail,
            "laps_expired",
        ));
    } else if evidence
        .laps_expirations
        .iter()
        .any(|(_, expiry)| *expiry > now.saturating_add(MAX_LAPS_ROTATION_DAYS * DAY))
    {
        results.push(RuleResult::new(
            "laps_rotation",
            Status::Fail,
            "laps_rotation_stale",
        ));
    } else {
        results.push(RuleResult::new(
            "laps_rotation",
            Status::Pass,
            "rotation_fresh",
        ));
    }
    Ok(ModuleReport::from_results("active-directory", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy(now: u64) -> Vec<String> {
        let hash = "a".repeat(64);
        vec![
            "os windows-server-2022".to_owned(),
            "domain_joined yes".to_owned(),
            "ref privileged_domain-admins 4 0".to_owned(),
            "obs privileged_domain-admins 4".to_owned(),
            "ref privileged_enterprise-admins 2 0".to_owned(),
            "obs privileged_enterprise-admins 2".to_owned(),
            "ref privileged_schema-admins 1 0".to_owned(),
            "obs privileged_schema-admins 1".to_owned(),
            "ref privileged_administrators 3 0".to_owned(),
            "obs privileged_administrators 3".to_owned(),
            "delegation unconstrained 0".to_owned(),
            "delegation constrained 2".to_owned(),
            format!("ref gpo_0001 {hash} 0"),
            format!("obs gpo_0001 {hash}"),
            "adcs t0001 safe".to_owned(),
            "smb_signing required".to_owned(),
            "ldap_signing required".to_owned(),
            "laps_coverage 10 10".to_owned(),
            format!("laps_expiration c00001 {}", now + 10 * DAY),
        ]
    }

    #[test]
    fn healthy_domain_passes() {
        let report = check(&healthy(1000), 1000).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
    }

    #[test]
    fn laps_password_attributes_are_rejected_everywhere() {
        for token in [
            "ms-Mcs-AdmPwd",
            "msLAPS-Password",
            "msLAPS-EncryptedPassword",
            "MSLAPS-ENCRYPTEDPASSWORD",
        ] {
            let mut lines = healthy(1000);
            lines.push(format!("laps_attribute {token}"));
            assert!(check(&lines, 1000).is_err(), "{token}");
            assert!(requests_laps_password_attribute(token), "{token}");
        }
        let expiration = "ms-Mcs-AdmPwdExpirationTime";
        assert!(!requests_laps_password_attribute(expiration));
        assert!(requests_laps_password_attribute(
            "Get-ADComputer -Properties ms-Mcs-AdmPwd"
        ));
        assert!(requests_laps_password_attribute(
            "Get-ADComputer -Properties msLAPS-Password"
        ));
        assert!(requests_laps_password_attribute(
            "msLAPS-PasswordExpirationTime"
        ));
    }

    #[test]
    fn collector_script_is_read_only_and_never_requests_passwords() {
        let script = include_str!("../../../../scripts/outpost/collect-ad.ps1");
        assert!(script.contains("ms-Mcs-AdmPwdExpirationTime"));
        assert!(script.contains("-ExecutionPolicy AllSigned"));
        assert!(script.contains("-NoProfile"));
        assert!(script.contains("PSModulePath"));
        let remainder = script.replace("ms-Mcs-AdmPwdExpirationTime", "");
        assert!(!requests_laps_password_attribute(&remainder));
        assert!(!script.to_ascii_lowercase().contains("mslaps-password"));
        for forbidden in [
            "msLAPS-EncryptedPassword",
            "Set-AD",
            "New-AD",
            "Remove-AD",
            "Add-AD",
            "Move-AD",
            "Rename-AD",
            "Restore-AD",
            "Set-GPO",
            "New-GPO",
            "Remove-GPO",
            "Set-ItemProperty",
            "New-Item",
            "Remove-Item",
            "Invoke-",
            "Start-",
            "Stop-",
            "Install-",
            "Import-",
            "Export-",
        ] {
            assert!(
                !script
                    .to_ascii_lowercase()
                    .contains(&forbidden.to_ascii_lowercase()),
                "collector contains {forbidden}"
            );
        }
    }

    #[test]
    fn stale_or_incomplete_laps_and_weak_signing_fail() {
        let now = 10_000;
        let mut lines = healthy(now);
        lines.retain(|line| !line.starts_with("laps_coverage "));
        lines.push("laps_coverage 9 10".to_owned());
        let report = check(&lines, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "laps_coverage" && entry.reason == "laps_incomplete")
        );
        let mut expired = healthy(now);
        expired.retain(|line| !line.starts_with("laps_expiration "));
        expired.push(format!("laps_expiration c00001 {}", now));
        let report = check(&expired, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "laps_rotation" && entry.reason == "laps_expired")
        );
        let mut stale = healthy(now);
        stale.retain(|line| !line.starts_with("laps_expiration "));
        stale.push(format!(
            "laps_expiration c00001 {}",
            now + MAX_LAPS_ROTATION_DAYS * DAY + 1
        ));
        let report = check(&stale, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "laps_rotation" && entry.reason == "laps_rotation_stale")
        );
        let mut weak = healthy(now);
        weak.retain(|line| !line.starts_with("smb_signing "));
        weak.push("smb_signing optional".to_owned());
        let report = check(&weak, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "smb_signing" && entry.reason == "signing_weak")
        );
    }

    #[test]
    fn non_windows_or_unjoined_domain_is_not_supported() {
        let report = check(&["os linux".to_owned()], 100).expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        assert_eq!(report.reason, "unsupported_os");
        let report = check(
            &[
                "os windows-server-2022".to_owned(),
                "domain_joined no".to_owned(),
            ],
            100,
        )
        .expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        assert_eq!(report.reason, "not_domain_joined");
    }

    fn domain(now: u64) -> Vec<String> {
        vec![
            "os windows-server-2022".to_owned(),
            "domain_joined yes".to_owned(),
            "delegation unconstrained 0".to_owned(),
            "delegation constrained 2".to_owned(),
            "adcs t0001 safe".to_owned(),
            "smb_signing required".to_owned(),
            "ldap_signing required".to_owned(),
            "laps_coverage 10 10".to_owned(),
            format!("laps_expiration c00001 {}", now + 10 * DAY),
        ]
    }

    #[test]
    fn drift_facts_need_references() {
        let now = 10_000;
        let hash = "a".repeat(64);
        // The module-specific fact lines are gone; only shared snapshot lines
        // carry privileged counts and GPO hashes.
        let mut legacy = domain(now);
        legacy.push("privileged domain-admins 4".to_owned());
        assert!(check(&legacy, now).is_err(), "privileged line");
        let mut legacy_gpo = domain(now);
        legacy_gpo.push(format!("gpo g0001 {hash}"));
        assert!(check(&legacy_gpo, now).is_err(), "gpo line");

        // Facts without a reference are no data, never a pass.
        let mut unref = domain(now);
        unref.push("obs privileged_domain-admins 4".to_owned());
        unref.push(format!("obs gpo_0001 {hash}"));
        let report = check(&unref, now).expect("valid");
        assert_eq!(report.status, Status::NoData);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "privileged_domain-admins"
                    && entry.reason == "missing_reference"),
            "{:?}",
            report.results
        );

        let mut matched = domain(now);
        matched.push("ref privileged_domain-admins 4 0".to_owned());
        matched.push("obs privileged_domain-admins 4".to_owned());
        matched.push(format!("ref gpo_0001 {hash} 0"));
        matched.push(format!("obs gpo_0001 {hash}"));
        let report = check(&matched, now).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);

        let mut drifted = domain(now);
        drifted.push("ref privileged_domain-admins 4 0".to_owned());
        drifted.push("obs privileged_domain-admins 7".to_owned());
        let report = check(&drifted, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.reason == "mismatch"),
            "{:?}",
            report.results
        );
    }

    #[test]
    fn duplicate_domain_joined_is_rejected() {
        let now = 10_000;
        let mut lines = domain(now);
        lines.push("domain_joined no".to_owned());
        assert!(check(&lines, now).is_err());
    }

    #[test]
    fn expired_exception_beats_unsupported_platforms() {
        let mut lines = vec![
            "ref rule_a value 100".to_owned(),
            "obs rule_a value".to_owned(),
            "os other".to_owned(),
        ];
        let report = check(&lines, 100).expect("valid");
        assert_eq!(report.status, Status::Fail);
        lines[2] = "os windows-server-2022".to_owned();
        lines.push("domain_joined no".to_owned());
        let report = check(&lines, 100).expect("valid");
        assert_eq!(report.status, Status::Fail);
    }

    #[test]
    fn missing_drift_facts_are_no_data() {
        let report = check(&domain(10_000), 10_000).expect("valid");
        assert_eq!(report.status, Status::NoData);
        for rule in ["privileged_groups", "gpo_inventory"] {
            assert!(
                report
                    .results
                    .iter()
                    .any(|entry| entry.rule == rule && entry.status == Status::NoData),
                "{rule}: {:?}",
                report.results
            );
        }
    }
}
