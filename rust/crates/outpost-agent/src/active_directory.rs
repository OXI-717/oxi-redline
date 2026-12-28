//! Read-only Active Directory posture from normalized evidence.
//!
//! The parser never accepts or requests the password attributes of LAPS. Only
//! `ms-Mcs-AdmPwdExpirationTime` (and its expiry values) may appear.

use std::collections::BTreeMap;

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::util::{DAY, is_name, is_sha256, is_token, number};

const REQUIRED_GROUPS: &[&str] = &[
    "domain-admins",
    "enterprise-admins",
    "schema-admins",
    "administrators",
];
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
    privileged: BTreeMap<String, u64>,
    delegation_unconstrained: Option<u64>,
    gpos: Vec<(String, String)>,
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
        privileged: BTreeMap::new(),
        delegation_unconstrained: None,
        gpos: Vec::new(),
        adcs: Vec::new(),
        smb_signing: None,
        ldap_signing: None,
        laps_coverage: None,
        laps_expirations: Vec::new(),
    };
    let mut gpo_names = BTreeMap::new();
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
                "yes" => evidence.domain_joined = Some(true),
                "no" => evidence.domain_joined = Some(false),
                _ => return Err(()),
            },
            ["privileged", group, count] => {
                if !is_name(group, 32) || evidence.privileged.contains_key(*group) {
                    return Err(());
                }
                evidence
                    .privileged
                    .insert((*group).to_owned(), number(count)?);
            }
            ["delegation", "unconstrained", count] => {
                if evidence.delegation_unconstrained.is_some() {
                    return Err(());
                }
                evidence.delegation_unconstrained = Some(number(count)?);
            }
            ["delegation", "constrained", _] | ["delegation", "none", _] => {
                let _ = number(tokens[2])?;
            }
            ["gpo", name, hash] => {
                if !is_name(name, 64) || !is_sha256(hash) || gpo_names.insert(*name, ()).is_some() {
                    return Err(());
                }
                evidence.gpos.push(((*name).to_owned(), (*hash).to_owned()));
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

    let Some(os) = evidence.os.as_deref() else {
        return Ok(ModuleReport::short(
            "active-directory",
            now,
            Status::NoData,
            "os_missing",
        ));
    };
    if !os.starts_with("windows") {
        return Ok(ModuleReport::short(
            "active-directory",
            now,
            Status::NotSupported,
            "unsupported_os",
        ));
    }
    match evidence.domain_joined {
        None => {
            return Ok(ModuleReport::short(
                "active-directory",
                now,
                Status::NoData,
                "domain_joined_missing",
            ));
        }
        Some(false) => {
            return Ok(ModuleReport::short(
                "active-directory",
                now,
                Status::NotSupported,
                "not_domain_joined",
            ));
        }
        Some(true) => {}
    }

    let mut results = vec![
        RuleResult::new("os_supported", Status::Pass, "windows_supported"),
        RuleResult::new("domain_joined", Status::Pass, "joined"),
    ];
    if REQUIRED_GROUPS
        .iter()
        .all(|group| evidence.privileged.contains_key(*group))
    {
        results.push(RuleResult::new(
            "privileged_groups",
            Status::Pass,
            "reported",
        ));
    } else {
        results.push(RuleResult::new(
            "privileged_groups",
            Status::NoData,
            "privileged_groups_missing",
        ));
    }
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
    if evidence.gpos.is_empty() {
        results.push(RuleResult::new("gpo_sysvol", Status::NoData, "gpo_missing"));
    } else {
        results.push(RuleResult::new("gpo_sysvol", Status::Pass, "hash_recorded"));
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
    results.extend(snapshot.evaluate(now));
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
            "privileged domain-admins 4".to_owned(),
            "privileged enterprise-admins 2".to_owned(),
            "privileged schema-admins 1".to_owned(),
            "privileged administrators 3".to_owned(),
            "delegation unconstrained 0".to_owned(),
            "delegation constrained 2".to_owned(),
            format!("gpo g0001 {hash}"),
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
}
