//! Local self-test: isolation invariants, tool and permission presence,
//! database freshness and envelope readiness.

use crate::report::{ModuleReport, RuleResult, Status, validate_report};
use crate::util::{DAY, is_rule_id, number, semver};

const FORBIDDEN_DEPENDENCIES: &[&str] = &[
    "redline-engine",
    "reqwest",
    "hyper",
    "ureq",
    "tokio",
    "rustls",
    "openssl",
    "curl",
    "h2",
    "isahc",
    "surf",
];

fn isolation_check() -> RuleResult {
    let manifest = include_str!("../Cargo.toml").to_ascii_lowercase();
    if FORBIDDEN_DEPENDENCIES
        .iter()
        .any(|name| manifest.contains(name))
    {
        RuleResult::new("isolation", Status::Fail, "forbidden_dependency")
    } else {
        RuleResult::new("isolation", Status::Pass, "no_network_dependency")
    }
}

fn capabilities_check() -> RuleResult {
    let expected = [
        ("handshake", "available"),
        ("outpost-check", "available"),
        ("outpost-self-test", "available"),
    ];
    let declared = crate::PROVIDER.capabilities;
    let complete = expected.iter().all(|(name, state)| {
        declared.iter().any(|(declared_name, declared_state)| {
            *declared_name == *name && declared_state.as_str() == *state
        })
    });
    if complete && declared.len() == expected.len() {
        RuleResult::new("capabilities", Status::Pass, "declared")
    } else {
        RuleResult::new("capabilities", Status::Fail, "capability_mismatch")
    }
}

fn report_check() -> RuleResult {
    let sample = ModuleReport::from_results(
        "self-test",
        0,
        vec![RuleResult::new("sample", Status::Pass, "ok")],
    );
    if validate_report(&sample).is_ok() && sample.to_json().is_ok() {
        RuleResult::new("report_contract", Status::Pass, "canonical")
    } else {
        RuleResult::new("report_contract", Status::Fail, "invalid_report")
    }
}

fn sql_check() -> RuleResult {
    if crate::osquery::manifest_is_valid() {
        RuleResult::new("sql_signatures", Status::Pass, "signed")
    } else {
        RuleResult::new("sql_signatures", Status::Fail, "signature_mismatch")
    }
}

fn environment_results(lines: &[String], now: u64) -> Result<Vec<RuleResult>, ()> {
    let mut results = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for line in lines {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        let (key, result) = match tokens.as_slice() {
            ["tool", name, state, version] => {
                if !is_rule_id(name) || !seen.insert(("tool", *name)) {
                    return Err(());
                }
                let _ = semver(version)?;
                match *state {
                    "present" => {
                        let supported = match *name {
                            "trivy" => crate::trivy::version_supported(version)?,
                            "osquery" => crate::osquery::version_supported(version)?,
                            _ => true,
                        };
                        if supported {
                            (format!("tool_{name}"), (Status::Pass, "present"))
                        } else {
                            (
                                format!("tool_{name}"),
                                (Status::NotSupported, "tool_version_unsupported"),
                            )
                        }
                    }
                    "missing" => (format!("tool_{name}"), (Status::NoData, "tool_missing")),
                    _ => return Err(()),
                }
            }
            ["capability", name, state] => {
                if !is_rule_id(name) || !seen.insert(("capability", *name)) {
                    return Err(());
                }
                match *state {
                    "present" => (format!("capability_{name}"), (Status::Pass, "present")),
                    "missing" => (
                        format!("capability_{name}"),
                        (Status::NoData, "capability_missing"),
                    ),
                    _ => return Err(()),
                }
            }
            ["database", name, updated] => {
                if !is_rule_id(name) || !seen.insert(("database", *name)) {
                    return Err(());
                }
                let updated = number(updated)?;
                if updated > now {
                    return Err(());
                }
                if updated == 0 {
                    (
                        format!("database_{name}"),
                        (Status::NoData, "database_missing"),
                    )
                } else if now - updated > 7 * DAY {
                    (
                        format!("database_{name}"),
                        (Status::NoData, "database_stale"),
                    )
                } else {
                    (format!("database_{name}"), (Status::Pass, "database_fresh"))
                }
            }
            ["envelope", name, state] => {
                if !is_rule_id(name) || !seen.insert(("envelope", *name)) {
                    return Err(());
                }
                match *state {
                    "ready" => (format!("envelope_{name}"), (Status::Pass, "ready")),
                    "missing" => (
                        format!("envelope_{name}"),
                        (Status::NoData, "envelope_unavailable"),
                    ),
                    _ => return Err(()),
                }
            }
            _ => return Err(()),
        };
        results.push(RuleResult::new(&key, result.0, result.1));
    }
    Ok(results)
}

fn find_on_path(name: &str) -> Option<String> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| {
            candidate.is_file() && candidate.to_str().is_some_and(|text| !text.is_empty())
        })
        .and_then(|candidate| candidate.to_str().map(str::to_owned))
}

fn parse_gpg_version(output: &str) -> (u64, u64, u64) {
    for token in output.split_ascii_whitespace() {
        if let Ok((major, minor, patch)) = semver(token) {
            return (major, minor, patch);
        }
    }
    (0, 0, 0)
}

fn net_admin_present() -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
            return false;
        };
        let Some(line) = status.lines().find(|line| line.starts_with("CapEff:")) else {
            return false;
        };
        let Some(hex) = line.split_ascii_whitespace().nth(1) else {
            return false;
        };
        let Ok(value) = u64::from_str_radix(hex, 16) else {
            return false;
        };
        (value >> 12) & 1 == 1
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn local_probe_lines() -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(gpg) = find_on_path("gpg") {
        let version = crate::tools::run_readonly(
            &gpg,
            &["--version".to_owned()],
            std::time::Duration::from_secs(5),
        )
        .map(|run| parse_gpg_version(&run.stdout))
        .unwrap_or((0, 0, 0));
        lines.push(format!(
            "tool gpg present {}.{}.{}",
            version.0, version.1, version.2
        ));
        lines.push("envelope gpg ready".to_owned());
    } else {
        lines.push("tool gpg missing 0.0.0".to_owned());
        lines.push("envelope gpg missing".to_owned());
    }
    lines.push(format!(
        "capability net_admin {}",
        if net_admin_present() {
            "present"
        } else {
            "missing"
        }
    ));
    lines.push("database trivy 0".to_owned());
    lines
}

pub fn check(environment: Option<&[String]>, now: u64) -> Result<ModuleReport, ()> {
    let mut results = vec![
        isolation_check(),
        capabilities_check(),
        report_check(),
        sql_check(),
    ];
    match environment {
        Some(lines) => results.extend(environment_results(lines, now)?),
        None => {
            let lines = local_probe_lines();
            results.extend(environment_results(&lines, now)?);
        }
    }
    Ok(ModuleReport::from_results("self-test", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_checks_pass() {
        let report = check(Some(&[]), 100).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        assert!(isolation_check().status == Status::Pass);
    }

    #[test]
    fn environment_reports_honest_statuses() {
        let lines: Vec<String> = [
            "tool gpg present 2.4.8",
            "tool trivy present 0.72.0",
            "tool osquery missing 0.0.0",
            "capability net_admin missing",
            "database trivy 1000",
            "envelope gpg ready",
        ]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
        let now = 1000 + 8 * DAY;
        let report = check(Some(&lines), now).expect("valid");
        assert_eq!(report.status, Status::NoData);
        let status_of = |rule: &str| {
            report
                .results
                .iter()
                .find(|entry| entry.rule == rule)
                .map(|entry| entry.status)
        };
        assert_eq!(status_of("tool_gpg"), Some(Status::Pass));
        assert_eq!(status_of("tool_trivy"), Some(Status::Pass));
        assert_eq!(status_of("tool_osquery"), Some(Status::NoData));
        assert_eq!(status_of("capability_net_admin"), Some(Status::NoData));
        assert_eq!(status_of("database_trivy"), Some(Status::NoData));
        assert_eq!(status_of("envelope_gpg"), Some(Status::Pass));

        let fresh: Vec<String> = [
            "tool gpg present 2.4.8",
            "capability net_admin present",
            "database trivy 1000",
            "envelope gpg ready",
        ]
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
        assert!(check(Some(&fresh), 2000).expect("valid").is_pass());

        let old_tool: Vec<String> = ["tool trivy present 0.71.0"]
            .iter()
            .map(|line| (*line).to_owned())
            .collect();
        assert_eq!(
            check(Some(&old_tool), 1000).expect("valid").status,
            Status::NotSupported
        );
    }

    #[test]
    fn malformed_environment_is_rejected() {
        for line in [
            "tool Bad present 1.0.0",
            "tool gpg present x",
            "database trivy 999999999999",
            "unknown line",
        ] {
            assert!(check(Some(&[line.to_owned()]), 100).is_err(), "{line}");
        }
    }
}
