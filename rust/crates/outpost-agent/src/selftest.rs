//! Local self-test: isolation invariants, tool and permission presence,
//! database freshness and envelope readiness.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::report::{ModuleReport, RuleResult, Status, validate_report};
use crate::util::{DAY, is_rule_id, number, semver};

/// Real metadata is a few hundred bytes.
const MAX_METADATA_BYTES: u64 = 64 * 1024;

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

/// A database is stale once it is more than seven days old.
fn freshness(updated: u64, now: u64) -> (Status, &'static str) {
    if now.saturating_sub(updated) > 7 * DAY {
        (Status::NoData, "database_stale")
    } else {
        (Status::Pass, "database_fresh")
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
                let state = if updated == 0 {
                    (Status::NoData, "database_missing")
                } else {
                    freshness(updated, now)
                };
                (format!("database_{name}"), state)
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

fn parse_gpg_version(output: &str) -> Option<(u64, u64, u64)> {
    output
        .split_ascii_whitespace()
        .find_map(|token| semver(token).ok())
}

/// The tool counts as present only when it ran successfully and named its
/// version. Neither says anything about keys, so the local probe never calls
/// the envelope ready.
fn gpg_results(gpg: Option<&str>) -> [RuleResult; 2] {
    let (tool, envelope) = match gpg {
        None => ("tool_missing", "envelope_unavailable"),
        Some(path) => {
            let usable = crate::tools::run_readonly(
                path,
                &["--version".to_owned()],
                std::time::Duration::from_secs(5),
            )
            .is_ok_and(|run| run.success && parse_gpg_version(&run.stdout).is_some());
            if usable {
                return [
                    RuleResult::new("tool_gpg", Status::Pass, "present"),
                    RuleResult::new("envelope_gpg", Status::NoData, "envelope_unverified"),
                ];
            }
            ("tool_unusable", "envelope_unavailable")
        }
    };
    [
        RuleResult::new("tool_gpg", Status::NoData, tool),
        RuleResult::new("envelope_gpg", Status::NoData, envelope),
    ]
}

/// The Trivy cache: `--cache-dir`, then `TRIVY_CACHE_DIR`, then the default
/// of Trivy itself.
fn trivy_cache_dir(explicit: Option<&str>) -> Option<PathBuf> {
    let variable = |name: &str| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(directory) = explicit {
        return Some(PathBuf::from(directory));
    }
    if let Some(directory) = variable("TRIVY_CACHE_DIR") {
        return Some(directory);
    }
    let base = if cfg!(target_os = "macos") {
        variable("HOME").map(|home| home.join("Library").join("Caches"))
    } else if cfg!(windows) {
        variable("LOCALAPPDATA")
    } else {
        variable("XDG_CACHE_HOME").or_else(|| variable("HOME").map(|home| home.join(".cache")))
    };
    base.map(|base| base.join("trivy"))
}

/// Freshness of the local Trivy database, read from `UpdatedAt` of its own
/// metadata. A missing, unreadable or old database is never a pass.
fn database_result(cache: Option<&Path>, now: u64) -> RuleResult {
    let result = |(status, reason)| RuleResult::new("database_trivy", status, reason);
    let missing = (Status::NoData, "database_missing");
    let unreadable = (Status::NoData, "database_unreadable");
    let Some(cache) = cache else {
        return result(missing);
    };
    let file = match std::fs::File::open(cache.join("db").join("metadata.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return result(missing),
        Err(_) => return result(unreadable),
    };
    let mut text = String::new();
    let updated = file
        .take(MAX_METADATA_BYTES + 1)
        .read_to_string(&mut text)
        .ok()
        .filter(|read| *read as u64 <= MAX_METADATA_BYTES)
        .and_then(|_| redline_core::json::parse(&text).ok())
        .and_then(|metadata| redline_core::time::parse_utc(metadata.get("UpdatedAt")?.as_str()?))
        .and_then(|instant| u64::try_from(instant.seconds).ok());
    match updated {
        Some(updated) if updated <= now => result(freshness(updated, now)),
        _ => result(unreadable),
    }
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

fn local_results(cache_dir: Option<&str>, now: u64) -> Vec<RuleResult> {
    let mut results = gpg_results(find_on_path("gpg").as_deref()).to_vec();
    results.push(if net_admin_present() {
        RuleResult::new("capability_net_admin", Status::Pass, "present")
    } else {
        RuleResult::new("capability_net_admin", Status::NoData, "capability_missing")
    });
    results.push(database_result(trivy_cache_dir(cache_dir).as_deref(), now));
    results
}

/// Supplied `environment` lines replace the local probes.
pub fn check(
    environment: Option<&[String]>,
    cache_dir: Option<&str>,
    now: u64,
) -> Result<ModuleReport, ()> {
    let mut results = vec![
        isolation_check(),
        capabilities_check(),
        report_check(),
        sql_check(),
    ];
    match environment {
        Some(lines) => results.extend(environment_results(lines, now)?),
        None => results.extend(local_results(cache_dir, now)),
    }
    Ok(ModuleReport::from_results("self-test", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_checks_pass() {
        let report = check(Some(&[]), None, 100).expect("valid");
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
        let report = check(Some(&lines), None, now).expect("valid");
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
        assert!(check(Some(&fresh), None, 2000).expect("valid").is_pass());

        let old_tool: Vec<String> = ["tool trivy present 0.71.0"]
            .iter()
            .map(|line| (*line).to_owned())
            .collect();
        assert_eq!(
            check(Some(&old_tool), None, 1000).expect("valid").status,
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
            assert!(
                check(Some(&[line.to_owned()]), None, 100).is_err(),
                "{line}"
            );
        }
    }

    #[test]
    fn a_database_is_fresh_for_exactly_seven_days() {
        let dir = std::env::temp_dir().join(format!("outpost-selftest-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("db")).expect("temp dir");
        std::fs::write(
            dir.join("db").join("metadata.json"),
            r#"{"Version":2,"UpdatedAt":"2026-01-01T00:00:00Z"}"#,
        )
        .expect("metadata");
        let updated = 1_767_225_600;
        let at = |now| database_result(Some(&dir), now).reason;
        assert_eq!(at(updated), "database_fresh");
        assert_eq!(at(updated + 7 * DAY), "database_fresh");
        assert_eq!(at(updated + 7 * DAY + 1), "database_stale");
        assert_eq!(at(updated - 1), "database_unreadable");
        assert_eq!(database_result(None, updated).reason, "database_missing");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
