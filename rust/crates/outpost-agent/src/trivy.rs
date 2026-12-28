//! Trivy vulnerability evidence with an independent database-age gate.
//!
//! A database older than seven days makes the whole CVE module `no_data`,
//! regardless of findings. Windows, Astra, RED OS and ALT are not supported.
//! The read-only wrapper never uses `docker.sock` or the `trivy plugin` path.

use std::collections::BTreeMap;

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::tools::valid_absolute_path;
use crate::util::{DAY, is_name, is_sha256, is_token, number, semver};

pub const MIN_TRIVY_VERSION: (u64, u64, u64) = (0, 72, 0);
pub const MAX_DATABASE_AGE_DAYS: u64 = 7;
const SEVERITIES: &[&str] = &["critical", "high", "medium", "low", "unknown"];

pub fn version_supported(version: &str) -> Result<bool, ()> {
    Ok(semver(version)? >= MIN_TRIVY_VERSION)
}

/// Argument list of a read-only filesystem scan. Never a shell, never a
/// plugin, never a Docker socket.
pub fn scan_args(target: &str, cache_dir: Option<&str>) -> Result<Vec<String>, ()> {
    if !valid_absolute_path(target)
        || target.starts_with('-')
        || target.to_ascii_lowercase().contains("docker.sock")
    {
        return Err(());
    }
    let mut args = vec![
        "rootfs".to_owned(),
        "--scanners".to_owned(),
        "vuln".to_owned(),
        "--skip-db-update".to_owned(),
        "--offline-scan".to_owned(),
        "--format".to_owned(),
        "json".to_owned(),
        "--no-progress".to_owned(),
        "--quiet".to_owned(),
    ];
    if let Some(cache) = cache_dir {
        if !valid_absolute_path(cache) || cache.starts_with('-') {
            return Err(());
        }
        args.push("--cache-dir".to_owned());
        args.push(cache.to_owned());
    }
    args.push(target.to_owned());
    if args
        .iter()
        .any(|arg| arg == "plugin" || arg.to_ascii_lowercase().contains("docker.sock"))
    {
        return Err(());
    }
    Ok(args)
}

/// Counts vulnerabilities by severity in a Trivy JSON report.
pub fn parse_report(json: &str) -> Result<BTreeMap<&'static str, u64>, ()> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    let results = object
        .get("Results")
        .and_then(serde_json::Value::as_array)
        .ok_or(())?;
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    for result in results {
        let result = result.as_object().ok_or(())?;
        let Some(vulnerabilities) = result.get("Vulnerabilities") else {
            continue;
        };
        if vulnerabilities.is_null() {
            continue;
        }
        let vulnerabilities = vulnerabilities.as_array().ok_or(())?;
        for vulnerability in vulnerabilities {
            let vulnerability = vulnerability.as_object().ok_or(())?;
            let severity = vulnerability
                .get("Severity")
                .and_then(serde_json::Value::as_str)
                .ok_or(())?
                .to_ascii_lowercase();
            let label = SEVERITIES
                .iter()
                .find(|known| **known == severity)
                .copied()
                .unwrap_or("unknown");
            *counts.entry(label).or_insert(0) += 1;
        }
    }
    Ok(counts)
}

pub fn report_evidence(json: &str) -> Result<Vec<String>, ()> {
    let counts = parse_report(json)?;
    let mut lines = Vec::new();
    for severity in SEVERITIES {
        if let Some(count) = counts.get(severity) {
            lines.push(format!("finding {severity} {count}"));
        }
    }
    Ok(lines)
}

pub fn check(lines: &[String], now: u64) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut os: Option<String> = None;
    let mut tool: Option<(String, String)> = None;
    let mut db_updated: Option<u64> = None;
    let mut bundle_signature: Option<String> = None;
    let mut bundle_files: BTreeMap<String, String> = BTreeMap::new();
    let mut findings: BTreeMap<String, u64> = BTreeMap::new();

    for line in lines {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        if snapshot.feed(line)? {
            continue;
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["os", value] => {
                if !is_token(value, 64) || os.is_some() {
                    return Err(());
                }
                os = Some((*value).to_owned());
            }
            ["tool", "trivy", version, digest] => {
                if tool.is_some() || !is_sha256(digest) {
                    return Err(());
                }
                let _ = semver(version)?;
                tool = Some(((*version).to_owned(), (*digest).to_owned()));
            }
            ["db_updated", updated] => {
                let updated = number(updated)?;
                if updated > now || db_updated.is_some() {
                    return Err(());
                }
                db_updated = Some(updated);
            }
            ["bundle_signature", state] if matches!(*state, "valid" | "invalid" | "missing") => {
                if bundle_signature.is_some() {
                    return Err(());
                }
                bundle_signature = Some((*state).to_owned());
            }
            ["bundle_file", name, hash] => {
                if !is_name(name, 64) || !is_sha256(hash) || bundle_files.contains_key(*name) {
                    return Err(());
                }
                bundle_files.insert((*name).to_owned(), (*hash).to_owned());
            }
            ["finding", severity, count] => {
                if !SEVERITIES.contains(severity) || findings.contains_key(*severity) {
                    return Err(());
                }
                findings.insert((*severity).to_owned(), number(count)?);
            }
            _ => return Err(()),
        }
    }

    let Some(os) = os.as_deref() else {
        return Ok(ModuleReport::short(
            "vulnerabilities",
            now,
            Status::NoData,
            "os_missing",
        ));
    };
    if os != "linux" {
        return Ok(ModuleReport::short(
            "vulnerabilities",
            now,
            Status::NotSupported,
            "unsupported_os",
        ));
    }
    let Some((version, _digest)) = tool.as_ref() else {
        return Ok(ModuleReport::short(
            "vulnerabilities",
            now,
            Status::NoData,
            "tool_missing",
        ));
    };
    if !version_supported(version)? {
        return Ok(ModuleReport::short(
            "vulnerabilities",
            now,
            Status::NotSupported,
            "tool_version_unsupported",
        ));
    }

    let mut results = vec![
        RuleResult::new("os_supported", Status::Pass, "linux_supported"),
        RuleResult::new("tool_pinned", Status::Pass, "pinned"),
    ];
    let stale = match db_updated {
        None => {
            results.push(RuleResult::new(
                "database",
                Status::NoData,
                "database_missing",
            ));
            false
        }
        Some(updated) if now.saturating_sub(updated) > MAX_DATABASE_AGE_DAYS * DAY => {
            results.push(RuleResult::new(
                "database",
                Status::NoData,
                "database_stale",
            ));
            true
        }
        Some(_) => {
            results.push(RuleResult::new("database", Status::Pass, "database_fresh"));
            false
        }
    };

    match bundle_signature.as_deref() {
        None => results.push(RuleResult::new(
            "bundle",
            Status::NoData,
            "bundle_unverified",
        )),
        Some("missing") => {
            results.push(RuleResult::new("bundle", Status::NoData, "bundle_unsigned"));
        }
        Some("invalid") => {
            results.push(RuleResult::new(
                "bundle",
                Status::Fail,
                "bundle_signature_invalid",
            ));
        }
        Some("valid") if bundle_files.is_empty() => {
            results.push(RuleResult::new("bundle", Status::NoData, "bundle_empty"));
        }
        Some("valid") => results.push(RuleResult::new("bundle", Status::Pass, "bundle_verified")),
        Some(_) => return Err(()),
    }

    if stale {
        results.push(RuleResult::new(
            "findings",
            Status::NoData,
            "database_stale",
        ));
        return Ok(ModuleReport::forced(
            "vulnerabilities",
            now,
            Status::NoData,
            "database_stale",
            results,
        ));
    }

    if findings.is_empty() {
        results.push(RuleResult::new(
            "findings",
            Status::NoData,
            "findings_missing",
        ));
    } else if findings.get("critical").copied().unwrap_or(0) > 0 {
        results.push(RuleResult::new(
            "findings",
            Status::Fail,
            "critical_findings",
        ));
    } else if findings.get("high").copied().unwrap_or(0) > 0 {
        results.push(RuleResult::new("findings", Status::Fail, "high_findings"));
    } else {
        results.push(RuleResult::new(
            "findings",
            Status::Pass,
            "no_critical_high",
        ));
    }
    results.extend(snapshot.evaluate(now));
    Ok(ModuleReport::from_results("vulnerabilities", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy(now: u64) -> Vec<String> {
        let hash = "a".repeat(64);
        vec![
            "os linux".to_owned(),
            format!("tool trivy 0.72.0 {hash}"),
            format!("db_updated {}", now - DAY),
            "bundle_signature valid".to_owned(),
            format!("bundle_file trivy.db {hash}"),
            "finding critical 0".to_owned(),
            "finding high 0".to_owned(),
            "finding medium 3".to_owned(),
        ]
    }

    #[test]
    fn fresh_database_without_high_findings_passes() {
        let report = check(&healthy(1_000_000), 1_000_000).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
    }

    #[test]
    fn stale_database_is_always_no_data() {
        let now = 1_000_000;
        let mut lines = healthy(now);
        lines[2] = format!("db_updated {}", now - 7 * DAY - 1);
        if let Some(line) = lines
            .iter_mut()
            .find(|line| line.starts_with("finding critical "))
        {
            *line = "finding critical 4".to_owned();
        }
        let report = check(&lines, now).expect("valid");
        assert_eq!(report.status, Status::NoData);
        assert_eq!(report.reason, "database_stale");
        assert!(
            !report
                .results
                .iter()
                .any(|entry| entry.status == Status::Pass && entry.rule == "database")
        );
        let boundary = healthy(now);
        let mut exact = boundary;
        exact[2] = format!("db_updated {}", now - 7 * DAY);
        assert!(check(&exact, now).expect("valid").is_pass());
    }

    #[test]
    fn unsupported_platforms_are_not_supported() {
        for os in ["windows", "astra", "redos", "alt"] {
            let mut lines = healthy(1_000_000);
            lines[0] = format!("os {os}");
            let report = check(&lines, 1_000_000).expect("valid");
            assert_eq!(report.status, Status::NotSupported, "{os}");
            assert_eq!(report.reason, "unsupported_os");
        }
    }

    #[test]
    fn old_tool_and_bad_bundle_are_honest() {
        let now = 1_000_000;
        let mut old = healthy(now);
        old[1] = format!("tool trivy 0.71.9 {}", "a".repeat(64));
        let report = check(&old, now).expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        assert_eq!(report.reason, "tool_version_unsupported");

        let mut unsigned = healthy(now);
        unsigned[3] = "bundle_signature missing".to_owned();
        let report = check(&unsigned, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "bundle" && entry.reason == "bundle_unsigned")
        );

        let mut tampered = healthy(now);
        tampered[3] = "bundle_signature invalid".to_owned();
        let report = check(&tampered, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "bundle" && entry.reason == "bundle_signature_invalid")
        );

        let mut critical = healthy(now);
        if let Some(line) = critical
            .iter_mut()
            .find(|line| line.starts_with("finding critical "))
        {
            *line = "finding critical 1".to_owned();
        }
        let report = check(&critical, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.reason, "critical_findings");
    }

    #[test]
    fn report_parser_counts_severities() {
        let json = r#"{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"},{"Severity":"HIGH"},{"Severity":"HIGH"}]},{"Vulnerabilities":null}]}"#;
        let counts = parse_report(json).expect("report");
        assert_eq!(counts.get("critical"), Some(&1));
        assert_eq!(counts.get("high"), Some(&2));
        assert!(parse_report("{}").is_err());
        assert!(parse_report("not json").is_err());
    }

    #[test]
    fn scan_arguments_are_read_only_and_never_use_docker_sock_or_plugin() {
        let args = scan_args("/var/lib/app", Some("/var/cache/trivy")).expect("args");
        assert_eq!(args[0], "rootfs");
        assert!(args.contains(&"--skip-db-update".to_owned()));
        assert!(args.contains(&"--offline-scan".to_owned()));
        assert!(!args.iter().any(|arg| arg == "plugin"));
        assert!(!args.iter().any(|arg| arg.contains("docker.sock")));
        assert!(scan_args("relative", None).is_err());
        assert!(scan_args("/tmp/docker.sock", None).is_err());
        assert!(scan_args("-o", None).is_err());
    }
}
