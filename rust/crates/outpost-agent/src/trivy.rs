//! Trivy vulnerability evidence with an independent database-age gate.
//!
//! A database older than seven days makes the whole CVE module `no_data`,
//! regardless of findings. Windows, Astra, RED OS and ALT are not supported.
//! The read-only wrapper never uses `docker.sock` or the `trivy plugin` path.
//! A `fail` result is never hidden behind a `no_data` or `not_supported` exit.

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
/// plugin, never a Docker socket, never a telemetry or update attempt.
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
        // Package lists prove that the scan was not empty.
        "--list-all-pkgs".to_owned(),
        "--disable-telemetry".to_owned(),
        "--skip-version-check".to_owned(),
        "--skip-java-db-update".to_owned(),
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

/// Counts vulnerabilities by severity in a Trivy JSON report and records
/// whether the report proves that OS packages were scanned.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScanCounts {
    pub counts: BTreeMap<&'static str, u64>,
    pub os_packages_scanned: bool,
}

pub fn parse_report(json: &str) -> Result<ScanCounts, ()> {
    let value = redline_core::json::parse(json).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    // Without results the document must still look like a Trivy report.
    if !object.contains_key("Results") && !object.contains_key("SchemaVersion") {
        return Err(());
    }
    let mut report = ScanCounts::default();
    // `Metadata.OS` alone proves nothing: Trivy sets it for a distribution it
    // cannot scan and then omits the OS package result.
    let end_of_life = value
        .pointer("/Metadata/OS/EOSL")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if let Some(results) = object.get("Results") {
        let results = results.as_array().ok_or(())?;
        for result in results {
            let result = result.as_object().ok_or(())?;
            report.os_packages_scanned |= !end_of_life
                && result.get("Class").and_then(serde_json::Value::as_str) == Some("os-pkgs")
                && result
                    .get("Packages")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|packages| !packages.is_empty());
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
                *report.counts.entry(label).or_insert(0) += 1;
            }
        }
    }
    Ok(report)
}

pub fn report_evidence(json: &str) -> Result<Vec<String>, ()> {
    let report = parse_report(json)?;
    let mut lines = Vec::new();
    if report.os_packages_scanned {
        // A proven scan turns zero findings into a clean result.
        for severity in SEVERITIES {
            lines.push(format!(
                "finding {severity} {}",
                report.counts.get(severity).copied().unwrap_or(0)
            ));
        }
    } else {
        // Without that proof only findings that fail the module are reported.
        // Lower severities alone must not look like a clean OS scan, so the
        // module stays `no_data`.
        for severity in ["critical", "high"] {
            if report.counts.get(severity).is_some_and(|count| *count > 0) {
                lines.push(format!("finding {severity} {}", report.counts[severity]));
            }
        }
    }
    Ok(lines)
}

/// Extracts the Trivy version from `trivy --version` output.
pub fn parse_version_output(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((major, minor, patch)) = line
            .trim()
            .strip_prefix("Version:")
            .and_then(|rest| semver(rest.trim()).ok())
        {
            return Some(format!("{major}.{minor}.{patch}"));
        }
    }
    for token in text.split_ascii_whitespace() {
        if let Ok((major, minor, patch)) = semver(token) {
            return Some(format!("{major}.{minor}.{patch}"));
        }
    }
    None
}

pub fn check(lines: &[String], now: u64) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut os: Option<String> = None;
    let mut tool: Option<(String, String)> = None;
    let mut tool_observed: Option<(String, String)> = None;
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
                let (major, minor, patch) = semver(version)?;
                tool = Some((format!("{major}.{minor}.{patch}"), (*digest).to_owned()));
            }
            ["tool_observed", version, digest] => {
                if tool_observed.is_some() || !is_sha256(digest) {
                    return Err(());
                }
                let (major, minor, patch) = semver(version)?;
                tool_observed = Some((format!("{major}.{minor}.{patch}"), (*digest).to_owned()));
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

    let snapshot_results = snapshot.evaluate(now);
    let bundle = match bundle_signature.as_deref() {
        None => RuleResult::new("bundle", Status::NoData, "bundle_unverified"),
        Some("missing") => RuleResult::new("bundle", Status::NoData, "bundle_unsigned"),
        Some("invalid") => RuleResult::new("bundle", Status::Fail, "bundle_signature_invalid"),
        Some("valid") if bundle_files.is_empty() => {
            RuleResult::new("bundle", Status::NoData, "bundle_empty")
        }
        Some("valid") => RuleResult::new("bundle", Status::Pass, "bundle_verified"),
        Some(_) => return Err(()),
    };
    // A rejected signature is a `fail` on every path, including early exits.
    let bundle_failure = || (bundle.status == Status::Fail).then(|| bundle.clone());
    let mut results = Vec::new();
    let Some(os) = os.as_deref() else {
        results.push(RuleResult::new("os", Status::NoData, "os_missing"));
        results.extend(bundle_failure());
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("vulnerabilities", now, results));
    };
    if os != "linux" {
        results.push(RuleResult::new(
            "os",
            Status::NotSupported,
            "unsupported_os",
        ));
        results.extend(bundle_failure());
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("vulnerabilities", now, results));
    }
    results.push(RuleResult::new(
        "os_supported",
        Status::Pass,
        "linux_supported",
    ));
    let Some((declared_version, declared_digest)) = tool.as_ref() else {
        results.push(RuleResult::new("tool", Status::NoData, "tool_missing"));
        results.extend(bundle_failure());
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("vulnerabilities", now, results));
    };
    match tool_observed.as_ref() {
        Some((version, digest)) if version == declared_version && digest == declared_digest => {
            results.push(RuleResult::new("tool_pinned", Status::Pass, "pinned"));
        }
        Some((version, _)) if version != declared_version => {
            results.push(RuleResult::new(
                "tool_pinned",
                Status::Fail,
                "tool_version_mismatch",
            ));
        }
        Some(_) => results.push(RuleResult::new(
            "tool_pinned",
            Status::Fail,
            "tool_mismatch",
        )),
        None => results.push(RuleResult::new(
            "tool_pinned",
            Status::NoData,
            "tool_unverified",
        )),
    }
    // The version of the binary that really ran, when it was observed.
    let effective_version = tool_observed
        .as_ref()
        .map(|(version, _)| version.as_str())
        .unwrap_or(declared_version);
    if !version_supported(effective_version)? {
        results.push(RuleResult::new(
            "tool",
            Status::NotSupported,
            "tool_version_unsupported",
        ));
        results.extend(bundle_failure());
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("vulnerabilities", now, results));
    }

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

    results.push(bundle);

    if stale {
        // Findings from a stale database are no data, but a `fail` in the
        // results above still decides the module verdict.
        results.push(RuleResult::new(
            "findings",
            Status::NoData,
            "database_stale",
        ));
    } else if findings.is_empty() {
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
    results.extend(snapshot_results);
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
            format!("tool_observed 0.72.0 {hash}"),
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
        lines[3] = format!("db_updated {}", now - 7 * DAY - 1);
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
        exact[3] = format!("db_updated {}", now - 7 * DAY);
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
        old[2] = format!("tool_observed 0.71.9 {}", "a".repeat(64));
        let report = check(&old, now).expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        assert_eq!(report.reason, "tool_version_unsupported");

        let mut unsigned = healthy(now);
        unsigned[4] = "bundle_signature missing".to_owned();
        let report = check(&unsigned, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "bundle" && entry.reason == "bundle_unsigned")
        );

        let mut tampered = healthy(now);
        tampered[4] = "bundle_signature invalid".to_owned();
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
        let report = parse_report(json).expect("report");
        assert_eq!(report.counts.get("critical"), Some(&1));
        assert_eq!(report.counts.get("high"), Some(&2));
        assert!(!report.os_packages_scanned);
        assert!(parse_report("{}").is_err());
        assert!(parse_report("not json").is_err());
    }

    #[test]
    fn duplicate_report_keys_are_refused() {
        let duplicated = r#"{"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}],"Results":[{"Vulnerabilities":[{"Severity":"LOW"}]}]}"#;
        assert!(parse_report(duplicated).is_err());
    }

    #[test]
    fn clean_reports_and_scan_proof() {
        let proven = r#"{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.10.0"}},"Results":[{"Class":"os-pkgs","Packages":[{"Name":"a"}],"Vulnerabilities":[]}]}"#;
        let lines = report_evidence(proven).expect("report");
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines.iter().any(|line| line == "finding critical 0"));
        // Without proof that OS packages were scanned a clean report is no data.
        let unproven = r#"{"Results":[{"Vulnerabilities":[]}]}"#;
        assert!(report_evidence(unproven).expect("report").is_empty());
        let omitted = r#"{"SchemaVersion":2}"#;
        assert!(report_evidence(omitted).expect("report").is_empty());
    }

    #[test]
    fn tool_pin_is_verified_not_declared() {
        let now = 1_000_000;
        let hash = "a".repeat(64);
        let verified = healthy(now);
        let report = check(&verified, now).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        let mut unverified = healthy(now);
        unverified.remove(2);
        let report = check(&unverified, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "tool_pinned"
                    && entry.status == Status::NoData
                    && entry.reason == "tool_unverified"),
            "{:?}",
            report.results
        );
        let mut wrong_digest = healthy(now);
        wrong_digest[2] = format!("tool_observed 0.72.0 {}", "b".repeat(64));
        let report = check(&wrong_digest, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "tool_pinned" && entry.reason == "tool_mismatch"),
            "{:?}",
            report.results
        );
        let mut wrong_version = healthy(now);
        wrong_version[2] = format!("tool_observed 0.70.0 {hash}");
        let report = check(&wrong_version, now).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "tool_pinned" && entry.reason == "tool_version_mismatch"),
            "{:?}",
            report.results
        );
    }

    #[test]
    fn failures_are_never_hidden_by_no_data_exits() {
        let now = 1_000_000;
        // A stale database never hides an expired exception.
        let mut stale = healthy(now);
        stale[3] = format!("db_updated {}", now - 8 * DAY);
        stale.push("ref rule_a value 100".to_owned());
        stale.push("obs rule_a value".to_owned());
        let report = check(&stale, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.reason == "exception_expired"),
            "{:?}",
            report.results
        );
        // A stale database never hides an invalid bundle signature.
        let mut tampered = healthy(now);
        tampered[3] = format!("db_updated {}", now - 8 * DAY);
        tampered[4] = "bundle_signature invalid".to_owned();
        let report = check(&tampered, now).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.reason, "bundle_signature_invalid");
    }

    #[test]
    fn tool_versions_are_extracted_from_version_output() {
        assert_eq!(
            parse_version_output("Version: 0.72.0\nVulnerability DB:\n  Version: 2\n"),
            Some("0.72.0".to_owned())
        );
        assert_eq!(parse_version_output("0.58.1\n"), Some("0.58.1".to_owned()));
        assert_eq!(parse_version_output("no version here\n"), None);
    }

    #[test]
    fn scan_arguments_are_read_only_and_never_use_docker_sock_or_plugin() {
        let args = scan_args("/var/lib/app", Some("/var/cache/trivy")).expect("args");
        assert_eq!(args[0], "rootfs");
        assert!(args.contains(&"--skip-db-update".to_owned()));
        assert!(args.contains(&"--offline-scan".to_owned()));
        assert!(args.contains(&"--disable-telemetry".to_owned()));
        assert!(args.contains(&"--skip-version-check".to_owned()));
        assert!(args.contains(&"--skip-java-db-update".to_owned()));
        assert!(!args.iter().any(|arg| arg == "plugin"));
        assert!(!args.iter().any(|arg| arg.contains("docker.sock")));
        assert!(scan_args("relative", None).is_err());
        assert!(scan_args("/tmp/docker.sock", None).is_err());
        assert!(scan_args("-o", None).is_err());
    }

    #[test]
    fn os_metadata_alone_does_not_prove_a_scan() {
        for unproven in [
            // Unsupported distribution: detected, but no OS package result.
            r#"{"SchemaVersion":2,"Metadata":{"OS":{"Family":"exampleos","Name":"1"}}}"#,
            // Detected OS with an empty package list.
            r#"{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Type":"debian"}]}"#,
            // End of life: there are no advisories left to match.
            r#"{"SchemaVersion":2,"Metadata":{"OS":{"Family":"debian","Name":"8","EOSL":true}},"Results":[{"Class":"os-pkgs","Packages":[{"Name":"a"}]}]}"#,
        ] {
            assert_eq!(report_evidence(unproven), Ok(Vec::new()), "{unproven}");
        }
        let proven =
            r#"{"SchemaVersion":2,"Results":[{"Class":"os-pkgs","Packages":[{"Name":"a"}]}]}"#;
        assert_eq!(report_evidence(proven).expect("report").len(), 5);
    }

    #[test]
    fn the_scan_lists_packages() {
        let args = scan_args("/var/lib/example-root", None).expect("args");
        assert!(args.iter().any(|arg| arg == "--list-all-pkgs"));
    }

    #[test]
    fn an_invalid_bundle_fails_on_every_early_path() {
        for head in [
            vec![],
            vec!["os windows".to_owned()],
            vec!["os linux".to_owned()],
            vec![
                "os linux".to_owned(),
                format!("tool trivy 0.71.0 {}", "a".repeat(64)),
            ],
        ] {
            let mut lines = head.clone();
            lines.push("bundle_signature invalid".to_owned());
            let report = check(&lines, 100).expect("valid");
            assert_eq!(report.status, Status::Fail, "{head:?}");
        }
    }

    #[test]
    fn an_unproven_scan_keeps_findings_that_fail_and_never_passes() {
        let now = 1_000_000;
        let evaluate = |report: &str| {
            let mut lines = healthy(now);
            lines.retain(|line| !line.starts_with("finding "));
            lines.extend(report_evidence(report).expect("report"));
            check(&lines, now).expect("valid").status
        };
        let language_only = |severity: &str| {
            format!(
                r#"{{"SchemaVersion":2,"Results":[{{"Class":"lang-pkgs","Packages":[{{"Name":"a"}}],"Vulnerabilities":[{{"Severity":"{severity}"}}]}}]}}"#
            )
        };
        let end_of_life = |severity: &str| {
            format!(
                r#"{{"SchemaVersion":2,"Metadata":{{"OS":{{"Family":"debian","Name":"8","EOSL":true}}}},"Results":[{{"Class":"os-pkgs","Packages":[{{"Name":"a"}}],"Vulnerabilities":[{{"Severity":"{severity}"}}]}}]}}"#
            )
        };
        for report in [&language_only as &dyn Fn(&str) -> String, &end_of_life] {
            for severity in ["LOW", "MEDIUM", "UNKNOWN"] {
                assert_eq!(evaluate(&report(severity)), Status::NoData, "{severity}");
            }
            for severity in ["HIGH", "CRITICAL"] {
                assert_eq!(evaluate(&report(severity)), Status::Fail, "{severity}");
            }
        }
    }
}
