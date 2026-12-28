//! Offline comparison of a trusted reference with one restore exercise.
//! Input has no free-form labels. Never include a field from it in a diagnostic.
use std::collections::BTreeSet;

use crate::report::{ModuleReport, RuleResult, Status};
use crate::tools::valid_absolute_path;
use crate::util::is_name;

type Result<T> = std::result::Result<T, ()>;

#[derive(PartialEq)]
struct Snapshot<'a> {
    marker: u64,
    rows: u64,
    checksum: &'a str,
}

fn number(value: &str) -> Result<u64> {
    if !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    value.parse().map_err(|_| ())
}

fn snapshot<'a>(fields: &[&'a str]) -> Result<Snapshot<'a>> {
    let [marker, rows, checksum] = fields else {
        return Err(());
    };
    let marker = number(marker)?;
    let rows = number(rows)?;
    if marker == 0
        || rows == 0
        || checksum.len() != 64
        || !checksum
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        || checksum.bytes().all(|c| c == b'0')
    {
        return Err(());
    }
    Ok(Snapshot {
        marker,
        rows,
        checksum,
    })
}

fn restore(fields: &[&str], now: u64) -> Result<(&'static str, &'static str)> {
    let [finished, controls @ ..] = fields else {
        return Err(());
    };
    let finished = number(finished)?;
    if finished == 0 || finished > now {
        return Err(());
    }
    let Some((wipe, controls)) = controls.split_last() else {
        return Ok(("fail", "wipe_missing"));
    };
    if controls != ["protected", "encrypted", "1"] {
        return Ok(("fail", "lab_controls"));
    }
    let Some(wiped) = wipe.strip_prefix("wiped=") else {
        return Ok(("fail", "wipe_missing"));
    };
    if !(finished..=now).contains(&number(wiped)?) {
        return Ok(("fail", "wipe_time"));
    }

    Ok(("pass", "verified"))
}

fn compare(fields: &[&str], now: u64) -> Result<(&'static str, &'static str)> {
    let [expiry, marker, rows, checksum, observed @ ..] = fields else {
        return Err(());
    };
    let expected = snapshot(&[marker, rows, checksum])?;
    let expiry = number(expiry)?;
    if expiry != 0 && expiry <= now {
        return Ok(("fail", "exception_expired"));
    }
    match observed {
        ["no_data"] => Ok(("no_data", "missing_snapshot")),
        ["not_supported"] => Ok(("not_supported", "unsupported_source")),
        [m, r, c, ..] => {
            let controls = restore(&observed[3..], now)?;
            if controls.0 != "pass" {
                return Ok(controls);
            }
            let actual = snapshot(&[m, r, c])?;
            if expected == actual {
                return Ok(controls);
            }
            if expiry != 0 && expected.rows == actual.rows && expected.checksum == actual.checksum {
                return Ok(("pass", "marker_exception"));
            }
            Ok(("fail", "restore_mismatch"))
        }
        _ => Err(()),
    }
}

pub fn check(lines: &[String], now: u64) -> Result<(String, bool)> {
    let mut seen = BTreeSet::new();
    let mut passed = true;
    let mut results = Vec::new();
    for line in lines {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [source, rest @ ..] = fields.as_slice() else {
            return Err(());
        };
        if !matches!(*source, "pgbackrest" | "restic" | "wal-g" | "dbatools")
            || !seen.insert(*source)
        {
            return Err(());
        }
        let (status, reason) = compare(rest, now)?;
        passed &= status == "pass";
        results.push(format!(
            r#"{{"source":"{source}","status":"{status}","reason":"{reason}"}}"#
        ));
    }
    if results.is_empty() {
        return Ok((
            r#"{"module":"backups","status":"no_data","reason":"empty"}"#.into(),
            false,
        ));
    }
    Ok((
        format!(
            r#"{{"module":"backups","at":{now},"results":[{}]}}"#,
            results.join(",")
        ),
        passed,
    ))
}

/// `pgbackrest verify` is read-only: it checks repositories and backups.
/// `--output=text --verbose` makes verify print its per-section status, which
/// is required to tell a verified repository from a silent one.
pub fn pgbackrest_args(stanza: &str) -> Result<Vec<String>> {
    if !is_name(stanza, 64) {
        return Err(());
    }
    Ok(vec![
        "--stanza".to_owned(),
        stanza.to_owned(),
        "verify".to_owned(),
        "--output=text".to_owned(),
        "--verbose".to_owned(),
    ])
}

fn valid_subset(subset: &str) -> bool {
    if let Some((part, whole)) = subset.split_once('/') {
        let (Ok(part), Ok(whole)) = (number(part), number(whole)) else {
            return false;
        };
        return part >= 1 && whole >= part;
    }
    if let Some(percent) = subset.strip_suffix('%') {
        return number(percent).is_ok_and(|value| (1..=100).contains(&value));
    }
    if let Some((size, unit)) = subset.split_at_checked(subset.len().saturating_sub(1)) {
        return number(size).is_ok_and(|value| value >= 1) && matches!(unit, "K" | "M" | "G" | "T");
    }
    false
}

/// `restic check` with `--no-lock` and a bounded `--read-data-subset`.
pub fn restic_args(repo: &str, subset: &str) -> Result<Vec<String>> {
    if !valid_absolute_path(repo) || repo.to_ascii_lowercase().contains("docker.sock") {
        return Err(());
    }
    if !valid_subset(subset) {
        return Err(());
    }
    Ok(vec![
        "--no-lock".to_owned(),
        "-r".to_owned(),
        repo.to_owned(),
        "check".to_owned(),
        "--read-data-subset".to_owned(),
        subset.to_owned(),
    ])
}

/// `wal-g backup-list` only reads the repository listing.
pub fn wal_g_args() -> Vec<String> {
    vec!["backup-list".to_owned()]
}

fn valid_instance(instance: &str) -> bool {
    !instance.is_empty()
        && instance.len() <= 128
        && instance
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'\\'))
}

/// Runs the read-only dbatools backup-history script with a fixed policy.
pub fn dbatools_args(powershell: &str, script: &str, instance: &str) -> Result<Vec<String>> {
    if !valid_absolute_path(powershell) || !valid_absolute_path(script) || !valid_instance(instance)
    {
        return Err(());
    }
    Ok(vec![
        "-NoProfile".to_owned(),
        "-NonInteractive".to_owned(),
        "-ExecutionPolicy".to_owned(),
        "AllSigned".to_owned(),
        "-File".to_owned(),
        script.to_owned(),
        "-SqlInstance".to_owned(),
        instance.to_owned(),
    ])
}

fn text_has_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("error") || lower.contains("failed") || lower.contains("failure")
}

/// A `verify` section whose error counters have not been read yet.
#[derive(Clone, Copy)]
enum Section {
    Archive,
    Backup,
    Unverified,
}

const ERROR_COUNTERS: [&str; 4] = ["missing:", "checksum invalid:", "size invalid:", "other:"];

/// The two numbers of `... checked: <n>, total valid ...: <m>`.
fn checked_and_valid(line: &str, checked: &str, valid: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        line.split(", ")
            .find_map(|part| part.strip_prefix(name))
            .and_then(|count| count.trim().parse::<u64>().ok())
    };
    Some((field(checked)?, field(valid)?))
}

/// Parses `pgbackrest verify --output=text --verbose` output: a top-level
/// `status:` line, then one section per WAL archive and per backup, each
/// followed by its error counters. `status: ok` alone is not enough, because
/// pgBackRest also reports it for an empty repository. A pass needs a verified
/// WAL archive and a `valid` backup, and zero counters for every section that
/// checked files.
fn parse_pgbackrest(stdout: &str, success: bool) -> (Status, &'static str) {
    let lines: Vec<_> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("stanza:"))
        .collect();
    if !success || lines.iter().any(|line| text_has_failure(line)) {
        return (Status::Fail, "verify_failed");
    }
    let mut ok = false;
    let mut adverse = false;
    let mut incomplete = false;
    let mut empty_repository = false;
    let mut archive_verified = false;
    let mut backup_verified = false;
    let mut awaiting: Option<Section> = None;
    for line in lines {
        if line == "status: ok" {
            ok = true;
        } else if line == "no archives or backups exist in the repo" || line == "backup: none found"
        {
            empty_repository = true;
        } else if line.starts_with("archiveId:") {
            incomplete |= awaiting.take().is_some();
            match checked_and_valid(line, "total WAL checked:", "total valid WAL:") {
                Some((checked, valid)) => {
                    adverse |= valid != checked;
                    if checked > 0 {
                        awaiting = Some(Section::Archive);
                    }
                }
                // `archiveId: none found` carries no counts.
                None => incomplete |= line != "archiveId: none found",
            }
        } else if line.starts_with("backup:") {
            incomplete |= awaiting.take().is_some();
            // `valid`, `in-progress`, `invalid` or `manifest missing`.
            let status = line
                .split_once("status:")
                .and_then(|(_, rest)| rest.split(',').next())
                .map(str::trim);
            let counts = checked_and_valid(line, "total files checked:", "total valid files:");
            let valid_backup = status == Some("valid");
            adverse |= !matches!(status, Some("valid" | "in-progress"));
            match counts {
                Some((checked, valid)) => {
                    adverse |= valid_backup && valid != checked;
                    if checked > 0 {
                        awaiting = Some(if valid_backup {
                            Section::Backup
                        } else {
                            Section::Unverified
                        });
                    }
                }
                None => incomplete = true,
            }
        } else {
            // Every counter that is present counts, also on a partial line.
            // Only all four zeros confirm the section.
            let mut zeros = [false; 4];
            for part in line.split(", ") {
                for (zero, name) in zeros.iter_mut().zip(ERROR_COUNTERS) {
                    let Some(count) = part.strip_prefix(name) else {
                        continue;
                    };
                    match count.trim().parse::<u64>() {
                        Ok(0) => *zero = true,
                        _ => adverse = true,
                    }
                }
            }
            if zeros == [true; 4] {
                match awaiting.take() {
                    Some(Section::Archive) => archive_verified = true,
                    Some(Section::Backup) => backup_verified = true,
                    Some(Section::Unverified) | None => {}
                }
            }
        }
    }
    incomplete |= awaiting.is_some();
    if adverse {
        (Status::Fail, "verify_failed")
    } else if !ok {
        (Status::NoData, "unparsed_output")
    } else if empty_repository {
        (Status::Fail, "no_backups")
    } else if incomplete {
        (Status::NoData, "verify_incomplete")
    } else if !backup_verified {
        (Status::NoData, "no_verified_backup")
    } else if !archive_verified {
        (Status::NoData, "no_wal_archive")
    } else {
        (Status::Pass, "verified")
    }
}

fn parse_restic(stdout: &str, success: bool) -> (Status, &'static str) {
    let lower = stdout.to_ascii_lowercase();
    if success && lower.contains("no errors were found") {
        return (Status::Pass, "verified");
    }
    if !success || lower.contains("error") || lower.contains("failed") {
        return (Status::Fail, "check_failed");
    }
    if stdout.trim().is_empty() {
        return (Status::NoData, "empty_output");
    }
    (Status::NoData, "unparsed_output")
}

fn parse_wal_g(stdout: &str, success: bool) -> (Status, &'static str) {
    if !success {
        return (Status::Fail, "list_failed");
    }
    let lines: Vec<_> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    match lines.len() {
        0 => (Status::NoData, "empty_output"),
        1 => (Status::Fail, "no_backups"),
        _ => (Status::Pass, "backups_listed"),
    }
}

fn parse_dbatools(stdout: &str, success: bool) -> (Status, &'static str) {
    if !success {
        return (Status::Fail, "collection_failed");
    }
    let Ok(value) = redline_core::json::parse(stdout) else {
        return (Status::NoData, "unparsed_output");
    };
    let Some(items) = value.as_array() else {
        return (Status::NoData, "unparsed_output");
    };
    if items.is_empty() {
        return (Status::Fail, "no_backups");
    }
    if items.iter().all(|item| {
        item.as_object().is_some_and(|object| {
            object
                .get("Database")
                .and_then(serde_json::Value::as_str)
                .is_some()
                && object
                    .get("BackupFinishDate")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
        })
    }) {
        (Status::Pass, "backups_listed")
    } else {
        (Status::NoData, "unparsed_output")
    }
}

pub fn adapter_report(source: &str, stdout: &str, success: bool, now: u64) -> Result<ModuleReport> {
    let (rule, status, reason) = match source {
        "pgbackrest" => {
            let (status, reason) = parse_pgbackrest(stdout, success);
            ("pgbackrest_verify", status, reason)
        }
        "restic" => {
            let (status, reason) = parse_restic(stdout, success);
            ("restic_check", status, reason)
        }
        "wal-g" => {
            let (status, reason) = parse_wal_g(stdout, success);
            ("wal_g_list", status, reason)
        }
        "dbatools" => {
            let (status, reason) = parse_dbatools(stdout, success);
            ("dbatools_history", status, reason)
        }
        _ => return Err(()),
    };
    Ok(ModuleReport::from_results(
        "backups",
        now,
        vec![RuleResult::new(rule, status, reason)],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> String {
        let hash = "a".repeat(64);
        format!("restic 0 7 12 {hash} 7 12 {hash} 80 protected encrypted 1 wiped=90")
    }
    #[test]
    fn expiry_is_hard_and_exception_only_covers_marker() {
        let line = record().replace("restic 0", "restic 100");
        assert!(
            check(std::slice::from_ref(&line), 100)
                .expect("expired")
                .0
                .contains("exception_expired")
        );
        let changed = line.replacen("7 12", "8 12", 1);
        assert!(check(&[changed], 99).expect("exception").1);
        assert!(
            !check(&[line.replacen("7 12", "7 11", 1)], 99)
                .expect("count")
                .1
        );
    }
    #[test]
    fn require_controls_and_matching_evidence() {
        assert!(check(&[record()], 100).expect("restore").1);
        for (from, to) in [
            (" wiped=90", ""),
            ("90", "79"),
            ("90", "101"),
            ("protected", "weak"),
            ("encrypted", "plain"),
            ("1 wiped", "2 wiped"),
            ("7 12", "6 12"),
            ("aaaa", "bbbb"),
        ] {
            let (json, ok) = check(&[record().replacen(from, to, 1)], 100).expect("bad restore");
            assert!(!ok && json.contains(r#""status":"fail""#), "{json}");
            assert!(!json.contains("aaaa"));
        }
        assert!(check(&[record(), record()], 100).is_err());
        assert!(check(&[record().replace("aaaa", "zzzz")], 100).is_err());
        for status in ["no_data", "not_supported"] {
            let line = format!("wal-g 0 1 1 {} {status}", "a".repeat(64));
            let (json, ok) = check(&[line], 100).expect("missing");
            assert!(!ok && json.contains(status));
        }
    }
    #[test]
    fn lab_restore_without_wipe_attestation_fails() {
        let line = record().replace(" wiped=90", "");
        let (json, ok) = check(&[line], 100).expect("valid restore");
        assert!(!ok);
        assert!(json.contains(r#""status":"fail""#));
        assert!(json.contains("lab_controls"));
        let missing = record().replace(" wiped=90", " protected");
        let (json, ok) = check(&[missing], 100).expect("valid restore");
        assert!(!ok && json.contains("wipe_missing"));
        let zero = record().replace("wiped=90", "wiped=0");
        let (json, ok) = check(&[zero], 100).expect("valid restore");
        assert!(!ok && json.contains("wipe_time"));
    }
    #[test]
    fn adapters_are_strictly_read_only() {
        let restic = restic_args("/var/lib/restic", "1/4").expect("restic");
        assert_eq!(restic[0], "--no-lock");
        assert!(restic.contains(&"--read-data-subset".to_owned()));
        assert!(restic.contains(&"1/4".to_owned()));
        assert!(restic_args("/var/lib/restic", "").is_err());
        assert!(restic_args("/var/lib/restic", "0/4").is_err());
        assert!(restic_args("relative", "1/4").is_err());
        let pgbackrest = pgbackrest_args("synthetic").expect("pgbackrest");
        assert_eq!(
            pgbackrest,
            vec![
                "--stanza",
                "synthetic",
                "verify",
                "--output=text",
                "--verbose"
            ]
        );
        assert!(pgbackrest_args("bad stanza").is_err());
        assert_eq!(wal_g_args(), vec!["backup-list"]);
        let dbatools = dbatools_args(
            "/usr/bin/pwsh",
            "/opt/redline/backup-dbatools.ps1",
            "db.example.invalid",
        )
        .expect("dbatools");
        assert!(dbatools.contains(&"-NoProfile".to_owned()));
        assert!(dbatools.contains(&"AllSigned".to_owned()));
        assert!(!dbatools.iter().any(|arg| arg.contains("Restore")));
    }
    #[test]
    fn adapter_parsers_do_not_echo_tool_output() {
        let verified = "stanza: synthetic\nstatus: ok\n  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\n  backup: 20240101-000001F, status: valid, total files checked: 10, total valid files: 10\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\n";
        let report = adapter_report("pgbackrest", verified, true, 10).expect("report");
        assert!(report.is_pass());
        let report =
            adapter_report("pgbackrest", "ERROR: secret-value\n", false, 10).expect("report");
        assert_eq!(report.status, Status::Fail);
        assert!(!report.to_json().expect("json").contains("secret-value"));
        let report = adapter_report("restic", "no errors were found\n", true, 10).expect("report");
        assert!(report.is_pass());
        let report = adapter_report("wal-g", "name date\nb1 now\n", true, 10).expect("report");
        assert!(report.is_pass());
        let report = adapter_report(
            "dbatools",
            r#"[{"Database":"app","BackupFinishDate":"2026-01-01T00:00:00Z"}]"#,
            true,
            10,
        )
        .expect("report");
        assert!(report.is_pass());
        let report = adapter_report("dbatools", "[]", true, 10).expect("report");
        assert_eq!(report.status, Status::Fail);
    }
    #[test]
    fn pgbackrest_verify_reports_its_status() {
        let args = pgbackrest_args("synthetic").expect("args");
        assert!(args.contains(&"--output=text".to_owned()));
        assert!(args.contains(&"--verbose".to_owned()));
        let healthy = "stanza: synthetic\nstatus: ok\n  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\n  backup: 20240101-000001F, status: valid, total files checked: 10, total valid files: 10\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\n";
        let report = adapter_report("pgbackrest", healthy, true, 10).expect("report");
        assert!(report.is_pass());
        // Output without a verify status is not a clean verdict.
        let warnings = adapter_report(
            "pgbackrest",
            "WARN: missing 'archive/synthetic/000000010000000000000001'\n",
            true,
            10,
        )
        .expect("report");
        assert_eq!(warnings.status, Status::NoData);
        let missing = "stanza: synthetic\nstatus: ok\n  backup: 20240101-000001F, status: valid, total files checked: 10, total valid files: 10\n    missing: 2, checksum invalid: 0, size invalid: 0, other: 0\n";
        let report = adapter_report("pgbackrest", missing, true, 10).expect("report");
        assert_eq!(report.status, Status::Fail);
        let errored = adapter_report("pgbackrest", "stanza: synthetic\nstatus: error\n", true, 10)
            .expect("report");
        assert_eq!(errored.status, Status::Fail);
        let invalid_backup = "stanza: synthetic\nstatus: ok\n  backup: 20240101-000001F, status: invalid, total files checked: 10, total valid files: 8\n    missing: 0, checksum invalid: 2, size invalid: 0, other: 0\n";
        let report = adapter_report("pgbackrest", invalid_backup, true, 10).expect("report");
        assert_eq!(report.status, Status::Fail);
        let silent = adapter_report("pgbackrest", "", true, 10).expect("report");
        assert_eq!(silent.status, Status::NoData);
    }
    #[test]
    fn duplicate_dbatools_keys_are_refused() {
        let duplicated =
            r#"[{"Database":"app","BackupFinishDate":"2026-01-01T00:00:00Z","Database":"old"}]"#;
        let report = adapter_report("dbatools", duplicated, true, 10).expect("report");
        assert_eq!(report.status, Status::NoData);
    }

    #[test]
    fn pgbackrest_needs_a_verified_backup() {
        let verdict = |body: &str| {
            let text = format!("stanza: synthetic\nstatus: ok{body}\n");
            let report = adapter_report("pgbackrest", &text, true, 100).expect("report");
            (report.status, report.reason)
        };
        assert_eq!(
            verdict("\n    no archives or backups exist in the repo"),
            (Status::Fail, "no_backups")
        );
        let archive = "\n  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0";
        assert_eq!(
            verdict(&format!("{archive}\n  backup: none found")),
            (Status::Fail, "no_backups")
        );
        assert_eq!(
            verdict(&format!(
                "{archive}\n  backup: 20240101-000001F, status: in-progress, total files checked: 1, total valid files: 1\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0"
            )),
            (Status::NoData, "no_verified_backup")
        );
        let backup = "\n  backup: 20240101-000001F, status: valid, total files checked: 10, total valid files: 10\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0";
        assert_eq!(
            verdict(&format!("\n  archiveId: none found{backup}")),
            (Status::NoData, "no_wal_archive")
        );
        assert_eq!(verdict(&format!("{archive}{backup}")).0, Status::Pass);
    }

    #[test]
    fn pgbackrest_needs_confirmed_wal_and_zero_counters() {
        let verdict = |sections: &[&str]| {
            let text = format!("stanza: synthetic\nstatus: ok\n{}\n", sections.join("\n"));
            let report = adapter_report("pgbackrest", &text, true, 100).expect("report");
            (report.status, report.reason)
        };
        let wal = "  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3";
        let backup = "  backup: 20240101-000001F, status: valid, total files checked: 1, total valid files: 1";
        let zero = "    missing: 0, checksum invalid: 0, size invalid: 0, other: 0";
        assert_eq!(verdict(&[wal, zero, backup, zero]).0, Status::Pass);
        // No WAL section and no counters at all.
        assert_eq!(verdict(&[backup]), (Status::NoData, "verify_incomplete"));
        assert_eq!(verdict(&[backup, zero]), (Status::NoData, "no_wal_archive"));
        assert_eq!(
            verdict(&[
                "  archiveId: 16-1, total WAL checked: 0, total valid WAL: 0",
                backup,
                zero
            ]),
            (Status::NoData, "no_wal_archive")
        );
        // A section without its counters is not confirmed.
        assert_eq!(
            verdict(&[wal, backup, zero]),
            (Status::NoData, "verify_incomplete")
        );
        assert_eq!(
            verdict(&[wal, zero, backup]),
            (Status::NoData, "verify_incomplete")
        );
        assert_eq!(
            verdict(&[wal, "    missing: 0", backup, zero]),
            (Status::NoData, "verify_incomplete")
        );
        // Fewer valid files than checked is a failure even with zero counters.
        for short in [
            [
                wal.replace("valid WAL: 3", "valid WAL: 2"),
                backup.to_owned(),
            ],
            [
                wal.to_owned(),
                backup.replace("valid files: 1", "valid files: 0"),
            ],
        ] {
            assert_eq!(
                verdict(&[&short[0], zero, &short[1], zero]),
                (Status::Fail, "verify_failed")
            );
        }
    }

    fn pgbackrest_verdict(sections: &[&str]) -> (Status, String) {
        let text = format!("stanza: synthetic\nstatus: ok\n{}\n", sections.join("\n"));
        let report = adapter_report("pgbackrest", &text, true, 100).expect("report");
        (report.status, report.reason.to_string())
    }

    #[test]
    fn pgbackrest_more_valid_than_checked_fails_even_when_nothing_was_checked() {
        let wal = "  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3";
        let backup = "  backup: 20240101-000001F, status: valid, total files checked: 1, total valid files: 1";
        let zero = "    missing: 0, checksum invalid: 0, size invalid: 0, other: 0";
        let empty_wal = wal
            .replace("checked: 3", "checked: 0")
            .replace("WAL: 3", "WAL: 1");
        assert_eq!(
            pgbackrest_verdict(&[wal, zero, &empty_wal, backup, zero]),
            (Status::Fail, "verify_failed".to_owned())
        );
        let empty_backup = backup.replace("checked: 1", "checked: 0");
        assert_eq!(
            pgbackrest_verdict(&[wal, zero, backup, zero, &empty_backup]),
            (Status::Fail, "verify_failed".to_owned())
        );
    }

    #[test]
    fn pgbackrest_reads_every_error_counter_that_is_present() {
        let wal = "  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3";
        let backup = "  backup: 20240101-000001F, status: valid, total files checked: 1, total valid files: 1";
        let zero = "    missing: 0, checksum invalid: 0, size invalid: 0, other: 0";
        for partial in [
            "    size invalid: 1, other: 0",
            "    other: 2",
            "    missing: 0, checksum invalid: 0, size invalid: 0, other: 0, missing: 1",
        ] {
            assert_eq!(
                pgbackrest_verdict(&[wal, zero, backup, partial]),
                (Status::Fail, "verify_failed".to_owned()),
                "{partial}"
            );
        }
        // Zeros without all four counters confirm nothing.
        assert_eq!(
            pgbackrest_verdict(&[wal, zero, backup, "    size invalid: 0, other: 0"]),
            (Status::NoData, "verify_incomplete".to_owned())
        );
    }
}
