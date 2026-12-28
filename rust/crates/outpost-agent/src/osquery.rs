//! Optional osquery source with a fixed, signed SQL allowlist.
//!
//! The wrapper disables the curl tables, extensions and the carver. It only
//! runs SQL from the embedded manifest and never accepts SQL from input.

use std::collections::BTreeMap;

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::util::{is_sha256, is_token, semver};

pub const MIN_OSQUERY_VERSION: (u64, u64, u64) = (5, 23, 1);

/// `(id, SQL, SHA-256 of SQL)`.
pub const SIGNED_QUERIES: &[(&str, &str, &str)] = &[
    (
        "disk_encryption",
        "SELECT name, encrypted, type FROM disk_encryption;",
        "2f2cfd9b65f8c72561a8c6300caf18f4b469cf339c6160e589fa15454eb984c2",
    ),
    (
        "secure_boot",
        "SELECT secure_boot FROM secureboot;",
        "95845abb7e8f36d8abd19152c73ba3cd9b0abd13b9c05cc4a4248bc1acdfcf0f",
    ),
    (
        "os_version",
        "SELECT name, version, major, minor FROM os_version;",
        "8f934c0e7cd2146e76aafb106015b9f42b66742087ca31cb7467caab98d2bf91",
    ),
];

pub fn query(id: &str) -> Option<(&'static str, &'static str)> {
    SIGNED_QUERIES
        .iter()
        .find(|(name, _, _)| *name == id)
        .map(|(_, sql, hash)| (*sql, *hash))
}

pub fn manifest_is_valid() -> bool {
    SIGNED_QUERIES.iter().all(|(_, sql, hash)| {
        let computed = redline_core::sha256_hex(sql.as_bytes());
        computed == *hash
    })
}

pub fn version_supported(version: &str) -> Result<bool, ()> {
    Ok(semver(version)? >= MIN_OSQUERY_VERSION)
}

/// Argument list for one fixed query. No extensions, carver or network tables.
pub fn args(id: &str) -> Result<Vec<String>, ()> {
    let (sql, _) = query(id).ok_or(())?;
    Ok(vec![
        "--disable_tables=curl,curl_certificate".to_owned(),
        "--disable_extensions=true".to_owned(),
        "--disable_carver=true".to_owned(),
        "--json".to_owned(),
        sql.to_owned(),
    ])
}

fn truthy(value: &serde_json::Value) -> Option<bool> {
    match value {
        serde_json::Value::Bool(value) => Some(*value),
        serde_json::Value::Number(number) => number.as_u64().map(|number| number != 0),
        serde_json::Value::String(text) => match text.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub fn rows_evidence(id: &str, json: &str) -> Result<Vec<String>, ()> {
    let value = redline_core::json::parse(json).map_err(|_| ())?;
    let rows = value.as_array().ok_or(())?;
    match id {
        "disk_encryption" => {
            let total = u64::try_from(rows.len()).map_err(|_| ())?;
            let mut encrypted = 0u64;
            for row in rows {
                let row = row.as_object().ok_or(())?;
                let flag = row.get("encrypted").and_then(truthy).ok_or(())?;
                if flag {
                    encrypted += 1;
                }
            }
            Ok(vec![format!("disk_encryption {encrypted} {total}")])
        }
        "secure_boot" => {
            let row = rows
                .first()
                .and_then(serde_json::Value::as_object)
                .ok_or(())?;
            let flag = row.get("secure_boot").and_then(truthy).ok_or(())?;
            Ok(vec![format!(
                "secure_boot {}",
                if flag { "enabled" } else { "disabled" }
            )])
        }
        "os_version" => {
            let row = rows
                .first()
                .and_then(serde_json::Value::as_object)
                .ok_or(())?;
            if row
                .get("name")
                .and_then(serde_json::Value::as_str)
                .is_none()
                || row
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .is_none()
            {
                return Err(());
            }
            Ok(Vec::new())
        }
        _ => Err(()),
    }
}

pub fn check(lines: &[String], now: u64) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut version: Option<String> = None;
    let mut sql_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut curl_disabled: Option<bool> = None;
    let mut extensions: Option<String> = None;
    let mut carver: Option<String> = None;
    let mut disk_encryption: Option<(u64, u64)> = None;
    let mut secure_boot: Option<bool> = None;

    for line in lines {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        if snapshot.feed(line)? {
            continue;
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["tool", "osquery", value] => {
                if !is_token(value, 64) || version.is_some() {
                    return Err(());
                }
                let _ = semver(value)?;
                version = Some((*value).to_owned());
            }
            ["sql", id, hash] => {
                if query(id).is_none() || !is_sha256(hash) || sql_hashes.contains_key(*id) {
                    return Err(());
                }
                sql_hashes.insert((*id).to_owned(), (*hash).to_owned());
            }
            ["curl_tables_disabled", value] => match *value {
                "yes" => {
                    if curl_disabled.is_some() {
                        return Err(());
                    }
                    curl_disabled = Some(true);
                }
                "no" => {
                    if curl_disabled.is_some() {
                        return Err(());
                    }
                    curl_disabled = Some(false);
                }
                _ => return Err(()),
            },
            ["extensions", value] if matches!(*value, "none" | "present") => {
                if extensions.is_some() {
                    return Err(());
                }
                extensions = Some((*value).to_owned());
            }
            ["carver", value] if matches!(*value, "disabled" | "enabled") => {
                if carver.is_some() {
                    return Err(());
                }
                carver = Some((*value).to_owned());
            }
            ["disk_encryption", encrypted, total] => {
                let encrypted = crate::util::number(encrypted)?;
                let total = crate::util::number(total)?;
                if encrypted > total || disk_encryption.is_some() {
                    return Err(());
                }
                disk_encryption = Some((encrypted, total));
            }
            ["secure_boot", value] => match *value {
                "enabled" => secure_boot = Some(true),
                "disabled" => secure_boot = Some(false),
                _ => return Err(()),
            },
            _ => return Err(()),
        }
    }

    let snapshot_results = snapshot.evaluate(now);
    let mut results = Vec::new();
    let Some(version) = version.as_deref() else {
        results.push(RuleResult::new("tool", Status::NoData, "tool_missing"));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("osquery", now, results));
    };
    if !version_supported(version)? {
        results.push(RuleResult::new(
            "tool",
            Status::NotSupported,
            "tool_version_unsupported",
        ));
        results.extend(snapshot_results);
        return Ok(ModuleReport::from_results("osquery", now, results));
    }

    results.push(RuleResult::new("tool", Status::Pass, "supported"));
    if sql_hashes.is_empty() {
        results.push(RuleResult::new("sql", Status::NoData, "sql_unverified"));
    } else {
        let mismatch = sql_hashes
            .iter()
            .any(|(id, hash)| query(id).is_none_or(|(_, expected)| expected != hash));
        if mismatch {
            results.push(RuleResult::new("sql", Status::Fail, "sql_mismatch"));
        } else {
            results.push(RuleResult::new("sql", Status::Pass, "sql_verified"));
        }
    }
    match (curl_disabled, extensions.as_deref(), carver.as_deref()) {
        (Some(true), Some("none"), Some("disabled")) => {
            results.push(RuleResult::new("flags", Status::Pass, "flags_safe"));
        }
        (Some(false), _, _) | (_, Some("present"), _) | (_, _, Some("enabled")) => {
            results.push(RuleResult::new("flags", Status::Fail, "insecure_flags"));
        }
        _ => results.push(RuleResult::new("flags", Status::NoData, "flags_missing")),
    }
    match disk_encryption {
        None => results.push(RuleResult::new(
            "disk_encryption",
            Status::NoData,
            "disk_encryption_missing",
        )),
        Some((_, 0)) => results.push(RuleResult::new(
            "disk_encryption",
            Status::NoData,
            "disk_encryption_missing",
        )),
        Some((encrypted, total)) if encrypted < total => results.push(RuleResult::new(
            "disk_encryption",
            Status::Fail,
            "unencrypted_volume",
        )),
        Some(_) => results.push(RuleResult::new(
            "disk_encryption",
            Status::Pass,
            "all_encrypted",
        )),
    }
    match secure_boot {
        None => results.push(RuleResult::new(
            "secure_boot",
            Status::NoData,
            "secure_boot_missing",
        )),
        Some(false) => results.push(RuleResult::new(
            "secure_boot",
            Status::Fail,
            "secure_boot_disabled",
        )),
        Some(true) => results.push(RuleResult::new(
            "secure_boot",
            Status::Pass,
            "secure_boot_enabled",
        )),
    }
    results.extend(snapshot_results);
    Ok(ModuleReport::from_results("osquery", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy() -> Vec<String> {
        let hash = SIGNED_QUERIES[0].2.to_owned();
        vec![
            "tool osquery 5.23.1".to_owned(),
            format!("sql disk_encryption {hash}"),
            "curl_tables_disabled yes".to_owned(),
            "extensions none".to_owned(),
            "carver disabled".to_owned(),
            "disk_encryption 2 2".to_owned(),
            "secure_boot enabled".to_owned(),
        ]
    }

    #[test]
    fn fixed_sql_manifest_and_flags_are_enforced() {
        assert!(manifest_is_valid());
        for (id, _, _) in SIGNED_QUERIES {
            let args = args(id).expect("args");
            assert!(args.contains(&"--disable_tables=curl,curl_certificate".to_owned()));
            assert!(args.contains(&"--disable_extensions=true".to_owned()));
            assert!(args.contains(&"--disable_carver=true".to_owned()));
        }
        assert!(args("custom").is_err());
        let report = check(&healthy(), 100).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);

        let mut bad_sql = healthy();
        bad_sql[1] = format!("sql disk_encryption {}", "b".repeat(64));
        let report = check(&bad_sql, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "sql" && entry.reason == "sql_mismatch")
        );
        let mut insecure = healthy();
        insecure[2] = "curl_tables_disabled no".to_owned();
        let report = check(&insecure, 100).expect("valid");
        assert!(
            report
                .results
                .iter()
                .any(|entry| entry.rule == "flags" && entry.reason == "insecure_flags")
        );
    }

    #[test]
    fn old_tool_is_not_supported_and_plain_disk_fails() {
        let mut old = healthy();
        old[0] = "tool osquery 5.22.9".to_owned();
        let report = check(&old, 100).expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        let mut plain = healthy();
        plain[5] = "disk_encryption 1 2".to_owned();
        let report = check(&plain, 100).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.reason, "unencrypted_volume");
    }

    #[test]
    fn json_rows_are_parsed_without_echoing_names() {
        let rows = r#"[{"name":"synthetic-root","encrypted":1,"type":"ext4"},{"name":"synthetic-data","encrypted":0,"type":"ext4"}]"#;
        let evidence = rows_evidence("disk_encryption", rows).expect("rows");
        assert_eq!(evidence, vec!["disk_encryption 1 2".to_owned()]);
        let secure = rows_evidence("secure_boot", r#"[{"secure_boot":1}]"#).expect("rows");
        assert_eq!(secure, vec!["secure_boot enabled".to_owned()]);
        assert!(rows_evidence("secure_boot", "[]").is_err());
        assert!(rows_evidence("unknown", "[]").is_err());
    }

    #[test]
    fn duplicate_flag_lines_are_rejected() {
        for extra in [
            "curl_tables_disabled no",
            "extensions present",
            "carver enabled",
        ] {
            let mut lines = healthy();
            lines.push((*extra).to_owned());
            assert!(check(&lines, 100).is_err(), "{extra}");
        }
    }

    #[test]
    fn duplicate_row_keys_are_refused() {
        let rows = r#"[{"name":"a","encrypted":1,"encrypted":0}]"#;
        assert!(rows_evidence("disk_encryption", rows).is_err());
    }
}
