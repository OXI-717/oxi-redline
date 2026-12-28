//! Read-only adapters and parsers for external hardening sources.
//!
//! HardeningKitty runs in `Audit` only, OpenSCAP runs without remediation,
//! Lynis is only used when installed by the client, and Wazuh/Fleet responses
//! are parsed without any HTTP code in this binary.

use crate::baseline::Snapshot;
use crate::report::{ModuleReport, RuleResult, Status};
use crate::tools::valid_absolute_path;
use crate::util::{is_name, is_token, number, semver};

const AGENT_STALE_SECONDS: i64 = 900;

pub fn hardeningkitty_args(
    powershell: &str,
    script: &str,
    output: &str,
) -> Result<Vec<String>, ()> {
    if !valid_absolute_path(powershell)
        || !valid_absolute_path(script)
        || !valid_absolute_path(output)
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
        "-Mode".to_owned(),
        "Audit".to_owned(),
        "-OutputFile".to_owned(),
        output.to_owned(),
    ])
}

pub fn openscap_args(profile: &str, datastream: &str) -> Result<Vec<String>, ()> {
    if !is_name(profile, 128)
        || !valid_absolute_path(datastream)
        || profile.to_ascii_lowercase().contains("remediate")
        || datastream.to_ascii_lowercase().contains("remediate")
    {
        return Err(());
    }
    Ok(vec![
        "xccdf".to_owned(),
        "eval".to_owned(),
        "--profile".to_owned(),
        profile.to_owned(),
        "--results".to_owned(),
        "-".to_owned(),
        datastream.to_owned(),
    ])
}

pub fn lynis_args() -> Vec<String> {
    vec![
        "audit".to_owned(),
        "system".to_owned(),
        "--quick".to_owned(),
        "--no-colors".to_owned(),
    ]
}

fn tag_name(tag: &str) -> &str {
    let name = tag
        .trim_start_matches('/')
        .split([' ', '\t', '\n', '\r', '/', '>'])
        .next()
        .unwrap_or("");
    name.rsplit(':').next().unwrap_or(name)
}

/// Returns the inner text of every opening/closing pair of `name` elements.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut blocks = Vec::new();
    let mut position = 0;
    while let Some(offset) = xml[position..].find('<') {
        let start = position + offset;
        let Some(end_offset) = xml[start..].find('>') else {
            break;
        };
        let tag_end = start + end_offset;
        let tag = &xml[start + 1..tag_end];
        if tag.starts_with('/') || tag.ends_with('/') {
            position = tag_end + 1;
            continue;
        }
        if tag_name(tag) == name {
            let content_start = tag_end + 1;
            let mut cursor = content_start;
            let mut found_end = None;
            while let Some(close_offset) = xml[cursor..].find("</") {
                let close_start = cursor + close_offset;
                let Some(close_end_offset) = xml[close_start..].find('>') else {
                    break;
                };
                let close_end = close_start + close_end_offset;
                let close_tag = &xml[close_start + 2..close_end];
                if tag_name(close_tag) == name {
                    found_end = Some((close_start, close_end + 1));
                    break;
                }
                cursor = close_end + 1;
            }
            if let Some((content_end, after)) = found_end {
                blocks.push(&xml[content_start..content_end]);
                position = after;
                continue;
            }
        }
        position = tag_end + 1;
    }
    blocks
}

/// Counts OpenSCAP rule results: `(checked, failed, not_checked)`.
pub fn parse_openscap_xml(xml: &str) -> Result<(u64, u64, u64), ()> {
    if !xml.contains('<') || (!xml.contains("rule-result") && !xml.contains("Benchmark")) {
        return Err(());
    }
    let mut checked = 0u64;
    let mut failed = 0u64;
    let mut not_checked = 0u64;
    for block in elements(xml, "rule-result") {
        let result_values = elements(block, "result");
        let Some(result) = result_values.first() else {
            return Err(());
        };
        match result.trim().to_ascii_lowercase().as_str() {
            "pass" => checked += 1,
            "fail" => {
                checked += 1;
                failed += 1;
            }
            "notchecked" | "unknown" | "error" => not_checked += 1,
            // `notselected` rules are outside the chosen profile; OpenSCAP
            // lists every one of them in a normal result.
            "notapplicable" | "notselected" | "informational" | "fixed" => {}
            _ => return Err(()),
        }
    }
    Ok((checked, failed, not_checked))
}

/// Splits CSV as written by `Export-Csv`: quoted fields may hold the
/// delimiter, doubled quotes and line breaks. Blank records are skipped.
fn csv_records(text: &str, delimiter: char) -> Result<Vec<Vec<String>>, ()> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if quoted {
            if character != '"' {
                field.push(character);
            } else if characters.next_if_eq(&'"').is_some() {
                field.push('"');
            } else {
                quoted = false;
            }
        } else if character == '"' && field.is_empty() {
            quoted = true;
        } else if character == delimiter {
            record.push(std::mem::take(&mut field));
        } else if character == '\n' {
            record.push(std::mem::take(&mut field));
            records.push(std::mem::take(&mut record));
        } else if character != '\r' {
            field.push(character);
        }
    }
    if quoted {
        return Err(());
    }
    record.push(field);
    records.push(record);
    records.retain(|record| record.iter().any(|field| !field.trim().is_empty()));
    Ok(records)
}

/// Counts HardeningKitty rows: `(checked, failed)`. The verdict is the
/// `TestResult` column, compared exactly; the `Result` column only holds the
/// current value of the setting.
pub fn parse_hardeningkitty_csv(csv: &str) -> Result<(u64, u64), ()> {
    let csv = csv.trim_start_matches('\u{feff}').trim_start();
    let header = csv.lines().next().ok_or(())?;
    let delimiter = if header.contains(';') { ';' } else { ',' };
    let mut records = csv_records(csv, delimiter)?.into_iter();
    let result_index = records
        .next()
        .ok_or(())?
        .iter()
        .position(|column| column.trim().eq_ignore_ascii_case("testresult"))
        .ok_or(())?;
    let mut checked = 0u64;
    let mut failed = 0u64;
    for fields in records {
        let Some(value) = fields.get(result_index) else {
            return Err(());
        };
        let value = value.trim().to_ascii_lowercase();
        if value.is_empty()
            || matches!(
                value.as_str(),
                "notapplicable" | "not applicable" | "n/a" | "skipped"
            )
        {
            continue;
        }
        if value == "passed" {
            checked += 1;
        } else if value == "failed" {
            checked += 1;
            failed += 1;
        } else {
            return Err(());
        }
    }
    Ok((checked, failed))
}

/// Parses the Lynis summary into `(warnings, hardening_index)`, for example
/// `Hardening index : 65 [#### ]` with `Warnings (2):` or `Great, no warnings`.
pub fn parse_lynis_output(text: &str) -> Result<(u64, u64), ()> {
    fn first_number(line: &str) -> Option<u64> {
        let mut digits = String::new();
        let mut started = false;
        for character in line.chars() {
            if character.is_ascii_digit() {
                started = true;
                digits.push(character);
            } else if started {
                break;
            }
        }
        digits.parse().ok()
    }
    let mut warnings = None;
    let mut index = None;
    for line in text.lines() {
        let line = line.trim().to_ascii_lowercase();
        if line.starts_with("hardening index") {
            index = first_number(&line).or(index);
        } else if line.starts_with("warnings") {
            warnings = first_number(&line).or(warnings);
        } else if line == "great, no warnings" {
            // Lynis prints no count at all for a clean run.
            warnings = Some(0);
        }
    }
    match (warnings, index) {
        (Some(warnings), Some(index)) => Ok((warnings, index)),
        _ => Err(()),
    }
}

fn parse_time(text: &str) -> Result<i64, ()> {
    redline_core::time::parse_utc(text)
        .map(|instant| instant.seconds)
        .ok_or(())
}

fn parse_wazuh_api(text: &str, now: u64) -> Result<Vec<RuleResult>, ()> {
    let value = redline_core::json::parse(text).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    if let Some(error) = object.get("error").and_then(serde_json::Value::as_i64)
        && error != 0
    {
        return Ok(vec![RuleResult::new(
            "wazuh_api",
            Status::Fail,
            "wazuh_api_error",
        )]);
    }
    let data = object
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or(())?;
    let items = data
        .get("affected_items")
        .and_then(serde_json::Value::as_array)
        .ok_or(())?;
    // A page is only the whole answer when the server says so.
    let total = data
        .get("total_affected_items")
        .and_then(serde_json::Value::as_u64)
        .ok_or(())?;
    let failed_items = data
        .get("total_failed_items")
        .and_then(serde_json::Value::as_u64)
        .ok_or(())?;
    if total != items.len() as u64 || failed_items != 0 {
        return Ok(vec![RuleResult::new(
            "wazuh_agents",
            Status::NoData,
            "wazuh_incomplete",
        )]);
    }
    if items.is_empty() {
        return Ok(vec![RuleResult::new(
            "wazuh_agents",
            Status::NoData,
            "wazuh_no_agents",
        )]);
    }
    let mut inactive = false;
    let mut stale = false;
    let now = i64::try_from(now).map_err(|_| ())?;
    for item in items {
        let item = item.as_object().ok_or(())?;
        let status = item
            .get("status")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?;
        if status != "active" {
            inactive = true;
        }
        // Wazuh 4.9 writes `lastKeepAlive`. Both spellings at once would let
        // one value hide the other.
        let keep_alive = match (item.get("lastKeepAlive"), item.get("last_keep_alive")) {
            (Some(value), None) | (None, Some(value)) => value.as_str().ok_or(())?,
            _ => return Err(()),
        };
        let keep_alive = parse_time(keep_alive)?;
        if now - keep_alive > AGENT_STALE_SECONDS {
            stale = true;
        }
    }
    let (status, reason) = if inactive {
        (Status::Fail, "wazuh_agent_inactive")
    } else if stale {
        (Status::Fail, "wazuh_agent_stale")
    } else {
        (Status::Pass, "wazuh_agents_healthy")
    };
    Ok(vec![RuleResult::new("wazuh_agents", status, reason)])
}

fn parse_fleet_api(text: &str, now: u64) -> Result<Vec<RuleResult>, ()> {
    let value = redline_core::json::parse(text).map_err(|_| ())?;
    let object = value.as_object().ok_or(())?;
    let items = object
        .get("items")
        .or_else(|| object.get("data"))
        .and_then(serde_json::Value::as_array)
        .ok_or(())?;
    // A page is only the whole answer when a total is declared and matches.
    let Some(total) = ["count", "total", "total_affected_items"]
        .iter()
        .find_map(|field| object.get(*field))
        .and_then(serde_json::Value::as_u64)
    else {
        return Ok(vec![RuleResult::new(
            "fleet_agents",
            Status::NoData,
            "fleet_incomplete",
        )]);
    };
    if total != items.len() as u64 {
        return Ok(vec![RuleResult::new(
            "fleet_agents",
            Status::NoData,
            "fleet_incomplete",
        )]);
    }
    if items.is_empty() {
        return Ok(vec![RuleResult::new(
            "fleet_agents",
            Status::NoData,
            "fleet_no_agents",
        )]);
    }
    let mut offline = false;
    let mut stale = false;
    let now = i64::try_from(now).map_err(|_| ())?;
    for item in items {
        let item = item.as_object().ok_or(())?;
        let status = item
            .get("status")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?;
        if status != "online" {
            offline = true;
        }
        let checkin = item
            .get("last_checkin")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?;
        let checkin = parse_time(checkin)?;
        if now - checkin > AGENT_STALE_SECONDS {
            stale = true;
        }
    }
    let (status, reason) = if offline {
        (Status::Fail, "fleet_agent_offline")
    } else if stale {
        (Status::Fail, "fleet_agent_stale")
    } else {
        (Status::Pass, "fleet_agents_healthy")
    };
    Ok(vec![RuleResult::new("fleet_agents", status, reason)])
}

pub fn check(lines: &[String], now: u64, api: Option<(&str, &str)>) -> Result<ModuleReport, ()> {
    let mut snapshot = Snapshot::new();
    let mut hk: Option<(String, String)> = None;
    let mut hk_result: Option<(u64, u64)> = None;
    let mut oscap: Option<(String, String)> = None;
    let mut oscap_result: Option<(u64, u64, u64)> = None;
    let mut lynis: Option<(String, String)> = None;
    let mut lynis_summary: Option<(u64, u64)> = None;

    for line in lines {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        if snapshot.feed(line)? {
            continue;
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["hardeningkitty", mode, version] => {
                if !is_token(mode, 32) || hk.is_some() {
                    return Err(());
                }
                let _ = semver(version)?;
                hk = Some(((*mode).to_owned(), (*version).to_owned()));
            }
            ["hk_result", checked, failed] => {
                let checked = number(checked)?;
                let failed = number(failed)?;
                if failed > checked || hk_result.is_some() {
                    return Err(());
                }
                hk_result = Some((checked, failed));
            }
            ["openscap", mode, version] => {
                if !is_token(mode, 32) || oscap.is_some() {
                    return Err(());
                }
                let _ = semver(version)?;
                oscap = Some(((*mode).to_owned(), (*version).to_owned()));
            }
            ["oscap_result", checked, failed, not_checked] => {
                let checked = number(checked)?;
                let failed = number(failed)?;
                let not_checked = number(not_checked)?;
                if failed > checked || oscap_result.is_some() {
                    return Err(());
                }
                oscap_result = Some((checked, failed, not_checked));
            }
            ["lynis", state, version] => {
                if !matches!(*state, "present" | "absent") || lynis.is_some() {
                    return Err(());
                }
                let _ = semver(version)?;
                lynis = Some(((*state).to_owned(), (*version).to_owned()));
            }
            ["lynis_summary", warnings, index] => {
                let warnings = number(warnings)?;
                let index = number(index)?;
                if index > 100 || lynis_summary.is_some() {
                    return Err(());
                }
                lynis_summary = Some((warnings, index));
            }
            _ => return Err(()),
        }
    }

    let mut results = Vec::new();
    if let Some((mode, _)) = &hk {
        if mode == "Audit" {
            results.push(RuleResult::new(
                "hardeningkitty_mode",
                Status::Pass,
                "audit_mode",
            ));
        } else {
            results.push(RuleResult::new(
                "hardeningkitty_mode",
                Status::Fail,
                "hardeningkitty_mode_not_audit",
            ));
        }
    }
    match hk_result {
        Some((0, _)) => results.push(RuleResult::new(
            "hardeningkitty_result",
            Status::NoData,
            "hardeningkitty_no_checks",
        )),
        Some((_, failed)) if failed > 0 => results.push(RuleResult::new(
            "hardeningkitty_result",
            Status::Fail,
            "hardeningkitty_failed",
        )),
        Some(_) => results.push(RuleResult::new(
            "hardeningkitty_result",
            Status::Pass,
            "hardeningkitty_passed",
        )),
        None if hk.is_some() => results.push(RuleResult::new(
            "hardeningkitty_result",
            Status::NoData,
            "hardeningkitty_unparsed",
        )),
        None => {}
    }
    if let Some((mode, _)) = &oscap {
        if mode == "eval" {
            results.push(RuleResult::new("openscap_mode", Status::Pass, "eval_mode"));
        } else {
            results.push(RuleResult::new(
                "openscap_mode",
                Status::Fail,
                "openscap_mode_forbidden",
            ));
        }
    }
    match oscap_result {
        Some((0, _, _)) => results.push(RuleResult::new(
            "openscap_result",
            Status::NoData,
            "openscap_no_checks",
        )),
        Some((_, failed, _)) if failed > 0 => results.push(RuleResult::new(
            "openscap_result",
            Status::Fail,
            "openscap_failed",
        )),
        Some((_, _, not_checked)) if not_checked > 0 => results.push(RuleResult::new(
            "openscap_result",
            Status::NoData,
            "openscap_incomplete",
        )),
        Some(_) => results.push(RuleResult::new(
            "openscap_result",
            Status::Pass,
            "openscap_passed",
        )),
        None if oscap.is_some() => results.push(RuleResult::new(
            "openscap_result",
            Status::NoData,
            "openscap_unparsed",
        )),
        None => {}
    }
    if let Some((state, _)) = &lynis {
        if state == "present" {
            results.push(RuleResult::new(
                "lynis_presence",
                Status::Pass,
                "lynis_installed",
            ));
        } else {
            results.push(RuleResult::new(
                "lynis_presence",
                Status::NotSupported,
                "lynis_not_installed",
            ));
        }
    }
    match lynis_summary {
        Some((warnings, _)) if warnings > 0 => results.push(RuleResult::new(
            "lynis_result",
            Status::Fail,
            "lynis_warnings",
        )),
        Some(_) => results.push(RuleResult::new("lynis_result", Status::Pass, "lynis_clean")),
        None if lynis.as_ref().is_some_and(|(state, _)| state == "present") => {
            results.push(RuleResult::new(
                "lynis_result",
                Status::NoData,
                "lynis_unparsed",
            ));
        }
        None => {}
    }
    if let Some((kind, text)) = api {
        match kind {
            "wazuh" => results.extend(parse_wazuh_api(text, now)?),
            "fleet" => results.extend(parse_fleet_api(text, now)?),
            _ => return Err(()),
        }
    }
    results.extend(snapshot.evaluate(now));
    Ok(ModuleReport::from_results("baseline", now, results))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers_are_strictly_read_only() {
        let hk = hardeningkitty_args(
            "/usr/bin/pwsh",
            "/opt/redline/collect-hardeningkitty.ps1",
            "/var/tmp/report.csv",
        )
        .expect("args");
        assert!(hk.windows(2).any(|pair| pair == ["-Mode", "Audit"]));
        assert!(
            !hk.iter()
                .any(|arg| arg.to_ascii_lowercase().contains("remediate"))
        );
        assert!(hk.contains(&"-NoProfile".to_owned()));
        assert!(hk.contains(&"AllSigned".to_owned()));
        assert!(hardeningkitty_args("pwsh", "/opt/a", "/opt/b").is_err());

        let oscap = openscap_args("standard", "/opt/ssg.xml").expect("args");
        assert_eq!(oscap[0], "xccdf");
        assert_eq!(oscap[1], "eval");
        assert!(!oscap.iter().any(|arg| arg.contains("remediate")));
        assert!(openscap_args("remediate", "/opt/ssg.xml").is_err());
        assert!(openscap_args("standard", "/opt/--remediate.xml").is_err());

        let lynis = lynis_args();
        assert_eq!(lynis[0], "audit");
        assert!(!lynis.iter().any(|arg| arg.contains("upload")));
    }

    #[test]
    fn parsers_extract_counts_without_raw_values() {
        let xml = "<Benchmark><rule-result idref='x'><result>pass</result></rule-result>\
                   <rule-result idref='y'><result>fail</result></rule-result>\
                   <rule-result idref='z'><result>notchecked</result></rule-result></Benchmark>";
        assert_eq!(parse_openscap_xml(xml), Ok((2, 1, 1)));
        assert!(parse_openscap_xml("plain text").is_err());

        let csv = "ID;TestResult\n1;Passed\n2;Failed\n3;Not applicable\n";
        assert_eq!(parse_hardeningkitty_csv(csv), Ok((2, 1)));
        assert!(parse_hardeningkitty_csv("no header\n1,2\n").is_err());

        let lynis = "  Hardening index : 81\n  Warnings : 2\n";
        assert_eq!(parse_lynis_output(lynis), Ok((2, 81)));
        assert!(parse_lynis_output("nothing").is_err());
    }

    #[test]
    fn baseline_sources_report_honest_statuses() {
        let report = check(
            &[
                "hardeningkitty Audit 1.0.0".to_owned(),
                "hk_result 10 0".to_owned(),
                "openscap eval 1.3.0".to_owned(),
                "oscap_result 10 0 0".to_owned(),
                "lynis present 3.0.0".to_owned(),
                "lynis_summary 0 81".to_owned(),
            ],
            100,
            None,
        )
        .expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);

        let report =
            check(&["hardeningkitty Remediate 1.0.0".to_owned()], 100, None).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.reason, "hardeningkitty_mode_not_audit");

        let report = check(&["lynis absent 0.0.0".to_owned()], 100, None).expect("valid");
        assert_eq!(report.status, Status::NotSupported);
        assert_eq!(report.reason, "lynis_not_installed");

        let report = check(&["openscap remediate 1.3.0".to_owned()], 100, None).expect("valid");
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.reason, "openscap_mode_forbidden");
    }

    #[test]
    fn wazuh_and_fleet_responses_are_read_only_parsed() {
        let now = 1_768_471_200u64;
        let wazuh = r#"{"error":0,"data":{"total_affected_items":1,"total_failed_items":0,"affected_items":[{"id":"001","status":"active","version":"4.10.0","last_keep_alive":"2026-01-15T09:55:00Z"}]}}"#;
        let report = check(&[], now, Some(("wazuh", wazuh))).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        let stale = r#"{"error":0,"data":{"total_affected_items":1,"total_failed_items":0,"affected_items":[{"id":"001","status":"active","version":"4.10.0","last_keep_alive":"2026-01-15T08:00:00Z"}]}}"#;
        let report = check(&[], now, Some(("wazuh", stale))).expect("valid");
        assert_eq!(report.reason, "wazuh_agent_stale");
        let fleet = r#"{"count":1,"items":[{"id":"h1","status":"online","version":"8.15.0","last_checkin":"2026-01-15T09:59:00Z"}]}"#;
        let report = check(&[], now, Some(("fleet", fleet))).expect("valid");
        assert!(report.is_pass(), "{:?}", report.results);
        assert!(check(&[], now, Some(("wazuh", "not json"))).is_err());
        assert!(!report.to_json().expect("json").contains("h1"));
    }

    #[test]
    fn hardeningkitty_verdicts_come_from_the_testresult_column() {
        let real = "\"ID\",\"Category\",\"Name\",\"Severity\",\"Result\",\"Recommended\",\"TestResult\",\"SeverityFinding\"\n\
                    \"1\",\"c\",\"n\",\"Medium\",\"1\",\"1\",\"Passed\",\"Medium\"\n\
                    \"2\",\"c\",\"n\",\"High\",\"PassThrough\",\"Block\",\"Failed\",\"High\"\n";
        assert_eq!(parse_hardeningkitty_csv(real), Ok((2, 1)));
        let passed_only = "\"ID\",\"Category\",\"Name\",\"Severity\",\"Result\",\"Recommended\",\"TestResult\",\"SeverityFinding\"\n\
                    \"1\",\"c\",\"n\",\"Medium\",\"1\",\"1\",\"Passed\",\"Medium\"\n";
        assert_eq!(parse_hardeningkitty_csv(passed_only), Ok((1, 0)));
    }

    #[test]
    fn openscap_accepts_notselected_and_unknown_results() {
        let xml = "<TestResult><rule-result><result>pass</result></rule-result>\
                   <rule-result><result>notselected</result></rule-result>\
                   <rule-result><result>unknown</result></rule-result></TestResult><Benchmark/>";
        // `notselected` is outside the profile; `unknown` was not checked.
        assert_eq!(parse_openscap_xml(xml), Ok((1, 0, 1)));
    }

    #[test]
    fn lynis_reports_parse_in_the_real_layout() {
        let real = "  Warnings (2):\n  ----\n\n  Hardening index : 65 [#############       ]\n";
        assert_eq!(parse_lynis_output(real), Ok((2, 65)));
    }

    #[test]
    fn incomplete_api_pages_are_no_data() {
        let now = 1_768_471_200u64;
        let wazuh = r#"{"error":0,"data":{"total_affected_items":900,"total_failed_items":3,"affected_items":[{"id":"001","status":"active","version":"4.10.0","last_keep_alive":"2026-01-15T09:55:00Z"}]}}"#;
        let report = check(&[], now, Some(("wazuh", wazuh))).expect("valid");
        assert_eq!(report.status, Status::NoData);
        assert_eq!(report.reason, "wazuh_incomplete");
        let fleet = r#"{"count":900,"items":[{"id":"h1","status":"online","version":"8.15.0","last_checkin":"2026-01-15T09:59:00Z"}]}"#;
        let report = check(&[], now, Some(("fleet", fleet))).expect("valid");
        assert_eq!(report.status, Status::NoData);
        assert_eq!(report.reason, "fleet_incomplete");
        let unpaged =
            r#"{"items":[{"id":"h1","status":"online","last_checkin":"2026-01-15T09:59:00Z"}]}"#;
        let report = check(&[], now, Some(("fleet", unpaged))).expect("valid");
        assert_eq!(report.reason, "fleet_incomplete");
    }

    #[test]
    fn rules_outside_the_profile_do_not_make_a_result_incomplete() {
        let xml = "<Benchmark><TestResult><rule-result><result>pass</result></rule-result>\
            <rule-result><result>notselected</result></rule-result></TestResult></Benchmark>";
        assert_eq!(parse_openscap_xml(xml), Ok((1, 0, 0)));
    }

    #[test]
    fn a_clean_lynis_run_is_parsed() {
        let clean = "  -[ Lynis 3.0.9 Results ]-\n\n  Great, no warnings\n\n  Hardening index : 81 [################    ]\n";
        assert_eq!(parse_lynis_output(clean), Ok((0, 81)));
        // Only the summary line counts warnings.
        let noisy = "  - Checking for warnings in 2 files\n  Hardening index : 81\n";
        assert!(parse_lynis_output(noisy).is_err());
    }

    #[test]
    fn hardeningkitty_fields_may_hold_delimiters_and_newlines() {
        let csv = "\"ID\",\"Name\",\"Result\",\"TestResult\"\r\n\
            \"1\",\"Rule, with \"\"quotes\"\"\",\"a,Passed,b\",\"Failed\"\r\n\
            \"2\",\"Two\nlines\",\"x\",\"Passed\"\r\n";
        assert_eq!(parse_hardeningkitty_csv(csv), Ok((2, 1)));
    }

    #[test]
    fn wazuh_keep_alive_is_read_under_both_names() {
        let now = 1_768_471_200u64;
        let page = |fields: &str| {
            format!(
                r#"{{"error":0,"data":{{"total_affected_items":1,"total_failed_items":0,"affected_items":[{{"status":"active",{fields}}}]}}}}"#
            )
        };
        for name in ["lastKeepAlive", "last_keep_alive"] {
            let text = page(&format!(r#""{name}":"2026-01-15T09:55:00Z""#));
            let report = check(&[], now, Some(("wazuh", &text))).expect(name);
            assert!(report.is_pass(), "{name}: {:?}", report.results);
        }
        // Two values for one fact are refused like any duplicate.
        let both = page(
            r#""lastKeepAlive":"2026-01-15T09:55:00Z","last_keep_alive":"2026-01-15T08:00:00Z""#,
        );
        assert!(check(&[], now, Some(("wazuh", &both))).is_err());
    }
}
