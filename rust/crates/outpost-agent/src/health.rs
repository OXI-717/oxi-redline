//! Evaluate one receiver's per-host delivery ledger, oldest event first, and
//! build an agent-side heartbeat with module diagnostics.
use crate::util::{is_rule_id, semver};

const DAY: u64 = 86400;

fn integer(s: &str) -> Result<u64, ()> {
    s.parse().map_err(|_| ())
}

fn topology(mode: &str) -> Option<(&'static str, &'static str)> {
    match mode {
        "ingest" | "air-gap" => Some(("ingest", "air-gap")),
        "arrival" | "collector" => Some(("arrival", "collector")),
        _ => None,
    }
}

pub fn evaluate(lines: &[String], now: u64) -> Result<(String, bool), ()> {
    let (config, records) = lines.split_first().ok_or(())?;
    let fields: Vec<_> = config.split_ascii_whitespace().collect();
    let [raw_mode, interval, jitter, threshold, cycles, total, drill] = fields.as_slice() else {
        return Err(());
    };
    let Some((mode, policy_topology)) = topology(raw_mode) else {
        return Err(());
    };
    let threshold = integer(threshold)?;
    let cycles = integer(cycles)?;
    let total = integer(total)?;
    let interval = integer(interval)?;
    let jitter = integer(jitter)?;
    let drill = integer(drill)?;
    if threshold >= 100
        || !(1..=1024).contains(&cycles)
        || !(1..=1000000).contains(&total)
        || interval == 0
        || jitter > interval
        || drill > now
    {
        return Err(());
    }
    let deadline = interval.checked_add(jitter).ok_or(())?;
    let mut last = 0;
    let mut streak = 0;
    let mut diagnostic = None;
    for line in records {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let [
            event,
            at,
            pass,
            fail,
            missing,
            unsupported,
            credentials,
            updated,
            version,
        ] = fields.as_slice()
        else {
            return Err(());
        };
        let at = integer(at)?;
        let updated = integer(updated)?;
        let counts = [
            integer(pass)?,
            integer(fail)?,
            integer(missing)?,
            integer(unsupported)?,
        ];
        // The event may use either alias of the policy's topology.
        let Some((_, event_topology)) = topology(event) else {
            return Err(());
        };
        if event_topology != policy_topology
            || at <= last
            || at > now
            || updated > at
            || counts.iter().any(|&v| v > total)
            || counts.iter().sum::<u64>() != total
            || !matches!(*credentials, "valid" | "invalid" | "unknown")
        {
            return Err(());
        }
        let parts: Vec<_> = version.split('.').collect();
        let [major, minor, patch] = parts.as_slice() else {
            return Err(());
        };
        let version = format!(
            "{}.{}.{}",
            integer(major)?,
            integer(minor)?,
            integer(patch)?
        );
        if last != 0 && at - last > deadline {
            streak = 0
        }
        if (counts[2] + counts[3]) * 100 > threshold * total {
            streak += 1
        } else {
            streak = 0
        }
        last = at;
        diagnostic = Some((*credentials, at - updated, version, updated));
    }
    let missing = last == 0 || now - last > deadline;
    let alarm = streak >= cycles;
    let due = drill == 0 || now - drill >= 30 * DAY;
    let (details, healthy) = match diagnostic {
        None => ("null".to_owned(), false),
        Some((credentials, age, version, updated)) => (
            format!(
                r#"{{"credentials":"{credentials}","database_age_at_receipt":{age},"tool_version":"{version}"}}"#
            ),
            credentials == "valid" && updated != 0 && now - updated <= 7 * DAY,
        ),
    };
    let ok = healthy && !missing && !alarm && !due;
    Ok((
        format!(
            r#"{{"mode":"{mode}","topology":"{policy_topology}","at":{now},"last_receipt":{last},"missing":{missing},"streak":{streak},"coverage_alarm":{alarm},"drill_due":{due},"heartbeat":{details},"healthy":{ok}}}"#
        ),
        ok,
    ))
}

/// Builds one agent heartbeat and the ledger line a receiver can ingest.
pub fn heartbeat(lines: &[String], now: u64) -> Result<(String, bool), ()> {
    let (config, modules) = lines.split_first().ok_or(())?;
    let fields: Vec<_> = config.split_ascii_whitespace().collect();
    let [
        "config",
        raw_mode,
        at,
        credentials,
        updated,
        version,
        envelope,
    ] = fields.as_slice()
    else {
        return Err(());
    };
    let Some((mode, topology)) = topology(raw_mode) else {
        return Err(());
    };
    let at = integer(at)?;
    let updated = integer(updated)?;
    let (major, minor, patch) = semver(version)?;
    let version = format!("{major}.{minor}.{patch}");
    if at > now
        || updated > at
        || !matches!(*credentials, "valid" | "invalid" | "unknown")
        || !matches!(*envelope, "sealed" | "signed" | "missing")
        || modules.is_empty()
        || modules.len() > 1000
    {
        return Err(());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut counts = [0u64; 4];
    for line in modules {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        let ["module", name, status] = tokens.as_slice() else {
            return Err(());
        };
        if !is_rule_id(name) || !seen.insert((*name).to_owned()) {
            return Err(());
        }
        let index = match *status {
            "pass" => 0,
            "fail" => 1,
            "no_data" => 2,
            "not_supported" => 3,
            _ => return Err(()),
        };
        counts[index] += 1;
    }
    let total = u64::try_from(modules.len()).map_err(|_| ())?;
    let [pass, fail, no_data, not_supported] = counts;
    let (status, reason) = match (topology, *envelope) {
        ("air-gap", "sealed") => ("pass", "sealed_envelope"),
        ("air-gap", "signed") => ("fail", "envelope_not_encrypted"),
        ("air-gap", "missing") => ("fail", "envelope_missing"),
        ("collector", "sealed" | "signed") => ("pass", "signed_envelope"),
        ("collector", "missing") => ("fail", "envelope_missing"),
        _ => return Err(()),
    };
    let ledger_line = format!(
        "{mode} {at} {pass} {fail} {no_data} {not_supported} {credentials} {updated} {version}"
    );
    let age = if updated == 0 {
        "null".to_owned()
    } else {
        (at - updated).to_string()
    };
    let passed = status == "pass";
    Ok((
        format!(
            r#"{{"schema_version":"1.0.0","kind":"heartbeat","topology":"{topology}","mode":"{mode}","at":{at},"total":{total},"pass":{pass},"fail":{fail},"no_data":{no_data},"not_supported":{not_supported},"credentials":"{credentials}","database_updated":{updated},"database_age_at_receipt":{age},"tool_version":"{version}","envelope":"{envelope}","status":"{status}","reason":"{reason}","ledger_line":"{ledger_line}"}}"#
        ),
        passed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 40 * DAY;
    fn ledger(mode: &str, counts: &[&str]) -> Vec<String> {
        let mut lines = vec![format!("{mode} 60 5 25 2 4 {}", NOW - 1)];
        for (i, c) in counts.iter().rev().enumerate().rev() {
            lines.push(format!(
                "{mode} {} {c} valid {} 1.2.3",
                NOW - 60 * i as u64,
                NOW - 7 * DAY
            ));
        }
        lines
    }
    const HIGH: &str = "2 0 1 1";
    const EQUAL: &str = "2 1 1 0";
    #[test]
    fn threshold_is_strict_and_requires_consecutive_receipts() {
        for mode in ["ingest", "arrival"] {
            for (counts, alarm) in [
                (vec![HIGH], false),
                (vec![HIGH, EQUAL, HIGH], false),
                (vec![HIGH, HIGH], true),
                (vec![HIGH, HIGH, EQUAL], false),
                (vec![EQUAL, "0 0 4 0", "0 0 4 0"], true),
            ] {
                let (json, ok) = evaluate(&ledger(mode, &counts), NOW).expect("valid ledger");
                assert!(json.contains(&format!(r#""coverage_alarm":{alarm}"#)));
                assert_ne!(ok, alarm);
            }
        }
    }
    #[test]
    fn stale_missing_or_untrusted_health_cannot_pass() {
        let mut lines = ledger("arrival", &[EQUAL]);
        assert!(evaluate(&lines, NOW).expect("boundary").1);
        assert!(!evaluate(&lines, NOW + 1).expect("old database").1);
        assert!(
            evaluate(&lines, NOW + 66)
                .expect("late")
                .0
                .contains(r#""missing":true"#)
        );
        assert!(evaluate(&lines, NOW - 1).is_err());
        for (from, to) in [
            ("arrival", "ingest"),
            ("2 1 1 0", "4 1 1 0"),
            ("1.2.3", "x"),
        ] {
            let changed = vec![lines[0].clone(), lines[1].replace(from, to)];
            assert!(evaluate(&changed, NOW).is_err());
        }
        lines[1] = lines[1].replace("valid", "unknown");
        assert!(!evaluate(&lines, NOW).expect("unknown credentials").1);
        lines[0] = format!("arrival 60 5 25 2 4 {}", NOW - 30 * DAY);
        assert!(
            evaluate(&lines, NOW)
                .expect("drill")
                .0
                .contains(r#""drill_due":true"#)
        );
        assert!(!evaluate(&lines[..1], NOW).expect("empty").1);
        lines.push(lines[1].clone());
        assert!(evaluate(&lines, NOW).is_err());
    }
    #[test]
    fn gap_resets_streak() {
        let mut lines = ledger("ingest", &[HIGH, HIGH]);
        lines[1] = lines[1].replace(&(NOW - 60).to_string(), &(NOW - 66).to_string());
        assert!(
            evaluate(&lines, NOW)
                .expect("gap")
                .0
                .contains(r#""streak":1"#)
        );
    }
    #[test]
    fn topology_aliases_and_drill_boundary() {
        let mut lines = ledger("air-gap", &[EQUAL]);
        let (json, ok) = evaluate(&lines, NOW).expect("alias");
        assert!(ok);
        assert!(json.contains(r#""topology":"air-gap""#));
        assert!(json.contains(r#""mode":"ingest""#));
        lines[0] = format!("air-gap 60 5 25 2 4 {}", NOW - 30 * DAY);
        assert!(
            evaluate(&lines, NOW)
                .expect("drill boundary")
                .0
                .contains(r#""drill_due":true"#)
        );
        lines[0] = format!("air-gap 60 5 25 2 4 {}", NOW - 30 * DAY + 1);
        assert!(
            !evaluate(&lines, NOW)
                .expect("drill fresh")
                .0
                .contains(r#""drill_due":true"#)
        );
    }
    #[test]
    fn heartbeat_generation_feeds_the_receiver() {
        let at = NOW - 60;
        let lines = vec![
            format!("config arrival {at} valid {} 1.2.3 sealed", at - 3600),
            "module docker-user pass".to_owned(),
            "module active-directory pass".to_owned(),
            "module backups no_data".to_owned(),
            "module vulnerabilities not_supported".to_owned(),
        ];
        let (json, ok) = heartbeat(&lines, NOW).expect("heartbeat");
        assert!(ok);
        assert!(json.contains(r#""topology":"collector""#));
        assert!(json.contains(r#""no_data":1"#));
        assert!(json.contains(r#""not_supported":1"#));
        let ledger = json
            .split(r#""ledger_line":""#)
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("ledger line");
        let history = vec![
            format!("arrival 60 5 25 2 4 {}", NOW - 1),
            ledger.to_owned(),
        ];
        let (receiver, healthy) = evaluate(&history, NOW).expect("receiver");
        assert!(healthy, "{receiver}");
    }
    #[test]
    fn heartbeat_requires_the_right_envelope_for_the_topology() {
        let at = NOW - 60;
        let base = |mode: &str, envelope: &str| {
            vec![
                format!("config {mode} {at} valid {} 1.2.3 {envelope}", at - 10),
                "module baseline pass".to_owned(),
            ]
        };
        assert!(!heartbeat(&base("ingest", "signed"), NOW).expect("signed").1);
        assert!(
            heartbeat(&base("ingest", "missing"), NOW)
                .expect("missing")
                .0
                .contains("envelope_missing")
        );
        assert!(heartbeat(&base("ingest", "sealed"), NOW).expect("sealed").1);
        assert!(
            heartbeat(&base("arrival", "signed"), NOW)
                .expect("signed")
                .1
        );
        assert!(
            heartbeat(&base("arrival", "missing"), NOW)
                .expect("missing")
                .0
                .contains(r#""status":"fail""#)
        );
        for bad in [
            vec!["config arrival x 1 2".to_owned()],
            vec![
                format!("config arrival {at} valid {} 1.2.3 sealed", at + 1),
                "module baseline pass".to_owned(),
            ],
            vec![
                format!("config arrival {at} valid {} 1.2.3 sealed", at - 10),
                "module baseline pass".to_owned(),
                "module baseline pass".to_owned(),
            ],
            vec![
                format!("config arrival {at} valid {} 1.2.3 sealed", at - 10),
                "module baseline pass".to_owned(),
                "module baseline fail".to_owned(),
            ],
        ] {
            assert!(heartbeat(&bad, NOW).is_err());
        }
    }
    #[test]
    fn heartbeats_are_accepted_across_topology_aliases() {
        let at = NOW - 60;
        for mode in ["ingest", "arrival", "air-gap", "collector"] {
            let lines = vec![
                format!("config {mode} {at} valid {} 1.2.3 sealed", at - 3600),
                "module docker-user pass".to_owned(),
                "module active-directory pass".to_owned(),
                "module backups no_data".to_owned(),
                "module vulnerabilities not_supported".to_owned(),
            ];
            let (json, ok) = heartbeat(&lines, NOW).expect("heartbeat");
            assert!(ok, "{mode}: {json}");
            let ledger = json
                .split(r#""ledger_line":""#)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("ledger line");
            for policy in ["ingest", "air-gap", "arrival", "collector"] {
                let same_topology = matches!(
                    (mode, policy),
                    ("ingest" | "air-gap", "ingest" | "air-gap")
                        | ("arrival" | "collector", "arrival" | "collector")
                );
                let history = vec![
                    format!("{policy} 60 5 25 2 4 {}", NOW - 1),
                    ledger.to_owned(),
                ];
                let result = evaluate(&history, NOW);
                if same_topology {
                    assert!(result.expect("valid").1, "{mode} under {policy}");
                } else {
                    assert!(result.is_err(), "{mode} under {policy}");
                }
            }
        }
    }
}
