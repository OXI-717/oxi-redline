//! Evaluate one receiver's per-host delivery ledger, oldest event first.
const DAY: u64 = 86400;

fn integer(s: &str) -> Result<u64, ()> {
    s.parse().map_err(|_| ())
}

pub fn evaluate(lines: &[String], now: u64) -> Result<(String, bool), ()> {
    let (config, records) = lines.split_first().ok_or(())?;
    let fields: Vec<_> = config.split_ascii_whitespace().collect();
    let [mode, interval, jitter, threshold, cycles, total, drill] = fields.as_slice() else {
        return Err(());
    };
    let threshold = integer(threshold)?;
    let cycles = integer(cycles)?;
    let total = integer(total)?;
    let interval = integer(interval)?;
    let jitter = integer(jitter)?;
    let drill = integer(drill)?;
    if !matches!(*mode, "ingest" | "arrival")
        || threshold >= 100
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
        if event != mode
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
            r#"{{"mode":"{mode}","at":{now},"last_receipt":{last},"missing":{missing},"streak":{streak},"coverage_alarm":{alarm},"drill_due":{due},"heartbeat":{details},"healthy":{ok}}}"#
        ),
        ok,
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
}
