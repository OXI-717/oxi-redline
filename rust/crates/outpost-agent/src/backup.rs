//! Offline comparison of a trusted reference with one restore exercise.
//! Input has no free-form labels. Never include a field from it in a diagnostic.
use std::collections::BTreeSet;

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
}
