//! Shared snapshot engine: compare observations with a trusted reference.
//!
//! Any module can carry `ref` and `obs` lines. Temporary exceptions carry a
//! Unix expiry and fail the rule at or after that second, even when the
//! observation matches the reference.

use std::collections::BTreeMap;

use crate::report::{RuleResult, Status};
use crate::util::{is_rule_id, is_token, number};

const OBSERVED_REASONS: &[&str] = &[
    "permission_denied",
    "tool_missing",
    "unsupported_platform",
    "database_stale",
    "not_applicable",
    "unavailable",
    "missing_snapshot",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Observed {
    Value(String),
    NoData(&'static str),
    NotSupported(&'static str),
}

#[derive(Default)]
pub struct Snapshot {
    order: Vec<String>,
    references: BTreeMap<String, (String, u64)>,
    observations: BTreeMap<String, Observed>,
}

fn reason_code(token: &str) -> Result<&'static str, ()> {
    OBSERVED_REASONS
        .iter()
        .find(|known| **known == token)
        .copied()
        .ok_or(())
}

impl Snapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes a `ref` or `obs` line. Returns `false` when the line belongs
    /// to the module.
    pub fn feed(&mut self, line: &str) -> Result<bool, ()> {
        if line.contains(['\n', '\r']) {
            return Err(());
        }
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        match tokens.as_slice() {
            ["ref", rule, expected, expiry] => {
                if !is_rule_id(rule) || !is_token(expected, 128) {
                    return Err(());
                }
                let expiry = number(expiry)?;
                if self.references.contains_key(*rule) {
                    return Err(());
                }
                self.order.push((*rule).to_owned());
                self.references
                    .insert((*rule).to_owned(), ((*expected).to_owned(), expiry));
                Ok(true)
            }
            ["obs", rule, "no_data" | "not_supported", reason] => {
                if !is_rule_id(rule) {
                    return Err(());
                }
                let reason = reason_code(reason)?;
                if self.observations.contains_key(*rule) {
                    return Err(());
                }
                let observed = if tokens[2] == "no_data" {
                    Observed::NoData(reason)
                } else {
                    Observed::NotSupported(reason)
                };
                self.observations.insert((*rule).to_owned(), observed);
                Ok(true)
            }
            ["obs", rule, value] => {
                if !is_rule_id(rule) || !is_token(value, 128) {
                    return Err(());
                }
                if self.observations.contains_key(*rule) {
                    return Err(());
                }
                self.observations
                    .insert((*rule).to_owned(), Observed::Value((*value).to_owned()));
                Ok(true)
            }
            ["ref" | "obs", ..] => Err(()),
            _ => Ok(false),
        }
    }

    /// True when at least one observation belongs to a rule with this prefix.
    pub fn observes(&self, prefix: &str) -> bool {
        self.observations
            .keys()
            .any(|rule| rule.starts_with(prefix))
    }

    pub fn evaluate(&self, now: u64) -> Vec<RuleResult> {
        let mut results = Vec::new();
        for rule in &self.order {
            let Some((expected, expiry)) = self.references.get(rule) else {
                continue;
            };
            if *expiry != 0 && *expiry <= now {
                results.push(RuleResult::new(rule, Status::Fail, "exception_expired"));
                continue;
            }
            match self.observations.get(rule) {
                None => results.push(RuleResult::new(rule, Status::NoData, "missing_snapshot")),
                Some(Observed::NoData(reason)) => {
                    results.push(RuleResult::new(rule, Status::NoData, reason));
                }
                Some(Observed::NotSupported(reason)) => {
                    results.push(RuleResult::new(rule, Status::NotSupported, reason));
                }
                Some(Observed::Value(actual)) if actual == expected => {
                    results.push(RuleResult::new(rule, Status::Pass, "match"));
                }
                Some(Observed::Value(_)) if *expiry != 0 => {
                    results.push(RuleResult::new(rule, Status::Pass, "exception_active"));
                }
                Some(Observed::Value(_)) => {
                    results.push(RuleResult::new(rule, Status::Fail, "mismatch"));
                }
            }
        }
        for rule in self.observations.keys() {
            if !self.references.contains_key(rule) {
                results.push(RuleResult::new(rule, Status::NoData, "missing_reference"));
            }
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::ModuleReport;

    fn evaluate_lines(lines: &[&str], now: u64) -> Result<ModuleReport, ()> {
        let mut snapshot = Snapshot::new();
        for line in lines {
            if !snapshot.feed(line)? {
                return Err(());
            }
        }
        Ok(ModuleReport::from_results(
            "baseline",
            now,
            snapshot.evaluate(now),
        ))
    }

    fn check_lines(lines: &[&str], now: u64) -> ModuleReport {
        evaluate_lines(lines, now).expect("valid snapshot")
    }

    #[test]
    fn expired_exception_always_fails_even_on_match() {
        let report = check_lines(&["ref rule_a value 100", "obs rule_a value"], 100);
        assert_eq!(report.status, Status::Fail);
        assert_eq!(report.results[0].reason, "exception_expired");
        let early = check_lines(&["ref rule_a value 100", "obs rule_a value"], 99);
        assert_eq!(early.status, Status::Pass);
        assert_eq!(early.results[0].reason, "match");
    }

    #[test]
    fn active_exception_covers_only_drift() {
        let report = check_lines(&["ref rule_a expected 100", "obs rule_a changed"], 99);
        assert_eq!(report.status, Status::Pass);
        assert_eq!(report.results[0].reason, "exception_active");
        let without = check_lines(&["ref rule_a expected 0", "obs rule_a changed"], 99);
        assert_eq!(without.status, Status::Fail);
        assert_eq!(without.results[0].reason, "mismatch");
        assert!(!without.to_json().expect("json").contains("changed"));
    }

    #[test]
    fn honest_missing_and_unsupported_statuses() {
        let report = check_lines(
            &[
                "ref missing 1 0",
                "ref absent 1 0",
                "obs absent no_data permission_denied",
                "ref platform 1 0",
                "obs platform not_supported unsupported_platform",
                "obs orphan 1",
            ],
            10,
        );
        let statuses: Vec<_> = report
            .results
            .iter()
            .map(|entry| (entry.rule.as_str(), entry.status, entry.reason))
            .collect();
        assert!(statuses.contains(&("missing", Status::NoData, "missing_snapshot")));
        assert!(statuses.contains(&("absent", Status::NoData, "permission_denied")));
        assert!(statuses.contains(&("platform", Status::NotSupported, "unsupported_platform")));
        assert!(statuses.contains(&("orphan", Status::NoData, "missing_reference")));
    }

    #[test]
    fn malformed_snapshot_lines_are_rejected() {
        for line in [
            "ref Bad 1 0",
            "ref rule 1 x",
            "ref rule 1 0\n",
            "obs rule no_data free_text",
            "obs rule no_data unknown_reason",
            "obs rule",
        ] {
            let lines = ["ref rule 1 0", line];
            assert!(evaluate_lines(&lines, 10).is_err(), "{line}");
        }
        assert!(evaluate_lines(&["ref rule 1 0", "ref rule 2 0"], 10).is_err());
    }
}
