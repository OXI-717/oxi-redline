//! Canonical, anonymized report of one outpost module.
//!
//! A reason is always a static code, never a value from input. Every status
//! other than `pass` therefore carries a reason by construction.

use serde::Serialize;

use crate::util::is_rule_id;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    NoData,
    NotSupported,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::NoData => "no_data",
            Self::NotSupported => "not_supported",
        }
    }

    pub const fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    fn rank(self) -> u8 {
        match self {
            Self::Fail => 0,
            Self::NoData => 1,
            Self::NotSupported => 2,
            Self::Pass => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleResult {
    pub rule: String,
    pub status: Status,
    pub reason: &'static str,
}

impl RuleResult {
    pub fn new(rule: &str, status: Status, reason: &'static str) -> Self {
        Self {
            rule: rule.to_owned(),
            status,
            reason,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ModuleReport {
    pub module: String,
    pub at: u64,
    pub status: Status,
    pub reason: &'static str,
    pub results: Vec<RuleResult>,
}

fn worst(results: &[RuleResult]) -> (Status, &'static str) {
    match results.iter().min_by_key(|entry| entry.status.rank()) {
        None => (Status::NoData, "empty"),
        Some(entry) if entry.status.is_pass() => (Status::Pass, "verified"),
        Some(entry) => (entry.status, entry.reason),
    }
}

impl ModuleReport {
    pub fn from_results(module: &str, at: u64, results: Vec<RuleResult>) -> Self {
        let (status, reason) = worst(&results);
        Self {
            module: module.to_owned(),
            at,
            status,
            reason,
            results,
        }
    }

    pub fn forced(
        module: &str,
        at: u64,
        status: Status,
        reason: &'static str,
        results: Vec<RuleResult>,
    ) -> Self {
        Self {
            module: module.to_owned(),
            at,
            status,
            reason,
            results,
        }
    }

    pub fn short(module: &str, at: u64, status: Status, reason: &'static str) -> Self {
        Self::from_results(module, at, vec![RuleResult::new(module, status, reason)])
    }

    pub fn is_pass(&self) -> bool {
        self.status.is_pass()
    }

    pub fn to_json(&self) -> Result<String, ()> {
        let wire = WireReport {
            schema_version: redline_core::SCHEMA_VERSION,
            module: &self.module,
            at: self.at,
            status: self.status.as_str(),
            reason: self.reason,
            results: self
                .results
                .iter()
                .map(|entry| WireResult {
                    rule: &entry.rule,
                    status: entry.status.as_str(),
                    reason: entry.reason,
                })
                .collect(),
        };
        serde_json::to_string(&wire).map_err(|_| ())
    }
}

#[derive(Serialize)]
struct WireReport<'a> {
    schema_version: &'a str,
    module: &'a str,
    at: u64,
    status: &'a str,
    reason: &'a str,
    results: Vec<WireResult<'a>>,
}

#[derive(Serialize)]
struct WireResult<'a> {
    rule: &'a str,
    status: &'a str,
    reason: &'a str,
}

pub fn validate_report(report: &ModuleReport) -> Result<(), ()> {
    if !is_rule_id(&report.module) {
        return Err(());
    }
    if !report.status.is_pass() && report.reason.is_empty() {
        return Err(());
    }
    for entry in &report.results {
        if !is_rule_id(&entry.rule) || entry.reason.is_empty() {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_keeps_the_worst_honest_status() {
        let report = ModuleReport::from_results(
            "sample",
            1,
            vec![
                RuleResult::new("a", Status::Pass, "ok"),
                RuleResult::new("b", Status::NoData, "missing"),
            ],
        );
        assert_eq!(report.status, Status::NoData);
        assert_eq!(report.reason, "missing");
        assert!(
            report
                .to_json()
                .expect("json")
                .contains(r#""status":"no_data""#)
        );
        let empty = ModuleReport::from_results("sample", 1, Vec::new());
        assert_eq!((empty.status, empty.reason), (Status::NoData, "empty"));
        validate_report(&empty).expect("valid");
    }
}
