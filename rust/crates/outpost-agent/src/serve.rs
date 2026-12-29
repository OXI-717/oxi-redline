//! `serve --stdio`: one job of the provider protocol over local files.
//!
//! No external tool is started here except the version probe of the local
//! self-test, and nothing from the input leaves the process: reports carry
//! static rule names and reason codes only.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use redline_core::contracts::{
    CommitOutcome, CoverageStatus, GuaranteeLevel, RunStart, Scalar, Severity,
};
use redline_core::session::{self, CoverageInput, FindingInput, HostEvent, Session, Started};
use redline_core::time::{UtcInstant, parse_utc};

use crate::report::{ModuleReport, RuleResult, Status};
use crate::{
    CheckArgs, MAX_DIRECTORY_INPUT_LINES, MAX_INPUT_LINE_BYTES, MAX_INPUT_LINES, MODULES, NAME,
    PROVIDER, backup, evaluate_module, read_lines_from, selftest, split_evidence, tools,
};

/// Most rules one job reports one by one. Failures come first, so a cut can
/// only drop the rest.
const MAX_COVERAGE_RULES: usize = 500;
/// Time the deadline gets to commit before the process is ended.
const HARD_STOP: Duration = Duration::from_millis(900);

/// A refusal: a protocol code and a fixed text that never quotes the input.
type Refusal = (&'static str, &'static str);

fn now() -> Option<UtcInstant> {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(UtcInstant {
        seconds: i64::try_from(elapsed.as_secs()).ok()?,
        nanos: elapsed.subsec_nanos(),
    })
}

/// Time left until the job must end: its deadline and the run window of the
/// manifest, whichever comes first.
fn time_left(run: &RunStart) -> Result<Duration, Refusal> {
    let invalid = ("invalid-run-start", "invalid timestamp");
    let now = now().ok_or(("internal", "the clock is not usable"))?;
    let deadline = parse_utc(&run.deadline_utc).ok_or(invalid)?;
    let window = &run.target_manifest.window_utc;
    let start = parse_utc(&window.start).ok_or(invalid)?;
    let end = parse_utc(&window.end).ok_or(invalid)?;
    if now >= deadline {
        return Err(("deadline-exceeded", "the deadline has passed"));
    }
    if now < start || now >= end {
        return Err(("scope-refused", "outside the run window of the manifest"));
    }
    let seconds = deadline.min(end).seconds.saturating_sub(now.seconds);
    Ok(Duration::from_secs(
        u64::try_from(seconds).unwrap_or(0).max(1),
    ))
}

struct Job {
    module: String,
    input_path: Option<String>,
    report_path: Option<String>,
    cache_dir: Option<String>,
    api_kind: Option<String>,
}

fn parse_job(parameters: &BTreeMap<String, Scalar>) -> Result<Job, Refusal> {
    let invalid = |message| ("invalid-parameters", message);
    let module = match parameters.get("module") {
        Some(Scalar::Text(name)) if name == "self-test" || MODULES.contains(&name.as_str()) => {
            name.clone()
        }
        _ => {
            return Err((
                "unsupported-module",
                "parameter module is missing or unknown",
            ));
        }
    };
    let allowed: &[&str] = match module.as_str() {
        "self-test" => &["cache_dir"],
        "baseline" => &["input_path", "report_path", "api_kind"],
        "vulnerabilities" => &["input_path", "report_path"],
        _ => &["input_path"],
    };
    let mut values: BTreeMap<&str, String> = BTreeMap::new();
    for (name, value) in parameters {
        if name == "module" {
            continue;
        }
        if !allowed.contains(&name.as_str()) {
            return Err(invalid("a parameter is not known for this module"));
        }
        let Scalar::Text(value) = value else {
            return Err(invalid("every parameter of a module is a string"));
        };
        if name != "api_kind" && !tools::valid_absolute_path(value) {
            return Err(invalid("a path must be absolute"));
        }
        values.insert(name.as_str(), value.clone());
    }
    let job = Job {
        module,
        input_path: values.remove("input_path"),
        report_path: values.remove("report_path"),
        cache_dir: values.remove("cache_dir"),
        api_kind: values.remove("api_kind"),
    };
    let needs_input = match job.module.as_str() {
        "self-test" => false,
        "baseline" | "vulnerabilities" => job.input_path.is_none() && job.report_path.is_none(),
        _ => job.input_path.is_none(),
    };
    if needs_input {
        return Err(invalid("the module needs input_path or report_path"));
    }
    if job.module == "baseline" && job.api_kind.is_some() != job.report_path.is_some() {
        return Err(invalid("api_kind and report_path belong together"));
    }
    if job
        .api_kind
        .as_deref()
        .is_some_and(|kind| !matches!(kind, "wazuh" | "fleet"))
    {
        return Err(invalid("unknown api_kind"));
    }
    Ok(job)
}

/// A regular file only: a pipe or a device would block or never end.
fn require_file(path: &str) -> Result<(), Refusal> {
    let regular = std::fs::metadata(Path::new(path)).is_ok_and(|metadata| metadata.is_file());
    regular
        .then_some(())
        .ok_or(("invalid-input", "a local file cannot be read"))
}

fn input_lines(job: &Job) -> Result<Vec<String>, Refusal> {
    let Some(path) = &job.input_path else {
        return Ok(Vec::new());
    };
    require_file(path)?;
    let max_lines = if job.module == "active-directory" {
        MAX_DIRECTORY_INPUT_LINES
    } else {
        MAX_INPUT_LINES
    };
    let file =
        std::fs::File::open(path).map_err(|_| ("invalid-input", "a local file cannot be read"))?;
    let bound = (max_lines as u64 + 1) * (MAX_INPUT_LINE_BYTES as u64 + 1);
    let reader = BufReader::new(std::io::Read::take(file, bound));
    read_lines_from(reader, max_lines)
        .map_err(|_| ("invalid-input", "the input file exceeds a limit"))
}

fn evaluate(job: &Job, now: u64) -> Result<ModuleReport, Refusal> {
    let refused = ("invalid-input", "the module refused its input");
    if job.module == "self-test" {
        return selftest::check(None, job.cache_dir.as_deref(), now).map_err(|()| refused);
    }
    if let Some(path) = &job.report_path {
        require_file(path)?;
    }
    let modules = [job.module.clone()];
    let (mut lines, mut own) = split_evidence(&modules, input_lines(job)?).map_err(|_| refused)?;
    lines.extend(own.remove(&job.module).unwrap_or_default());
    if job.module == "backups" {
        return backup::evaluate(&lines, now).map_err(|()| refused);
    }
    let args = CheckArgs {
        modules: modules.to_vec(),
        restore_stdin: false,
        adapter: None,
        api_kind: job.api_kind.clone(),
        report: job.report_path.clone(),
    };
    evaluate_module(&job.module, &args, &lines, now).map_err(|_| refused)
}

fn coverage_status(status: Status) -> CoverageStatus {
    match status {
        Status::Pass => CoverageStatus::Pass,
        Status::Fail => CoverageStatus::Fail,
        Status::NoData => CoverageStatus::NoData,
        Status::NotSupported => CoverageStatus::NotSupported,
    }
}

/// One result per rule, the worst one, failures first.
fn by_rule(results: &[RuleResult]) -> Vec<&RuleResult> {
    let order = |status: Status| match status {
        Status::Fail => 0,
        Status::NoData => 1,
        Status::NotSupported => 2,
        Status::Pass => 3,
    };
    let mut worst: BTreeMap<&str, &RuleResult> = BTreeMap::new();
    for entry in results {
        let slot = worst.entry(entry.rule.as_str()).or_insert(entry);
        if order(entry.status) < order(slot.status) {
            *slot = entry;
        }
    }
    let mut rules: Vec<_> = worst.into_values().collect();
    rules.sort_by_key(|entry| (order(entry.status), entry.rule.as_str()));
    rules
}

fn publish(session: &Session, run: &RunStart, report: &ModuleReport) -> Result<(), String> {
    let module = report.module.as_str();
    let json = report
        .to_json()
        .map_err(|()| "the report cannot be encoded".to_owned())?;
    let evidence_id = session.evidence(&[NAME, "serve", "--stdio", module], json.as_bytes())?;
    let target = &run.target_manifest.target_id;
    let cover = |reference: &str, status: Status, reason: &str| {
        session.coverage(CoverageInput {
            coverage_ref: reference,
            status: coverage_status(status),
            guarantee_level: GuaranteeLevel::LocalReadOnly,
            reason: (!status.is_pass()).then_some(reason),
            evidence_id: Some(&evidence_id),
        })
    };
    cover(&format!("module:{module}"), report.status, report.reason)?;
    let rules = by_rule(&report.results);
    for entry in rules.iter().take(MAX_COVERAGE_RULES) {
        let location = format!("module:{module}/{}", entry.rule);
        if entry.status == Status::Fail {
            session.finding(FindingInput {
                attack_class: &format!("config/{module}"),
                asset: target,
                location: &location,
                payload: entry.reason,
                title: &format!("{module}: {} failed ({})", entry.rule, entry.reason),
                severity: Severity::Medium,
                evidence_ids: vec![evidence_id.clone()],
            })?;
        }
        cover(&location, entry.status, entry.reason)?;
    }
    if rules.len() > MAX_COVERAGE_RULES {
        cover(
            &format!("module:{module}/truncated"),
            Status::NoData,
            "more rules than one job reports",
        )?;
    }
    Ok(())
}

fn execute(session: &Session, run: &RunStart) -> Result<(), Refusal> {
    let job = parse_job(&run.parameters)?;
    let now = now()
        .and_then(|instant| u64::try_from(instant.seconds).ok())
        .ok_or(("internal", "the clock is not usable"))?;
    let gone = |_| ("internal", "a record could not be written");
    session
        .progress("outpost", 0, Some(1), Some(&job.module))
        .map_err(gone)?;
    let report = evaluate(&job, now)?;
    publish(session, run, &report).map_err(|_| ("internal", "a record could not be written"))?;
    session
        .progress("outpost", 1, Some(1), Some(&job.module))
        .map_err(gone)?;
    session.commit(CommitOutcome::Completed).map_err(gone)
}

/// Ends the process if a refusal is still being written after the hard stop.
fn bound_refusal() {
    std::thread::spawn(|| {
        std::thread::sleep(HARD_STOP);
        std::process::exit(1);
    });
}

pub fn run() -> ExitCode {
    let output = Box::new(std::io::stdout());
    let input = BufReader::new(std::io::stdin());
    let started = session::open(&PROVIDER, input, output, bound_refusal);
    let Started {
        session,
        run,
        inbound,
    } = match started {
        Ok(Some(started)) => started,
        Ok(None) => return ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{NAME}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let left = match time_left(&run) {
        Ok(left) => left,
        Err((code, message)) => {
            let _ = session.fail(code, message, false);
            return ExitCode::FAILURE;
        }
    };
    let watched = Arc::clone(&session);
    std::thread::spawn(move || {
        let event = inbound.watch(&watched);
        // Nothing but local reading is in progress: ending the process is safe.
        if event == HostEvent::Violation || !watched.is_closed() {
            std::process::exit(1);
        }
    });
    let timed = Arc::clone(&session);
    std::thread::spawn(move || {
        std::thread::sleep(left);
        // A host that stopped reading blocks every write, this commit included.
        let stuck = Arc::clone(&timed);
        std::thread::spawn(move || {
            std::thread::sleep(HARD_STOP);
            std::process::exit(i32::from(!stuck.is_committed()));
        });
        if timed.commit(CommitOutcome::Aborted).is_ok() {
            std::process::exit(0);
        }
    });
    match execute(&session, &run) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            // Refused when the deadline thread has committed in the meantime;
            // `fail` waits until that commit is written.
            if session.fail(code, message, false).is_err() && session.is_committed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
