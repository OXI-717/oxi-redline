//! `outpost-agent`: a minimal read-only agent for closed networks.
//!
//! It opens no listening port and accepts no commands from outside. Every
//! check consumes normalized evidence or a strictly read-only external tool.

mod active_directory;
mod adapter;
mod backup;
mod baseline;
mod docker_user;
mod health;
mod osquery;
mod report;
mod selftest;
mod serve;
mod sources;
mod tools;
mod trivy;
mod util;

use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use redline_core::contracts::CapabilityState::Available;
use redline_core::contracts::capability;
use redline_core::handshake::Provider;
use redline_core::readiness::Readiness;

use adapter::AdapterSpec;
use baseline::Snapshot;
use report::{ModuleReport, RuleResult, Status};

const NAME: &str = "outpost-agent";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "Usage:
  outpost-agent hello [--stdio]
  outpost-agent serve --stdio
  outpost-agent check --module <name> [--module <name>]...
  outpost-agent check --module backups --restore-stdin
  outpost-agent check --module <name> --adapter <name> --tool <path> [options]
  outpost-agent self-test [--cache-dir <absolute Trivy cache path>]
  outpost-agent self-test --environment-stdin
  outpost-agent self-test --history-stdin
  outpost-agent heartbeat --stdin
  outpost-agent --version

Modules: baseline, active-directory, docker-user, backups, vulnerabilities, osquery
Adapters:
  backups: pgbackrest (--target stanza), restic (--target repo --subset N/M),
           wal-g, dbatools (--tool powershell --script file --target instance)
  vulnerabilities: trivy (--target absolute path [--cache-dir absolute path])
  osquery: osquery
  baseline: openscap (--profile name --target datastream),
            hardeningkitty (--tool powershell --script file --target report file),
            lynis";

const MODULES: &[&str] = &[
    "baseline",
    "active-directory",
    "docker-user",
    "backups",
    "vulnerabilities",
    "osquery",
];

const MAX_INPUT_LINES: usize = 1025;
/// `collect-ad.ps1` prints one line per domain computer.
const MAX_DIRECTORY_INPUT_LINES: usize = 200_000;
const TOO_MANY_LINES: &str = "local input exceeds the line limit";
const MAX_INPUT_LINE_BYTES: usize = 512;
/// Aligned with the large tool-output bound: a Trivy JSON or OpenSCAP XML
/// report of a real host is far bigger than a few KiB.
const MAX_REPORT_BYTES: u64 = tools::MAX_TOOL_OUTPUT_LARGE as u64;

pub(crate) const PROVIDER: Provider<'static> = Provider {
    name: NAME,
    version: VERSION,
    capabilities: &[
        (capability::HANDSHAKE, Available),
        (capability::OUTPOST_CHECK, Available),
        (capability::OUTPOST_SELF_TEST, Available),
    ],
};

fn now_seconds() -> Result<u64, ()> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| ())
}

fn only_module(modules: &[String], name: &str) -> bool {
    modules.len() == 1 && modules.first().is_some_and(|module| module == name)
}

/// Reads all of standard input, or nothing: a bound that is exceeded refuses
/// the whole input.
fn read_lines(max_lines: usize) -> Result<Vec<String>, &'static str> {
    read_lines_from(std::io::stdin().lock(), max_lines)
}

fn read_lines_from(
    input: impl std::io::BufRead,
    max_lines: usize,
) -> Result<Vec<String>, &'static str> {
    let invalid = "invalid local input";
    let mut reader = redline_core::FrameReader::new(input);
    let mut lines = Vec::new();
    while let Some(line) = reader.next_frame().map_err(|_| invalid)? {
        if line.len() > MAX_INPUT_LINE_BYTES {
            return Err(invalid);
        }
        if lines.len() >= max_lines {
            return Err(TOO_MANY_LINES);
        }
        lines.push(line);
    }
    Ok(lines)
}

fn read_report(path: &str) -> Result<String, &'static str> {
    if path.is_empty() || path.contains(['\n', '\r', '\0']) {
        return Err("invalid report path");
    }
    let file = std::fs::File::open(Path::new(path)).map_err(|_| "cannot open report file")?;
    let mut text = String::new();
    let read = file
        .take(MAX_REPORT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read report file")?;
    if read as u64 > MAX_REPORT_BYTES {
        return Err("report file is too large");
    }
    Ok(text)
}

fn rejected(command: &'static str, reason: &str) -> ExitCode {
    let readiness: Readiness<()> = Readiness::rejected(NAME, VERSION, command, reason.to_owned());
    let code = readiness.exit_code();
    match redline_core::encode_frame(&readiness) {
        Ok(line) if std::io::stdout().lock().write_all(&line).is_ok() => ExitCode::from(code),
        _ => ExitCode::FAILURE,
    }
}

fn write_line(line: &str) -> bool {
    writeln!(std::io::stdout().lock(), "{line}").is_ok()
}

fn hello(stdio: bool) -> ExitCode {
    match PROVIDER.run_hello(stdio) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{NAME}: {error}");
            ExitCode::FAILURE
        }
    }
}

type Evaluator = fn(&[String], u64) -> Result<(String, bool), ()>;
fn local(command: &'static str, evaluate: Evaluator) -> ExitCode {
    let run = || {
        let lines = read_lines(MAX_INPUT_LINES).map_err(|_| ())?;
        let now = now_seconds()?;
        evaluate(&lines, now)
    };
    match run() {
        Ok((line, passed)) => {
            if !write_line(&line) || !passed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(()) => rejected(command, "invalid local input"),
    }
}

struct CheckArgs {
    modules: Vec<String>,
    restore_stdin: bool,
    adapter: Option<AdapterSpec>,
    api_kind: Option<String>,
    report: Option<String>,
}

fn parse_check_args(args: &[&str]) -> Result<CheckArgs, &'static str> {
    let mut modules: Vec<String> = Vec::new();
    let mut restore_stdin = false;
    let mut adapter_name: Option<String> = None;
    let mut tool: Option<String> = None;
    let mut target: Option<String> = None;
    let mut profile: Option<String> = None;
    let mut script: Option<String> = None;
    let mut subset: Option<String> = None;
    let mut cache_dir: Option<String> = None;
    let mut api_kind: Option<String> = None;
    let mut report: Option<String> = None;
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        match *flag {
            "--module" => {
                let name = rest.next().ok_or("--module needs a name")?;
                if !MODULES.contains(name) {
                    return Err("unknown module");
                }
                if modules.iter().any(|known| known == name) {
                    return Err("module is listed twice");
                }
                modules.push((*name).to_owned());
            }
            "--restore-stdin" => restore_stdin = true,
            "--adapter" => {
                if adapter_name.is_some() {
                    return Err("adapter is listed twice");
                }
                let name = rest.next().ok_or("--adapter needs a name")?;
                if name.is_empty() || !name.bytes().all(|c| c.is_ascii_lowercase() || c == b'-') {
                    return Err("invalid adapter name");
                }
                adapter_name = Some((*name).to_owned());
            }
            "--tool" => {
                if tool.is_some() {
                    return Err("--tool is listed twice");
                }
                tool = Some((*rest.next().ok_or("--tool needs a path")?).to_owned());
            }
            "--target" => {
                if target.is_some() {
                    return Err("--target is listed twice");
                }
                target = Some((*rest.next().ok_or("--target needs a value")?).to_owned());
            }
            "--profile" => {
                if profile.is_some() {
                    return Err("--profile is listed twice");
                }
                profile = Some((*rest.next().ok_or("--profile needs a value")?).to_owned());
            }
            "--script" => {
                if script.is_some() {
                    return Err("--script is listed twice");
                }
                script = Some((*rest.next().ok_or("--script needs a path")?).to_owned());
            }
            "--subset" => {
                if subset.is_some() {
                    return Err("--subset is listed twice");
                }
                subset = Some((*rest.next().ok_or("--subset needs a value")?).to_owned());
            }
            "--cache-dir" => {
                if cache_dir.is_some() {
                    return Err("--cache-dir is listed twice");
                }
                cache_dir = Some((*rest.next().ok_or("--cache-dir needs a path")?).to_owned());
            }
            "--api-kind" => {
                let kind = rest.next().ok_or("--api-kind needs a value")?;
                if !matches!(*kind, "wazuh" | "fleet") {
                    return Err("unknown API kind");
                }
                api_kind = Some((*kind).to_owned());
            }
            "--report" => {
                if report.is_some() {
                    return Err("--report is listed twice");
                }
                report = Some((*rest.next().ok_or("--report needs a path")?).to_owned());
            }
            _ => return Err("unknown argument"),
        }
    }
    if modules.is_empty() {
        return Err("check needs at least one --module");
    }
    let adapter = match adapter_name {
        Some(name) => {
            if restore_stdin {
                return Err("--restore-stdin cannot be combined with --adapter");
            }
            if api_kind.is_some() || report.is_some() {
                return Err("--adapter cannot be combined with --report or --api-kind");
            }
            Some(AdapterSpec {
                name,
                tool: tool.ok_or("--adapter needs --tool")?,
                target,
                profile,
                script,
                subset,
                cache_dir,
            })
        }
        None => {
            if tool.is_some()
                || target.is_some()
                || profile.is_some()
                || script.is_some()
                || subset.is_some()
                || cache_dir.is_some()
            {
                return Err("adapter options need --adapter");
            }
            None
        }
    };
    if restore_stdin
        && (!only_module(&modules, "backups")
            || adapter.is_some()
            || api_kind.is_some()
            || report.is_some())
    {
        return Err("--restore-stdin needs only --module backups");
    }
    if api_kind.is_some() && !only_module(&modules, "baseline") {
        return Err("--api-kind needs --module baseline");
    }
    if api_kind.is_some() && report.is_none() {
        return Err("--api-kind needs --report");
    }
    if report.is_some() && adapter.is_some() {
        return Err("--report cannot be combined with --adapter");
    }
    if report.is_some() && api_kind.is_none() && !only_module(&modules, "vulnerabilities") {
        return Err("--report needs vulnerabilities or --api-kind");
    }
    if adapter.is_some() && modules.len() != 1 {
        return Err("--adapter needs exactly one --module");
    }
    Ok(CheckArgs {
        modules,
        restore_stdin,
        adapter,
        api_kind,
        report,
    })
}

fn adapter_failure_report(
    module: &str,
    failure: adapter::AdapterFailure,
    now: u64,
) -> Result<ModuleReport, &'static str> {
    match failure.status() {
        None => Err("adapter options rejected"),
        Some((status, reason)) => Ok(ModuleReport::short(module, now, status, reason)),
    }
}

/// Shared `ref` and `obs` results of an input that carries nothing else.
fn snapshot_results(lines: &[String], now: u64) -> Result<Vec<RuleResult>, &'static str> {
    let mut snapshot = Snapshot::new();
    for line in lines {
        if !snapshot.feed(line).map_err(|()| "invalid evidence input")? {
            return Err("invalid evidence input");
        }
    }
    Ok(snapshot.evaluate(now))
}

/// Line kinds that only the agent or the report file may produce in this run.
/// Accepting them on stdin would let an unobserved tool or an unproven scan
/// pass.
fn agent_only_lines(args: &CheckArgs) -> &'static [&'static str] {
    match &args.adapter {
        Some(spec) if spec.name == "trivy" => &["tool_observed", "finding"],
        _ if args.report.is_some() && args.api_kind.is_none() => &["finding"],
        _ => &[],
    }
}

fn evaluate_module(
    module: &str,
    args: &CheckArgs,
    lines: &[String],
    now: u64,
) -> Result<ModuleReport, &'static str> {
    let mut lines = lines.to_vec();
    let agent_only = agent_only_lines(args);
    if lines.iter().any(|line| {
        line.split_ascii_whitespace()
            .next()
            .is_some_and(|kind| agent_only.contains(&kind))
    }) {
        return Err("invalid evidence input");
    }
    if let Some(spec) = &args.adapter {
        match module {
            "backups" => {
                let snapshot = snapshot_results(&lines, now)?;
                let mut results = match adapter::run_backup(spec, now) {
                    Ok(report) => report.results,
                    Err(failure) => adapter_failure_report(module, failure, now)?.results,
                };
                results.extend(snapshot);
                return Ok(ModuleReport::from_results(module, now, results));
            }
            _ => match adapter::run_evidence(module, spec) {
                Ok(extra) => lines.extend(extra),
                Err(failure) => {
                    // The failed tool stays the headline, but whatever already
                    // fails on stdin evidence alone is never hidden by it.
                    let mut results = adapter_failure_report(module, failure, now)?.results;
                    results.extend(
                        check_module(module, args, &lines, now)?
                            .results
                            .into_iter()
                            .filter(|entry| entry.status == Status::Fail),
                    );
                    return Ok(ModuleReport::from_results(module, now, results));
                }
            },
        }
    }
    check_module(module, args, &lines, now)
}

fn check_module(
    module: &str,
    args: &CheckArgs,
    lines: &[String],
    now: u64,
) -> Result<ModuleReport, &'static str> {
    let mut lines = lines.to_vec();
    match module {
        "baseline" => {
            let api = match (&args.api_kind, &args.report) {
                (Some(kind), Some(path)) => {
                    let text = read_report(path)?;
                    Some((kind.as_str(), text))
                }
                _ => None,
            };
            let api_ref = api.as_ref().map(|(kind, text)| (*kind, text.as_str()));
            sources::check(&lines, now, api_ref).map_err(|()| "invalid evidence input")
        }
        "active-directory" => {
            active_directory::check(&lines, now).map_err(|()| "invalid evidence input")
        }
        "docker-user" => docker_user::check(&lines, now).map_err(|()| "invalid evidence input"),
        "vulnerabilities" => {
            if let Some(path) = &args.report {
                let text = read_report(path)?;
                let extra = trivy::report_evidence(&text).map_err(|()| "invalid Trivy report")?;
                lines.extend(extra);
            }
            trivy::check(&lines, now).map_err(|()| "invalid evidence input")
        }
        "osquery" => osquery::check(&lines, now).map_err(|()| "invalid evidence input"),
        "backups" => Err("backups needs --restore-stdin or --adapter"),
        _ => Err("unknown module"),
    }
}

type RoutedEvidence = (Vec<String>, std::collections::BTreeMap<String, Vec<String>>);

fn split_evidence(modules: &[String], lines: Vec<String>) -> Result<RoutedEvidence, &'static str> {
    let mut shared = Vec::new();
    let mut per_module: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut current: Option<String> = None;
    let mut saw_header = false;
    for line in lines {
        let tokens: Vec<_> = line.split_ascii_whitespace().collect();
        if let ["module", name] = tokens.as_slice() {
            if !modules.iter().any(|module| module == name) {
                return Err("module section is not selected");
            }
            current = Some((*name).to_owned());
            saw_header = true;
            continue;
        }
        if matches!(tokens.first().copied(), Some("ref" | "obs")) {
            shared.push(line);
        } else if let Some(module) = &current {
            per_module.entry(module.clone()).or_default().push(line);
        } else if modules.len() == 1 {
            per_module.entry(modules[0].clone()).or_default().push(line);
        } else if saw_header {
            return Err("evidence line outside a module section");
        } else {
            return Err("multiple modules need module sections");
        }
    }
    Ok((shared, per_module))
}

fn run_check(args: &[&str]) -> ExitCode {
    let Ok(parsed) = parse_check_args(args) else {
        return rejected("check", "invalid check arguments");
    };
    if parsed.restore_stdin {
        return local("check", backup::check);
    }
    let run = || -> Result<Vec<ModuleReport>, &'static str> {
        let directory = parsed.modules.iter().any(|name| name == "active-directory");
        let lines = read_lines(if directory {
            MAX_DIRECTORY_INPUT_LINES
        } else {
            MAX_INPUT_LINES
        })?;
        let now = now_seconds().map_err(|()| "invalid local input")?;
        let (shared, per_module) = split_evidence(&parsed.modules, lines)?;
        let mut reports = Vec::new();
        for module in &parsed.modules {
            let mut module_lines = shared.clone();
            if let Some(lines) = per_module.get(module) {
                module_lines.extend(lines.iter().cloned());
            }
            if module != "active-directory" && module_lines.len() > MAX_INPUT_LINES {
                return Err(TOO_MANY_LINES);
            }
            reports.push(evaluate_module(module, &parsed, &module_lines, now)?);
        }
        Ok(reports)
    };
    match run() {
        Ok(reports) => {
            let mut passed = true;
            for report in &reports {
                let Ok(json) = report.to_json() else {
                    return ExitCode::FAILURE;
                };
                if !write_line(&json) {
                    return ExitCode::FAILURE;
                }
                passed &= report.is_pass();
            }
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(reason) => rejected("check", reason),
    }
}

fn run_self_test(args: &[&str]) -> ExitCode {
    let local_probes = |cache_dir: Option<&str>| match selftest::check(
        None,
        cache_dir,
        now_seconds().unwrap_or(0),
    ) {
        Ok(report) => emit_report(&report),
        Err(()) => rejected("self-test", "invalid local input"),
    };
    match args {
        [] => local_probes(None),
        ["--cache-dir", directory] if tools::valid_absolute_path(directory) => {
            local_probes(Some(directory))
        }
        ["--environment-stdin"] => {
            let run = || {
                let lines = read_lines(MAX_INPUT_LINES).map_err(|_| ())?;
                let now = now_seconds()?;
                selftest::check(Some(&lines), None, now)
            };
            match run() {
                Ok(report) => emit_report(&report),
                Err(()) => rejected("self-test", "invalid local input"),
            }
        }
        ["--history-stdin"] => local("self-test", health::evaluate),
        _ => rejected("self-test", "invalid self-test arguments"),
    }
}

fn emit_report(report: &ModuleReport) -> ExitCode {
    let Ok(json) = report.to_json() else {
        return ExitCode::FAILURE;
    };
    if !write_line(&json) {
        return ExitCode::FAILURE;
    }
    if report.is_pass() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["hello"] => hello(false),
        ["hello", "--stdio"] => hello(true),
        ["serve", "--stdio"] => serve::run(),
        ["check", rest @ ..] => run_check(rest),
        ["self-test", rest @ ..] => run_self_test(rest),
        ["heartbeat", "--stdin"] => local("heartbeat", health::heartbeat),
        ["--version"] => {
            println!("{NAME} {VERSION}");
            ExitCode::SUCCESS
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(redline_core::readiness::EXIT_REJECTED)
        }
    }
}
