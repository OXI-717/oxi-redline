//! `outpost-agent`: a minimal read-only agent for closed networks.
//!
//! It opens no listening port and accepts no commands from outside. In this
//! release local restore and receiver checks are explicit opt-ins.

mod backup;
mod health;

use std::io::Write;
use std::process::ExitCode;

use redline_core::contracts::CapabilityState::{Available, ContractOnly};
use redline_core::contracts::capability;
use redline_core::handshake::Provider;
use redline_core::readiness::Readiness;

const NAME: &str = "outpost-agent";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE: &str = "Usage:
  outpost-agent hello [--stdio]
  outpost-agent check --module <name> [--module <name>]...
  outpost-agent check --module backups --restore-stdin
  outpost-agent self-test [--history-stdin]
  outpost-agent --version

Modules: baseline, active-directory, docker-user, backups, vulnerabilities, osquery";

const MODULES: &[&str] = &[
    "baseline",
    "active-directory",
    "docker-user",
    "backups",
    "vulnerabilities",
    "osquery",
];

const PROVIDER: Provider<'static> = Provider {
    name: NAME,
    version: VERSION,
    capabilities: &[
        (capability::HANDSHAKE, Available),
        (capability::OUTPOST_CHECK, ContractOnly),
        (capability::OUTPOST_SELF_TEST, ContractOnly),
    ],
};

fn modules(args: &[&str]) -> Result<Vec<String>, String> {
    let mut selected = Vec::new();
    let mut rest = args.iter();
    while let Some(flag) = rest.next() {
        if *flag != "--module" {
            return Err(format!("unknown argument {flag:?}"));
        }
        let name = rest.next().ok_or("--module needs a name")?;
        if !MODULES.contains(name) {
            return Err(format!("unknown module {name:?}"));
        }
        if selected.iter().any(|known| known == name) {
            return Err(format!("module {name:?} is listed twice"));
        }
        selected.push((*name).to_owned());
    }
    if selected.is_empty() {
        return Err("check needs at least one --module".to_owned());
    }
    Ok(selected)
}

fn report(command: &'static str, result: Result<Vec<String>, String>) -> ExitCode {
    let readiness = match result {
        Ok(arguments) => Readiness::contract_only(NAME, VERSION, command, arguments),
        Err(reason) => Readiness::rejected(NAME, VERSION, command, reason),
    };
    let code = readiness.exit_code();
    match redline_core::encode_frame(&readiness) {
        Ok(line) if std::io::stdout().lock().write_all(&line).is_ok() => ExitCode::from(code),
        _ => ExitCode::FAILURE,
    }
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
        let mut reader = redline_core::FrameReader::new(std::io::stdin().lock());
        let mut lines = Vec::new();
        while let Some(line) = reader.next_frame().map_err(|_| ())? {
            if line.len() > 512 || lines.len() >= 1025 {
                return Err(());
            }
            lines.push(line);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| ())?
            .as_secs();
        evaluate(&lines, now)
    };
    match run() {
        Ok((line, passed)) => {
            if writeln!(std::io::stdout().lock(), "{line}").is_err() || !passed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(()) => report(command, Err("invalid local input".into())),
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
        ["check", "--module", "backups", "--restore-stdin"] => local("check", backup::check),
        ["self-test", "--history-stdin"] => local("self-test", health::evaluate),
        ["check", rest @ ..] => report("check", modules(rest)),
        ["self-test"] => report("self-test", Ok(Vec::new())),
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
