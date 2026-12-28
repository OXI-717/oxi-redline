//! `redline-engine`: one binary for the proxy, load, TLS probe and watchdog.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Args, Parser, Subcommand, ValueEnum};
use redline_core::Contract;
use redline_core::contracts::CapabilityState::{Available, ContractOnly};
use redline_core::contracts::{NetworkProfile, TargetManifest, capability};
use redline_core::handshake::Provider;
use redline_core::readiness::Readiness;
use redline_engine::proxy::{ProxyConfig, ServerOptions, start_proxy};
use redline_engine::scope_gate::{TargetGate, now_instant};
use redline_engine::tls_probe::run_cli as run_tls_probe;
use redline_engine::watchdog::{WatchdogConfig, run_watchdog_until};
use serde::Serialize;

const NAME: &str = "redline-engine";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT_BYTES: u64 = 1024 * 1024;
const EXIT_ABORTED: u8 = 4;

const PROVIDER: Provider<'static> = Provider {
    name: NAME,
    version: VERSION,
    capabilities: &[
        (capability::HANDSHAKE, Available),
        (capability::PROXY_DAST_PASSTHROUGH, Available),
        (capability::PROXY_DAST_MITM, Available),
        (capability::PROXY_LOAD, Available),
        (capability::LOAD_HTTP2, ContractOnly),
        (capability::LOAD_WEBSOCKET, ContractOnly),
        (capability::TLS_PROBE, Available),
        (capability::WATCHDOG, Available),
    ],
};

#[derive(Parser)]
#[command(name = NAME, version, about = "Network engine of oxi-redline")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Announce the protocol version and capabilities as one NDJSON line.
    Hello {
        /// Read a hello message from stdin and answer it.
        #[arg(long)]
        stdio: bool,
    },
    /// Scope-gated egress proxy.
    Proxy(ProxyArgs),
    /// Load generator.
    Load(LoadArgs),
    /// Direct certificate and cipher audit.
    TlsProbe(TlsProbeArgs),
    /// Kill switch and out-of-band health checks.
    Watchdog(WatchdogArgs),
}

#[derive(Args)]
struct ManifestArg {
    /// Human-approved target manifest (JSON).
    #[arg(long, value_name = "FILE")]
    manifest: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum Profile {
    DastPassthrough,
    DastMitm,
    Load,
}

impl From<Profile> for NetworkProfile {
    fn from(profile: Profile) -> Self {
        match profile {
            Profile::DastPassthrough => Self::DastPassthrough,
            Profile::DastMitm => Self::DastMitm,
            Profile::Load => Self::Load,
        }
    }
}

#[derive(Args)]
struct ProxyArgs {
    #[command(flatten)]
    manifest: ManifestArg,
    #[arg(long, value_enum, default_value = "dast-passthrough")]
    profile: Profile,
    /// Listening address. Only loopback is accepted.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// Run identifier carried in `X-Oxi-Redline-Run`.
    #[arg(long, default_value = "run_00000000")]
    run_id: String,
    /// Unix control socket for pings and the kill-switch.
    #[arg(long, value_name = "PATH")]
    control_socket: Option<PathBuf>,
    /// Write the ephemeral CA certificate (PEM) of `dast-mitm` here.
    #[arg(long, value_name = "PATH")]
    ca_file: Option<PathBuf>,
}

#[derive(Args)]
struct LoadArgs {
    #[command(flatten)]
    manifest: ManifestArg,
    /// Load scenario (YAML).
    #[arg(long, value_name = "FILE")]
    scenario: PathBuf,
    /// Address of a running proxy in the load profile.
    #[arg(long)]
    proxy: SocketAddr,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=100_000))]
    virtual_users: u32,
}

#[derive(Args)]
struct TlsProbeArgs {
    #[command(flatten)]
    manifest: ManifestArg,
    /// Host exactly as listed in the manifest.
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
    port: u16,
}

#[derive(Args)]
struct WatchdogArgs {
    #[command(flatten)]
    manifest: ManifestArg,
    /// Hard stop deadline.
    #[arg(long, default_value_t = 1_000, value_parser = clap::value_parser!(u32).range(100..=1_000))]
    stop_within_ms: u32,
    /// Consecutive missed health checks before the stop.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=100))]
    max_misses: u32,
    /// Unix control socket of the proxy.
    #[arg(long, value_name = "PATH")]
    control_socket: Option<PathBuf>,
    /// Program to supervise; started from an argument list, never a shell.
    #[arg(long, value_name = "PATH")]
    supervise_program: Option<PathBuf>,
    /// One argument of the supervised program.
    #[arg(long = "supervise-arg", value_name = "ARG", allow_hyphen_values = true)]
    supervise_args: Vec<String>,
    /// Watch an existing process id.
    #[arg(long)]
    pid: Option<u32>,
    /// Health check interval.
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u32).range(10..=1_000))]
    health_interval_ms: u32,
    /// Send the kill-switch to the control socket and exit.
    #[arg(long)]
    send_kill: bool,
}

#[derive(Serialize)]
struct LoadAccepted {
    target_id: String,
    proxy: SocketAddr,
    virtual_users: u32,
}

fn read_bounded(path: &Path) -> Result<String, String> {
    let mut text = String::new();
    let file = std::fs::File::open(path).map_err(|error| format!("cannot open file: {error}"))?;
    let read = file
        .take(MAX_INPUT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|error| format!("cannot read file: {error}"))?;
    if read as u64 > MAX_INPUT_BYTES {
        return Err(format!("file exceeds {MAX_INPUT_BYTES} bytes"));
    }
    Ok(text)
}

/// Loads a manifest and builds its address policy, so that a forbidden scope is
/// refused before anything else happens.
fn load_manifest(argument: &ManifestArg) -> Result<TargetManifest, String> {
    let text = read_bounded(&argument.manifest).map_err(|error| format!("manifest: {error}"))?;
    let manifest =
        TargetManifest::from_json(&text).map_err(|error| format!("manifest: {error}"))?;
    manifest
        .scope_policy()
        .map_err(|error| format!("scope: {error}"))?;
    Ok(manifest)
}

fn require(condition: bool, message: &str) -> Result<(), String> {
    condition.then_some(()).ok_or_else(|| message.to_owned())
}

fn write_line<T: Serialize>(value: &T) -> Result<(), String> {
    let mut line = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    line.push(b'\n');
    std::io::stdout()
        .lock()
        .write_all(&line)
        .and_then(|()| std::io::stdout().lock().flush())
        .map_err(|error| format!("write failed: {error}"))
}

fn rejected(command: &'static str, reason: String) -> ExitCode {
    let readiness = Readiness::<()>::rejected(NAME, VERSION, command, reason);
    let code = readiness.exit_code();
    match redline_core::encode_frame(&readiness) {
        Ok(line) if std::io::stdout().lock().write_all(&line).is_ok() => ExitCode::from(code),
        _ => ExitCode::FAILURE,
    }
}

fn load(args: &LoadArgs) -> Result<LoadAccepted, String> {
    let manifest = load_manifest(&args.manifest)?;
    let gate = TargetGate::new(manifest.clone()).map_err(|error| error.to_string())?;
    gate.check_window(now_instant())
        .map_err(|error| error.to_string())?;
    require(
        manifest.network_profile == NetworkProfile::Load,
        "the manifest does not allow the load profile",
    )?;
    require(
        args.virtual_users <= manifest.max_concurrency,
        "virtual_users exceeds max_concurrency of the manifest",
    )?;
    require(args.proxy.ip().is_loopback(), "proxy must be loopback")?;
    read_bounded(&args.scenario).map_err(|error| format!("scenario: {error}"))?;
    Ok(LoadAccepted {
        target_id: manifest.target_id,
        proxy: args.proxy,
        virtual_users: args.virtual_users,
    })
}

fn load_command(args: &LoadArgs) -> ExitCode {
    let readiness = match load(args) {
        Ok(arguments) => Readiness::contract_only(NAME, VERSION, "load", arguments),
        Err(reason) => Readiness::rejected(NAME, VERSION, "load", reason),
    };
    let code = readiness.exit_code();
    match redline_core::encode_frame(&readiness) {
        Ok(line) if std::io::stdout().lock().write_all(&line).is_ok() => ExitCode::from(code),
        _ => ExitCode::FAILURE,
    }
}

fn proxy_command(args: &ProxyArgs) -> ExitCode {
    let manifest = match load_manifest(&args.manifest) {
        Ok(manifest) => manifest,
        Err(reason) => return rejected("proxy", reason),
    };
    let profile = NetworkProfile::from(args.profile);
    if let Err(reason) = require(
        profile == manifest.network_profile,
        "the profile differs from network_profile of the manifest",
    )
    .and_then(|()| require(args.listen.ip().is_loopback(), "listen must be loopback"))
    {
        return rejected("proxy", reason);
    }
    let target_id = manifest.target_id.clone();
    let config = ProxyConfig {
        manifest,
        listen: args.listen,
        run_id: args.run_id.clone(),
        control_socket: args.control_socket.clone(),
        ca_file: args.ca_file.clone(),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return rejected("proxy", format!("runtime: {error}")),
    };
    runtime.block_on(async move {
        let proxy = match start_proxy(config, ServerOptions::production()).await {
            Ok(proxy) => proxy,
            Err(reason) => return rejected("proxy", reason),
        };
        if let Err(error) = write_line(&proxy.ready) {
            eprintln!("{NAME}: {error}");
            return ExitCode::FAILURE;
        }
        let outcome = proxy.wait_with_signals().await;
        let message = redline_engine::proxy::OutcomeMessage {
            schema_version: redline_core::SCHEMA_VERSION,
            component: NAME,
            version: VERSION,
            command: "proxy",
            state: if outcome.aborted {
                "aborted"
            } else {
                "stopped"
            },
            target_id,
            profile,
            run_id: args.run_id.clone(),
            reason: outcome.reason.clone(),
        };
        let _ = write_line(&message);
        if outcome.aborted {
            ExitCode::from(EXIT_ABORTED)
        } else {
            ExitCode::SUCCESS
        }
    })
}

fn tls_probe_command(args: &TlsProbeArgs) -> ExitCode {
    let manifest = match load_manifest(&args.manifest) {
        Ok(manifest) => manifest,
        Err(reason) => return rejected("tls-probe", reason),
    };
    if let Err(reason) = require(
        !args.host.starts_with("*.") && manifest.allowed_hosts.contains(&args.host),
        "host is not listed in the manifest",
    )
    .and_then(|()| {
        require(
            manifest.allowed_ports.contains(&args.port),
            "port is not listed in the manifest",
        )
    }) {
        return rejected("tls-probe", reason);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return rejected("tls-probe", format!("runtime: {error}")),
    };
    let report = runtime.block_on(run_tls_probe(manifest, &args.host, args.port));
    match report {
        Ok(report) => {
            if let Err(error) = write_line(&report) {
                eprintln!("{NAME}: {error}");
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(reason) => rejected("tls-probe", reason),
    }
}

/// A flag that SIGTERM, SIGINT and SIGHUP set, so the watchdog can stop what it
/// supervises before it exits. The handlers are installed before it returns.
fn termination_flag() -> Result<Arc<AtomicBool>, String> {
    use tokio::signal::unix::{SignalKind, signal};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("runtime: {error}"))?;
    let guard = runtime.enter();
    let install = |kind| signal(kind).map_err(|error| format!("signal handler: {error}"));
    let mut terminate = install(SignalKind::terminate())?;
    let mut interrupt = install(SignalKind::interrupt())?;
    let mut hangup = install(SignalKind::hangup())?;
    drop(guard);
    let flag = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&flag);
    std::thread::spawn(move || {
        runtime.block_on(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
                _ = hangup.recv() => {}
            }
        });
        seen.store(true, Ordering::SeqCst);
    });
    Ok(flag)
}

fn watchdog_command(args: &WatchdogArgs) -> ExitCode {
    let manifest = match load_manifest(&args.manifest) {
        Ok(manifest) => manifest,
        Err(reason) => return rejected("watchdog", reason),
    };
    let control_socket = match &args.control_socket {
        Some(path) => path.clone(),
        None => return rejected("watchdog", "watchdog needs --control-socket".to_owned()),
    };
    let config = WatchdogConfig {
        manifest,
        control_socket,
        supervise_program: args.supervise_program.clone(),
        supervise_args: args.supervise_args.clone(),
        pid: args.pid,
        stop_within_ms: args.stop_within_ms,
        max_misses: args.max_misses,
        health_interval_ms: args.health_interval_ms,
        send_kill: args.send_kill,
    };
    let terminate = match termination_flag() {
        Ok(flag) => flag,
        Err(reason) => return rejected("watchdog", reason),
    };
    match run_watchdog_until(&config, &terminate) {
        Ok(outcome) => {
            if let Err(error) = write_line(&outcome) {
                eprintln!("{NAME}: {error}");
                return ExitCode::FAILURE;
            }
            if outcome.aborted && outcome.state == "aborted" {
                ExitCode::from(EXIT_ABORTED)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(reason) => rejected("watchdog", reason),
    }
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Hello { stdio } => match PROVIDER.run_hello(stdio) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(error) => {
                eprintln!("{NAME}: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Proxy(args) => proxy_command(&args),
        Command::Load(args) => load_command(&args),
        Command::TlsProbe(args) => tls_probe_command(&args),
        Command::Watchdog(args) => watchdog_command(&args),
    }
}
