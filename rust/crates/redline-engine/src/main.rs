//! `redline-engine`: one binary for the proxy, load, TLS probe and watchdog.
//!
//! In this release `hello` is complete. The other subcommands freeze their
//! interface: they validate every argument, including the scope of the target
//! manifest, and answer with a structured status and a non-zero exit code.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use redline_core::Contract;
use redline_core::contracts::CapabilityState::{Available, ContractOnly};
use redline_core::contracts::{Level, NetworkProfile, TargetManifest, capability};
use redline_core::handshake::Provider;
use redline_core::readiness::Readiness;
use serde::Serialize;

const NAME: &str = "redline-engine";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_INPUT_BYTES: u64 = 1024 * 1024;

const PROVIDER: Provider<'static> = Provider {
    name: NAME,
    version: VERSION,
    capabilities: &[
        (capability::HANDSHAKE, Available),
        (capability::PROXY_DAST_PASSTHROUGH, ContractOnly),
        (capability::PROXY_DAST_MITM, ContractOnly),
        (capability::PROXY_LOAD, ContractOnly),
        (capability::LOAD_HTTP2, ContractOnly),
        (capability::LOAD_WEBSOCKET, ContractOnly),
        (capability::TLS_PROBE, ContractOnly),
        (capability::WATCHDOG, ContractOnly),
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
    #[arg(long, value_enum)]
    profile: Profile,
    /// Listening address. Only loopback is accepted.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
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
}

#[derive(Serialize)]
#[serde(untagged)]
enum Accepted {
    Proxy {
        target_id: String,
        profile: NetworkProfile,
        listen: SocketAddr,
    },
    Load {
        target_id: String,
        proxy: SocketAddr,
        virtual_users: u32,
    },
    TlsProbe {
        target_id: String,
        host: String,
        port: u16,
    },
    Watchdog {
        target_id: String,
        stop_within_ms: u32,
        max_misses: u32,
    },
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

fn proxy(args: &ProxyArgs) -> Result<Accepted, String> {
    let manifest = load_manifest(&args.manifest)?;
    let profile = NetworkProfile::from(args.profile);
    require(
        profile == manifest.network_profile,
        "the profile differs from network_profile of the manifest",
    )?;
    require(
        profile != NetworkProfile::DastMitm || manifest.max_level >= Level::L2,
        "dast-mitm needs level L2 or higher",
    )?;
    require(args.listen.ip().is_loopback(), "listen must be loopback")?;
    Ok(Accepted::Proxy {
        target_id: manifest.target_id,
        profile,
        listen: args.listen,
    })
}

fn load(args: &LoadArgs) -> Result<Accepted, String> {
    let manifest = load_manifest(&args.manifest)?;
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
    Ok(Accepted::Load {
        target_id: manifest.target_id,
        proxy: args.proxy,
        virtual_users: args.virtual_users,
    })
}

fn tls_probe(args: &TlsProbeArgs) -> Result<Accepted, String> {
    let manifest = load_manifest(&args.manifest)?;
    require(
        !args.host.starts_with("*.") && manifest.allowed_hosts.contains(&args.host),
        "host is not listed in the manifest",
    )?;
    require(
        manifest.allowed_ports.contains(&args.port),
        "port is not listed in the manifest",
    )?;
    Ok(Accepted::TlsProbe {
        target_id: manifest.target_id,
        host: args.host.clone(),
        port: args.port,
    })
}

fn watchdog(args: &WatchdogArgs) -> Result<Accepted, String> {
    let manifest = load_manifest(&args.manifest)?;
    Ok(Accepted::Watchdog {
        target_id: manifest.target_id,
        stop_within_ms: args.stop_within_ms,
        max_misses: args.max_misses,
    })
}

fn report(command: &'static str, result: Result<Accepted, String>) -> ExitCode {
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
        Command::Proxy(args) => report("proxy", proxy(&args)),
        Command::Load(args) => report("load", load(&args)),
        Command::TlsProbe(args) => report("tls-probe", tls_probe(&args)),
        Command::Watchdog(args) => report("watchdog", watchdog(&args)),
    }
}
