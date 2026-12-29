//! Test rig of `serve --stdio` for targets on loopback, used by the live tests.
//!
//! The released `redline-engine` refuses loopback on every contour. This example
//! runs the same session code with that one rule relaxed. It is built only with
//! the `lab-loopback` feature, which no released binary enables.
//!
//! `lab-engine serve --stdio --lab-host <name> [--lab-root <PEM file>]`

use std::future::Future;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use redline_engine::proxy::{HostResolver, SystemResolver};
use redline_engine::serve::{self, Lab, Options};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

/// The named hosts live on loopback; every other name resolves as usual.
struct LabResolver(Vec<String>);

impl HostResolver for LabResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        if self.0.iter().any(|name| name == host) {
            return Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) });
        }
        Box::pin(async move { SystemResolver.resolve(host, port).await })
    }
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Lab, String> {
    if (args.next().as_deref(), args.next().as_deref()) != (Some("serve"), Some("--stdio")) {
        return Err(
            "usage: lab-engine serve --stdio [--lab-host <name>] [--lab-root <file>]".into(),
        );
    }
    let mut hosts = Vec::new();
    let mut roots = Vec::new();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or("a flag needs a value")?;
        match flag.as_str() {
            "--lab-host" => hosts.push(value),
            "--lab-root" => roots
                .push(CertificateDer::from_pem_file(&value).map_err(|error| error.to_string())?),
            _ => return Err("unknown argument".into()),
        }
    }
    Ok(Lab {
        resolver: Arc::new(LabResolver(hosts)),
        roots,
    })
}

fn main() -> ExitCode {
    let lab = match parse(std::env::args().skip(1)) {
        Ok(lab) => lab,
        Err(error) => {
            eprintln!("lab-engine: {error}");
            return ExitCode::FAILURE;
        }
    };
    ExitCode::from(serve::run(
        BufReader::new(std::io::stdin()),
        Box::new(std::io::stdout()),
        Options {
            hard_stop: true,
            lab: Some(lab),
        },
    ))
}
