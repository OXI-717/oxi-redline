//! Scope gate: target manifest, ownership proof and address policy.
//!
//! Every connection of the proxy, the TLS probe and the watchdog passes the
//! gate first. The gate is intentionally synchronous for ownership checks: it
//! runs before a listening socket exists and can be re-run periodically.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use redline_core::contracts::{
    Contour, Contract, Level, NetworkProfile, OwnershipCheck, OwnershipMethod, TargetManifest,
};
use redline_core::net::{ScopeError, ScopePolicy, parse_ip};
use redline_core::sha256_hex;
use redline_core::time::{UtcInstant, parse_utc};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Longest lifetime of an ownership check.
pub const PROOF_TTL_SECONDS: i64 = 24 * 60 * 60;
/// How often the proxy re-checks ownership while it runs.
pub const OWNERSHIP_RECHECK_SECONDS: u64 = 300;
const MAX_PROOF_BODY_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 5;

/// Shared hosting and CDN domains. A target on one of these needs an explicit
/// pinned-IP ownership check; a DNS TXT record alone never opens them.
const SHARED_HOSTING_SUFFIXES: &[&str] = &[
    "cloudflare.net",
    "cloudfront.net",
    "akamaiedge.net",
    "fastly.net",
    "amazonaws.com",
    "azurewebsites.net",
    "azureedge.net",
    "googleusercontent.com",
    "googleapis.com",
    "herokuapp.com",
    "vercel.app",
    "netlify.app",
    "github.io",
    "pages.dev",
    "workers.dev",
    "digitaloceanspaces.com",
    "b-cdn.net",
    "cdn77.org",
    "stackpathdns.com",
    "wpengine.com",
    "shopify.com",
    "myshopify.com",
];

#[derive(Debug)]
pub enum GateError {
    Contract(String),
    Scope(ScopeError),
    HostNotAllowed(String),
    PortNotAllowed(u16),
    MethodNotAllowed(String),
    PathExcluded(String),
    PathNotCanonical(String),
    SharedHostingBlocked(String),
    InvalidAuthority(String),
    Ownership(String),
    Dns(String),
    Network(String),
    Window(String),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(reason) => write!(f, "invalid manifest: {reason}"),
            Self::Scope(error) => write!(f, "scope: {error}"),
            Self::HostNotAllowed(host) => write!(f, "host {host} is not listed in the manifest"),
            Self::PortNotAllowed(port) => write!(f, "port {port} is not listed in the manifest"),
            Self::MethodNotAllowed(method) => {
                write!(f, "method {method} is not listed in the manifest")
            }
            Self::PathExcluded(path) => write!(f, "path {path} is excluded by the manifest"),
            Self::PathNotCanonical(path) => write!(
                f,
                "path {path} is not in canonical origin-form and is refused"
            ),
            Self::SharedHostingBlocked(host) => {
                write!(f, "host {host} is shared hosting without a pinned-IP proof")
            }
            Self::InvalidAuthority(authority) => {
                write!(f, "invalid host:port authority {authority}")
            }
            Self::Ownership(reason) => write!(f, "ownership proof: {reason}"),
            Self::Dns(reason) => write!(f, "dns: {reason}"),
            Self::Network(reason) => write!(f, "network: {reason}"),
            Self::Window(reason) => write!(f, "run window: {reason}"),
        }
    }
}

impl std::error::Error for GateError {}

impl From<ScopeError> for GateError {
    fn from(error: ScopeError) -> Self {
        Self::Scope(error)
    }
}

/// Parses `host:port` strictly: no userinfo, no path, no zone, no leading zeros.
pub fn parse_authority(authority: &str) -> Result<(String, u16), GateError> {
    let invalid = || GateError::InvalidAuthority(authority.to_owned());
    if authority.is_empty()
        || authority.len() > 300
        || authority.contains(['@', '/', '\\', ' ', '\t', '\r', '\n', '#', '?'])
    {
        return Err(invalid());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inner, tail) = rest.split_once(']').ok_or_else(invalid)?;
        let port = tail.strip_prefix(':').ok_or_else(invalid)?;
        (inner.to_owned(), port)
    } else {
        let (host, port) = authority.rsplit_once(':').ok_or_else(invalid)?;
        if host.contains(':') {
            return Err(invalid());
        }
        (host.to_owned(), port)
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b':'))
    {
        return Err(invalid());
    }
    if port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || (port.len() > 1 && port.starts_with('0'))
    {
        return Err(invalid());
    }
    let port: u16 = port.parse().map_err(|_| invalid())?;
    if port == 0 {
        return Err(invalid());
    }
    Ok((host.to_ascii_lowercase(), port))
}

/// Parses a `Host` header value: host and optional port.
pub fn parse_host_header(value: &str) -> Result<(String, Option<u16>), GateError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(GateError::InvalidAuthority(String::new()));
    }
    if value.contains(':') && !value.starts_with('[') {
        // Either host:port or an IPv6 literal.
        if value.matches(':').count() == 1 {
            let (host, port) = value
                .rsplit_once(':')
                .ok_or_else(|| GateError::InvalidAuthority(value.to_owned()))?;
            if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(GateError::InvalidAuthority(value.to_owned()));
            }
            let port: u16 = port
                .parse()
                .map_err(|_| GateError::InvalidAuthority(value.to_owned()))?;
            if port == 0 {
                return Err(GateError::InvalidAuthority(value.to_owned()));
            }
            return Ok((host.to_ascii_lowercase(), Some(port)));
        }
    }
    Ok((value.to_ascii_lowercase(), None))
}

fn is_shared_hosting(host: &str) -> bool {
    SHARED_HOSTING_SUFFIXES
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
}

/// A single ownership check of the manifest, verified against the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsReply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpsReply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn header_count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .count()
    }
}

/// Network operations of the ownership check. Tests provide a deterministic
/// implementation; production uses [`NetworkVerifier`].
pub trait OwnershipVerifier {
    fn resolve(&mut self, host: &str) -> Result<Vec<IpAddr>, String>;
    fn lookup_txt(&mut self, name: &str) -> Result<Vec<String>, String>;
    fn fetch_https(
        &mut self,
        host: &str,
        ip: IpAddr,
        port: u16,
        path: &str,
    ) -> Result<HttpsReply, String>;
}

/// The target gate of one run.
#[derive(Clone, Debug)]
pub struct TargetGate {
    manifest: TargetManifest,
    policy: ScopePolicy,
    /// `excluded_paths` in the canonical form requests are compared in (B6).
    excluded: Vec<String>,
    #[cfg(any(test, feature = "lab-loopback"))]
    test_allow_loopback: bool,
}

impl TargetGate {
    pub fn new(manifest: TargetManifest) -> Result<Self, GateError> {
        manifest
            .validate()
            .map_err(|error| GateError::Contract(error.to_string()))?;
        let policy = manifest.scope_policy()?;
        // B7: without the list of its own addresses the runner cannot protect
        // itself, so a failed enumeration refuses the run.
        let policy = policy.deny_runner_addresses(runner_addresses().map_err(GateError::Network)?);
        let excluded = manifest
            .excluded_paths
            .iter()
            .map(|entry| canonical_excluded(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let active = manifest.max_level >= Level::L2
            || manifest.network_profile == NetworkProfile::Load
            || matches!(
                manifest.contour,
                Contour::InternalContour | Contour::LocalLab
            );
        if active && manifest.allowed_ip_cidrs.is_empty() {
            return Err(GateError::Ownership(
                "active checks need allowed_ip_cidrs".to_owned(),
            ));
        }
        Ok(Self {
            manifest,
            policy,
            excluded,
            #[cfg(any(test, feature = "lab-loopback"))]
            test_allow_loopback: false,
        })
    }

    #[cfg(any(test, feature = "lab-loopback"))]
    pub(crate) fn allow_loopback_for_tests(&mut self) {
        self.test_allow_loopback = true;
    }

    pub fn manifest(&self) -> &TargetManifest {
        &self.manifest
    }

    /// Refuses to run before `window_utc.start` and after `window_utc.end`
    /// (B4): an expired window is a hard stop, not a hint.
    pub fn check_window(&self, now: UtcInstant) -> Result<(), GateError> {
        let start = parse_utc(&self.manifest.window_utc.start)
            .ok_or_else(|| GateError::Contract("invalid window_utc.start".to_owned()))?;
        let end = parse_utc(&self.manifest.window_utc.end)
            .ok_or_else(|| GateError::Contract("invalid window_utc.end".to_owned()))?;
        if now < start {
            return Err(GateError::Window(
                "the run window has not started yet".to_owned(),
            ));
        }
        if now >= end {
            return Err(GateError::Window("the run window has ended".to_owned()));
        }
        Ok(())
    }

    /// UTC second and reason of the next hard stop inside a running proxy:
    /// the end of the run window or the expiry of the earliest ownership
    /// proof, whichever comes first (B4).
    pub fn stop_deadline(&self) -> Option<(i64, &'static str)> {
        let end = parse_utc(&self.manifest.window_utc.end).map(|instant| instant.seconds)?;
        let earliest_expiry = self
            .manifest
            .ownership_proof
            .checks
            .iter()
            .filter_map(|check| parse_utc(&check.expires_at).map(|instant| instant.seconds))
            .min();
        Some(match earliest_expiry {
            Some(expiry) if expiry < end => (expiry, "ownership proof expired"),
            _ => (end, "run window ended"),
        })
    }

    pub fn policy(&self) -> &ScopePolicy {
        &self.policy
    }

    /// Checks an address right before the connection is made.
    pub fn check_ip(&self, address: IpAddr) -> Result<(), GateError> {
        #[cfg(any(test, feature = "lab-loopback"))]
        if self.test_allow_loopback && address.is_loopback() {
            return Ok(());
        }
        self.policy.check(address).map_err(GateError::from)
    }

    /// Checks every resolved address. A forbidden or foreign A record blocks
    /// the whole target, never only one of its addresses.
    pub fn check_resolved(&self, addresses: &[IpAddr]) -> Result<(), GateError> {
        if addresses.is_empty() {
            return Err(GateError::Dns("no addresses resolved".to_owned()));
        }
        for address in addresses {
            self.check_ip(*address)?;
        }
        Ok(())
    }

    pub fn host_allowed(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let listed = self
            .manifest
            .allowed_hosts
            .iter()
            .any(|entry| host_matches(entry, &host));
        if !listed {
            return false;
        }
        if is_shared_hosting(&host) {
            return self.has_pinned_ip_proof(&host);
        }
        true
    }

    fn has_pinned_ip_proof(&self, host: &str) -> bool {
        self.manifest.ownership_proof.checks.iter().any(|check| {
            check.method == OwnershipMethod::WellKnownPinnedIp
                && (check.subject.eq_ignore_ascii_case(host)
                    || host_matches(&check.subject.to_ascii_lowercase(), host))
        })
    }

    pub fn check_host_port(&self, host: &str, port: u16) -> Result<(), GateError> {
        let host = host.to_ascii_lowercase();
        if !self.host_allowed(&host) {
            if is_shared_hosting(&host) && !self.has_pinned_ip_proof(&host) {
                return Err(GateError::SharedHostingBlocked(host));
            }
            return Err(GateError::HostNotAllowed(host));
        }
        if !self.manifest.allowed_ports.contains(&port) {
            return Err(GateError::PortNotAllowed(port));
        }
        // B1: outside a lab the host that is dialed needs a proof of its own,
        // also when a wildcard entry of the manifest matches it.
        if self.needs_ownership_check() && !self.ownership_covers(&host) {
            return Err(self.missing_proof(&host));
        }
        Ok(())
    }

    /// Contours that reach systems over public addresses.
    pub fn is_external(&self) -> bool {
        matches!(
            self.manifest.contour,
            Contour::ExternalOwned | Contour::StagingCopy
        )
    }

    /// Active checks and load need a pinned-IP proof per host.
    fn needs_pinned_proof(&self) -> bool {
        self.manifest.max_level >= Level::L2
            || self.manifest.network_profile == NetworkProfile::Load
    }

    /// The one exception of the authorization rule: in a `local-lab` the signed
    /// authorization and the address allowlist bind the run, so a host needs no
    /// ownership check. Every other contour needs one per host.
    fn needs_ownership_check(&self) -> bool {
        self.manifest.contour != Contour::LocalLab
    }

    /// Whether a check of this kind can open a host on this contour.
    fn method_accepted(&self, method: OwnershipMethod) -> bool {
        !self.is_external()
            || match method {
                OwnershipMethod::WellKnownPinnedIp => true,
                OwnershipMethod::DnsTxt => !self.needs_pinned_proof(),
                OwnershipMethod::LabAttestation => false,
            }
    }

    fn ownership_covers(&self, host: &str) -> bool {
        self.manifest.ownership_proof.checks.iter().any(|check| {
            check.subject.eq_ignore_ascii_case(host) && self.method_accepted(check.method)
        })
    }

    /// Authorization of one run as far as the manifest alone can tell. `proxy`
    /// and `load` both ask here: the run window must cover `now..=until`, the
    /// authorization must be approved, and every host in `hosts` must be backed
    /// by checks that stay current until `until`. The network side of a check is
    /// verified by [`TargetGate::verify_ownership_pinned`].
    pub fn authorize(
        &self,
        hosts: &[&str],
        now: UtcInstant,
        until: UtcInstant,
    ) -> Result<(), GateError> {
        self.check_window(now)?;
        let time = |value: &str| {
            parse_utc(value).ok_or_else(|| GateError::Contract("invalid timestamp".to_owned()))
        };
        if until > time(&self.manifest.window_utc.end)? {
            return Err(GateError::Window(
                "the run would outlast the run window".to_owned(),
            ));
        }
        if time(&self.manifest.ownership_proof.approved_at)? > now {
            return Err(GateError::Window(
                "the authorization is not approved yet".to_owned(),
            ));
        }
        for host in hosts {
            let mut declared = false;
            let mut current = false;
            for check in &self.manifest.ownership_proof.checks {
                if check.subject.eq_ignore_ascii_case(host) {
                    declared = true;
                    current |= self.method_accepted(check.method)
                        && time(&check.verified_at)? <= now
                        && time(&check.expires_at)? >= until;
                }
            }
            // A lab host may have no check at all, but never only a stale one.
            if !current && (declared || self.needs_ownership_check()) {
                return Err(self.missing_proof(host));
            }
        }
        Ok(())
    }

    fn missing_proof(&self, host: &str) -> GateError {
        if self.needs_pinned_proof() {
            GateError::Ownership(format!(
                "active checks need a pinned-IP ownership check of its own for {host}"
            ))
        } else {
            GateError::Ownership(format!("host {host} has no ownership check of its own"))
        }
    }

    pub fn check_method(&self, method: &str) -> Result<(), GateError> {
        let allowed = self
            .manifest
            .allowed_methods
            .iter()
            .any(|allowed| allowed.as_str() == method);
        if allowed {
            Ok(())
        } else {
            Err(GateError::MethodNotAllowed(method.to_owned()))
        }
    }

    pub fn check_path(&self, path: &str) -> Result<(), GateError> {
        let clean = canonical_path(path).map_err(GateError::PathNotCanonical)?;
        let lower = clean.to_lowercase();
        for excluded in &self.excluded {
            let matches = lower == *excluded
                || (lower.starts_with(excluded.as_str())
                    && (excluded == "/" || lower.as_bytes().get(excluded.len()) == Some(&b'/')));
            if matches {
                return Err(GateError::PathExcluded(clean));
            }
        }
        Ok(())
    }

    pub fn check_request(
        &self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Result<(), GateError> {
        self.check_host_port(host, port)?;
        self.check_method(method)?;
        self.check_path(path)
    }

    /// Checks the ownership proof of the manifest against the network.
    pub fn verify_ownership(
        &self,
        verifier: &mut dyn OwnershipVerifier,
        now: UtcInstant,
    ) -> Result<(), GateError> {
        self.verify_ownership_pinned(verifier, now).map(|_| ())
    }

    /// Checks the ownership proof and returns the addresses connections are
    /// pinned to (B1, B2, B3).
    pub fn verify_ownership_pinned(
        &self,
        verifier: &mut dyn OwnershipVerifier,
        now: UtcInstant,
    ) -> Result<VerifiedOwnership, GateError> {
        let external = self.is_external();
        let checks = &self.manifest.ownership_proof.checks;

        if self.needs_ownership_check() && checks.is_empty() {
            return Err(GateError::Ownership(
                "this contour needs at least one ownership check".to_owned(),
            ));
        }
        if self.needs_ownership_check() {
            // B1: one proof never opens another host of the manifest. A
            // wildcard entry names no host; the concrete names it covers are
            // checked one by one before every connection.
            for host in &self.manifest.allowed_hosts {
                if !host.starts_with("*.") && !self.ownership_covers(host) {
                    return Err(self.missing_proof(host));
                }
            }
        }
        let mut pins = Pins::default();
        for check in checks {
            self.verify_check(check, verifier, now, external, &mut pins)?;
        }
        // The address that served a verification file is stricter than the DNS
        // answer of a TXT-proven host, so it wins.
        let mut pinned = pins.from_dns;
        pinned.extend(pins.from_file);
        Ok(VerifiedOwnership { pinned })
    }

    fn verify_check(
        &self,
        check: &OwnershipCheck,
        verifier: &mut dyn OwnershipVerifier,
        now: UtcInstant,
        external: bool,
        pins: &mut Pins,
    ) -> Result<(), GateError> {
        let subject = check.subject.to_ascii_lowercase();
        if subject.contains('*') {
            return Err(GateError::Ownership(format!(
                "check subject {subject} must name one host"
            )));
        }
        if !self.host_allowed(&subject) {
            return Err(GateError::Ownership(format!(
                "check subject {subject} is not an allowed host"
            )));
        }
        let verified = parse_utc(&check.verified_at)
            .ok_or_else(|| GateError::Ownership("invalid verified_at".to_owned()))?;
        let expires = parse_utc(&check.expires_at)
            .ok_or_else(|| GateError::Ownership("invalid expires_at".to_owned()))?;
        if expires.seconds - verified.seconds > PROOF_TTL_SECONDS || expires <= verified {
            return Err(GateError::Ownership(
                "an ownership check must expire within 24 hours".to_owned(),
            ));
        }
        if now < verified {
            return Err(GateError::Ownership(
                "an ownership check is not valid yet".to_owned(),
            ));
        }
        if now >= expires {
            return Err(GateError::Ownership(
                "an ownership check has expired".to_owned(),
            ));
        }
        match check.method {
            OwnershipMethod::DnsTxt => {
                if external && parse_ip(&subject).is_ok() {
                    return Err(GateError::Ownership(
                        "dns-txt needs a domain subject".to_owned(),
                    ));
                }
                let name = format!("_oxi-redline-verify.{subject}");
                let records = verifier.lookup_txt(&name).map_err(GateError::Dns)?;
                if !token_matches(&records, &check.nonce_sha256) {
                    return Err(GateError::Ownership(format!(
                        "no TXT record of {name} matches nonce_sha256"
                    )));
                }
                // B3: a later A record must not move the run to another server.
                if external {
                    let addresses = verifier.resolve(&subject).map_err(GateError::Dns)?;
                    self.check_resolved(&addresses)?;
                    pins.from_dns.insert(subject, addresses);
                }
                Ok(())
            }
            OwnershipMethod::WellKnownPinnedIp => {
                if parse_ip(&subject).is_ok() {
                    return Err(GateError::Ownership(
                        "well-known-pinned-ip needs a domain subject".to_owned(),
                    ));
                }
                let port = 443;
                if !self.manifest.allowed_ports.contains(&port) {
                    return Err(GateError::PortNotAllowed(port));
                }
                let mut path = "/.well-known/oxi-redline-verify.txt".to_owned();
                let mut port = port;
                // One resolution for every hop: redirects cannot leave the
                // host, so the address that is pinned served all of them.
                let addresses = verifier.resolve(&subject).map_err(GateError::Dns)?;
                self.check_resolved(&addresses)?;
                let ip = addresses[0];
                for _ in 0..=MAX_REDIRECTS {
                    let reply = verifier
                        .fetch_https(&subject, ip, port, &path)
                        .map_err(GateError::Network)?;
                    if reply.body.len() > MAX_PROOF_BODY_BYTES {
                        return Err(GateError::Ownership(
                            "the verification file is too large".to_owned(),
                        ));
                    }
                    if (300..400).contains(&reply.status) {
                        let location = reply.header("location").ok_or_else(|| {
                            GateError::Ownership("redirect without location".to_owned())
                        })?;
                        let (next_port, next_path) =
                            self.redirect_target(&subject, port, location)?;
                        port = next_port;
                        path = next_path;
                        continue;
                    }
                    if reply.status != 200 {
                        return Err(GateError::Ownership(format!(
                            "the verification file answered HTTP {}",
                            reply.status
                        )));
                    }
                    // B2: a strict 200 with one text/plain content type. A
                    // soft-404 page (HTML on an unknown path) never passes.
                    if reply.header_count("content-type") != 1 {
                        return Err(GateError::Ownership(
                            "the verification file needs exactly one content-type".to_owned(),
                        ));
                    }
                    let media_type = reply
                        .header("content-type")
                        .unwrap_or_default()
                        .split(';')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase();
                    if media_type != "text/plain" {
                        return Err(GateError::Ownership(
                            "the verification file must be served as text/plain".to_owned(),
                        ));
                    }
                    let body = String::from_utf8_lossy(&reply.body);
                    let lines: Vec<String> =
                        body.lines().map(|line| line.trim().to_owned()).collect();
                    if !token_matches(&lines, &check.nonce_sha256) {
                        return Err(GateError::Ownership(
                            "the verification file does not match nonce_sha256".to_owned(),
                        ));
                    }
                    // B3: pin the address the proof was verified against.
                    let entry = pins.from_file.entry(subject.clone()).or_default();
                    if !entry.contains(&ip) {
                        entry.push(ip);
                    }
                    return Ok(());
                }
                Err(GateError::Ownership("too many redirects".to_owned()))
            }
            OwnershipMethod::LabAttestation => {
                if external {
                    return Err(GateError::Ownership(
                        "lab-attestation is not accepted on an external contour".to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn redirect_target(
        &self,
        subject: &str,
        current_port: u16,
        location: &str,
    ) -> Result<(u16, String), GateError> {
        let location = location.trim();
        let (host, port, path) = if let Some(rest) = location.strip_prefix("https://") {
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let (host, port) = if authority.starts_with('[') {
                return Err(GateError::Ownership(
                    "redirect to an IPv6 literal is refused".to_owned(),
                ));
            } else if let Some((host, port)) = authority.rsplit_once(':') {
                let port: u16 = port
                    .parse()
                    .map_err(|_| GateError::Ownership("invalid redirect port".to_owned()))?;
                (host.to_ascii_lowercase(), port)
            } else {
                (authority.to_ascii_lowercase(), 443)
            };
            (host, port, format!("/{path}"))
        } else if location.starts_with('/') {
            (subject.to_owned(), current_port, location.to_owned())
        } else {
            return Err(GateError::Ownership(
                "a redirect must stay on https".to_owned(),
            ));
        };
        // B2: a redirect never proves another host. An open redirect on an
        // allowed host must not make an attacker's file verify the subject.
        if host != subject {
            return Err(GateError::Ownership(
                "a redirect must stay on the verification host".to_owned(),
            ));
        }
        if !self.manifest.allowed_ports.contains(&port) {
            return Err(GateError::PortNotAllowed(port));
        }
        Ok((port, path))
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(prefix) = host.strip_suffix(suffix) else {
            return false;
        };
        let Some(label) = prefix.strip_suffix('.') else {
            return false;
        };
        !label.is_empty() && !label.contains('.')
    } else {
        pattern == host
    }
}

/// Decodes a request path (path and optional query of an origin-form or
/// absolute-form target) into its canonical origin form. Fail-closed (B6):
/// every spelling that some server, somewhere, could decode back into an
/// excluded path is rejected instead of compared: fragments, dot segments,
/// empty segments, matrix-parameter separators, backslashes, percent-encoded
/// separators and percent-encoded unreserved characters.
pub fn canonical_path(path: &str) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err("the path must start with /".to_owned());
    }
    if path.contains('#') {
        return Err("a fragment is not part of a request target".to_owned());
    }
    let raw = path.split('?').next().unwrap_or_default();
    if raw.len() > 2048 {
        return Err("the path is too long".to_owned());
    }
    if !raw.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
        return Err("control or non-ASCII bytes in the path".to_owned());
    }
    if raw.contains('\\') {
        return Err("a backslash is not allowed in a path".to_owned());
    }
    let mut decoded = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = raw
                .get(index + 1..index + 3)
                .ok_or_else(|| "a percent-escape is truncated".to_owned())?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| "a percent-escape is not hexadecimal".to_owned())?;
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                return Err("percent-encoded unreserved characters are not canonical".to_owned());
            }
            if matches!(value, b'/' | b'?' | b'#' | b'%' | b'\\') {
                return Err("percent-encoded separators are not canonical".to_owned());
            }
            decoded.push(value);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    let decoded = String::from_utf8(decoded)
        .map_err(|_| "the percent-escaped path is not valid UTF-8".to_owned())?;
    if decoded
        .bytes()
        .any(|byte| byte < 0x21 && byte.is_ascii() || byte == 0x7f)
    {
        return Err("the decoded path contains a space or control byte".to_owned());
    }
    if decoded.contains("//") {
        return Err("empty path segments are not canonical".to_owned());
    }
    for segment in decoded.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err("dot segments are not canonical".to_owned());
        }
        if segment.contains(';') {
            return Err("matrix parameters are not canonical".to_owned());
        }
    }
    Ok(decoded)
}

/// The canonical, lowercase form of one `excluded_paths` entry. A query is
/// dropped and a trailing slash removed, so the entry excludes at least what it
/// names. An entry that has no canonical form refuses the whole manifest: it
/// could never match and would silently exclude nothing.
fn canonical_excluded(entry: &str) -> Result<String, GateError> {
    let path = entry.split(['?', '#']).next().unwrap_or_default();
    let decoded = canonical_path(path).map_err(|reason| {
        GateError::Contract(format!("excluded path {entry} is not canonical: {reason}"))
    })?;
    let trimmed = decoded.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_lowercase()
    })
}

#[derive(Default)]
struct Pins {
    from_file: BTreeMap<String, Vec<IpAddr>>,
    from_dns: BTreeMap<String, Vec<IpAddr>>,
}

/// Verifier of the periodic re-check: a pinned host is asked at the address the
/// run already uses, not at whatever DNS answers now.
pub struct PinnedVerifier<'a> {
    pub inner: &'a mut dyn OwnershipVerifier,
    pub pins: &'a VerifiedOwnership,
}

impl OwnershipVerifier for PinnedVerifier<'_> {
    fn resolve(&mut self, host: &str) -> Result<Vec<IpAddr>, String> {
        match self.pins.pinned_addresses(host) {
            Some(addresses) => Ok(addresses.to_vec()),
            None => self.inner.resolve(host),
        }
    }

    fn lookup_txt(&mut self, name: &str) -> Result<Vec<String>, String> {
        self.inner.lookup_txt(name)
    }

    fn fetch_https(
        &mut self,
        host: &str,
        ip: IpAddr,
        port: u16,
        path: &str,
    ) -> Result<HttpsReply, String> {
        self.inner.fetch_https(host, ip, port, path)
    }
}

/// Result of a successful ownership verification (B3): the addresses every
/// proven host was verified at. Connections use exactly these addresses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedOwnership {
    pinned: BTreeMap<String, Vec<IpAddr>>,
}

impl VerifiedOwnership {
    /// Verified addresses of `host`. `None` on a lab contour without a
    /// verification file: the CIDR allowlist limits the resolver there.
    pub fn pinned_addresses(&self, host: &str) -> Option<&[IpAddr]> {
        self.pinned
            .get(&host.to_ascii_lowercase())
            .map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.pinned.is_empty()
    }

    pub fn into_map(self) -> BTreeMap<String, Vec<IpAddr>> {
        self.pinned
    }
}

/// Prefix of a verification line: `oxi-redline-verify=<nonce>`.
const TOKEN_PREFIX: &str = "oxi-redline-verify=";
/// Accepted nonce length: long enough to be unguessable, bounded so the check
/// stays cheap (B2).
const NONCE_MIN: usize = 16;
const NONCE_MAX: usize = 256;

/// A strict `oxi-redline-verify=<nonce>` line. Whitespace around the whole
/// line is tolerated; nothing inside it is. The nonce must be long enough to
/// be unguessable and use a plain alphabet, so an HTML page, a padding line or
/// a made-up token never matches (B2).
fn nonce_of_line(line: &str) -> Option<&str> {
    let nonce = line.strip_prefix(TOKEN_PREFIX)?;
    let shaped = (NONCE_MIN..=NONCE_MAX).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    shaped.then_some(nonce)
}

/// Checks verification lines against `nonce_sha256`. Every non-empty line must
/// be a strict token line; any other content makes the whole answer fail.
pub fn token_matches(records: &[String], nonce_sha256: &str) -> bool {
    let mut matched = false;
    for record in records {
        let trimmed = record.trim();
        if trimmed.is_empty() {
            continue;
        }
        let nonce = match nonce_of_line(trimmed) {
            Some(nonce) => nonce,
            None => return false,
        };
        if sha256_hex(nonce.as_bytes()) == nonce_sha256 {
            matched = true;
        }
    }
    matched
}

/// Normalizes an interface address: an IPv4-mapped IPv6 address is reported as
/// the IPv4 address it embeds (B7).
pub fn normalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Interface addresses of the runner (B7): every address of every interface,
/// both families, normalized, plus the default-route probes. A lab CIDR that
/// covers the runner's own network — including secondary interfaces such as
/// `docker0` — must never reach the runner itself.
pub fn runner_addresses() -> Result<Vec<IpAddr>, String> {
    let mut addresses = BTreeSet::new();
    for probe in ["192.0.2.1:9", "2001:db8::1:9"] {
        if let Ok(target) = probe.parse::<SocketAddr>()
            && let Ok(socket) = UdpSocket::bind(unspecified_for(target))
            && socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
        {
            addresses.insert(normalize_ip(local.ip()));
        }
    }
    #[cfg(unix)]
    {
        let interfaces = nix::ifaddrs::getifaddrs()
            .map_err(|error| format!("cannot list the runner's interfaces: {error}"))?;
        for interface in interfaces {
            let Some(address) = interface.address.as_ref() else {
                continue;
            };
            let ip = if let Some(v4) = address.as_sockaddr_in() {
                IpAddr::V4(v4.ip())
            } else if let Some(v6) = address.as_sockaddr_in6() {
                normalize_ip(IpAddr::V6(v6.ip()))
            } else {
                continue;
            };
            addresses.insert(ip);
        }
    }
    Ok(addresses.into_iter().collect())
}

fn unspecified_for(target: SocketAddr) -> &'static str {
    if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
}

/// Current UTC instant from the system clock.
pub fn now_instant() -> UtcInstant {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UtcInstant {
        seconds: i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX),
        nanos: elapsed.subsec_nanos(),
    }
}

/// Production ownership verifier: system resolver, DNS over UDP and HTTPS with
/// the public root store.
pub struct NetworkVerifier {
    dns: SocketAddr,
    roots: Arc<RootCertStore>,
    https_port: u16,
    timeout: Duration,
}

impl NetworkVerifier {
    pub fn new() -> Self {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self {
            dns: system_dns_server(),
            roots: Arc::new(roots),
            https_port: 443,
            timeout: Duration::from_secs(5),
        }
    }

    #[cfg(test)]
    pub fn with_dns_and_roots(dns: SocketAddr, roots: RootCertStore, https_port: u16) -> Self {
        Self {
            dns,
            roots: Arc::new(roots),
            https_port,
            timeout: Duration::from_secs(5),
        }
    }

    fn query_txt(&self, name: &str) -> Result<Vec<String>, String> {
        let mut id = [0u8; 2];
        crate::tls::provider()
            .secure_random
            .fill(&mut id)
            .map_err(|_| "no randomness for the DNS query".to_owned())?;
        let id = u16::from_be_bytes(id);
        let query = build_txt_query(id, name)?;
        let socket =
            UdpSocket::bind(unspecified_for(self.dns)).map_err(|error| error.to_string())?;
        // A connected socket drops datagrams of every other source.
        socket
            .connect(self.dns)
            .map_err(|error| error.to_string())?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|error| error.to_string())?;
        socket.send(&query).map_err(|error| error.to_string())?;
        let mut buffer = vec![0u8; 4096];
        let read = socket
            .recv(&mut buffer)
            .map_err(|error| format!("no DNS answer: {error}"))?;
        check_question(&buffer[..read], &query)?;
        parse_txt_response(&buffer[..read], id)
    }
}

/// A response has to repeat the one question that was asked. Names compare
/// without case, the type and class bytes are unaffected by that.
fn check_question(reply: &[u8], query: &[u8]) -> Result<(), String> {
    let question = &query[12..];
    let answers_it = reply.len() >= query.len()
        && reply[2] & 0x80 != 0
        && reply[4..6] == [0, 1]
        && reply[12..query.len()].eq_ignore_ascii_case(question);
    if answers_it {
        Ok(())
    } else {
        Err("DNS response does not answer the question".to_owned())
    }
}

impl Default for NetworkVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnershipVerifier for NetworkVerifier {
    fn resolve(&mut self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut addresses = Vec::new();
        for address in (host, self.https_port)
            .to_socket_addrs()
            .map_err(|error| error.to_string())?
        {
            if !addresses.contains(&address.ip()) {
                addresses.push(address.ip());
            }
        }
        Ok(addresses)
    }

    fn lookup_txt(&mut self, name: &str) -> Result<Vec<String>, String> {
        self.query_txt(name)
    }

    fn fetch_https(
        &mut self,
        host: &str,
        ip: IpAddr,
        port: u16,
        path: &str,
    ) -> Result<HttpsReply, String> {
        let port = if self.https_port == 443 {
            port
        } else {
            self.https_port
        };
        fetch_https_sync(
            &self.roots,
            host,
            ip,
            port,
            path,
            self.timeout,
            MAX_PROOF_BODY_BYTES,
        )
    }
}

fn system_dns_server() -> SocketAddr {
    let fallback: SocketAddr = SocketAddr::from(([127, 0, 0, 53], 53));
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return fallback;
    };
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        let address = rest.split_whitespace().next().unwrap_or("");
        if let Ok(ip) = parse_ip(address) {
            return SocketAddr::new(ip, 53);
        }
    }
    fallback
}

/// Minimal DNS query for TXT records. Kept small so that the gate has no
/// resolver dependency of its own.
fn build_txt_query(id: u16, name: &str) -> Result<Vec<u8>, String> {
    if name.is_empty() || name.len() > 253 {
        return Err("invalid DNS name".to_owned());
    }
    let mut packet = Vec::with_capacity(64 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    let trimmed = name.trim_end_matches('.');
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS label".to_owned());
        }
        packet.push(u8::try_from(label.len()).map_err(|_| "label too long".to_owned())?);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&16u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    Ok(packet)
}

fn skip_name(packet: &[u8], mut offset: usize) -> Result<usize, String> {
    let mut steps = 0;
    loop {
        let length = *packet.get(offset).ok_or("truncated DNS name")?;
        if length == 0 {
            return Ok(offset + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Ok(offset + 2);
        }
        if length & 0xc0 != 0 {
            return Err("invalid DNS label".to_owned());
        }
        offset += 1 + usize::from(length);
        steps += 1;
        if steps > 128 || offset > packet.len() {
            return Err("invalid DNS name".to_owned());
        }
    }
}

fn parse_txt_response(packet: &[u8], expected_id: u16) -> Result<Vec<String>, String> {
    if packet.len() < 12 {
        return Err("truncated DNS response".to_owned());
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err("DNS response has another id".to_owned());
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let rcode = flags & 0x000f;
    if rcode != 0 {
        return Err(format!("DNS server answered rcode {rcode}"));
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]);
    let answers = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_name(packet, offset)?;
        offset = offset.checked_add(4).ok_or("truncated question")?;
        if offset > packet.len() {
            return Err("truncated question".to_owned());
        }
    }
    let mut records = Vec::new();
    for _ in 0..answers {
        offset = skip_name(packet, offset)?;
        if offset + 10 > packet.len() {
            return Err("truncated answer".to_owned());
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let length = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        offset += 10;
        if offset + length > packet.len() {
            return Err("truncated record".to_owned());
        }
        let data = &packet[offset..offset + length];
        offset += length;
        if rtype == 16 && class == 1 {
            let mut text = String::new();
            let mut position = 0;
            while position < data.len() {
                let chunk = usize::from(data[position]);
                position += 1;
                if position + chunk > data.len() {
                    return Err("truncated TXT record".to_owned());
                }
                text.push_str(&String::from_utf8_lossy(&data[position..position + chunk]));
                position += chunk;
            }
            records.push(text);
        }
    }
    Ok(records)
}

/// A TCP stream on which every read and write shares one deadline, so a peer
/// that trickles bytes cannot stretch the operation.
struct Deadline {
    stream: TcpStream,
    at: Instant,
}

impl Deadline {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.at.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTPS deadline exceeded",
            ));
        }
        Ok(left)
    }
}

impl Read for Deadline {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Deadline {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// Synchronous HTTPS GET with certificate verification and a pinned address.
/// `timeout` bounds the whole exchange, from the connect to the last byte.
pub fn fetch_https_sync(
    roots: &RootCertStore,
    host: &str,
    ip: IpAddr,
    port: u16,
    path: &str,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpsReply, String> {
    let config = ClientConfig::builder_with_provider(crate::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|error| format!("invalid server name: {error}"))?;
    let connection =
        ClientConnection::new(Arc::new(config), server_name).map_err(|error| error.to_string())?;
    let at = Instant::now() + timeout;
    let stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)
        .map_err(|error| error.to_string())?;
    let mut stream = StreamOwned::new(connection, Deadline { stream, at });
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: oxi-redline-verifier\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    stream.flush().map_err(|error| error.to_string())?;
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                raw.extend_from_slice(&buffer[..read]);
                if raw.len() > max_body + 16 * 1024 {
                    return Err("HTTPS reply is too large".to_owned());
                }
                if let Some((header_end, content_length)) = parse_header_end(&raw)
                    && let Some(length) = content_length
                    && raw.len() >= header_end + length
                {
                    raw.truncate(header_end + length);
                    break;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.to_string()),
        }
    }
    parse_http_reply(&raw, max_body)
}

fn parse_header_end(raw: &[u8]) -> Option<(usize, Option<usize>)> {
    let position = raw.windows(4).position(|window| window == b"\r\n\r\n")?;
    let header_end = position + 4;
    let headers = String::from_utf8_lossy(&raw[..position]);
    let content_length = headers.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    Some((header_end, content_length))
}

fn parse_http_reply(raw: &[u8], max_body: usize) -> Result<HttpsReply, String> {
    let position = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("incomplete HTTPS reply")?;
    let head = String::from_utf8_lossy(&raw[..position]);
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("empty HTTPS reply")?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or("invalid status line")?;
    if !version.starts_with("HTTP/") {
        return Err("invalid status line".to_owned());
    }
    let status: u16 = parts
        .next()
        .ok_or("missing status code")?
        .parse()
        .map_err(|_| "invalid status code".to_owned())?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect();
    let mut body = raw[position + 4..].to_vec();
    if body.len() > max_body {
        return Err("HTTPS body is too large".to_owned());
    }
    if headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    }) {
        body = decode_chunked(&body)?;
    }
    Ok(HttpsReply {
        status,
        headers,
        body,
    })
}

pub(crate) fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    let mut offset = 0;
    loop {
        let line_end = body[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("truncated chunked body")?
            + offset;
        let size_line = String::from_utf8_lossy(&body[offset..line_end]);
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size".to_owned())?;
        offset = line_end + 2;
        if size == 0 {
            break;
        }
        if offset + size > body.len() {
            return Err("truncated chunked body".to_owned());
        }
        output.extend_from_slice(&body[offset..offset + size]);
        offset += size + 2;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const NOW: UtcInstant = UtcInstant {
        seconds: 1_800_010_000,
        nanos: 0,
    };

    fn make_manifest(
        contour: &str,
        level: &str,
        profile: &str,
        hosts: &str,
        cidrs: &str,
        ports: &str,
        checks: &str,
    ) -> TargetManifest {
        let text = format!(
            r#"{{
              "schema_version": "1.0.0",
              "target_id": "demo-target",
              "contour": "{contour}",
              "allowed_hosts": {hosts},
              "allowed_ip_cidrs": {cidrs},
              "allowed_ports": {ports},
              "allowed_methods": ["GET", "POST"],
              "excluded_paths": ["/admin/delete"],
              "max_level": "{level}",
              "network_profile": "{profile}",
              "global_rps_cap": 100,
              "max_concurrency": 10,
              "privacy_class": "deterministic-only",
              "ownership_proof": {{
                "authorization_ref": "auth-2026-0001",
                "authorization_sha256": "d9030b2117c074c4de28a6d19a6b51ebe166a736522e9927b6fef8331fd3000c",
                "approved_at": "2026-01-15T09:00:00Z",
                "checks": {checks}
              }},
              "window_utc": {{
                "start": "2026-01-15T10:00:00Z",
                "end": "2026-01-15T12:00:00Z"
              }},
              "emergency_contact": {{
                "role": "on-call engineer",
                "channel": "email",
                "address": "oncall@example.com"
              }}
            }}"#,
        );
        TargetManifest::from_json(&text).unwrap()
    }

    fn nonce_hash(nonce: &str) -> String {
        sha256_hex(nonce.as_bytes())
    }

    fn check_json(method: &str, subject: &str, nonce: &str) -> String {
        format!(
            r#"[{{"method":"{method}","subject":"{subject}","nonce_sha256":"{}","installation_key_id":"install-demo","verified_at":"2027-01-15T09:00:00Z","expires_at":"2027-01-16T09:00:00Z"}}]"#,
            nonce_hash(nonce)
        )
    }

    #[derive(Default)]
    struct FakeVerifier {
        txt: BTreeMap<String, Vec<String>>,
        resolve: BTreeMap<String, Vec<IpAddr>>,
        https: BTreeMap<(String, String), HttpsReply>,
    }

    impl OwnershipVerifier for FakeVerifier {
        fn resolve(&mut self, host: &str) -> Result<Vec<IpAddr>, String> {
            self.resolve
                .get(host)
                .cloned()
                .ok_or_else(|| format!("no address for {host}"))
        }

        fn lookup_txt(&mut self, name: &str) -> Result<Vec<String>, String> {
            Ok(self.txt.get(name).cloned().unwrap_or_default())
        }

        fn fetch_https(
            &mut self,
            host: &str,
            _ip: IpAddr,
            _port: u16,
            path: &str,
        ) -> Result<HttpsReply, String> {
            self.https
                .get(&(host.to_owned(), path.to_owned()))
                .cloned()
                .ok_or_else(|| format!("no reply for {host}{path}"))
        }
    }

    fn global_cidr() -> String {
        format!("{}.{}.{}.{}/24", 11, 0, 0, 0)
    }

    fn global_ip(last: u8) -> IpAddr {
        IpAddr::from([11, 0, 0, last])
    }

    #[test]
    fn authority_parsing_is_strict() {
        assert_eq!(
            parse_authority("shop.example.com:443").unwrap(),
            ("shop.example.com".to_owned(), 443)
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443").unwrap(),
            ("2001:db8::1".to_owned(), 8443)
        );
        for text in [
            "shop.example.com",
            "user@shop.example.com:443",
            "shop.example.com:443/path",
            "shop.example.com:0",
            "shop.example.com:0443",
            "shop.example.com:",
            "shop.example.com:99999",
            ":443",
            "shop.example.com:44 3",
        ] {
            assert!(parse_authority(text).is_err(), "{text}");
        }
    }

    #[test]
    fn wildcard_hosts_match_one_label() {
        assert!(host_matches("*.api.example.com", "v1.api.example.com"));
        assert!(!host_matches("*.api.example.com", "api.example.com"));
        assert!(!host_matches("*.api.example.com", "a.b.api.example.com"));
        assert!(host_matches("shop.example.com", "shop.example.com"));
        assert!(!host_matches("shop.example.com", "evil.shop.example.com"));
    }

    #[test]
    fn methods_and_paths_follow_the_manifest() {
        let manifest = make_manifest(
            "local-lab",
            "L1",
            "dast-passthrough",
            r#"["lab-web"]"#,
            r#"["10.20.0.0/24"]"#,
            "[8080]",
            "[]",
        );
        let gate = TargetGate::new(manifest).unwrap();
        assert!(gate.check_method("GET").is_ok());
        assert!(gate.check_method("DELETE").is_err());
        assert!(gate.check_path("/index").is_ok());
        assert!(gate.check_path("/admin/delete").is_err());
        assert!(gate.check_path("/admin/delete/file").is_err());
        assert!(gate.check_path("/admin/delete-other").is_ok());
        assert!(gate.check_path("relative").is_err());
        assert!(gate.check_host_port("lab-web", 8080).is_ok());
        assert!(matches!(
            gate.check_host_port("lab-web", 443),
            Err(GateError::PortNotAllowed(443))
        ));
        assert!(matches!(
            gate.check_host_port("other", 8080),
            Err(GateError::HostNotAllowed(_))
        ));
    }

    #[test]
    fn active_contours_require_an_explicit_address_allowlist() {
        // A private lab without an allowlist is refused by the schema itself.
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json"),
        )
        .unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["allowed_ip_cidrs"] = serde_json::json!([]);
        let parsed = TargetManifest::from_json(&value.to_string());
        assert!(parsed.is_err(), "active lab without CIDRs must be refused");
    }

    #[test]
    fn external_contour_blocks_private_and_documentation_addresses() {
        let manifest = make_manifest(
            "external-owned",
            "L1",
            "dast-passthrough",
            r#"["shop.example.com"]"#,
            "[]",
            "[443]",
            "[]",
        );
        let gate = TargetGate::new(manifest).unwrap();
        assert!(gate.check_ip(global_ip(7)).is_ok());
        for text in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "198.51.100.7",
            "::1",
            "fc00::1",
            "::ffff:10.0.0.7",
        ] {
            let ip = parse_ip(text).unwrap();
            assert!(gate.check_ip(ip).is_err(), "{text}");
        }
        // A resolved A record that points to a forbidden address blocks the host.
        let result = gate.check_resolved(&[global_ip(7), parse_ip("127.0.0.1").unwrap()]);
        assert!(result.is_err());
    }

    #[test]
    fn external_allowlist_narrows_the_scope() {
        let cidr = global_cidr();
        let manifest = make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            r#"["shop.example.com"]"#,
            &format!(r#"["{cidr}"]"#),
            "[443]",
            "[]",
        );
        let gate = TargetGate::new(manifest).unwrap();
        assert!(gate.check_ip(global_ip(9)).is_ok());
        let outside = IpAddr::from([11, 0, 1, 9]);
        assert!(matches!(
            gate.check_ip(outside),
            Err(GateError::Scope(ScopeError::OutsideAllowlist(_)))
        ));
    }

    #[test]
    fn shared_hosting_needs_a_pinned_ip_proof() {
        let manifest = make_manifest(
            "external-owned",
            "L1",
            "dast-passthrough",
            r#"["site.cloudfront.net"]"#,
            "[]",
            "[443]",
            "[]",
        );
        let gate = TargetGate::new(manifest).unwrap();
        assert!(matches!(
            gate.check_host_port("site.cloudfront.net", 443),
            Err(GateError::SharedHostingBlocked(_))
        ));
        let proof = check_json(
            "well-known-pinned-ip",
            "site.cloudfront.net",
            "nonce-one-0123456789",
        );
        let manifest = make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            r#"["site.cloudfront.net"]"#,
            &format!(r#"["{}"]"#, global_cidr()),
            "[443]",
            &proof,
        );
        let gate = TargetGate::new(manifest).unwrap();
        assert!(gate.check_host_port("site.cloudfront.net", 443).is_ok());
    }

    #[test]
    fn dns_txt_ownership_matches_the_nonce_and_ttl() {
        let proof = check_json("dns-txt", "shop.example.com", "nonce-abc-0123456789");
        let manifest = make_manifest(
            "external-owned",
            "L1",
            "dast-passthrough",
            r#"["shop.example.com"]"#,
            "[]",
            "[443]",
            &proof,
        );
        let gate = TargetGate::new(manifest).unwrap();
        let mut verifier = FakeVerifier::default();
        verifier.txt.insert(
            "_oxi-redline-verify.shop.example.com".to_owned(),
            vec!["oxi-redline-verify=nonce-abc-0123456789".to_owned()],
        );
        verifier
            .resolve
            .insert("shop.example.com".to_owned(), vec![global_ip(5)]);
        let verdict = gate.verify_ownership_pinned(&mut verifier, NOW).unwrap();
        // B3: a TXT proof pins the addresses seen at verification time.
        assert_eq!(
            verdict.pinned_addresses("shop.example.com"),
            Some(&[global_ip(5)][..])
        );

        let mut wrong = FakeVerifier::default();
        wrong.txt.insert(
            "_oxi-redline-verify.shop.example.com".to_owned(),
            vec!["oxi-redline-verify=other".to_owned()],
        );
        assert!(gate.verify_ownership(&mut wrong, NOW).is_err());

        // The check expires within 24 hours.
        let before = UtcInstant {
            seconds: parse_utc("2027-01-15T09:00:00Z").unwrap().seconds - 1,
            nanos: 0,
        };
        assert!(gate.verify_ownership(&mut verifier, before).is_err());
        let after = UtcInstant {
            seconds: parse_utc("2027-01-16T09:00:00Z").unwrap().seconds,
            nanos: 0,
        };
        assert!(gate.verify_ownership(&mut verifier, after).is_err());
    }

    #[test]
    fn well_known_proof_is_fetched_from_a_pinned_allowed_ip() {
        let proof = check_json(
            "well-known-pinned-ip",
            "shop.example.com",
            "nonce-xyz-0123456789",
        );
        let manifest = make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            r#"["shop.example.com"]"#,
            &format!(r#"["{}"]"#, global_cidr()),
            "[443]",
            &proof,
        );
        let gate = TargetGate::new(manifest).unwrap();
        let mut verifier = FakeVerifier::default();
        verifier
            .resolve
            .insert("shop.example.com".to_owned(), vec![global_ip(5)]);
        verifier.https.insert(
            (
                "shop.example.com".to_owned(),
                "/.well-known/oxi-redline-verify.txt".to_owned(),
            ),
            HttpsReply {
                status: 200,
                headers: text_plain(),
                body: b"oxi-redline-verify=nonce-xyz-0123456789\n".to_vec(),
            },
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_ok());

        // An A record swapped to a forbidden address blocks the proof.
        let mut rebinding = FakeVerifier::default();
        rebinding.resolve.insert(
            "shop.example.com".to_owned(),
            vec![parse_ip("127.0.0.1").unwrap()],
        );
        rebinding.https.insert(
            (
                "shop.example.com".to_owned(),
                "/.well-known/oxi-redline-verify.txt".to_owned(),
            ),
            HttpsReply {
                status: 200,
                headers: text_plain(),
                body: b"oxi-redline-verify=nonce-xyz-0123456789".to_vec(),
            },
        );
        assert!(gate.verify_ownership(&mut rebinding, NOW).is_err());
    }

    #[test]
    fn redirects_are_checked_again_against_the_manifest() {
        let proof = check_json(
            "well-known-pinned-ip",
            "shop.example.com",
            "nonce-xyz-0123456789",
        );
        let manifest = make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            r#"["shop.example.com"]"#,
            &format!(r#"["{}"]"#, global_cidr()),
            "[443]",
            &proof,
        );
        let gate = TargetGate::new(manifest).unwrap();
        let mut verifier = FakeVerifier::default();
        verifier
            .resolve
            .insert("shop.example.com".to_owned(), vec![global_ip(5)]);
        verifier.https.insert(
            (
                "shop.example.com".to_owned(),
                "/.well-known/oxi-redline-verify.txt".to_owned(),
            ),
            HttpsReply {
                status: 302,
                headers: vec![(
                    "location".to_owned(),
                    "https://evil.example.com/verify".to_owned(),
                )],
                body: Vec::new(),
            },
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_err());

        // A redirect within the allowed host and port is followed.
        verifier.https.insert(
            (
                "shop.example.com".to_owned(),
                "/.well-known/oxi-redline-verify.txt".to_owned(),
            ),
            HttpsReply {
                status: 302,
                headers: vec![("location".to_owned(), "/final.txt".to_owned())],
                body: Vec::new(),
            },
        );
        verifier.https.insert(
            ("shop.example.com".to_owned(), "/final.txt".to_owned()),
            HttpsReply {
                status: 200,
                headers: text_plain(),
                body: b"oxi-redline-verify=nonce-xyz-0123456789".to_vec(),
            },
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_ok());
    }

    #[test]
    fn active_external_checks_need_a_pinned_ip_proof() {
        let proof = check_json("dns-txt", "shop.example.com", "nonce-abc-0123456789");
        let manifest = make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            r#"["shop.example.com"]"#,
            &format!(r#"["{}"]"#, global_cidr()),
            "[443]",
            &proof,
        );
        let gate = TargetGate::new(manifest).unwrap();
        let mut verifier = FakeVerifier::default();
        verifier.txt.insert(
            "_oxi-redline-verify.shop.example.com".to_owned(),
            vec!["oxi-redline-verify=nonce-abc-0123456789".to_owned()],
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_err());
    }

    #[test]
    fn dns_query_and_answer_round_trip() {
        let query = build_txt_query(0x1234, "_oxi-redline-verify.shop.example.com").unwrap();
        assert_eq!(&query[..2], &[0x12, 0x34]);
        // Answer: one TXT record with "oxi-redline-verify=nonce".
        let text = b"oxi-redline-verify=nonce";
        let mut answer = Vec::new();
        answer.extend_from_slice(&0x1234u16.to_be_bytes());
        answer.extend_from_slice(&0x8180u16.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes());
        answer.extend_from_slice(&0u16.to_be_bytes());
        answer.extend_from_slice(&0xc00cu16.to_be_bytes());
        answer.extend_from_slice(&16u16.to_be_bytes());
        answer.extend_from_slice(&1u16.to_be_bytes());
        answer.extend_from_slice(&60u32.to_be_bytes());
        let data_len = u16::try_from(text.len() + 1).unwrap();
        answer.extend_from_slice(&data_len.to_be_bytes());
        answer.push(u8::try_from(text.len()).unwrap());
        answer.extend_from_slice(text);
        let records = parse_txt_response(&answer, 0x1234).unwrap();
        assert_eq!(records, vec!["oxi-redline-verify=nonce".to_owned()]);
        assert!(parse_txt_response(&answer, 0x9999).is_err());
    }

    fn text_plain() -> Vec<(String, String)> {
        vec![(
            "Content-Type".to_owned(),
            "text/plain; charset=utf-8".to_owned(),
        )]
    }

    fn page(status: u16, headers: Vec<(String, String)>, body: &str) -> HttpsReply {
        HttpsReply {
            status,
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    const WELL_KNOWN: &str = "/.well-known/oxi-redline-verify.txt";

    /// A verifier that serves `reply` for every listed host at one address.
    fn serving(replies: &[(&str, HttpsReply)]) -> FakeVerifier {
        let mut verifier = FakeVerifier::default();
        for (host, reply) in replies {
            verifier
                .resolve
                .insert((*host).to_owned(), vec![global_ip(5)]);
            verifier
                .https
                .insert(((*host).to_owned(), WELL_KNOWN.to_owned()), reply.clone());
        }
        verifier
    }

    fn external_l2(hosts: &str, checks: &str) -> TargetGate {
        TargetGate::new(make_manifest(
            "external-owned",
            "L2",
            "dast-mitm",
            hosts,
            &format!(r#"["{}"]"#, global_cidr()),
            "[443]",
            checks,
        ))
        .unwrap()
    }

    const NONCE: &str = "nonce-one-0123456789";

    fn token_line() -> String {
        format!("oxi-redline-verify={NONCE}\n")
    }

    /// B1: a proof for one host opens no other host of the manifest.
    #[test]
    fn every_external_host_needs_a_proof_of_its_own() {
        let proof = check_json("well-known-pinned-ip", "mine.example.com", NONCE);
        let gate = external_l2(r#"["mine.example.com","victim.example.net"]"#, &proof);
        let mut verifier = serving(&[("mine.example.com", page(200, text_plain(), &token_line()))]);
        let error = gate.verify_ownership(&mut verifier, NOW).unwrap_err();
        assert!(error.to_string().contains("victim.example.net"), "{error}");
        assert!(gate.check_host_port("mine.example.com", 443).is_ok());
        assert!(matches!(
            gate.check_host_port("victim.example.net", 443),
            Err(GateError::Ownership(_))
        ));
    }

    /// B1: a wildcard entry matches a name, it does not prove it.
    #[test]
    fn a_wildcard_entry_opens_only_proven_names() {
        let proof = check_json("well-known-pinned-ip", "v1.api.example.com", NONCE);
        let gate = external_l2(r#"["*.api.example.com"]"#, &proof);
        assert!(gate.check_host_port("v1.api.example.com", 443).is_ok());
        assert!(matches!(
            gate.check_host_port("v2.api.example.com", 443),
            Err(GateError::Ownership(_))
        ));
        let wildcard = check_json("well-known-pinned-ip", "*.api.example.com", NONCE);
        let gate = external_l2(r#"["*.api.example.com"]"#, &wildcard);
        assert!(
            gate.verify_ownership(&mut FakeVerifier::default(), NOW)
                .is_err()
        );
    }

    /// B2: a soft-404 page, another status, type or content never proves.
    #[test]
    fn only_an_exact_plain_text_file_proves_ownership() {
        let host = "victim.example.com";
        let gate = external_l2(
            r#"["victim.example.com"]"#,
            &check_json("well-known-pinned-ip", host, NONCE),
        );
        let verify = |reply: HttpsReply| gate.verify_ownership(&mut serving(&[(host, reply)]), NOW);
        verify(page(200, text_plain(), &token_line())).unwrap();
        let html = vec![("content-type".to_owned(), "text/html".to_owned())];
        let twice = [text_plain(), html.clone()].concat();
        for (name, reply) in [
            ("html type", page(200, html, &token_line())),
            ("no type", page(200, Vec::new(), &token_line())),
            ("two types", page(200, twice, &token_line())),
            ("404", page(404, text_plain(), &token_line())),
            ("201", page(201, text_plain(), &token_line())),
            (
                "token inside a page",
                page(
                    200,
                    text_plain(),
                    &format!("<html>\n{}</html>", token_line()),
                ),
            ),
            ("bare nonce", page(200, text_plain(), NONCE)),
            (
                "padded line",
                page(200, text_plain(), &format!("x {}", token_line())),
            ),
        ] {
            assert!(verify(reply).is_err(), "{name}");
        }
        // The reviewed bypass: the hash of a word that every HTML page has.
        let gate = external_l2(
            r#"["victim.example.com"]"#,
            &check_json("well-known-pinned-ip", host, "<html>"),
        );
        let soft = page(200, text_plain(), "<!doctype html>\n<html>\n</html>\n");
        assert!(
            gate.verify_ownership(&mut serving(&[(host, soft)]), NOW)
                .is_err()
        );
    }

    /// B2: an open redirect on the subject must not let another host prove it.
    #[test]
    fn a_redirect_to_another_allowed_host_proves_nothing() {
        let checks = format!(
            "[{},{}]",
            check_json("well-known-pinned-ip", "victim.example.net", NONCE)
                .trim_matches(['[', ']']),
            check_json("well-known-pinned-ip", "mine.example.com", NONCE).trim_matches(['[', ']'])
        );
        let gate = external_l2(r#"["victim.example.net","mine.example.com"]"#, &checks);
        let redirect = page(
            302,
            vec![(
                "location".to_owned(),
                format!("https://mine.example.com{WELL_KNOWN}"),
            )],
            "",
        );
        let mut verifier = serving(&[
            ("victim.example.net", redirect),
            ("mine.example.com", page(200, text_plain(), &token_line())),
        ]);
        let error = gate.verify_ownership(&mut verifier, NOW).unwrap_err();
        assert!(error.to_string().contains("redirect"), "{error}");
    }

    /// B3: the periodic re-check asks the pinned address, not a new DNS answer.
    #[test]
    fn the_recheck_uses_the_pinned_address() {
        let host = "shop.example.com";
        let gate = external_l2(
            r#"["shop.example.com"]"#,
            &check_json("well-known-pinned-ip", host, NONCE),
        );
        let reply = page(200, text_plain(), &token_line());
        let pins = gate
            .verify_ownership_pinned(&mut serving(&[(host, reply.clone())]), NOW)
            .unwrap();
        let mut moved = serving(&[(host, reply)]);
        moved.resolve.insert(host.to_owned(), vec![global_ip(99)]);
        let mut verifier = PinnedVerifier {
            inner: &mut moved,
            pins: &pins,
        };
        assert_eq!(verifier.resolve(host).unwrap(), vec![global_ip(5)]);
    }

    /// B4: nothing runs before the window or from its end on.
    #[test]
    fn the_run_window_is_enforced() {
        let gate = external_l2(r#"["shop.example.com"]"#, "[]");
        let at = |text: &str| parse_utc(text).unwrap();
        assert!(gate.check_window(at("2026-01-15T09:59:59Z")).is_err());
        assert!(gate.check_window(at("2026-01-15T10:00:00Z")).is_ok());
        assert!(gate.check_window(at("2026-01-15T11:59:59Z")).is_ok());
        assert!(gate.check_window(at("2026-01-15T12:00:00Z")).is_err());
        assert_eq!(
            gate.stop_deadline(),
            Some((at("2026-01-15T12:00:00Z").seconds, "run window ended"))
        );
    }

    fn lab_gate(excluded: &[&str]) -> Result<TargetGate, GateError> {
        let mut manifest = make_manifest(
            "local-lab",
            "L1",
            "dast-passthrough",
            r#"["lab-web"]"#,
            r#"["10.20.0.0/24"]"#,
            "[8080]",
            "[]",
        );
        manifest.excluded_paths = excluded.iter().map(|path| (*path).to_owned()).collect();
        TargetGate::new(manifest)
    }

    /// B6: no spelling of an excluded path gets through.
    #[test]
    fn excluded_paths_cannot_be_respelled() {
        let gate = lab_gate(&["/admin/delete"]).unwrap();
        for path in [
            "/admin/delete",
            "/admin/delete/",
            "/ADMIN/Delete",
            "/admin/delete?x=1",
            "/admin/%64elete",
            "/admin/%44elete",
            "/admin%2Fdelete",
            "/admin%2fdelete",
            "/admin%5Cdelete",
            "/admin\\delete",
            "/admin%252Fdelete",
            "//admin/delete",
            "/admin//delete",
            "/admin/./delete",
            "/admin/%2e/delete",
            "/x/../admin/delete",
            "/x/%2E%2E/admin/delete",
            "/admin/delete#x",
            "/admin/delete;x",
            "/admin/delete%3Bx",
            "/admin;v=1/delete",
            "/admin/delete%00",
            "/admin/delete%20",
            "/admin/delete%",
            "/admin/delete%zz",
        ] {
            assert!(gate.check_path(path).is_err(), "{path}");
        }
        for path in [
            "/",
            "/admin",
            "/admin/delete-other",
            "/items?next=%2Fadmin%2Fdelete",
            "/caf%C3%A9",
        ] {
            assert!(gate.check_path(path).is_ok(), "{path}");
        }
        let long_query = format!("/search?q={}", "a".repeat(8_000));
        assert!(gate.check_path(&long_query).is_ok());
    }

    /// B6: the manifest entries are normalized the same way as requests.
    #[test]
    fn excluded_entries_are_normalized() {
        for (entry, blocked) in [
            ("/admin/delete/", "/admin/delete"),
            ("/admin/delete?confirm=1", "/admin/delete"),
            ("/caf%C3%A9", "/caf%c3%a9"),
            ("/", "/anything"),
        ] {
            let gate = lab_gate(&[entry]).unwrap();
            assert!(gate.check_path(blocked).is_err(), "{entry} {blocked}");
        }
        for entry in ["/admin//delete", "/a/../b", "/admin%2Fdelete"] {
            assert!(
                matches!(lab_gate(&[entry]), Err(GateError::Contract(_))),
                "{entry}"
            );
        }
    }

    /// B7: every interface address of the runner is denied, in IPv4 form too.
    #[test]
    fn every_runner_address_is_denied() {
        let denied = runner_addresses().unwrap();
        assert!(denied.contains(&parse_ip("127.0.0.1").unwrap()));
        assert!(
            !denied
                .iter()
                .any(|ip| matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()))
        );
        for interface in nix::ifaddrs::getifaddrs().unwrap() {
            let Some(v4) = interface
                .address
                .as_ref()
                .and_then(|address| address.as_sockaddr_in())
            else {
                continue;
            };
            let own = IpAddr::V4(v4.ip());
            assert!(denied.contains(&own), "{own}");
            // A lab allowlist that covers the address still does not open it.
            let cidrs = format!(r#"["{own}/32"]"#);
            let manifest = make_manifest(
                "local-lab",
                "L1",
                "dast-passthrough",
                r#"["lab-web"]"#,
                r#"["10.20.0.0/24"]"#,
                "[8080]",
                "[]",
            );
            let mut manifest = manifest;
            manifest.allowed_ip_cidrs = serde_json::from_str(&cidrs).unwrap();
            if let Ok(gate) = TargetGate::new(manifest) {
                assert!(gate.check_ip(own).is_err(), "{own}");
            }
        }
    }

    #[test]
    fn http_reply_parsing_handles_length_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let reply = parse_http_reply(plain, 1024).unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"hello");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let reply = parse_http_reply(chunked, 1024).unwrap();
        assert_eq!(reply.body, b"hello");
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n";
        let reply = parse_http_reply(redirect, 1024).unwrap();
        assert_eq!(reply.status, 302);
        assert_eq!(reply.header("location"), Some("/next"));
        assert!(parse_http_reply(b"garbage", 1024).is_err());
        assert!(parse_http_reply(plain, 2).is_err());
    }

    #[test]
    fn https_fetch_verifies_the_certificate_and_pins_the_address() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::net::TcpListener;
        use std::sync::Arc;

        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, ca_key);
        let leaf_params = CertificateParams::new(vec!["shop.example.com".to_owned()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone(), ca_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        server_config.alpn_protocols = Vec::new();
        let config = Arc::new(server_config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while tls.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let body = b"oxi-redline-verify=nonce";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(response.as_bytes()).unwrap();
            tls.write_all(body).unwrap();
            tls.flush().unwrap();
        });
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let reply = fetch_https_sync(
            &roots,
            "shop.example.com",
            IpAddr::from([127, 0, 0, 1]),
            address.port(),
            "/.well-known/oxi-redline-verify.txt",
            Duration::from_secs(5),
            1024,
        )
        .unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"oxi-redline-verify=nonce");
        server.join().unwrap();
    }

    #[test]
    fn shared_hosting_list_covers_common_cdns() {
        for host in [
            "x.cloudfront.net",
            "x.amazonaws.com",
            "x.azurewebsites.net",
            "x.fastly.net",
            "x.vercel.app",
            "x.github.io",
        ] {
            assert!(is_shared_hosting(host), "{host}");
        }
        assert!(!is_shared_hosting("shop.example.com"));
    }

    fn txt_answer(query: &[u8], text: &str) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(&u16::try_from(text.len() + 1).unwrap().to_be_bytes());
        reply.push(u8::try_from(text.len()).unwrap());
        reply.extend_from_slice(text.as_bytes());
        reply
    }

    /// One DNS server on `bind` that answers a single query with `answer`.
    fn dns_stand(
        bind: &str,
        answer: impl FnOnce(&UdpSocket, SocketAddr, Vec<u8>) + Send + 'static,
    ) -> NetworkVerifier {
        let server = UdpSocket::bind(bind).unwrap();
        let address = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (read, peer) = server.recv_from(&mut buffer).unwrap();
            answer(&server, peer, buffer[..read].to_vec());
        });
        let mut verifier =
            NetworkVerifier::with_dns_and_roots(address, RootCertStore::empty(), 443);
        verifier.timeout = Duration::from_secs(1);
        verifier
    }

    #[test]
    fn txt_records_are_read_from_an_ipv6_resolver() {
        if UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("skipped: this host has no IPv6 loopback");
            return;
        }
        let mut verifier = dns_stand("[::1]:0", |server, peer, query| {
            server.send_to(&txt_answer(&query, "six"), peer).unwrap();
        });
        assert_eq!(
            verifier.lookup_txt("_oxi-redline-verify.shop.example.com"),
            Ok(vec!["six".to_owned()])
        );
    }

    #[test]
    fn a_txt_answer_from_another_address_is_ignored() {
        let mut verifier = dns_stand("127.0.0.1:0", |server, peer, query| {
            let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
            stranger
                .send_to(&txt_answer(&query, "forged"), peer)
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
            server.send_to(&txt_answer(&query, "true"), peer).unwrap();
        });
        assert_eq!(
            verifier.lookup_txt("_oxi-redline-verify.shop.example.com"),
            Ok(vec!["true".to_owned()])
        );
    }

    #[test]
    fn a_txt_answer_to_another_question_is_refused() {
        type Tamper = fn(&mut Vec<u8>);
        let tampers: [(&str, Tamper); 3] = [
            // The first letter of the first label of the question.
            ("another name", |reply| reply[13] = b'x'),
            ("not a response", |reply| reply[2] = 0x01),
            ("no question", |reply| reply[5] = 0),
        ];
        for (label, tamper) in tampers {
            let mut verifier = dns_stand("127.0.0.1:0", move |server, peer, query| {
                let mut reply = txt_answer(&query, "record");
                tamper(&mut reply);
                server.send_to(&reply, peer).unwrap();
            });
            assert!(
                verifier
                    .lookup_txt("_oxi-redline-verify.shop.example.com")
                    .is_err(),
                "{label}"
            );
        }
    }

    /// A server that keeps every single read just inside the timeout.
    #[test]
    fn the_https_proof_has_one_deadline_for_the_whole_download() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // A TLS handshake record that announces 16 KiB and trickles them.
            if stream.write_all(&[22, 3, 3, 0x40, 0x00]).is_err() {
                return;
            }
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(100));
                if stream.write_all(&[0]).is_err() {
                    return;
                }
            }
        });
        let started = std::time::Instant::now();
        let result = fetch_https_sync(
            &RootCertStore::empty(),
            "shop.example.com",
            address.ip(),
            address.port(),
            "/",
            Duration::from_millis(500),
            1024,
        );
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }
}
