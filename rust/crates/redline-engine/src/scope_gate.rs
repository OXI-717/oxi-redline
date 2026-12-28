//! Scope gate: target manifest, ownership proof and address policy.
//!
//! Every connection of the proxy, the TLS probe and the watchdog passes the
//! gate first. The gate is intentionally synchronous for ownership checks: it
//! runs before a listening socket exists and can be re-run periodically.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    SharedHostingBlocked(String),
    InvalidAuthority(String),
    Ownership(String),
    Dns(String),
    Network(String),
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
            Self::SharedHostingBlocked(host) => {
                write!(f, "host {host} is shared hosting without a pinned-IP proof")
            }
            Self::InvalidAuthority(authority) => {
                write!(f, "invalid host:port authority {authority}")
            }
            Self::Ownership(reason) => write!(f, "ownership proof: {reason}"),
            Self::Dns(reason) => write!(f, "dns: {reason}"),
            Self::Network(reason) => write!(f, "network: {reason}"),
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
    #[cfg(test)]
    test_allow_loopback: bool,
}

impl TargetGate {
    pub fn new(manifest: TargetManifest) -> Result<Self, GateError> {
        manifest
            .validate()
            .map_err(|error| GateError::Contract(error.to_string()))?;
        let policy = manifest.scope_policy()?;
        let policy = policy.deny_runner_addresses(runner_addresses());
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
            #[cfg(test)]
            test_allow_loopback: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn allow_loopback_for_tests(&mut self) {
        self.test_allow_loopback = true;
    }

    pub fn manifest(&self) -> &TargetManifest {
        &self.manifest
    }

    pub fn policy(&self) -> &ScopePolicy {
        &self.policy
    }

    /// Checks an address right before the connection is made.
    pub fn check_ip(&self, address: IpAddr) -> Result<(), GateError> {
        #[cfg(test)]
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
        Ok(())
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
        if !path.starts_with('/') {
            return Err(GateError::PathExcluded(path.to_owned()));
        }
        let clean = path.split('?').next().unwrap_or(path);
        for excluded in &self.manifest.excluded_paths {
            let matches = clean == excluded
                || (clean.starts_with(excluded.as_str())
                    && (excluded.ends_with('/')
                        || clean.as_bytes().get(excluded.len()) == Some(&b'/')));
            if matches {
                return Err(GateError::PathExcluded(clean.to_owned()));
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
        let contour = self.manifest.contour;
        let external = matches!(contour, Contour::ExternalOwned | Contour::StagingCopy);
        let active = self.manifest.max_level >= Level::L2
            || self.manifest.network_profile == NetworkProfile::Load;
        let checks = &self.manifest.ownership_proof.checks;

        if external && checks.is_empty() {
            return Err(GateError::Ownership(
                "an external contour needs at least one ownership check".to_owned(),
            ));
        }
        if external && active {
            let pinned = checks
                .iter()
                .any(|check| check.method == OwnershipMethod::WellKnownPinnedIp);
            if !pinned {
                return Err(GateError::Ownership(
                    "active checks need a pinned-IP ownership check".to_owned(),
                ));
            }
        }
        for check in checks {
            self.verify_check(check, verifier, now, external)?;
        }
        Ok(())
    }

    fn verify_check(
        &self,
        check: &OwnershipCheck,
        verifier: &mut dyn OwnershipVerifier,
        now: UtcInstant,
        external: bool,
    ) -> Result<(), GateError> {
        let subject = check.subject.to_ascii_lowercase();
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
                if token_matches(&records, &check.nonce_sha256) {
                    Ok(())
                } else {
                    Err(GateError::Ownership(format!(
                        "no TXT record of {name} matches nonce_sha256"
                    )))
                }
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
                let mut host = subject.clone();
                let mut path = "/.well-known/oxi-redline-verify.txt".to_owned();
                let mut port = port;
                for _ in 0..=MAX_REDIRECTS {
                    let addresses = verifier.resolve(&host).map_err(GateError::Dns)?;
                    self.check_resolved(&addresses)?;
                    let ip = addresses[0];
                    let reply = verifier
                        .fetch_https(&host, ip, port, &path)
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
                        let (next_host, next_port, next_path) =
                            self.redirect_target(&host, port, location)?;
                        host = next_host;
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
                    let body = String::from_utf8_lossy(&reply.body);
                    let records: Vec<String> =
                        body.lines().map(|line| line.trim().to_owned()).collect();
                    return if token_matches(&records, &check.nonce_sha256) {
                        Ok(())
                    } else {
                        Err(GateError::Ownership(
                            "the verification file does not match nonce_sha256".to_owned(),
                        ))
                    };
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
        current_host: &str,
        current_port: u16,
        location: &str,
    ) -> Result<(String, u16, String), GateError> {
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
            (
                current_host.to_ascii_lowercase(),
                current_port,
                location.to_owned(),
            )
        } else {
            return Err(GateError::Ownership(
                "a redirect must stay on https".to_owned(),
            ));
        };
        if !self.manifest.allowed_ports.contains(&port) {
            return Err(GateError::PortNotAllowed(port));
        }
        self.check_host_port(&host, port)?;
        Ok((host, port, path))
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

/// Checks whether a TXT record or verification file carries the nonce whose
/// hash is `nonce_sha256`.
pub fn token_matches(records: &[String], nonce_sha256: &str) -> bool {
    for record in records {
        let trimmed = record.trim();
        let mut candidates: Vec<&str> = Vec::new();
        if !trimmed.is_empty() {
            candidates.push(trimmed);
        }
        for token in trimmed.split_whitespace() {
            candidates.push(token);
            if let Some((_, value)) = token.split_once('=') {
                candidates.push(value);
            }
        }
        for candidate in candidates {
            if !candidate.is_empty() && sha256_hex(candidate.as_bytes()) == nonce_sha256 {
                return true;
            }
        }
    }
    false
}

/// Interface addresses of the runner. A lab CIDR that covers the runner's own
/// network must not reach the runner.
pub fn runner_addresses() -> Vec<IpAddr> {
    let mut addresses = BTreeSet::new();
    for probe in ["192.0.2.1:9", "2001:db8::1:9"] {
        if let Ok(socket) = UdpSocket::bind(unspecified_for(probe))
            && socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
        {
            addresses.insert(local.ip());
        }
    }
    addresses.into_iter().collect()
}

fn unspecified_for(probe: &str) -> &'static str {
    if probe.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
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
        let id: u16 = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_nanos())
            .unwrap_or(0)
            & 0xffff) as u16;
        let query = build_txt_query(id, name)?;
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
        socket
            .set_read_timeout(Some(self.timeout))
            .map_err(|error| error.to_string())?;
        socket
            .send_to(&query, self.dns)
            .map_err(|error| error.to_string())?;
        let mut buffer = vec![0u8; 4096];
        let (read, _) = socket
            .recv_from(&mut buffer)
            .map_err(|error| format!("no DNS answer: {error}"))?;
        parse_txt_response(&buffer[..read], id)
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

/// Synchronous HTTPS GET with certificate verification and a pinned address.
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
    let stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)
        .map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    let mut stream = StreamOwned::new(connection, stream);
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

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, String> {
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
        let proof = check_json("well-known-pinned-ip", "site.cloudfront.net", "nonce-1");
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
        let proof = check_json("dns-txt", "shop.example.com", "nonce-abc");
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
            vec!["oxi-redline-verify=nonce-abc".to_owned()],
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_ok());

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
        let proof = check_json("well-known-pinned-ip", "shop.example.com", "nonce-xyz");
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
                headers: Vec::new(),
                body: b"oxi-redline-verify=nonce-xyz\n".to_vec(),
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
                headers: Vec::new(),
                body: b"oxi-redline-verify=nonce-xyz".to_vec(),
            },
        );
        assert!(gate.verify_ownership(&mut rebinding, NOW).is_err());
    }

    #[test]
    fn redirects_are_checked_again_against_the_manifest() {
        let proof = check_json("well-known-pinned-ip", "shop.example.com", "nonce-xyz");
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
                headers: Vec::new(),
                body: b"oxi-redline-verify=nonce-xyz".to_vec(),
            },
        );
        assert!(gate.verify_ownership(&mut verifier, NOW).is_ok());
    }

    #[test]
    fn active_external_checks_need_a_pinned_ip_proof() {
        let proof = check_json("dns-txt", "shop.example.com", "nonce-abc");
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
            vec!["oxi-redline-verify=nonce-abc".to_owned()],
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

    #[test]
    fn nonce_tokens_accept_the_documented_form() {
        let hash = sha256_hex(b"nonce-1");
        assert!(token_matches(
            &["oxi-redline-verify=nonce-1".to_string()],
            &hash
        ));
        assert!(token_matches(&["nonce-1".to_owned()], &hash));
        assert!(token_matches(&["prefix nonce-1 suffix".to_string()], &hash));
        assert!(!token_matches(&["nonce-2".to_owned()], &hash));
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
}
