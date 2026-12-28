//! Ephemeral per-run certificate authority for the `dast-mitm` profile.
//!
//! The CA lives only in memory and ends with the run window. Its Name
//! Constraints extension permits only the DNS names and addresses of the
//! manifest and excludes the whole name type the manifest does not use, so a
//! leaf certificate for another host does not verify.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Debug)]
pub enum CaError {
    Rcgen(String),
    Poisoned,
}

impl std::fmt::Display for CaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rcgen(error) => write!(f, "ephemeral CA: {error}"),
            Self::Poisoned => write!(f, "ephemeral CA cache is poisoned"),
        }
    }
}

impl std::error::Error for CaError {}

impl From<rcgen::Error> for CaError {
    fn from(error: rcgen::Error) -> Self {
        Self::Rcgen(error.to_string())
    }
}

/// A certificate and its private key ready for `rustls`.
pub struct LeafCertificate {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

impl Clone for LeafCertificate {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

pub struct EphemeralCa {
    ca_der: CertificateDer<'static>,
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
    permitted_hosts: Vec<String>,
    /// End of the run window in seconds since the Unix epoch.
    not_after: u64,
    leafs: Mutex<HashMap<String, LeafCertificate>>,
}

impl std::fmt::Debug for EphemeralCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralCa")
            .field("permitted_hosts", &self.permitted_hosts())
            .finish_non_exhaustive()
    }
}

impl EphemeralCa {
    /// Creates an ephemeral CA whose Name Constraints permit exactly the
    /// listed hosts (wildcards are converted to DNS subtrees). It expires at
    /// `not_after`, the end of the run window in Unix seconds.
    pub fn new(allowed_hosts: &[String], not_after: u64) -> Result<Self, CaError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "oxi-redline ephemeral CA");
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_after);
        params.name_constraints = Some(name_constraints(allowed_hosts));
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let ca_der = cert.der().clone();
        let ca_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Ok(Self {
            ca_der,
            ca_pem,
            issuer,
            permitted_hosts: allowed_hosts
                .iter()
                .map(|host| host.to_ascii_lowercase())
                .collect(),
            not_after,
            leafs: Mutex::new(HashMap::new()),
        })
    }

    /// PEM of the CA certificate, for `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and
    /// `NODE_EXTRA_CA_CERTS` of the sandbox.
    pub fn pem(&self) -> &str {
        &self.ca_pem
    }

    pub fn der(&self) -> &CertificateDer<'static> {
        &self.ca_der
    }

    fn permitted_hosts(&self) -> usize {
        self.leafs.lock().map_or(0, |leafs| leafs.len())
    }

    fn permits(&self, host: &str) -> bool {
        self.permitted_hosts.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix("*.") {
                host.strip_suffix(suffix)
                    .and_then(|prefix| prefix.strip_suffix('.'))
                    .is_some_and(|label| !label.is_empty() && !label.contains('.'))
            } else {
                entry == host
            }
        })
    }

    /// Issues or returns the cached leaf certificate for an allowed host.
    pub fn leaf_for(&self, host: &str) -> Result<LeafCertificate, CaError> {
        let host = host.to_ascii_lowercase();
        if !self.permits(&host) {
            return Err(CaError::Rcgen(format!(
                "host {host} is outside the CA allowlist"
            )));
        }
        if let Ok(leafs) = self.leafs.lock()
            && let Some(leaf) = leafs.get(&host)
        {
            return Ok(leaf.clone());
        }
        let mut params = CertificateParams::new(vec![host.clone()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, host.clone());
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(self.not_after);
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // The host must also be one of the SAN forms accepted by rcgen.
        if host.parse::<std::net::IpAddr>().is_err() {
            params.subject_alt_names = vec![SanType::DnsName(host.clone().try_into()?)];
        }
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let leaf = LeafCertificate {
            chain: vec![cert.der().clone(), self.ca_der.clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        };
        let mut leafs = self.leafs.lock().map_err(|_| CaError::Poisoned)?;
        leafs.insert(host, leaf.clone());
        Ok(leaf)
    }
}

/// Name Constraints of RFC 5280. A name type without a permitted subtree would
/// be unrestricted, so an unused type is excluded as a whole.
fn name_constraints(allowed_hosts: &[String]) -> NameConstraints {
    let mut names = Vec::new();
    let mut addresses = Vec::new();
    for host in allowed_hosts {
        let host = host.to_ascii_lowercase();
        if let Ok(address) = host.parse::<IpAddr>() {
            let bits = if address.is_ipv4() { 32 } else { 128 };
            addresses.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                address, bits,
            )));
        } else if let Some(suffix) = host.strip_prefix("*.") {
            names.push(GeneralSubtree::DnsName(format!(".{suffix}")));
        } else {
            names.push(GeneralSubtree::DnsName(host));
        }
    }
    let mut excluded_subtrees = Vec::new();
    if names.is_empty() {
        // The empty DNS constraint matches every name.
        excluded_subtrees.push(GeneralSubtree::DnsName(String::new()));
    }
    if addresses.is_empty() {
        for any in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            excluded_subtrees.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                any, 0,
            )));
        }
    }
    names.append(&mut addresses);
    NameConstraints {
        permitted_subtrees: names,
        excluded_subtrees,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::parse_x509_certificate;

    /// A run window that ends far in the future.
    const END: u64 = 4_000_000_000;

    #[test]
    fn the_certificates_end_with_the_run_window() {
        let ca = EphemeralCa::new(&["shop.example.com".to_owned()], END).unwrap();
        let leaf = ca.leaf_for("shop.example.com").unwrap();
        for der in [ca.der(), &leaf.chain[0]] {
            let (_, parsed) = parse_x509_certificate(der.as_ref()).unwrap();
            assert_eq!(parsed.validity().not_after.timestamp(), 4_000_000_000);
        }
    }

    #[test]
    fn ca_has_name_constraints_for_the_allowlist() {
        let ca = EphemeralCa::new(
            &[
                "shop.example.com".to_owned(),
                "*.api.example.com".to_owned(),
                "10.20.0.5".to_owned(),
            ],
            END,
        )
        .unwrap();
        assert!(ca.pem().contains("CERTIFICATE"));
        let (_, parsed) = parse_x509_certificate(ca.der().as_ref()).unwrap();
        let constraints = parsed
            .name_constraints()
            .unwrap()
            .expect("name constraints extension");
        let permitted = constraints
            .value
            .permitted_subtrees
            .clone()
            .unwrap_or_default();
        assert_eq!(permitted.len(), 3, "two DNS subtrees and one address");
        let names: Vec<String> = permitted
            .iter()
            .map(|subtree| format!("{:?}", subtree.base))
            .collect();
        assert!(names.iter().any(|name| name.contains("shop.example.com")));
        assert!(names.iter().any(|name| name.contains(".api.example.com")));
    }

    #[test]
    fn leaves_are_issued_per_host_and_cached() {
        let ca = EphemeralCa::new(&["shop.example.com".to_owned()], END).unwrap();
        let first = ca.leaf_for("shop.example.com").unwrap();
        let second = ca.leaf_for("shop.example.com").unwrap();
        assert_eq!(first.chain.len(), 2);
        assert_eq!(first.chain[0], second.chain[0]);
        let (_, parsed) = parse_x509_certificate(first.chain[0].as_ref()).unwrap();
        let san = parsed
            .subject_alternative_name()
            .unwrap()
            .expect("SAN extension");
        let text = format!("{:?}", san.value.general_names);
        assert!(text.contains("shop.example.com"));
        assert_eq!(ca.permitted_hosts(), 1);
    }

    #[test]
    fn hosts_outside_the_allowlist_are_not_issued() {
        let ca = EphemeralCa::new(
            &[
                "shop.example.com".to_owned(),
                "*.api.example.com".to_owned(),
            ],
            END,
        )
        .unwrap();
        assert!(ca.leaf_for("shop.example.com").is_ok());
        assert!(ca.leaf_for("v1.api.example.com").is_ok());
        assert!(ca.leaf_for("evil.example.com").is_err());
        assert!(ca.leaf_for("api.example.com").is_err());
        assert!(ca.leaf_for("a.b.api.example.com").is_err());
    }

    #[test]
    fn leaf_keys_differ_between_hosts() {
        let ca =
            EphemeralCa::new(&["shop.example.com".to_owned(), "lab-web".to_owned()], END).unwrap();
        let one = ca.leaf_for("shop.example.com").unwrap();
        let two = ca.leaf_for("lab-web").unwrap();
        assert_ne!(one.chain[0], two.chain[0]);
    }

    /// Signs `name` with the CA key past the allowlist and asks a real TLS
    /// verifier whether the CA constraints let the leaf through.
    fn accepted_by_a_client(ca: &EphemeralCa, name: &str) -> bool {
        use rustls::client::WebPkiServerVerifier;
        use rustls::client::danger::ServerCertVerifier as _;
        use rustls_pki_types::{ServerName, UnixTime};

        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &ca.issuer).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            crate::tls::provider(),
        )
        .build()
        .unwrap();
        verifier
            .verify_server_cert(
                leaf.der(),
                &[],
                &ServerName::try_from(name.to_owned()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    #[test]
    fn the_ca_cannot_vouch_for_a_name_of_an_unused_type_or_address() {
        let dns_only = EphemeralCa::new(&["shop.example.com".to_owned()], END).unwrap();
        assert!(accepted_by_a_client(&dns_only, "shop.example.com"));
        assert!(!accepted_by_a_client(&dns_only, "evil.example.net"));
        assert!(!accepted_by_a_client(&dns_only, "10.20.0.5"));
        assert!(!accepted_by_a_client(&dns_only, "fd00:20::5"));

        let address_only = EphemeralCa::new(&["10.20.0.5".to_owned()], END).unwrap();
        assert!(accepted_by_a_client(&address_only, "10.20.0.5"));
        assert!(!accepted_by_a_client(&address_only, "10.20.0.6"));
        assert!(!accepted_by_a_client(&address_only, "fd00:20::5"));
        assert!(!accepted_by_a_client(&address_only, "shop.example.com"));

        let both = EphemeralCa::new(
            &["shop.example.com".to_owned(), "10.20.0.5".to_owned()],
            END,
        )
        .unwrap();
        assert!(accepted_by_a_client(&both, "shop.example.com"));
        assert!(accepted_by_a_client(&both, "10.20.0.5"));
        assert!(!accepted_by_a_client(&both, "10.20.0.6"));
    }
}
