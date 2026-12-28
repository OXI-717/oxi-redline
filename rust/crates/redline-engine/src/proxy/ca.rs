//! Ephemeral per-run certificate authority for the `dast-mitm` profile.
//!
//! The CA lives only in memory. Its Name Constraints extension permits only the
//! DNS names of the manifest, so a leaf certificate cannot be issued for a host
//! outside the allowlist.

use std::collections::HashMap;
use std::sync::Mutex;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, GeneralSubtree, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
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
    /// listed hosts (wildcards are converted to DNS subtrees).
    pub fn new(allowed_hosts: &[String]) -> Result<Self, CaError> {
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
        let permitted = allowed_hosts
            .iter()
            .filter_map(|host| {
                let host = host.to_ascii_lowercase();
                if host.parse::<std::net::IpAddr>().is_ok() {
                    None
                } else if let Some(suffix) = host.strip_prefix("*.") {
                    Some(GeneralSubtree::DnsName(format!(".{suffix}")))
                } else {
                    Some(GeneralSubtree::DnsName(host))
                }
            })
            .collect::<Vec<_>>();
        if !permitted.is_empty() {
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: permitted,
                excluded_subtrees: Vec::new(),
            });
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::parse_x509_certificate;

    #[test]
    fn ca_has_name_constraints_for_the_allowlist() {
        let ca = EphemeralCa::new(&[
            "shop.example.com".to_owned(),
            "*.api.example.com".to_owned(),
            "10.20.0.5".to_owned(),
        ])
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
        assert_eq!(permitted.len(), 2, "IP hosts are not DNS subtrees");
        let names: Vec<String> = permitted
            .iter()
            .map(|subtree| format!("{:?}", subtree.base))
            .collect();
        assert!(names.iter().any(|name| name.contains("shop.example.com")));
        assert!(names.iter().any(|name| name.contains(".api.example.com")));
    }

    #[test]
    fn leaves_are_issued_per_host_and_cached() {
        let ca = EphemeralCa::new(&["shop.example.com".to_owned()]).unwrap();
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
        let ca = EphemeralCa::new(&[
            "shop.example.com".to_owned(),
            "*.api.example.com".to_owned(),
        ])
        .unwrap();
        assert!(ca.leaf_for("shop.example.com").is_ok());
        assert!(ca.leaf_for("v1.api.example.com").is_ok());
        assert!(ca.leaf_for("evil.example.com").is_err());
        assert!(ca.leaf_for("api.example.com").is_err());
        assert!(ca.leaf_for("a.b.api.example.com").is_err());
    }

    #[test]
    fn leaf_keys_differ_between_hosts() {
        let ca = EphemeralCa::new(&["shop.example.com".to_owned(), "lab-web".to_owned()]).unwrap();
        let one = ca.leaf_for("shop.example.com").unwrap();
        let two = ca.leaf_for("lab-web").unwrap();
        assert_ne!(one.chain[0], two.chain[0]);
    }
}
