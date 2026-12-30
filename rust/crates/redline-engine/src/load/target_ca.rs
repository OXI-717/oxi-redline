//! Strict reader for a private target CA PEM file.
//!
//! The file is a local operator input: it must be a regular, non-symlink file
//! of at most 256 KiB and contain only valid CERTIFICATE PEM blocks. Every
//! certificate is parsed into a rustls root store before use; TLS verification
//! itself is never disabled.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use base64::{Engine, engine::general_purpose::STANDARD};
use nix::fcntl::OFlag;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;

use super::Check;

const MAX_CA_BYTES: u64 = 256 * 1024;
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Reads and validates one or more PEM certificates from `path`.
pub(crate) fn read_target_ca(path: &Path) -> Check<Vec<CertificateDer<'static>>> {
    let metadata = std::fs::symlink_metadata(path).map_err(|_| "target CA file does not exist")?;
    if metadata.file_type().is_symlink() {
        return Err("target CA file must not be a symlink");
    }
    if !metadata.is_file() {
        return Err("target CA file must be a regular file");
    }
    if metadata.len() > MAX_CA_BYTES {
        return Err("target CA file exceeds 256 KiB");
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NOFOLLOW.bits())
        .open(path)
        .map_err(|_| "cannot open target CA file")?;
    let opened = file.metadata().map_err(|_| "cannot stat target CA file")?;
    if !opened.is_file() {
        return Err("target CA file must be a regular file");
    }
    if opened.len() > MAX_CA_BYTES {
        return Err("target CA file exceeds 256 KiB");
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_CA_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read target CA file")?;
    if bytes.len() as u64 > MAX_CA_BYTES {
        return Err("target CA file exceeds 256 KiB");
    }
    parse_pem(&bytes)
}

fn parse_pem(bytes: &[u8]) -> Check<Vec<CertificateDer<'static>>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "target CA file is not valid UTF-8 PEM")?;
    let mut certificates = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(body) = current.as_mut() {
            if line == END {
                if body.is_empty() {
                    return Err("target CA file has an empty CERTIFICATE block");
                }
                let der = STANDARD
                    .decode(body.as_bytes())
                    .map_err(|_| "target CA file has invalid PEM base64")?;
                if der.is_empty() {
                    return Err("target CA file has an empty certificate");
                }
                certificates.push(CertificateDer::from(der));
                current = None;
            } else if line.starts_with("-----") {
                return Err("target CA file has an unsupported PEM block");
            } else {
                body.push_str(line);
            }
        } else if line == BEGIN {
            current = Some(String::new());
        } else {
            return Err("target CA file contains text outside a CERTIFICATE block");
        }
    }
    if current.is_some() {
        return Err("target CA file has an unterminated CERTIFICATE block");
    }
    if certificates.is_empty() {
        return Err("target CA file contains no certificates");
    }
    let mut store = RootCertStore::empty();
    for certificate in &certificates {
        store
            .add(certificate.clone())
            .map_err(|_| "target CA file contains an invalid certificate")?;
    }
    Ok(certificates)
}
