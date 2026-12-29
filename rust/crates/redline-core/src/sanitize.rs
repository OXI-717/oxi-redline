//! Redaction of secrets and personal data before storage, hashing or model use.
//!
//! The rules live in `schemas/v1/sanitizer-rules.json` and are shared with the
//! TypeScript plugin. They run on bytes with Unicode mode off, which gives the
//! same matches as JavaScript regular expressions without the `u` flag.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::identity::sha256_hex;

/// Upper bound of `verbatim_slice` in bytes.
pub const MAX_SLICE_BYTES: usize = 64 * 1024;

const MARKER_START: &[u8] = b"[REDACTED:";
const MARKER_MAX: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    pattern: String,
    ignore_case: bool,
    replacement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[allow(dead_code)]
    schema_version: String,
    #[allow(dead_code)]
    description: String,
    argv_secret_flag: String,
    argv_userinfo_flags: Vec<String>,
    argv_replacement: String,
    rules: Vec<RawRule>,
}

struct Rules {
    rules: Vec<(Regex, String)>,
    argv_secret_flag: Regex,
    argv_userinfo_flags: Vec<String>,
    argv_replacement: String,
}

fn compile(id: &str, pattern: &str, ignore_case: bool) -> Regex {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(ignore_case)
        .build()
        .unwrap_or_else(|error| panic!("built-in sanitizer rule {id} is invalid: {error}"))
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    let raw: RawRules =
        serde_json::from_str(include_str!("../../../../schemas/v1/sanitizer-rules.json"))
            .expect("built-in sanitizer rules are valid JSON");
    Rules {
        rules: raw
            .rules
            .iter()
            .map(|rule| {
                (
                    compile(&rule.id, &rule.pattern, rule.ignore_case),
                    rule.replacement.clone(),
                )
            })
            .collect(),
        argv_secret_flag: compile("argv_secret_flag", &raw.argv_secret_flag, true),
        argv_userinfo_flags: raw.argv_userinfo_flags,
        argv_replacement: raw.argv_replacement,
    }
});

/// Applies every rule in order. Works on arbitrary bytes.
pub fn sanitize_bytes(input: &[u8]) -> Vec<u8> {
    let mut current = Cow::Borrowed(input);
    for (regex, replacement) in &RULES.rules {
        if let Cow::Owned(next) = regex.replace_all(&current, replacement.as_bytes()) {
            current = Cow::Owned(next);
        }
    }
    current.into_owned()
}

/// Sanitizes text. Must run before the text is stored, hashed or sent anywhere.
pub fn sanitize_before_hash(input: &str) -> String {
    match String::from_utf8(sanitize_bytes(input.as_bytes())) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// Sanitizes an argument vector. Sensitive flags need more than a per-argument
/// pass: the whole value goes, both in `--flag value` and in `--flag=value`.
pub fn sanitize_argv<S: AsRef<str>>(argv: &[S]) -> Vec<String> {
    let rules = &*RULES;
    let takes_secret = |flag: &str| {
        rules.argv_secret_flag.is_match(flag.as_bytes())
            || rules.argv_userinfo_flags.iter().any(|name| name == flag)
    };
    let mut redact_next = false;
    argv.iter()
        .map(|argument| {
            let argument = argument.as_ref();
            if std::mem::take(&mut redact_next) {
                return rules.argv_replacement.clone();
            }
            if let Some((flag, value)) = argument.split_once('=')
                && !value.is_empty()
                && takes_secret(flag)
            {
                let flag = sanitize_before_hash(flag);
                return format!("{flag}={}", rules.argv_replacement);
            }
            redact_next = takes_secret(argument);
            sanitize_before_hash(argument)
        })
        .collect()
}

/// A sanitized, bounded slice ready for an `EvidenceRecord`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceSlice {
    /// `utf-8` or `base64`, as in the contract.
    pub slice_encoding: &'static str,
    pub verbatim_slice: String,
    pub slice_start: u64,
    pub slice_end: u64,
    pub redacted_sha256: String,
    pub raw_sha256: String,
    pub truncated: bool,
}

/// Cuts at most `limit` bytes without splitting a UTF-8 character or a
/// redaction marker.
fn cut(bytes: &[u8], limit: usize) -> &[u8] {
    if bytes.len() <= limit {
        return bytes;
    }
    let mut end = limit;
    if std::str::from_utf8(bytes).is_ok() {
        while end > 0 && bytes[end] & 0b1100_0000 == 0b1000_0000 {
            end -= 1;
        }
    }
    let window = end.saturating_sub(MARKER_MAX);
    if let Some(open) = bytes[window..end].iter().rposition(|byte| *byte == b'[') {
        let tail = &bytes[window + open..end];
        let shared = tail.len().min(MARKER_START.len());
        if tail[..shared] == MARKER_START[..shared] && !tail.contains(&b']') {
            end = window + open;
        }
    }
    &bytes[..end]
}

/// Sanitizes the whole artifact first, then takes a bounded slice from its
/// start. Doing it in this order means a secret cannot survive by straddling
/// the cut.
pub fn prepare_evidence(raw: &[u8]) -> EvidenceSlice {
    let sanitized = sanitize_bytes(raw);
    let is_text = std::str::from_utf8(&sanitized).is_ok();
    // base64 grows by 4/3 and the encoded form must fit the same limit.
    let limit = if is_text {
        MAX_SLICE_BYTES
    } else {
        MAX_SLICE_BYTES / 4 * 3
    };
    let mut slice = cut(&sanitized, limit).to_vec();
    // A cut can create a new match at the very end; repeat until stable.
    for _ in 0..8 {
        let again = sanitize_bytes(&slice);
        if again == slice {
            break;
        }
        slice = cut(&again, limit).to_vec();
    }
    let (slice_encoding, verbatim_slice) = match std::str::from_utf8(&slice) {
        Ok(text) if is_text => ("utf-8", text.to_owned()),
        _ => ("base64", base64_encode(&slice)),
    };
    EvidenceSlice {
        slice_encoding,
        verbatim_slice,
        slice_start: 0,
        slice_end: slice.len() as u64,
        redacted_sha256: sha256_hex(&slice),
        raw_sha256: sha256_hex(raw),
        truncated: slice.len() < sanitized.len(),
    }
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .chain(std::iter::repeat(&0))
            .take(3)
            .fold(0usize, |acc, byte| acc << 8 | usize::from(*byte));
        for position in 0..4 {
            if position <= chunk.len() {
                out.push(char::from(BASE64[group >> (18 - 6 * position) & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict standard base64: canonical padding, no whitespace, no trailing bits.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let padding = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 {
            return None;
        }
        let mut group = 0usize;
        for byte in &chunk[..4 - padding] {
            group = group << 6 | BASE64.iter().position(|candidate| candidate == byte)?;
        }
        group <<= 6 * padding;
        out.extend((0..3 - padding).map(|index| (group >> (16 - 8 * index)) as u8));
    }
    // Rejects padding in the middle and non-zero trailing bits.
    (base64_encode(&out) == text).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &str = "MARKERTOKEN0123456789";

    #[test]
    fn marker_token_never_reaches_the_slice() {
        for raw in [
            format!("Authorization: Bearer {MARKER}\r\n"),
            format!("{{\"api_key\":\"{MARKER}\"}}"),
            format!("https://user:{MARKER}@example.com/"),
            format!("export VENDOR_TOKEN={MARKER}"),
        ] {
            let slice = prepare_evidence(raw.as_bytes());
            assert!(!slice.verbatim_slice.contains(MARKER), "{slice:?}");
            assert_eq!(
                slice.redacted_sha256,
                sha256_hex(slice.verbatim_slice.as_bytes())
            );
            assert_ne!(slice.redacted_sha256, slice.raw_sha256);
        }
    }

    #[test]
    fn secret_across_the_cut_does_not_survive() {
        for shift in 0..48 {
            let raw = format!(
                "{} password={MARKER} {}",
                "x".repeat(MAX_SLICE_BYTES - 40 + shift),
                "y".repeat(100)
            );
            let slice = prepare_evidence(raw.as_bytes());
            assert!(slice.truncated);
            assert!(slice.verbatim_slice.len() <= MAX_SLICE_BYTES);
            assert!(!slice.verbatim_slice.contains("MARK"), "shift {shift}");
            assert_eq!(
                sanitize_before_hash(&slice.verbatim_slice),
                slice.verbatim_slice,
                "shift {shift} is not stable"
            );
        }
    }

    #[test]
    fn cut_respects_character_boundaries() {
        let raw = "я".repeat(MAX_SLICE_BYTES);
        let slice = prepare_evidence(format!("a{raw}").as_bytes());
        assert_eq!(slice.slice_encoding, "utf-8");
        assert_eq!(slice.verbatim_slice.len(), MAX_SLICE_BYTES - 1);
    }

    #[test]
    fn binary_is_sanitized_and_bounded() {
        let mut raw = vec![0xff, 0x00];
        raw.extend_from_slice(format!("token={MARKER} ").as_bytes());
        raw.resize(200_000, 0xfe);
        let slice = prepare_evidence(&raw);
        assert_eq!(slice.slice_encoding, "base64");
        assert!(slice.verbatim_slice.len() <= MAX_SLICE_BYTES);
        let decoded = base64_decode(&slice.verbatim_slice).unwrap();
        assert!(!String::from_utf8_lossy(&decoded).contains(MARKER));
        assert_eq!(slice.redacted_sha256, sha256_hex(&decoded));
    }

    #[test]
    fn pgp_private_key_blocks_are_redacted() {
        // Assembled in parts so that no key header is stored in the repository.
        let begin = ["-----BEGIN PGP", "PRIVATE KEY BLOCK-----"].join(" ");
        let end = ["-----END PGP", "PRIVATE KEY BLOCK-----"].join(" ");
        let input = format!("before\n{begin}\n\n{MARKER}\n=Ab1d\n{end}\nafter");
        let output = sanitize_before_hash(&input);
        assert_eq!(output, "before\n[REDACTED:private-key]\nafter");
        assert_eq!(sanitize_before_hash(&output), output);
    }

    #[test]
    fn base64_round_trips_and_is_strict() {
        for length in 0..70u8 {
            let bytes: Vec<u8> = (0..length).map(|value| value.wrapping_mul(37)).collect();
            assert_eq!(base64_decode(&base64_encode(&bytes)).unwrap(), bytes);
        }
        for bad in ["A", "AB=C", "AA==AAAA", "AB==", "A A=", "===="] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
    }
}
