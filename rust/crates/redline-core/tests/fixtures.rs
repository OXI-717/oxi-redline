//! Every golden fixture must get the same verdict here and in TypeScript.
//!
//! `valid` fixtures parse and survive a round trip. `invalid` fixtures break the
//! JSON Schema, `semantic` fixtures pass it but break a rule on top of it: both
//! must be rejected.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use redline_core::contracts::{
    BinariesManifest, CoverageEntry, EvidenceRecord, Finding, Message, ProviderDescriptor,
    RunState, TargetManifest,
};
use redline_core::{Contract, FindingIdentity, FrameReader, sanitize_argv, sanitize_before_hash};
use serde_json::Value;

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../schemas/v1/fixtures")
}

fn round_trip<T: Contract>(text: &str) -> Result<Value, String> {
    let value = T::from_json(text).map_err(|error| error.to_string())?;
    serde_json::to_value(value).map_err(|error| error.to_string())
}

fn check(kind: &str, text: &str) -> Result<Value, String> {
    match kind {
        "target-manifest" => round_trip::<TargetManifest>(text),
        "run-state" => round_trip::<RunState>(text),
        "finding" => round_trip::<Finding>(text),
        "evidence-record" => round_trip::<EvidenceRecord>(text),
        "coverage-ledger" => round_trip::<CoverageEntry>(text),
        "provider-protocol" => round_trip::<Message>(text),
        "provider-descriptor" => round_trip::<ProviderDescriptor>(text),
        "binaries-manifest" => round_trip::<BinariesManifest>(text),
        other => panic!("no Rust type for fixture kind {other}"),
    }
}

/// Numbers compare by value: `2` and `2.0` are the same JSON number.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| same(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, a)| b.get(key).is_some_and(|b| same(a, b)))
        }
        _ => left == right,
    }
}

#[test]
fn golden_fixtures_get_the_expected_verdict() {
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in fs::read_dir(directory()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let parts: Vec<_> = name.split('.').collect();
        if parts[0] == "vectors" {
            continue;
        }
        let [kind, verdict, _, "json"] = parts[..] else {
            panic!("unexpected fixture name {name}");
        };
        let text = fs::read_to_string(&path).unwrap();
        let result = check(kind, &text);
        match verdict {
            "valid" => {
                let value = result.unwrap_or_else(|error| panic!("{name}: {error}"));
                let original: Value = serde_json::from_str(&text).unwrap();
                assert!(same(&value, &original), "{name} changed in a round trip");
            }
            "invalid" | "semantic" => assert!(result.is_err(), "{name} must be rejected"),
            other => panic!("unexpected verdict {other} in {name}"),
        }
        *seen
            .entry((kind.to_owned(), verdict.to_owned()))
            .or_default() += 1;
    }
    for kind in [
        "target-manifest",
        "run-state",
        "finding",
        "evidence-record",
        "coverage-ledger",
        "provider-protocol",
        "provider-descriptor",
        "binaries-manifest",
    ] {
        for verdict in ["valid", "invalid"] {
            assert!(
                seen.contains_key(&(kind.to_owned(), verdict.to_owned())),
                "no {verdict} fixture for {kind}"
            );
        }
    }
}

/// The same lines, byte for byte, are checked by the TypeScript reader.
#[test]
fn raw_lines_get_the_shared_verdict() {
    let file = vectors("ndjson");
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 60);
    for case in cases {
        let bytes = format!("{}\n", case["line"].as_str().unwrap());
        let mut reader = FrameReader::new(bytes.as_bytes());
        let line = reader.next_frame().unwrap().unwrap();
        let result = check(case["kind"].as_str().unwrap(), &line);
        let expected = case["accepted"].as_bool().unwrap();
        assert_eq!(result.is_ok(), expected, "{}: {result:?}", case["name"]);
    }
}

#[test]
fn removing_any_field_is_rejected() {
    fn required<T: Contract>(file: &str) {
        let text = fs::read_to_string(directory().join(file)).unwrap();
        let original: Value = serde_json::from_str(&text).unwrap();
        for key in original.as_object().unwrap().keys() {
            let mut copy = original.clone();
            copy.as_object_mut().unwrap().remove(key);
            assert!(
                T::from_json(&copy.to_string()).is_err(),
                "{file}: {key} must be required"
            );
        }
    }
    required::<TargetManifest>("target-manifest.valid.external-l1.json");
    required::<RunState>("run-state.valid.running.json");
    required::<Finding>("finding.valid.candidate.json");
    required::<EvidenceRecord>("evidence-record.valid.http-exchange.json");
    required::<CoverageEntry>("coverage-ledger.valid.pass.json");
    required::<ProviderDescriptor>("provider-descriptor.valid.example.json");
    required::<BinariesManifest>("binaries-manifest.valid.release.json");
    for kind in ["hello", "welcome", "run-start", "on-progress", "commit"] {
        required::<Message>(&format!("provider-protocol.valid.{kind}.json"));
    }
}

#[test]
fn slice_limit_counts_bytes() {
    let text = fs::read_to_string(directory().join("evidence-record.valid.binary.json")).unwrap();
    let mut record = EvidenceRecord::from_json(&text).unwrap();
    record.slice_encoding = redline_core::contracts::SliceEncoding::Utf8;
    for (slice, accepted) in [
        ("a".repeat(65_536), true),
        ("a".repeat(65_537), false),
        ("я".repeat(32_768), true),
        ("я".repeat(32_769), false),
    ] {
        record.slice_end = record.slice_start + slice.len() as u64;
        record.redacted_sha256 = redline_core::sha256_hex(slice.as_bytes());
        record.verbatim_slice = slice;
        assert_eq!(record.validate().is_ok(), accepted);
    }
}

fn vectors(name: &str) -> Value {
    let path = directory().join(format!("vectors.{name}.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
fn sanitizer_matches_the_shared_vectors() {
    let file = vectors("sanitizer");
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let name = &case["name"];
        let output = sanitize_before_hash(&strings(&case["input"]).concat());
        assert_eq!(output, case["expected"].as_str().unwrap(), "{name}");
        assert!(!output.contains("MARKER"), "{name} leaks the marker");
        assert_eq!(
            sanitize_before_hash(&output),
            output,
            "{name} is not stable"
        );
    }
    for case in file["argv"].as_array().unwrap() {
        let output = sanitize_argv(&strings(&case["input"]));
        assert_eq!(output, strings(&case["expected"]), "{}", case["name"]);
        assert!(!output.concat().contains("MARKER"));
    }
}

#[test]
fn finding_ids_match_the_shared_vectors() {
    let file = vectors("finding-id");
    let mut ids = BTreeMap::new();
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let field = |key: &str| case["input"][key].as_str().unwrap();
        let identity = FindingIdentity::new(
            field("attack_class"),
            field("asset"),
            field("location"),
            field("payload"),
        );
        let expected = |key: &str| case["expected"][key].as_str().unwrap();
        assert_eq!(identity.attack_class, expected("attack_class"), "{name}");
        assert_eq!(identity.asset, expected("asset"), "{name}");
        assert_eq!(identity.location, expected("location"), "{name}");
        assert_eq!(
            identity.normalized_payload,
            expected("normalized_payload"),
            "{name}"
        );
        assert_eq!(identity.finding_id(), expected("finding_id"), "{name}");
        assert_eq!(identity.dedup_key(), expected("dedup_key"), "{name}");
        ids.insert(name.to_owned(), identity.finding_id());
    }
    assert_eq!(ids["basic"], ids["case-and-whitespace"]);
    assert_ne!(ids["separator-injection-a"], ids["separator-injection-b"]);
    assert_eq!(
        ids["secret-in-payload-a"], ids["secret-in-payload-b"],
        "a secret must not influence a public hash"
    );
}
