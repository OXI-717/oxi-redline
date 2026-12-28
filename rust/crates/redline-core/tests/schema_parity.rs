//! Proves that patterns and enums in Rust equal those in the JSON Schemas.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use redline_core::contracts::patterns::Pattern;
use redline_core::contracts::{
    BinaryName, CapabilityState, Channel, CommitOutcome, ContactChannel, Contour, CoverageStatus,
    EnvName, FindingStatus, GuaranteeLevel, HttpMethod, Level, LlmStatus, Message, NetworkProfile,
    OwnershipMethod, PrivacyClass, RefuterKind, ReproducerKind, RunPhase, Severity, SliceEncoding,
    TargetTriple, capability,
};
use redline_core::{MAX_LINE_BYTES, MAX_SLICE_BYTES, SCHEMA_VERSION};
use serde_json::Value;

fn schema(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../schemas/v1")
        .join(format!("{name}.schema.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn at(file: &str, pointer: &str) -> Value {
    schema(file)
        .pointer(pointer)
        .unwrap_or_else(|| panic!("{file} has no {pointer}"))
        .clone()
}

#[test]
fn patterns_equal_the_schemas() {
    for (regex, file, pointer) in Pattern::SOURCES {
        assert_eq!(at(file, pointer), *regex, "{file}{pointer}");
    }
}

#[test]
fn enums_equal_the_schemas() {
    let protocol = "provider-protocol";
    let binaries = "/$defs/binaries_manifest/properties";
    let artifact = format!("{binaries}/artifacts/items/properties");
    let refuter = "/properties/refuted_by/anyOf/0/properties/kind/enum";
    let proof = "/properties/ownership_proof/properties/checks/items/properties/method/enum";
    let contact = "/properties/emergency_contact/properties/channel/enum";
    let state = "/$defs/welcome/properties/capabilities/items/properties/state/enum";
    let environment =
        "/$defs/provider_descriptor/properties/exec/properties/env_allowlist/items/enum";
    for (file, pointer, names) in [
        ("target-manifest", "/properties/contour/enum", Contour::WIRE),
        ("common", "/$defs/level/enum", Level::WIRE),
        (
            "target-manifest",
            "/properties/network_profile/enum",
            NetworkProfile::WIRE,
        ),
        (
            "target-manifest",
            "/properties/privacy_class/enum",
            PrivacyClass::WIRE,
        ),
        (
            "target-manifest",
            "/properties/allowed_methods/items/enum",
            HttpMethod::WIRE,
        ),
        ("target-manifest", proof, OwnershipMethod::WIRE),
        ("target-manifest", contact, ContactChannel::WIRE),
        ("run-state", "/properties/state/enum", RunPhase::WIRE),
        ("finding", "/properties/severity/enum", Severity::WIRE),
        ("finding", "/properties/status/enum", FindingStatus::WIRE),
        ("finding", refuter, RefuterKind::WIRE),
        (
            "evidence-record",
            "/properties/slice_encoding/enum",
            SliceEncoding::WIRE,
        ),
        (
            "coverage-ledger",
            "/properties/status/enum",
            CoverageStatus::WIRE,
        ),
        (
            "coverage-ledger",
            "/properties/guarantee_level/enum",
            GuaranteeLevel::WIRE,
        ),
        (protocol, state, CapabilityState::WIRE),
        (protocol, environment, EnvName::WIRE),
        (
            protocol,
            "/$defs/commit/properties/outcome/enum",
            CommitOutcome::WIRE,
        ),
        (protocol, &format!("{binaries}/channel/enum"), Channel::WIRE),
        (protocol, &format!("{artifact}/name/enum"), BinaryName::WIRE),
        (
            protocol,
            &format!("{artifact}/target/enum"),
            TargetTriple::WIRE,
        ),
    ] {
        assert_eq!(
            at(file, pointer),
            serde_json::json!(names),
            "{file}{pointer}"
        );
    }
    let mut llm = serde_json::json!(LlmStatus::WIRE);
    llm.as_array_mut().unwrap().push(Value::Null);
    assert_eq!(at("coverage-ledger", "/properties/llm_status/enum"), llm);
    assert_eq!(
        at(
            "finding",
            "/properties/reproduced_by/anyOf/0/properties/kind/const"
        ),
        ReproducerKind::WIRE[0]
    );
}

#[test]
fn constants_equal_the_schemas() {
    assert_eq!(at("common", "/$defs/schema_version/const"), SCHEMA_VERSION);
    assert_eq!(
        at(
            "provider-protocol",
            "/$defs/hello/properties/max_line_bytes/const"
        ),
        MAX_LINE_BYTES
    );
    assert_eq!(
        at("evidence-record", "/properties/verbatim_slice/maxLength"),
        MAX_SLICE_BYTES
    );
    let pattern = at("provider-protocol", "/$defs/capability/pattern");
    let names = pattern.as_str().unwrap().trim_start_matches("^(");
    let built_in: Vec<_> = names
        .split('|')
        .take_while(|name| !name.starts_with("x-"))
        .collect();
    assert_eq!(built_in, capability::BUILT_IN, "bit order is frozen");
}

#[test]
fn message_types_equal_the_schema() {
    let references = at("provider-protocol", "/oneOf");
    let types: BTreeSet<_> = references
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let reference = entry["$ref"].as_str().unwrap();
            reference.trim_start_matches("#/$defs/").to_owned()
        })
        .collect();
    let expected: BTreeSet<_> = Message::TYPES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(types, expected);
}

/// Every object in every schema is closed.
#[test]
fn schemas_are_strict() {
    fn walk(value: &Value, path: &str) {
        match value {
            Value::Object(map) => {
                if map.get("type") == Some(&Value::from("object")) && map.contains_key("properties")
                {
                    assert_eq!(map["additionalProperties"], false, "{path} is open");
                }
                for (key, child) in map {
                    walk(child, &format!("{path}/{key}"));
                }
            }
            Value::Array(list) => {
                for (index, child) in list.iter().enumerate() {
                    walk(child, &format!("{path}/{index}"));
                }
            }
            _ => {}
        }
    }
    for name in [
        "common",
        "target-manifest",
        "run-state",
        "finding",
        "evidence-record",
        "coverage-ledger",
        "provider-protocol",
    ] {
        walk(&schema(name), name);
    }
}
