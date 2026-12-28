//! The agent runs on sensitive servers: nothing network-facing may be linked.

use std::collections::BTreeSet;
use std::process::Command;

const ALLOWED: &[&str] = &[
    "aho-corasick",
    "bitflags",
    "block-buffer",
    "cfg-if",
    "const-oid",
    "cpufeatures",
    "crypto-common",
    "digest",
    "hybrid-array",
    "itoa",
    "libc",
    "memchr",
    "nix",
    "outpost-agent",
    "redline-core",
    "regex",
    "regex-automata",
    "regex-syntax",
    "ryu",
    "serde",
    "serde_core",
    "serde_json",
    "sha2",
    "typenum",
    "zeroize",
    "zmij",
];

#[test]
fn dependency_tree_is_an_explicit_allowlist() {
    let output = Command::new(env!("CARGO"))
        .args([
            "tree",
            "--package",
            "outpost-agent",
            "--edges",
            "normal,no-proc-macro",
            "--target",
            "all",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--locked",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    let linked: BTreeSet<_> = text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(linked.contains("redline-core"));
    let unexpected: Vec<_> = linked
        .iter()
        .filter(|name| !ALLOWED.contains(name))
        .collect();
    assert!(unexpected.is_empty(), "unexpected crates: {unexpected:?}");
}
