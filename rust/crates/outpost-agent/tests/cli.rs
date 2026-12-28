//! Runs the real binary.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::process::{Command, Output, Stdio};

use redline_core::Contract;
use redline_core::contracts::Message;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn hello_prints_a_valid_welcome() {
    let output = run(&["hello"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let Message::Welcome(welcome) = Message::from_json(text.trim_end()).unwrap() else {
        panic!("expected welcome, got {text}");
    };
    assert_eq!(welcome.provider.name, "outpost-agent");
    assert_eq!(welcome.capability_bitmap, 1);
}

#[test]
fn unfinished_commands_never_look_successful() {
    for (args, code, state) in [
        (vec!["check", "--module", "docker-user"], 3, "contract-only"),
        (vec!["self-test"], 3, "contract-only"),
        (vec!["check"], 2, "rejected"),
        (vec!["check", "--module", "shell"], 2, "rejected"),
        (vec!["check", "--module"], 2, "rejected"),
        (
            vec!["check", "--module", "osquery", "--module", "osquery"],
            2,
            "rejected",
        ),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!("\"state\":\"{state}\"")), "{text}");
    }
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["exec", "id"]).status.code(), Some(2));
}

#[test]
fn local_input_is_bounded_and_never_echoed() {
    use std::io::Write;
    for (input, code) in [
        ("", 1),
        ("private-input", 2),
        ("private-input\n", 2),
        (&format!("{}\n", "x".repeat(513)), 2),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
            .args(["check", "--module", "backups", "--restore-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(code));
        let output = String::from_utf8(result.stdout).unwrap();
        assert_eq!(output.lines().count(), 1);
        assert!(!output.contains("private-input"));
    }
}
