//! Runs the real binary.

#![allow(clippy::unwrap_used)] // Helpers of tests may panic, too.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use redline_core::Contract;
use redline_core::contracts::{CapabilityState, Message};
use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn run_stdin(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn json_lines(output: &Output) -> Vec<Value> {
    let text = std::str::from_utf8(&output.stdout).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("outpost-agent-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
fn fake_tool(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn hello_prints_a_valid_welcome_with_outpost_capabilities() {
    let output = run(&["hello"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let Message::Welcome(welcome) = Message::from_json(text.trim_end()).unwrap() else {
        panic!("expected welcome, got {text}");
    };
    assert_eq!(welcome.provider.name, "outpost-agent");
    assert_eq!(
        welcome.capability_bitmap, 769,
        "handshake, check and self-test"
    );
    for name in ["handshake", "outpost-check", "outpost-self-test"] {
        assert!(
            welcome
                .capabilities
                .iter()
                .any(|entry| entry.name == name && entry.state == CapabilityState::Available),
            "{name}"
        );
    }
    assert!(
        !welcome
            .capabilities
            .iter()
            .any(|entry| entry.state == CapabilityState::ContractOnly)
    );
}

#[test]
fn stdio_hello_accepts_outpost_check_and_refuses_proxy_load() {
    let hello = r#"{"schema_version":"1.0.0","type":"hello","run_id":"run_00000000live","span_id":"00f067aa0ba902b7","source":"live","seq":0,"host":{"name":"bb-plugin-oxi-redline","version":"0.1.0"},"supported_schema_versions":["1.0.0"],"required_capabilities":["handshake","outpost-check","outpost-self-test"],"max_line_bytes":1048576}"#;
    let output = run_stdin(&["hello", "--stdio"], &format!("{hello}\n"));
    assert!(output.status.success());
    let welcome = json_lines(&output);
    assert_eq!(welcome[0]["type"], "welcome");
    assert_eq!(welcome[0]["capability_bitmap"], 769);
    let refused = hello.replace(
        r#"["handshake","outpost-check","outpost-self-test"]"#,
        r#"["proxy-load"]"#,
    );
    let output = run_stdin(&["hello", "--stdio"], &format!("{refused}\n"));
    assert!(!output.status.success());
    assert_eq!(json_lines(&output)[0]["code"], "missing-capability");
}

#[test]
fn invalid_calls_are_rejected_and_never_look_successful() {
    for (args, reason) in [
        (vec!["check"], "rejected"),
        (vec!["check", "--module", "shell"], "rejected"),
        (vec!["check", "--module"], "rejected"),
        (
            vec!["check", "--module", "osquery", "--module", "osquery"],
            "rejected",
        ),
        (vec!["check", "--module", "backups"], "rejected"),
        (
            vec![
                "check",
                "--module",
                "docker-user",
                "--adapter",
                "osquery",
                "--tool",
                "/bin/true",
            ],
            "rejected",
        ),
        (vec!["self-test", "--unknown"], "rejected"),
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains(&format!("\"state\":\"{reason}\"")), "{text}");
        assert!(!text.contains("contract-only"));
    }
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(run(&["exec", "id"]).status.code(), Some(2));
}

#[test]
fn local_input_is_bounded_and_never_echoed() {
    for (input, code) in [
        ("", 1),
        ("private-input", 2),
        ("private-input\n", 2),
        (&format!("{}\n", "x".repeat(513)), 2),
    ] {
        let output = run_stdin(&["check", "--module", "backups", "--restore-stdin"], input);
        assert_eq!(output.status.code(), Some(code));
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("private-input"));
    }
}

#[test]
fn docker_user_reports_honest_statuses() {
    let healthy = [
        "runtime docker",
        "cap_net_admin present",
        "v4 -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "v4 -A DOCKER-USER -j DROP",
        "v6 -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "v6 -A DOCKER-USER -j DROP",
        "conntrack max 65536 count 10",
    ]
    .join("\n");
    let output = run_stdin(
        &["check", "--module", "docker-user"],
        &format!("{healthy}\n"),
    );
    assert!(output.status.success(), "{output:?}");
    let reports = json_lines(&output);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["schema_version"], "1.0.0");
    assert_eq!(reports[0]["module"], "docker-user");
    assert_eq!(reports[0]["status"], "pass");
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("RELATED")
    );

    for (runtime, reason) in [
        ("rootless-docker", "rootless_docker"),
        ("podman", "podman"),
        ("containerd", "containerd"),
        ("k8s-cni", "k8s_cni"),
    ] {
        let input = format!("runtime {runtime}\ncap_net_admin present\n");
        let output = run_stdin(&["check", "--module", "docker-user"], &input);
        assert_eq!(output.status.code(), Some(1));
        let report = &json_lines(&output)[0];
        assert_eq!(report["status"], "not_supported");
        assert_eq!(report["reason"], reason);
    }

    for input in [
        "runtime docker\ncap_net_admin missing\n",
        "runtime docker\n",
    ] {
        let output = run_stdin(&["check", "--module", "docker-user"], input);
        assert_eq!(output.status.code(), Some(1));
        let report = &json_lines(&output)[0];
        assert_eq!(report["status"], "no_data");
        assert_eq!(report["reason"], "capability_net_admin_missing");
    }
}

#[test]
fn multiple_modules_share_snapshots_and_route_sections() {
    let input = "ref shared_rule expected 0\n\
                 obs shared_rule expected\n\
                 module docker-user\n\
                 runtime docker\n\
                 cap_net_admin present\n\
                 v4 -A DOCKER-USER -j DROP\n\
                 v6 -A DOCKER-USER -j DROP\n\
                 conntrack max 100 count 1\n\
                 module baseline\n\
                 hardeningkitty Audit 1.0.0\n\
                 hk_result 5 0\n";
    let output = run_stdin(
        &["check", "--module", "docker-user", "--module", "baseline"],
        input,
    );
    assert!(output.status.success(), "{output:?}");
    let reports = json_lines(&output);
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["module"], "docker-user");
    assert_eq!(reports[0]["status"], "pass");
    assert_eq!(reports[1]["module"], "baseline");
    assert_eq!(reports[1]["status"], "pass");
    assert!(reports.iter().all(|report| {
        report["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["rule"] == "shared_rule" && entry["status"] == "pass")
    }));

    let output = run_stdin(
        &["check", "--module", "docker-user", "--module", "baseline"],
        "runtime docker\n",
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn active_directory_accepts_healthy_snapshot_and_refuses_laps_passwords() {
    let t = now();
    let hash = "a".repeat(64);
    let healthy = format!(
        "os windows-server-2022\n\
         domain_joined yes\n\
         ref privileged_domain-admins 3 0\n\
         obs privileged_domain-admins 3\n\
         ref privileged_enterprise-admins 1 0\n\
         obs privileged_enterprise-admins 1\n\
         ref privileged_schema-admins 1 0\n\
         obs privileged_schema-admins 1\n\
         ref privileged_administrators 2 0\n\
         obs privileged_administrators 2\n\
         delegation unconstrained 0\n\
         ref gpo_0001 {hash} 0\n\
         obs gpo_0001 {hash}\n\
         adcs t0001 safe\n\
         smb_signing required\n\
         ldap_signing required\n\
         laps_coverage 4 4\n\
         laps_expiration c00001 {}\n",
        t + 3600
    );
    let output = run_stdin(&["check", "--module", "active-directory"], &healthy);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "pass");

    for forbidden in [
        "ms-Mcs-AdmPwd",
        "msLAPS-Password",
        "msLAPS-EncryptedPassword",
    ] {
        let input = format!("{healthy}laps_attribute {forbidden}\n");
        let output = run_stdin(&["check", "--module", "active-directory"], &input);
        assert_eq!(output.status.code(), Some(2), "{forbidden}");
        assert!(
            String::from_utf8(output.stdout)
                .unwrap()
                .contains("\"state\":\"rejected\"")
        );
    }
}

#[test]
fn baseline_exceptions_have_a_hard_expiry() {
    let t = now();
    let expired = "ref rule_a expected 100\nobs rule_a expected\n";
    let output = run_stdin(&["check", "--module", "baseline"], expired);
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "fail");
    assert_eq!(report["results"][0]["reason"], "exception_expired");

    let active = format!("ref rule_a expected {}\nobs rule_a changed\n", t + 3600);
    let output = run_stdin(&["check", "--module", "baseline"], &active);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "pass");

    let drift = "ref rule_a expected 0\nobs rule_a changed\n";
    let output = run_stdin(&["check", "--module", "baseline"], drift);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json_lines(&output)[0]["results"][0]["reason"], "mismatch");
    assert!(
        !String::from_utf8(output.stdout)
            .unwrap()
            .contains("changed")
    );
}

#[test]
fn trivy_module_and_report_gate_on_database_age_and_platform() {
    let t = now();
    let hash = "a".repeat(64);
    let healthy = format!(
        "os linux\n\
         tool trivy 0.72.0 {hash}\n\
         tool_observed 0.72.0 {hash}\n\
         db_updated {}\n\
         bundle_signature valid\n\
         bundle_file trivy.db {hash}\n\
         finding critical 0\n\
         finding high 0\n",
        t - 3600
    );
    let output = run_stdin(&["check", "--module", "vulnerabilities"], &healthy);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "pass");

    let stale = format!(
        "os linux\n\
         tool trivy 0.72.0 {hash}\n\
         tool_observed 0.72.0 {hash}\n\
         db_updated {}\n\
         bundle_signature valid\n\
         bundle_file trivy.db {hash}\n\
         finding critical 0\n\
         finding high 0\n",
        t - 8 * 86_400
    );
    let output = run_stdin(&["check", "--module", "vulnerabilities"], &stale);
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "no_data");
    assert_eq!(report["reason"], "database_stale");

    for os in ["windows", "astra", "redos", "alt"] {
        let input = healthy.replacen("os linux", &format!("os {os}"), 1);
        let output = run_stdin(&["check", "--module", "vulnerabilities"], &input);
        assert_eq!(output.status.code(), Some(1), "{os}");
        let report = &json_lines(&output)[0];
        assert_eq!(report["status"], "not_supported", "{os}");
        assert_eq!(report["reason"], "unsupported_os");
    }

    let dir = temp_dir("trivy-report");
    let report_path = dir.join("report.json");
    fs::write(
        &report_path,
        r#"{"SchemaVersion":2,"Metadata":{"OS":{"Family":"alpine","Name":"3.10.0"}},"Results":[{"Vulnerabilities":[{"Severity":"CRITICAL"}]}]}"#,
    )
    .unwrap();
    let input = format!(
        "os linux\n\
         tool trivy 0.72.0 {hash}\n\
         tool_observed 0.72.0 {hash}\n\
         db_updated {}\n\
         bundle_signature valid\n\
         bundle_file trivy.db {hash}\n",
        t - 3600
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "vulnerabilities",
            "--report",
            report_path.to_str().unwrap(),
        ],
        &input,
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json_lines(&output)[0]["reason"], "critical_findings");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn osquery_and_baseline_sources_report_statuses() {
    let hash = "2f2cfd9b65f8c72561a8c6300caf18f4b469cf339c6160e589fa15454eb984c2";
    let healthy = format!(
        "tool osquery 5.23.1\n\
         sql disk_encryption {hash}\n\
         curl_tables_disabled yes\n\
         extensions none\n\
         carver disabled\n\
         disk_encryption 2 2\n\
         secure_boot enabled\n"
    );
    let output = run_stdin(&["check", "--module", "osquery"], &healthy);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "pass");

    let baseline = "hardeningkitty Audit 1.0.0\n\
                    hk_result 10 0\n\
                    openscap eval 1.3.0\n\
                    oscap_result 10 0 0\n\
                    lynis present 3.0.0\n\
                    lynis_summary 0 81\n";
    let output = run_stdin(&["check", "--module", "baseline"], baseline);
    assert!(output.status.success(), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "pass");

    let output = run_stdin(&["check", "--module", "baseline"], "lynis absent 0.0.0\n");
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json_lines(&output)[0]["status"], "not_supported");
}

#[test]
fn self_test_and_heartbeat_are_real_commands() {
    let t = now();
    let env = format!(
        "tool gpg present 2.4.8\n\
         capability net_admin present\n\
         database trivy {}\n\
         envelope gpg ready\n",
        t - 100
    );
    let output = run_stdin(&["self-test", "--environment-stdin"], &env);
    assert!(output.status.success(), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["module"], "self-test");
    assert_eq!(report["status"], "pass");

    let output = run_stdin(
        &["self-test", "--environment-stdin"],
        "tool trivy missing 0.0.0\n",
    );
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "no_data");
    assert_eq!(report["reason"], "tool_missing");

    let output = run(&["self-test"]);
    assert_ne!(output.status.code(), Some(3));
    assert_eq!(json_lines(&output)[0]["module"], "self-test");

    let heartbeat = format!(
        "config arrival {} valid {} 1.2.3 signed\n\
         module docker-user pass\n\
         module active-directory pass\n",
        t - 60,
        t - 3600
    );
    let output = run_stdin(&["heartbeat", "--stdin"], &heartbeat);
    assert!(output.status.success(), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["kind"], "heartbeat");
    assert_eq!(report["topology"], "collector");
    assert_eq!(report["status"], "pass");
    assert!(
        report["ledger_line"]
            .as_str()
            .unwrap()
            .starts_with("arrival ")
    );

    let insecure = heartbeat.replacen("arrival", "ingest", 1);
    let output = run_stdin(&["heartbeat", "--stdin"], &insecure);
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "fail");
    assert_eq!(report["reason"], "envelope_not_encrypted");
}

#[test]
fn receiver_dead_man_alarms_on_growing_missing_coverage() {
    let t = now();
    let input = format!(
        "ingest 60 5 25 2 4 {}\n\
         ingest {} 2 0 1 1 valid {} 1.2.3\n\
         ingest {} 2 0 1 1 valid {} 1.2.3\n",
        t - 1,
        t - 60,
        t - 1000,
        t - 30,
        t - 1000
    );
    let output = run_stdin(&["self-test", "--history-stdin"], &input);
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["coverage_alarm"], true);
    assert_eq!(report["streak"], 2);
}

#[cfg(unix)]
#[test]
fn read_only_adapters_launch_with_strict_arguments() {
    let dir = temp_dir("adapters");

    let restic_log = dir.join("restic.log");
    let restic = fake_tool(
        &dir,
        "restic",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\necho 'no errors were found'",
            restic_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "backups",
            "--adapter",
            "restic",
            "--tool",
            restic.to_str().unwrap(),
            "--target",
            "/var/lib/example-repo",
            "--subset",
            "1/4",
        ],
        "",
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "pass");
    let args = fs::read_to_string(&restic_log).unwrap();
    let args: Vec<_> = args.lines().collect();
    assert_eq!(args[0], "--no-lock");
    assert!(args.contains(&"--read-data-subset"));
    assert!(args.contains(&"1/4"));
    assert!(args.contains(&"check"));

    let oscap_log = dir.join("oscap.log");
    let oscap = fake_tool(
        &dir,
        "oscap",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\necho '<Benchmark><rule-result><result>pass</result></rule-result></Benchmark>'",
            oscap_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "openscap",
            "--tool",
            oscap.to_str().unwrap(),
            "--profile",
            "standard",
            "--target",
            "/opt/example-datastream.xml",
        ],
        "openscap eval 1.3.0\n",
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&oscap_log).unwrap();
    assert!(args.contains("xccdf\neval\n"));
    assert!(!args.to_ascii_lowercase().contains("remediate"));

    let hk_log = dir.join("hk.log");
    let hk = fake_tool(
        &dir,
        "pwsh",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\nprintf 'ID,TestResult\\n1,Passed\\n'",
            hk_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "hardeningkitty",
            "--tool",
            hk.to_str().unwrap(),
            "--script",
            "/opt/example/collect-hardeningkitty.ps1",
            "--target",
            "/var/tmp/example-hk.csv",
        ],
        "hardeningkitty Audit 1.0.0\n",
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&hk_log).unwrap();
    let args: Vec<_> = args.lines().collect();
    assert!(args.windows(2).any(|pair| pair == ["-Mode", "Audit"]));
    assert!(args.contains(&"AllSigned"));
    assert!(args.contains(&"-NoProfile"));
    assert!(
        !args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().contains("remediate"))
    );

    let lynis = fake_tool(
        &dir,
        "lynis",
        "printf 'Hardening index : 81\\nWarnings : 0\\n'",
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "lynis",
            "--tool",
            lynis.to_str().unwrap(),
        ],
        "lynis present 3.0.0\n",
    );
    assert!(output.status.success(), "{output:?}");

    let trivy_log = dir.join("trivy.log");
    let trivy = fake_tool(
        &dir,
        "trivy",
        &format!(
            "case \"$1\" in --version) printf 'Version: 0.72.0\\n' ;; *) printf '%s\\n' \"$@\" > '{}' ; printf '%s' '{{\"Results\":[{{\"Class\":\"os-pkgs\",\"Packages\":[{{\"Name\":\"a\"}}],\"Vulnerabilities\":[{{\"Severity\":\"LOW\"}}]}}]}}' ;; esac",
            trivy_log.display()
        ),
    );
    let trivy_digest = redline_core::sha256_hex(&fs::read(&trivy).unwrap());
    let t = now();
    let hash = "a".repeat(64);
    let trivy_input = format!(
        "os linux\n\
         tool trivy 0.72.0 {trivy_digest}\n\
         db_updated {}\n\
         bundle_signature valid\n\
         bundle_file trivy.db {hash}\n",
        t - 100
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "vulnerabilities",
            "--adapter",
            "trivy",
            "--tool",
            trivy.to_str().unwrap(),
            "--target",
            "/var/lib/example-root",
        ],
        &trivy_input,
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&trivy_log).unwrap();
    assert!(args.starts_with("rootfs\n"));
    assert!(args.contains("--skip-db-update"));
    assert!(args.contains("--offline-scan"));
    assert!(!args.contains("plugin"));
    assert!(!args.contains("docker.sock"));

    let osq_log = dir.join("osquery.log");
    let osquery = fake_tool(
        &dir,
        "osqueryi",
        &format!(
            "printf '%s\\n' \"$@\" >> '{}'\n\
             case \"$*\" in\n\
             *disk_encryption*) echo '[{{\"name\":\"synthetic\",\"encrypted\":1,\"type\":\"ext4\"}}]' ;;\n\
             *secure_boot*) echo '[{{\"secure_boot\":1}}]' ;;\n\
             *) echo '[{{\"name\":\"Linux\",\"version\":\"6.0\",\"major\":\"6\",\"minor\":\"0\"}}]' ;;\n\
             esac",
            osq_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "osquery",
            "--adapter",
            "osquery",
            "--tool",
            osquery.to_str().unwrap(),
        ],
        "tool osquery 5.23.1\ncurl_tables_disabled yes\nextensions none\ncarver disabled\n",
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&osq_log).unwrap();
    assert!(args.contains("--disable_tables=curl,curl_certificate"));
    assert!(args.contains("--disable_extensions=true"));
    assert!(args.contains("--disable_carver=true"));

    let pg_log = dir.join("pgbackrest.log");
    let pgbackrest = fake_tool(
        &dir,
        "pgbackrest",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\nprintf 'stanza: synthetic\\nstatus: ok\\n  archiveId: 16-1, total WAL checked: 3, total valid WAL: 3\\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\\n  backup: 20240101-000001F, status: valid, total files checked: 10, total valid files: 10\\n    missing: 0, checksum invalid: 0, size invalid: 0, other: 0\\n'",
            pg_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "backups",
            "--adapter",
            "pgbackrest",
            "--tool",
            pgbackrest.to_str().unwrap(),
            "--target",
            "synthetic",
        ],
        "",
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&pg_log).unwrap();
    assert_eq!(
        args.lines().collect::<Vec<_>>(),
        vec![
            "--stanza",
            "synthetic",
            "verify",
            "--output=text",
            "--verbose"
        ]
    );

    let wal_log = dir.join("wal-g.log");
    let wal_g = fake_tool(
        &dir,
        "wal-g",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\nprintf 'name date\\nb1 now\\n'",
            wal_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "backups",
            "--adapter",
            "wal-g",
            "--tool",
            wal_g.to_str().unwrap(),
        ],
        "",
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read_to_string(&wal_log).unwrap().trim(), "backup-list");

    let db_log = dir.join("dbatools.log");
    let dbatools = fake_tool(
        &dir,
        "pwsh-db",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\nprintf '%s' '[{{\"Database\":\"app\",\"BackupFinishDate\":\"2026-01-01T00:00:00Z\"}}]'",
            db_log.display()
        ),
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "backups",
            "--adapter",
            "dbatools",
            "--tool",
            dbatools.to_str().unwrap(),
            "--script",
            "/opt/example/backup-dbatools.ps1",
            "--target",
            "db.example.invalid",
        ],
        "",
    );
    assert!(output.status.success(), "{output:?}");
    let args = fs::read_to_string(&db_log).unwrap();
    assert!(args.contains("AllSigned"));
    assert!(args.contains("-NoProfile"));
    assert!(args.contains("-SqlInstance"));
    assert!(args.contains("db.example.invalid"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scripts_keep_read_only_policies() {
    let ad = include_str!("../../../../scripts/outpost/collect-ad.ps1");
    assert!(ad.contains("ms-Mcs-AdmPwdExpirationTime"));
    assert!(!ad.to_ascii_lowercase().contains("mslaps-password"));
    assert!(!ad.to_ascii_lowercase().contains("mslaps-encryptedpassword"));
    assert!(!ad.contains("Set-AD"));
    assert!(!ad.contains("New-AD"));
    assert!(!ad.contains("Remove-AD"));

    let hk = include_str!("../../../../scripts/outpost/collect-hardeningkitty.ps1");
    assert!(hk.contains("-Mode Audit"));
    assert!(hk.contains("ValidateSet('Audit')"));
    assert!(!hk.to_ascii_lowercase().contains("remediate"));

    let db = include_str!("../../../../scripts/outpost/backup-dbatools.ps1");
    assert!(db.contains("Get-DbaDbBackupHistory"));
    for forbidden in [
        "Restore-",
        "Test-DbaLastBackup",
        "Backup-DbaDatabase",
        "Remove-",
        "Set-Item",
        "Set-Sql",
        "Set-Dba",
    ] {
        assert!(!db.contains(forbidden), "{forbidden}");
    }

    let seal = include_str!("../../../../scripts/outpost/seal-report.py");
    assert!(seal.contains("--no-options"));
    assert!(seal.contains("--batch"));
    assert!(seal.contains("--no-tty"));
    assert!(seal.contains("--no-auto-key-retrieve"));
    assert!(seal.contains("--auto-key-locate"));
    assert!(seal.contains("--sign"));
    assert!(seal.contains("--encrypt"));

    let bundle = include_str!("../../../../scripts/outpost/verify-trivy-bundle.py");
    assert!(bundle.contains("--no-auto-key-retrieve"));
    assert!(bundle.contains("--status-fd"));
    assert!(bundle.contains("VALIDSIG"));
    assert!(bundle.contains("bundle_signature"));
}

#[cfg(unix)]
#[test]
fn trivy_bundle_validator_checks_signature_and_hashes() {
    if Command::new("python3").arg("--version").output().is_err() {
        return;
    }
    let dir = temp_dir("bundle");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).unwrap();
    let payload = "synthetic database";
    fs::write(bundle_dir.join("trivy.db"), payload).unwrap();
    let digest = redline_core::sha256_hex(payload.as_bytes());
    let manifest = dir.join("manifest.txt");
    fs::write(&manifest, format!("{digest}  trivy.db\n")).unwrap();
    let signature = dir.join("manifest.sig");
    fs::write(&signature, "synthetic-signature").unwrap();
    let signer = "a".repeat(40);
    fake_tool(
        &dir,
        "gpg",
        &format!(
            "printf '[GNUPG:] GOODSIG {signer} outpost\\n[GNUPG:] VALIDSIG {signer} 0 0 0 0 0 0 0 0 0\\n'"
        ),
    );
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_bundle = || {
        Command::new("python3")
            .args([
                "../../../scripts/outpost/verify-trivy-bundle.py",
                bundle_dir.to_str().unwrap(),
                manifest.to_str().unwrap(),
                signature.to_str().unwrap(),
                &signer,
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    let output = run_bundle();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("bundle_signature valid"));
    assert!(text.contains(&format!("bundle_file trivy.db {digest}")));

    fs::write(bundle_dir.join("trivy.db"), "tampered").unwrap();
    let output = run_bundle();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("bundle_signature invalid")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn trivy_bundle_validator_rejects_a_revoked_key_status() {
    if Command::new("python3").arg("--version").output().is_err() {
        return;
    }
    let dir = temp_dir("bundle-revoked-status");
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).unwrap();
    let payload = "synthetic database";
    fs::write(bundle_dir.join("trivy.db"), payload).unwrap();
    let digest = redline_core::sha256_hex(payload.as_bytes());
    let manifest = dir.join("manifest.txt");
    fs::write(&manifest, format!("{digest}  trivy.db\n")).unwrap();
    let signature = dir.join("manifest.sig");
    fs::write(&signature, "synthetic-signature").unwrap();
    let signer = "a".repeat(40);
    // A revoked key still prints VALIDSIG, so only the revocation mark and a
    // GOODSIG can separate a valid signature from a revoked one.
    fake_tool(
        &dir,
        "gpg",
        &format!(
            "printf '[GNUPG:] REVKEYSIG {signer} 0 0 0 0 0 0 0 0 0\\n[GNUPG:] VALIDSIG {signer} 0 0 0 0 0 0 0 0 0\\n'"
        ),
    );
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new("python3")
        .args([
            "../../../scripts/outpost/verify-trivy-bundle.py",
            bundle_dir.to_str().unwrap(),
            manifest.to_str().unwrap(),
            signature.to_str().unwrap(),
            &signer,
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", &path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("bundle_signature invalid")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_revoked_gpg_key_is_rejected_by_the_bundle_validator() {
    if Command::new("python3").arg("--version").output().is_err()
        || Command::new("gpg").arg("--version").output().is_err()
    {
        return;
    }
    fn gpg_run(home: &Path, args: &[&str]) -> Output {
        Command::new("gpg")
            .args(args)
            .env("GNUPGHOME", home)
            .output()
            .unwrap()
    }
    let dir = temp_dir("bundle-real-gpg");
    let home = dir.join("gnupg");
    fs::create_dir_all(&home).unwrap();
    let generate = gpg_run(
        &home,
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            "outpost test <outpost@example.invalid>",
            "default",
            "default",
            "never",
        ],
    );
    assert!(
        generate.status.success(),
        "{}",
        String::from_utf8_lossy(&generate.stderr)
    );
    let listed = gpg_run(&home, &["--batch", "--list-keys", "--with-colons"]);
    let text = String::from_utf8(listed.stdout).unwrap();
    let signer = text
        .lines()
        .find(|line| line.starts_with("fpr:"))
        .and_then(|line| {
            line.split(':')
                .find(|field| field.len() == 40 && field.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .expect("fingerprint")
        .to_owned();
    let bundle_dir = dir.join("bundle");
    fs::create_dir_all(&bundle_dir).unwrap();
    let payload = "synthetic database";
    fs::write(bundle_dir.join("trivy.db"), payload).unwrap();
    let digest = redline_core::sha256_hex(payload.as_bytes());
    let manifest = dir.join("manifest.txt");
    fs::write(&manifest, format!("{digest}  trivy.db\n")).unwrap();
    let signature = dir.join("manifest.sig");
    let signed = gpg_run(
        &home,
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--detach-sign",
            "--output",
            signature.to_str().unwrap(),
            manifest.to_str().unwrap(),
        ],
    );
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let verify = || {
        Command::new("python3")
            .args([
                "../../../scripts/outpost/verify-trivy-bundle.py",
                bundle_dir.to_str().unwrap(),
                manifest.to_str().unwrap(),
                signature.to_str().unwrap(),
                &signer,
            ])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("GNUPGHOME", &home)
            .output()
            .unwrap()
    };
    let output = verify();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("bundle_signature valid")
    );

    // Importing the revocation certificate that gpg generated with the key.
    // The certificate file carries a protective colon before the armor header.
    let revocation_source = home.join("openpgp-revocs.d").join(format!("{signer}.rev"));
    assert!(
        revocation_source.is_file(),
        "{}",
        revocation_source.display()
    );
    let raw_certificate = fs::read_to_string(&revocation_source).unwrap();
    let certificate = raw_certificate
        .lines()
        .map(|line| {
            if line.starts_with(":-----") {
                &line[1..]
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let revocation = dir.join("revocation.asc");
    fs::write(&revocation, format!("{certificate}\n")).unwrap();
    let revoked = gpg_run(
        &home,
        &["--batch", "--import", revocation.to_str().unwrap()],
    );
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    let output = verify();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("bundle_signature invalid")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn adapters_enforce_tool_exit_codes() {
    let dir = temp_dir("exit-codes");

    // HardeningKitty exits 1 after printing a partial CSV.
    let hardeningkitty = fake_tool(
        &dir,
        "pwsh-partial",
        "printf 'ID,TestResult\\n1,Passed\\n'; exit 1",
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "hardeningkitty",
            "--tool",
            hardeningkitty.to_str().unwrap(),
            "--script",
            "/opt/example/x.ps1",
            "--target",
            "/var/tmp/example-hk.csv",
        ],
        "hardeningkitty Audit 1.0.0\n",
    );
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "no_data");
    assert_eq!(report["reason"], "tool_failed");

    // OpenSCAP exit 1 is a failed run, not a clean result.
    let oscap_error = fake_tool(
        &dir,
        "oscap-exit1",
        "echo '<Benchmark><rule-result><result>pass</result></rule-result></Benchmark>'; exit 1",
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "openscap",
            "--tool",
            oscap_error.to_str().unwrap(),
            "--profile",
            "standard",
            "--target",
            "/opt/example-ds.xml",
        ],
        "openscap eval 1.3.0\n",
    );
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "no_data");
    assert_eq!(report["reason"], "tool_failed");

    // OpenSCAP exit 2 means at least one rule failed: a real result.
    let oscap_failed = fake_tool(
        &dir,
        "oscap-exit2",
        "echo '<Benchmark><rule-result><result>fail</result></rule-result></Benchmark>'; exit 2",
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "openscap",
            "--tool",
            oscap_failed.to_str().unwrap(),
            "--profile",
            "standard",
            "--target",
            "/opt/example-ds.xml",
        ],
        "openscap eval 1.3.0\n",
    );
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "fail");
    assert_eq!(report["reason"], "openscap_failed");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn trivy_adapter_accepts_large_reports_and_verifies_the_tool() {
    let dir = temp_dir("trivy-large");
    let entries: Vec<String> = (0..200)
        .map(|_| {
            format!(
                r#"{{"Severity":"LOW","Description":"{}"}}"#,
                "synthetic-scan-padding-".repeat(20)
            )
        })
        .collect();
    let report_json = format!(
        r#"{{"SchemaVersion":2,"Results":[{{"Class":"os-pkgs","Packages":[{{"Name":"a"}}],"Vulnerabilities":[{}]}}]}}"#,
        entries.join(",")
    );
    assert!(report_json.len() > 70 * 1024);
    let report_path = dir.join("big.json");
    fs::write(&report_path, &report_json).unwrap();

    let trivy_log = dir.join("trivy.log");
    let body = format!(
        "printf '%s\\n' \"$@\" > '{}'\ncase \"$1\" in --version) printf 'Version: 0.72.0\\n' ;; *) cat '{}' ;; esac",
        trivy_log.display(),
        report_path.display()
    );
    let trivy = fake_tool(&dir, "trivy", &body);
    let digest = redline_core::sha256_hex(&fs::read(&trivy).unwrap());
    let t = now();
    let hash = "a".repeat(64);
    let input = format!(
        "os linux\n\
         tool trivy 0.72.0 {digest}\n\
         db_updated {}\n\
         bundle_signature valid\n\
         bundle_file trivy.db {hash}\n",
        t - 100
    );
    let output = run_stdin(
        &[
            "check",
            "--module",
            "vulnerabilities",
            "--adapter",
            "trivy",
            "--tool",
            trivy.to_str().unwrap(),
            "--target",
            "/var/lib/example-root",
        ],
        &input,
    );
    assert!(output.status.success(), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "pass");

    // The declared digest does not match the binary that really ran.
    let mismatched = input.replacen(&digest, &"b".repeat(64), 1);
    let output = run_stdin(
        &[
            "check",
            "--module",
            "vulnerabilities",
            "--adapter",
            "trivy",
            "--tool",
            trivy.to_str().unwrap(),
            "--target",
            "/var/lib/example-root",
        ],
        &mismatched,
    );
    assert_eq!(output.status.code(), Some(1));
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "fail");
    assert_eq!(report["reason"], "tool_mismatch");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn oscap_adapter_accepts_large_results() {
    let dir = temp_dir("oscap-large");
    let xml = format!(
        "<Benchmark>{}<rule-result><result>pass</result></rule-result></Benchmark>",
        "<rule-result><result>pass</result></rule-result>".repeat(5000)
    );
    assert!(xml.len() > 70 * 1024);
    let xml_path = dir.join("big.xml");
    fs::write(&xml_path, &xml).unwrap();
    let oscap = fake_tool(&dir, "oscap", &format!("cat '{}'", xml_path.display()));
    let output = run_stdin(
        &[
            "check",
            "--module",
            "baseline",
            "--adapter",
            "openscap",
            "--tool",
            oscap.to_str().unwrap(),
            "--profile",
            "standard",
            "--target",
            "/opt/example-ds.xml",
        ],
        "openscap eval 1.3.0\n",
    );
    assert!(output.status.success(), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "pass");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn heartbeat_reaches_the_receiver_for_every_topology_name() {
    let t = now();
    for mode in ["ingest", "arrival", "air-gap", "collector"] {
        let input = format!(
            "config {mode} {} valid {} 1.2.3 sealed\n\
             module docker-user pass\n\
             module active-directory pass\n\
             module backups no_data\n\
             module vulnerabilities not_supported\n",
            t - 60,
            t - 3600
        );
        let output = run_stdin(&["heartbeat", "--stdin"], &input);
        assert!(output.status.success(), "{mode}: {output:?}");
        let ledger = json_lines(&output)[0]["ledger_line"]
            .as_str()
            .unwrap()
            .to_owned();
        for policy in ["ingest", "air-gap", "arrival", "collector"] {
            let same_topology = matches!(
                (mode, policy),
                ("ingest" | "air-gap", "ingest" | "air-gap")
                    | ("arrival" | "collector", "arrival" | "collector")
            );
            let history = format!("{policy} 60 5 25 2 4 {}\n{ledger}\n", t - 1);
            let output = run_stdin(&["self-test", "--history-stdin"], &history);
            if same_topology {
                assert!(output.status.success(), "{mode} under {policy}: {output:?}");
            } else {
                assert_eq!(output.status.code(), Some(2), "{mode} under {policy}");
            }
        }
    }
}

#[test]
fn collector_scripts_match_the_reviewed_policies() {
    let ad = include_str!("../../../../scripts/outpost/collect-ad.ps1");
    // Membership is decided locally, a failed domain query prints no line.
    assert!(ad.contains("PartOfDomain"));
    assert!(ad.contains("-ErrorAction Stop"));
    // Domain controllers are excluded from delegation and LAPS coverage.
    assert!(ad.contains("OU=Domain Controllers"));
    // GPO drift is compared through real SYSVOL {GUID} folders.
    assert!(ad.contains("GPT.INI"));
    assert!(ad.contains("obs gpo_"));
    assert!(ad.contains("obs privileged_"));

    let hk = include_str!("../../../../scripts/outpost/collect-hardeningkitty.ps1");
    // HardeningKitty writes the report only with -Report and appends to an
    // existing file, so the target must not exist before the audit.
    assert!(hk.contains("-Report -ReportFile $OutputFile"));
    assert!(hk.contains("Test-Path -LiteralPath $OutputFile"));

    let bundle = include_str!("../../../../scripts/outpost/verify-trivy-bundle.py");
    assert!(bundle.contains("GOODSIG"));
    assert!(bundle.contains("REVKEYSIG"));
    assert!(bundle.contains("EXPKEYSIG"));
    assert!(bundle.contains("KEYREVOKED"));
}

#[cfg(unix)]
#[test]
fn seal_report_wraps_ndjson_through_gpg() {
    if Command::new("python3").arg("--version").output().is_err() {
        return;
    }
    let dir = temp_dir("seal-report");
    let gpg_log = dir.join("gpg.log");
    fake_tool(
        &dir,
        "gpg",
        &format!("printf '%s\\n' \"$@\" > '{}'\ncat", gpg_log.display()),
    );
    let output_path = dir.join("sealed.gpg");
    let signer = "a".repeat(40);
    let recipient = "b".repeat(40);
    let agent = env!("CARGO_BIN_EXE_outpost-agent");
    let path = format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new("python3")
        .args([
            "../../../scripts/outpost/seal-report.py",
            agent,
            &signer,
            &recipient,
            output_path.to_str().unwrap(),
            "check",
            "--module",
            "baseline",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("PATH", path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let sealed = fs::read_to_string(&output_path).unwrap();
    assert!(sealed.contains("\"schema_version\":\"1.0.0\""));
    assert!(sealed.contains("\"module\":\"baseline\""));
    let args = fs::read_to_string(&gpg_log).unwrap();
    for flag in [
        "--no-options",
        "--batch",
        "--no-tty",
        "--no-auto-key-retrieve",
        "--auto-key-locate",
        "local",
        "--sign",
        "--encrypt",
    ] {
        assert!(args.lines().any(|line| line == flag), "{flag}");
    }
    assert!(args.contains(&signer));
    assert!(args.contains(&recipient));
    let _ = fs::remove_dir_all(&dir);
}

/// Evidence that only the agent or the report may produce cannot also arrive
/// on stdin and turn an unverified or unproven scan into a pass.
#[cfg(unix)]
#[test]
fn stdin_cannot_supply_what_the_agent_must_observe() {
    let dir = temp_dir("trivy-self-attest");
    let trivy = fake_tool(
        &dir,
        "trivy",
        "case \"$1\" in --version) exit 1 ;; *) printf '{\"SchemaVersion\":2}' ;; esac",
    );
    let report = dir.join("empty.json");
    fs::write(&report, r#"{"SchemaVersion":2}"#).unwrap();
    let hash = "a".repeat(64);
    let base = format!("os linux\ntool trivy 0.72.0 {hash}\n");
    let adapter = [
        "check",
        "--module",
        "vulnerabilities",
        "--adapter",
        "trivy",
        "--tool",
        trivy.to_str().unwrap(),
        "--target",
        "/var/lib/example-root",
    ];
    let from_report = [
        "check",
        "--module",
        "vulnerabilities",
        "--report",
        report.to_str().unwrap(),
    ];
    for (args, extra) in [
        (&adapter[..], format!("tool_observed 0.72.0 {hash}\n")),
        (&adapter[..], "finding critical 0\n".to_owned()),
        (&from_report[..], "finding critical 0\n".to_owned()),
    ] {
        let output = run_stdin(args, &format!("{base}{extra}"));
        assert_eq!(output.status.code(), Some(2), "{extra}: {output:?}");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_failed_adapter_never_hides_an_expired_exception() {
    let expired = "ref rule_a value 100\nobs rule_a value\n";
    for (module, adapter, extra) in [
        (
            "vulnerabilities",
            "trivy",
            ["--target", "/var/lib/example-root"],
        ),
        ("baseline", "lynis", ["--target", "/var/lib/example-root"]),
        ("backups", "pgbackrest", ["--target", "synthetic"]),
    ] {
        let output = run_stdin(
            &[
                "check",
                "--module",
                module,
                "--adapter",
                adapter,
                "--tool",
                "/nonexistent/example-tool",
                extra[0],
                extra[1],
            ],
            expired,
        );
        assert_eq!(output.status.code(), Some(1), "{adapter}: {output:?}");
        let report = &json_lines(&output)[0];
        assert_eq!(report["status"], "fail", "{adapter}");
        assert_eq!(report["reason"], "exception_expired", "{adapter}");
    }
    // Module evidence has no meaning for a backup adapter.
    let output = run_stdin(
        &[
            "check",
            "--module",
            "backups",
            "--adapter",
            "wal-g",
            "--tool",
            "/nonexistent/example-tool",
        ],
        "os linux\n",
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

/// PowerShell is present on the CI runners; elsewhere the behavioural checks
/// of the collectors are skipped.
#[cfg(unix)]
fn pwsh(args: &[&str]) -> Option<Output> {
    match Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-File"])
        .args(args)
        .output()
    {
        Ok(output) => Some(output),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: pwsh is not installed");
            None
        }
        Err(error) => panic!("cannot run pwsh: {error}"),
    }
}

/// Copies a collector and keeps only the module path under test.
#[cfg(unix)]
fn collector_copy(dir: &Path, script: &str, module_path: &str) -> PathBuf {
    let text: String = script
        .lines()
        .map(|line| {
            if line.starts_with("$env:PSModulePath =") {
                format!("$env:PSModulePath = {module_path}\n")
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    let path = dir.join("collector.ps1");
    fs::write(&path, text).unwrap();
    path
}

#[cfg(unix)]
#[test]
fn hardeningkitty_wrapper_produces_a_parsable_report() {
    let dir = temp_dir("hk-wrapper");
    let module = dir.join("modules/HardeningKitty");
    fs::create_dir_all(&module).unwrap();
    fs::write(
        module.join("HardeningKitty.psm1"),
        include_str!("powershell/HardeningKitty.psm1"),
    )
    .unwrap();
    let wrapper = collector_copy(
        &dir,
        include_str!("../../../../scripts/outpost/collect-hardeningkitty.ps1"),
        &format!(
            "'{}:' + $PSHOME + '/Modules'",
            dir.join("modules").display()
        ),
    );
    let report = dir.join("report.csv");
    let args = [
        wrapper.to_str().unwrap(),
        "-OutputFile",
        report.to_str().unwrap(),
        "-ConfigPath",
        "/opt/example/list.csv",
    ];
    let Some(output) = pwsh(&args) else {
        return;
    };
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    // Only the report reaches stdout: banners would break the parser.
    assert!(stdout.starts_with("\"ID\""), "{stdout}");
    assert!(stdout.contains("\"Passed\""), "{stdout}");
    // A second run would append to the old report, so it is refused.
    let output = pwsh(&args).expect("pwsh");
    assert!(!output.status.success(), "{output:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn ad_collector_reports_only_what_it_could_read() {
    let dir = temp_dir("ad-collector");
    let mock = dir.join("ad-mock.ps1");
    fs::write(&mock, include_str!("powershell/ad-mock.ps1")).unwrap();
    let collector = collector_copy(
        &dir,
        include_str!("../../../../scripts/outpost/collect-ad.ps1"),
        "$PSHOME + '/Modules'",
    );
    let collect = |scenario: &str| {
        let output = pwsh(&[
            mock.to_str().unwrap(),
            "-Collector",
            collector.to_str().unwrap(),
            "-Scenario",
            scenario,
        ])?;
        assert!(output.status.success(), "{scenario}: {output:?}");
        Some(String::from_utf8(output.stdout).unwrap())
    };
    let Some(healthy) = collect("healthy") else {
        return;
    };
    // Only the client-logon template open to ordinary users is vulnerable.
    let templates: Vec<_> = healthy
        .lines()
        .filter(|line| line.starts_with("adcs "))
        .collect();
    assert_eq!(
        templates,
        [
            "adcs t0001 safe",
            "adcs t0002 vulnerable",
            "adcs t0003 safe",
            "adcs t0004 safe"
        ],
        "{healthy}"
    );
    let gpo = healthy
        .lines()
        .find(|line| line.starts_with("obs gpo_"))
        .expect("gpo line");
    let fields: Vec<_> = gpo.split(' ').collect();
    assert_eq!((fields[1].len(), fields[2].len()), (20, 64), "{gpo}");
    assert!(!healthy.contains("31b2f340"), "{healthy}");

    let denied = collect("denied").expect("pwsh");
    for absent in ["delegation", "adcs", "laps_coverage"] {
        assert!(
            !denied.lines().any(|line| line.starts_with(absent)),
            "{absent}: {denied}"
        );
    }
    assert!(denied.contains("obs privileged_domain-admins no_data unavailable"));
    assert!(denied.contains("obs gpo_inventory no_data unavailable"));
    let output = run_stdin(&["check", "--module", "active-directory"], &denied);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(json_lines(&output)[0]["status"], "no_data");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_inserted_accept_in_front_of_the_drop_never_passes() {
    let input = "runtime docker\n\
                 cap_net_admin present\n\
                 v4 -A DOCKER-USER -j DROP\n\
                 v4 -I DOCKER-USER -j ACCEPT\n\
                 v6 -A DOCKER-USER -j DROP\n\
                 conntrack max 100 count 1\n";
    let output = run_stdin(&["check", "--module", "docker-user"], input);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report = &json_lines(&output)[0];
    assert_eq!(report["status"], "fail");
    assert_eq!(report["reason"], "default_allow");
}

fn result_of<'a>(report: &'a Value, rule: &str) -> (&'a str, &'a str) {
    let entry = report["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["rule"] == rule)
        .unwrap();
    (
        entry["status"].as_str().unwrap(),
        entry["reason"].as_str().unwrap(),
    )
}

/// The local self-test with `PATH` and the Trivy cache under the test's control.
#[cfg(unix)]
fn local_self_test(path: &Path, cache: &Path) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .arg("self-test")
        .env("PATH", path)
        .env("TRIVY_CACHE_DIR", cache)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    json_lines(&output).remove(0)
}

#[cfg(unix)]
#[test]
fn self_test_reads_the_date_of_the_trivy_database() {
    const WEEK: u64 = 7 * 86_400;
    let dir = temp_dir("trivy-db");
    let db = dir.join("db");
    fs::create_dir_all(&db).unwrap();
    let database = |report: &Value| {
        let (status, reason) = result_of(report, "database_trivy");
        (status.to_owned(), reason.to_owned())
    };
    let check = |status: &str, reason: &str| {
        assert_eq!(
            database(&local_self_test(&dir, &dir)),
            (status.to_owned(), reason.to_owned())
        );
    };
    let updated = |age: u64| {
        let at = redline_core::time::format_utc(i64::try_from(now() - age).unwrap());
        let at = at.replace('Z', ".123456789Z");
        fs::write(
            db.join("metadata.json"),
            format!(r#"{{"Version":2,"UpdatedAt":"{at}"}}"#),
        )
        .unwrap();
    };

    check("no_data", "database_missing");
    updated(WEEK - 120);
    check("pass", "database_fresh");
    updated(WEEK + 120);
    check("no_data", "database_stale");
    for broken in [
        "",
        "{",
        "{}",
        r#"{"UpdatedAt":7}"#,
        r#"{"UpdatedAt":"soon"}"#,
    ] {
        fs::write(db.join("metadata.json"), broken).unwrap();
        check("no_data", "database_unreadable");
    }
    fs::write(
        db.join("metadata.json"),
        r#"{"UpdatedAt":"2999-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    check("no_data", "database_unreadable");

    updated(60);
    let output = Command::new(env!("CARGO_BIN_EXE_outpost-agent"))
        .args(["self-test", "--cache-dir"])
        .arg(&dir)
        .env("TRIVY_CACHE_DIR", "/nonexistent/example")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        database(&json_lines(&output)[0]),
        ("pass".to_owned(), "database_fresh".to_owned()),
        "{output:?}"
    );
    let output = run(&["self-test", "--cache-dir", "relative"]);
    assert_eq!(output.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn self_test_does_not_call_a_broken_gpg_ready() {
    let dir = temp_dir("gpg-probe");
    for broken in [
        "echo 'gpg (GnuPG) 2.4.8'; exit 2",
        "exit 0",
        "echo 'not a version'",
    ] {
        fake_tool(&dir, "gpg", broken);
        let report = local_self_test(&dir, &dir);
        assert_eq!(
            result_of(&report, "tool_gpg"),
            ("no_data", "tool_unusable"),
            "{broken}"
        );
        assert_eq!(
            result_of(&report, "envelope_gpg"),
            ("no_data", "envelope_unavailable"),
            "{broken}"
        );
    }
    fake_tool(&dir, "gpg", "echo 'gpg (GnuPG) 2.4.8'");
    let report = local_self_test(&dir, &dir);
    assert_eq!(result_of(&report, "tool_gpg"), ("pass", "present"));
    // A version answer says nothing about keys, so readiness stays unproven.
    assert_eq!(
        result_of(&report, "envelope_gpg"),
        ("no_data", "envelope_unverified")
    );
    let _ = fs::remove_dir_all(&dir);
}

fn large_domain(computers: usize) -> String {
    use std::fmt::Write as _;
    let mut input = String::from("os windows-server-2022\ndomain_joined yes\n");
    let expiry = now() + 86_400;
    for computer in 1..=computers {
        writeln!(input, "laps_expiration c{computer:05} {expiry}").unwrap();
    }
    writeln!(input, "laps_coverage {computers} {computers}").unwrap();
    input
}

#[test]
fn active_directory_reads_a_large_domain_whole_or_not_at_all() {
    let args = ["check", "--module", "active-directory"];
    for computers in [1022, 1023, 30_000] {
        let output = run_stdin(&args, &large_domain(computers));
        assert_eq!(output.status.code(), Some(1), "{computers}: {output:?}");
        let report = &json_lines(&output)[0];
        assert_eq!(report["module"], "active-directory", "{computers}");
        assert_eq!(
            result_of(report, "laps_coverage").0,
            "pass",
            "{computers}: {report}"
        );
    }

    // The bound itself: 200000 lines are read, one more refuses everything.
    let output = run_stdin(&args, &large_domain(200_000 - 3));
    assert_eq!(json_lines(&output)[0]["module"], "active-directory");
    let output = run_stdin(&args, &large_domain(200_000 - 2));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let lines = json_lines(&output);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["reason"], "local input exceeds the line limit");
    assert!(lines[0].get("results").is_none());

    // Other modules keep the small bound.
    let output = run_stdin(
        &["check", "--module", "docker-user"],
        &"conntrack max 1 count 0\n".repeat(1026),
    );
    assert_eq!(output.status.code(), Some(2));
}

fn restore_record(source: &str, marker: u64) -> String {
    let hash = "a".repeat(64);
    let done = now() - 10;
    format!("{source} 0 7 12 {hash} {marker} 12 {hash} {done} protected encrypted 1 wiped={done}\n")
}

#[test]
fn a_restore_report_has_the_module_format() {
    let args = ["check", "--module", "backups", "--restore-stdin"];
    let mixed = restore_record("restic", 7) + &restore_record("wal-g", 8);
    for (input, code, status, reason, sources) in [
        (String::new(), 1, "no_data", "empty", 0),
        (restore_record("restic", 7), 0, "pass", "verified", 1),
        (mixed, 1, "fail", "restore_mismatch", 2),
    ] {
        let output = run_stdin(&args, &input);
        assert_eq!(output.status.code(), Some(code), "{input}: {output:?}");
        let report = &json_lines(&output)[0];
        assert_eq!(report["schema_version"], "1.0.0", "{report}");
        assert_eq!(report["module"], "backups");
        assert!(report["at"].as_u64().is_some(), "{report}");
        assert_eq!(report["status"], status);
        assert_eq!(report["reason"], reason);
        assert_eq!(report["results"].as_array().unwrap().len(), sources);
        if sources > 0 {
            assert_eq!(result_of(report, "restic"), ("pass", "verified"));
        }
    }
}

#[cfg(unix)]
#[test]
fn the_restore_envelope_reads_both_report_formats() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts/outpost/seal-restore.py");
    let dir = temp_dir("seal-restore");
    // Encryption is GnuPG's business: the stand only has to hand bytes through.
    fake_tool(&dir, "gpg", "cat");
    let path = std::env::join_paths(
        std::iter::once(dir.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let key = "0".repeat(40);
    let seal = |agent: &Path, input: &str, name: &str| {
        let sealed = dir.join(name);
        let mut child = Command::new("python3")
            .arg("-I")
            .arg(&script)
            .arg(agent)
            .args([&key, &key])
            .arg(&sealed)
            .env("PATH", &path)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let status = child.wait().unwrap();
        (status.code(), fs::read_to_string(sealed).ok())
    };

    let agent = Path::new(env!("CARGO_BIN_EXE_outpost-agent"));
    let (code, sealed) = seal(agent, &restore_record("restic", 7), "pass");
    assert_eq!(code, Some(0));
    assert!(sealed.unwrap().contains(r#""schema_version":"1.0.0""#));
    let (code, sealed) = seal(agent, "", "empty");
    assert_eq!(code, Some(1));
    assert!(sealed.unwrap().contains(r#""reason":"empty""#));
    assert_eq!(seal(agent, "private-input\n", "rejected"), (Some(2), None));

    let report = |name: &str, line: &str, code: i32| {
        fake_tool(
            &dir,
            name,
            &format!("cat >/dev/null\necho '{line}'\nexit {code}"),
        )
    };
    // What an agent of the previous release prints.
    for (name, line, code) in [
        (
            "old-results",
            r#"{"module":"backups","at":1,"results":[{"source":"restic","status":"pass","reason":"verified"}]}"#,
            0,
        ),
        (
            "old-empty",
            r#"{"module":"backups","status":"no_data","reason":"empty"}"#,
            1,
        ),
    ] {
        let (sealed_code, sealed) = seal(&report(name, line, code), "", &format!("{name}.out"));
        assert_eq!(sealed_code, Some(code), "{name}");
        assert_eq!(sealed.unwrap().trim_end(), line);
    }
    for (name, line, code) in [
        ("not-json", r#"{"module":"backups",broken"#, 0),
        ("other-module", r#"{"module":"heartbeat","results":[]}"#, 0),
        (
            "other-version",
            r#"{"schema_version":"2.0.0","module":"backups","status":"pass","results":[]}"#,
            0,
        ),
        (
            "status-against-exit",
            r#"{"schema_version":"1.0.0","module":"backups","status":"fail","results":[]}"#,
            0,
        ),
        ("no-results", r#"{"module":"backups","status":"pass"}"#, 0),
    ] {
        assert_eq!(
            seal(&report(name, line, code), "", &format!("{name}.out")),
            (Some(2), None),
            "{name}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_drop_on_an_internal_interface_is_no_default_deny() {
    let verdict = |rule: &str| {
        let input = format!("runtime docker\ncap_net_admin present\n{rule}\n");
        let output = run_stdin(&["check", "--module", "docker-user"], &input);
        let report = json_lines(&output).remove(0);
        let (status, reason) = result_of(&report, "docker_user_v4_drop");
        (status.to_owned(), reason.to_owned())
    };
    let pass = verdict("v4 -A DOCKER-USER -i eth0 -j DROP");
    assert_eq!(pass.0, "pass", "{pass:?}");
    for internal in [
        "docker0",
        "br-0123456789ab",
        "br-+",
        "lo",
        "docker+",
        "\"docker0\"",
    ] {
        for flag in ["-i", "--in-interface"] {
            let rule = format!("v4 -A DOCKER-USER {flag} {internal} -j DROP");
            assert_eq!(verdict(&rule).0, "fail", "{rule}");
        }
    }
    let nft = |matcher: &str| format!("nft4 add rule ip filter DOCKER-USER {matcher} counter drop");
    assert_eq!(verdict(&nft("iifname \"eth0\"")).0, "pass");
    for internal in ["\"docker0\"", "\"br-0123456789ab\"", "\"br-*\"", "lo"] {
        for matcher in ["iifname", "iif"] {
            let rule = nft(&format!("{matcher} {internal}"));
            assert_eq!(verdict(&rule).0, "fail", "{rule}");
        }
    }
}

/// The limit needs Windows to reproduce, so this only keeps it from being
/// dropped from the two places that describe tool timeouts.
#[test]
fn the_windows_timeout_limit_is_documented() {
    for text in [
        include_str!("../src/tools.rs"),
        include_str!("../README.md"),
    ] {
        assert!(text.contains("Windows only the direct child is killed"));
    }
}
