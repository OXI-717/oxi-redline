use super::{lab::*, target_ca, *};
use redline_core::{
    Contract, SecretString,
    contracts::{Contour, OnMetric, TargetManifest},
};
use std::sync::atomic::Ordering::Relaxed;
use tokio::time::sleep;

fn count(samples: &[OnMetric], key: &str) -> u64 {
    samples
        .iter()
        .map(|m| m.labels[key].parse::<u64>().unwrap())
        .sum()
}

#[tokio::test]
async fn authenticated_connect_one_h2_session_per_user_and_no_token_in_output() {
    let lab = Lab::new().await;
    let mut input = lab.input(2);
    input.plan.websocket = None;
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    assert_eq!(lab.state.h2.load(Relaxed), 2);
    assert_eq!(lab.state.tunnels.load(Relaxed), 2);
    assert!(lab.state.extracted.load(Relaxed) > 1);
    assert_eq!(lab.state.tagged.load(Relaxed), lab.state.http.load(Relaxed));
    assert!(count(&samples, "http2") > 2);
    assert_eq!(count(&samples, "target_errors"), 0);
}

#[tokio::test]
async fn websocket_over_connect_recalibrates_after_reconnect_with_clock_drift() {
    let lab = Lab::new().await;
    lab.state.drift.store(60_000, Relaxed);
    lab.state.close_ws.store(true, Relaxed);
    let mut input = lab.input(2);
    input.plan.duration_ms = 800;
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    assert!(count(&samples, "ws_reconnects") >= 2);
    assert!(count(&samples, "ws_messages") >= 4);
    assert!(lab.state.tunnels.load(Relaxed) >= 6);
    for age in samples.iter().filter_map(|s| s.labels.get("ws_p99_us")) {
        assert!((24_000..150_000).contains(&age.parse::<u64>().unwrap()));
    }
}

#[tokio::test]
async fn proxy_failure_stops_hung_http_and_silent_ws_without_retry() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(1, Relaxed);
    lab.state.silent.store(true, Relaxed);
    let mut input = lab.input(1);
    input.plan.duration_ms = 5000;
    input.plan.request_timeout_ms = 4000;
    let state = lab.state.clone();
    let fail = async move {
        while state.hangs.load(Relaxed) == 0 || state.ws.load(Relaxed) == 0 {
            sleep(Duration::from_millis(5)).await;
        }
        state.down.store(true, Relaxed);
        (Instant::now(), state.proxy_polls.load(Relaxed))
    };
    let ((ok, _), (at, polls)) = timeout(Duration::from_secs(2), async {
        tokio::join!(exercise(input), fail)
    })
    .await
    .unwrap();
    assert!(!ok);
    while lab.state.active.load(Relaxed) > 0 && at.elapsed() < Duration::from_secs(1) {
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(lab.state.active.load(Relaxed), 0);
    assert!(at.elapsed() < Duration::from_secs(1));
    assert_eq!(lab.state.tunnels.load(Relaxed), 2);
    assert_eq!(lab.state.proxy_polls.load(Relaxed), polls + 1);
}

#[tokio::test]
async fn target_misses_do_not_start_traffic() {
    let lab = Lab::new().await;
    lab.state.misses.store(3, Relaxed);
    assert!(!exercise(lab.input(1)).await.0);
    assert_eq!(lab.state.polls.load(Relaxed), 3);
    assert_eq!(lab.state.tunnels.load(Relaxed), 0);
}

#[tokio::test]
async fn strict_config_and_authorization() {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    assert!(input.plan.authorize(&input.manifest).is_err());
    for bad in [
        lab.yaml.replace("request_timeout_ms: 1000", ""),
        lab.yaml.replace("weight: 1", "weight: 1\n    other: 2"),
        lab.yaml.replace("type: closed", "type: closed, other: 1"),
    ] {
        assert!(Plan::parse(&bad.into()).is_err());
    }
    for path in [
        "//example.invalid",
        "/admin/delete",
        "/a/../b",
        "/%2e/",
        "/x?i={{unknown}}",
    ] {
        input.plan.scenarios[0].steps[0].path = path.into();
        assert!(
            input
                .plan
                .validate(&input.manifest, 1, input.proxy)
                .is_err()
        );
    }
}

#[test]
fn refresh_is_scheduled_before_exp_and_rejects_duplicate_claims() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let token =
        |json: String| SecretString::new(["a", &URL_SAFE_NO_PAD.encode(json), "b"].join("."));
    let at = transport::refresh_at(&token(format!(r#"{{"exp":{}}}"#, now + 60)), 5000).unwrap();
    assert!((53..=55).contains(&at.duration_since(Instant::now()).as_secs()));
    assert!(
        transport::refresh_at(&token(format!(r#"{{"exp":1,"exp":{}}}"#, now + 60)), 1).is_err()
    );
}

#[tokio::test]
async fn corrected_p99_sees_half_second_stall() {
    let lab = Lab::new().await;
    lab.state.delay_every.store(125, Relaxed);
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.plan.window_ms = 900;
    input.plan.duration_ms = 900;
    input.plan.model = config::Model::Closed {
        expected_interval_ms: 1,
    };
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    assert!(
        (460_000.0..600_000.0).contains(&samples[0].value),
        "{:?}",
        samples[0]
    );
    assert!(samples[0].labels["p99_raw_us"].parse::<u64>().unwrap() < 200_000);
}

#[tokio::test]
async fn arrival_rate_and_warmup() {
    let lab = Lab::new().await;
    let mut input = lab.input(2);
    input.plan.warmup_ms = 200;
    input.plan.model = config::Model::ArrivalRate {
        iterations_per_second: 40,
    };
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    // 500 ms at 40 iterations per second and two requests each is about 40. A
    // busy runner sends fewer, never more; the warmup is sent but not counted.
    assert!((10..=42).contains(&count(&samples, "http2")));
    assert!(lab.state.http.load(Relaxed) > count(&samples, "http2") as usize);
}

#[tokio::test]
async fn one_percent_hangs_and_slow_output_keep_watchdog_and_vus_running() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(100, Relaxed);
    // Give slower CI workers time for multiple complete 100-request cohorts.
    let mut input = lab.input(4);
    // The connect half of the timeout must accommodate eight concurrent
    // debug-mode TLS handshakes before any synthetic stalls are injected.
    input.plan.request_timeout_ms = 600;
    input.plan.duration_ms = 4500;
    input.plan.watchdog.interval_ms = 400;
    input.plan.watchdog.timeout_ms = 350;
    let capture = Capture(Default::default(), Duration::from_millis(260));
    let failed = CancellationToken::new();
    let out = Output::spawn(input.plan.run_id.clone(), capture.clone(), failed.clone()).unwrap();
    let start = Instant::now();
    assert!(drive(input, &out, failed, None).await);
    assert!(start.elapsed() < Duration::from_millis(4800));
    assert!(out.drops.load(Relaxed) > 0);
    assert!(lab.state.polls.load(Relaxed) >= 10);
    assert!(lab.state.hangs.load(Relaxed) >= 2);
    let samples = decode(&capture.0.lock().unwrap());
    assert!(samples.iter().any(|m| m.metrics_dropped > 0));
    assert!(count(&samples, "timeouts") >= 1);
    assert!(
        samples
            .iter()
            .filter_map(|m| m.labels.get("p50_us"))
            .any(|n| n.parse::<u64>().unwrap() < 30_000)
    );
    let _ = out.finish(true);
}

#[tokio::test]
async fn no_marker_in_any_artifact() {
    let lab = Lab::new().await;
    let input = lab.input(1);
    let dir = tempfile::tempdir().unwrap();
    let file = std::fs::File::create(dir.path().join("metrics.ndjson")).unwrap();
    let failed = CancellationToken::new();
    let out = Output::spawn(input.plan.run_id.clone(), file, failed.clone()).unwrap();
    let ok = drive(input, &out, failed, None).await;
    assert!(ok && out.finish(ok));
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!decode(&bytes).is_empty());
    }
    assert!(lab.state.extracted.load(Relaxed) > 0);
    let path = dir.path().to_owned();
    drop(dir);
    assert!(!path.exists());
}

#[test]
fn independent_hard_deadline() {
    const CHILD: &str = "REDLINE_FUSE_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let _fuse = Fuse::arm(Duration::ZERO).unwrap();
        std::thread::sleep(Duration::from_secs(2));
        panic!("fuse did not fire");
    }
    let start = Instant::now();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "load::tests::independent_hard_deadline"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn each_vu_keeps_http_and_ws_on_its_assigned_proxy() {
    let lab = Lab::new().await;
    let other = Arc::new(State::default());
    let mut input = lab.input(2);
    // Allow several health polls while both TLS pairs start on a busy runner.
    input.plan.duration_ms = 1200;
    input.plan.watchdog.interval_ms = 400;
    input.plan.watchdog.timeout_ms = 350;
    input.plan.additional_proxies.push(config::ProxyRoute {
        address: proxy(other.clone(), lab.target).await,
        health: health(other.clone(), true).await,
    });
    input.plan.validate(&input.manifest, 2, lab.proxy).unwrap();
    assert!(exercise(input).await.0);
    for state in [&lab.state, &other] {
        assert_eq!(state.tunnels.load(Relaxed), 2);
        assert!(state.proxy_polls.load(Relaxed) > 1);
    }
}

#[tokio::test]
async fn jwt_refresh_runs_before_exp_and_reuses_authenticated_client() {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    input.plan.duration_ms = 1650;
    input.plan.model = config::Model::ArrivalRate {
        iterations_per_second: 20,
    };
    input.plan.jwt = Some(config::Refresh {
        path: "/refresh".into(),
        token_pointer: "/jwt".into(),
        authorization: marker().into(),
        ahead_ms: 750,
        jitter_ms: 100,
    });
    input.plan.validate(&input.manifest, 1, lab.proxy).unwrap();
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    assert!(lab.state.refreshed.load(Relaxed) >= 2);
    assert!(lab.state.bearer.load(Relaxed) > 5);
    assert_eq!(lab.state.h2.load(Relaxed), 1);
    assert_eq!(count(&samples, "target_errors"), 0);
}

#[test]
fn skipped_arrivals_are_counted_in_corrected_p99_only() {
    let now = Instant::now();
    let metrics = Metrics::new(now - Duration::from_secs(1));
    for _ in 0..125 {
        metrics.begin(metrics::Request::Step(0), None, None);
        metrics.sample(metrics::Request::Step(0), Ok(true));
    }
    metrics.missed(
        now - Duration::from_millis(500),
        Duration::from_millis(1),
        500,
    );
    let sample = metrics.snapshot(1000);
    assert_eq!(sample.labels["requests"], "125");
    assert_eq!(sample.labels["missed_arrivals"], "500");
    assert!((480_000.0..550_000.0).contains(&sample.value));
    assert_eq!(metrics.snapshot(1000).labels["missed_arrivals"], "0");
}

#[tokio::test]
async fn immediate_connect_refusal_is_visible_in_the_terminal_window() {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.plan.proxy_authorization = None;
    input.plan.window_ms = 500;
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(count(&samples, "proxy_errors"), 1);
    assert_eq!(count(&samples, "target_errors"), 0);
    assert_eq!(lab.state.http.load(Relaxed), 0);
}

#[test]
fn regression_corrected_only_window() {
    let now = Instant::now();
    let metrics = Metrics::new(now - Duration::from_secs(1));
    metrics.missed(
        now - Duration::from_millis(500),
        Duration::from_millis(1),
        500,
    );
    let sample = metrics.snapshot(1000);
    assert_eq!(sample.name, "latency_p99");
    assert!((480_000.0..550_000.0).contains(&sample.value));
    assert!(sample.labels.contains_key("p50_us"));
    assert!(!sample.labels.contains_key("p99_raw_us"));
}

#[tokio::test]
async fn regression_hanging_request_survives_windows_and_shutdown() {
    for arrival in [true, false] {
        let lab = Lab::new().await;
        lab.state.hang_every.store(4, Relaxed);
        let mut input = lab.input(1);
        input.plan.websocket = None;
        input.plan.duration_ms = 1200;
        input.plan.window_ms = 250;
        input.plan.request_timeout_ms = 10_000;
        input.plan.watchdog.interval_ms = 400;
        input.plan.watchdog.timeout_ms = 350;
        if arrival {
            input.plan.model = config::Model::ArrivalRate {
                iterations_per_second: 50,
            };
        }
        let (ok, samples) = exercise(input).await;
        assert!(ok, "unexpected abort: {:?}", samples.last());
        let (last, earlier) = samples.split_last().unwrap();
        assert_eq!(count(&samples, "requests"), 3);
        assert!(
            earlier
                .iter()
                .any(|m| m.labels.get("in_flight").is_some_and(|s| s == "1"))
        );
        assert_eq!(count(&samples, "unfinished"), 1);
        assert_eq!(last.labels["unfinished"], "1");
        assert!(last.labels["in_flight_max_us"].parse::<u64>().unwrap() > 750_000);
        assert!(last.value > 700_000.0);
        if arrival {
            assert!(count(earlier, "missed_arrivals") > 10);
            // 60 scheduled starts in [0, 1200 ms), two iterations started.
            assert_eq!(count(&samples, "missed_arrivals"), 58);
        }
    }
}

#[tokio::test]
async fn regression_stalled_connect_aborts_once() {
    let lab = Lab::new().await;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let mut input = lab.input(1);
    input.proxy = listener.local_addr().unwrap();
    input.plan.websocket = None;
    input.plan.request_timeout_ms = 150;
    input.plan.duration_ms = 1200;
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            n.fetch_add(1, Relaxed);
            held.push(socket);
        }
    });
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(accepted.load(Relaxed), 1);
    assert_eq!(count(&samples, "proxy_errors"), 1);
    assert_eq!(count(&samples, "timeouts"), 0);
}

#[tokio::test]
async fn regression_proxy_failure_during_warmup() {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.plan.proxy_authorization = None;
    input.plan.warmup_ms = 1000;
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(count(&samples, "proxy_errors"), 1);
    assert_eq!(count(&samples, "requests"), 0);
}

#[tokio::test]
async fn regression_target_certificate_is_not_a_proxy_failure() {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.tls = Tls::new(rustls::RootCertStore::empty());
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(count(&samples, "proxy_errors"), 0);
    assert!(count(&samples, "target_errors") > 0);
}

fn target_ca_pem() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["lab-web".to_owned()]).unwrap();
    params.self_signed(&key).unwrap().pem()
}

#[test]
fn target_ca_file_is_strict_and_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let pem = target_ca_pem();
    let valid = dir.path().join("valid.pem");
    std::fs::write(&valid, &pem).unwrap();
    assert_eq!(target_ca::read_target_ca(&valid).unwrap().len(), 1);

    let missing = dir.path().join("missing.pem");
    assert!(
        target_ca::read_target_ca(&missing)
            .unwrap_err()
            .contains("does not exist")
    );
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    assert!(target_ca::read_target_ca(&empty).is_err());
    let garbage = dir.path().join("garbage.pem");
    std::fs::write(&garbage, "not a certificate").unwrap();
    assert!(
        target_ca::read_target_ca(&garbage)
            .unwrap_err()
            .contains("outside a CERTIFICATE")
    );
    let bad = dir.path().join("bad.pem");
    std::fs::write(
        &bad,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    assert!(
        target_ca::read_target_ca(&bad)
            .unwrap_err()
            .contains("invalid certificate")
    );
    assert!(
        target_ca::read_target_ca(dir.path())
            .unwrap_err()
            .contains("regular file")
    );
    let big = dir.path().join("big.pem");
    std::fs::write(&big, format!("{pem}{}", " ".repeat(256 * 1024))).unwrap();
    assert!(
        target_ca::read_target_ca(&big)
            .unwrap_err()
            .contains("exceeds 256 KiB")
    );
    #[cfg(unix)]
    {
        let link = dir.path().join("link.pem");
        std::os::unix::fs::symlink(&valid, &link).unwrap();
        assert!(
            target_ca::read_target_ca(&link)
                .unwrap_err()
                .contains("symlink")
        );
    }
    let multi = dir.path().join("multi.pem");
    std::fs::write(&multi, format!("{pem}\n{}", target_ca_pem())).unwrap();
    assert_eq!(target_ca::read_target_ca(&multi).unwrap().len(), 2);
}

#[tokio::test]
async fn target_ca_file_trusts_local_self_signed_http_and_websocket() {
    let lab = Lab::new().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    std::fs::write(&path, &lab.ca).unwrap();
    let roots = target_ca::read_target_ca(&path).unwrap();
    let mut input = lab.input(1);
    input.tls = Tls::with_extra_roots(&roots).unwrap();
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    assert_eq!(count(&samples, "target_errors"), 0);
    assert!(lab.state.http.load(Relaxed) > 0);
    assert!(lab.state.ws.load(Relaxed) > 0);

    // Without the private CA the same self-signed target is still refused.
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.tls = Tls::with_extra_roots(&[]).unwrap();
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(count(&samples, "proxy_errors"), 0);
    assert!(count(&samples, "target_errors") > 0);
}

#[test]
fn external_owned_contour_refuses_target_ca_file() {
    let manifest = TargetManifest::from_json(include_str!(
        "../../../../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json"
    ))
    .unwrap();
    assert_eq!(manifest.contour, Contour::LocalLab);
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, target_ca_pem()).unwrap();
    assert!(check_target_ca(&manifest, Some(&ca)).is_ok());
    let mut external = manifest;
    external.contour = Contour::ExternalOwned;
    assert!(
        check_target_ca(&external, Some(&ca))
            .unwrap_err()
            .contains("external-owned")
    );
    assert!(check_target_ca(&external, None).is_ok());
    let error = run_cli(
        external,
        SecretString::new(String::new()),
        1,
        std::net::SocketAddr::from(([127, 0, 0, 1], 1)),
        Some(&ca),
    )
    .unwrap_err();
    assert!(error.contains("external-owned"));
}

fn refresh(ahead_ms: u64) -> config::Refresh {
    config::Refresh {
        path: "/refresh".into(),
        token_pointer: "/jwt".into(),
        authorization: marker().into(),
        ahead_ms,
        jitter_ms: 0,
    }
}

#[tokio::test]
async fn regression_unusable_token_aborts_without_retry() {
    for fractional in [false, true] {
        let lab = Lab::new().await;
        let mut input = lab.input(1);
        lab.state.fractional_exp.store(fractional, Relaxed);
        input.plan.jwt = Some(refresh(if fractional { 300 } else { 3000 }));
        let (ok, samples) = exercise(input).await;
        assert!(!ok);
        assert_eq!(lab.state.refreshed.load(Relaxed), 1);
        assert_eq!(lab.state.http.load(Relaxed), 1);
        assert_eq!(lab.state.ws.load(Relaxed), 0);
        assert_eq!(count(&samples, "target_errors"), 1);
    }
}

#[tokio::test]
async fn regression_refresh_alone_is_not_success() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(2, Relaxed);
    let mut input = lab.input(1);
    input.plan.jwt = Some(refresh(100));
    input.plan.websocket = None;
    let (ok, _) = exercise(input).await;
    assert_eq!(lab.state.refreshed.load(Relaxed), 1);
    assert_eq!(lab.state.hangs.load(Relaxed), 1);
    assert!(!ok);
}

#[tokio::test]
async fn regression_refresh_during_idle_slots_reopens_ws() {
    let lab = Lab::new().await;
    let mut input = lab.input(4);
    // Cover a full refresh for each VU before its second arrival at 4 s.
    input.plan.duration_ms = 3800;
    input.plan.watchdog.interval_ms = 400;
    input.plan.watchdog.timeout_ms = 350;
    input.plan.model = config::Model::ArrivalRate {
        iterations_per_second: 1,
    };
    input.plan.jwt = Some(refresh(750));
    let (ok, samples) = exercise(input).await;
    assert!(
        ok,
        "refreshes={}, ws={}, polls={}, last={:?}",
        lab.state.refreshed.load(Relaxed),
        lab.state.ws.load(Relaxed),
        lab.state.polls.load(Relaxed),
        samples.last()
    );
    assert!(lab.state.refreshed.load(Relaxed) >= 8);
    assert!(lab.state.ws.load(Relaxed) >= 8);
    assert!(count(&samples, "ws_reconnects") >= 4);
}

#[test]
fn regression_terminal_window_has_a_reserved_output_slot() {
    let capture = Capture::default();
    let out = Output::spawn(
        "run_local001".into(),
        capture.clone(),
        CancellationToken::new(),
    )
    .unwrap();
    let metrics = Metrics::new(Instant::now());
    let sample = metrics.snapshot(100);
    for _ in 0..10 {
        out.submit(sample.clone()).unwrap();
    }
    let dropped = out.drops.load(Relaxed);
    assert!(dropped > 0);
    metrics.begin(metrics::Request::Step(1), None, None);
    out.submit_tail(metrics.terminal(100, Instant::now()))
        .unwrap();
    assert!(out.finish(false));
    let samples = decode(&capture.0.lock().unwrap());
    assert_eq!(samples.last().unwrap().metrics_dropped, dropped);
    assert_eq!(count(&samples, "unfinished"), 1);
}

#[tokio::test]
async fn regression_refresh_during_stalled_step_uses_existing_h2_connection() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(2, Relaxed);
    let mut input = lab.input(1);
    input.plan.duration_ms = 1800;
    input.plan.request_timeout_ms = 5000;
    input.plan.jwt = Some(refresh(700));
    input.plan.websocket = None;
    let (ok, samples) = exercise(input).await;
    assert!(!ok);
    assert_eq!(lab.state.h2.load(Relaxed), 1);
    assert!(lab.state.refreshed.load(Relaxed) >= 2);
    assert!(count(&samples, "unfinished") >= 1);
}

#[test]
fn regression_draining_does_not_add_arrivals() {
    let cutoff = Instant::now() - Duration::from_secs(1);
    let start = cutoff - Duration::from_millis(100);
    let metrics = Metrics::new(start);
    metrics.start_iteration(
        0,
        metrics::Arrival {
            next: start + Duration::from_millis(20),
            period: Duration::from_millis(20),
            iteration: 1,
        },
    );
    let last = metrics.terminal(100, cutoff);
    assert_eq!(last.labels["missed_arrivals"], "4");
}

#[test]
fn regression_stall_p99_spans_six_windows_without_recounting_slots() {
    // At 500 arrivals/s each half-second window adds 250 missed slots.
    // The last window sees the entire three-second wait, even at shutdown.
    for terminal in [true, false] {
        let start = Instant::now() - Duration::from_secs(3);
        let metrics = Metrics::new(start);
        let period = Duration::from_millis(2);
        metrics.start_iteration(
            0,
            metrics::Arrival {
                next: start + period,
                period,
                iteration: 1,
            },
        );
        let mut missed = 0;
        for window in 1..=5 {
            let sample = metrics.terminal(500, start + Duration::from_millis(window * 500));
            missed += sample.labels["missed_arrivals"].parse::<u64>().unwrap();
            assert_eq!(missed, window * 250 - 1);
        }
        let (last, expected) = if terminal {
            (metrics.terminal(500, start + Duration::from_secs(3)), 1499)
        } else {
            let next = metrics.finish_iteration(0);
            (metrics.snapshot(500), next.iteration - 1)
        };
        assert_eq!(
            missed + last.labels["missed_arrivals"].parse::<u64>().unwrap(),
            expected
        );
        assert!(
            last.value >= 2_900_000.0,
            "p99_us={} terminal={terminal}",
            last.value
        );
    }
}

#[tokio::test]
async fn regression_transient_refresh_failure_recovers() {
    for timeout in [false, true] {
        let lab = Lab::new().await;
        if timeout {
            lab.state.hang_refresh_nth.store(2, Relaxed);
        } else {
            lab.state.fail_refresh_nth.store(2, Relaxed);
        }
        let mut input = lab.input(1);
        input.plan.websocket = None;
        input.plan.model = config::Model::ArrivalRate {
            iterations_per_second: 10,
        };
        input.plan.jwt = Some(refresh(750));
        input.plan.duration_ms = 3000;
        input.plan.window_ms = 500;
        input.plan.request_timeout_ms = 600;
        input.plan.watchdog.interval_ms = 400;
        input.plan.watchdog.timeout_ms = 350;
        let (ok, samples) = exercise(input).await;
        assert!(ok, "refresh timeout={timeout}, last={:?}", samples.last());
        assert!(lab.state.refreshed.load(Relaxed) >= 3);
        assert_eq!(count(&samples, "target_errors"), 1);
        assert_eq!(count(&samples, "timeouts"), u64::from(timeout));
        assert_eq!(count(&samples, "proxy_errors"), 0);
        assert!(lab.state.bearer.load(Relaxed) > 0);
    }
}

#[tokio::test]
async fn regression_stall_p99_survives_target_timeout() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(2, Relaxed);
    let mut input = lab.input(1);
    input.plan.websocket = None;
    input.plan.duration_ms = 4200;
    input.plan.window_ms = 500;
    input.plan.request_timeout_ms = 3000;
    input.plan.watchdog.interval_ms = 400;
    input.plan.watchdog.timeout_ms = 350;
    input.plan.model = config::Model::ArrivalRate {
        iterations_per_second: 200,
    };
    let (ok, samples) = exercise(input).await;
    assert!(ok);
    let window = samples
        .iter()
        .find(|m| m.labels["timeouts"] == "1")
        .expect("three-second timeout");
    assert!(window.value >= 2_900_000.0, "p99_us={}", window.value);
    assert!(count(&samples, "missed_arrivals") >= 580);
}

fn open_window(manifest: &mut redline_core::contracts::TargetManifest) {
    use redline_core::time::format_utc;
    let now = i64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()).unwrap();
    manifest.window_utc.start = format_utc(now - 60);
    manifest.window_utc.end = format_utc(now + 3600);
    manifest.ownership_proof.approved_at = format_utc(now - 120);
}

fn check(
    method: redline_core::contracts::OwnershipMethod,
    subject: &str,
) -> redline_core::contracts::OwnershipCheck {
    use redline_core::time::format_utc;
    let now = i64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()).unwrap();
    redline_core::contracts::OwnershipCheck {
        method,
        subject: subject.into(),
        nonce_sha256: "0".repeat(64),
        installation_key_id: "install-demo".into(),
        verified_at: format_utc(now - 30),
        expires_at: format_utc(now + 3600),
    }
}

#[tokio::test]
async fn excluded_paths_follow_the_gate_and_not_the_spelling() {
    let lab = Lab::new().await;
    for (excluded, path, allowed) in [
        ("/admin/delete", "/Admin/Delete", false),
        ("/admin/delete/", "/admin/delete", false),
        ("/ADMIN/delete", "/admin/delete/all", false),
        ("/admin/delete", "/admin/delete-other", true),
    ] {
        let mut input = lab.input(1);
        input.manifest.excluded_paths = vec![excluded.into()];
        input.plan.scenarios[0].steps[0].path = path.into();
        let result = input.plan.validate(&input.manifest, 1, input.proxy);
        assert_eq!(result.is_ok(), allowed, "{excluded} against {path}");
    }
}

#[tokio::test]
async fn load_and_proxy_share_one_authorization_rule() {
    use redline_core::contracts::{Contour, OwnershipMethod};
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    open_window(&mut input.manifest);

    // A lab on private networks needs no ownership check of its own.
    assert_eq!(input.manifest.contour, Contour::LocalLab);
    assert!(input.manifest.ownership_proof.checks.is_empty());
    assert_eq!(input.plan.authorize(&input.manifest), Ok(()));

    // A declared check that has run out is not ignored.
    let mut expired = check(OwnershipMethod::LabAttestation, "lab-web");
    expired.expires_at = expired.verified_at.clone();
    input.manifest.ownership_proof.checks = vec![expired];
    assert!(input.plan.authorize(&input.manifest).is_err());

    // Every other contour needs a current check for the loaded host.
    input.manifest.contour = Contour::InternalContour;
    input.manifest.ownership_proof.checks = Vec::new();
    assert!(input.plan.authorize(&input.manifest).is_err());
    input.manifest.ownership_proof.checks = vec![check(OwnershipMethod::LabAttestation, "lab-web")];
    assert_eq!(input.plan.authorize(&input.manifest), Ok(()));

    // External load needs a pinned-IP proof, as the proxy does.
    input.manifest.contour = Contour::ExternalOwned;
    // A synthetic public range, assembled so that no real address is written.
    input.manifest.allowed_ip_cidrs = vec![format!("{}.0.0.0/24", 11)];
    for (method, allowed) in [
        (OwnershipMethod::DnsTxt, false),
        (OwnershipMethod::LabAttestation, false),
        (OwnershipMethod::WellKnownPinnedIp, true),
    ] {
        input.manifest.ownership_proof.checks = vec![check(method, "lab-web")];
        assert_eq!(
            input.plan.authorize(&input.manifest).is_ok(),
            allowed,
            "{method:?}"
        );
    }
}

/// A proxy whose every CONNECT is answered with `status`.
async fn refusing_proxy(status: u16) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = socket.read_u8().await else {
                        return;
                    };
                    head.push(byte);
                }
                let reply = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    address
}

#[tokio::test]
async fn an_unreachable_target_is_measured_and_not_taken_for_a_proxy_failure() {
    let lab = Lab::new().await;
    for (status, target) in [(502, true), (504, true), (403, false), (503, false)] {
        let mut input = lab.input(1);
        input.plan.websocket = None;
        input.proxy = refusing_proxy(status).await;
        let (_, samples) = exercise(input).await;
        if target {
            assert_eq!(count(&samples, "proxy_errors"), 0, "{status}");
            assert!(count(&samples, "target_errors") > 1, "{status}");
        } else {
            assert_eq!(count(&samples, "proxy_errors"), 1, "{status}");
            assert_eq!(count(&samples, "target_errors"), 0, "{status}");
        }
    }
}

#[tokio::test]
async fn a_refused_tunnel_is_measured_without_its_diagnosis() {
    let lab = Lab::new().await;
    // With one request per second the diagnosis waits a whole second for its
    // turn. The last case ends the run inside that wait.
    for (status, duration_ms, target) in [(502, 2500, true), (503, 2500, false), (502, 900, true)] {
        let mut input = lab.input(1);
        input.plan.websocket = None;
        input.plan.duration_ms = duration_ms;
        input.manifest.global_rps_cap = 1;
        input.proxy = refusing_proxy(status).await;
        let (_, samples) = exercise(input).await;
        let case = format!("{status}/{duration_ms}: {samples:?}");
        let latencies: Vec<_> = samples
            .iter()
            .filter(|sample| sample.name == "latency_p99")
            .map(|sample| sample.value)
            .collect();
        assert!(!latencies.is_empty(), "{case}");
        assert!(latencies.iter().all(|us| *us < 500_000.0), "{case}");
        for sample in &samples {
            let age: u64 = sample.labels["in_flight_max_us"].parse().unwrap();
            assert!(age < 500_000, "{case}");
        }
        if duration_ms < 1000 {
            // The attempt never got its cause, and nothing hides that.
            assert_eq!(count(&samples, "unfinished"), 1, "{case}");
            assert_eq!(count(&samples, "in_flight"), 0, "{case}");
        } else if target {
            assert_eq!(count(&samples, "proxy_errors"), 0, "{case}");
            assert!(count(&samples, "target_errors") >= 1, "{case}");
        } else {
            assert_eq!(count(&samples, "proxy_errors"), 1, "{case}");
            assert_eq!(count(&samples, "target_errors"), 0, "{case}");
        }
    }
}

/// The real proxy of the load profile, watched through its own health listener.
#[tokio::test]
async fn the_own_proxy_is_watched_and_its_kill_switch_aborts_the_run() {
    use crate::proxy::{ProxyConfig, ServerOptions, StaticResolver, start_proxy};

    let lab = Lab::new().await;
    let mut input = lab.input(1);
    open_window(&mut input.manifest);
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut options = ServerOptions::production();
    options.resolver = Arc::new(StaticResolver::new(
        [("lab-web".to_owned(), vec![loopback.ip()])].into(),
    ));
    options.allow_loopback = true;
    let running = start_proxy(
        ProxyConfig {
            manifest: input.manifest.clone(),
            listen: loopback,
            run_id: input.plan.run_id.clone(),
            control_socket: None,
            ca_file: None,
            health_listen: Some(loopback),
            unix_socket: None,
        },
        options,
    )
    .await
    .unwrap();
    input.proxy = running.listen;
    input.plan.watchdog.proxy_health = running.health_listen.unwrap();
    input.plan.proxy_authorization = None;
    input.plan.websocket = None;
    input.plan.duration_ms = 5000;
    let state = lab.state.clone();
    let kill = async {
        // Traffic flows through the proxy before it is stopped.
        while state.http.load(Relaxed) < 4 {
            sleep(Duration::from_millis(5)).await;
        }
        running.kill("test");
        Instant::now()
    };
    let ((ok, samples), at) = timeout(Duration::from_secs(3), async {
        tokio::join!(exercise(input), kill)
    })
    .await
    .unwrap();
    assert!(!ok);
    assert!(at.elapsed() < Duration::from_secs(1));
    assert!(count(&samples, "proxy_errors") <= 1);
}

#[cfg(unix)]
#[tokio::test]
async fn an_interrupt_before_the_first_poll_is_not_lost() {
    const CHILD: &str = "REDLINE_TEST_EARLY_INTERRUPT";
    if std::env::var_os(CHILD).is_some() {
        let interrupt = termination_signals().unwrap();
        let pid = std::process::id().to_string();
        let kill = std::process::Command::new("kill")
            .args(["-INT", &pid])
            .status();
        assert!(kill.unwrap().success());
        tokio::time::timeout(Duration::from_secs(5), interrupt)
            .await
            .unwrap();
        return;
    }
    // In its own process: an unhandled signal would end the whole test run.
    let module = module_path!().split_once("::").unwrap().1;
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg(format!(
            "{module}::an_interrupt_before_the_first_poll_is_not_lost"
        ))
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{}: {stdout}", child.status);
    assert!(stdout.contains("1 passed"), "{stdout}");
}
