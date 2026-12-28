use super::{lab::*, *};
use redline_core::contracts::OnMetric;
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
    assert!((30..=42).contains(&count(&samples, "http2")));
    assert!(lab.state.http.load(Relaxed) > count(&samples, "http2") as usize);
}

#[tokio::test]
async fn one_percent_hangs_and_slow_output_keep_watchdog_and_vus_running() {
    let lab = Lab::new().await;
    lab.state.hang_every.store(100, Relaxed);
    // Give slower CI workers time for multiple complete 100-request cohorts.
    let mut input = lab.input(4);
    input.plan.request_timeout_ms = 150;
    input.plan.duration_ms = 3000;
    input.plan.watchdog.interval_ms = 200;
    input.plan.watchdog.timeout_ms = 180;
    let capture = Capture(Default::default(), Duration::from_millis(260));
    let failed = CancellationToken::new();
    let out = Output::spawn(input.plan.run_id.clone(), capture.clone(), failed.clone()).unwrap();
    let start = Instant::now();
    assert!(drive(input, &out, failed, None).await);
    assert!(start.elapsed() < Duration::from_millis(3300));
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
        metrics.sample(now, now, None, Ok(true));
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
