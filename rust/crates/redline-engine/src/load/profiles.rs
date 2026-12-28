//! Run the long profiles explicitly with cargo test --release -- --ignored.
//! All listeners and direct connections here are test-only and loopback-bound.
#![allow(clippy::unwrap_used)] // Test-only Linux instrumentation.
use super::{lab::*, *};
use redline_core::{Contract, contracts::HttpMethod};
use std::{fs, net::SocketAddr, sync::atomic::Ordering::Relaxed};
use tokio::time::sleep;

fn rss_kib() -> usize {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

fn fds() -> usize {
    fs::read_dir("/proc/self/fd").unwrap().count()
}

fn check_limits(users: usize) {
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    let soft: usize = limits
        .lines()
        .find_map(|s| s.strip_prefix("Max open files"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
    let ports: Vec<usize> = range
        .split_whitespace()
        .map(|p| p.parse().unwrap())
        .collect();
    let time_wait = fs::read_to_string("/proc/net/tcp")
        .unwrap()
        .lines()
        .filter(|s| s.split_whitespace().nth(3) == Some("06"))
        .count();
    // Two client sockets, four proxy sockets, two target sockets per VU.
    // The test rig shares the descriptor table and loopback port space.
    let engine = users * 2;
    let proxy = users * 4;
    println!(
        "fd_limit={soft} engine={engine} proxy={proxy} ephemeral={ports:?} time_wait={time_wait}"
    );
    assert!(fds() + engine + proxy + 2 * users + 32 < soft);
    assert!(4 * users + time_wait < ports[1] - ports[0] + 1);
}

async fn startup(users: usize) {
    let lab = Lab::new().await;
    let input = lab.input(1);
    for shared in [true, false] {
        let start = Instant::now();
        let rss = rss_kib();
        let clients: Vec<_> = (0..users)
            .map(|_| {
                if shared {
                    input.tls.client(&input.plan, lab.proxy)
                } else {
                    Tls::new(lab.roots.clone()).client(&input.plan, lab.proxy)
                }
            })
            .collect::<Result<_, _>>()
            .unwrap();
        println!(
            "clients={} shared_tls={shared} startup_ms={} rss_kib={} rss_growth_kib={}",
            clients.len(),
            start.elapsed().as_millis(),
            rss_kib(),
            rss_kib().saturating_sub(rss)
        );
        assert_eq!(clients.len(), users);
    }
}

#[tokio::test]
async fn shared_vs_separate_tls_startup_and_os_limits() {
    check_limits(8);
    startup(8).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "large Linux loopback profile"]
async fn thousands_of_users() {
    for users in [1000, 5000] {
        check_limits(users);
        startup(users).await;
        let lab = Lab::new().await;
        let mut input = lab.input(users as u32);
        input.plan.warmup_ms = 20_000;
        input.plan.duration_ms = 10_000;
        input.plan.window_ms = 1000;
        input.plan.request_timeout_ms = 10_000;
        input.plan.watchdog.interval_ms = 500;
        input.plan.watchdog.timeout_ms = 450;
        input.manifest.global_rps_cap = 20_000;
        let (ok, samples) = exercise(input).await;
        assert!(ok);
        assert!(lab.state.ws.load(Relaxed) >= users);
        assert_eq!(lab.state.h2.load(Relaxed), users);
        assert!(samples.iter().all(|m| m.labels.contains_key("ws_p99_us")));
        println!(
            "users={users} ws={} tunnels={} rss_kib={} fds={}",
            lab.state.ws.load(Relaxed),
            lab.state.tunnels.load(Relaxed),
            rss_kib(),
            fds()
        );
    }
}

async fn rate(lab: &Lab, proxy: Option<SocketAddr>, duration: Duration) -> f64 {
    let input = lab.input(1);
    let client = match proxy {
        Some(addr) => input.tls.client(&input.plan, addr).unwrap(),
        None => input
            .tls
            .builder(&input.plan)
            .resolve("lab-web", lab.target)
            .build()
            .unwrap(),
    };
    // Not a cap of this measurement: the budget is only used on a refusal.
    let budget = vu::Budget::new(1);
    let mut total = 0;
    let start = Instant::now();
    while start.elapsed() < duration {
        let (h2, _) = transport::request(
            &client,
            &input.plan,
            transport::Call {
                proxy: proxy.unwrap_or(lab.proxy),
                budget: &budget,
                attempt_over: &|| {},
                method: HttpMethod::Get,
                path: "/item",
                authorization: None,
                body: None,
                extract: None,
            },
        )
        .await
        .unwrap();
        assert!(h2);
        total += 1;
    }
    f64::from(total) / start.elapsed().as_secs_f64()
}

async fn compare(lab: &Lab, duration: Duration) -> f64 {
    let direct = rate(lab, None, duration).await;
    let proxied = rate(lab, Some(lab.proxy), duration).await;
    println!("direct_rps={direct:.1} connect_rps={proxied:.1}");
    assert!(direct > 0.0 && proxied > 0.0);
    proxied
}

#[tokio::test]
async fn paired_rps_ceiling() {
    let lab = Lab::new().await;
    compare(&lab, Duration::from_millis(150)).await;
    assert_eq!(lab.state.tunnels.load(Relaxed), 1);
    assert_eq!(lab.state.h2.load(Relaxed), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs oha on PATH"]
async fn reference_rps() {
    let lab = Lab::new().await;
    compare(&lab, Duration::from_secs(3)).await;
    let port = lab.target.port();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("synthetic.crt");
    fs::write(&ca, &lab.ca).unwrap();
    for proxied in [false, true] {
        let mut cmd = std::process::Command::new("oha");
        cmd.args([
            "--no-tui",
            "--http2",
            "-c",
            "1",
            "-p",
            "1",
            "-z",
            "3s",
            "--output-format",
            "json",
            "--cacert",
        ])
        .arg(&ca);
        if proxied {
            // --connect-to would replace the CONNECT authority as well.
            cmd.arg("--no-pre-lookup")
                .arg("-x")
                .arg(format!("http://{}", lab.proxy))
                .arg("--proxy-header")
                .arg(format!("Proxy-Authorization: Basic {}", marker()));
        } else {
            cmd.arg("--connect-to")
                .arg(format!("lab-web:{port}:{}", lab.target));
        }
        cmd.arg(format!("https://lab-web:{port}/item"));
        let result = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        assert!(result.status.success());
        let doc =
            transport::Document::from_json(std::str::from_utf8(&result.stdout).unwrap()).unwrap();
        let summary = &doc.0["summary"];
        assert!(summary["successRate"].as_f64().unwrap() > 0.99);
        println!("oha proxied={proxied} rps={}", summary["requestsPerSec"]);
    }
}

async fn soak(ms: u64, window: u64) {
    let lab = Lab::new().await;
    let mut input = lab.input(1);
    input.plan.scenarios[0].steps.truncate(1);
    input.plan.scenarios[0].steps[0].extract = None;
    let peak = rate(&lab, Some(lab.proxy), Duration::from_millis(500)).await;
    let rate = (peak * 0.7).max(1.0) as u32;
    input.manifest.global_rps_cap = rate + 10;
    input.plan.model = config::Model::ArrivalRate {
        iterations_per_second: rate,
    };
    input.plan.duration_ms = ms;
    input.plan.warmup_ms = window * 2;
    input.plan.window_ms = window;
    let watch = async {
        sleep(Duration::from_millis(window * 2)).await;
        let initial = (fds(), rss_kib());
        sleep(Duration::from_millis(ms - window)).await;
        (initial, (fds(), rss_kib()))
    };
    let ((ok, samples), ((fd0, rss0), (fd1, rss1))) = tokio::join!(exercise(input), watch);
    assert!(ok);
    let p99: Vec<f64> = samples
        .iter()
        .filter(|s| s.name == "latency_p99")
        .map(|s| s.value)
        .collect();
    assert!(p99.len() >= 4);
    let mean = |vs: &[f64]| vs.iter().sum::<f64>() / vs.len() as f64;
    let first = mean(&p99[..p99.len() / 2]);
    let last = mean(&p99[p99.len() / 2..]);
    println!(
        "target_rps={rate} rss_kib={rss0}->{rss1} fds={fd0}->{fd1} p99_us={first:.1}->{last:.1}"
    );
    assert!(fd1 <= fd0 + 6);
    assert!(rss1 <= rss0 + 8192);
    assert!(last <= first * 2.0 + 25_000.);
    assert_eq!(lab.state.ws.load(Relaxed), 1);
    assert_eq!(lab.state.tunnels.load(Relaxed), 3);
}

/// Descriptors and memory are counted for the whole process, and the other
/// tests of this binary open and close their own: the soak runs in a child
/// process of its own.
#[tokio::test]
async fn short_soak() {
    const ALONE: &str = "REDLINE_TEST_SOAK_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return soak(1200, 200).await;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", "load::profiles::short_soak", "--nocapture"])
        .env(ALONE, "1");
    let run = tokio::task::spawn_blocking(move || child.output().unwrap())
        .await
        .unwrap();
    let log = String::from_utf8_lossy(&run.stdout);
    let errors = String::from_utf8_lossy(&run.stderr);
    println!("{log}");
    // A name that matches no test would also succeed.
    assert!(
        run.status.success() && log.contains("1 passed"),
        "{log}{errors}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "30 minute Linux soak"]
async fn thirty_minute_soak() {
    soak(1_800_000, 5000).await;
}
