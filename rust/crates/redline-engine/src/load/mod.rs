//! Manifest-bound load execution. No public listener or direct target mode.
mod config;
mod metrics;
pub(crate) mod session;
mod transport;
mod vu;
mod watchdog;

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use redline_core::{
    SecretString,
    contracts::{NetworkProfile, TargetManifest},
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use self::{
    config::Plan,
    metrics::{Metrics, Output},
    transport::Tls,
    vu::{Budget, Run},
    watchdog::{Fuse, Health, Monitor},
};
type Check<T = ()> = Result<T, &'static str>;

/// The `load` command: metrics and the commit go to stdout. `Ok(false)` is a
/// run that was aborted.
pub fn run_cli(
    manifest: TargetManifest,
    scenario: SecretString,
    virtual_users: u32,
    proxy: SocketAddr,
) -> Result<bool, &'static str> {
    if manifest.network_profile != NetworkProfile::Load {
        return Err("manifest must permit load");
    }
    if virtual_users > manifest.max_concurrency {
        return Err("virtual_users exceeds max_concurrency");
    }
    let plan = Plan::parse(&scenario)?;
    drop(scenario);
    plan.validate(&manifest, virtual_users, proxy)?;
    plan.authorize(&manifest)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start runtime")?;
    let failed = CancellationToken::new();
    let output = Output::spawn(plan.run_id.clone(), std::io::stdout(), failed.clone())?;
    let fuse = Fuse::arm(plan.total())?;
    let completed = runtime.block_on(drive(
        Input {
            plan,
            manifest,
            users: virtual_users,
            proxy,
            tls: Tls::public(),
        },
        &output,
        failed,
        Some(&fuse),
    ));
    fuse.stopping();
    runtime.shutdown_timeout(Duration::from_millis(100));
    let written = output.finish(completed);
    fuse.disarm();
    Ok(completed && written)
}

pub(crate) struct Input {
    plan: Plan,
    manifest: TargetManifest,
    users: u32,
    proxy: SocketAddr,
    tls: Tls,
}

/// Resolves on the first SIGINT or SIGTERM. Both handlers are installed by this
/// call, not by the first poll, so a signal that arrives in between is kept.
#[cfg(unix)]
fn termination_signals() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {},
            _ = interrupt.recv() => {},
        }
    })
}

#[cfg(not(unix))]
fn termination_signals() -> std::io::Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

async fn drive(
    input: Input,
    output: &Output,
    failed: CancellationToken,
    fuse: Option<&Fuse>,
) -> bool {
    let Ok(interrupt) = termination_signals() else {
        return false;
    };
    tokio::pin!(interrupt);
    let stop = CancellationToken::new();
    let mut tasks = JoinSet::new();
    let (ticks, mut rx) = watch::channel((Instant::now(), Health::Starting));
    let Ok(monitor) = Monitor::new(&input.plan) else {
        return false;
    };
    let monitor_stop = stop.clone();
    tasks.spawn(async move {
        monitor.run(ticks, monitor_stop).await;
    });
    let start = Instant::now();
    let end = start + input.plan.total();
    let measured = start + Duration::from_millis(input.plan.warmup_ms);
    let window = Duration::from_millis(input.plan.window_ms);
    let stale = Duration::from_millis(
        input.plan.watchdog.interval_ms + input.plan.watchdog.timeout_ms + 100,
    );
    let run = Arc::new(Run {
        plan: input.plan,
        tls: input.tls,
        proxy: input.proxy,
        budget: Budget::new(input.manifest.global_rps_cap),
        metrics: Metrics::new(measured),
        start,
        users: input.users,
    });
    let mut launched = false;
    let mut last = measured;
    let mut heartbeat = start;
    let completed = loop {
        // Merge a short tail into the last window. The protocol has a 100 ms
        // minimum and scheduling jitter must not silently erase final samples.
        let next = last + window;
        let rotate = if end.saturating_duration_since(next) < Duration::from_millis(100) {
            end
        } else {
            next
        };
        tokio::select! {
            biased;
            _ = failed.cancelled() => break false,
            _ = &mut interrupt => break false,
            _ = stop.cancelled() => break false,
            changed = rx.changed() => {
                let (at, health) = *rx.borrow_and_update();
                if health == Health::ProxyDown {
                    run.metrics.proxy_failed();
                }
                if changed.is_err() || matches!(health, Health::ProxyDown | Health::TargetDown)
                    || at.elapsed() > stale {
                    break false
                }
                heartbeat = at;
                if !launched && health == Health::Healthy {
                    launched = true;
                    for id in 0..run.users {
                        let cancel = stop.clone();
                        let vu = run.clone();
                        tasks.spawn(async move {
                            tokio::select! {
                                biased;
                                _ = cancel.cancelled() => {},
                                _ = vu.vu(id) => cancel.cancel(),
                            }
                        });
                    }
                }
            },
            _ = tasks.join_next() => break false,
            _ = sleep_until((heartbeat + stale).into()) => break false,
            _ = sleep_until(end.into()) => {
                break launched && run.metrics.successes.load(Ordering::Relaxed) > 0
            },
            _ = sleep_until(rotate.into()) => {
                let now = Instant::now();
                if output.submit(run.metrics.snapshot(milliseconds(now - last))).is_err() {
                    break false
                }
                last = now;
            }
        }
    };
    // Cancellation and draining must not create additional scheduled slots.
    let stopped_at = Instant::now().min(end);
    if let Some(fuse) = fuse {
        fuse.stopping();
    }
    stop.cancel();
    if timeout(Duration::from_millis(50), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
    }
    let elapsed = stopped_at.saturating_duration_since(last);
    // An abort can land just after a rotation. Preserve its error even when
    // the partial window is shorter than the minimum v1 reporting interval.
    let mut tail = run.metrics.terminal(milliseconds(elapsed), stopped_at);
    if elapsed < Duration::from_millis(100) {
        tail.labels
            .insert("partial_ms".into(), elapsed.as_millis().to_string());
    }
    if (elapsed > Duration::ZERO
        || tail.labels["proxy_errors"] != "0"
        || tail.labels["target_errors"] != "0")
        && output.submit_tail(tail).is_err()
    {
        return false;
    }
    completed
}

fn milliseconds(d: Duration) -> u32 {
    d.as_millis().clamp(100, 3_600_000) as u32
}

#[cfg(test)]
pub(crate) mod lab;
#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod profiles;
