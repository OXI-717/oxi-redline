//! `serve --stdio`, `action=load`: the load run of a session, through a proxy
//! of its own unless the job names one.

use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};

use redline_core::{
    SecretString,
    contracts::{CommitOutcome, CoverageStatus, GuaranteeLevel, Level, NetworkProfile, OnMetric},
    session::{CoverageInput, Session},
};
use serde_json::json;
use tokio::time::timeout;

use crate::{
    NAME,
    input::read_bounded,
    proxy::{ProxyConfig, RunningProxy, start_proxy},
    serve::{Failure, Job, integer, text},
};

use super::{
    Input,
    config::{Model, Plan},
    drive,
    metrics::{MetricWriter, Output, Totals},
    transport::Tls,
    watchdog::Fuse,
};

/// Time the own proxy has to close after the run.
const PROXY_STOP: Duration = Duration::from_millis(500);

struct SessionMetrics(Arc<Session>);

impl MetricWriter for SessionMetrics {
    fn metric(&mut self, mut sample: OnMetric, dropped: u64) -> bool {
        sample.metrics_dropped = dropped;
        self.0.metric(sample).is_ok()
    }

    /// The session commits after the records of the run.
    fn commit(&mut self, _outcome: CommitOutcome) -> bool {
        true
    }
}

struct Request {
    plan: Plan,
    users: u32,
    proxy: Option<SocketAddr>,
}

fn request(job: &Job) -> Result<Request, Failure> {
    job.only_parameters(&["scenario_path", "virtual_users", "proxy_addr"])?;
    job.require_level(Level::L2)?;
    let manifest = job.gate.manifest();
    if manifest.network_profile != NetworkProfile::Load {
        return Err(Failure::scope("manifest must permit load"));
    }
    let parameters = &job.run.parameters;
    let users = integer(parameters, "virtual_users")?
        .and_then(|users| u32::try_from(users).ok())
        .filter(|users| (1..=100_000).contains(users))
        .ok_or_else(|| Failure::parameters("virtual_users must be 1 to 100000"))?;
    if users > manifest.max_concurrency {
        return Err(Failure::scope("virtual_users exceeds max_concurrency"));
    }
    let proxy = text(parameters, "proxy_addr")?
        .map(|address| {
            address
                .parse::<SocketAddr>()
                .ok()
                .filter(|address| address.ip().is_loopback() && address.port() != 0)
                .ok_or_else(|| Failure::parameters("proxy_addr must be a loopback address"))
        })
        .transpose()?;
    let path = text(parameters, "scenario_path")?
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| Failure::parameters("scenario_path must be an absolute path"))?;
    // The scenario may carry credentials: it is never echoed.
    let scenario = SecretString::new(
        read_bounded(path)
            .map_err(|_| Failure::new("invalid-input", "cannot read the scenario"))?,
    );
    let mut plan =
        Plan::parse(&scenario).map_err(|reason| Failure::new("invalid-input", reason))?;
    plan.run_id = job.session.run_id().to_owned();
    Ok(Request { plan, users, proxy })
}

/// A load proxy on loopback with a health listener, both on free ports.
async fn own_proxy(job: &Job) -> Result<RunningProxy, Failure> {
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let config = ProxyConfig {
        manifest: job.gate.manifest().clone(),
        listen: loopback,
        run_id: job.session.run_id().to_owned(),
        control_socket: None,
        ca_file: None,
        health_listen: Some(loopback),
        unix_socket: None,
    };
    start_proxy(config, job.options.proxy_options())
        .await
        .map_err(|reason| Failure::new("proxy-failed", reason))
}

async fn stop(proxy: Option<RunningProxy>) {
    if let Some(proxy) = proxy {
        proxy.stop("the load run ended");
        let _ = timeout(PROXY_STOP, proxy.wait()).await;
    }
}

pub(crate) async fn run(job: &Job) -> Result<CommitOutcome, Failure> {
    let Request {
        mut plan,
        users,
        proxy,
    } = request(job)?;
    let manifest = job.gate.manifest().clone();
    let (running, address) = match proxy {
        Some(address) => (None, address),
        None => {
            let running = own_proxy(job).await?;
            plan.watchdog.proxy_health = running
                .health_listen
                .ok_or_else(|| Failure::new("proxy-failed", "no health listener"))?;
            let address = running.listen;
            (Some(running), address)
        }
    };
    let checked = plan
        .validate(&manifest, users, address)
        .map_err(|reason| Failure::new("invalid-input", reason))
        .and_then(|()| plan.authorize(&manifest).map_err(Failure::scope));
    if let Err(failure) = checked {
        stop(running).await;
        return Err(failure);
    }
    let tls = Tls::with_extra_roots(&job.options.extra_roots())
        .map_err(|reason| Failure::new("internal", reason))?;
    let summary = json!({
        "host": plan.host,
        "port": plan.port,
        "virtual_users": users,
        "duration_ms": plan.duration_ms,
        "warmup_ms": plan.warmup_ms,
        "model": match plan.model {
            Model::Closed { .. } => "closed",
            Model::ArrivalRate { .. } => "arrival_rate",
        },
        "own_proxy": running.is_some(),
    });
    let target = plan.authority();
    job.session
        .progress(
            "load",
            0,
            Some(1),
            Some(&format!("{users} virtual users against {target}")),
        )
        .map_err(Failure::output)?;

    let failed = job.cancel.child_token();
    let output = Output::spawn_with(SessionMetrics(Arc::clone(&job.session)), failed.clone())
        .map_err(|reason| Failure::new("internal", reason))?;
    let fuse = job
        .options
        .hard_stop
        .then(|| Fuse::arm(plan.total()))
        .transpose()
        .map_err(|reason| Failure::new("internal", reason))?;
    let input = Input {
        plan,
        manifest,
        users,
        proxy: address,
        tls,
    };
    let completed = drive(input, &output, failed, fuse.as_ref()).await;
    if let Some(fuse) = &fuse {
        fuse.stopping();
    }
    let totals = output.totals();
    let dropped = Arc::clone(&output.drops);
    let written = tokio::task::spawn_blocking(move || output.finish(completed))
        .await
        .unwrap_or(false);
    stop(running).await;
    if let Some(fuse) = fuse {
        fuse.disarm();
    }
    publish(
        job,
        &target,
        summary,
        totals,
        completed,
        dropped.load(std::sync::atomic::Ordering::Relaxed),
    )?;
    job.session
        .progress("load", 1, Some(1), None)
        .map_err(Failure::output)?;
    Ok(if completed && written {
        CommitOutcome::Completed
    } else {
        CommitOutcome::Aborted
    })
}

/// What the run proves about the target. An aborted run is never a pass.
fn verdict(job: &Job, totals: &Totals, completed: bool) -> (CoverageStatus, Option<String>) {
    let failures = format!(
        "{} target errors, {} of them timeouts, in {} requests",
        totals.target_errors, totals.timeouts, totals.requests
    );
    if let Some(reason) = job.cancelled_reason() {
        (
            CoverageStatus::NoData,
            Some(format!("the run was cancelled: {reason}")),
        )
    } else if totals.proxy_errors > 0 {
        (
            CoverageStatus::NoData,
            Some("the proxy failed or was stopped, so the run was aborted".to_owned()),
        )
    } else if totals.target_errors > 0 {
        (CoverageStatus::Fail, Some(failures))
    } else if completed {
        (CoverageStatus::Pass, None)
    } else {
        (
            CoverageStatus::NoData,
            Some("the run was aborted before its planned end".to_owned()),
        )
    }
}

fn publish(
    job: &Job,
    target: &str,
    mut summary: serde_json::Value,
    totals: Totals,
    completed: bool,
    dropped: u64,
) -> Result<(), Failure> {
    let (status, reason) = verdict(job, &totals, completed);
    summary["completed"] = completed.into();
    summary["metrics_dropped"] = dropped.into();
    summary["totals"] = json!(totals);
    let evidence_id = job
        .session
        .evidence(
            &[NAME, "serve", "--stdio", "load", target],
            summary.to_string().as_bytes(),
        )
        .map_err(Failure::output)?;
    job.session
        .coverage(CoverageInput {
            coverage_ref: &format!("host:{target}#load"),
            status,
            // No sandbox takes part: the load generator goes through the proxy.
            guarantee_level: GuaranteeLevel::None,
            reason: reason.as_deref(),
            evidence_id: Some(&evidence_id),
        })
        .map_err(Failure::output)
}
