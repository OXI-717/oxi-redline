//! `serve --stdio`, `action=load`: the load run of a session, through a proxy
//! of its own unless the job names one.

use std::{net::SocketAddr, path::Path, path::PathBuf, sync::Arc, time::Duration};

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
    Input, check_target_ca,
    config::{Model, Plan},
    drive, load_tls,
    metrics::{MetricWriter, Output, Totals},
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
    target_ca_file: Option<PathBuf>,
}

fn request(job: &Job) -> Result<Request, Failure> {
    job.only_parameters(&[
        "scenario_path",
        "virtual_users",
        "proxy_addr",
        "target_ca_file",
    ])?;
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
    let target_ca_file = text(parameters, "target_ca_file")?
        .map(PathBuf::from)
        .map(|path| {
            path.is_absolute()
                .then_some(path)
                .ok_or_else(|| Failure::parameters("target_ca_file must be an absolute path"))
        })
        .transpose()?;
    // The scenario may carry credentials: it is never echoed.
    let scenario = SecretString::new(
        read_bounded(path)
            .map_err(|_| Failure::new("invalid-input", "cannot read the scenario"))?,
    );
    let mut plan =
        Plan::parse(&scenario).map_err(|reason| Failure::new("invalid-input", reason))?;
    plan.run_id = job.session.run_id().to_owned();
    Ok(Request {
        plan,
        users,
        proxy,
        target_ca_file,
    })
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
        target_ca_file,
    } = request(job)?;
    let manifest = job.gate.manifest().clone();
    check_target_ca(&manifest, target_ca_file.as_deref()).map_err(Failure::scope)?;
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
    let tls = load_tls(
        &manifest,
        target_ca_file.as_deref(),
        &job.options.extra_roots(),
    )
    .map_err(|reason| Failure::new("invalid-input", reason))?;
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
        "websocket": plan.websocket.is_some(),
    });
    let websocket = plan.websocket.is_some();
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
        Measured {
            totals,
            websocket,
            completed,
        },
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

/// What a run observed.
struct Measured {
    totals: Totals,
    /// The scenario asks for a WebSocket next to its HTTP steps.
    websocket: bool,
    completed: bool,
}

type Verdict = (CoverageStatus, Option<String>);

/// What the run proves about one part of the scenario. An aborted run is never
/// a pass, and neither is a part that was not observed.
fn verdict(job: &Job, run: &Measured, errors: Option<String>, unseen: Option<&str>) -> Verdict {
    let no_data = |reason: String| (CoverageStatus::NoData, Some(reason));
    if let Some(reason) = job.cancelled_reason() {
        no_data(format!("the run was cancelled: {reason}"))
    } else if run.totals.proxy_errors > 0 {
        no_data("the proxy failed or was stopped, so the run was aborted".to_owned())
    } else if let Some(errors) = errors {
        (CoverageStatus::Fail, Some(errors))
    } else if !run.completed {
        no_data("the run was aborted before its planned end".to_owned())
    } else if let Some(unseen) = unseen {
        no_data(unseen.to_owned())
    } else {
        (CoverageStatus::Pass, None)
    }
}

/// The verdict of the whole scenario and, if it has one, of its WebSocket. A
/// failed or silent WebSocket never inherits the pass of the HTTP steps.
fn verdicts(job: &Job, run: &Measured) -> (Verdict, Option<Verdict>) {
    let totals = &run.totals;
    let http = (totals.target_errors > 0).then(|| {
        format!(
            "{} target errors, {} of them timeouts, in {} requests",
            totals.target_errors, totals.timeouts, totals.requests
        )
    });
    let socket = (totals.ws_errors > 0).then(|| {
        format!(
            "{} WebSocket errors, {} messages received",
            totals.ws_errors, totals.ws_messages
        )
    });
    let unseen =
        (run.websocket && totals.ws_messages == 0).then_some("the WebSocket delivered no message");
    let websocket = run
        .websocket
        .then(|| verdict(job, run, socket.clone(), unseen));
    (verdict(job, run, http.or(socket), unseen), websocket)
}

fn publish(
    job: &Job,
    target: &str,
    mut summary: serde_json::Value,
    run: Measured,
    dropped: u64,
) -> Result<(), Failure> {
    let (whole, websocket) = verdicts(job, &run);
    summary["completed"] = run.completed.into();
    summary["metrics_dropped"] = dropped.into();
    summary["totals"] = json!(run.totals);
    let evidence_id = job
        .session
        .evidence(
            &[NAME, "serve", "--stdio", "load", target],
            summary.to_string().as_bytes(),
        )
        .map_err(Failure::output)?;
    let parts = [("load", Some(whole)), ("load-websocket", websocket)];
    for (part, verdict) in parts {
        let Some((status, reason)) = verdict else {
            continue;
        };
        job.session
            .coverage(CoverageInput {
                coverage_ref: &format!("host:{target}#{part}"),
                status,
                // No sandbox takes part: the load generator uses the proxy.
                guarantee_level: GuaranteeLevel::None,
                reason: reason.as_deref(),
                evidence_id: Some(&evidence_id),
            })
            .map_err(Failure::output)?;
    }
    Ok(())
}
