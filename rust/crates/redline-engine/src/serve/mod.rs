//! `serve --stdio`: one job of the provider protocol.
//!
//! The job names its action in `run_start.parameters.action`. Everything is
//! checked against the manifest before the first packet, and the run stops
//! within a second on the deadline, a signal or a host that goes away.

mod ownership;
mod tls;

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use redline_core::contracts::{
    CommitOutcome, CoverageStatus, GuaranteeLevel, Level, RunStart, Scalar, TargetManifest,
};
use redline_core::session::{self, CoverageInput, HostEvent, Session, Started};
use redline_core::time::parse_utc;
use rustls::pki_types::CertificateDer;
use tokio_util::sync::CancellationToken;

use crate::proxy::{HostResolver, ServerOptions, SystemResolver};
use crate::scope_gate::{GateError, TargetGate, now_instant};
use crate::{NAME, PROVIDER};

/// A cancelled run that is still alive after this is ended.
const HARD_STOP: Duration = Duration::from_millis(900);

/// What differs between the released binary and the lab rig.
pub struct Options {
    /// End the process when a cancelled run does not stop by itself.
    pub hard_stop: bool,
    #[cfg(any(test, feature = "lab-loopback"))]
    pub lab: Option<Lab>,
}

/// Targets on loopback with a trust root of their own. Test builds only.
#[cfg(any(test, feature = "lab-loopback"))]
#[derive(Clone)]
pub struct Lab {
    pub resolver: Arc<dyn HostResolver>,
    pub roots: Vec<CertificateDer<'static>>,
}

impl Options {
    pub fn production() -> Self {
        Self {
            hard_stop: true,
            #[cfg(any(test, feature = "lab-loopback"))]
            lab: None,
        }
    }

    pub(crate) fn gate(&self, manifest: TargetManifest) -> Result<TargetGate, Failure> {
        #[allow(unused_mut)]
        let mut gate = TargetGate::new(manifest)?;
        #[cfg(any(test, feature = "lab-loopback"))]
        if self.lab.is_some() {
            gate.allow_loopback_for_tests();
        }
        Ok(gate)
    }

    pub(crate) fn resolver(&self) -> Arc<dyn HostResolver> {
        #[cfg(any(test, feature = "lab-loopback"))]
        if let Some(lab) = &self.lab {
            return Arc::clone(&lab.resolver);
        }
        Arc::new(SystemResolver)
    }

    /// Roots trusted on top of the public ones.
    pub(crate) fn extra_roots(&self) -> Vec<CertificateDer<'static>> {
        #[cfg(any(test, feature = "lab-loopback"))]
        if let Some(lab) = &self.lab {
            return lab.roots.clone();
        }
        Vec::new()
    }

    pub(crate) fn proxy_options(&self) -> ServerOptions {
        #[allow(unused_mut)]
        let mut options = ServerOptions::production();
        options.resolver = self.resolver();
        #[cfg(any(test, feature = "lab-loopback"))]
        {
            options.allow_loopback = self.lab.is_some();
        }
        options
    }
}

/// A refusal or a fault that ends the session with a fatal error.
pub(crate) struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn scope(message: impl Into<String>) -> Self {
        Self::new("scope-refused", message)
    }

    pub(crate) fn parameters(message: impl Into<String>) -> Self {
        Self::new("invalid-parameters", message)
    }

    /// A record could not be written.
    pub(crate) fn output(message: String) -> Self {
        Self::new("internal", message)
    }
}

impl From<GateError> for Failure {
    fn from(error: GateError) -> Self {
        Self::scope(error.to_string())
    }
}

/// The job of one session, after the checks every action shares.
pub(crate) struct Job {
    pub session: Arc<Session>,
    pub run: Box<RunStart>,
    pub options: Options,
    pub gate: TargetGate,
    pub cancel: CancellationToken,
    reason: Arc<OnceLock<&'static str>>,
}

impl Job {
    /// Why the run was cancelled, if it was.
    pub(crate) fn cancelled_reason(&self) -> Option<&'static str> {
        self.reason.get().copied()
    }

    /// Refuses a parameter the action does not know, so a typo cannot silently
    /// change what a run does.
    pub(crate) fn only_parameters(&self, known: &[&str]) -> Result<(), Failure> {
        let unknown = self
            .run
            .parameters
            .keys()
            .any(|name| name != "action" && !known.contains(&name.as_str()));
        if unknown {
            return Err(Failure::parameters(
                "a parameter is not known for this action",
            ));
        }
        Ok(())
    }

    pub(crate) fn require_level(&self, level: Level) -> Result<(), Failure> {
        if self.run.level < level {
            return Err(Failure::scope(format!(
                "this action sends traffic and needs level {} or higher",
                level.as_str()
            )));
        }
        Ok(())
    }

    /// Runs `work` until the run is cancelled. A cancelled check has no data.
    async fn unless_cancelled(
        &self,
        coverage_ref: &str,
        work: impl Future<Output = Result<CommitOutcome, Failure>>,
    ) -> Result<CommitOutcome, Failure> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                let reason = format!(
                    "the run was cancelled: {}",
                    self.cancelled_reason().unwrap_or("stopped")
                );
                self.session
                    .coverage(CoverageInput {
                        coverage_ref,
                        status: CoverageStatus::NoData,
                        guarantee_level: GuaranteeLevel::None,
                        reason: Some(&reason),
                        evidence_id: None,
                    })
                    .map_err(Failure::output)?;
                Ok(CommitOutcome::Aborted)
            }
            result = work => result,
        }
    }
}

pub(crate) fn text<'a>(
    parameters: &'a BTreeMap<String, Scalar>,
    name: &str,
) -> Result<Option<&'a str>, Failure> {
    match parameters.get(name) {
        None => Ok(None),
        Some(Scalar::Text(value)) => Ok(Some(value)),
        Some(_) => Err(Failure::parameters(format!("{name} must be a string"))),
    }
}

pub(crate) fn integer(
    parameters: &BTreeMap<String, Scalar>,
    name: &str,
) -> Result<Option<u64>, Failure> {
    match parameters.get(name) {
        None => Ok(None),
        Some(Scalar::Number(value)) if value.as_u64().is_some() => Ok(value.as_u64()),
        Some(_) => Err(Failure::parameters(format!(
            "{name} must be a whole number"
        ))),
    }
}

/// Time until the deadline of the job, or `None` when it has passed.
fn until(deadline_utc: &str) -> Option<Duration> {
    let deadline = parse_utc(deadline_utc)?;
    let now = now_instant();
    if deadline <= now {
        return None;
    }
    let nanos = |instant: redline_core::time::UtcInstant| {
        i128::from(instant.seconds) * 1_000_000_000 + i128::from(instant.nanos)
    };
    u64::try_from(nanos(deadline) - nanos(now))
        .ok()
        .map(Duration::from_nanos)
}

/// SIGTERM, SIGINT and SIGHUP cancel the run. The handlers are installed
/// before this returns.
fn watch_signals(cancel: impl Fn() + Send + 'static) -> Result<(), Failure> {
    use tokio::signal::unix::{SignalKind, signal};

    let install = |kind| {
        signal(kind).map_err(|error| Failure::new("internal", format!("signal handler: {error}")))
    };
    let mut terminate = install(SignalKind::terminate())?;
    let mut interrupt = install(SignalKind::interrupt())?;
    let mut hangup = install(SignalKind::hangup())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
            _ = hangup.recv() => {}
        }
        cancel();
    });
    Ok(())
}

async fn execute(job: &Job) -> Result<CommitOutcome, Failure> {
    let action = match job.run.parameters.get("action") {
        Some(Scalar::Text(action)) => action.as_str(),
        _ => "",
    };
    match action {
        "tls_probe" => {
            let coverage_ref = format!("module:{action}");
            job.unless_cancelled(&coverage_ref, tls::run(job)).await
        }
        "ownership_verify" => {
            let coverage_ref = format!("module:{action}");
            job.unless_cancelled(&coverage_ref, ownership::run(job))
                .await
        }
        // A load run drains its own tasks and proxy when it is cancelled.
        "load" => crate::load::session::run(job).await,
        _ => Err(Failure::new(
            "unsupported-action",
            "parameter action is missing or unknown",
        )),
    }
}

/// The checks of every action, then the action, until it ends or the deadline.
async fn run_job(
    session: Arc<Session>,
    run: Box<RunStart>,
    options: Options,
    cancel: CancellationToken,
    reason: Arc<OnceLock<&'static str>>,
    stop: impl Fn(&'static str) + Clone + Send + 'static,
) -> Result<CommitOutcome, Failure> {
    let on_signal = stop.clone();
    watch_signals(move || on_signal("signal"))?;
    let left = until(&run.deadline_utc)
        .ok_or_else(|| Failure::new("deadline-exceeded", "the deadline has passed"))?;
    let gate = options.gate(run.target_manifest.clone())?;
    let now = now_instant();
    gate.check_window(now)?;
    if run.level != Level::L0 {
        // The signed authorization must be approved; hosts follow per action.
        gate.authorize(&[], now, now)?;
    }
    // The run window and the ownership proofs end a run like a deadline does.
    let window = gate
        .stop_deadline()
        .map(|(end, _)| Duration::from_secs(u64::try_from(end - now.seconds).unwrap_or(0)));
    let left = window.map_or(left, |window| left.min(window));
    tokio::spawn(async move {
        tokio::time::sleep(left).await;
        stop("deadline");
    });
    let job = Job {
        session,
        run,
        options,
        gate,
        cancel,
        reason,
    };
    execute(&job).await
}

/// Ends the process if a refusal is still being written after the hard stop.
fn bound_refusal() {
    std::thread::spawn(|| {
        std::thread::sleep(HARD_STOP);
        std::process::exit(1);
    });
}

/// Serves one session and returns the exit code: 0 after a commit, 1 after a
/// refusal or a fault.
pub fn run(
    input: impl BufRead + Send + 'static,
    output: Box<dyn Write + Send>,
    options: Options,
) -> u8 {
    let hard_stop = options.hard_stop;
    let before_refusal = move || {
        if hard_stop {
            bound_refusal();
        }
    };
    let Started {
        session,
        run,
        inbound,
    } = match session::open(&PROVIDER, input, output, before_refusal) {
        Ok(Some(started)) => started,
        Ok(None) => return 1,
        Err(error) => {
            eprintln!("{NAME}: {error}");
            return 1;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = session.fail("internal", &format!("runtime: {error}"), true);
            return 1;
        }
    };

    let cancel = CancellationToken::new();
    let reason = Arc::new(OnceLock::new());
    let stop = {
        let (cancel, reason, session) = (cancel.clone(), Arc::clone(&reason), Arc::clone(&session));
        move |why: &'static str| {
            if reason.set(why).is_err() {
                return;
            }
            cancel.cancel();
            if hard_stop {
                let session = Arc::clone(&session);
                std::thread::spawn(move || {
                    std::thread::sleep(HARD_STOP);
                    std::process::exit(i32::from(!session.is_committed()));
                });
            }
        }
    };
    {
        let (session, stop) = (Arc::clone(&session), stop.clone());
        std::thread::spawn(move || match inbound.watch(&session) {
            HostEvent::Gone if !session.is_closed() => stop("the host went away"),
            HostEvent::Gone => {}
            HostEvent::Violation => stop("protocol violation"),
        });
    }

    let code = runtime.block_on(async {
        let result = run_job(Arc::clone(&session), run, options, cancel, reason, stop).await;
        // The last frame is written while signals and the deadline are still
        // served: a host that does not read it cannot keep the process.
        match result {
            Ok(outcome) => u8::from(session.commit(outcome).is_err()),
            Err(failure) => {
                let _ = session.fail(failure.code, &failure.message, false);
                1
            }
        }
    });
    // A blocked lookup must not delay the exit.
    runtime.shutdown_timeout(Duration::from_millis(100));
    code
}

#[cfg(test)]
mod tests;
