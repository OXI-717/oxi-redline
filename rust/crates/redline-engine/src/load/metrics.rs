use std::{
    collections::{BTreeMap, HashMap},
    io::Write,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use hdrhistogram::Histogram;
use redline_core::{
    contracts::{Commit, CommitCounts, CommitOutcome, Message, OnMetric, SCHEMA_VERSION},
    encode_frame,
};
use tokio_util::sync::CancellationToken;

use super::Check;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Proxy,
    Target,
    TransientTarget,
    Timeout,
}

#[derive(Default)]
struct Counts {
    requests: u64,
    errors: u64,
    proxy_errors: u64,
    timeouts: u64,
    reconnects: u64,
    ws_errors: u64,
    missed: u64,
    h2: u64,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub enum Request {
    Step(u32),
    Refresh(u32),
}

struct Flight {
    sent: Instant,
    /// Set when the attempt is over and only its cause is still being asked.
    ended: Option<Instant>,
    scheduled: Instant,
    expected: Option<Duration>,
}

impl Flight {
    fn record(&self, corrected: &mut Histogram<u64>, now: Instant) {
        let age = now.saturating_duration_since(self.scheduled).as_micros() as u64;
        if let Some(interval) = self.expected {
            corrected
                .record_correct(age.min(86_400_000_000), interval.as_micros() as u64)
                .expect("bounded measurement");
        } else {
            corrected.saturating_record(age);
        }
    }
}

/// Schedule of the next slot assigned to a VU.
pub struct Arrival {
    pub next: Instant,
    pub period: Duration,
    pub iteration: u64,
}

/// Keep the first missed slot fixed until this iteration ends. Each
/// window observes the current age of all outstanding slots, but only
/// newly missed slots increment the counter.
struct Busy {
    schedule: Arrival,
    reported: u64,
}

impl Busy {
    fn observe(&mut self, w: &mut Window, start: Instant, now: Instant) -> u64 {
        let first = self.schedule.next;
        let period = self.schedule.period;
        let late = now.saturating_duration_since(first).as_nanos();
        let slots = late.div_ceil(period.as_nanos()) as u64;
        let measured = w.record_waits(start, now, first, period, slots);
        w.counts.missed += measured.saturating_sub(self.reported);
        self.reported = measured;
        slots
    }

    fn finish(mut self, w: &mut Window, start: Instant, now: Instant) -> Arrival {
        let slots = self.observe(w, start, now);
        let mut schedule = self.schedule;
        schedule.next +=
            Duration::from_nanos((schedule.period.as_nanos() * u128::from(slots)) as u64);
        schedule.iteration += slots;
        schedule
    }
}

#[derive(Default)]
struct Activity {
    pending: HashMap<Request, Flight>,
    arrivals: HashMap<u32, Busy>,
}

struct Window {
    raw: Histogram<u64>,
    corrected: Histogram<u64>,
    freshness: Histogram<u64>,
    counts: Counts,
}

fn histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 86_400_000_000, 3).expect("fixed histogram bounds")
}

struct State {
    window: Window,
    activity: Activity,
}

pub struct Metrics {
    start: Instant,
    state: Mutex<State>,
    pub successes: AtomicU64,
}

impl Metrics {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            state: Mutex::new(State {
                window: Window {
                    raw: histogram(),
                    corrected: histogram(),
                    freshness: histogram(),
                    counts: Counts::default(),
                },
                activity: Activity::default(),
            }),
            successes: AtomicU64::new(0),
        }
    }

    pub fn start_iteration(&self, id: u32, next: Arrival) {
        self.state
            .lock()
            .expect("metrics")
            .activity
            .arrivals
            .insert(
                id,
                Busy {
                    schedule: next,
                    reported: 0,
                },
            );
    }

    pub fn finish_iteration(&self, id: u32) -> Arrival {
        let mut state = self.state.lock().expect("metrics");
        let busy = state.activity.arrivals.remove(&id).expect("active arrival");
        busy.finish(&mut state.window, self.start, Instant::now())
    }

    pub fn begin(&self, request: Request, due: Option<Instant>, expected: Option<Duration>) {
        let mut state = self.state.lock().expect("metrics");
        let sent = Instant::now();
        state.activity.pending.insert(
            request,
            Flight {
                sent,
                ended: None,
                scheduled: due.unwrap_or(sent).max(self.start),
                expected,
            },
        );
    }

    /// Freezes the latency of an attempt that is over, so that asking for its
    /// cause adds neither time nor a request in flight. `sample` still follows.
    pub fn stop(&self, request: Request) {
        // Read the clock first: waiting for the lock is not latency.
        let ended = Instant::now();
        let mut state = self.state.lock().expect("metrics");
        if let Some(flight) = state.activity.pending.get_mut(&request) {
            flight.ended = Some(ended);
        }
    }

    pub fn sample(&self, request: Request, result: Result<bool, Failure>) {
        let sampled = Instant::now();
        let mut state = self.state.lock().expect("metrics");
        let flight = state
            .activity
            .pending
            .remove(&request)
            .expect("registered request");
        let now = flight.ended.unwrap_or(sampled);
        let w = &mut state.window;
        // Warm-up latency stays out of the measured distribution. Fatal
        // failures are still reported even if measurement never starts.
        if flight.sent < self.start {
            match result {
                Err(Failure::Proxy) => w.counts.proxy_errors += 1,
                Err(Failure::Target) if matches!(request, Request::Refresh(_)) => {
                    w.counts.errors += 1
                }
                _ => {}
            }
            return;
        }
        w.raw
            .saturating_record(now.duration_since(flight.sent).as_micros() as u64);
        flight.record(&mut w.corrected, now);
        let c = &mut w.counts;
        c.requests += 1;

        match result {
            Ok(h2) => {
                if matches!(request, Request::Step(_)) {
                    self.successes.fetch_add(1, Ordering::Relaxed);
                }
                c.h2 += u64::from(h2);
            }
            Err(Failure::Proxy) => c.proxy_errors += 1,
            Err(Failure::Target | Failure::TransientTarget) => c.errors += 1,
            Err(Failure::Timeout) => {
                c.timeouts += 1;
                c.errors += 1;
            }
        }
    }

    #[cfg(test)]
    pub fn missed(&self, first: Instant, period: Duration, n: u64) {
        let w = &mut self.state.lock().expect("metrics").window;
        w.counts.missed += w.record_waits(self.start, Instant::now(), first, period, n);
    }

    pub fn proxy_failed(&self) {
        self.state
            .lock()
            .expect("metrics")
            .window
            .counts
            .proxy_errors += 1;
    }

    pub fn ws(&self, age_us: Option<u64>, reconnect: bool) {
        if Instant::now() < self.start {
            return;
        }
        let w = &mut self.state.lock().expect("metrics").window;
        if reconnect {
            w.counts.reconnects += 1
        } else if let Some(age) = age_us {
            w.freshness.saturating_record(age);
        } else {
            w.counts.ws_errors += 1
        }
    }

    pub fn snapshot(&self, window_ms: u32) -> OnMetric {
        self.capture(window_ms, None)
    }

    pub fn terminal(&self, window_ms: u32, stopped_at: Instant) -> OnMetric {
        self.capture(window_ms, Some(stopped_at))
    }

    fn capture(&self, window_ms: u32, stopped_at: Option<Instant>) -> OnMetric {
        let mut state = self.state.lock().expect("metrics");
        let State {
            window: w,
            activity,
        } = &mut *state;
        let terminal = stopped_at.is_some();
        let now = stopped_at.unwrap_or_else(Instant::now);
        for busy in activity.arrivals.values_mut() {
            busy.observe(w, self.start, now);
        }
        let mut in_flight = 0;
        let mut max_age = 0;
        let mut undiagnosed = 0;
        // Include a request that crossed the warm-up boundary only for
        // the time it has been blocking a VU during measurement.
        for flight in activity
            .pending
            .values()
            .filter(|f| now >= self.start && now >= f.sent)
        {
            // An attempt that ended after the cutoff was still running at it.
            if let Some(ended) = flight.ended.filter(|ended| *ended <= now) {
                // The run stopped before the cause was known: the attempt has
                // no outcome, but it is no longer in flight.
                if terminal && ended >= self.start {
                    undiagnosed += 1;
                    flight.record(&mut w.corrected, ended);
                }
                continue;
            }
            in_flight += 1;
            max_age =
                max_age.max(now.duration_since(flight.sent.max(self.start)).as_micros() as u64);
            if terminal {
                flight.record(&mut w.corrected, now);
            }
        }
        let c = std::mem::take(&mut w.counts);
        let mut labels: BTreeMap<String, String> = [
            ("requests", c.requests),
            ("in_flight", in_flight),
            ("in_flight_max_us", max_age),
            (
                "unfinished",
                if terminal { in_flight + undiagnosed } else { 0 },
            ),
            ("http2", c.h2),
            ("target_errors", c.errors),
            ("proxy_errors", c.proxy_errors),
            ("timeouts", c.timeouts),
            ("missed_arrivals", c.missed),
            ("ws_messages", w.freshness.len()),
            ("ws_reconnects", c.reconnects),
            ("ws_errors", c.ws_errors),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_string()))
        .collect();
        if !w.freshness.is_empty() {
            labels.insert(
                "ws_p99_us".into(),
                w.freshness.value_at_quantile(0.99).to_string(),
            );
        }
        if !w.raw.is_empty() {
            labels.insert(
                "p99_raw_us".into(),
                w.raw.value_at_quantile(0.99).to_string(),
            );
        }
        let (name, unit, value) = if w.corrected.is_empty() {
            ("requests", "count", 0.)
        } else {
            labels.insert(
                "p50_us".into(),
                w.corrected.value_at_quantile(0.5).to_string(),
            );
            (
                "latency_p99",
                "us",
                w.corrected.value_at_quantile(0.99) as f64,
            )
        };
        w.raw.reset();
        w.corrected.reset();
        w.freshness.reset();
        OnMetric {
            schema_version: SCHEMA_VERSION.into(),
            run_id: String::new(),
            span_id: "0000000000000001".into(),
            source: crate::NAME.into(),
            seq: 0,
            name: name.into(),
            unit: unit.into(),
            value,
            window_ms,
            labels,
            metrics_dropped: 0,
        }
    }
}

impl Window {
    /// Reconstruct the waits for arrival slots that expired while this VU
    /// was busy. Use weighted midpoints for long gaps to bound work per stall.
    fn record_waits(
        &mut self,
        start: Instant,
        now: Instant,
        first: Instant,
        period: Duration,
        mut n: u64,
    ) -> u64 {
        if first >= now || now < start || n == 0 {
            return 0;
        }
        let step = period.as_nanos();
        let skipped = start
            .saturating_duration_since(first)
            .as_nanos()
            .div_ceil(step);
        n = n.saturating_sub(skipped as u64);
        if n == 0 {
            return 0;
        }
        let oldest = now
            .duration_since(first)
            .as_nanos()
            .saturating_sub(skipped * step);
        let width = n.div_ceil(512);
        let mut offset = 0;
        while offset < n {
            let count = width.min(n - offset);
            let midpoint = offset + (count - 1) / 2;
            let wait = oldest.saturating_sub(u128::from(midpoint) * step);
            self.corrected
                .saturating_record_n((wait / 1000) as u64, count);
            offset += count;
        }
        n
    }
}

/// Where the samples of a run go. The writer runs on a thread of its own, so a
/// slow reader never slows the load.
pub trait MetricWriter: Send + 'static {
    /// `dropped` counts the samples lost so far.
    fn metric(&mut self, sample: OnMetric, dropped: u64) -> bool;
    fn commit(&mut self, outcome: CommitOutcome) -> bool;
}

/// `load` on its own: NDJSON frames with their own numbers.
struct Frames<W> {
    sink: W,
    run_id: String,
    seq: u64,
}

impl<W: Write + Send + 'static> Frames<W> {
    fn write(&mut self, message: &Message) -> bool {
        encode_frame(message).is_ok_and(|line| {
            self.sink
                .write_all(&line)
                .and_then(|_| self.sink.flush())
                .is_ok()
        })
    }
}

impl<W: Write + Send + 'static> MetricWriter for Frames<W> {
    fn metric(&mut self, mut sample: OnMetric, dropped: u64) -> bool {
        sample.seq = self.seq;
        sample.run_id = self.run_id.clone();
        sample.metrics_dropped = dropped;
        self.seq += 1;
        self.write(&Message::OnMetric(sample))
    }

    fn commit(&mut self, outcome: CommitOutcome) -> bool {
        let commit = Message::Commit(Commit {
            schema_version: SCHEMA_VERSION.into(),
            run_id: self.run_id.clone(),
            span_id: "0000000000000001".into(),
            source: crate::NAME.into(),
            seq: self.seq,
            outcome,
            counts: CommitCounts {
                evidence: 0,
                findings: 0,
                coverage: 0,
            },
        });
        self.write(&commit)
    }
}

/// Sums over every window, the dropped ones included.
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct Totals {
    pub requests: u64,
    pub target_errors: u64,
    pub proxy_errors: u64,
    pub timeouts: u64,
    pub missed_arrivals: u64,
    pub unfinished: u64,
    /// Timestamped messages received over WebSocket.
    pub ws_messages: u64,
    pub ws_errors: u64,
    pub ws_reconnects: u64,
    /// Highest corrected p99 of one window, in microseconds.
    pub latency_p99_us: f64,
}

impl Totals {
    fn add(&mut self, sample: &OnMetric) {
        let label = |name: &str| {
            sample
                .labels
                .get(name)
                .and_then(|value| value.parse().ok())
                .unwrap_or(0u64)
        };
        self.requests += label("requests");
        self.target_errors += label("target_errors");
        self.proxy_errors += label("proxy_errors");
        self.timeouts += label("timeouts");
        self.missed_arrivals += label("missed_arrivals");
        self.unfinished += label("unfinished");
        self.ws_messages += label("ws_messages");
        self.ws_errors += label("ws_errors");
        self.ws_reconnects += label("ws_reconnects");
        if sample.name == "latency_p99" {
            self.latency_p99_us = self.latency_p99_us.max(sample.value);
        }
    }
}

pub struct Output {
    tx: mpsc::SyncSender<OnMetric>,
    tail: mpsc::SyncSender<OnMetric>,
    pub drops: Arc<AtomicU64>,
    done: mpsc::Receiver<bool>,
    outcome: mpsc::Sender<CommitOutcome>,
    totals: Mutex<Totals>,
}

impl Output {
    pub fn spawn(
        run_id: String,
        sink: impl Write + Send + 'static,
        failed: CancellationToken,
    ) -> Check<Self> {
        let frames = Frames {
            sink,
            run_id,
            seq: 1,
        };
        Self::spawn_with(frames, failed)
    }

    pub fn spawn_with(mut writer: impl MetricWriter, failed: CancellationToken) -> Check<Self> {
        let (tx, rx) = mpsc::sync_channel::<OnMetric>(1);
        let (tail, tail_rx) = mpsc::sync_channel(1);
        let (outcome, finish) = mpsc::channel();
        let (status, done) = mpsc::channel();
        let drops = Arc::new(AtomicU64::new(0));
        let lost = drops.clone();
        thread::Builder::new()
            .name("metric-output".into())
            .spawn(move || {
                let mut next = Instant::now();
                for sample in rx.into_iter().chain(tail_rx) {
                    thread::sleep(next.saturating_duration_since(Instant::now()));
                    if !writer.metric(sample, lost.load(Ordering::Relaxed)) {
                        failed.cancel();
                        return;
                    }
                    next = Instant::now() + Duration::from_millis(100);
                }
                if let Ok(outcome) = finish.recv() {
                    let _ = status.send(writer.commit(outcome));
                }
            })
            .map_err(|_| "cannot start metric writer")?;
        Ok(Self {
            tx,
            tail,
            drops,
            done,
            outcome,
            totals: Mutex::default(),
        })
    }

    pub fn totals(&self) -> Totals {
        *self.totals.lock().expect("metrics")
    }

    fn count(&self, sample: &OnMetric) {
        self.totals.lock().expect("metrics").add(sample);
    }

    pub fn submit(&self, sample: OnMetric) -> Check<()> {
        self.count(&sample);
        match self.tx.try_send(sample) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => Err("metric writer disconnected"),
        }
    }

    // A reserved slot prevents a full lossy queue from hiding the final
    // in-flight observations. The same writer applies the 10 Hz bound.
    pub fn submit_tail(&self, sample: OnMetric) -> Check<()> {
        self.count(&sample);
        self.tail
            .try_send(sample)
            .map_err(|_| "terminal metric unavailable")
    }

    pub fn finish(self, completed: bool) -> bool {
        let _ = self.outcome.send(if completed {
            CommitOutcome::Completed
        } else {
            CommitOutcome::Aborted
        });
        drop(self.tx);
        drop(self.tail);
        self.done.recv_timeout(Duration::from_millis(350)) == Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: Request = Request::Step(0);

    fn label(sample: &OnMetric, key: &str) -> u64 {
        sample.labels[key].parse().unwrap()
    }

    #[test]
    fn an_attempt_stopped_after_the_cutoff_was_still_in_flight_at_it() {
        let metrics = Metrics::new(Instant::now());
        metrics.begin(REQUEST, None, None);
        thread::sleep(Duration::from_millis(20));
        let cutoff = Instant::now();
        thread::sleep(Duration::from_millis(400));
        // The task is not cancelled yet and reaches its diagnosis.
        metrics.stop(REQUEST);
        let sample = metrics.terminal(250, cutoff);
        assert_eq!(label(&sample, "in_flight"), 1);
        assert_eq!(label(&sample, "unfinished"), 1);
        assert!(label(&sample, "in_flight_max_us") >= 20_000);
        assert!(sample.value < 200_000.0, "{sample:?}");
    }

    #[test]
    fn a_wait_for_the_metrics_lock_is_not_latency() {
        // `stop` then `sample` for a refused tunnel, `sample` alone otherwise.
        for stopped in [false, true] {
            let metrics = Metrics::new(Instant::now());
            metrics.begin(REQUEST, None, None);
            thread::scope(|scope| {
                let held = metrics.state.lock().unwrap();
                scope.spawn(|| {
                    if stopped {
                        metrics.stop(REQUEST);
                    }
                    metrics.sample(REQUEST, Ok(false));
                });
                thread::sleep(Duration::from_secs(1));
                drop(held);
            });
            let sample = metrics.snapshot(250);
            assert_eq!(label(&sample, "requests"), 1);
            assert!(sample.value < 500_000.0, "stopped {stopped}: {sample:?}");
            assert!(label(&sample, "p99_raw_us") < 500_000, "{sample:?}");
        }
    }
}
