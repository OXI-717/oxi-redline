use std::{
    collections::BTreeMap,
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

struct Window {
    raw: Histogram<u64>,
    corrected: Histogram<u64>,
    freshness: Histogram<u64>,
    counts: Counts,
}

fn histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 86_400_000_000, 3).expect("fixed histogram bounds")
}

pub struct Metrics {
    start: Instant,
    window: Mutex<Window>,
    pub successes: AtomicU64,
}

impl Metrics {
    pub fn new(start: Instant) -> Self {
        Self {
            start,
            window: Mutex::new(Window {
                raw: histogram(),
                corrected: histogram(),
                freshness: histogram(),
                counts: Counts::default(),
            }),
            successes: AtomicU64::new(0),
        }
    }

    pub fn sample(
        &self,
        sent: Instant,
        scheduled: Instant,
        expected: Option<Duration>,
        result: Result<bool, Failure>,
    ) {
        // Ignore an in-flight warm-up request even if it finishes after the boundary.
        if sent < self.start {
            return;
        }
        let now = Instant::now();
        let raw = now.duration_since(sent).as_micros() as u64;
        let corrected = now.duration_since(scheduled).as_micros() as u64;
        let mut w = self.window.lock().expect("metrics");
        w.raw.saturating_record(raw);
        if let Some(interval) = expected {
            w.corrected
                .record_correct(corrected.min(86_400_000_000), interval.as_micros() as u64)
                .expect("bounded measurement");
        } else {
            // In open loop the schedule already includes queuing delay.
            w.corrected.saturating_record(corrected);
        }
        let c = &mut w.counts;
        c.requests += 1;

        match result {
            Ok(h2) => {
                self.successes.fetch_add(1, Ordering::Relaxed);
                c.h2 += u64::from(h2);
            }
            Err(Failure::Proxy) => c.proxy_errors += 1,
            Err(Failure::Target) => c.errors += 1,
            Err(Failure::Timeout) => {
                c.timeouts += 1;
                c.errors += 1;
            }
        }
    }

    /// Reconstruct the waits for arrival slots that expired while this VU
    /// was busy. Use weighted midpoints for long gaps to bound work per stall.
    pub fn missed(&self, first: Instant, period: Duration, mut n: u64) {
        let now = Instant::now();
        if first >= now || now < self.start || n == 0 {
            return;
        }
        let step = period.as_nanos();
        let skipped = self
            .start
            .saturating_duration_since(first)
            .as_nanos()
            .div_ceil(step);
        n = n.saturating_sub(skipped as u64);
        if n == 0 {
            return;
        }
        let oldest = now
            .duration_since(first)
            .as_nanos()
            .saturating_sub(skipped * step);
        let mut w = self.window.lock().expect("metrics");
        w.counts.missed += n;
        let width = n.div_ceil(512);
        let mut offset = 0;
        while offset < n {
            let count = width.min(n - offset);
            let midpoint = offset + (count - 1) / 2;
            let wait = oldest.saturating_sub(u128::from(midpoint) * step);
            w.corrected.saturating_record_n((wait / 1000) as u64, count);
            offset += count;
        }
    }

    pub fn proxy_failed(&self) {
        self.window.lock().expect("metrics").counts.proxy_errors += 1;
    }

    pub fn ws(&self, age_us: Option<u64>, reconnect: bool) {
        if Instant::now() < self.start {
            return;
        }
        let mut w = self.window.lock().expect("metrics");
        if reconnect {
            w.counts.reconnects += 1
        } else if let Some(age) = age_us {
            w.freshness.saturating_record(age);
        } else {
            w.counts.ws_errors += 1
        }
    }

    pub fn snapshot(&self, window_ms: u32) -> OnMetric {
        let mut w = self.window.lock().expect("metrics");
        let c = std::mem::take(&mut w.counts);
        let mut labels: BTreeMap<String, String> = [
            ("requests", c.requests),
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
        let (name, unit, value) = if w.raw.is_empty() {
            ("requests", "count", 0.)
        } else {
            labels.insert(
                "p99_raw_us".into(),
                w.raw.value_at_quantile(0.99).to_string(),
            );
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

pub struct Output {
    tx: mpsc::SyncSender<OnMetric>,
    pub drops: Arc<AtomicU64>,
    done: mpsc::Receiver<bool>,
    outcome: mpsc::Sender<CommitOutcome>,
}

impl Output {
    pub fn spawn(
        run_id: String,
        mut sink: impl Write + Send + 'static,
        failed: CancellationToken,
    ) -> Check<Self> {
        let (tx, rx) = mpsc::sync_channel::<OnMetric>(1);
        let (outcome, finish) = mpsc::channel();
        let (status, done) = mpsc::channel();
        let drops = Arc::new(AtomicU64::new(0));
        let lost = drops.clone();
        thread::Builder::new()
            .name("metric-output".into())
            .spawn(move || {
                let mut write = |message: &Message| -> bool {
                    encode_frame(message)
                        .is_ok_and(|line| sink.write_all(&line).and_then(|_| sink.flush()).is_ok())
                };
                let mut seq = 1;
                let mut next = Instant::now();
                for mut sample in rx {
                    thread::sleep(next.saturating_duration_since(Instant::now()));
                    sample.seq = seq;
                    sample.run_id = run_id.clone();
                    sample.metrics_dropped = lost.load(Ordering::Relaxed);
                    if !write(&Message::OnMetric(sample)) {
                        failed.cancel();
                        return;
                    }
                    next = Instant::now() + Duration::from_millis(100);
                    seq += 1;
                }
                if let Ok(outcome) = finish.recv() {
                    let ok = write(&Message::Commit(Commit {
                        schema_version: SCHEMA_VERSION.into(),
                        run_id,
                        span_id: "0000000000000001".into(),
                        source: crate::NAME.into(),
                        seq,
                        outcome,
                        counts: CommitCounts {
                            evidence: 0,
                            findings: 0,
                            coverage: 0,
                        },
                    }));
                    let _ = status.send(ok);
                }
            })
            .map_err(|_| "cannot start metric writer")?;
        Ok(Self {
            tx,
            drops,
            done,
            outcome,
        })
    }

    pub fn submit(&self, sample: OnMetric) -> Check<()> {
        match self.tx.try_send(sample) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(TrySendError::Disconnected(_)) => Err("metric writer disconnected"),
        }
    }

    pub fn finish(self, completed: bool) -> bool {
        let _ = self.outcome.send(if completed {
            CommitOutcome::Completed
        } else {
            CommitOutcome::Aborted
        });
        drop(self.tx);
        self.done.recv_timeout(Duration::from_millis(350)) == Ok(true)
    }
}
