use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use reqwest::Client;
use tokio::{
    sync::watch,
    time::{MissedTickBehavior, interval},
};
use tokio_util::sync::CancellationToken;

use super::{Check, config::Plan, transport::Document};

const HARD_STOP: Duration = Duration::from_millis(800);

enum Signal {
    Stop,
    Disarm,
}

/// Armed before starting the async work. This deadline does not require the
/// executor, the metric writer or the cooperative cancellation path to run.
pub struct Fuse(mpsc::Sender<Signal>);
impl Fuse {
    pub fn arm(duration: Duration) -> Check<Self> {
        let (tx, rx) = mpsc::channel();
        let limit = Instant::now() + duration + HARD_STOP;
        thread::Builder::new()
            .name("hard-stop".into())
            .spawn(move || {
                let mut end = limit;
                loop {
                    match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                        Ok(Signal::Disarm) => return,
                        Ok(Signal::Stop) => end = end.min(Instant::now() + HARD_STOP),
                        Err(_) => std::process::exit(1),
                    }
                }
            })
            .map_err(|_| "cannot arm hard stop")?;
        Ok(Self(tx))
    }
    pub fn stopping(&self) {
        let _ = self.0.send(Signal::Stop);
    }
    pub fn disarm(self) {
        let _ = self.0.send(Signal::Disarm);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Starting,
    Healthy,
    ProxyDown,
    TargetDown,
}

/// A bare 204, or the 200 of `proxy --health-listen` that says `ok`.
async fn proxy_healthy(client: &Client, url: &str) -> bool {
    let Ok(response) = client.get(url).send().await else {
        return false;
    };
    match response.status().as_u16() {
        204 => true,
        200 => Document::response(response, 4096)
            .await
            .is_ok_and(|doc| doc.0.get("ok") == Some(&serde_json::Value::Bool(true))),
        _ => false,
    }
}

pub struct Monitor {
    client: Client,
    proxies: Vec<String>,
    target: String,
    max_value: f64,
    max_misses: u32,
    every: Duration,
}

impl Monitor {
    pub fn new(plan: &Plan) -> Check<Self> {
        let w = &plan.watchdog;
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_millis(w.timeout_ms))
            .build()
            .map_err(|_| "cannot create health client")?;
        Ok(Self {
            client,
            proxies: std::iter::once(w.proxy_health)
                .chain(plan.additional_proxies.iter().map(|r| r.health))
                .map(|a| format!("http://{a}/health"))
                .collect(),
            target: format!("http://{}/metrics", w.target_metrics),
            max_value: w.max_value,
            max_misses: w.max_misses,
            every: Duration::from_millis(w.interval_ms),
        })
    }

    async fn target_value(&self) -> Option<f64> {
        let response = self.client.get(&self.target).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let doc = Document::response(response, 4096).await.ok()?;
        doc.0.get("value")?.as_f64()
    }

    pub async fn run(self, tx: watch::Sender<(Instant, Health)>, stop: CancellationToken) {
        let mut clock = interval(self.every);
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut misses = 0;
        let mut ready = false;
        loop {
            tokio::select! {biased;
                _=stop.cancelled()=>return,
                _=clock.tick()=>{}
            }
            // Never delay proxy failure behind a target timeout.
            let client = &self.client;
            let proxy =
                futures_util::future::try_join_all(self.proxies.iter().map(|url| async move {
                    if proxy_healthy(client, url).await {
                        Ok(())
                    } else {
                        Err(Health::ProxyDown)
                    }
                }));
            let target = async {
                let value = self.target_value().await;
                if value.is_some_and(|v| v > self.max_value) {
                    Err(Health::TargetDown)
                } else {
                    Ok(value)
                }
            };
            let health = match tokio::try_join!(proxy, target) {
                Err(reason) => reason,
                Ok((_, Some(_))) => {
                    ready = true;
                    misses = 0;
                    Health::Healthy
                }
                Ok((_, None)) => {
                    misses += 1;
                    if misses >= self.max_misses {
                        Health::TargetDown
                    } else if ready {
                        Health::Healthy
                    } else {
                        Health::Starting
                    }
                }
            };
            if tx.send((Instant::now(), health)).is_err()
                || matches!(health, Health::ProxyDown | Health::TargetDown)
            {
                return;
            }
        }
    }
}
