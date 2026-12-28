use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use redline_core::{SecretString, contracts::HttpMethod};
use tokio::{
    sync::{Mutex, watch},
    time::{sleep, sleep_until},
};

use super::{
    config::{Model, Plan, Scenario},
    metrics::{Arrival, Failure, Metrics, Request},
    transport::{self, Call, Tls},
};

/// Rolling one-second cap across all VUs, including token refreshes and WS
/// upgrades. A waiter holds the fair async mutex so sleepers cannot stampede.
pub struct Budget {
    cap: usize,
    times: Mutex<VecDeque<Instant>>,
}
impl Budget {
    pub fn new(cap: u32) -> Self {
        Self {
            cap: cap as usize,
            times: Mutex::new(VecDeque::new()),
        }
    }
    pub(super) async fn acquire(&self) {
        let mut times = self.times.lock().await;
        if times.len() == self.cap {
            let at = times.pop_front().expect("nonzero cap") + Duration::from_secs(1);
            if at > Instant::now() {
                sleep_until(at.into()).await;
            }
        }
        times.push_back(Instant::now());
    }
}

pub struct Run {
    pub plan: Plan,
    pub tls: Tls,
    pub proxy: SocketAddr,
    pub budget: Budget,
    pub metrics: Metrics,
    pub start: Instant,
    pub users: u32,
}

type Values = HashMap<String, SecretString>;

fn render(template: &str, values: &Values, query: bool) -> Result<SecretString, Failure> {
    let mut out = String::new();
    let mut rest = template;
    while let Some((before, tail)) = rest.split_once("{{") {
        let (key, after) = tail.split_once("}}").ok_or(Failure::Target)?;
        let value = values.get(key).ok_or(Failure::Target)?.expose_secret();
        out.push_str(before);
        if query {
            for b in value.bytes() {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    out.push(b as char);
                } else {
                    out.push_str(&format!("%{b:02X}"));
                }
            }
        } else {
            out.push_str(value);
        }
        if out.len() > 256 * 1024 {
            return Err(Failure::Target);
        }
        rest = after;
    }
    out.push_str(rest);
    if out.len() > if query { 8192 } else { 256 * 1024 } {
        return Err(Failure::Target);
    }
    Ok(out.into())
}

fn variables(id: u32, iteration: u64) -> Values {
    [
        ("vu_id".into(), id.to_string().into()),
        ("iteration".into(), iteration.to_string().into()),
    ]
    .into()
}

fn choose(scenarios: &[Scenario], ticket: u64) -> &Scenario {
    let total: u64 = scenarios.iter().map(|s| u64::from(s.weight)).sum();
    let mut slot = ticket % total;
    scenarios
        .iter()
        .find(|s| {
            if slot < u64::from(s.weight) {
                true
            } else {
                slot -= u64::from(s.weight);
                false
            }
        })
        .expect("validated positive weights")
}

struct User<'a> {
    run: &'a Run,
    id: u32,
    client: reqwest::Client,
}

// Reproducible scenario selection and jitter. Never used for credentials.
fn draw(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

impl User<'_> {
    fn proxy(&self) -> SocketAddr {
        self.run.plan.proxy_for(self.run.proxy, self.id)
    }

    async fn refresh(&self, token: watch::Sender<Option<SecretString>>) -> Result<(), Failure> {
        let Some(jwt) = &self.run.plan.jwt else {
            return std::future::pending().await;
        };
        let mut seed = u64::from(self.id) + 1;
        let mut iteration = 0;
        let min_pause = Duration::from_millis(100);
        let mut pause = min_pause;
        loop {
            let path = render(&jwt.path, &variables(self.id, iteration), true)?;
            let lead = jwt.ahead_ms + draw(&mut seed) % (jwt.jitter_ms + 1);
            let request = Request::Refresh(self.id);
            self.run.budget.acquire().await;
            self.run.metrics.begin(request, None, None);
            let result = transport::request(
                &self.client,
                &self.run.plan,
                Call {
                    proxy: self.proxy(),
                    budget: &self.run.budget,
                    attempt_over: &|| self.run.metrics.stop(request),
                    method: HttpMethod::Post,
                    path: path.expose_secret(),
                    authorization: Some(&jwt.authorization),
                    body: None,
                    extract: Some(&jwt.token_pointer),
                },
            )
            .await
            .and_then(|(h2, value)| {
                let value = value.ok_or(Failure::Target)?;
                let deadline = transport::refresh_at(&value, lead)?;
                Ok((h2, value, deadline))
            });
            self.run
                .metrics
                .sample(request, result.as_ref().map(|v| v.0).map_err(|e| *e));
            // Retry only transient target failures through the normal budget.
            // A rejected tunnel or unusable token must still cancel the run.
            if matches!(result, Err(Failure::Timeout | Failure::TransientTarget)) {
                sleep(pause).await;
                pause = (pause * 2).min(Duration::from_secs(2));
                continue;
            }
            let (_, value, deadline) = result?;
            pause = min_pause;
            token.send_replace(Some(SecretString::new(format!(
                "Bearer {}",
                value.expose_secret()
            ))));
            iteration += 1;
            sleep_until(deadline.into()).await;
        }
    }

    async fn iteration(
        &self,
        scenario: &Scenario,
        mut values: Values,
        mut due: Option<Instant>,
        token: &mut watch::Receiver<Option<SecretString>>,
    ) -> Result<(), Failure> {
        let run = self.run;
        if run.plan.jwt.is_some() && token.borrow().is_none() {
            token.changed().await.map_err(|_| Failure::Target)?;
        }
        let expected = match run.plan.model {
            Model::Closed {
                expected_interval_ms,
            } => Some(Duration::from_millis(expected_interval_ms)),
            Model::ArrivalRate { .. } => None,
        };
        for step in &scenario.steps {
            let path = render(&step.path, &values, true)?;
            let body = step
                .body
                .as_ref()
                .map(|s| render(s.expose_secret(), &values, false))
                .transpose()?;
            run.budget.acquire().await;
            let auth = token.borrow().clone();
            let request = Request::Step(self.id);
            run.metrics.begin(request, due.take(), expected);
            // The client owns the overall timeout (including response body)
            // and its shorter connect timeout. No competing outer timer.
            let result = transport::request(
                &self.client,
                &run.plan,
                Call {
                    proxy: self.proxy(),
                    budget: &run.budget,
                    attempt_over: &|| run.metrics.stop(request),
                    method: step.method,
                    path: path.expose_secret(),
                    authorization: auth.as_ref(),
                    body,
                    extract: step.extract.as_ref().map(|e| e.pointer.as_str()),
                },
            )
            .await;
            run.metrics
                .sample(request, result.as_ref().map(|v| v.0).map_err(|e| *e));
            if let (Some(e), (_, Some(value))) = (&step.extract, result?) {
                values.insert(e.name.clone(), value);
            }
        }
        Ok(())
    }

    async fn http(&self, mut token: watch::Receiver<Option<SecretString>>) -> Result<(), Failure> {
        let mut seed = u64::from(self.id) + 1;
        let mut iteration = 0;
        let mut arrival = match self.run.plan.model {
            Model::Closed { .. } => None,
            Model::ArrivalRate {
                iterations_per_second: rate,
            } => Some(Arrival {
                next: self.run.start
                    + Duration::from_secs_f64(f64::from(self.id) / f64::from(rate)),
                period: Duration::from_secs_f64(f64::from(self.run.users) / f64::from(rate)),
                iteration: 0,
            }),
        };
        loop {
            let due = if let Some(mut cursor) = arrival.take() {
                let due = cursor.next;
                sleep_until(due.into()).await;
                iteration = cursor.iteration;
                cursor.iteration += 1;
                cursor.next += cursor.period;
                self.run.metrics.start_iteration(self.id, cursor);
                Some(due)
            } else {
                None
            };
            let scenario = choose(&self.run.plan.scenarios, draw(&mut seed));
            let result = self
                .iteration(scenario, variables(self.id, iteration), due, &mut token)
                .await;
            if result == Err(Failure::Proxy) {
                return result;
            }
            if result.is_err() {
                sleep(Duration::from_millis(10)).await;
            }
            if due.is_some() {
                arrival = Some(self.run.metrics.finish_iteration(self.id));
            } else {
                iteration += 1;
            }
        }
    }
}

impl Run {
    async fn ws(
        &self,
        id: u32,
        mut token: watch::Receiver<Option<SecretString>>,
    ) -> Result<(), Failure> {
        let Some(spec) = &self.plan.websocket else {
            return std::future::pending().await;
        };
        let mut attempt = 0;
        loop {
            if self.plan.jwt.is_some() && token.borrow().is_none() {
                token.changed().await.map_err(|_| Failure::Target)?;
            }
            let path = render(&spec.path, &variables(id, attempt), true)?;
            self.budget.acquire().await;
            let auth = token.borrow_and_update().clone();
            if attempt != 0 {
                self.metrics.ws(None, true);
            }
            let session = transport::websocket(
                &self.plan,
                self.plan.proxy_for(self.proxy, id),
                &self.tls,
                path.expose_secret(),
                auth.as_ref(),
                |age| self.metrics.ws(age, false),
            );
            tokio::select! {
                result=session=>match result {
                    Err(Failure::Proxy)=>{self.metrics.proxy_failed();return Err(Failure::Proxy)},
                    Err(_)=>self.metrics.ws(None,false),
                    Ok(())=>{}
                },
                _=token.changed()=>{}
            }
            attempt += 1;
            sleep(Duration::from_millis(200 + u64::from(id % 101))).await;
        }
    }

    pub async fn vu(self: Arc<Self>, id: u32) -> Result<(), Failure> {
        let client = self
            .tls
            .client(&self.plan, self.plan.proxy_for(self.proxy, id))
            .map_err(|_| Failure::Proxy)?;
        let (token, rx) = watch::channel(None);
        let user = User {
            run: &self,
            id,
            client,
        };
        tokio::select! {
            biased;
            result = user.refresh(token) => result,
            result = user.http(rx.clone()) => result,
            result = self.ws(id,rx) => result,
        }
    }
}
