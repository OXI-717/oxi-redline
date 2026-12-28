use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use redline_core::{SecretString, contracts::HttpMethod};
use tokio::{
    sync::{Mutex, watch},
    time::{sleep, sleep_until, timeout},
};

use super::{
    config::{Model, Plan, Scenario},
    metrics::{Failure, Metrics},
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
    async fn acquire(&self) {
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
    client: reqwest::Client,
    token: watch::Sender<Option<SecretString>>,
    refresh: Instant,
    seed: u64,
}

impl User<'_> {
    // Reproducible scenario selection and jitter. Never used for credentials.
    fn draw(&mut self) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed
    }

    async fn send(
        &self,
        call: Call<'_>,
        scheduled: Option<Instant>,
    ) -> Result<Option<SecretString>, Failure> {
        let run = self.run;
        run.budget.acquire().await;
        let sent = Instant::now();
        let result = timeout(
            run.plan.timeout(),
            transport::request(&self.client, &run.plan, call),
        )
        .await
        .unwrap_or(Err(Failure::Timeout));
        let expected = match run.plan.model {
            Model::Closed {
                expected_interval_ms,
            } => Some(Duration::from_millis(expected_interval_ms)),
            Model::ArrivalRate { .. } => None,
        };
        run.metrics.sample(
            sent,
            scheduled.unwrap_or(sent),
            expected,
            result.as_ref().map(|v| v.0).map_err(|e| *e),
        );
        result.map(|v| v.1)
    }

    async fn iteration(
        &mut self,
        mut values: Values,
        mut due: Option<Instant>,
    ) -> Result<(), Failure> {
        let run = self.run;
        let scenario = choose(&run.plan.scenarios, self.draw());
        for step in &scenario.steps {
            if let Some(jwt) = &run.plan.jwt
                && Instant::now() >= self.refresh
            {
                let path = render(&jwt.path, &values, true)?;
                let token = self
                    .send(
                        Call {
                            method: HttpMethod::Post,
                            path: path.expose_secret(),
                            authorization: Some(&jwt.authorization),
                            body: None,
                            extract: Some(&jwt.token_pointer),
                        },
                        due.take(),
                    )
                    .await?
                    .ok_or(Failure::Target)?;
                let lead = jwt.ahead_ms + self.draw() % (jwt.jitter_ms + 1);
                self.refresh = transport::refresh_at(&token, lead)?;
                self.token.send_replace(Some(SecretString::new(format!(
                    "Bearer {}",
                    token.expose_secret()
                ))));
            }
            let auth = self.token.borrow().clone();
            let path = render(&step.path, &values, true)?;
            let body = step
                .body
                .as_ref()
                .map(|s| render(s.expose_secret(), &values, false))
                .transpose()?;
            let result = self
                .send(
                    Call {
                        method: step.method,
                        path: path.expose_secret(),
                        authorization: auth.as_ref(),
                        body,
                        extract: step.extract.as_ref().map(|e| e.pointer.as_str()),
                    },
                    due.take(),
                )
                .await?;
            if let (Some(e), Some(value)) = (&step.extract, result) {
                values.insert(e.name.clone(), value);
            }
        }
        Ok(())
    }

    async fn http(mut self, id: u32) -> Result<(), Failure> {
        let mut iteration = 0;
        loop {
            let due = match self.run.plan.model {
                Model::Closed { .. } => None,
                Model::ArrivalRate {
                    iterations_per_second: rate,
                } => {
                    let slot = u64::from(id) + iteration * u64::from(self.run.users);
                    let scheduled =
                        self.run.start + Duration::from_secs_f64(slot as f64 / f64::from(rate));
                    sleep_until(scheduled.into()).await;
                    Some(scheduled)
                }
            };
            let result = self.iteration(variables(id, iteration), due).await;
            if result == Err(Failure::Proxy) {
                return Err(Failure::Proxy);
            }
            if result.is_err() {
                sleep(Duration::from_millis(10)).await;
            }
            iteration += 1;
            if let Model::ArrivalRate {
                iterations_per_second: rate,
            } = self.run.plan.model
            {
                let slots =
                    (self.run.start.elapsed().as_nanos() * u128::from(rate) / 1_000_000_000) as u64;
                let next = slots
                    .saturating_sub(u64::from(id))
                    .div_ceil(u64::from(self.run.users));
                if next > iteration {
                    let period =
                        Duration::from_secs_f64(f64::from(self.run.users) / f64::from(rate));
                    let first = self.run.start
                        + Duration::from_secs_f64(
                            (u64::from(id) + iteration * u64::from(self.run.users)) as f64
                                / f64::from(rate),
                        );
                    self.run.metrics.missed(first, period, next - iteration);
                    iteration = next;
                }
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
            let auth = token.borrow_and_update().clone();
            let path = render(&spec.path, &variables(id, attempt), true)?;
            self.budget.acquire().await;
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
            client,
            token,
            refresh: Instant::now(),
            seed: u64::from(id) + 1,
        };
        tokio::select! {
            result=user.http(id)=>result,
            result=self.ws(id,rx)=>result,
        }
    }
}
