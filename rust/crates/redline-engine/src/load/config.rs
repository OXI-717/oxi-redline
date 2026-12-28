use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use redline_core::{
    SecretString,
    contracts::{HttpMethod, TargetManifest, patterns::Pattern},
    time::parse_utc,
};
use serde::{Deserialize, Deserializer};

use super::Check;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub run_id: String,
    pub host: String,
    pub port: u16,
    pub request_timeout_ms: u64,
    pub duration_ms: u64,
    #[serde(default)]
    pub warmup_ms: u64,
    pub window_ms: u64,
    pub model: Model,
    pub scenarios: Vec<Scenario>,
    pub websocket: Option<WebSocket>,
    pub watchdog: Watchdog,
    pub jwt: Option<Refresh>,
    #[serde(default, deserialize_with = "secret")]
    pub proxy_authorization: Option<SecretString>,
    #[serde(default)]
    pub additional_proxies: Vec<ProxyRoute>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRoute {
    pub address: SocketAddr,
    pub health: SocketAddr,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Model {
    Closed { expected_interval_ms: u64 },
    ArrivalRate { iterations_per_second: u32 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watchdog {
    pub target_metrics: SocketAddr,
    pub proxy_health: SocketAddr,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub max_misses: u32,
    pub max_value: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocket {
    pub path: String,
    pub timestamp_pointer: String,
    pub control_pointer: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refresh {
    pub path: String,
    pub token_pointer: String,
    #[serde(deserialize_with = "required_secret")]
    pub authorization: SecretString,
    pub ahead_ms: u64,
    pub jitter_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub weight: u32,
    pub steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub method: HttpMethod,
    pub path: String,
    #[serde(default, deserialize_with = "secret")]
    pub body: Option<SecretString>,
    pub extract: Option<Extract>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    pub pointer: String,
    pub name: String,
}

fn required_secret<'de, D: Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
    String::deserialize(d).map(SecretString::new)
}
fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
    required_secret(d).map(Some)
}

fn utc(value: &str) -> Check<SystemTime> {
    let time = parse_utc(value).ok_or("invalid authorization time")?;
    let seconds = u64::try_from(time.seconds).map_err(|_| "invalid authorization time")?;
    Ok(UNIX_EPOCH + Duration::new(seconds, time.nanos))
}

fn pointer(text: &str) -> bool {
    text.starts_with('/') && text.len() <= 256
}

fn validate_template(text: &str, names: &[&str]) -> Check<()> {
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once("{{") {
        let (key, after) = tail.split_once("}}").ok_or("unterminated template")?;
        if before.contains("}}") || !names.contains(&key) {
            return Err("unknown template key");
        }
        rest = after;
    }
    if rest.contains("}}") {
        return Err("unmatched template delimiter");
    }
    Ok(())
}

impl Plan {
    pub fn parse(text: &SecretString) -> Check<Self> {
        serde_yaml_ng::from_str(text.expose_secret())
            .map_err(|_| "invalid scenario YAML or missing required field")
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
    pub fn total(&self) -> Duration {
        Duration::from_millis(self.duration_ms + self.warmup_ms)
    }
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn proxy_for(&self, primary: SocketAddr, id: u32) -> SocketAddr {
        match id as usize % (1 + self.additional_proxies.len()) {
            0 => primary,
            i => self.additional_proxies[i - 1].address,
        }
    }

    pub fn validate(&self, m: &TargetManifest, users: u32, proxy: SocketAddr) -> Check<()> {
        if !Pattern::RunId.is_match(&self.run_id)
            || self.host.contains('*')
            || !m.allowed_hosts.contains(&self.host)
            || !m.allowed_ports.contains(&self.port)
            || reqwest::Url::parse(&format!("https://{}/", self.authority()))
                .ok()
                .is_none_or(|url| url.host_str() != Some(&self.host))
        {
            return Err("invalid run_id or target outside manifest");
        }
        if let Ok(ip) = self.host.parse() {
            m.scope_policy()
                .and_then(|policy| policy.check(ip))
                .map_err(|_| "address outside manifest")?;
        }
        if users == 0
            || users.saturating_mul(1 + u32::from(self.websocket.is_some())) > m.max_concurrency
        {
            return Err("connections exceed max_concurrency");
        }
        let w = &self.watchdog;
        if self.additional_proxies.len() >= users as usize
            || self.additional_proxies.len() > 31
            || self.additional_proxies.iter().any(|route| {
                [route.address, route.health]
                    .into_iter()
                    .any(|a| !a.ip().is_loopback() || a.port() == 0 || a == w.target_metrics)
            })
            || ![proxy, w.proxy_health, w.target_metrics]
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() != 0)
            || w.proxy_health == w.target_metrics
            || w.target_metrics == proxy
            || !(10..=500).contains(&w.interval_ms)
            || !(1..=w.interval_ms).contains(&w.timeout_ms)
            || !(1..=100).contains(&w.max_misses)
            || !w.max_value.is_finite()
        {
            return Err("invalid watchdog or proxy settings");
        }
        if !(1..=60_000).contains(&self.request_timeout_ms)
            || !(100..=60_000).contains(&self.window_ms)
            || !(self.window_ms..=86_400_000).contains(&self.duration_ms)
            || self.warmup_ms > 3_600_000
        {
            return Err("invalid load timing");
        }
        match self.model {
            Model::Closed {
                expected_interval_ms: 1..=60_000,
            } => {}
            Model::ArrivalRate {
                iterations_per_second: r,
            } if r > 0 && r <= m.global_rps_cap => {}
            _ => return Err("invalid pacing or rate above manifest cap"),
        }
        for header in self
            .proxy_authorization
            .iter()
            .chain(self.jwt.iter().map(|j| &j.authorization))
        {
            if header.is_empty()
                || header.expose_secret().len() > 8192
                || reqwest::header::HeaderValue::from_str(header.expose_secret()).is_err()
            {
                return Err("invalid authorization header");
            }
        }
        let check_path = |method, path: &str| {
            let resource = path.split('?').next().ok_or("invalid path")?;
            if !m.allowed_methods.contains(&method)
                || !resource.starts_with('/')
                || path.len() > 2048
                || path
                    .bytes()
                    .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\'))
                || resource.contains("//")
                || resource.split('/').any(|p| matches!(p, "." | ".."))
                || !resource
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
                || m.excluded_paths
                    .iter()
                    .any(|p| resource.starts_with(p.split('?').next().unwrap_or(p)))
            {
                return Err("method or path outside manifest");
            }
            Ok(())
        };
        let builtin = ["vu_id", "iteration"];
        if let Some(ws) = &self.websocket {
            check_path(HttpMethod::Get, &ws.path)?;
            validate_template(&ws.path, &builtin)?;
            if !pointer(&ws.timestamp_pointer)
                || ws.control_pointer.as_deref().is_some_and(|s| !pointer(s))
            {
                return Err("invalid WS pointer");
            }
        }
        if let Some(jwt) = &self.jwt {
            check_path(HttpMethod::Post, &jwt.path)?;
            validate_template(&jwt.path, &builtin)?;
            if !pointer(&jwt.token_pointer)
                || jwt.authorization.is_empty()
                || !(1..=3_600_000).contains(&jwt.ahead_ms)
                || jwt.jitter_ms > 3_600_000
            {
                return Err("invalid refresh settings");
            }
        }
        if !(1..=128).contains(&self.scenarios.len()) {
            return Err("invalid scenario count");
        }
        for scenario in &self.scenarios {
            if !(1..=1_000_000).contains(&scenario.weight)
                || !(1..=128).contains(&scenario.steps.len())
            {
                return Err("invalid weight or step count");
            }
            let mut keys = builtin.to_vec();
            for step in &scenario.steps {
                check_path(step.method, &step.path)?;
                validate_template(&step.path, &keys)?;
                if let Some(body) = &step.body {
                    validate_template(body.expose_secret(), &keys)?;
                }
                if let Some(e) = &step.extract {
                    if !pointer(&e.pointer)
                        || !Pattern::ParameterName.is_match(&e.name)
                        || keys.contains(&e.name.as_str())
                    {
                        return Err("invalid extractor");
                    }
                    keys.push(&e.name);
                }
            }
        }
        Ok(())
    }

    pub fn authorize(&self, m: &TargetManifest) -> Check<()> {
        let now = SystemTime::now();
        let end = now + self.total() + Duration::from_secs(1);
        if utc(&m.window_utc.start)? > now
            || utc(&m.window_utc.end)? < end
            || utc(&m.ownership_proof.approved_at)? > now
        {
            return Err("load outside authorized window");
        }
        if !m.ownership_proof.checks.iter().any(|c| {
            c.subject == self.host
                && utc(&c.verified_at).is_ok_and(|at| at <= now)
                && utc(&c.expires_at).is_ok_and(|at| at >= end)
        }) {
            return Err("missing current ownership check for load host");
        }
        Ok(())
    }
}
