use std::{net::SocketAddr, time::Duration};

use redline_core::{
    SecretString,
    contracts::{HttpMethod, TargetManifest, patterns::Pattern},
    time::UtcInstant,
};
use serde::{Deserialize, Deserializer};

use crate::scope_gate::{GateError, TargetGate, now_instant};

use super::Check;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// `serve --stdio` sets the run of its session; `load` requires one.
    #[serde(default)]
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
    /// `serve --stdio` fills this in for a proxy of its own. The unset value
    /// never passes validation.
    #[serde(default = "unset")]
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

fn unset() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

fn required_secret<'de, D: Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
    String::deserialize(d).map(SecretString::new)
}
fn secret<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
    required_secret(d).map(Some)
}

/// The same gate the proxy builds from this manifest.
fn gate(m: &TargetManifest) -> Check<TargetGate> {
    TargetGate::new(m.clone()).map_err(|_| "invalid target manifest or scope")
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
        let gate = gate(m)?;
        if !Pattern::RunId.is_match(&self.run_id)
            || self.host.contains('*')
            || !gate.host_allowed(&self.host)
            || !m.allowed_ports.contains(&self.port)
            || reqwest::Url::parse(&format!("https://{}/", self.authority()))
                .ok()
                .is_none_or(|url| url.host_str() != Some(&self.host))
        {
            return Err("invalid run_id or target outside manifest");
        }
        if let Ok(ip) = self.host.parse() {
            gate.check_ip(ip).map_err(|_| "address outside manifest")?;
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
        // The gate decides what the manifest allows. Only the template rule is
        // load's own: values are substituted into the query, so the resource
        // has to be literal.
        let check_path = |method: HttpMethod, path: &str| {
            let resource = path.split('?').next().ok_or("invalid path")?;
            if path.len() > 2048
                || path
                    .bytes()
                    .any(|b| !b.is_ascii_graphic() || matches!(b, b'#' | b'\\'))
                || !resource
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
                || gate.check_method(method.as_str()).is_err()
                || gate.check_path(path).is_err()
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

    /// The window and ownership rule of the gate, for the whole planned run
    /// and one second of shutdown.
    pub fn authorize(&self, m: &TargetManifest) -> Check<()> {
        let now = now_instant();
        let span = self.total() + Duration::from_secs(1);
        let until = UtcInstant {
            seconds: now
                .seconds
                .saturating_add(i64::try_from(span.as_secs()).unwrap_or(i64::MAX))
                .saturating_add(1),
            nanos: now.nanos,
        };
        gate(m)?
            .authorize(&[&self.host], now, until)
            .map_err(|error| match error {
                GateError::Window(_) => "load outside authorized window",
                _ => "missing current ownership check for load host",
            })
    }
}
