//! Network engine of oxi-redline: scope gate, proxy profiles, TLS probe,
//! watchdog and the Linux sandbox helpers.

pub mod input;
pub mod load;
pub mod proxy;
pub mod sandbox;
pub mod scope_gate;
pub mod serve;
mod tls;
pub mod tls_probe;
pub mod watchdog;

use redline_core::contracts::CapabilityState::Available;
use redline_core::contracts::capability;
use redline_core::handshake::Provider;

pub const NAME: &str = "redline-engine";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What this build announces in its `welcome`.
pub const PROVIDER: Provider<'static> = Provider {
    name: NAME,
    version: VERSION,
    capabilities: &[
        (capability::HANDSHAKE, Available),
        (capability::PROXY_DAST_PASSTHROUGH, Available),
        (capability::PROXY_DAST_MITM, Available),
        (capability::PROXY_LOAD, Available),
        (capability::LOAD_HTTP2, Available),
        (capability::LOAD_WEBSOCKET, Available),
        (capability::TLS_PROBE, Available),
        (capability::WATCHDOG, Available),
    ],
};

#[cfg(test)]
pub(crate) mod test_support {
    use redline_core::time::format_utc;

    use crate::scope_gate::now_instant;

    /// UTC timestamp `offset` seconds from now.
    pub(crate) fn utc(offset: i64) -> String {
        format_utc(now_instant().seconds + offset)
    }
}
