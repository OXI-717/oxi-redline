//! Shared TLS crypto provider for every rustls configuration.

use std::sync::{Arc, LazyLock};

use rustls::crypto::CryptoProvider;

#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

static PROVIDER: LazyLock<Arc<CryptoProvider>> = LazyLock::new(|| Arc::new(ring_provider()));

pub fn provider() -> Arc<CryptoProvider> {
    Arc::clone(&PROVIDER)
}
