//! Network engine of oxi-redline: scope gate, proxy profiles, TLS probe,
//! watchdog and the Linux sandbox helpers.

pub mod proxy;
pub mod sandbox;
pub mod scope_gate;
mod tls;
pub mod tls_probe;
pub mod watchdog;

#[cfg(test)]
pub(crate) mod test_support {
    use redline_core::time::format_utc;

    use crate::scope_gate::now_instant;

    /// UTC timestamp `offset` seconds from now.
    pub(crate) fn utc(offset: i64) -> String {
        format_utc(now_instant().seconds + offset)
    }
}
