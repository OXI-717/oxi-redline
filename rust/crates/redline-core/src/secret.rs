//! A string that cannot be printed, logged or serialized by accident.

use std::fmt;

use zeroize::Zeroizing;

/// Holds a secret in memory. `Debug` and `Display` never show the value, there
/// is no `Serialize` implementation, and the buffer is wiped on drop.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The only way to read the value. Keep the borrow as short as possible.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_prints_the_value() {
        #[derive(Debug)]
        struct Config {
            #[allow(dead_code)]
            token: SecretString,
        }
        let secret = SecretString::new("MARKER-value".to_owned());
        let config = Config {
            token: secret.clone(),
        };
        for shown in [
            format!("{secret}"),
            format!("{secret:?}"),
            format!("{secret:#?}"),
            format!("{config:?}"),
        ] {
            assert!(!shown.contains("MARKER"), "leaked: {shown}");
            assert!(shown.contains("[REDACTED]"));
        }
        assert_eq!(secret.expose_secret(), "MARKER-value");
    }
}
