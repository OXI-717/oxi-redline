//! Shared strict parsers for normalized evidence tokens.

pub const DAY: u64 = 86_400;

pub fn is_rule_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

pub fn is_token(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.bytes().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b':' | b'@' | b'+')
        })
}

pub fn is_name(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        && !text.bytes().all(|c| c == b'0')
}

pub fn number(text: &str) -> Result<u64, ()> {
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    text.parse().map_err(|_| ())
}

pub fn semver(text: &str) -> Result<(u64, u64, u64), ()> {
    let parts: Vec<_> = text.split('.').collect();
    let [major, minor, patch] = parts.as_slice() else {
        return Err(());
    };
    Ok((number(major)?, number(minor)?, number(patch)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_strict() {
        assert!(is_rule_id("docker_user_v4"));
        assert!(!is_rule_id("Docker"));
        assert!(!is_rule_id(""));
        assert!(!is_rule_id(&"a".repeat(65)));
        assert!(is_token("abc-1.2:3@4+5", 64));
        assert!(!is_token("a b", 64));
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"A".repeat(64)));
        assert!(!is_sha256(&"0".repeat(64)));
        assert_eq!(semver("0.72.0"), Ok((0, 72, 0)));
        assert!(semver("0.72").is_err());
    }
}
