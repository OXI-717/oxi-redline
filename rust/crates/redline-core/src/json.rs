//! Normalizes raw JSON, so that every reader sees the same document.
//!
//! JSON parsers disagree on `1.0` as an integer, on fractions that a double
//! rounds away and on duplicate keys. `src/contracts/json.ts` applies the same
//! rules, and `vectors.ndjson.json` proves it on both sides.

use std::borrow::Cow;
use std::collections::HashSet;

use serde::de::IgnoredAny;

use crate::contracts::{ContractError, MAX_COUNTER};

/// Contracts nest less than ten levels deep.
const MAX_DEPTH: usize = 64;

fn invalid(error: &serde_json::Error) -> ContractError {
    ContractError::new(error.to_string())
}

/// Rewrites integral numbers as plain integers. Refuses duplicate keys and
/// fractions that would turn into an integer.
///
/// External JSON — tool output and report files — must pass through this
/// normalizer (or `parse`) instead of a bare parser, so that a duplicated key
/// cannot silently hide the first value.
pub fn normalize(text: &str) -> Result<String, ContractError> {
    // After this check the scanner below can rely on the syntax.
    serde_json::from_str::<IgnoredAny>(text).map_err(|error| invalid(&error))?;
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut keys: Vec<HashSet<String>> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let start = at;
        at += 1;
        match bytes[start] {
            b'"' => {
                while bytes[at] != b'"' {
                    at += if bytes[at] == b'\\' { 2 } else { 1 };
                }
                at += 1;
                let rest = text[at..].trim_start_matches([' ', '\t', '\r', '\n']);
                if rest.starts_with(':') {
                    let key =
                        serde_json::from_str(&text[start..at]).map_err(|error| invalid(&error))?;
                    if keys.last_mut().is_some_and(|seen| !seen.insert(key)) {
                        return Err(ContractError::new("duplicate key"));
                    }
                }
            }
            b'{' | b'[' => {
                keys.push(HashSet::new());
                if keys.len() > MAX_DEPTH {
                    return Err(ContractError::new("nested too deeply"));
                }
            }
            b'}' | b']' => {
                keys.pop();
            }
            b'-' | b'0'..=b'9' => {
                while at < bytes.len()
                    && matches!(bytes[at], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    at += 1;
                }
                out.push_str(&number(&text[start..at])?);
                continue;
            }
            _ => {}
        }
        out.push_str(&text[start..at]);
    }
    Ok(out)
}

/// Works on the decimal digits: a double is only asked whether it would lose a
/// fraction.
fn number(token: &str) -> Result<Cow<'_, str>, ContractError> {
    let (mantissa, exponent) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
    let unsigned = mantissa.trim_start_matches('-');
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = format!("{whole}{fraction}");
    let stripped = digits.trim_end_matches('0');
    let significant = stripped.trim_start_matches('0');
    if significant.is_empty() {
        return Ok(Cow::Borrowed("0"));
    }
    // An exponent beyond any document length decides on its own.
    let far = if exponent.starts_with('-') {
        -(1 << 40)
    } else {
        1 << 40
    };
    let exponent: i64 = exponent.parse().unwrap_or(far).clamp(-(1 << 40), 1 << 40);
    let scale = exponent - fraction.len() as i64 + (digits.len() - stripped.len()) as i64;
    if scale < 0 {
        let rounded: f64 = token
            .parse()
            .map_err(|_| ContractError::new("invalid number"))?;
        return if rounded.fract() == 0.0 {
            Err(ContractError::new("a number loses its fraction"))
        } else {
            Ok(Cow::Borrowed(token))
        };
    }
    if significant.len() as i64 + scale > 16 {
        return Ok(Cow::Borrowed(token));
    }
    let integer = format!("{significant}{}", "0".repeat(scale as usize));
    if integer
        .parse::<u64>()
        .is_ok_and(|value| value <= MAX_COUNTER)
    {
        let sign = if token.starts_with('-') { "-" } else { "" };
        return Ok(Cow::Owned(format!("{sign}{integer}")));
    }
    Ok(Cow::Borrowed(token))
}

/// Strictly parses an external JSON document: `normalize` first, then a typed
/// value. A duplicated key or a number that a double would round is refused.
pub fn parse(text: &str) -> Result<serde_json::Value, ContractError> {
    let normalized = normalize(text)?;
    serde_json::from_str(&normalized).map_err(|error| invalid(&error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integral_numbers_become_plain_integers() {
        for (token, expected) in [
            ("0.0", "0"),
            ("-0e9", "0"),
            ("1.50e1", "15"),
            ("-120e-1", "-12"),
            ("0.25", "0.25"),
            ("9007199254740991.0", "9007199254740991"),
            ("9007199254740992.0", "9007199254740992.0"),
            ("1e999999999999999999999", "1e999999999999999999999"),
        ] {
            assert_eq!(number(token).unwrap(), expected, "{token}");
        }
        for token in ["1e-400", "1e-999999999999999999999", "9007199254740990.9"] {
            assert!(number(token).is_err(), "{token}");
        }
    }

    #[test]
    fn strings_and_layout_stay_untouched() {
        let text = " { \"a\\\"1.0\" : [ \"2.0\", 2.0, true ],\n\"я\":{\"a\":null} } ";
        assert_eq!(
            normalize(text).unwrap(),
            " { \"a\\\"1.0\" : [ \"2.0\", 2, true ],\n\"я\":{\"a\":null} } "
        );
    }

    #[test]
    fn keys_are_unique_per_object() {
        assert!(normalize(r#"[{"a":1},{"a":1},{"b":{"a":1},"a":"a"}]"#).is_ok());
        assert!(normalize(r#"{"a":{"b":1,"b":1}}"#).is_err());
    }

    #[test]
    fn parse_refuses_duplicate_keys() {
        assert!(parse(r#"{"Results":[1],"Results":[2]}"#).is_err());
        assert!(parse(r#"{"Results":[1]}"#).is_ok());
        assert_eq!(
            parse(r#"{"a":1.0,"b":"text"}"#).expect("json")["a"],
            serde_json::json!(1)
        );
    }
}
