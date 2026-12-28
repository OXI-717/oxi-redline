//! Bounded NDJSON framing.

use std::fmt;
use std::io::{self, BufRead};

use serde::Serialize;

/// Maximum length of one line, including the newline.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum FrameError {
    /// The line exceeded [`MAX_LINE_BYTES`]. The stream cannot be trusted anymore.
    TooLong,
    /// The stream ended inside a line.
    Truncated,
    /// A blank line, a carriage return or invalid UTF-8.
    Malformed,
    Io(io::Error),
    Encode(serde_json::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "line exceeds {MAX_LINE_BYTES} bytes"),
            Self::Truncated => f.write_str("stream ended inside a line"),
            Self::Malformed => f.write_str("blank or malformed line"),
            Self::Io(error) => write!(f, "read failed: {error}"),
            Self::Encode(error) => write!(f, "encode failed: {error}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Reads one frame at a time and never buffers more than the limit. After the
/// first error the reader is finished: it does not resynchronize.
pub struct FrameReader<R> {
    inner: R,
    failed: bool,
}

impl<R: BufRead> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            failed: false,
        }
    }

    /// Returns the next line without its newline, or `None` at a clean end.
    pub fn next_frame(&mut self) -> Result<Option<String>, FrameError> {
        if self.failed {
            return Ok(None);
        }
        let result = self.read_line();
        self.failed = result.is_err();
        result
    }

    fn read_line(&mut self) -> Result<Option<String>, FrameError> {
        let mut line = Vec::new();
        loop {
            let available = match self.inner.fill_buf() {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(FrameError::Io(error)),
            };
            if available.is_empty() {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Err(FrameError::Truncated)
                };
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let taken = newline.map_or(available.len(), |index| index + 1);
            if line.len() + taken > MAX_LINE_BYTES {
                return Err(FrameError::TooLong);
            }
            line.extend_from_slice(&available[..taken]);
            self.inner.consume(taken);
            if newline.is_some() {
                line.pop();
                if line.is_empty() || line.contains(&b'\r') {
                    return Err(FrameError::Malformed);
                }
                return String::from_utf8(line)
                    .map(Some)
                    .map_err(|_| FrameError::Malformed);
            }
        }
    }
}

/// Serializes a message as one line and enforces the same limit as the reader.
pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>, FrameError> {
    let mut line = serde_json::to_vec(message).map_err(FrameError::Encode)?;
    line.push(b'\n');
    if line.len() > MAX_LINE_BYTES {
        return Err(FrameError::TooLong);
    }
    Ok(line)
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Read};

    use super::*;

    fn frames(bytes: &[u8]) -> Vec<Result<Option<String>, FrameError>> {
        let mut reader = FrameReader::new(BufReader::with_capacity(7, bytes));
        let mut out = Vec::new();
        loop {
            let frame = reader.next_frame();
            let end = matches!(frame, Ok(None));
            out.push(frame);
            if end {
                return out;
            }
        }
    }

    #[test]
    fn splits_lines_across_small_buffers() {
        let out = frames("{\"a\":1}\n{\"b\":\"длинная строка\"}\n".as_bytes());
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].as_ref().unwrap().as_deref(), Some("{\"a\":1}"));
        assert_eq!(
            out[1].as_ref().unwrap().as_deref(),
            Some("{\"b\":\"длинная строка\"}")
        );
    }

    #[test]
    fn limit_is_exact() {
        let mut exact = vec![b'x'; MAX_LINE_BYTES - 1];
        exact.push(b'\n');
        assert!(matches!(frames(&exact)[0], Ok(Some(_))));
        exact.insert(0, b'x');
        assert!(matches!(frames(&exact)[0], Err(FrameError::TooLong)));
    }

    #[test]
    fn endless_line_stops_at_the_limit() {
        let endless = io::repeat(b'x').take(u64::MAX);
        let mut reader = FrameReader::new(BufReader::new(endless));
        assert!(matches!(reader.next_frame(), Err(FrameError::TooLong)));
        assert!(matches!(reader.next_frame(), Ok(None)), "must not resume");
    }

    #[test]
    fn rejects_truncated_and_malformed_lines() {
        assert!(matches!(frames(b"{}")[0], Err(FrameError::Truncated)));
        assert!(matches!(frames(b"\n{}\n")[0], Err(FrameError::Malformed)));
        assert!(matches!(frames(b"{}\r\n")[0], Err(FrameError::Malformed)));
        assert!(matches!(frames(b"\xff\n")[0], Err(FrameError::Malformed)));
    }

    #[test]
    fn encoder_enforces_the_limit() {
        assert_eq!(encode_frame(&1).unwrap(), b"1\n");
        let long = "x".repeat(MAX_LINE_BYTES);
        assert!(matches!(encode_frame(&long), Err(FrameError::TooLong)));
    }
}
