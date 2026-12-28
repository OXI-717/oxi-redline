//! Provider side of the `hello`/`welcome` handshake, shared by both binaries.

use std::io::{BufRead, Write};

use crate::contracts::{
    CapabilityState, Component, Contract, ErrorMessage, Hello, Message, SCHEMA_VERSION, Welcome,
    capability,
};
use crate::ndjson::{FrameReader, MAX_LINE_BYTES, encode_frame};
use crate::sanitize::sanitize_before_hash;

/// Identity and capabilities a binary announces.
#[derive(Clone, Copy, Debug)]
pub struct Provider<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub capabilities: &'a [(&'a str, CapabilityState)],
}

impl Provider<'_> {
    /// Negotiates one `hello`. Refusals are protocol errors, never silence.
    pub fn respond(&self, hello: &Hello) -> Message {
        let refuse = |code: &str, message: String| {
            Message::Error(ErrorMessage {
                schema_version: SCHEMA_VERSION.to_owned(),
                run_id: hello.run_id.clone(),
                span_id: hello.span_id.clone(),
                source: self.name.to_owned(),
                seq: 0,
                code: code.to_owned(),
                message,
                fatal: true,
                retryable: false,
            })
        };
        if !hello
            .supported_schema_versions
            .iter()
            .any(|version| version == SCHEMA_VERSION)
        {
            return refuse(
                "incompatible-schema",
                format!("this build speaks schema version {SCHEMA_VERSION} only"),
            );
        }
        let missing = hello.required_capabilities.iter().find(|required| {
            !self
                .capabilities
                .iter()
                .any(|(name, state)| name == required && *state == CapabilityState::Available)
        });
        if let Some(name) = missing {
            return refuse(
                "missing-capability",
                format!("capability {name} is not available in this build"),
            );
        }
        Message::Welcome(Welcome::answer(
            hello,
            self.name,
            self.version,
            self.capabilities,
        ))
    }

    /// `hello` without a peer: shows what the binary would announce.
    pub fn describe(&self) -> Message {
        self.respond(&Hello {
            schema_version: SCHEMA_VERSION.to_owned(),
            run_id: "run_00000000".to_owned(),
            span_id: "0000000000000000".to_owned(),
            source: "standalone".to_owned(),
            seq: 0,
            host: Component {
                name: "standalone".to_owned(),
                version: self.version.to_owned(),
            },
            supported_schema_versions: vec![SCHEMA_VERSION.to_owned()],
            required_capabilities: vec![capability::HANDSHAKE.to_owned()],
            max_line_bytes: MAX_LINE_BYTES,
        })
    }

    /// Reads one `hello` line and writes one answer. Returns whether the
    /// handshake succeeded.
    pub fn serve(&self, input: impl BufRead, mut output: impl Write) -> Result<bool, String> {
        let line = FrameReader::new(input)
            .next_frame()
            .map_err(|error| error.to_string())?
            .ok_or("no hello message on stdin")?;
        let message = Message::from_json(&line)
            .map_err(|error| sanitize_before_hash(&format!("invalid message: {error}")))?;
        let Message::Hello(hello) = message else {
            return Err("the first message must be hello".to_owned());
        };
        let answer = self.respond(&hello);
        write_message(&mut output, &answer)?;
        Ok(matches!(answer, Message::Welcome(_)))
    }

    /// Entry point of the `hello` subcommand in both binaries.
    pub fn run_hello(&self, stdio: bool) -> Result<bool, String> {
        let output = std::io::stdout().lock();
        if stdio {
            self.serve(std::io::stdin().lock(), output)
        } else {
            write_message(output, &self.describe()).map(|()| true)
        }
    }
}

/// Validates, frames and flushes one message.
pub fn write_message(mut output: impl Write, message: &Message) -> Result<(), String> {
    message.validate().map_err(|error| error.to_string())?;
    let frame = encode_frame(message).map_err(|error| error.to_string())?;
    output
        .write_all(&frame)
        .and_then(|()| output.flush())
        .map_err(|error| format!("write failed: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROVIDER: Provider<'static> = Provider {
        name: "example-provider",
        version: "1.2.3",
        capabilities: &[
            (capability::HANDSHAKE, CapabilityState::Available),
            (capability::TLS_PROBE, CapabilityState::ContractOnly),
        ],
    };

    fn hello() -> Hello {
        let text =
            include_str!("../../../../schemas/v1/fixtures/provider-protocol.valid.hello.json");
        match Message::from_json(text).unwrap() {
            Message::Hello(hello) => hello,
            other => panic!("unexpected fixture {other:?}"),
        }
    }

    #[test]
    fn welcome_keeps_the_correlation() {
        let request = hello();
        let Message::Welcome(welcome) = PROVIDER.respond(&request) else {
            panic!("expected welcome");
        };
        assert_eq!(welcome.run_id, request.run_id);
        assert_eq!(welcome.span_id, request.span_id);
        assert_eq!(welcome.capability_bitmap, 1);
        Message::Welcome(welcome).validate().unwrap();
    }

    #[test]
    fn refuses_unknown_versions_and_unavailable_capabilities() {
        let mut request = hello();
        request.supported_schema_versions = vec!["2.0.0".to_owned()];
        assert!(matches!(
            PROVIDER.respond(&request),
            Message::Error(error) if error.code == "incompatible-schema" && error.fatal
        ));
        let mut request = hello();
        request.required_capabilities = vec![capability::TLS_PROBE.to_owned()];
        let refusal = PROVIDER.respond(&request);
        refusal.validate().unwrap();
        assert!(matches!(
            refusal,
            Message::Error(error) if error.code == "missing-capability"
        ));
    }

    #[test]
    fn serve_requires_a_valid_hello() {
        let mut line = encode_frame(&Message::Hello(hello())).unwrap();
        let mut output = Vec::new();
        assert_eq!(PROVIDER.serve(line.as_slice(), &mut output), Ok(true));
        assert!(output.ends_with(b"\n"));
        line.pop();
        for input in [line.as_slice(), b"", b"{}\n", b"not json\n"] {
            let mut output = Vec::new();
            assert!(PROVIDER.serve(input, &mut output).is_err());
            assert!(output.is_empty());
        }
    }
}
