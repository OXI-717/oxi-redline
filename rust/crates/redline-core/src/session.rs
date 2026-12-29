//! Provider side of one `serve --stdio` session: `hello`, `run_start`, the
//! data frames and the `commit`, shared by both binaries.
//!
//! The session owns the sequence numbers and the counts of the commit, and it
//! sanitizes every free text before it leaves. It is synchronous and links no
//! network code.

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::contracts::{
    Commit, CommitCounts, CommitOutcome, Contract, CoverageEntry, CoverageStatus,
    EnvironmentFingerprint, ErrorMessage, EvidenceRecord, Finding, FindingStatus, GuaranteeLevel,
    Message, OnCoverage, OnEvidence, OnFinding, OnMetric, OnProgress, Pong, RunStart,
    SCHEMA_VERSION, Severity, SliceEncoding,
};
use crate::handshake::{Provider, write_message};
use crate::identity::{FindingIdentity, sha256_hex};
use crate::json;
use crate::ndjson::FrameReader;
use crate::sanitize::{prepare_evidence, sanitize_argv, sanitize_before_hash};
use crate::time::now_utc;

/// Sanitizes first and cuts afterwards, so a secret cannot straddle the cut.
/// An empty text is replaced: every field that uses this needs content.
pub fn clean_text(text: &str, max_characters: usize) -> String {
    let clean: String = sanitize_before_hash(text)
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(max_characters)
        .collect();
    if clean.is_empty() {
        "unspecified".to_owned()
    } else {
        clean
    }
}

struct Output {
    sink: Box<dyn Write + Send>,
    seq: u64,
    counts: CommitCounts,
    evidence_number: u64,
}

/// The writing half of a session. Shared between threads.
pub struct Session {
    provider_name: String,
    provider_version: String,
    run_id: String,
    span_id: String,
    resume_from_seq: u64,
    output: Mutex<Output>,
    /// Set under the output lock and read without it: a host that stops reading
    /// keeps the lock for good, and the run must still be able to end.
    closed: AtomicBool,
    committed: AtomicBool,
    before_refusal: BeforeRefusal,
}

type BeforeRefusal = Box<dyn Fn() + Send + Sync>;

/// One coverage statement.
pub struct CoverageInput<'a> {
    pub coverage_ref: &'a str,
    pub status: CoverageStatus,
    pub guarantee_level: GuaranteeLevel,
    /// Required by the contract for every status but `pass`.
    pub reason: Option<&'a str>,
    pub evidence_id: Option<&'a str>,
}

/// One candidate finding. Only a deterministic re-executor sets `reproduced`.
pub struct FindingInput<'a> {
    pub attack_class: &'a str,
    pub asset: &'a str,
    pub location: &'a str,
    pub payload: &'a str,
    pub title: &'a str,
    pub severity: Severity,
    pub evidence_ids: Vec<String>,
}

type Sent = Result<(), String>;

impl Session {
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Whether a `commit` or a fatal error has ended the session.
    /// True once the last frame is being written. Never waits for the output.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Whether the session ended with a `commit`.
    /// Never waits for the output.
    pub fn is_committed(&self) -> bool {
        self.committed.load(Ordering::Acquire)
    }

    fn lock(&self) -> MutexGuard<'_, Output> {
        self.output.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Builds, validates and writes one frame under the lock, so that frames
    /// leave in the order of their numbers. A refused frame consumes nothing.
    fn send_locked(
        &self,
        output: &mut Output,
        build: impl FnOnce(Envelope, &Output) -> Message,
    ) -> Sent {
        if self.is_closed() {
            return Err("the session is closed".to_owned());
        }
        let envelope = Envelope {
            schema_version: SCHEMA_VERSION.to_owned(),
            run_id: self.run_id.clone(),
            span_id: self.span_id.clone(),
            source: self.provider_name.clone(),
            seq: output.seq + 1,
        };
        let message = build(envelope, output);
        let last = matches!(message, Message::Commit(_))
            || matches!(&message, Message::Error(error) if error.fatal);
        // The host may read the last frame and close the input before the
        // write returns: the session counts as closed from here on.
        if last {
            self.closed.store(true, Ordering::Release);
        }
        if let Err(error) = write_message(&mut output.sink, &message) {
            self.closed.store(false, Ordering::Release);
            return Err(error);
        }
        output.seq += 1;
        match message {
            Message::OnEvidence(_) => output.counts.evidence += 1,
            Message::OnFinding(_) => output.counts.findings += 1,
            Message::OnCoverage(_) => output.counts.coverage += 1,
            Message::Commit(_) => self.committed.store(true, Ordering::Release),
            _ => {}
        }
        Ok(())
    }

    fn send(&self, build: impl FnOnce(Envelope, &Output) -> Message) -> Sent {
        self.send_locked(&mut self.lock(), build)
    }

    pub fn progress(
        &self,
        phase: &str,
        completed: u64,
        total: Option<u64>,
        message: Option<&str>,
    ) -> Sent {
        let message = message.map(|text| clean_text(text, 1024));
        self.send(|e, _| {
            Message::OnProgress(OnProgress {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                phase: phase.to_owned(),
                completed,
                total,
                message,
            })
        })
    }

    /// Sends a metric sample under the envelope of this session.
    pub fn metric(&self, mut sample: OnMetric) -> Sent {
        for value in sample.labels.values_mut() {
            *value = clean_text(value, 128);
        }
        self.send(|e, _| {
            sample.schema_version = e.schema_version;
            sample.run_id = e.run_id;
            sample.span_id = e.span_id;
            sample.source = e.source;
            sample.seq = e.seq;
            Message::OnMetric(sample)
        })
    }

    /// Stores the sanitized slice of `artifact` as evidence and returns its id.
    pub fn evidence(&self, argv: &[&str], artifact: &[u8]) -> Result<String, String> {
        let slice = prepare_evidence(artifact);
        let slice_encoding = if slice.slice_encoding == "utf-8" {
            SliceEncoding::Utf8
        } else {
            SliceEncoding::Base64
        };
        let mut output = self.lock();
        // Unique per run, provider and resume attempt.
        let id = sha256_hex(
            format!(
                "{}\n{}\n{}\n{}\n{}",
                self.run_id,
                self.provider_name,
                self.resume_from_seq,
                output.evidence_number,
                slice.redacted_sha256
            )
            .as_bytes(),
        );
        let evidence_id = format!("evd_{}", &id[..32]);
        output.evidence_number += 1;
        let captured_at = now_utc();
        let record = EvidenceRecord {
            schema_version: SCHEMA_VERSION.to_owned(),
            evidence_id: evidence_id.clone(),
            run_id: self.run_id.clone(),
            source_tool: self.provider_name.clone(),
            source_version: self.provider_version.clone(),
            environment_fingerprint: EnvironmentFingerprint {
                tool_semver: self.provider_version.clone(),
                target_revision: None,
                template_sha256: None,
                captured_on: captured_at.chars().take(10).collect(),
            },
            command_argv_sanitized: sanitize_argv(argv),
            slice_encoding,
            verbatim_slice: slice.verbatim_slice,
            slice_start: slice.slice_start,
            slice_end: slice.slice_end,
            full_artifact_ref: None,
            redacted_sha256: slice.redacted_sha256,
            raw_sha256: slice.raw_sha256,
            captured_at,
        };
        self.send_locked(&mut output, |e, _| {
            Message::OnEvidence(Box::new(OnEvidence {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                evidence: record,
            }))
        })?;
        Ok(evidence_id)
    }

    pub fn finding(&self, input: FindingInput<'_>) -> Sent {
        // The identity is built from sanitized and normalized values, and the
        // record carries exactly those.
        let identity = FindingIdentity::new(
            input.attack_class,
            &clean_text(input.asset, 512),
            &clean_text(input.location, 4096),
            input.payload,
        );
        let now = now_utc();
        let finding = Finding {
            schema_version: SCHEMA_VERSION.to_owned(),
            finding_id: identity.finding_id(),
            dedup_key: identity.dedup_key(),
            run_id: self.run_id.clone(),
            attack_class: identity.attack_class,
            asset: identity.asset,
            location: identity.location,
            normalized_payload: identity.normalized_payload,
            title: clean_text(input.title, 256),
            severity: input.severity,
            status: FindingStatus::Candidate,
            reproduced_by: None,
            refuted_by: None,
            evidence_ids: input.evidence_ids,
            remediation: None,
            regression_test_ref: None,
            created_at: now.clone(),
            updated_at: now,
        };
        self.send(|e, _| {
            Message::OnFinding(Box::new(OnFinding {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                finding,
            }))
        })
    }

    pub fn coverage(&self, input: CoverageInput<'_>) -> Sent {
        let entry = CoverageEntry {
            schema_version: SCHEMA_VERSION.to_owned(),
            run_id: self.run_id.clone(),
            source: self.provider_name.clone(),
            coverage_ref: clean_text(input.coverage_ref, 2048),
            status: input.status,
            llm_status: None,
            guarantee_level: input.guarantee_level,
            reason: input.reason.map(|reason| clean_text(reason, 2048)),
            ts: now_utc(),
            evidence_id: input.evidence_id.map(str::to_owned),
        };
        self.send(|e, _| {
            Message::OnCoverage(OnCoverage {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                coverage: entry,
            })
        })
    }

    pub fn commit(&self, outcome: CommitOutcome) -> Sent {
        self.send(|e, output| {
            Message::Commit(Commit {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                outcome,
                counts: output.counts,
            })
        })
    }

    /// Ends the session with a fatal error.
    pub fn fail(&self, code: &str, message: &str, retryable: bool) -> Sent {
        // Before the lock: a stuck write may hold it for good.
        if !self.is_closed() {
            (self.before_refusal)();
        }
        let message = clean_text(message, 1024);
        self.send(|e, _| {
            Message::Error(ErrorMessage {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                code: code.to_owned(),
                message,
                fatal: true,
                retryable,
            })
        })
    }

    fn pong(&self, ping_seq: u64) -> Sent {
        self.send(|e, _| {
            Message::Pong(Pong {
                schema_version: e.schema_version,
                run_id: e.run_id,
                span_id: e.span_id,
                source: e.source,
                seq: e.seq,
                ping_seq,
            })
        })
    }
}

struct Envelope {
    schema_version: String,
    run_id: String,
    span_id: String,
    source: String,
    seq: u64,
}

/// Why the run has to stop, as seen on the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// The input ended: nobody is left to read the results.
    Gone,
    /// The host broke the protocol. A fatal error has already been sent.
    Violation,
}

/// The reading half after `run_start`.
pub struct Inbound<R> {
    reader: FrameReader<R>,
    host_seq: u64,
}

impl<R: BufRead> Inbound<R> {
    /// Answers pings until the input ends and reports why it did. Blocks.
    pub fn watch(mut self, session: &Session) -> HostEvent {
        loop {
            let Ok(Some(line)) = self.reader.next_frame() else {
                return HostEvent::Gone;
            };
            if session.is_closed() {
                continue;
            }
            match Message::from_json(&line) {
                Ok(Message::Ping(ping))
                    if ping.run_id == session.run_id
                        && ping.span_id == session.span_id
                        && ping.seq > self.host_seq =>
                {
                    self.host_seq = ping.seq;
                    if session.pong(ping.seq).is_err() && !session.is_closed() {
                        return HostEvent::Gone;
                    }
                }
                _ => {
                    let _ = session.fail(
                        "protocol-violation",
                        "only ping may follow run_start",
                        false,
                    );
                    return HostEvent::Violation;
                }
            }
        }
    }
}

/// A session that received its job.
pub struct Started<R> {
    pub session: Arc<Session>,
    pub run: Box<RunStart>,
    pub inbound: Inbound<R>,
}

/// Performs the handshake and waits for `run_start`. `Ok(None)` means that the
/// provider refused and has already said why.
///
/// `before_refusal` runs before any refusal or fatal error of the session is
/// written. Such a write never returns if the host has stopped reading, and it
/// may come before any timer of the run: the caller bounds it there.
pub fn open<R: BufRead>(
    provider: &Provider<'_>,
    input: R,
    mut sink: Box<dyn Write + Send>,
    before_refusal: impl Fn() + Send + Sync + 'static,
) -> Result<Option<Started<R>>, String> {
    let mut reader = FrameReader::new(input);
    let mut next = || {
        reader
            .next_frame()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "the input ended before run_start".to_owned())
    };
    let parse = |line: &str| {
        Message::from_json(line)
            .map_err(|error| sanitize_before_hash(&format!("invalid message: {error}")))
    };
    let Message::Hello(hello) = parse(&next()?)? else {
        return Err("the first message must be hello".to_owned());
    };
    let answer = provider.respond(&hello);
    let refused = !matches!(answer, Message::Welcome(_));
    if refused {
        before_refusal();
    }
    write_message(&mut sink, &answer)?;
    if refused {
        return Ok(None);
    }
    let session = |sink, resume_from_seq| Session {
        provider_name: provider.name.to_owned(),
        provider_version: provider.version.to_owned(),
        run_id: hello.run_id.clone(),
        span_id: hello.span_id.clone(),
        resume_from_seq,
        output: Mutex::new(Output {
            sink,
            seq: resume_from_seq,
            counts: CommitCounts {
                evidence: 0,
                findings: 0,
                coverage: 0,
            },
            evidence_number: 0,
        }),
        closed: AtomicBool::new(false),
        committed: AtomicBool::new(false),
        before_refusal: Box::new(before_refusal),
    };
    let ours = |run_id: &str, span_id: &str| run_id == hello.run_id && span_id == hello.span_id;
    let mut host_seq = 0;
    loop {
        let line = next()?;
        match parse(&line) {
            Ok(Message::Ping(ping)) if ours(&ping.run_id, &ping.span_id) && ping.seq > host_seq => {
                host_seq = ping.seq;
                // Before the job there is no run sequence yet: this answer is
                // part of the handshake and carries its number, 0.
                write_message(
                    &mut sink,
                    &Message::Pong(Pong {
                        schema_version: SCHEMA_VERSION.to_owned(),
                        run_id: hello.run_id.clone(),
                        span_id: hello.span_id.clone(),
                        source: provider.name.to_owned(),
                        seq: 0,
                        ping_seq: ping.seq,
                    }),
                )?;
            }
            Ok(Message::RunStart(run)) if ours(&run.run_id, &run.span_id) && run.seq > host_seq => {
                let host_seq = run.seq;
                return Ok(Some(Started {
                    session: Arc::new(session(sink, run.resume_from_seq)),
                    run,
                    inbound: Inbound { reader, host_seq },
                }));
            }
            refused => {
                // The host expects the number after its cursor even in an error.
                let resume = json::parse(&line)
                    .ok()
                    .and_then(|value| value.get("resume_from_seq")?.as_u64())
                    .filter(|seq| *seq < crate::contracts::MAX_COUNTER)
                    .unwrap_or(0);
                let reason = match refused {
                    Err(reason) => reason,
                    Ok(_) => "expected run_start of this run".to_owned(),
                };
                session(sink, resume).fail("invalid-run-start", &reason, false)?;
                return Ok(None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_sanitized_before_it_is_cut() {
        let secret = ["password=", "CutMarker", "123456"].concat();
        for limit in 8..48 {
            let text = clean_text(&format!("prefix {secret}"), limit);
            assert!(!text.contains("CutM"), "{limit}: {text}");
            assert!(text.chars().count() <= limit);
        }
        assert_eq!(clean_text("", 16), "unspecified");
        assert_eq!(clean_text("a\r\nb", 16), "a  b");
    }

    /// A host that stops reading blocks a write for good.
    struct Stuck {
        deaf: Arc<std::sync::atomic::AtomicBool>,
        entered: std::sync::mpsc::Sender<()>,
    }

    impl Write for Stuck {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.deaf.load(std::sync::atomic::Ordering::Acquire) {
                let _ = self.entered.send(());
                loop {
                    std::thread::park();
                }
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A provider and the input of one accepted job.
    fn job() -> (Provider<'static>, std::io::Cursor<String>) {
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../schemas/v1/fixtures/target-manifest.valid.external-l1.json"
        ))
        .unwrap();
        let hello = serde_json::json!({
            "schema_version": "1.0.0", "type": "hello", "run_id": "run_0000test",
            "span_id": "00f067aa0ba902b7", "source": "host", "seq": 0,
            "host": {"name": "test-host", "version": "0.1.0"},
            "supported_schema_versions": ["1.0.0"], "required_capabilities": ["handshake"],
            "max_line_bytes": 1_048_576
        });
        let run_start = serde_json::json!({
            "schema_version": "1.0.0", "type": "run_start", "run_id": "run_0000test",
            "span_id": "00f067aa0ba902b7", "source": "host", "seq": 1,
            "target_manifest": manifest, "level": "L1", "resume_token": null,
            "resume_from_seq": 0, "deadline_utc": "2099-01-01T00:00:00Z", "parameters": {}
        });
        const PROVIDER: Provider<'static> = Provider {
            name: "outpost-agent",
            version: "0.1.0",
            capabilities: &[(
                crate::contracts::capability::HANDSHAKE,
                crate::contracts::CapabilityState::Available,
            )],
        };
        let input = std::io::Cursor::new(format!("{hello}\n{run_start}\n"));
        (PROVIDER, input)
    }

    /// The host may act on the last frame before the write of it has returned.
    #[test]
    fn the_session_is_closed_while_its_commit_is_on_the_wire() {
        use std::sync::OnceLock;

        type Seen = Arc<Mutex<Vec<(bool, bool)>>>;
        struct Watching(Arc<OnceLock<Arc<Session>>>, Seen);
        impl Write for Watching {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if let Some(session) = self.0.get() {
                    let state = (session.is_closed(), session.is_committed());
                    self.1.lock().unwrap().push(state);
                }
                Ok(())
            }
        }

        let (provider, input) = job();
        let slot = Arc::new(OnceLock::new());
        let seen: Seen = Arc::default();
        let sink = Watching(Arc::clone(&slot), Arc::clone(&seen));
        let session = open(&provider, input, Box::new(sink), || {})
            .unwrap()
            .expect("accepted")
            .session;
        assert!(slot.set(Arc::clone(&session)).is_ok());
        session.progress("run", 0, None, None).unwrap();
        session.commit(CommitOutcome::Completed).unwrap();
        // Closed from the moment the commit can be read; committed only after.
        assert_eq!(*seen.lock().unwrap(), [(false, false), (true, false)]);
        assert!(session.is_committed());
    }

    #[test]
    fn the_state_of_the_session_is_readable_while_a_write_is_stuck() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let (provider, input) = job();
        let deaf = Arc::new(AtomicBool::new(false));
        let (entered, stuck) = std::sync::mpsc::channel();
        let sink = Stuck {
            deaf: Arc::clone(&deaf),
            entered,
        };
        let session = open(&provider, input, Box::new(sink), || {})
            .unwrap()
            .expect("accepted")
            .session;

        deaf.store(true, Ordering::Release);
        let writer = Arc::clone(&session);
        std::thread::spawn(move || writer.progress("stuck", 0, None, None));
        stuck.recv_timeout(Duration::from_secs(5)).unwrap();

        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || answer.send((session.is_committed(), session.is_closed())));
        assert_eq!(
            answered.recv_timeout(Duration::from_secs(1)),
            Ok((false, false))
        );
    }
}
