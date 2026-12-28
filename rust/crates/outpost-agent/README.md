# Local restore and delivery checks

These offline modes consume trusted, normalized records on standard input.
No source tool runs inside the agent. Authenticate the ledger and baseline
before use. The operator supplies evidence of protection, encryption and wipe.
The agent checks consistency and cannot attest to physical deletion itself.
No remote capability is advertised for these local modes.

Use Unix seconds, space-separated fields, LF termination, at most 512 bytes
per line and 1025 lines. Output is one JSON object followed by LF. Exit 0
means healthy, 1 means an adverse result or output failure, 2 rejects input.

## Restore

Run `outpost-agent check --module backups --restore-stdin`. Include one row
per expected source, including unavailable sources. Each row starts with

    source exception_expiry expected_marker expected_count expected_sha256

Sources are pgbackrest, restic, wal-g and dbatools. Append either no_data,
not_supported or the following fields on the same line

    actual_marker actual_count actual_sha256 finished protected encrypted 1 wiped=timestamp

Use positive integer markers and row counts and nonzero lowercase hex
SHA-256 digests. The three literal controls attest to protection at least
equal to production, encryption at rest and one retained copy. Wipe must
follow completion or occur in the same second. Zero expiry disables the
exception. A future expiry allows only a marker mismatch. At or after expiry
the check fails even if the snapshots match. Empty input yields no_data.

On Linux, use `python3 scripts/outpost/seal-restore.py AGENT SIGNER RECIPIENT OUTPUT`
with an absolute trusted binary path, two independently verified full v4
fingerprints in the local GnuPG keyring and a new filename in a trusted
directory. Supply the same input. A negative result still produces an
envelope. Require a completed file and validate the expected signer at
ingest before accepting the report. Transfer and scheduling are external.

## Receiver

Run `outpost-agent self-test --history-stdin` periodically per host, even
without new deliveries. Start with one policy line

    mode interval jitter threshold_percent cycles expected_checks last_successful_drill

Append up to 1024 consecutive receipts in chronological order

    mode received pass fail no_data not_supported credentials database_updated major.minor.patch

Use ingest for air-gap imports or arrival for collector receipts. Use receiver
timestamps. Credentials are valid, invalid or unknown. The last three fields
describe the monitored tool. Zero update or drill means unknown. Health
requires valid credentials, a database at most seven days old and a drill
within 30 days. Record a drill only after independent confirmation of alert
delivery. A gap over interval plus jitter breaks the streak and an overdue
receipt alarms independently. Keep at least the configured number of cycles
in the ledger. The two missing coverage counts together must exceed the
integer percentage for that many consecutive receipts to alarm. Health
describes delivery and diagnostics only. A reported failed check still
counts as coverage.
