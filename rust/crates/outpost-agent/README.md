# Outpost agent

`outpost-agent` checks hosts in closed networks without listening on a port or
accepting commands from outside. It never changes the inspected system. A check
is only as trustworthy as the least-privilege account that collects its input.

## Commands

```
outpost-agent hello [--stdio]
outpost-agent check --module <name> [--module <name>]...
outpost-agent check --module backups --restore-stdin
outpost-agent check --module <name> --adapter <name> --tool <absolute-path> [options]
outpost-agent self-test [--cache-dir <absolute-path> | --environment-stdin | --history-stdin]
outpost-agent heartbeat --stdin
```

Modules: `baseline`, `active-directory`, `docker-user`, `backups`,
`vulnerabilities`, `osquery`.

Every module report is one canonical JSON line with `schema_version`, `module`,
`at`, an aggregate `status`, a static `reason` and a `results` array. Statuses
are `pass`, `fail`, `no_data` and `not_supported`. Every non-pass status has a
reason. Reasons and rule names are static codes; values from input are never
echoed. Exit code 0 means every selected module passed, 1 means an adverse or
incomplete result, 2 means rejected input or arguments.

Input is bounded to 1025 lines of at most 512 bytes, LF terminated, on standard
input. A check that selects `active-directory` reads up to 200000 lines, because
the collector prints one line per computer; every other module of that run keeps
the 1025 line bound. Input over a bound is refused as a whole, with exit code 2
and no module report. Use Unix seconds. Tool output is bounded too: 64 KiB by default, 4 MiB
for medium-sized auditor reports, 64 MiB for Trivy JSON and OpenSCAP XML, and
`--report` files share the 64 MiB bound. The whole run of a tool — exit and
output — is bounded by the adapter deadline. On Unix the tool runs in its own
process group, and a descendant that keeps the pipe open is killed with it. On
Windows only the direct child is killed: processes it started may outlive a
`tool_timeout`, so bound them with the service or scheduled task that runs the
agent.

## Shared snapshots and exceptions

Every module accepts common snapshot lines:

```
ref <rule> <expected> <exception_expiry>
obs <rule> <value>
obs <rule> no_data <reason>
obs <rule> not_supported <reason>
```

A temporary exception has an expiry in Unix seconds; zero disables it. Before
expiry, a different observed value passes with `exception_active`. At or after
expiry the rule fails with `exception_expired`, even if the value matches, and
also when the adapter's tool is missing or fails.
Reasons for observed lines come from a fixed list: `permission_denied`,
`tool_missing`, `unsupported_platform`, `database_stale`, `not_applicable`,
`unavailable`, `missing_snapshot`.

When more than one module is selected, start a module section with `module
<name>` before its own lines; snapshot lines apply to every selected module.
With a single module the section header is optional.

## Modules

### `docker-user`

Reads normalized evidence: `runtime`, `cap_net_admin`, optional `backend`
(`auto`, `iptables`, `nftables`), IPv4/IPv6 `DOCKER-USER` rules (`v4 -A
DOCKER-USER ...`, `v6 ...`, `nft4 add rule ip filter DOCKER-USER ...`,
`nft6 ...`) and `conntrack max <n> count <n>`. The backend is detected from the
rule syntax, and `-A` and `-I` commands are replayed in chain order. Both
address families need a chain and a default deny: a drop or
reject counts only when it is unconditional (a match on an external inbound
interface is allowed; `lo`, `docker*`, `br-*` and `veth*` are internal and
narrow the rule) and no earlier unconditional accept, return or goto shadows it; a
comment is never a verdict. A drop behind an unconditional jump into another
chain is `no_data`, because that chain is not part of the evidence. A conntrack
table at or above its limit fails. Rootless Docker,
Podman, containerd and Kubernetes CNI return `not_supported` with a reason; a
missing `CAP_NET_ADMIN` returns `no_data`.

### `active-directory`

Reads normalized evidence from a Windows domain account or gMSA: `os`,
`domain_joined`, `delegation`, `adcs` templates, `smb_signing`, `ldap_signing`,
`laps_coverage` and `laps_expiration`. Privileged group sizes and GPO content
hashes arrive as shared snapshot `obs` lines (`obs privileged_<group> <count>`,
`obs gpo_<id> <sha256>`): supply matching `ref` lines with the expected values.
Without a reference, or without any of these observations, the module reports
`no_data` instead of a pass. A GPO id is a digest of its GUID and the hash
covers every file of its SYSVOL folder. LAPS
rotation freshness is checked only through `ms-Mcs-AdmPwdExpirationTime`. The
parser rejects any input naming a LAPS password attribute, and
`scripts/outpost/collect-ad.ps1` only uses `Get-*` cmdlets with absolute
paths, `-NoProfile`, `AllSigned` and a fixed `PSModulePath`. The collector
decides domain membership locally; a query that fails prints no line or a
`no_data` line, so the module never reports a clean result for it. Domain
controllers are excluded from the delegation and LAPS coverage counts. A
certificate template is `vulnerable` only when the requester names the subject,
no approval or signature is needed, the certificate can authenticate a client
and somebody outside the built-in administrators may enroll. Whether a CA
publishes the template is not checked.

### `vulnerabilities` (Trivy)

Reads `os linux`, `tool trivy <version> <sha256>`, `tool_observed <version>
<sha256>`, `db_updated`, bundle signature and file hash lines, and `finding
<severity> <count>` lines (or a Trivy JSON report with `--report`). The tool
must be version 0.72.0 or newer with a pinned SHA-256. The pin is only
verified when the binary that really ran was hashed and asked for its
version: in adapter mode the agent does both itself and refuses `tool_observed`
and `finding` lines on standard input. Without an adapter, `tool_observed` is
evidence of the helper that ran the scan, like every other input line; without
it `tool_pinned` stays `no_data` instead of passing on a bare declaration. A database older than seven days
makes the module `no_data` regardless of findings, but never hides a `fail`.
A clean Trivy report counts as zero findings only when it proves that OS
packages were scanned: an `os-pkgs` result with a non-empty `Packages` list
(`--list-all-pkgs`) for a distribution that is not end of life. `Metadata.OS`
alone proves nothing, so an unsupported distribution stays `no_data`. Without
that proof critical and high findings still fail, and anything less is
`no_data`, never a pass. With
`--report` the findings come from the report only. Windows, Astra, RED OS and ALT are
`not_supported`. The read-only adapter runs `trivy rootfs` with
`--skip-db-update --offline-scan --list-all-pkgs --disable-telemetry
--skip-version-check
--skip-java-db-update`, never `trivy plugin` and never a Docker socket.
Duplicate keys in a Trivy report are refused.

### `osquery`

Optional source with a fixed signed SQL allowlist and SHA-256 manifest. The
adapter always passes `--disable_tables=curl,curl_certificate`,
`--disable_extensions=true` and `--disable_carver=true`. Input also carries
`tool osquery <version>`, `sql <id> <sha256>`, flag lines, disk-encryption and
secure-boot results. Versions below 5.23.1 are `not_supported`.

### `baseline` and external sources

Accepts shared snapshots plus evidence for HardeningKitty (`Audit` only),
OpenSCAP (`eval`, never remediation), Lynis (only when installed by the client)
and read-only Wazuh/Fleet API responses (`--api-kind wazuh|fleet --report
<file>`). The adapter builders enforce the same policy: HardeningKitty always
gets `-Mode Audit` with `-NoProfile` and `AllSigned`, OpenSCAP never gets
`--remediate`, and Lynis runs `audit system --quick` without upload options.
The helper scripts in `scripts/outpost/` carry the same static restrictions.

Verdicts come from the real tool output: HardeningKitty's `TestResult` column
compared exactly against `Passed`/`Failed` (the report file must not exist
before the audit, because HardeningKitty appends), OpenSCAP's `unknown` rule
results count as not checked while `notselected` rules are outside the profile,
and Lynis's real summary layout (`Hardening index : 65 [#### ]`, with
`Warnings (2):` or `Great, no warnings`) is parsed. A tool
that exits nonzero after partial output is `no_data`, except OpenSCAP exit 2,
which means a rule failed. Wazuh and Fleet responses must declare a total
that matches the returned page and no failed items, otherwise the page is
`no_data`. Duplicate keys in any API response are refused.

### `backups` and LAB `RESTORE`

`check --module backups --restore-stdin` compares a trusted reference snapshot
with one restore exercise. Include one row per expected source, including
unavailable sources. Each row starts with

```
source exception_expiry expected_marker expected_count expected_sha256
```

Sources are `pgbackrest`, `restic`, `wal-g` and `dbatools`. Append either
`no_data`, `not_supported` or the following fields on the same line

```
actual_marker actual_count actual_sha256 finished protected encrypted 1 wiped=timestamp
```

Use positive integer markers and row counts and nonzero lowercase hex SHA-256
digests. The three literal controls attest to protection at least equal to
production, encryption at rest and one retained copy. Wipe must follow
completion or occur in the same second. Zero expiry disables the exception. A
future expiry allows only a marker mismatch. At or after expiry the check fails
even if the snapshots match. Empty input yields `no_data`. A missing wipe
attestation is always a failure.

The result is a module report like any other: `schema_version`, `module`, `at`,
the aggregate `status` and `reason`, and one `results` entry per source with the
source as its `rule`.

Read-only backup adapters:

- `pgbackrest`: `pgbackrest --stanza <name> verify --output=text --verbose`;
  a pass requires `status: ok`, at least one `valid` backup, a checked WAL
  archive and zero error counters for both; a report without them is
  `no_data`, an empty repository fails
- `restic`: always `restic --no-lock -r <repo> check --read-data-subset <spec>`
  with a bounded subset such as `1/4` or `10%`; no lock is created
- `wal-g`: `wal-g backup-list`
- `dbatools`: `powershell -NoProfile -NonInteractive -ExecutionPolicy AllSigned
  -File scripts/outpost/backup-dbatools.ps1 -SqlInstance <name>`, which only
  calls `Get-DbaDbBackupHistory`

## Heartbeat, dead-man switch and self-test

`outpost-agent heartbeat --stdin` builds a heartbeat from

```
config <ingest|arrival|air-gap|collector> <at> <valid|invalid|unknown> <database_updated> <tool_version> <sealed|signed|missing>
module <name> <pass|fail|no_data|not_supported>
```

It returns module counts, credentials validity, database age, tool version,
envelope readiness, the delivery topology (`air-gap` or `collector`) and a
`ledger_line` that the receiver can append to its per-host ledger. Air-gap
delivery requires a sealed envelope; collector delivery requires a signed or
sealed envelope. The receiver accepts a ledger event written with either alias
of its topology: `ingest` and `air-gap` are the same topology, as are
`arrival` and `collector`.

`outpost-agent self-test --history-stdin` evaluates the receiver ledger. Start
with one policy line

```
mode interval jitter threshold_percent cycles expected_checks last_successful_drill
```

Append up to 1024 consecutive receipts in chronological order

```
mode received pass fail no_data not_supported credentials database_updated major.minor.patch
```

Use `ingest` for air-gap imports or `arrival` for collector receipts. Use
receiver timestamps. Credentials are `valid`, `invalid` or `unknown`. The last
three fields describe the monitored tool. Zero update or drill means unknown.
Health requires valid credentials, a database at most seven days old and a drill
within 30 days. Record a drill only after independent confirmation of alert
delivery. A gap over interval plus jitter breaks the streak and an overdue
receipt alarms independently. Keep at least the configured number of cycles in
the ledger. The two missing coverage counts together must exceed the integer
percentage for that many consecutive receipts to alarm. Health describes
delivery and diagnostics only; a reported failed check still counts as
coverage.

`outpost-agent self-test` runs built-in isolation, capability, report and SQL
signature checks and local read-only probes for the envelope tool, permissions
and database freshness. `self-test --environment-stdin` evaluates supplied
lines (`tool`, `capability`, `database`, `envelope`) instead of local probes.

The GnuPG probe needs a successful `--version` with a readable version number,
otherwise the tool is `tool_unusable`. It never proves that keys are in place,
so a local self-test reports the envelope as `no_data`
(`envelope_unverified`) and cannot pass as a whole; supply `envelope gpg ready`
with `--environment-stdin` after checking the keys.

The database age is `UpdatedAt` of `db/metadata.json` in the Trivy cache:
`--cache-dir`, else `TRIVY_CACHE_DIR`, else the default cache of Trivy. The
reason is `database_missing`, `database_unreadable` (also for a date in the
future) or `database_stale` (more than seven days old).

## Envelopes

On Linux, use `python3 scripts/outpost/seal-report.py AGENT SIGNER RECIPIENT
OUTPUT check --module <name>` (or `self-test`/`heartbeat`) with an absolute
trusted binary path, two independently verified full v4 fingerprints in the
local GnuPG keyring and a new filename in a trusted directory. Supply the same
input on standard input. A negative result still produces an envelope. Require
a completed file and validate the expected signer at ingest before accepting
the report. `scripts/outpost/seal-restore.py` remains for the restore report
and also accepts the unversioned one that older agents printed.
Transfer and scheduling are external.
