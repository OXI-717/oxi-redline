# OXI Redline

OXI Redline checks the security, load capacity and resilience of systems you own
or are authorized in writing to test. It is a plugin for
[BB](https://github.com/get-bb/bb) with native engines written in Rust.

Two rules shape everything here:

- **Evidence for every finding.** A finding points to a sanitized slice of tool
  output. Only a deterministic re-executor can mark it as reproduced.
- **Honest coverage.** What was not checked is recorded as not checked. "No
  findings" is a clean result only when the coverage ledger says so.

> [!WARNING]
> Test only systems you own or have written permission to test. Start with
> [AUTHORIZATION.md](AUTHORIZATION.md).

## Status

This is the foundation release plus the first collection wave. The plugin,
the contracts and `redline-engine` are covered by tests; `outpost-agent`
collects read-only host evidence (baseline, Active Directory, Docker, backups,
vulnerabilities, osquery) and reports through sealed envelopes, while the
engine still loads no evidence.

| Part | State |
| --- | --- |
| Contracts in `schemas/v1` with golden fixtures | Ready, frozen |
| Plugin store, provider host, panel, CLI and agent tool | Ready |
| `redline-engine hello`, `outpost-agent hello` | Ready |
| Egress proxy, TLS probe, load engine, watchdog | Contract only |
| Host checks, heartbeat and self-test of `outpost-agent` | Ready |

A contract-only command validates its arguments, says that it is not available
and exits with code 3. It never reports a result.

## How it fits together

```text
BB plugin (TypeScript)                       native binaries (Rust)
  panel, CLI, agent tool                       redline-engine
  store: runs, findings,       NDJSON over     outpost-agent
         evidence, coverage  <-- stdio -->     any provider in providers.d/
  provider host
```

Both sides implement `schemas/v1` and run the same fixtures and test vectors, so
a message, a hash or a redaction means the same in either language.

## Install

You need BB 0.52 or newer. From a checkout:

```bash
npm ci --ignore-scripts
npx --no-install bb plugin build .
bb plugin install .
bb redline verify-contracts
```

## Use

```bash
bb redline status             # runs, providers and approval keys
bb redline verify-contracts   # check this build against the golden vectors
```

The Redline panel in the BB sidebar shows runs, findings and coverage. Agents read
the same data with the `redline_findings` tool.

### Providers

A provider is a program that speaks the
[provider protocol](schemas/v1/provider-protocol.schema.json). Install one by
adding `providers.d/<id>/plugin.toml` to the plugin's data directory:

```toml
schema_version = "1.0.0"
id = "example-probe"
name = "Example probe"
version = "1.2.0"
license = "Apache-2.0"
required_capabilities = ["handshake"]

[exec]
path = "/opt/example-probe/bin/example-probe"
args = ["serve", "--stdio"]
sha256 = "<sha256 of the binary>"
env_allowlist = []

[limits]
handshake_timeout_ms = 5000
idle_timeout_ms = 30000
kill_grace_ms = 2000
```

`bb redline status` then prints an approval key. The provider starts only after
you add that key to the "Approved providers" setting. Any change to the
descriptor or the binary needs a new approval.

A descriptor must not contain secrets. Redline refuses one in which it recognizes a
secret, for example `--api-key <value>`, `--password=<value>`, `-u <user>` or `--user=<user>`. Give
the provider its credentials in its own configuration. `env_allowlist` can name
only `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`, `SSL_CERT_FILE` and `SSL_CERT_DIR`.

Providers run on Linux and macOS. On Windows the host refuses to start one with
`not_supported`, because it cannot yet stop a provider together with all its
children. The `outpost-agent` binary for Windows is separate: you run it yourself.

The host runs a verified private copy of the binary, without a shell and with
only the environment variables you listed. A SHA-256 check does not make a
program safe: a provider runs with your user's permissions. Approve only programs
you trust.

## Develop

```bash
npm run check:schemas && npm run typecheck && npm test
cargo test --manifest-path rust/Cargo.toml --workspace
cargo build --manifest-path rust/Cargo.toml --workspace && npm run test:live
```

`npm run test:live` starts the real binaries from the plugin host. Read
[AGENTS.md](AGENTS.md) before you contribute, and [SECURITY.md](SECURITY.md)
before you report a vulnerability.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[TRADEMARK.md](TRADEMARK.md).
