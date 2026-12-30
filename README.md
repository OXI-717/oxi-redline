# OXI Redline

OXI Redline checks the security, load capacity and resilience of systems you own
or are authorized in writing to test. It is a plugin for
[BB](https://github.com/get-bb/bb) with native engines written in Rust.

A `candidate` can have no evidence. Only a deterministic re-executor can mark
a finding `reproduced`, and it must cite stored, sanitized evidence. Every
evidence reference must resolve before a run can complete.

A clean result requires a completed run, no open findings and at least one
coverage entry. The latest result for each source and reference must pass.

> [!WARNING]
> Test only systems you own or have written permission to test. Start with
> [AUTHORIZATION.md](AUTHORIZATION.md).

## Status

The BB plugin stores runs in SQLite, manages approved providers and exports
results. A new installation has no providers. A plan needs an installed,
approved provider that implements the full stdio session through `commit`.

The plugin ships one such provider, `redline-ts-security`, for configuration
audits, static analysis, pinned network scanners and deterministic HTTP checks.
It runs only after you register and approve it:

```bash
bb redline providers register-builtin --pins /absolute/path/pins.json
bb redline scan --manifest /absolute/path/manifest.json --module config_audit \
  --param target_dir=/absolute/path/config --wait
```

It needs Node.js 22.15 or newer on the plugin host. Register and approve it again
after each plugin update.

The two Rust binaries also work as standalone command-line programs.

| Binary | Standalone commands |
| --- | --- |
| `redline-engine` | `proxy`, `load`, `tls-probe`, `watchdog` |
| `outpost-agent` | `check`, `self-test`, `heartbeat` |

Both binaries answer `hello --stdio` with a welcome message and exit.
Use `serve --stdio` for a plan step from `run_start` through `commit`.
`redline-engine` accepts the actions `tls_probe`, `ownership_verify` and `load`.
`outpost-agent` runs `self-test` and local checks for `baseline`,
`active-directory`, `docker-user`, `backups`, `vulnerabilities` and `osquery`.
The engine rejects loopback targets. Only the test example built with
`lab-loopback` allows the local test servers.

## How it fits together

The plugin exchanges NDJSON with external providers over stdio. The TypeScript
host and Rust binaries share the frozen [v1 contracts](schemas/v1), fixtures
and test vectors. A command marked `contract-only` exits with code 3 without
producing a result.

## Install

You need BB 0.52 or newer. From a checkout:

```bash
npm ci --ignore-scripts
npx --no-install bb plugin build .
bb plugin install .
bb redline verify-contracts
```

## Use

The [command and tool reference](skills/oxi-redline/SKILL.md) covers plan
requirements, approvals and stop reasons.

- Use `bb redline status` and `bb redline providers` to inspect runs and providers.
- Use `bb redline run`, `bb redline resume` and `bb redline stop` to manage runs.
  A background receipt confirms startup only.
- Use `bb redline scan` to run one built-in module and
  `bb redline providers register-builtin` to write the built-in descriptors.
- Use `bb redline target-save --file /absolute/path/manifest.json` to save a
  target as a draft. It approves nothing.
- Use `bb redline report` to export results, `bb redline verify-release` to
  verify a release file and `bb redline verify-contracts` to check fixtures.

The **Redline** panel has six tabs, in English or Russian; it follows the browser
language until you pick one. **Runs** shows progress and lets you stop
a run. **Launch** saves target manifests, approves or revokes them and starts a
check. **Findings** shows findings and evidence. **Coverage** shows the latest
results with optional history. **Providers** manages provider approvals.
**Sandbox** starts threads in an isolated sandbox.

An approval in the panel takes two clicks. Only approve systems you own or have
written permission to test. A start from the panel passes the same checks as a
start from the command line. A saved manifest holds its contact address
redacted.

Agents can read results through `redline_findings`, `oxi_redline_status` and
`oxi_redline_report`. They can start, resume or stop runs with
`oxi_redline_control`. None of the tools grants approval.

### Sandbox

Redline runs no sandbox of its own. The **Sandbox** tab works in one of two ways.

Without a sandbox plugin, list the BB provider ids that already run isolated in
the **Sandbox providers** setting, one per line. The tab starts threads on these
providers only. Redline does not check how they are isolated: that is your claim.

A sandbox plugin announces itself with `sandbox_host_announce`:

```json
{
  "host": {
    "name": "Example sandbox",
    "capabilities": {
      "proxy_groups": true,
      "proxy_management": false,
      "disposable_inbox": false,
      "session_cleanup": true,
      "session_reports": true
    }
  }
}
```

`{ "host": null }` withdraws it. The plugin then serves these RPC methods, and
decides itself what may start:

| Method | Input | Answer |
| --- | --- | --- |
| `sandbox_snapshot` | `null` | `available`, `default_project_id`, `allowed_providers`, `proxy_groups`, `default_proxy_group`, `presets`, `sessions` |
| `sandbox_launch` | `proxy_group`, `enable_inbox`, `preset_id?`, `title?`, `request` | `session_id`, `thread_id`, `status` |
| `sandbox_cleanup` | `session_id` | `cleaned` |
| `sandbox_report` | `session_id` | `session_id`, `found`, `filename`, `markdown`, `truncated`, `bytes`, `updated_at` |
| `proxiesImport`, `proxiesCheck`, `proxiesRemove` | `group` and their options | counts, see below |

A `session_id` is 1 to 80 letters, digits, `.`, `_`, `:` or `-`, without `..`;
an answer with any other one is refused.

`session_reports` is optional and off when left out. With it, each session has a
**Report** button. The host answers with the Markdown report of that session, at
most 1,048,576 characters. Redline redacts it again and shows, copies and
downloads at most 131,072 of them. Without a report, `found` is `false`.

Proxy calls pass on counts only: `total`, `added`, `rejected`, `duplicates`,
`checked`, `alive` and `failed`. After an import `total` stands in for a missing
`added`, and `invalid` for `rejected`. After a check `healthy` stands in for
`alive`, and `dead`, then `cooldown`, for `failed`.

`request` is the request of the BB composer, ready for `threads.spawn`. The exact
shapes are in [`src/sandbox-api.ts`](src/sandbox-api.ts). Redline forwards these
calls only for the user. A host should also accept them from Redline only, mask
proxy passwords in every answer and refuse with a short message without paths.

### Providers

This example describes a separate external provider that implements the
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
cargo build --manifest-path rust/Cargo.toml --workspace
cargo build --manifest-path rust/Cargo.toml -p redline-engine --example lab-engine --features lab-loopback
npm run test:live
```

`npm run test:live` starts the real binaries from the plugin host. Read
[AGENTS.md](AGENTS.md) before you contribute, and [SECURITY.md](SECURITY.md)
before you report a vulnerability.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE),
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[TRADEMARK.md](TRADEMARK.md).
