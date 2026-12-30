Know what was tested on your own system, what was found, and what nobody looked at. OXI Redline keeps all three in one place inside BB, so "no findings" never hides a check that did not run.

## What you get

- Open **Runs** to inspect progress or stop a run, **Findings** to read results and evidence, **Coverage** for latest results and history, and **Providers** to manage approvals.
- Start a thread in an isolated sandbox from the **Sandbox** tab, with a sandbox plugin or with providers you list in the settings.
- Use the panel in English or Russian.
- Use `bb redline` with `status`, `providers`, `run`, `scan`, `resume`, `stop`, `report`, `target-save`, `verify-contracts` or `verify-release`.
- Audit configuration and source code, or run HTTP checks and pinned scanners through your scope proxy, with the built-in provider: `bb redline providers register-builtin`, then approve its key.
- Agents read results through `redline_findings`, `oxi_redline_status` and `oxi_redline_report`. They can start, resume or stop approved work with `oxi_redline_control`.

See the [command and tool reference](https://github.com/OXI-717/oxi-redline/blob/main/skills/oxi-redline/SKILL.md) for options and plan requirements.

## Reading results

A `candidate` may have no evidence. Only a deterministic re-executor can mark a finding `reproduced`, using stored, sanitized evidence. A run cannot complete with missing evidence references. A model can dispute a finding. Only a person or a deterministic check can close it.

A clean run must be completed with no open findings and at least one coverage entry. The latest result for every source and reference must pass.

## Current support

The plugin stores results in SQLite and runs external providers after approval of the target and the exact provider descriptor and binary. The standalone Rust commands handle proxy, load, TLS and watchdog work in `redline-engine` and host checks in `outpost-agent`. Both binaries answer `hello --stdio` with a welcome message and exit.
Use `serve --stdio` for a plan step from `run_start` through `commit`.
`redline-engine` accepts the actions `tls_probe`, `ownership_verify` and `load`.
`outpost-agent` runs `self-test` and local checks for `baseline`,
`active-directory`, `docker-user`, `backups`, `vulnerabilities` and `osquery`.
The engine rejects loopback targets. Only the test example built with
`lab-loopback` allows the local test servers.

## Requirements

- BB 0.52 or newer.
- Linux or macOS to run providers. Windows is not supported yet.
- At least one provider to record results; the built-in one needs Node.js 22.15 or newer. No account or external service is needed.
- Written permission for every system you test. A template is in [AUTHORIZATION.md](https://github.com/OXI-717/oxi-redline/blob/main/AUTHORIZATION.md).

Approved providers run with your user's permissions, so approve only programs you trust.
