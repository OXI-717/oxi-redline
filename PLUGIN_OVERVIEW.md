Know what was tested on your own system, what was found, and what nobody looked at. OXI Redline keeps all three in one place inside BB, so "no findings" never hides a check that did not run.

## What you get

- A **Redline** panel with runs, findings and coverage.
- A local store that links every finding to sanitized evidence and survives a crash or restart.
- A coverage ledger that calls a run clean only when every recorded check passed.
- `bb redline status` and `bb redline verify-contracts` for the terminal.
- The `redline_findings` tool and a skill, so agents can read results without changing them.

## How it works

Checks come from providers: separate programs that send findings, evidence and coverage over a documented protocol. A provider starts only after you approve its exact descriptor and SHA-256. Known secret formats are removed before anything is stored. A language model can dispute a finding, but only a person or a deterministic check can close it.

## Current state

This is the foundation release. It includes the contracts, the store, the provider host and the panel. It does not scan or load anything by itself yet: the built-in security, load and host checks are announced as unavailable until they ship.

## Requirements

- BB 0.52 or newer.
- Linux or macOS to run providers. Windows is not supported yet.
- At least one provider to record results. No account or external service is needed.
- Written permission for every system you test. A template is in [AUTHORIZATION.md](https://github.com/OXI-717/oxi-redline/blob/main/AUTHORIZATION.md).

Approved providers run with your user's permissions, so approve only programs you trust.
