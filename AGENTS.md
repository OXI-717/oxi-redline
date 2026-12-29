# Rules for contributors and coding agents

## This repository is public

Every file, fixture, commit message and CI log can be read by anyone.

- Use synthetic data only: `example.com`, `example.invalid`, `198.51.100.0/24`.
- Never commit names of customers or internal projects, local paths, real hosts,
  addresses, tokens or captured traffic.
- Store token-shaped test inputs in parts, as `vectors.sanitizer.json` does.
- Commit with a public handle and a noreply address.
- Run `npm run check:hygiene` before every push. To check private terms too, set
  `REDLINE_PRIVATE_TERMS` to a file outside the repository, one term per line.

## Work in a worktree

- One change, one branch, one worktree under `.worktrees/`. Leave the main
  checkout alone.
- Never force-push, skip hooks or amend a pushed commit.
- Changes reach `main` through a pull request with an independent review.

## Contracts are frozen

`schemas/v1` is the source of truth for both languages.

- Do not change the meaning of a `v1` field. An incompatible change needs `v2`.
- Every contract change updates the schema, the fixtures, `redline-core` and
  `src/contracts` in the same pull request. Then run `npm run generate`.
- Fixtures are named `<kind>.<verdict>.<case>.json`. `invalid` breaks the schema.
  `semantic` passes the schema and must still be refused by both languages.
- Sanitizer rules live in `schemas/v1/sanitizer-rules.json`. A rule must run in
  linear time, mean the same in Rust and JavaScript, and change nothing on a
  second pass.
- Raw JSON goes through `parseJson` or `Contract::from_json`, never through a bare
  parser. `vectors.ndjson.json` holds the lines on which both must agree.

## Rules the code must keep

- Sanitize before you hash, store, log or display.
- Only the deterministic re-executor sets `reproduced`.
- A model can dispute a finding. It can never hide one.
- Record what was not checked as `no_data` or `not_supported`, never as `pass`.
- An unfinished command reports `contract-only` and exits with code 3.
- Never complete a run that names evidence which is not stored.
- Refuse a provider descriptor with a recognizable secret at every way in.
  `env_allowlist` is a closed list.
- Start providers from an argument list, never through a shell, and only after
  the SHA-256 check and a human approval.
- `outpost-agent` has no network code and never depends on `redline-engine`.
- No `TODO` stubs in contracts.

## Checks

CI is split, so a change runs only what it can break.

| Workflow | Runs when | Checks |
| --- | --- | --- |
| `ci-schemas.yml` | `schemas/` changes | Schemas and fixtures |
| `ci-ts.yml` | Plugin code or schemas change | Types, tests, plugin build, marketplace listing |
| `ci-rust.yml` | `rust/` or schemas change | Format, clippy, tests, licenses |
| `ci-sandbox.yml` | `docker/` changes | Sandbox image builds and starts without network |
| `ci-security.yml` | Every pull request | Hygiene, secrets in the whole history |
| `release.yml` | A `v*.*.*` tag is pushed | Everything, then signed binaries |

`ci-ts.yml` never builds Rust and `ci-rust.yml` never installs npm packages. The
live test that joins them is `npm run test:live`. Run it yourself when you touch
the protocol or the provider host; `release.yml` runs it before every release.

`npm run check:publish` needs a clean working tree. On a branch it accepts
`no-release-tag` and, after the first release, `release-behind-head` and
`version-mismatch`. On the tag it accepts no warning.

Before a pull request:

```bash
npm run check:schemas && npm run check:generated && npm run check:hygiene
npm run typecheck && npm test && npx --no-install bb plugin build .
cd rust && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace && cargo deny check licenses bans sources
```

## Releases

- A release tag is `vX.Y.Z` without a suffix and equals the version in
  `package.json` and `rust/Cargo.toml`. Major version 0 goes to the `current`
  channel, later ones to `stable`.
- `release.yml` stops unless immutable releases are on. To check the setting it
  needs the secret `RELEASE_SETTINGS_TOKEN`: a fine-grained token of the owner with
  read access to "Administration" of this repository and nothing else.

## Dependencies

- `rust/deny.toml` lists the allowed licenses. AGPL-3.0, GPL-3.0, Commons-Clause
  and RPL-1.5 are never allowed, not even as an exception.
- Pin GitHub Actions to a full commit SHA. Never use `pull_request_target`.
- After a dependency change run `node scripts/generate-notices.mjs`.
