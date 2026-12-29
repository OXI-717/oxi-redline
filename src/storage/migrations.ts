// Append-only: never edit or reorder a shipped statement, only add new ones.

export const MIGRATIONS: string[] = [
  `CREATE TABLE runs (
    run_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('scheduled','running','suspended','draining','completed','crashed')),
    resume_token TEXT,
    last_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    final_balances TEXT,
    code_revision TEXT NOT NULL,
    token_budget_usd REAL NOT NULL,
    spent_usd REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK ((state = 'completed') = (final_balances IS NOT NULL)),
    CHECK (state <> 'completed' OR resume_token IS NULL),
    CHECK (state IN ('scheduled','completed') OR resume_token IS NOT NULL)
  ) STRICT`,
  // Last durable seq of every provider in a run: replayed frames are skipped.
  `CREATE TABLE run_cursors (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    source TEXT NOT NULL,
    last_seq INTEGER NOT NULL,
    PRIMARY KEY (run_id, source)
  ) STRICT, WITHOUT ROWID`,
  // `hidden` is computed by the database: no writer can hide a finding on the
  // word of a language model.
  `CREATE TABLE findings (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    finding_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('candidate','reproduced','blocked','refuted','not_tested')),
    refuted_by_kind TEXT CHECK (refuted_by_kind IN ('llm','human','deterministic_check')),
    hidden INTEGER NOT NULL GENERATED ALWAYS AS (
      status = 'refuted' AND refuted_by_kind IN ('human','deterministic_check')
    ) STORED,
    updated_at TEXT NOT NULL,
    document TEXT NOT NULL,
    PRIMARY KEY (run_id, finding_id),
    CHECK ((status = 'refuted') = (refuted_by_kind IS NOT NULL))
  ) STRICT`,
  `CREATE INDEX findings_by_dedup ON findings (dedup_key)`,
  `CREATE TABLE evidence (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    evidence_id TEXT NOT NULL,
    redacted_sha256 TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    document TEXT NOT NULL,
    PRIMARY KEY (run_id, evidence_id)
  ) STRICT`,
  `CREATE TABLE coverage_ledger (
    ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    entry_sha256 TEXT NOT NULL,
    source TEXT NOT NULL,
    coverage_ref TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pass','fail','no_data','not_supported')),
    llm_status TEXT,
    ts TEXT NOT NULL,
    document TEXT NOT NULL,
    UNIQUE (run_id, entry_sha256),
    CHECK (status <> 'pass' OR llm_status IS NULL OR llm_status = 'OK')
  ) STRICT`,
  `CREATE INDEX coverage_by_ref ON coverage_ledger (run_id, source, coverage_ref, ordinal)`,
  `CREATE TRIGGER coverage_no_update BEFORE UPDATE ON coverage_ledger
    BEGIN SELECT RAISE(ABORT, 'coverage_ledger is append-only'); END`,
  `CREATE TRIGGER coverage_no_delete BEFORE DELETE ON coverage_ledger
    BEGIN SELECT RAISE(ABORT, 'coverage_ledger is append-only'); END`,
  `CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
    BEGIN SELECT RAISE(ABORT, 'evidence is immutable'); END`,
  // Orchestrator state: the digest of the approved plan and the step progress.
  // The plan itself is not stored: a resume presents it again.
  `CREATE TABLE run_plans (
    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
    plan_sha256 TEXT NOT NULL,
    progress TEXT NOT NULL,
    events_dropped INTEGER NOT NULL DEFAULT 0
  ) STRICT`,
  // Bounded journal of a run. A replayed event has the same key.
  `CREATE TABLE run_events (
    ordinal INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    type TEXT NOT NULL,
    source TEXT NOT NULL,
    span_id TEXT,
    detail TEXT,
    ts TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    UNIQUE (run_id, dedup_key)
  ) STRICT`,
  `CREATE INDEX run_events_by_run ON run_events (run_id, ordinal)`,
  // Records and progress frames accepted over all attempts of a run. Earlier
  // databases kept the count in `progress`.
  `ALTER TABLE run_plans ADD COLUMN frames INTEGER NOT NULL DEFAULT 0`,
  `UPDATE run_plans SET frames = COALESCE(json_extract(progress, '$.frames'), 0)`,
  // Findings merge across providers. Remember who supplied each reference,
  // even when a later update replaces the finding's other fields.
  `CREATE TABLE finding_evidence_sources (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    evidence_id TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (run_id, evidence_id, source)
  ) STRICT, WITHOUT ROWID`,
  // Grows whenever the executor of a run changes: an older one must not go on.
  `ALTER TABLE run_plans ADD COLUMN plan_revision INTEGER NOT NULL DEFAULT 1 CHECK (plan_revision >= 1)`,
  // One evidence id can be cited by several steps of the same provider.
  // Empty step ids preserve pre-migration references with unknown ownership.
  `CREATE TABLE evidence_steps (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    evidence_id TEXT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    step_id TEXT NOT NULL,
    PRIMARY KEY (run_id, evidence_id, source, kind, step_id)
  ) STRICT, WITHOUT ROWID`,
  `INSERT INTO evidence_steps SELECT run_id, evidence_id, source, 'finding', '' FROM finding_evidence_sources`,
  `INSERT OR IGNORE INTO evidence_steps
    SELECT run_id, json_extract(document, '$.evidence_id'), source, 'coverage', ''
    FROM coverage_ledger WHERE json_extract(document, '$.evidence_id') IS NOT NULL`,
  // The progress JSON only needs a sample. Persist the full set with the cursor.
  `CREATE TABLE step_gaps (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    step_id TEXT NOT NULL,
    ref_hash TEXT NOT NULL,
    PRIMARY KEY (run_id, step_id, ref_hash)
  ) STRICT, WITHOUT ROWID`,
  `INSERT OR IGNORE INTO step_gaps
    SELECT plans.run_id, COALESCE(step.value ->> 'id', step.value ->> 'provider'), gap.value
    FROM run_plans AS plans, json_each(plans.progress, '$.steps') AS step, json_each(step.value, '$.gaps') AS gap`,
  // An old gap can have a new qualified reference. Keep the original in history.
  `CREATE TABLE superseded_coverage (
    ordinal INTEGER PRIMARY KEY REFERENCES coverage_ledger(ordinal)
  ) STRICT`,
];
