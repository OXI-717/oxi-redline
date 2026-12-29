import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  SCHEMA_VERSION,
  SEVERITIES,
  canonicalJson,
  findingIdentity,
  nowUtc,
  parseContract,
  parseUtc,
  sanitizeArgv,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  type CoverageBalances,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRecord,
  type Finding,
  type FindingStatus,
  type GuaranteeLevel,
  type LlmStatus,
  type RunPhase,
  type RunState,
  type Severity,
} from "../contracts/index";
import { inTransaction, type Migrate, type SqlDatabase } from "./database";
import { MIGRATIONS } from "./migrations";

export interface PlanClaim {
  sha: string;
  revision: number;
}

export class StoreError extends Error {
  override readonly name = "StoreError";
  constructor(
    readonly code:
      | "not_found"
      | "invalid_state"
      | "invalid_token"
      | "trust_violation"
      | "conflict"
      | "missing_evidence"
      | "lost_claim"
      | "record_limit",
    message: string,
    readonly sources: readonly string[] = [],
  ) {
    super(message);
  }
}

/** What a provider may write. Proofs and human decisions have own methods. */
export type ProviderRecord =
  | { kind: "evidence"; evidence: EvidenceRecord }
  | { kind: "finding"; finding: Finding }
  | { kind: "coverage"; coverage: CoverageEntry };

export interface Page {
  limit?: number;
  offset?: number;
}

export interface CoverageSummary {
  counts: CoverageBalances;
  /**
   * `clean` is the only verdict that supports a "zero findings" claim. The run
   * is completed, the ledger has at least one entry, and the latest entry of
   * every reference passed.
   */
  verdict: "clean" | "findings" | "incomplete" | "no_coverage";
}

const TRANSITIONS: Record<RunPhase, readonly RunPhase[]> = {
  scheduled: ["running"],
  running: ["suspended", "draining", "completed", "crashed"],
  suspended: ["running"],
  draining: ["suspended", "completed", "crashed"],
  crashed: ["running"],
  completed: [],
};

const ACTIVE: readonly RunPhase[] = ["running", "draining"];
const MAX_PAGE = 200;
/** The journal of a run keeps the newest events and counts the rest. */
export const MAX_RUN_EVENTS = 500;

export interface RunEvent {
  type: string;
  source: string;
  span_id: string | null;
  detail: string | null;
  ts: string;
}

export interface CoverageBreakdown {
  /** Recorded outcomes of models over the whole ledger. */
  llm: Partial<Record<LlmStatus, number>>;
  /** Isolation that was in force, over the latest entry of every reference. */
  guarantee_levels: Partial<Record<GuaranteeLevel, number>>;
}

export interface FindingFilter extends Page {
  includeHidden?: boolean;
  severity?: Severity;
  status?: FindingStatus;
}

const LATEST = `ordinal = (
  SELECT MAX(ordinal) FROM coverage_ledger AS latest
  WHERE latest.run_id = entry.run_id AND latest.source = entry.source AND latest.coverage_ref = entry.coverage_ref
) AND entry.ordinal NOT IN (SELECT ordinal FROM superseded_coverage)`;

/** Every reference of the run `@run` to evidence that is not stored, with its source. */
const MISSING_REFS = `WITH refs AS (
    SELECT item.value AS evidence_id, owners.source AS source, 'finding' AS kind
    FROM findings JOIN json_each(findings.document, '$.evidence_ids') AS item
    LEFT JOIN finding_evidence_sources AS owners
      ON owners.run_id = findings.run_id AND owners.evidence_id = item.value
    WHERE findings.run_id = @run
    UNION ALL
    SELECT json_extract(document, '$.evidence_id'), source, 'coverage' FROM coverage_ledger WHERE run_id = @run
  ), missing AS (
    SELECT refs.source, refs.evidence_id, NULLIF(steps.step_id, '') AS step_id FROM refs
    LEFT JOIN evidence_steps AS steps ON steps.run_id = @run AND steps.source = refs.source
      AND steps.evidence_id = refs.evidence_id AND steps.kind = refs.kind
    WHERE refs.evidence_id IS NOT NULL AND refs.evidence_id NOT IN (SELECT evidence_id FROM evidence WHERE run_id = @run)
  )`;
const MAX_LISTED_MISSING = 5;

interface RunRow extends Omit<RunState, "schema_version" | "final_balances"> {
  final_balances: string | null;
  spent_usd: number;
}

function page({ limit = 50, offset = 0 }: Page): [number, number] {
  const bounded = Math.min(Math.max(Math.trunc(limit) || 1, 1), MAX_PAGE);
  return [bounded, Math.max(Math.trunc(offset) || 0, 0)];
}

/** Text the sanitizer would still change is never stored, wherever it is. */
function requireSanitized(value: unknown, field = "record"): void {
  if (typeof value === "string") {
    // Build metadata such as +20260115103000 is not a phone number.
    const text = field.endsWith("tool_semver") ? value.replaceAll("+", " ") : value;
    if (sanitizeBeforeHash(text) !== text) throw new StoreError("trust_violation", `${field} is not sanitized`);
  } else if (typeof value === "object" && value !== null) {
    for (const [key, child] of Object.entries(value)) {
      requireSanitized(child, Array.isArray(value) ? field : `${field}.${key}`);
    }
  }
}

/**
 * Defense in depth: a provider may run older rules than this host. Free text is
 * redacted again. The slice is not: its public hash was computed by the
 * provider, so the contract refuses a slice that still needs redaction.
 */
function cleanEvidence(record: EvidenceRecord): EvidenceRecord {
  const { environment_fingerprint: environment } = record;
  const cleaned = parseContract("evidence-record", {
    ...record,
    source_version: sanitizeField(record.source_version, 64),
    environment_fingerprint: {
      ...environment,
      target_revision:
        environment.target_revision === null ? null : sanitizeField(environment.target_revision, 128),
    },
    command_argv_sanitized: sanitizeArgv(record.command_argv_sanitized).map((argument) => sanitizeField(argument, 4096)),
  });
  // Checked as bytes by the contract: its base64 form is not text.
  const { verbatim_slice: _slice, ...metadata } = cleaned;
  requireSanitized(metadata, "evidence");
  return cleaned;
}

function cleanFinding(finding: Finding): Finding {
  const cleaned = parseContract("finding", {
    ...finding,
    ...findingIdentity({ ...finding, payload: finding.normalized_payload }),
    title: sanitizeField(finding.title, 256),
    remediation: finding.remediation === null ? null : sanitizeField(finding.remediation, 16_384),
    regression_test_ref:
      finding.regression_test_ref === null ? null : sanitizeField(finding.regression_test_ref, 1024),
    refuted_by:
      finding.refuted_by === null
        ? null
        : { ...finding.refuted_by, reason: sanitizeField(finding.refuted_by.reason, 4096) },
  });
  requireSanitized(cleaned, "finding");
  return cleaned;
}

function cleanCoverage(entry: CoverageEntry): CoverageEntry {
  const cleaned = parseContract("coverage-ledger", {
    ...entry,
    coverage_ref: sanitizeField(entry.coverage_ref, 2048),
    reason: entry.reason === null ? null : sanitizeField(entry.reason, 2048),
  });
  requireSanitized(cleaned, "coverage");
  return cleaned;
}

const isDecided = (finding: Finding) =>
  finding.status === "reproduced" || (finding.refuted_by !== null && finding.refuted_by.kind !== "llm");

/**
 * Merges a repeated finding. A proof or a human decision is never undone by a
 * later provider record, evidence only accumulates and severity never drops.
 */
function mergeFinding(existing: Finding, incoming: Finding): Finding {
  const winner = isDecided(existing) && !isDecided(incoming) ? existing : incoming;
  const severity =
    SEVERITIES.indexOf(existing.severity) > SEVERITIES.indexOf(incoming.severity)
      ? existing.severity
      : incoming.severity;
  return {
    ...winner,
    severity,
    evidence_ids: [...new Set([...existing.evidence_ids, ...incoming.evidence_ids])],
    remediation: winner.remediation ?? existing.remediation ?? incoming.remediation,
    regression_test_ref: winner.regression_test_ref ?? existing.regression_test_ref ?? incoming.regression_test_ref,
    created_at: existing.created_at,
    updated_at: parseUtc(incoming.updated_at)! > parseUtc(existing.updated_at)! ? incoming.updated_at : existing.updated_at,
  };
}

export class RedlineStore {
  private constructor(
    private readonly db: SqlDatabase,
    private readonly clock: () => string,
  ) {}

  static open<Db extends SqlDatabase>(db: Db, migrate: Migrate<Db>, clock: () => string = nowUtc): RedlineStore {
    db.pragma("journal_mode = WAL");
    // A committed record must survive a power loss: resume relies on it.
    db.pragma("synchronous = FULL");
    db.pragma("foreign_keys = ON");
    migrate(db, MIGRATIONS);
    return new RedlineStore(db, clock);
  }

  /** Keep the revision check and all nested writes under the same SQLite lock. */
  withClaim<T>(runId: string, claim: PlanClaim, write: () => T): T {
    return inTransaction(this.db, () => {
      this.requireClaim(runId, claim);
      return write();
    });
  }

  requireClaim(runId: string, claim: PlanClaim): void {
    const owned = this.db.prepare(
      `SELECT 1 FROM run_plans JOIN runs USING (run_id)
       WHERE run_id = ? AND plan_sha256 = ? AND plan_revision = ? AND state = 'running'`,
    ).get(runId, claim.sha, claim.revision);
    if (!owned) throw new StoreError("lost_claim", "The executor no longer owns this run");
  }

  resumePlan(runId: string, token: string, digest: string, progress: unknown, event: Omit<RunEvent, "ts">): number {
    return inTransaction(this.db, () => {
      this.resumeRun(runId, token);
      const revision = this.claimPlan(runId, digest);
      this.saveProgress(runId, progress);
      this.appendEvent(runId, event);
      return revision;
    });
  }

  // --- runs

  startPlannedRun(
    input: Parameters<RedlineStore["createRun"]>[0],
    digest: string,
    progress: unknown,
    event: Omit<RunEvent, "ts">,
  ): number {
    return inTransaction(this.db, () => {
      this.createRun(input);
      this.createPlan(input.run_id, digest, progress);
      this.startRun(input.run_id);
      this.appendEvent(input.run_id, event);
      return this.getPlan(input.run_id)!.plan_revision;
    });
  }

  createRun(input: { run_id: string; target_id: string; code_revision: string; token_budget_usd: number }): RunState {
    const now = this.clock();
    const run = parseContract("run-state", {
      schema_version: SCHEMA_VERSION,
      ...input,
      state: "scheduled",
      resume_token: null,
      last_seq: 0,
      final_balances: null,
      created_at: now,
      updated_at: now,
    });
    requireSanitized(run, "run");
    const { changes } = this.db
      .prepare(
        `INSERT INTO runs (run_id, target_id, state, code_revision, token_budget_usd, created_at, updated_at)
         VALUES (?, ?, 'scheduled', ?, ?, ?, ?) ON CONFLICT (run_id) DO NOTHING`,
      )
      .run(run.run_id, run.target_id, run.code_revision, run.token_budget_usd, now, now);
    if (Number(changes) === 0) throw new StoreError("conflict", `Run ${run.run_id} already exists`);
    return run;
  }

  getRun(runId: string): RunState | null {
    const row = this.db.prepare("SELECT * FROM runs WHERE run_id = ?").get(runId) as RunRow | undefined;
    return row === undefined ? null : this.toRun(row);
  }

  listRuns(options: Page = {}): RunState[] {
    const rows = this.db
      .prepare("SELECT * FROM runs ORDER BY created_at DESC, run_id LIMIT ? OFFSET ?")
      .all(...page(options)) as RunRow[];
    return rows.map((row) => this.toRun(row));
  }

  countRuns(): Record<RunPhase, number> {
    const counts: Record<RunPhase, number> = {
      scheduled: 0,
      running: 0,
      suspended: 0,
      draining: 0,
      completed: 0,
      crashed: 0,
    };
    const rows = this.db.prepare("SELECT state, COUNT(*) AS n FROM runs GROUP BY state").all();
    for (const { state, n } of rows as { state: RunPhase; n: number }[]) counts[state] = Number(n);
    return counts;
  }

  startRun(runId: string): RunState {
    return this.transition(runId, "running", ["scheduled"]);
  }

  suspendRun(runId: string): RunState {
    return this.transition(runId, "suspended");
  }

  drainRun(runId: string): RunState {
    return this.transition(runId, "draining");
  }

  crashRun(runId: string): RunState {
    return this.transition(runId, "crashed");
  }

  /** Continues a suspended or crashed run. The token works once. */
  resumeRun(runId: string, token: string): RunState {
    return inTransaction(this.db, () => {
      const run = this.requireRun(runId);
      const expected = Buffer.from(run.resume_token ?? "");
      const given = Buffer.from(token);
      if (expected.length === 0 || expected.length !== given.length || !timingSafeEqual(expected, given)) {
        throw new StoreError("invalid_token", "The resume token does not match");
      }
      return this.transition(runId, "running", ["suspended", "crashed"]);
    });
  }

  /** After a restart no provider is alive, so active runs were interrupted. */
  recoverInterruptedRuns(): string[] {
    return inTransaction(this.db, () => {
      const rows = this.db.prepare(
        "SELECT run_id, state FROM runs WHERE state IN ('scheduled','running','draining') ORDER BY run_id",
      ).all() as { run_id: string; state: RunPhase }[];
      for (const { run_id, state } of rows) {
        // Older versions could leave a scheduled row without a token.
        if (state === "scheduled") this.startRun(run_id);
        this.crashRun(run_id);
      }
      return rows.map(({ run_id }) => run_id);
    });
  }

  applySpend(runId: string, source: string, seq: number, usd: number): { applied: boolean } {
    if (!Number.isFinite(usd) || usd < 0) throw new RangeError("Spend must be a non-negative number");
    return this.applyOnce(runId, source, seq, () => {
      this.db.prepare("UPDATE runs SET spent_usd = spent_usd + ? WHERE run_id = ?").run(usd, runId);
    });
  }

  /**
   * Closes the run and computes its balances in one transaction. Every evidence
   * id that a finding or a coverage entry names must be stored by then.
   */
  completeRun(runId: string): RunState {
    return inTransaction(this.db, () => {
      this.requireTransition(runId, "completed");
      this.requireEvidence(runId);
      const { spent_usd: spent } = this.db.prepare("SELECT spent_usd FROM runs WHERE run_id = ?").get(runId) as RunRow;
      const balances = {
        findings: this.count("SELECT COUNT(*) AS n FROM findings WHERE run_id = ?", runId),
        evidence: this.count("SELECT COUNT(*) AS n FROM evidence WHERE run_id = ?", runId),
        coverage: this.coverageSummary(runId).counts,
        spent_usd: spent,
      };
      this.db
        .prepare(
          `UPDATE runs SET state = 'completed', resume_token = NULL, final_balances = ?, updated_at = ? WHERE run_id = ?`,
        )
        .run(JSON.stringify(balances), this.clock(), runId);
      return this.requireRun(runId);
    });
  }

  // --- provider records

  /** Last durable seq of a provider: pass it as `resume_from_seq`. */
  cursor(runId: string, source: string): number {
    const row = this.db.prepare("SELECT last_seq FROM run_cursors WHERE run_id = ? AND source = ?").get(runId, source);
    return Number((row as { last_seq: number } | undefined)?.last_seq ?? 0);
  }

  /**
   * Applies one provider record exactly once. The record, the cursor and the
   * run ordinal commit together, so a crash can neither lose nor repeat it.
   * With `frameLimit` the record also counts against the run, in the same
   * transaction: a record beyond the limit is refused and leaves no trace.
   */
  applyProviderRecord(
    runId: string,
    source: string,
    seq: number,
    record: ProviderRecord,
    { frameLimit, stepId, claim, legacyRef }: {
      claim?: PlanClaim | undefined;
      frameLimit?: number | undefined;
      stepId?: string | undefined;
      legacyRef?: string | undefined;
    } = {},
  ): { applied: boolean } {
    const apply = () => this.applyOnce(runId, source, seq, () => {
      if (frameLimit !== undefined && !this.countFrame(runId, frameLimit)) {
        throw new StoreError("record_limit", `Run ${runId} has used its record limit`);
      }
      this.writeProviderRecord(runId, source, record);
      if (record.kind === "coverage" && stepId !== undefined) {
        const { coverage_ref: ref, status } = record.coverage;
        if (!ref.startsWith("module:fact:")) {
          if (legacyRef !== undefined && legacyRef !== ref) {
            this.replaceLegacyGap(runId, source, stepId, sanitizeField(legacyRef, 2048));
          }
          // Keep the hash format used by pre-migration progress records.
          const hash = sha256Hex(sanitizeField(ref, 2048)).slice(0, 16);
          const sql = status === "no_data" || status === "not_supported"
            ? "INSERT OR IGNORE INTO step_gaps VALUES (?, ?, ?)"
            : "DELETE FROM step_gaps WHERE run_id = ? AND step_id = ? AND ref_hash = ?";
          this.db.prepare(sql).run(runId, stepId, hash);
        }
      }
      const ids = record.kind === "finding" ? record.finding.evidence_ids
        : record.kind === "coverage" && record.coverage.evidence_id !== null ? [record.coverage.evidence_id] : [];
      for (const id of ids) {
        this.db.prepare("INSERT INTO evidence_steps VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")
          .run(runId, id, source, record.kind, stepId ?? "");
      }
    });
    return claim ? this.withClaim(runId, claim, apply) : apply();
  }

  /** Only a migrated gap owned by this step can retire an old reference.
   * If two legacy steps shared it, wait for the other one to report too. */
  private replaceLegacyGap(runId: string, source: string, stepId: string, ref: string): void {
    const hash = sha256Hex(ref).slice(0, 16);
    const { changes } = this.db.prepare(
      "DELETE FROM step_gaps WHERE run_id = ? AND step_id = ? AND ref_hash = ?",
    ).run(runId, stepId, hash);
    if (!changes) return;
    this.db.prepare(
      `INSERT OR IGNORE INTO superseded_coverage (ordinal)
       SELECT ordinal FROM coverage_ledger AS entry
       WHERE run_id = ? AND source = ? AND coverage_ref = ? AND status IN ('no_data', 'not_supported')
         AND ${LATEST}
         AND NOT EXISTS (SELECT 1 FROM step_gaps WHERE run_id = ? AND ref_hash = ?)`,
    ).run(runId, source, ref, runId, hash);
  }

  /** A single open gap is enough to withhold facts and block dependencies. */
  stepGaps(runId: string, stepId: string): string[] {
    const rows = this.db.prepare(
      "SELECT ref_hash FROM step_gaps WHERE run_id = ? AND step_id = ? LIMIT 1",
    ).all(runId, stepId) as { ref_hash: string }[];
    return rows.map(row => row.ref_hash);
  }

  private applyOnce(runId: string, source: string, seq: number, write: () => void): { applied: boolean } {
    if (!Number.isSafeInteger(seq) || seq < 1) throw new RangeError("seq must be a positive integer");
    requireSanitized(source, "source");
    return inTransaction(this.db, () => {
      this.requireActive(runId);
      if (seq <= this.cursor(runId, source)) return { applied: false };
      write();
      this.db
        .prepare(
          `INSERT INTO run_cursors (run_id, source, last_seq) VALUES (?, ?, ?)
           ON CONFLICT (run_id, source) DO UPDATE SET last_seq = excluded.last_seq`,
        )
        .run(runId, source, seq);
      this.db
        .prepare("UPDATE runs SET last_seq = last_seq + 1, updated_at = ? WHERE run_id = ?")
        .run(this.clock(), runId);
      return { applied: true };
    });
  }

  private writeProviderRecord(runId: string, source: string, record: ProviderRecord): void {
    const inner =
      record.kind === "evidence" ? record.evidence : record.kind === "finding" ? record.finding : record.coverage;
    if (inner.run_id !== runId) throw new StoreError("trust_violation", "The record belongs to another run");
    switch (record.kind) {
      case "evidence":
        this.insertEvidence(record.evidence);
        return;
      case "finding":
        if (record.finding.status === "reproduced") {
          throw new StoreError("trust_violation", "Only the core re-executor can mark a finding as reproduced");
        }
        if (record.finding.refuted_by !== null && record.finding.refuted_by.kind !== "llm") {
          throw new StoreError("trust_violation", "A provider cannot speak for a human or a deterministic check");
        }
        this.upsertFinding(record.finding);
        for (const id of record.finding.evidence_ids) {
          this.db.prepare(
            "INSERT INTO finding_evidence_sources VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
          ).run(runId, id, source);
        }
        return;
      case "coverage":
        if (record.coverage.source !== source) {
          throw new StoreError("trust_violation", "A provider can only report its own coverage");
        }
        this.insertCoverage(record.coverage);
    }
  }

  private insertEvidence(record: EvidenceRecord): void {
    const clean = cleanEvidence(record);
    const document = canonicalJson(clean);
    const existing = this.db
      .prepare("SELECT document FROM evidence WHERE run_id = ? AND evidence_id = ?")
      .get(clean.run_id, clean.evidence_id) as { document: string } | undefined;
    if (existing !== undefined) {
      if (existing.document === document) return;
      throw new StoreError("conflict", `Evidence ${clean.evidence_id} already exists with other content`);
    }
    this.db
      .prepare("INSERT INTO evidence (run_id, evidence_id, redacted_sha256, captured_at, document) VALUES (?, ?, ?, ?, ?)")
      .run(clean.run_id, clean.evidence_id, clean.redacted_sha256, clean.captured_at, document);
  }

  private upsertFinding(finding: Finding): Finding {
    const clean = cleanFinding(finding);
    const existing = this.getFinding(clean.run_id, clean.finding_id);
    const next = existing === null ? clean : parseContract("finding", mergeFinding(existing, clean));
    this.db
      .prepare(
        `INSERT INTO findings (run_id, finding_id, dedup_key, severity, status, refuted_by_kind, updated_at, document)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (run_id, finding_id) DO UPDATE SET severity = excluded.severity, status = excluded.status,
           refuted_by_kind = excluded.refuted_by_kind, updated_at = excluded.updated_at, document = excluded.document`,
      )
      .run(
        next.run_id,
        next.finding_id,
        next.dedup_key,
        next.severity,
        next.status,
        next.refuted_by?.kind ?? null,
        next.updated_at,
        canonicalJson(next),
      );
    return next;
  }

  private insertCoverage(entry: CoverageEntry): void {
    const clean = cleanCoverage(entry);
    const document = canonicalJson(clean);
    this.db
      .prepare(
        `INSERT INTO coverage_ledger (run_id, entry_sha256, source, coverage_ref, status, llm_status, ts, document)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (run_id, entry_sha256) DO NOTHING`,
      )
      .run(
        clean.run_id,
        sha256Hex(document),
        clean.source,
        clean.coverage_ref,
        clean.status,
        clean.llm_status,
        clean.ts,
        document,
      );
  }

  // --- core decisions: never reachable from a provider

  /** Called by the deterministic re-executor. The proof must already be stored. */
  recordReproduction(runId: string, findingId: string, proof: { version: string; evidence_id: string }): Finding {
    return this.decide(runId, findingId, (finding, now) => {
      if (this.getEvidence(runId, proof.evidence_id) === null) {
        throw new StoreError("not_found", `Evidence ${proof.evidence_id} is not stored`);
      }
      return {
        ...finding,
        status: "reproduced",
        refuted_by: null,
        reproduced_by: { kind: "deterministic_reexecutor", ...proof, ts: now },
        evidence_ids: [...new Set([...finding.evidence_ids, proof.evidence_id])],
      };
    });
  }

  /** The only way to hide a finding: a human or a deterministic check. */
  recordRefutation(
    runId: string,
    findingId: string,
    decision: { kind: "human" | "deterministic_check"; actor: string; reason: string },
  ): Finding {
    if (decision.kind !== "human" && decision.kind !== "deterministic_check") {
      throw new StoreError("trust_violation", "Only a human or a deterministic check can hide a finding");
    }
    return this.decide(runId, findingId, (finding, now) => ({
      ...finding,
      status: "refuted",
      reproduced_by: null,
      refuted_by: { ...decision, ts: now },
    }));
  }

  private decide(runId: string, findingId: string, change: (finding: Finding, now: string) => Finding): Finding {
    return inTransaction(this.db, () => {
      const finding = this.getFinding(runId, findingId);
      if (finding === null) throw new StoreError("not_found", `Finding ${findingId} does not exist in ${runId}`);
      const now = this.clock();
      return this.upsertFinding({ ...change(finding, now), updated_at: now });
    });
  }

  // --- reads

  getFinding(runId: string, findingId: string): Finding | null {
    const row = this.db.prepare("SELECT document FROM findings WHERE run_id = ? AND finding_id = ?").get(runId, findingId);
    return row === undefined ? null : (JSON.parse((row as { document: string }).document) as Finding);
  }

  /** Hidden findings are left out unless requested, and they are always counted. */
  listFindings(runId: string, options: FindingFilter = {}): { items: Finding[]; hidden: number } {
    const severity = options.severity ?? null;
    const status = options.status ?? null;
    const rows = this.db
      .prepare(
        `SELECT document FROM findings WHERE run_id = ? AND (hidden = 0 OR ? = 1)
           AND (? IS NULL OR severity = ?) AND (? IS NULL OR status = ?)
         ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
           finding_id LIMIT ? OFFSET ?`,
      )
      .all(runId, options.includeHidden === true ? 1 : 0, severity, severity, status, status, ...page(options)) as {
      document: string;
    }[];
    return {
      items: rows.map((row) => JSON.parse(row.document) as Finding),
      hidden: this.count("SELECT COUNT(*) AS n FROM findings WHERE run_id = ? AND hidden = 1", runId),
    };
  }

  getEvidence(runId: string, evidenceId: string): EvidenceRecord | null {
    const row = this.db.prepare("SELECT document FROM evidence WHERE run_id = ? AND evidence_id = ?").get(runId, evidenceId);
    return row === undefined ? null : (JSON.parse((row as { document: string }).document) as EvidenceRecord);
  }

  /** Newest first. `latest` keeps only the current entry of every reference. */
  listCoverage(runId: string, options: Page & { latest?: boolean } = {}): CoverageEntry[] {
    const rows = this.db
      .prepare(
        `SELECT document FROM coverage_ledger AS entry WHERE run_id = ? AND (? = 0 OR ${LATEST})
         ORDER BY ordinal DESC LIMIT ? OFFSET ?`,
      )
      .all(runId, options.latest === true ? 1 : 0, ...page(options)) as { document: string }[];
    return rows.map((row) => JSON.parse(row.document) as CoverageEntry);
  }

  /** Current status of one reference of one source. */
  coverageStatus(runId: string, source: string, coverageRef: string): CoverageStatus | null {
    const row = this.db
      .prepare(
        `SELECT status FROM coverage_ledger AS entry WHERE run_id = ? AND source = ? AND coverage_ref = ?
         AND ${LATEST}`,
      )
      .get(runId, source, coverageRef) as { status: CoverageStatus } | undefined;
    return row?.status ?? null;
  }

  coverageEntriesOf(runId: string, source: string): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS n FROM coverage_ledger WHERE run_id = ? AND source = ?")
      .get(runId, source) as { n: number };
    return Number(row.n);
  }

  coverageBreakdown(runId: string): CoverageBreakdown {
    const breakdown: CoverageBreakdown = { llm: {}, guarantee_levels: {} };
    const llm = this.db
      .prepare(
        `SELECT llm_status AS name, COUNT(*) AS n FROM coverage_ledger
         WHERE run_id = ? AND llm_status IS NOT NULL GROUP BY llm_status`,
      )
      .all(runId) as { name: LlmStatus; n: number }[];
    for (const { name, n } of llm) breakdown.llm[name] = Number(n);
    const levels = this.db
      .prepare(
        `SELECT json_extract(document, '$.guarantee_level') AS name, COUNT(*) AS n FROM coverage_ledger AS entry
         WHERE run_id = ? AND ${LATEST} GROUP BY name`,
      )
      .all(runId) as { name: GuaranteeLevel; n: number }[];
    for (const { name, n } of levels) breakdown.guarantee_levels[name] = Number(n);
    return breakdown;
  }

  /** Derives the verdict from the ledger instead of trusting a summary. */
  coverageSummary(runId: string): CoverageSummary {
    const counts: CoverageBalances = { pass: 0, fail: 0, no_data: 0, not_supported: 0 };
    const rows = this.db
      .prepare(
        `SELECT status, COUNT(*) AS n FROM coverage_ledger AS entry WHERE run_id = ? AND ${LATEST} GROUP BY status`,
      )
      .all(runId) as { status: keyof CoverageBalances; n: number }[];
    for (const row of rows) counts[row.status] = Number(row.n);
    const visible = this.count("SELECT COUNT(*) AS n FROM findings WHERE run_id = ? AND hidden = 0", runId);
    const total = counts.pass + counts.fail + counts.no_data + counts.not_supported;
    let verdict: CoverageSummary["verdict"] = "clean";
    if (visible > 0 || counts.fail > 0) verdict = "findings";
    else if (total === 0) verdict = "no_coverage";
    else if (counts.pass !== total || this.getRun(runId)?.state !== "completed") verdict = "incomplete";
    return { counts, verdict };
  }

  countFindings(runId: string): { open: number; hidden: number } {
    return {
      open: this.count("SELECT COUNT(*) AS n FROM findings WHERE run_id = ? AND hidden = 0", runId),
      hidden: this.count("SELECT COUNT(*) AS n FROM findings WHERE run_id = ? AND hidden = 1", runId),
    };
  }

  spent(runId: string): number {
    const row = this.db.prepare("SELECT spent_usd FROM runs WHERE run_id = ?").get(runId);
    return (row as { spent_usd: number } | undefined)?.spent_usd ?? 0;
  }

  // --- orchestrator state and journal

  createPlan(runId: string, planSha256: string, progress: unknown): void {
    requireSanitized(progress, "progress");
    this.db
      .prepare("INSERT INTO run_plans (run_id, plan_sha256, progress) VALUES (?, ?, ?)")
      .run(runId, planSha256, canonicalJson(progress));
  }

  /** Counts one record or progress frame. False, and nothing counted, at the limit. */
  countFrame(runId: string, limit: number): boolean {
    const { changes } = this.db
      .prepare("UPDATE run_plans SET frames = frames + 1 WHERE run_id = ? AND frames < ?")
      .run(runId, limit);
    return Number(changes) === 1;
  }

  /**
   * Takes the plan of a run for one executor and returns the new revision. An
   * executor that holds an older one finds that out before its next step.
   */
  claimPlan(runId: string, planSha256: string): number {
    return inTransaction(this.db, () => {
      const { changes } = this.db
        .prepare("UPDATE run_plans SET plan_revision = plan_revision + 1 WHERE run_id = ? AND plan_sha256 = ?")
        .run(runId, planSha256);
      if (Number(changes) !== 1) throw new StoreError("conflict", `Run ${runId} has another plan`);
      return this.getPlan(runId)!.plan_revision;
    });
  }

  getPlan(runId: string): {
    plan_sha256: string;
    plan_revision: number;
    progress: unknown;
    events_dropped: number;
    frames: number;
  } | null {
    const row = this.db
      .prepare("SELECT plan_sha256, plan_revision, progress, events_dropped, frames FROM run_plans WHERE run_id = ?")
      .get(runId) as
      | { plan_sha256: string; plan_revision: number; progress: string; events_dropped: number; frames: number }
      | undefined;
    if (row === undefined) return null;
    return {
      plan_sha256: row.plan_sha256,
      plan_revision: Number(row.plan_revision),
      progress: JSON.parse(row.progress) as unknown,
      events_dropped: Number(row.events_dropped),
      frames: Number(row.frames),
    };
  }

  saveProgress(runId: string, progress: unknown): void {
    requireSanitized(progress, "progress");
    this.db.prepare("UPDATE run_plans SET progress = ? WHERE run_id = ?").run(canonicalJson(progress), runId);
  }

  /**
   * Adds one event. An event with a `key` that is already stored is dropped, so
   * a provider that repeats itself after a resume adds nothing.
   */
  appendEvent(runId: string, event: Omit<RunEvent, "ts">, key?: string): void {
    const detail = event.detail === null ? null : sanitizeField(event.detail, 512);
    const clean = { ...event, detail };
    requireSanitized(clean, "event");
    inTransaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO run_events (run_id, type, source, span_id, detail, ts, dedup_key)
           VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (run_id, dedup_key) DO NOTHING`,
        )
        .run(
          runId,
          clean.type,
          clean.source,
          clean.span_id,
          clean.detail,
          this.clock(),
          key ?? randomBytes(16).toString("hex"),
        );
      const { changes } = this.db
        .prepare(
          `DELETE FROM run_events WHERE run_id = ? AND ordinal <= (
             SELECT ordinal FROM run_events WHERE run_id = ? ORDER BY ordinal DESC LIMIT 1 OFFSET ${MAX_RUN_EVENTS}
           )`,
        )
        .run(runId, runId);
      if (Number(changes) > 0) {
        this.db
          .prepare("UPDATE run_plans SET events_dropped = events_dropped + ? WHERE run_id = ?")
          .run(Number(changes), runId);
      }
    });
  }

  /** The newest events, oldest first. */
  listEvents(runId: string, limit = 50): RunEvent[] {
    const rows = this.db
      .prepare(
        `SELECT type, source, span_id, detail, ts FROM run_events WHERE run_id = ? ORDER BY ordinal DESC LIMIT ?`,
      )
      .all(runId, Math.min(Math.max(Math.trunc(limit) || 1, 1), MAX_RUN_EVENTS)) as RunEvent[];
    return rows.reverse().map((row) => ({ ...row }));
  }

  // --- internals

  private count(sql: string, runId: string): number {
    return Number((this.db.prepare(sql).get(runId) as { n: number }).n);
  }

  // Keep the full set of responsible steps even when the diagnostic is abbreviated.
  // Legacy finding references may have no known source.
  missingEvidence(runId: string): { source: string | null; step_id: string | null; evidence_id: string }[] {
    return this.db.prepare(
      `${MISSING_REFS} SELECT source, step_id, MIN(evidence_id) AS evidence_id FROM missing GROUP BY source, step_id ORDER BY evidence_id`,
    ).all({ run: runId }) as { source: string | null; step_id: string | null; evidence_id: string }[];
  }

  private requireEvidence(runId: string): void {
    const sources = this.missingEvidence(runId).flatMap(({ source }) => (source === null ? [] : [source]));
    // Listed by id, not by source: several sources may name the same record.
    const ids = this.db
      .prepare(`${MISSING_REFS} SELECT DISTINCT evidence_id FROM missing ORDER BY evidence_id`)
      .all({ run: runId }) as { evidence_id: string }[];
    if (ids.length === 0) return;
    const shown = ids.slice(0, MAX_LISTED_MISSING).map((row) => row.evidence_id).join(", ");
    const more = ids.length > MAX_LISTED_MISSING ? ` and ${ids.length - MAX_LISTED_MISSING} more` : "";
    throw new StoreError("missing_evidence", `Run ${runId} refers to evidence that is not stored: ${shown}${more}`, sources);
  }

  private toRun({ spent_usd: _spent, final_balances: balances, ...row }: RunRow): RunState {
    return parseContract("run-state", {
      schema_version: SCHEMA_VERSION,
      ...row,
      final_balances: balances === null ? null : JSON.parse(balances),
    });
  }

  private requireRun(runId: string): RunState {
    const run = this.getRun(runId);
    if (run === null) throw new StoreError("not_found", `Run ${sanitizeBeforeHash(runId).slice(0, 80)} does not exist`);
    return run;
  }

  private requireActive(runId: string): void {
    const { state } = this.requireRun(runId);
    if (!ACTIVE.includes(state)) throw new StoreError("invalid_state", `Run ${runId} is ${state}`);
  }

  private requireTransition(runId: string, next: RunPhase, from?: readonly RunPhase[]): void {
    const { state } = this.requireRun(runId);
    if (!TRANSITIONS[state].includes(next) || (from !== undefined && !from.includes(state))) {
      throw new StoreError("invalid_state", `Run ${runId} cannot go from ${state} to ${next}`);
    }
  }

  /** Every entry into `running` issues a fresh token; other states keep it. */
  private transition(runId: string, next: RunPhase, from?: readonly RunPhase[]): RunState {
    return inTransaction(this.db, () => {
      this.requireTransition(runId, next, from);
      const token = next === "running" ? `rt_${randomBytes(32).toString("hex")}` : null;
      this.db
        .prepare("UPDATE runs SET state = ?, resume_token = COALESCE(?, resume_token), updated_at = ? WHERE run_id = ?")
        .run(next, token, this.clock(), runId);
      return this.requireRun(runId);
    });
  }
}
