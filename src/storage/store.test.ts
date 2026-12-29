import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FIXTURES } from "../contracts/fixtures.generated";
import {
  findingIdentity,
  sha256Hex,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
} from "../contracts/index";
import { MIGRATIONS } from "./migrations";
import { RedlineStore, StoreError } from "./store";
import { migrateTestDatabase, openTestDatabase } from "./testing";

const RUN = "run_00000000demo";
const fixture = <T>(name: string) => structuredClone(FIXTURES.find(([key]) => key === name)![1]) as T;
const evidence = fixture<EvidenceRecord>("evidence-record.valid.http-exchange");
const candidate = fixture<Finding>("finding.valid.candidate");
const llmRefuted = fixture<Finding>("finding.valid.refuted-by-llm");
const pass = { ...fixture<CoverageEntry>("coverage-ledger.valid.pass"), source: "probe-engine" };

let directory: string;
let path: string;
let db: Database.Database;
let store: RedlineStore;
let tick: number;
const clock = () => new Date(Date.UTC(2026, 0, 15, 11, 0, tick++)).toISOString();

function open(): void {
  db = openTestDatabase(path);
  store = RedlineStore.open(db, migrateTestDatabase, clock);
}

beforeEach(() => {
  tick = 0;
  directory = mkdtempSync(join(tmpdir(), "redline-store-"));
  path = join(directory, "data.db");
  open();
  store.createRun({ run_id: RUN, target_id: "demo-shop", code_revision: "0123456789abcdef", token_budget_usd: 1 });
});

afterEach(() => {
  db.close();
  rmSync(directory, { recursive: true, force: true });
});

const apply = (seq: number, record: Parameters<RedlineStore["applyProviderRecord"]>[3], source = "probe-engine") =>
  store.applyProviderRecord(RUN, source, seq, record);
const code = (work: () => unknown): string => {
  try {
    work();
  } catch (error) {
    if (error instanceof StoreError) return error.code;
    throw error;
  }
  return "no error";
};

/** The same document with the keys of every object in reverse order. */
function reversed<T>(value: T): T {
  if (Array.isArray(value)) return value.map(reversed) as T;
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).reverse().map(([key, child]) => [key, reversed(child)])) as T;
}

describe("durability", () => {
  it("recovers a legacy scheduled run exactly once", () => {
    expect(store.recoverInterruptedRuns()).toEqual([RUN]);
    expect(store.getRun(RUN)).toMatchObject({ state: "crashed", resume_token: expect.any(String) });
    expect(store.recoverInterruptedRuns()).toEqual([]);
  });

  it("commits spend with its source cursor and skips replay across a restart", () => {
    const token = store.startRun(RUN).resume_token!;
    const charge = (seq: number, source = "probe") => store.applySpend(RUN, source, seq, 0.25);
    charge(1);
    db.close();
    open();
    store.recoverInterruptedRuns();
    store.resumeRun(RUN, token);
    expect(store.cursor(RUN, "probe")).toBe(1);
    charge(1);
    expect(store.spent(RUN)).toBe(0.25);
    charge(2);
    expect(store.spent(RUN)).toBe(0.5);
    charge(1, "other");
    expect(store.spent(RUN)).toBe(0.75);
    db.exec("CREATE TRIGGER reject_cursor BEFORE UPDATE ON run_cursors BEGIN SELECT RAISE(ABORT, 'busy'); END");
    expect(() => charge(3)).toThrow(/busy/);
    expect(store.spent(RUN)).toBe(0.75);
    expect(store.cursor(RUN, "probe")).toBe(2);
  });

  it("runs in WAL mode with fsync on commit", () => {
    expect(db.pragma("journal_mode", { simple: true })).toBe("wal");
    expect(db.pragma("synchronous", { simple: true })).toBe(2);
  });

  it("applies every provider record exactly once", () => {
    store.startRun(RUN);
    expect(apply(1, { kind: "evidence", evidence })).toEqual({ applied: true });
    expect(apply(2, { kind: "finding", finding: candidate })).toEqual({ applied: true });
    expect(apply(1, { kind: "evidence", evidence })).toEqual({ applied: false });
    expect(apply(2, { kind: "finding", finding: candidate })).toEqual({ applied: false });
    expect(store.getRun(RUN)!.last_seq).toBe(2);
    expect(store.cursor(RUN, "probe-engine")).toBe(2);
    expect(store.cursor(RUN, "redline-engine"), "cursors are per provider").toBe(0);
  });

  it("resumes after a crash without duplicates", () => {
    const token = store.startRun(RUN).resume_token!;
    apply(1, { kind: "evidence", evidence });
    apply(2, { kind: "coverage", coverage: pass });
    db.close();

    open();
    expect(store.recoverInterruptedRuns()).toEqual([RUN]);
    expect(store.getRun(RUN)!.state).toBe("crashed");
    expect(code(() => apply(3, { kind: "finding", finding: candidate }))).toBe("invalid_state");
    expect(code(() => store.resumeRun(RUN, `rt_${"0".repeat(64)}`))).toBe("invalid_token");

    const resumed = store.resumeRun(RUN, token);
    expect(resumed.state).toBe("running");
    expect(resumed.resume_token).not.toBe(token);
    expect(store.cursor(RUN, "probe-engine")).toBe(2);
    apply(2, { kind: "coverage", coverage: pass });
    apply(3, { kind: "finding", finding: candidate });
    const done = store.completeRun(RUN);
    expect(done.final_balances).toEqual({
      findings: 1,
      evidence: 1,
      coverage: { pass: 1, fail: 0, no_data: 0, not_supported: 0 },
      spent_usd: 0,
    });
    expect(done.resume_token).toBeNull();
    expect(code(() => store.resumeRun(RUN, token))).toBe("invalid_token");
  });

  it("rolls the cursor back together with a refused record", () => {
    store.startRun(RUN);
    expect(() => apply(1, { kind: "evidence", evidence: { ...evidence, evidence_id: "bad" } })).toThrow();
    expect(store.cursor(RUN, "probe-engine")).toBe(0);
    expect(store.getRun(RUN)!.last_seq).toBe(0);
  });

  it("does not complete a run that names missing evidence", () => {
    store.startRun(RUN);
    apply(1, { kind: "finding", finding: candidate });
    expect(code(() => store.completeRun(RUN))).toBe("missing_evidence");
    expect(store.getRun(RUN)).toMatchObject({ state: "running", final_balances: null });
    apply(2, { kind: "evidence", evidence });
    apply(3, { kind: "coverage", coverage: { ...pass, evidence_id: "evd_00000099" } });
    expect(() => store.completeRun(RUN)).toThrow(/not stored: evd_00000099$/);

    // The same id in another run does not count.
    const other = "run_11111111demo";
    store.createRun({ run_id: other, target_id: "demo-shop", code_revision: "0123456", token_budget_usd: 0 });
    store.startRun(other);
    const foreign = { ...evidence, run_id: other, evidence_id: "evd_00000099" };
    store.applyProviderRecord(other, "probe-engine", 1, { kind: "evidence", evidence: foreign });
    expect(code(() => store.completeRun(RUN))).toBe("missing_evidence");
    apply(4, { kind: "evidence", evidence: { ...evidence, evidence_id: "evd_00000099" } });
    expect(store.completeRun(RUN).state).toBe("completed");
  });

  it("abbreviates a long list of missing evidence and names a shared id once", () => {
    store.startRun(RUN);
    const ids = Array.from({ length: 12 }, (_, index) => `evd_000000${String(index).padStart(2, "0")}`);
    apply(1, { kind: "finding", finding: { ...candidate, evidence_ids: ids } });
    // A second provider names one of them as well.
    apply(1, { kind: "finding", finding: { ...candidate, evidence_ids: [ids[0]!] } }, "other-probe");
    let failure: StoreError | undefined;
    try {
      store.completeRun(RUN);
    } catch (error) {
      failure = error as StoreError;
    }
    expect(failure!.message).toMatch(new RegExp(`not stored: ${ids.slice(0, 5).join(", ")} and 7 more$`));
    expect([...failure!.sources].sort()).toEqual(["other-probe", "probe-engine"]);
  });

  it("allows only defined state transitions", () => {
    expect(code(() => store.completeRun(RUN))).toBe("invalid_state");
    store.startRun(RUN);
    expect(code(() => store.startRun(RUN))).toBe("invalid_state");
    store.drainRun(RUN);
    store.completeRun(RUN);
    for (const change of ["startRun", "suspendRun", "drainRun", "crashRun"] as const) {
      expect(code(() => store[change](RUN)), change).toBe("invalid_state");
    }
    const again = { run_id: RUN, target_id: "x", code_revision: "0123456", token_budget_usd: 0 };
    expect(code(() => store.createRun(again))).toBe("conflict");
  });
});

describe("findings", () => {
  const row = () => store.getFinding(RUN, candidate.finding_id)!;

  beforeEach(() => {
    store.startRun(RUN);
    apply(1, { kind: "evidence", evidence });
  });

  it.each([
    ["00Z", "00.900Z", "00.900Z"],
    ["00.900Z", "00Z", "00.900Z"],
    ["00.9Z", "00.900000001Z", "00.900000001Z"],
  ])("merges %s and %s by instant", (first, second, latest) => {
    const at = (suffix: string) => "2026-01-15T10:00:" + suffix;
    [first, second].forEach((time, index) => {
      apply(index + 2, { kind: "finding", finding: { ...candidate, created_at: at(time), updated_at: at(time) } });
    });
    expect(row().updated_at).toBe(at(latest));
  });

  it("upserts by content and only accumulates", () => {
    apply(2, { kind: "finding", finding: candidate });
    apply(3, {
      kind: "finding",
      finding: { ...candidate, severity: "low", evidence_ids: ["evd_00000099"], updated_at: "2026-01-15T11:30:00Z" },
    });
    expect(store.listFindings(RUN).items).toHaveLength(1);
    expect(row().evidence_ids).toEqual(["evd_00000001", "evd_00000099"]);
    expect(row().severity, "severity never drops").toBe("high");
    expect(row().created_at).toBe(candidate.created_at);
  });

  it("never hides a finding on the word of a model", () => {
    apply(2, { kind: "finding", finding: llmRefuted });
    const listed = store.listFindings(RUN);
    expect(listed.items.map((item) => item.status)).toEqual(["refuted"]);
    expect(listed.hidden).toBe(0);
    expect(() => db.prepare("UPDATE findings SET hidden = 1").run(), "the column is computed").toThrow();
    const forged = { kind: "llm" as "human", actor: "a", reason: "b" };
    expect(code(() => store.recordRefutation(RUN, candidate.finding_id, forged))).toBe("trust_violation");
  });

  it("hides a finding on a human decision, and counts it", () => {
    apply(2, { kind: "finding", finding: candidate });
    store.recordRefutation(RUN, candidate.finding_id, { kind: "human", actor: "reviewer", reason: "Public by design" });
    expect(store.listFindings(RUN)).toEqual({ items: [], hidden: 1 });
    expect(store.listFindings(RUN, { includeHidden: true }).items).toHaveLength(1);
    apply(3, { kind: "finding", finding: candidate });
    expect(row().status, "a provider cannot reopen it").toBe("refuted");
  });

  it("lets only the core mark a finding as reproduced", () => {
    const forged = fixture<Finding>("finding.valid.reproduced");
    expect(code(() => apply(2, { kind: "finding", finding: forged }))).toBe("trust_violation");
    const human = { ...llmRefuted, refuted_by: { ...llmRefuted.refuted_by!, kind: "human" as const } };
    expect(code(() => apply(2, { kind: "finding", finding: human }))).toBe("trust_violation");

    apply(2, { kind: "finding", finding: candidate });
    const proof = { version: "0.1.0", evidence_id: "evd_00000404" };
    expect(code(() => store.recordReproduction(RUN, candidate.finding_id, proof))).toBe("not_found");
    store.recordReproduction(RUN, candidate.finding_id, { ...proof, evidence_id: evidence.evidence_id });
    expect(row().status).toBe("reproduced");
    apply(3, { kind: "finding", finding: llmRefuted });
    expect(row().status, "a model cannot undo a proof").toBe("reproduced");
    expect(row().refuted_by).toBeNull();
  });

  it("refuses records of another run or provider", () => {
    const foreign = { ...candidate, run_id: "run_11111111demo" };
    expect(code(() => apply(2, { kind: "finding", finding: foreign }))).toBe("trust_violation");
    expect(code(() => apply(1, { kind: "coverage", coverage: pass }, "other-provider"))).toBe("trust_violation");
  });
});

describe("sanitizing on write", () => {
  it("keeps a marker token out of the database file", () => {
    const marker = "MARKERTOKEN0123456789";
    store.startRun(RUN);
    const slice = `Authorization: Bearer ${marker}\nbody`;
    const dirty = { ...evidence, verbatim_slice: slice, slice_end: slice.length, redacted_sha256: sha256Hex(slice) };
    expect(() => apply(1, { kind: "evidence", evidence: dirty })).toThrow(/verbatim_slice is not sanitized/);
    apply(1, {
      kind: "evidence",
      evidence: {
        ...evidence,
        source_version: `1.0 token=${marker}`,
        environment_fingerprint: {
          ...evidence.environment_fingerprint,
          target_revision: `release by ${marker}@example.com`,
        },
        command_argv_sanitized: ["tool", "--api-key", marker],
      },
    });
    const source = {
      attack_class: "idor",
      asset: "shop.example.com",
      location: `/x?token=${marker}`,
      payload: `password=${marker}`,
    };
    const { finding_id, dedup_key } = findingIdentity(source);
    apply(2, {
      kind: "finding",
      finding: {
        ...candidate,
        finding_id,
        dedup_key,
        location: source.location,
        normalized_payload: source.payload,
        title: `Leaked token=${marker}`,
        remediation: `Rotate api_key: ${marker}`,
      },
    });
    apply(3, {
      kind: "coverage",
      coverage: { ...pass, status: "no_data", coverage_ref: `route:/x?token=${marker}`, reason: `secret=${marker}` },
    });

    const stored = store.getEvidence(RUN, evidence.evidence_id)!;
    expect(stored.environment_fingerprint.target_revision).toBe("release by [REDACTED:email]");
    expect(stored.source_version).toBe("1.0 token=[REDACTED:secret]");
    expect(store.getFinding(RUN, finding_id)!.normalized_payload).toBe("password=[REDACTED:secret]");
    const files = () => readdirSync(directory).map((name) => [name, readFileSync(join(directory, name))] as const);
    const wal = files().find(([name]) => name.endsWith("-wal"));
    expect(wal![1].includes("[REDACTED:email]"), "the records are in the WAL").toBe(true);
    for (const [name, bytes] of files()) expect(bytes.includes(marker), name).toBe(false);
    db.pragma("wal_checkpoint(TRUNCATE)");
    for (const [name, bytes] of files()) expect(bytes.includes(marker), name).toBe(false);
  });

  it("refuses metadata that it cannot redact", () => {
    store.startRun(RUN);
    // A path or an id with a marker in it would no longer be a path or an id.
    const key = `sk-${"a".repeat(20)}`;
    const artifact = { ...evidence.full_artifact_ref!, path: `artifacts/${key}.log` };
    expect(code(() => apply(1, { kind: "evidence", evidence: { ...evidence, full_artifact_ref: artifact } }))).toBe(
      "trust_violation",
    );
    expect(code(() => apply(1, { kind: "evidence", evidence }, key))).toBe("trust_violation");
    expect(store.getEvidence(RUN, evidence.evidence_id)).toBeNull();
  });

  it("treats evidence as immutable", () => {
    store.startRun(RUN);
    apply(1, { kind: "evidence", evidence });
    apply(2, { kind: "evidence", evidence });
    const changed = { ...evidence, source_version: "9.9.9" };
    expect(code(() => apply(3, { kind: "evidence", evidence: changed }))).toBe("conflict");
    expect(() => db.prepare("UPDATE evidence SET document = '{}'").run()).toThrow(/immutable/);
  });

  it("recognizes a repeated record whatever the order of its keys", () => {
    store.startRun(RUN);
    apply(1, { kind: "evidence", evidence });
    apply(2, { kind: "evidence", evidence: reversed(evidence) });
    apply(3, { kind: "coverage", coverage: pass });
    apply(4, { kind: "coverage", coverage: reversed(pass) });
    expect(store.listCoverage(RUN)).toHaveLength(1);
    apply(5, { kind: "coverage", coverage: { ...pass, ts: "2026-01-15T10:59:59Z" } });
    expect(store.listCoverage(RUN), "a new observation is a new entry").toHaveLength(2);
    expect(store.cursor(RUN, "probe-engine")).toBe(5);
  });
});

describe("coverage", () => {
  const verdict = () => store.coverageSummary(RUN).verdict;

  it("derives a clean verdict from the ledger only", () => {
    store.startRun(RUN);
    expect(verdict()).toBe("no_coverage");
    const refused = { ...fixture<CoverageEntry>("coverage-ledger.valid.model-refused"), source: "probe-engine" };
    apply(1, { kind: "coverage", coverage: pass });
    expect(verdict(), "the run has not finished").toBe("incomplete");
    apply(2, { kind: "coverage", coverage: refused });
    expect(verdict()).toBe("incomplete");
    apply(3, { kind: "coverage", coverage: { ...refused, status: "pass", llm_status: "OK", reason: null } });
    apply(4, { kind: "evidence", evidence });
    store.completeRun(RUN);
    expect(verdict(), "a later entry supersedes the refusal").toBe("clean");
  });

  it("never calls a crashed or disputed run clean", () => {
    store.startRun(RUN);
    apply(1, { kind: "coverage", coverage: pass });
    store.crashRun(RUN);
    expect(verdict()).toBe("incomplete");
    store.resumeRun(RUN, store.getRun(RUN)!.resume_token!);
    apply(2, { kind: "evidence", evidence });
    apply(3, { kind: "finding", finding: llmRefuted });
    store.completeRun(RUN);
    expect(verdict(), "a model refutation does not make a run clean").toBe("findings");
  });

  it("is append-only", () => {
    store.startRun(RUN);
    apply(1, { kind: "coverage", coverage: pass });
    expect(() => db.prepare("UPDATE coverage_ledger SET status = 'pass'").run()).toThrow(/append-only/);
    expect(() => db.prepare("DELETE FROM coverage_ledger").run()).toThrow(/append-only/);
  });
});

describe("migrations", () => {
  it("opens a database whose run plans have no frame counter yet", () => {
    const old = openTestDatabase(join(directory, "old.db"));
    // The first 13 statements predate the frame counter.
    RedlineStore.open(old, (target, statements) => migrateTestDatabase(target, statements.slice(0, 13)), clock);
    old.exec(`INSERT INTO runs (run_id, target_id, state, code_revision, token_budget_usd, created_at, updated_at)
      VALUES ('run_00000000old0', 'demo-shop', 'scheduled', '0123456', 1, '2026-01-15T10:00:00Z', '2026-01-15T10:00:00Z')`);
    old.exec(`INSERT INTO run_plans (run_id, plan_sha256, progress)
      VALUES ('run_00000000old0', 'digest', '{"frames":3,"steps":[],"stop_reason":null}')`);
    const upgraded = RedlineStore.open(old, migrateTestDatabase, clock);
    expect(upgraded.getPlan("run_00000000old0")!.frames).toBe(3);
    old.close();
  });
});

it("migrates recorded gaps and preserves legacy ownership uncertainty", () => {
  const legacy = openTestDatabase(":memory:");
  try {
    migrateTestDatabase(legacy, MIGRATIONS.slice(0, 17));
    legacy.prepare(`INSERT INTO runs (run_id,target_id,state,code_revision,token_budget_usd,created_at,updated_at)
      VALUES (?, 'demo-shop', 'scheduled', '0123456', 1, ?, ?)`).run(RUN, clock(), clock());
    const progress = { steps: [{ provider: "probe", id: "first", gaps: ["abc"] }] };
    legacy.prepare("INSERT INTO run_plans (run_id, plan_sha256, progress) VALUES (?, ?, ?)")
      .run(RUN, "0".repeat(64), JSON.stringify(progress));
    legacy.prepare("INSERT INTO finding_evidence_sources VALUES (?, ?, ?)").run(RUN, evidence.evidence_id, "probe");
    const migrated = RedlineStore.open(legacy, migrateTestDatabase, clock);
    expect(migrated.stepGaps(RUN, "first")).toEqual(["abc"]);
    expect(legacy.prepare("SELECT source, step_id FROM evidence_steps").get()).toEqual({source:"probe",step_id:""});
  } finally {
    legacy.close();
  }
});

it("retires a shared old reference only after all owning steps replace it", () => {
  store.startRun(RUN);
  const legacyRef = pass.coverage_ref;
  const hash = sha256Hex(legacyRef).slice(0, 16);
  apply(1, { kind: "coverage", coverage: { ...pass, status: "no_data", reason: "interrupted" } });
  for (const step of ["first", "second"]) {
    db.prepare("INSERT INTO step_gaps VALUES (?, ?, ?)").run(RUN, step, hash);
  }
  const replace = (stepId: string, seq: number) =>
    store.applyProviderRecord(
      RUN,
      pass.source,
      seq,
      { kind: "coverage", coverage: { ...pass, coverage_ref: legacyRef + ` [step ${stepId}]` } },
      { stepId, legacyRef },
    );
  replace("other", 2);
  replace("first", 3);
  expect(store.coverageStatus(RUN, pass.source, legacyRef)).toBe("no_data");
  expect(store.stepGaps(RUN, "second")).toEqual([hash]);
  replace("second", 4);
  expect(store.coverageStatus(RUN, pass.source, legacyRef)).toBeNull();
  expect(store.coverageSummary(RUN).counts).toMatchObject({ no_data: 0, pass: 3 });
  expect(store.listCoverage(RUN)).toHaveLength(4);
});
