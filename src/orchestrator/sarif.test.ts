// Both SARIF exporters rest on one core: the same levels, fingerprints and
// suppressions, and a model that disputes a finding never hides it.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { exportSarif210 } from "../audit/sarif";
import { evaluateEmptyGate } from "../audit/testing";
import type { Finding, Severity } from "../contracts/index";
import { RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { reportChunks } from "./report";
import { validateSarif210 } from "./sarif-core";
import { candidate } from "./testing";

const RUN = "run_00000000demo";
const AT = "2026-01-15T10:05:00Z";

const findingAt = (location: string, severity: Severity, extra: Partial<Finding> = {}): Finding => ({
  ...(candidate(location) as Finding),
  run_id: RUN,
  severity,
  ...extra,
});

const findings = [
  findingAt("src/a.py:1", "critical"),
  findingAt("src/b.py:2", "medium", {
    status: "refuted",
    refuted_by: { kind: "llm", actor: "model", reason: "Looks random", ts: AT },
  }),
  findingAt("src/c.py:3", "low", {
    status: "refuted",
    refuted_by: { kind: "human", actor: "reviewer", reason: "Test account", ts: AT },
  }),
  findingAt("src/d.py:4", "high", {
    status: "refuted",
    refuted_by: { kind: "deterministic_check", actor: "probe-engine", reason: "Denied", ts: AT },
  }),
];

function fromStore(): any {
  const directory = mkdtempSync(join(tmpdir(), "redline-sarif-"));
  const db = openTestDatabase(join(directory, "data.db"));
  try {
    const store = RedlineStore.open(db, migrateTestDatabase);
    store.createRun({ run_id: RUN, target_id: "demo-shop", code_revision: "0123456", token_budget_usd: 1 });
    store.startRun(RUN);
    findings.forEach((finding, index) => {
      // A provider may only say what a model said; decisions come from the core.
      const sent = finding.refuted_by?.kind === "llm" ? finding : { ...finding, status: "candidate" as const, refuted_by: null };
      store.applyProviderRecord(RUN, "probe", index + 1, { kind: "finding", finding: sent });
    });
    for (const finding of findings) {
      const decision = finding.refuted_by;
      if (decision === null || decision.kind === "llm") continue;
      store.recordRefutation(RUN, finding.finding_id, { kind: decision.kind, actor: decision.actor, reason: decision.reason });
    }
    return JSON.parse([...reportChunks(store, RUN, "sarif")!].join(""));
  } finally {
    db.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

const fromAudit = (): any => exportSarif210({ findings, baselineDiff: { newFindings: findings, baselinedFindings: [], expiredWaiverFindings: [], resolvedDedupKeys: [] }, gate: evaluateEmptyGate() });

const shared = (log: any) =>
  Object.fromEntries(
    log.runs[0].results.map((result: any) => [
      result.partialFingerprints["redlineFindingId/v1"],
      {
        level: result.level,
        fingerprints: result.partialFingerprints,
        suppressions: result.suppressions,
        llmDisputed: result.properties.llmDisputed,
      },
    ]),
  );

describe("one SARIF core", () => {
  it("gives both exporters the same levels, fingerprints and suppressions", () => {
    const report = fromStore();
    const audit = fromAudit();
    expect(shared(report)).toEqual(shared(audit));
    for (const log of [report, audit]) {
      expect(validateSarif210(log)).toEqual({ ok: true, problems: [] });
    }
  });

  it.each([
    ["report", fromStore],
    ["audit", fromAudit],
  ])("never suppresses what only a model disputed (%s)", (_name, build) => {
    const by = shared(build());
    const [open, disputed, human, checked] = findings.map((finding) => by[finding.finding_id]);
    expect(open).toMatchObject({ level: "error", suppressions: [], llmDisputed: false });
    expect(disputed).toMatchObject({ level: "warning", suppressions: [], llmDisputed: true });
    expect(human.suppressions).toEqual([
      { kind: "external", status: "accepted", justification: "human (reviewer): Test account" },
    ]);
    expect(checked.suppressions).toHaveLength(1);
  });

  it("refuses a suppression of a finding that only a model disputed", () => {
    const log = fromAudit();
    const disputed = log.runs[0].results.find((result: any) => result.properties.llmDisputed);
    disputed.suppressions = [{ kind: "external", status: "accepted", justification: "model said so" }];
    disputed.properties.refutedBy = "llm";
    expect(validateSarif210(log).problems.join("; ")).toMatch(/model/);
  });

  it.each([
    ["an unknown suppression kind", (result: any) => (result.suppressions = [{ kind: "hidden" }])],
    ["a fingerprint that is not a string", (result: any) => (result.partialFingerprints = { "a/v1": 1 })],
  ])("validates %s", (_name, break_) => {
    const log = fromAudit();
    break_(log.runs[0].results[0]);
    expect(validateSarif210(log).ok).toBe(false);
  });
});
