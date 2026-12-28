import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { CoverageEntry, EvidenceRecord, Finding } from "../contracts/index";
import { RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { assess, buildReport, renderReport } from "./report";
import { candidate, fixture } from "./testing";

const RUN = "run_00000000demo";
let directory: string;
let db: Database.Database;
let store: RedlineStore;
let seq: number;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-report-"));
  db = openTestDatabase(join(directory, "data.db"));
  store = RedlineStore.open(db, migrateTestDatabase);
  store.createRun({ run_id: RUN, target_id: "demo-shop", code_revision: "0123456", token_budget_usd: 1 });
  store.startRun(RUN);
  seq = 0;
});

afterEach(() => {
  db.close();
  rmSync(directory, { recursive: true, force: true });
});

const apply = (record: Parameters<RedlineStore["applyProviderRecord"]>[3]) =>
  store.applyProviderRecord(RUN, "probe", (seq += 1), record);

function cover(status: CoverageEntry["status"], ref = "route:/orders", llm: CoverageEntry["llm_status"] = null): void {
  apply({
    kind: "coverage",
    coverage: {
      ...fixture<CoverageEntry>("coverage-ledger.valid.pass"),
      source: "probe",
      coverage_ref: ref,
      status,
      llm_status: llm,
      reason: status === "pass" ? null : "Synthetic gap | with `pipe`",
      evidence_id: null,
    },
  });
}

const addEvidence = () => apply({ kind: "evidence", evidence: fixture<EvidenceRecord>("evidence-record.valid.http-exchange") });
const addFinding = (location: string, extra: Partial<Finding> = {}) =>
  apply({ kind: "finding", finding: { ...(candidate(location) as Finding), ...extra } });

const report = () => buildReport(store, RUN)!;
const markdown = () => renderReport(report(), "markdown");
const sarif = () => (JSON.parse(renderReport(report(), "sarif")) as { version: string; runs: any[] }).runs[0];

describe("verdict", () => {
  it("is clean only for a completed run with passing coverage", () => {
    cover("pass");
    expect(assess(store, RUN)).toMatchObject({ verdict: "incomplete", clean: false, open_findings: null });
    expect(markdown()).toContain("not evidence that there are none");
    expect(markdown()).not.toContain("Open findings");
    store.completeRun(RUN);
    expect(assess(store, RUN)).toMatchObject({ verdict: "clean", clean: true, complete: true, open_findings: 0 });
    expect(markdown()).toContain("Open findings: 0");
    expect(sarif().invocations[0].executionSuccessful).toBe(true);
  });

  it.each(["no_data", "not_supported"] as const)("is never clean with %s", (status) => {
    cover("pass");
    cover(status, "module:other");
    store.completeRun(RUN);
    expect(assess(store, RUN)).toMatchObject({ clean: false, complete: false, open_findings: null });
    expect(markdown()).not.toContain("Clean:");
    expect(markdown()).not.toContain("Open findings");
    const run = sarif();
    expect(run.results).toEqual([]);
    expect(run.invocations[0].executionSuccessful).toBe(false);
    expect(run.invocations[0].toolExecutionNotifications[0].message.text).toMatch(/not a clean result/);
    expect(run.properties.clean).toBe(false);
  });

  it("is never clean without a ledger", () => {
    store.completeRun(RUN);
    expect(assess(store, RUN)).toMatchObject({ verdict: "no_coverage", clean: false, open_findings: null });
  });
});

describe("exporters", () => {
  beforeEach(() => {
    addEvidence();
    cover("fail", "route:/orders", "REFUSE");
    addFinding("src/orders.py:12", { severity: "critical" });
    addFinding("GET /disputed", {
      status: "refuted",
      refuted_by: { kind: "llm", actor: "model", reason: "Looks random", ts: "2026-01-15T10:05:00Z" },
    });
    addFinding("GET /closed", { severity: "low" });
    const closed = store.listFindings(RUN, { severity: "low" }).items[0]!;
    store.recordRefutation(RUN, closed.finding_id, { kind: "human", actor: "reviewer", reason: "Test account" });
    store.completeRun(RUN);
  });

  it("writes SARIF 2.1.0 that suppresses only what a person or a check closed", () => {
    const run = sarif();
    expect(run.tool.driver).toMatchObject({ name: "OXI Redline", rules: [{ id: "idor" }] });
    const byLocation = Object.fromEntries(
      run.results.map((result: any) => [result.locations[0].logicalLocations[0].fullyQualifiedName, result]),
    );
    const open = byLocation["shop.example.com src/orders.py:12"];
    expect(open).toMatchObject({ level: "error", ruleIndex: 0, suppressions: [] });
    expect(open.locations[0].physicalLocation).toEqual({
      artifactLocation: { uri: "src/orders.py" },
      region: { startLine: 12 },
    });
    const disputed = byLocation["shop.example.com GET /disputed"];
    expect(disputed).toMatchObject({ suppressions: [], properties: { status: "refuted", refutedBy: "llm" } });
    expect(byLocation["shop.example.com GET /closed"]).toMatchObject({
      level: "note",
      suppressions: [{ kind: "external", justification: "Test account" }],
    });
    expect(run.properties).toMatchObject({ verdict: "findings", modelOutcomes: { REFUSE: 1 } });
  });

  it("writes one JSON object per line without raw hashes, paths or tokens", () => {
    const text = renderReport(report(), "jsonl");
    const lines = text.trimEnd().split("\n").map((line) => JSON.parse(line) as { type: string });
    expect(lines.map((line) => line.type)).toEqual([
      "run",
      "coverage",
      "finding",
      "finding",
      "finding",
      "evidence",
      "summary",
    ]);
    expect(text).not.toContain("raw_sha256");
    expect(text).not.toContain("full_artifact_ref");
    expect(text).not.toContain("resume_token");
    expect(text).toContain("redacted_sha256");
  });

  it("shows disputed findings and their sanitized evidence in Markdown", () => {
    const text = markdown();
    expect(text).toContain("Disputed by a model, still open: `Looks random`");
    expect(text).toContain("Refuted by human: `Test account`");
    expect(text).toContain("Authorization: [REDACTED:header]");
    expect(text).toContain("| fail | `route:/orders` | `probe` | `` Synthetic gap \\| with `pipe` `` |");
  });
});

describe("untrusted text", () => {
  it("stays inert in Markdown", () => {
    addEvidence();
    addFinding("GET /x", { title: "``<img src=x onerror=alert(1)> [click](javascript:alert(1))`" });
    const text = markdown();
    const heading = text.split("\n").find((line) => line.startsWith("### "))!;
    expect(heading).toContain("``` ``<img src=x onerror=alert(1)> [click](javascript:alert(1))` ```");
  });

  it("has no report for an unknown run", () => {
    expect(buildReport(store, "run_missing0")).toBeNull();
  });
});
