import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ProviderHost } from "../providers/index";
import { RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { BoundedCounter, LoopMonitor } from "./loop";
import { MAX_ACTIVE_RUNS, Orchestrator, readProgress } from "./orchestrator";
import { PlanError, parsePlan, planDigest, requireAuthorizedNow, targetApprovalKey } from "./plan";
import {
  candidate,
  commit,
  currentManifest,
  installProvider,
  isAlive,
  passing,
  planDocument,
  planFor,
  progress,
  sends,
  targetKey,
} from "./testing";
import type { RunPlan } from "./plan";

let directory: string;
let db: Database.Database;
let store: RedlineStore;
let providerKeys: Set<string>;
let targets: Set<string>;
let host: ProviderHost;
let orchestrator: Orchestrator;
let changes: number;
const onError = vi.fn();

beforeEach(() => {
  onError.mockClear();
  directory = mkdtempSync(join(tmpdir(), "redline-orch-"));
  db = openTestDatabase(join(directory, "data.db"));
  store = RedlineStore.open(db, migrateTestDatabase);
  providerKeys = new Set();
  targets = new Set();
  changes = 0;
  host = new ProviderHost({
    directory: join(directory, "providers.d"),
    host: { name: "test-host", version: "0.1.0" },
    approvals: () => providerKeys,
  });
  orchestrator = new Orchestrator({
    store,
    providers: host,
    onError,
    targetApprovals: () => targets,
    onChange: () => void (changes += 1),
  });
});

afterEach(async () => {
  await orchestrator.dispose();
  await host.dispose();
  db.close();
  rmSync(directory, { recursive: true, force: true });
});

function install(id: string, behavior: string): void {
  providerKeys.add(installProvider(directory, id, behavior).approval);
}

function approvedPlan(ids: string[], overrides: Record<string, unknown> = {}): RunPlan {
  const plan = planFor(ids, overrides);
  targets.add(targetKey(plan));
  return plan;
}

async function run(plan: RunPlan) {
  const { run_id, done } = await orchestrator.start(plan);
  return { run_id, receipt: await done };
}

const resume = async (runId: string, plan: RunPlan) =>
  (await orchestrator.resume(runId, store.getRun(runId)!.resume_token!, plan)).done;

const events = (runId: string) => store.listEvents(runId, 500).map((event) => event.type);
const reasons = (runId: string) => store.listCoverage(runId, { latest: true }).map((entry) => entry.reason);
const findings = (runId: string) => store.listFindings(runId, { includeHidden: true }).items;
const hang = "await sleep(60_000);";

async function until(condition: () => boolean): Promise<void> {
  for (let attempt = 0; attempt < 1_200; attempt += 1) {
    if (condition()) return;
    await sleep(10);
  }
  throw new Error("the condition never held");
}

const FULL = (id: string) =>
  [
    progress("scan"),
    sends(id, {
      evidence: true,
      findings: [candidate("GET /api/orders/{id}")],
      coverage: [{ ref: "route:/orders", status: "pass" }],
    }),
    commit(1, 1, 1),
  ].join("\n");

describe("full cycle", () => {
  it.each(["createPlan", "startRun", "appendEvent"] as const)("rolls back a start failing at %s", async (method) => {
    install("probe", passing("probe"));
    vi.spyOn(store, method).mockImplementationOnce(() => { throw new Error("storage unavailable"); });
    await expect(orchestrator.start(approvedPlan(["probe"]))).rejects.toThrow("storage unavailable");
    expect(store.listRuns()).toEqual([]);
  });

  it("stores records and correlated events and completes the run", async () => {
    install("probe", FULL("probe"));
    const { run_id, receipt } = await run(approvedPlan(["probe"]));
    expect(receipt).toEqual({ run_id, state: "completed", stop_reason: null, outcome: "findings" });
    expect(findings(run_id)).toHaveLength(1);
    expect(store.getEvidence(run_id, "evd_00000001")).not.toBeNull();
    expect(store.getRun(run_id)!.final_balances).toMatchObject({ findings: 1, evidence: 1 });
    expect(events(run_id)).toEqual(["run_started", "step_started", "progress", "step_finished", "run_completed"]);
    const span = store.listEvents(run_id).find((event) => event.type === "step_started")!.span_id;
    expect(span).toMatch(/^[0-9a-f]{16}$/);
    expect(store.listEvents(run_id).find((event) => event.type === "progress")!.span_id).toBe(span);
    expect(store.coverageSummary(run_id).verdict).toBe("findings");
    expect(changes).toBeGreaterThan(0);
  });

  it("is clean only from the ledger of a completed run", async () => {
    install("probe", passing("probe"));
    const { run_id } = await run(approvedPlan(["probe"]));
    expect(store.coverageSummary(run_id)).toEqual({
      counts: { pass: 1, fail: 0, no_data: 0, not_supported: 0 },
      verdict: "clean",
    });
  });

  it("does not call a provider without coverage clean", async () => {
    install("silent", commit(0, 0, 0));
    const { run_id, receipt } = await run(approvedPlan(["silent"]));
    expect(receipt.state).toBe("completed");
    expect(store.coverageSummary(run_id).verdict).toBe("incomplete");
    expect(reasons(run_id)[0]).toMatch(/reported no coverage/);
  });

  it("runs steps in order with their parameters", async () => {
    install(
      "first",
      `if (start.parameters.samples !== 3 || start.resume_token !== null) exit(3);\n${passing("first")}`,
    );
    install("second", passing("second"));
    const plan = approvedPlan(["first", "second"], {
      steps: [{ provider: "first", parameters: { samples: 3 } }, { provider: "second" }],
    });
    const { run_id, receipt } = await run(plan);
    expect(receipt.state).toBe("completed");
    expect(readProgress(store, run_id)!.steps.map((step) => step.state)).toEqual(["finished", "finished"]);
    expect(store.coverageSummary(run_id).counts.pass).toBe(2);
  });
});

describe("crash and resume", () => {
  const crashOnce = () => {
    const marker = JSON.stringify(join(directory, "crashed"));
    const finding = sends("probe", { evidence: true, findings: [candidate("GET /api/orders/{id}")] });
    return `
      const fs = require("node:fs");
      if (!fs.existsSync(${marker})) {
        fs.writeFileSync(${marker}, "");
        ${progress("scan")}
        ${finding}
        exit(1);
      }
      if (start.resume_from_seq !== 3 || !/^rt_[0-9a-f]{64}$/.test(start.resume_token)) exit(3);
      ${progress("scan")}
      ${sends("probe", { findings: [candidate("GET /api/orders/{id}")], coverage: [{ ref: "route:/orders", status: "pass" }] })}
      ${commit(0, 1, 1)}
    `;
  };

  it("continues from the last record without duplicates, once per token", async () => {
    install("probe", crashOnce());
    const plan = approvedPlan(["probe"]);
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "crashed", stop_reason: "provider_failed" });
    expect(store.coverageSummary(run_id).counts.no_data).toBe(1);
    const token = store.getRun(run_id)!.resume_token!;

    await expect(orchestrator.resume(run_id, `rt_${"0".repeat(64)}`, plan)).rejects.toMatchObject({
      code: "invalid_token",
    });
    await expect(
      orchestrator.resume(run_id, token, approvedPlan(["probe"], { token_budget_usd: 2 })),
    ).rejects.toMatchObject({ code: "plan_mismatch" });

    const second = await (await orchestrator.resume(run_id, token, plan)).done;
    expect(second).toMatchObject({ state: "completed", stop_reason: null });
    expect(findings(run_id)).toHaveLength(1);
    expect(store.getRun(run_id)!.final_balances).toMatchObject({ findings: 1, evidence: 1 });
    expect(events(run_id).filter((type) => type === "progress")).toHaveLength(1);
    // The gap of the failed attempt is superseded, the finding stays.
    expect(store.coverageSummary(run_id).counts).toEqual({ pass: 2, fail: 0, no_data: 0, not_supported: 0 });
    await expect(orchestrator.resume(run_id, token, plan)).rejects.toMatchObject({ code: "invalid_state" });
  });

  it("gives a step up after its attempts and never calls that clean", async () => {
    install("broken", "exit(1);");
    install("second", passing("second"));
    const plan = approvedPlan(["broken", "second"], { limits: { max_attempts: 2 } });
    const { run_id, receipt } = await run(plan);
    expect(receipt.state).toBe("crashed");
    expect(store.coverageSummary(run_id).counts.no_data).toBe(2);
    expect((await resume(run_id, plan)).state).toBe("crashed");
    expect((await resume(run_id, plan)).state).toBe("completed");
    expect(readProgress(store, run_id)!.steps.map((step) => step.state)).toEqual(["given_up", "finished"]);
    expect(store.coverageSummary(run_id).verdict).toBe("incomplete");
  });

  it("retries only the provider that referenced missing evidence", async () => {
    install("first", passing("first"));
    install("second", `
      if (start.resume_token === null) {
        ${sends("second", { findings: [candidate("GET /a")] })}
        ${commit(0, 1, 0)}
      } else {
        ${sends("second", { evidence: true, coverage: [{ ref: "module:second", status: "pass" }] })}
        ${commit(1, 0, 1)}
      }`);
    const plan = approvedPlan(["first", "second"]);
    const { run_id } = await run(plan);
    expect(readProgress(store, run_id)!.steps).toMatchObject([
      { state: "finished", failures: 0 }, { state: "pending", failures: 1 },
    ]);
    expect((await resume(run_id, plan)).state).toBe("completed");
    expect(events(run_id).filter((type) => type === "step_started")).toHaveLength(3);
  });

  it("refuses repeated resumes without rotating a token when evidence attempts are exhausted", async () => {
    install("probe", `${sends("probe", { findings: [candidate("GET /a")] })}
${commit(0, 1, 0)}`);
    const plan = approvedPlan(["probe"], { limits: { max_attempts: 1 } });
    const { run_id, receipt } = await run(plan);
    expect(receipt.stop_reason).toBe("missing_evidence");
    const token = store.getRun(run_id)!.resume_token;
    for (let attempt = 0; attempt < 3; attempt++) {
      await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "missing_evidence" });
      expect(store.getRun(run_id)).toMatchObject({ state: "suspended", resume_token: token });
    }
  });

  it("resumes a run whose missing evidence predates the record of its owner", async () => {
    install("probe", `${sends("probe", { findings: [candidate("GET /a")] })}
${commit(0, 1, 0)}`);
    const plan = approvedPlan(["probe"]);
    const { run_id, receipt } = await run(plan);
    expect(receipt.stop_reason).toBe("missing_evidence");
    // A run stored before `finding_evidence_sources` existed has no owner there.
    db.prepare("DELETE FROM finding_evidence_sources WHERE run_id = ?").run(run_id);
    expect(store.missingEvidence(run_id)).toMatchObject([{ source: null }]);
    expect(await resume(run_id, plan)).toMatchObject({ state: "suspended", stop_reason: "missing_evidence" });
  });

  it("refuses an evidence retry without a responsible step", async () => {
    install("probe", `${sends("probe", { findings: [candidate("GET /a")] })}
${commit(0, 1, 0)}`);
    const plan = approvedPlan(["probe"]);
    const { run_id } = await run(plan);
    const token = store.getRun(run_id)!.resume_token;
    store.saveProgress(run_id, { steps: [], stop_reason: "missing_evidence" });
    await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "missing_evidence" });
    expect(store.getRun(run_id)!.resume_token).toBe(token);
  });

  it("never completes a run that names evidence which was not sent", async () => {
    install("probe", [sends("probe", { findings: [candidate("GET /a")], coverage: [{ ref: "route:/a", status: "pass" }] }), commit(0, 1, 1)].join("\n"));
    const { run_id, receipt } = await run(approvedPlan(["probe"]));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "missing_evidence" });
    expect(readProgress(store, run_id)!.steps[0]).toMatchObject({ state: "pending", failures: 1 });
  });
});

describe("kill switch and limits", () => {
  const sleeper = () => {
    const pids = JSON.stringify(join(directory, "pids"));
    return `
      const fs = require("node:fs");
      if (start.resume_token === null) {
        const child = spawn("sleep", ["60"]);
        fs.writeFileSync(${pids}, process.pid + " " + child.pid);
        ${progress("wait")}
        ${hang}
      }
      ${passing("probe")}
    `;
  };
  const pids = () => readFileSync(join(directory, "pids"), "utf8").split(" ").map(Number);

  it.each(["stop_requested", "approval_revoked"])("aborts before logging %s even with a broken journal", async (reason) => {
    install("probe", sleeper());
    const execute = vi.spyOn(host, "execute");
    const { run_id, done } = await orchestrator.start(approvedPlan(["probe"]));
    await until(() => orchestrator.live(run_id) !== null);
    const signal = execute.mock.calls[0]![5]!;
    const aborted = vi.fn();
    signal.addEventListener("abort", aborted);
    const order: boolean[] = [];
    const journal = vi.spyOn(store, "appendEvent").mockImplementation(() => {
      order.push(signal.aborted);
      throw new Error("journal failed");
    });
    try {
      targets.clear();
      if (reason === "stop_requested") await orchestrator.stop(run_id);
      else await orchestrator.revalidate();
      expect(aborted).toHaveBeenCalledOnce();
      expect(order[0]).toBe(true);
      expect(await done).toMatchObject({ state: "suspended", stop_reason: reason });
      expect(orchestrator.isActive(run_id)).toBe(false);
      expect(onError).toHaveBeenCalledWith(expect.stringMatching(/journal/));
      await until(() => pids().every((pid) => !isAlive(pid)));
    } finally {
      journal.mockRestore();
    }
  });

  it("kills the whole process group on stop and keeps the run resumable", async () => {
    install("probe", sleeper());
    const plan = approvedPlan(["probe"]);
    const { run_id, done } = await orchestrator.start(plan);
    await until(() => orchestrator.live(run_id) !== null);
    expect(orchestrator.live(run_id)).toMatchObject({ provider: "probe", phase: "wait" });
    const [provider, child] = pids();

    const receipt = await orchestrator.stop(run_id);
    expect(receipt).toEqual({ run_id, state: "suspended", stop_reason: "stop_requested", outcome: "aborted" });
    expect(await done).toEqual(receipt);
    await until(() => !isAlive(provider!) && !isAlive(child!));
    expect(reasons(run_id)[0]).toMatch(/incomplete_coverage: the run was stopped/);
    expect(store.coverageSummary(run_id).verdict).toBe("incomplete");
    expect(readProgress(store, run_id)!.steps[0]!.failures).toBe(0);
    await expect(orchestrator.stop(run_id)).rejects.toMatchObject({ code: "invalid_state" });
    await expect(orchestrator.stop("run_missing0")).rejects.toMatchObject({ code: "not_found" });

    expect((await resume(run_id, plan)).state).toBe("completed");
    expect(store.coverageSummary(run_id).verdict).toBe("clean");
  });

  it("stops cleanly when the budget is exceeded and refuses a resume", async () => {
    const spend = `await send("on_metric", { name: "spend_usd", unit: "usd", value: 0.6, window_ms: 1000, labels: {}, metrics_dropped: 0 });`;
    install("costly", `${spend}\n${spend}\n${hang}`);
    install("second", passing("second"));
    const plan = approvedPlan(["costly", "second"]);
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "budget_exhausted" });
    expect(store.spent(run_id)).toBeCloseTo(1.2);
    expect(events(run_id)).toContain("budget_exhausted");
    expect(events(run_id).filter((type) => type === "step_started")).toHaveLength(1);
    expect(reasons(run_id)).toEqual([
      expect.stringMatching(/incomplete_coverage: the token budget/),
      expect.stringMatching(/incomplete_coverage: the token budget/),
    ]);
    await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "budget_exhausted" });
  });

  it("stops a provider that repeats itself", async () => {
    install("looping", `for (;;) { ${progress("spin")} }`);
    const { run_id, receipt } = await run(approvedPlan(["looping"], { limits: { max_repeats: 5 } }));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "loop_detected" });
    expect(readProgress(store, run_id)!.steps[0]!.failures).toBe(1);
  });

  it("stops a provider that never ends", async () => {
    install("endless", `for (let step = 0; ; step += 1) { ${progress("walk", "step")} }`);
    const { run_id, receipt } = await run(approvedPlan(["endless"], { limits: { max_records: 20 } }));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "record_limit" });
    expect(store.getPlan(run_id)!.frames).toBe(20);
  });

  it("stops at the deadline", async () => {
    install("slow", hang);
    const { receipt } = await run(approvedPlan(["slow"], { limits: { max_duration_s: 1 } }));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "deadline" });
  });

  it("suspends active runs on dispose and starts nothing afterwards", async () => {
    install("slow", hang);
    const plan = approvedPlan(["slow"]);
    const { run_id, done } = await orchestrator.start(plan);
    await orchestrator.dispose();
    expect(await done).toMatchObject({ state: "suspended", stop_reason: "plugin_unloaded" });
    expect(store.getRun(run_id)!.state).toBe("suspended");
    await expect(orchestrator.start(plan)).rejects.toMatchObject({ code: "busy" });
  });

  it("stops a run when its target or provider approval is withdrawn", async () => {
    install("slow", hang);
    const plan = approvedPlan(["slow"]);
    const first = await orchestrator.start(plan);
    await orchestrator.revalidate();
    expect(orchestrator.isActive(first.run_id)).toBe(true);
    targets.clear();
    await orchestrator.revalidate();
    expect(await first.done).toMatchObject({ state: "suspended", stop_reason: "approval_revoked" });

    targets.add(targetKey(plan));
    const second = await orchestrator.start(plan);
    await until(() => events(second.run_id).includes("step_started"));
    providerKeys.clear();
    await orchestrator.revalidate();
    expect(await second.done).toMatchObject({ stop_reason: "approval_revoked" });
  });

  it("bounds the number of active runs", async () => {
    install("slow", hang);
    const plan = approvedPlan(["slow"]);
    for (let index = 0; index < MAX_ACTIVE_RUNS; index += 1) await orchestrator.start(plan);
    await expect(orchestrator.start(plan)).rejects.toMatchObject({ code: "busy" });
  });
});

describe("gates", () => {
  it("creates no run without both approvals and installed providers", async () => {
    install("probe", passing("probe"));
    const plan = planFor(["probe"]);
    await expect(orchestrator.start(plan)).rejects.toMatchObject({ code: "target_not_approved" });
    targets.add(targetKey(plan));
    providerKeys.clear();
    await expect(orchestrator.start(plan)).rejects.toMatchObject({ code: "provider_unavailable" });
    await expect(orchestrator.start(approvedPlan(["absent"]))).rejects.toThrow(/not installed/);
    expect(store.listRuns()).toEqual([]);
    expect(existsSync(join(directory, "crashed"))).toBe(false);
  });

  it("needs a new approval for any change of the scope", () => {
    const manifest = currentManifest();
    const key = targetApprovalKey(manifest);
    expect(targetApprovalKey({ ...manifest, allowed_ports: [443, 8443] })).not.toBe(key);
    // Only the contact address is redacted before hashing.
    const contact = { ...manifest.emergency_contact, address: "other@example.com" };
    expect(targetApprovalKey({ ...manifest, emergency_contact: contact })).toBe(key);
  });

  it("refuses work outside the window and with an expired ownership check", () => {
    const plan = planFor(["probe"]);
    const end = Date.parse(plan.target_manifest.window_utc.end);
    expect(requireAuthorizedNow(plan, new Date())).toBe(end);
    expect(() => requireAuthorizedNow(plan, new Date(end))).toThrow(/window_utc/);
    expect(() => requireAuthorizedNow(plan, new Date(Date.now() - 7_200_000))).toThrow(/window_utc/);
    const expired = planFor(["probe"]);
    expired.target_manifest.ownership_proof.checks[0]!.expires_at = new Date(Date.now() - 1000).toISOString();
    expect(() => requireAuthorizedNow(expired, new Date())).toThrow(/expired/);
    expired.target_manifest.ownership_proof.checks = [];
    expect(() => requireAuthorizedNow(expired, new Date())).toThrow(/no ownership check/);
  });

  it("parses strictly and keeps secrets out", () => {
    const parse = (overrides: Record<string, unknown>) => () => parsePlan(JSON.stringify(planDocument(["probe"], overrides)));
    expect(parse({ level: "L2" })).toThrow(/max_level/);
    expect(parse({ extra: true })).toThrow(PlanError);
    expect(parse({ steps: [{ provider: "probe" }, { provider: "probe" }] })).toThrow(/once/);
    expect(parse({ steps: [{ provider: "orchestrator" }] })).toThrow(/reserved/);
    const secret = `ghp_${"a".repeat(36)}`;
    const leaking = parse({ steps: [{ provider: "probe", parameters: { note: secret } }] });
    expect(leaking).toThrow(/secret/);
    expect(leaking).not.toThrow(new RegExp(secret));
    expect(() => parsePlan('{"plan_version":1,"plan_version":1}')).toThrow(/unambiguous/);
    expect(planDigest(planFor(["probe"]))).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("loop monitor", () => {
  it("keeps a bounded number of keys and counts what it forgets", () => {
    const counter = new BoundedCounter(3);
    for (let index = 0; index < 10; index += 1) counter.add(`key-${index}`);
    expect(counter.size).toBe(3);
    expect(counter.dropped).toBe(7);
  });

  it("separates repeats from volume", () => {
    const monitor = new LoopMonitor(2);
    expect(["a", "b", "a", "a"].map((print) => monitor.observe(print))).toEqual([false, false, false, true]);
  });
});

describe("record limit and budget edges", () => {
  const spend = (value: number) =>
    `await send("on_metric", { name: "spend_usd", unit: "usd", value: ${value}, window_ms: 1000, labels: {}, metrics_dropped: 0 });`;
  const two = [
    { ref: "route:/orders", status: "pass" },
    { ref: "route:/users", status: "pass" },
  ];
  const starts = (runId: string) => events(runId).filter((type) => type === "step_started").length;

  it("resumes from a spend frame even when no data record followed it", async () => {
    install("probe", `
      ${spend(0.25)}
      if (start.resume_token === null) exit(1);
      if (start.resume_from_seq !== 1) exit(2);
      ${passing("probe")}`);
    const plan = approvedPlan(["probe"]);
    const { run_id, receipt } = await run(plan);
    expect(receipt.state).toBe("crashed");
    expect(store.cursor(run_id, "probe")).toBe(1);
    expect((await resume(run_id, plan)).state).toBe("completed");
    expect(store.spent(run_id)).toBe(0.5);
  });

  it("never stores a record beyond the limit, a refused resume included", async () => {
    install("probe", `${sends("probe", { coverage: two })}\n${commit(0, 0, 2)}`);
    const plan = approvedPlan(["probe"], { limits: { max_records: 1 } });
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "record_limit" });
    expect(store.coverageEntriesOf(run_id, "probe")).toBe(1);
    expect(store.cursor(run_id, "probe")).toBe(1);

    const token = store.getRun(run_id)!.resume_token;
    await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "record_limit" });
    expect(store.getRun(run_id)).toMatchObject({ state: "suspended", resume_token: token });
    expect(store.coverageEntriesOf(run_id, "probe")).toBe(1);
    expect(store.cursor(run_id, "probe")).toBe(1);
    expect(starts(run_id)).toBe(1);
  });

  it("starts no further step once the limit is used up", async () => {
    install("first", passing("first"));
    install("second", passing("second"));
    const { run_id, receipt } = await run(approvedPlan(["first", "second"], { limits: { max_records: 1 } }));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "record_limit" });
    expect(starts(run_id)).toBe(1);
  });

  it("counts a cost that arrives when the record limit is reached", async () => {
    install("probe", `${progress("walk")}\n${spend(0.5)}\n${commit(0, 0, 0)}`);
    const { run_id } = await run(approvedPlan(["probe"], { limits: { max_records: 1 } }));
    expect(store.spent(run_id)).toBe(0.5);
  });

  it("names the budget when a cost exceeds it and the frame limit at once", async () => {
    install("probe", `${spend(0.6)}\n${spend(0.6)}\nawait sleep(60_000);`);
    const { run_id, receipt } = await run(approvedPlan(["probe"], { limits: { max_records: 1 } }));
    expect(receipt).toMatchObject({ stop_reason: "budget_exhausted" });
    expect(store.spent(run_id)).toBeCloseTo(1.2);
  });

  it("still stops a provider that only sends costs, and keeps them", async () => {
    install("probe", `for (;;) { ${spend(0)} ${spend(0.001)} }`);
    const plan = approvedPlan(["probe"], { limits: { max_records: 3 } });
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ stop_reason: "spend_frame_limit" });
    expect(store.getPlan(run_id)!.frames).toBe(0);
    const token = store.getRun(run_id)!.resume_token;
    await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "spend_frame_limit" });
    expect(store.getRun(run_id)!.resume_token).toBe(token);
    expect(store.spent(run_id)).toBeCloseTo(0.002);
  });

  it("refuses a resume when the budget is used up exactly", async () => {
    install("probe", `${spend(1)}\nexit(1);`);
    const plan = approvedPlan(["probe"]);
    const { run_id } = await run(plan);
    const token = store.getRun(run_id)!.resume_token;
    await expect(resume(run_id, plan)).rejects.toMatchObject({ code: "budget_exhausted" });
    expect(store.getRun(run_id)).toMatchObject({ state: "crashed", resume_token: token });
    expect(store.spent(run_id)).toBe(1);
    expect(starts(run_id)).toBe(1);
  });

  it("starts no further step on a budget that is used up exactly", async () => {
    install("first", `${spend(1)}\n${passing("first")}`);
    install("second", passing("second"));
    const { run_id, receipt } = await run(approvedPlan(["first", "second"]));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "budget_exhausted" });
    expect(starts(run_id)).toBe(1);
  });

  it("stops a zero budget at any positive cost, however small", async () => {
    install("probe", `${spend(1e-10)}\n${passing("probe")}`);
    const { run_id, receipt } = await run(approvedPlan(["probe"], { token_budget_usd: 0 }));
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: "budget_exhausted" });
    expect(store.spent(run_id)).toBe(1e-10);
  });

  it("starts a step on a tiny budget that nothing was spent of", async () => {
    install("probe", passing("probe"));
    const { run_id, receipt } = await run(approvedPlan(["probe"], { token_budget_usd: 1e-10 }));
    expect(receipt.state).toBe("completed");
    expect(starts(run_id)).toBe(1);
  });

  it("does not call a budget exceeded by rounding alone", async () => {
    install("probe", `${spend(0.1)}\n${spend(0.2)}\n${passing("probe")}`);
    const { receipt } = await run(approvedPlan(["probe"], { token_budget_usd: 0.3 }));
    expect(receipt.state).toBe("completed");
  });

  it("lets free steps of a zero budget run and resume", async () => {
    install("probe", `if (start.resume_token === null) exit(1);\n${passing("probe")}`);
    const plan = approvedPlan(["probe"], { token_budget_usd: 0 });
    const { run_id, receipt } = await run(plan);
    expect(receipt.state).toBe("crashed");
    expect((await resume(run_id, plan)).state).toBe("completed");
  });
});
