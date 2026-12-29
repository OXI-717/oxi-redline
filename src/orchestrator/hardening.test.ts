// Regression tests for the ways an orchestrator can quietly widen its own
// authority: stale approvals, a rewritten plan, unmet prerequisites and a
// completed run that only looks clean.
import { mkdirSync, readFileSync, writeFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../contracts/index";
import { scriptedProvider, toToml } from "../providers/testing";
import { approvalKey, ProviderHost } from "../providers/index";
import { MIGRATIONS, RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { Orchestrator, readProgress } from "./orchestrator";
import { PlanError, parsePlan, planDigest, type RunPlan } from "./plan";
import { candidate, commit, currentManifest, installProvider, passing, planDocument, planFor, sends, targetKey } from "./testing";

let directory: string;
let db: Database.Database;
let store: RedlineStore;
let providerKeys: Set<string>;
let targets: Set<string>;
let targetRead: () => void;
let host: ProviderHost;
let orchestrator: Orchestrator;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-hard-"));
  db = openTestDatabase(join(directory, "data.db"));
  store = RedlineStore.open(db, migrateTestDatabase);
  providerKeys = new Set();
  targets = new Set();
  targetRead = () => {};
  host = new ProviderHost({
    directory: join(directory, "providers.d"),
    host: { name: "test-host", version: "0.1.0" },
    approvals: () => providerKeys,
  });
  orchestrator = new Orchestrator({
    store,
    providers: host,
    onError: vi.fn(),
    targetApprovals: () => {
      targetRead();
      return targets;
    },
  });
});

afterEach(async () => {
  await orchestrator.dispose();
  await host.dispose();
  db.close();
  rmSync(directory, { recursive: true, force: true });
});

const marker = (name: string) => join(directory, `${name}.ran`);
const touch = (path: string) => `require("node:fs").writeFileSync(${JSON.stringify(path)}, "");`;

/** A provider that leaves a mark when it gets a job. */
function install(id: string, behavior = passing(id)): void {
  providerKeys.add(installProvider(directory, id, `${touch(marker(id))}\n${behavior}`).approval);
}

function approved(plan: RunPlan): RunPlan {
  targets.add(targetKey(plan));
  return plan;
}

const stepsPlan = (steps: object[], overrides: Record<string, unknown> = {}) =>
  approved(planFor([], { steps, ...overrides }));

async function run(plan: RunPlan) {
  const { run_id, done } = await orchestrator.start(plan);
  return { run_id, receipt: await done };
}

const refsOf = (runId: string) =>
  store.listCoverage(runId, { latest: true, limit: 200 }).map((entry) => `${entry.status} ${entry.coverage_ref}`);
const reasonOf = (runId: string, ref: string) =>
  store.listCoverage(runId, { latest: true, limit: 200 }).find((entry) => entry.coverage_ref === ref)?.reason;

describe("policy compiler", () => {
  const refused = (change: (document: any) => void) => {
    const document = planDocument(["probe"]) as any;
    change(document);
    return () => parsePlan(JSON.stringify(document));
  };
  const manifest = (field: string, value: unknown) =>
    refused((document) => (document.target_manifest = { ...currentManifest(), [field]: value }));

  it.each([
    ["a nested excluded path", manifest("excluded_paths", ["/admin", "/admin/delete"]), /excluded_paths/],
    ["a repeated excluded path", manifest("excluded_paths", ["/admin", "/admin/"]), /excluded_paths/],
    ["an excluded root with traffic", manifest("excluded_paths", ["/"]), /excluded_paths/],
    ["a host named twice", manifest("allowed_hosts", ["shop.example.com", "SHOP.example.com"]), /allowed_hosts/],
    ["a host under a wildcard", manifest("allowed_hosts", ["*.example.com", "shop.example.com"]), /allowed_hosts/],
    ["a dependency on itself", refused((d) => (d.steps = [{ provider: "a", id: "x", depends_on: ["x"] }])), /cycle/],
    [
      "a dependency cycle",
      refused((d) => (d.steps = [{ provider: "a", id: "x", depends_on: ["y"] }, { provider: "b", id: "y", depends_on: ["x"] }])),
      /cycle/,
    ],
    ["an unknown dependency", refused((d) => (d.steps = [{ provider: "a", depends_on: ["ghost"] }])), /depends_on/],
    ["a repeated step id", refused((d) => (d.steps = [{ provider: "a", id: "x" }, { provider: "b", id: "x" }])), /id/],
    ["a repeated provider without ids", refused((d) => (d.steps = [{ provider: "a" }, { provider: "a", id: "x" }])), /once/],
    [
      "a fact nobody before the step produces",
      refused((d) => (d.steps = [{ provider: "a", id: "x" }, { provider: "b", id: "y", requires_facts: ["audited"] }])),
      /requires_facts/,
    ],
  ])("refuses %s", (_name, parse, message) => {
    expect(parse).toThrow(PlanError);
    expect(parse).toThrow(message);
  });

  it("is applied at the start as well, to a plan that was never parsed", async () => {
    install("probe");
    const plan = planFor(["probe"]);
    plan.target_manifest.excluded_paths = ["/"];
    approved(plan);
    await expect(orchestrator.start(plan)).rejects.toThrow(/excluded_paths/);
    expect(store.listRuns()).toEqual([]);
  });

  it("keeps the digest of a plan without the new fields", () => {
    const plan = planFor(["probe"]);
    expect(Object.keys(plan.steps[0]!)).toEqual(["provider", "parameters"]);
    expect(planDigest(plan)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("steps as a graph", () => {
  it("runs dependencies first and lets one provider run twice under two ids", async () => {
    install("probe");
    install("late");
    const plan = stepsPlan([
      { provider: "late", id: "report", depends_on: ["second"] },
      { provider: "probe", id: "first", produces_facts: ["audited"] },
      { provider: "probe", id: "second", depends_on: ["first"], requires_facts: ["audited"] },
    ]);
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "completed", outcome: "clean" });
    expect(readProgress(store, run_id)!.steps.map((step) => step.state)).toEqual(["finished", "finished", "finished"]);
    const started = store.listEvents(run_id, 50).filter((event) => event.type === "step_started");
    expect(started.map((event) => event.source)).toEqual(["probe", "probe", "late"]);
  });

  it.each([
    ["left a check without data", { coverage: [{ ref: "route:/orders", status: "no_data" }] }, 1],
    ["could not check something", { coverage: [{ ref: "route:/orders", status: "not_supported" }] }, 1],
    ["reported no coverage", {}, 0],
  ])("skips the dependents of a step that %s, and theirs", async (_name, records, count) => {
    install("first", `${sends("first", records as never)}\n${commit(0, 0, count)}`);
    install("second");
    install("third");
    const plan = stepsPlan([
      { provider: "first", id: "a" },
      { provider: "second", id: "b", depends_on: ["a"] },
      { provider: "third", id: "c", depends_on: ["b"] },
    ]);
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "completed", outcome: "incomplete" });
    expect(existsSync(marker("second"))).toBe(false);
    expect(existsSync(marker("third"))).toBe(false);
    expect(readProgress(store, run_id)!.steps.map((step) => step.state)).toEqual(["finished", "skipped", "skipped"]);
    expect(reasonOf(run_id, "module:second/b")).toMatch(/prerequisite_unmet/);
    expect(reasonOf(run_id, "module:third/c")).toMatch(/prerequisite_unmet/);
  });

  it("skips a step whose fact was withheld or later withdrawn, together with what relied on it", async () => {
    install("first");
    install("revoker");
    install(
      "withdraw",
      `${sends("withdraw", { coverage: [{ ref: "module:fact:audited", status: "no_data" }] })}\n${commit(0, 0, 1)}`,
    );
    install("dependent");
    const plan = stepsPlan([
      { provider: "first", id: "a", produces_facts: ["audited"] },
      { provider: "revoker", id: "b", depends_on: ["a"], requires_facts: ["audited"], produces_facts: ["probed"] },
      { provider: "withdraw", id: "c", depends_on: ["b"] },
      { provider: "dependent", id: "d", depends_on: ["a", "b", "c"], requires_facts: ["probed"] },
    ]);
    const { run_id } = await run(plan);
    expect(readProgress(store, run_id)!.steps.map((step) => step.state)).toEqual([
      "finished",
      "finished",
      "finished",
      "skipped",
    ]);
    expect(reasonOf(run_id, "module:dependent/d")).toMatch(/fact probed is revoked/);
    expect(existsSync(marker("dependent"))).toBe(false);
  });
});

describe("every step is authorized again", () => {
  const two = () => approved(planFor(["first", "second"]));
  const stopped = async (plan: RunPlan, reason: string) => {
    const { run_id, receipt } = await run(plan);
    expect(receipt).toMatchObject({ state: "suspended", stop_reason: reason });
    expect(existsSync(marker("second"))).toBe(false);
    expect(refsOf(run_id)).toContain("no_data module:second");
    return { run_id, receipt };
  };

  it("does not start a step after the approval of the target was withdrawn", async () => {
    install("first");
    install("second");
    targetRead = () => {
      if (existsSync(marker("first"))) targets.clear();
    };
    const { receipt } = await stopped(two(), "approval_revoked");
    expect(receipt.outcome).toBe("aborted");
  });

  it("does not start a step after the approval of its provider was withdrawn", async () => {
    install("second");
    const secondKey = [...providerKeys][0]!;
    install("first");
    targetRead = () => {
      if (existsSync(marker("first"))) providerKeys.delete(secondKey);
    };
    await stopped(two(), "approval_revoked");
  });

  it("does not start a step whose binary changed", async () => {
    install("second");
    install("first", `require("node:fs").appendFileSync(${JSON.stringify(join(directory, "second.cjs"))}, "\\n");\n${passing("first")}`);
    await stopped(two(), "provider_unavailable");
  });

  it("does not start a step after the manifest itself was rewritten", async () => {
    install("first");
    install("second");
    const plan = two();
    targetRead = () => {
      if (!existsSync(marker("first"))) return;
      plan.target_manifest.allowed_hosts = ["other.example.com"];
      targets.add(targetKey(plan));
    };
    await stopped(plan, "plan_mismatch");
  });

  it("stops when the stored plan was revised under its feet", async () => {
    install("first");
    install("second");
    const plan = two();
    let revised = false;
    targetRead = () => {
      if (revised || !existsSync(marker("first"))) return;
      revised = true;
      const run_id = store.listRuns()[0]!.run_id;
      expect(store.getPlan(run_id)!.plan_revision).toBe(1);
      expect(store.claimPlan(run_id, planDigest(plan))).toBe(2);
    };
    const { run_id } = await run(plan);
    expect(store.getRun(run_id)?.state).toBe("running");
    expect(readProgress(store, run_id)?.stop_reason).toBeNull();
    expect(existsSync(marker("second"))).toBe(false);
    expect(revised).toBe(true);
  });

  it("takes a new revision on every resume", async () => {
    install("first", `if (!require("node:fs").existsSync(${JSON.stringify(marker("once"))})) { ${touch(marker("once"))} exit(3); }\n${passing("first")}`);
    const plan = approved(planFor(["first"]));
    const { run_id, receipt } = await run(plan);
    expect(receipt.stop_reason).toBe("provider_failed");
    const { done } = await orchestrator.resume(run_id, store.getRun(run_id)!.resume_token!, plan);
    expect(await done).toMatchObject({ state: "completed" });
    expect(store.getPlan(run_id)!.plan_revision).toBe(2);
  });
});

describe("outcome", () => {
  it("never calls a completed run clean unless every check passed", async () => {
    install("gap", `${sends("gap", { coverage: [{ ref: "route:/a", status: "no_data" }] })}\n${commit(0, 0, 1)}`);
    install("silent", commit(0, 0, 0));
    install("broken", "exit(3);");
    expect((await run(approved(planFor(["gap"])))).receipt).toMatchObject({ state: "completed", outcome: "incomplete" });
    expect((await run(approved(planFor(["silent"])))).receipt).toMatchObject({ state: "completed", outcome: "incomplete" });
    expect((await run(approved(planFor(["broken"])))).receipt).toMatchObject({ state: "crashed", outcome: "incomplete" });
  });

  it("calls a stopped run aborted", async () => {
    install("slow", "await sleep(30_000);");
    const { run_id, done } = await orchestrator.start(approved(planFor(["slow"])));
    await vi.waitFor(() => expect(existsSync(marker("slow"))).toBe(true), { timeout: 5000 });
    expect(await orchestrator.stop(run_id)).toMatchObject({ outcome: "aborted" });
    await done;
  });
});

it("leaves a replacement executor's last step, cursor and journal intact", async () => {
  install("probe");
  const plan = approved(planFor(["probe"]));
  const execute = host.execute.bind(host);
  vi.spyOn(host, "execute").mockImplementation(async (...args) => {
    const id = args[1];
    store.claimPlan(id, planDigest(plan));
    store.saveProgress(id, { steps: [], stop_reason: null });
    return execute(...args);
  });
  const { run_id } = await run(plan);
  expect(store.getRun(run_id)?.state).toBe("running");
  expect(store.cursor(run_id, "probe")).toBe(0);
  expect(readProgress(store, run_id)?.steps).toEqual([]);
  expect(store.listEvents(run_id, 10).map((e) => e.type)).toEqual(["run_started"]);
});

it.each([false, true])("retains gap 65 after closing the first 64 (resume %s)", async (interrupt) => {
  const coverage = Array.from({ length: 65 }, (_, i) => ({ ref: "route:/" + i, status: "no_data" }));
  install(
    "probe",
    `
    if (!start.resume_token) {
      ${sends("probe", { coverage })}
      if (${interrupt}) exit(3);
    }
    ${sends("probe", { coverage: coverage.slice(0, 64).map((c) => ({ ...c, status: "pass" })) })}
    ${commit(0, 0, interrupt ? 64 : 129)}
  `,
  );
  install("late");
  const plan = stepsPlan([
    { provider: "probe", produces_facts: ["checked"] },
    { provider: "late", depends_on: ["probe"], requires_facts: ["checked"] },
  ]);
  const { run_id } = await run(plan);
  if (interrupt) await (await orchestrator.resume(run_id, store.getRun(run_id)!.resume_token!, plan)).done;
  expect(readProgress(store, run_id)?.steps[1]?.state).toBe("skipped");
  expect(existsSync(marker("late"))).toBe(false);
});

it.each(["finding", "coverage"])("retries only the step missing %s evidence", async (kind) => {
  const reference =
    kind === "finding"
      ? sends("probe", { findings: [candidate("GET /a")] }) + commit(0, 1, 0)
      : sends("probe", { coverage: [{ ref: "route:/a", status: "pass" }] }).replace(
          '"evidence_id":null',
          '"evidence_id":"evd_00000001"',
        ) + commit(0, 0, 1);
  install(
    "probe",
    `if (start.parameters.second && !start.resume_token) { ${reference} }
    else if (start.resume_token) { ${sends("probe", { evidence: true })} ${commit(1, 0, 0)} } else { ${passing("probe")} }`,
  );
  const plan = stepsPlan([
    { provider: "probe", id: "a" },
    { provider: "probe", id: "b", parameters: { second: true } },
  ]);
  const { run_id } = await run(plan);
  expect(readProgress(store, run_id)?.steps).toMatchObject([
    { state: "finished", failures: 0 },
    { state: "pending", failures: 1 },
  ]);
  expect((await (await orchestrator.resume(run_id, store.getRun(run_id)!.resume_token!, plan)).done).state).toBe(
    "completed",
  );
});

it("limits welcome by the run deadline", async () => {
  const descriptor = scriptedProvider(directory, "slow", passing("slow"));
  const path = descriptor.exec.path;
  writeFileSync(path, readFileSync(path, "utf8").replace("const hello =", "await sleep(10000); const hello ="));
  descriptor.exec.sha256 = sha256Hex(readFileSync(path));
  const dir = join(directory, "providers.d", "slow");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "plugin.toml"), toToml(descriptor));
  providerKeys.add(approvalKey(descriptor));
  const { receipt } = await run(approved(planFor(["slow"], { limits: { max_duration_s: 1 } })));
  expect(receipt.stop_reason).toBe("deadline");
}, 6000);

it("does not consume a token to guess which legacy step cited evidence", async () => {
  install("probe", sends("probe", { findings: [candidate("GET /a")] }) + commit(0, 1, 0));
  const plan = stepsPlan([
    { provider: "probe", id: "a" },
    { provider: "probe", id: "b" },
  ]);
  const { run_id } = await run(plan);
  const token = store.getRun(run_id)!.resume_token!;
  db.prepare("DELETE FROM evidence_steps WHERE run_id = ?").run(run_id);
  await expect(orchestrator.resume(run_id, token, plan)).rejects.toThrow(/unambiguous/);
  expect(store.getRun(run_id)?.resume_token).toBe(token);
});

it("reconciles all 65 gaps when every reference is later checked", async () => {
  const missing = Array.from({ length: 65 }, (_, i) => ({ ref: "route:/" + i, status: "no_data" }));
  const coverage = [...missing, ...missing.map((c) => ({ ...c, status: "pass" }))];
  install("probe", sends("probe", { coverage }) + commit(0, 0, coverage.length));
  install("late");
  const { run_id } = await run(stepsPlan([{ provider: "probe" }, { provider: "late", depends_on: ["probe"] }]));
  expect(readProgress(store, run_id)?.steps[1]?.state).toBe("finished");
});

it("abandons a silent session after another executor claims its plan", async () => {
  install("probe", "await sleep(30000);");
  const plan = approved(planFor(["probe"]));
  const { run_id, done } = await orchestrator.start(plan);
  await vi.waitFor(() => expect(existsSync(marker("probe"))).toBe(true), { timeout: 5000 });
  store.claimPlan(run_id, planDigest(plan));
  const before = store.getPlan(run_id);
  await vi.waitFor(() => expect(orchestrator.isActive(run_id)).toBe(false), { timeout: 2000 });
  expect((await done).state).toBe("running");
  expect(store.getPlan(run_id)).toEqual(before);
});

it("does not finalize a run claimed between commit and the last await", async () => {
  install("probe");
  const plan = approved(planFor(["probe"]));
  const execute = host.execute.bind(host);
  vi.spyOn(host, "execute").mockImplementation(async (...args) => {
    const result = await execute(...args);
    store.claimPlan(args[1], planDigest(plan));
    store.saveProgress(args[1], { steps: [], stop_reason: null });
    return result;
  });
  const { run_id } = await run(plan);
  expect(store.getRun(run_id)?.state).toBe("running");
  expect(readProgress(store, run_id)?.steps).toEqual([]);
  expect(store.listEvents(run_id, 10).map(event => event.type)).not.toContain("step_finished");
});

it("resumes a pre-upgrade named built-in step and supersedes its unqualified gap", async () => {
  const provider = "redline-ts-security";
  const ref = "route:/orders [http_verify 01234567]";
  install(provider, sends(provider, { coverage: [{ ref, status: "pass" }] }) + commit(0, 0, 1));
  install("late");
  const plan = stepsPlan([
    { provider, id: "check", produces_facts: ["checked"] },
    { provider: "late", depends_on: ["check"], requires_facts: ["checked"] },
  ]);
  const id = "run_00000000legacy";
  const legacy = openTestDatabase(join(directory, "legacy.db"));
  try {
    migrateTestDatabase(legacy, MIGRATIONS.slice(0, 17));
    const previous = RedlineStore.open(legacy, () => {});
    const hash = sha256Hex(ref).slice(0, 16);
    previous.startPlannedRun(
      { run_id: id, target_id: plan.target_manifest.target_id, code_revision: plan.code_revision, token_budget_usd: 1 },
      planDigest(plan),
      {
        steps: [
          { provider, id: "check", state: "pending", failures: 1, reported: true, gaps: [hash] },
          { provider: "late", state: "pending", failures: 0 },
        ],
        stop_reason: "provider_failed",
      },
      { type: "run_started", source: "orchestrator", span_id: null, detail: null },
    );
    previous.applyProviderRecord(id, provider, 1, {
      kind: "coverage",
      coverage: {
        schema_version: "1.0.0",
        run_id: id,
        source: provider,
        coverage_ref: ref,
        status: "no_data",
        reason: "interrupted",
        llm_status: null,
        guarantee_level: "none",
        evidence_id: null,
        ts: new Date().toISOString(),
      },
    });
    const token = previous.crashRun(id).resume_token!;
    const upgraded = RedlineStore.open(legacy, migrateTestDatabase);
    expect(upgraded.stepGaps(id, "check")).toEqual([hash]);
    const executor = new Orchestrator({ store: upgraded, providers: host, targetApprovals: () => targets });
    const result = await (await executor.resume(id, token, plan)).done;
    expect(upgraded.stepGaps(id, "check")).toEqual([]);
    expect(readProgress(upgraded, id)?.steps[1]?.state).toBe("finished");
    expect(result.outcome).toBe("clean");
    expect(upgraded.listCoverage(id, { latest: true }).map((c) => c.coverage_ref)).toContain(ref + " [step check]");
    expect(upgraded.listCoverage(id, { latest: true }).map((c) => c.coverage_ref)).not.toContain(ref);
    expect(upgraded.listCoverage(id).map((c) => c.coverage_ref)).toContain(ref);
    await executor.dispose();
  } finally {
    legacy.close();
  }
});
