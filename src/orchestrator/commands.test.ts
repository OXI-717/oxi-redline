// The CLI, the agent tools and the panel RPC of the plugin, end to end.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import plugin from "../server";
import { RedlineStore } from "../storage/index";
import { parsePlan } from "./plan";
import { candidate, commit, installProvider, passing, planDocument, progress, sends, targetKey } from "./testing";

let host: ReturnType<typeof createFakePluginHost>;
let directory: string;

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), "redline-cli-"));
  host = createFakePluginHost({ pluginId: "oxi-redline" });
  await plugin(host.bb);
});

afterEach(async () => {
  await host.harness.lifecycle.dispose();
  rmSync(directory, { recursive: true, force: true });
});

const store = () =>
  RedlineStore.open(host.bb.storage.database(), (db, statements) => host.bb.storage.migrate(db, statements));
const install = (id: string, behavior: string) =>
  installProvider(host.bb.storage.experimental_directory(), id, behavior);

function writePlan(providers: string[], name = "plan.json"): { path: string; target: string } {
  const text = JSON.stringify(planDocument(providers));
  const path = join(directory, name);
  writeFileSync(path, text);
  return { path, target: targetKey(parsePlan(text)) };
}

async function approve(behavior: string, id = "probe") {
  const { approval } = install(id, behavior);
  const plan = writePlan([id]);
  await host.harness.behavior.setSettings({ approvedProviders: approval, approvedTargets: plan.target });
  return { ...plan, approval };
}

const cli = async (...argv: string[]) => {
  const result = await host.harness.behavior.runCli(argv);
  return { ...result, data: () => JSON.parse(result.stdout) as any };
};

const tool = async (name: string, input: unknown) => {
  const result = await host.harness.behavior.callAgentTool(name, input);
  if (typeof result === "string") return { text: result, isError: false };
  return { text: result.content.map((part) => ("text" in part ? part.text : "")).join(""), isError: result.isError };
};

const rpc = (method: string, input: unknown, context?: object) =>
  host.harness.behavior.callRpc(method, input, context) as Promise<any>;

async function until(condition: () => Promise<boolean>): Promise<void> {
  for (let attempt = 0; attempt < 1_200; attempt += 1) {
    if (await condition()) return;
    await sleep(10);
  }
  throw new Error("the condition never held");
}

const FULL = [
  sends("probe", {
    evidence: true,
    findings: [candidate("GET /api/orders/{id}")],
    coverage: [{ ref: "route:/orders", status: "pass" }],
  }),
  commit(1, 1, 1),
].join("\n");

/** Waits forever on the first start, passes on a resume. */
const WAITS = `if (start.resume_token === null) { ${progress("wait")} await sleep(60_000); }
${passing("probe")}`;

describe("cli", () => {
  it("refuses a manifest no human approved and names the key", async () => {
    const { approval } = install("probe", FULL);
    const { path, target } = writePlan(["probe"]);
    await host.harness.behavior.setSettings({ approvedProviders: approval });
    const result = await cli("run", "--plan", path, "--json");
    expect(result.exitCode).toBe(1);
    expect(result.data()).toMatchObject({ ok: false, error: { code: "target_not_approved" } });
    expect(result.stderr).toContain(target);
    expect(store().listRuns()).toEqual([]);
  });

  it("reports unreadable and invalid plans", async () => {
    expect((await cli("run", "--plan", "relative.json")).stderr).toMatch(/absolute/);
    expect((await cli("run", "--plan", join(directory, "absent.json"))).stderr).toMatch(/cannot be read/);
    writeFileSync(join(directory, "bad.json"), "{");
    expect((await cli("run", "--plan", join(directory, "bad.json"), "--json")).data()).toMatchObject({
      error: { code: "invalid_plan" },
    });
  });

  it("runs a plan, shows it and exports every report format", async () => {
    const { path } = await approve(FULL);
    const ran = await cli("run", "--plan", path, "--wait", "--json");
    expect(ran.exitCode).toBe(0);
    expect(ran.data()).toMatchObject({ ok: true, state: "completed", assessment: { verdict: "findings" } });
    const id = ran.data().run_id as string;

    const shown = await cli("status", "--run", id);
    expect(shown.stdout).toContain("1 passed");
    expect(shown.stdout).not.toContain("rt_");
    expect((await cli("status")).stdout).toContain(`${id} demo-shop: completed`);

    expect((await cli("report", id)).stdout).toContain("# OXI Redline report");
    expect(JSON.parse((await cli("report", id, "--format", "sarif")).stdout)).toMatchObject({ version: "2.1.0" });
    const output = join(directory, "report.jsonl");
    expect((await cli("report", id, "--format", "jsonl", "--output", output)).exitCode).toBe(0);
    expect(readFileSync(output, "utf8").split("\n")[0]).toContain('"type":"run"');
    expect((await cli("report", id, "--output", output)).exitCode).not.toBe(0);
    expect((await cli("report", id, "--output", "report.md")).exitCode).not.toBe(0);
    expect((await cli("report", "run_missing0")).stderr).toMatch(/does not exist/);
    expect((await cli("report", id, "--format", "html")).exitCode).not.toBe(0);
  });

  it("stops an active run and resumes it with its one-time token", async () => {
    const { path } = await approve(WAITS);
    const id = (await cli("run", "--plan", path, "--json")).data().run_id as string;
    await until(async () => (await rpc("run_get", { run_id: id })).live !== null);
    expect((await cli("stop", id, "--json")).data()).toMatchObject({ state: "suspended", stop_reason: "stop_requested" });
    expect((await cli("stop", id, "--json")).data()).toMatchObject({ error: { code: "invalid_state" } });

    const token = (await cli("status", "--run", id, "--json")).data().resume_token as string;
    expect(token).toMatch(/^rt_/);
    const resumed = await cli("resume", id, "--token", token, "--plan", path, "--wait", "--json");
    expect(resumed.data()).toMatchObject({ ok: true, state: "completed", assessment: { verdict: "clean" } });
    expect((await cli("resume", id, "--token", token, "--plan", path)).exitCode).not.toBe(0);
  });

  it("stops a waiting run when its caller disconnects", async () => {
    const { path } = await approve(WAITS);
    const caller = new AbortController();
    const running = host.harness.behavior.runCli(["run", "--plan", path, "--wait", "--json"], { signal: caller.signal });
    await until(async () => (await rpc("runs_list", {})).runs.length === 1);
    caller.abort();
    const result = await running;
    expect(result.exitCode).toBe(2);
    expect(JSON.parse(result.stdout)).toMatchObject({ ok: false, state: "suspended", stop_reason: "stop_requested" });
  });

  it("lists providers with keys and counts ignored entries", async () => {
    const { approval } = install("probe", FULL);
    const listed = await cli("providers", "--json");
    expect(listed.data()).toMatchObject({
      providers: [{ id: "probe", approved: false, approval, capabilities: ["handshake"] }],
      truncated_count: 0,
    });
    expect((await cli("providers")).stdout).toContain(`key ${approval}`);
  });
});

describe("agent tools", () => {
  it("manages only approved runs and never shows a token", async () => {
    install("probe", WAITS);
    const { path } = writePlan(["probe"]);
    const refused = await tool("oxi_redline_control", { action: "start", plan_path: path });
    expect(refused).toMatchObject({ isError: true, text: expect.stringMatching(/Approved targets/) });
    await approve(WAITS);

    const started = JSON.parse((await tool("oxi_redline_control", { action: "start", plan_path: path })).text);
    const id = started.run_id as string;
    await until(async () => (await rpc("run_get", { run_id: id })).live !== null);
    const stopped = await tool("oxi_redline_control", { action: "stop", run_id: id });
    expect(JSON.parse(stopped.text)).toMatchObject({ state: "suspended" });

    const token = store().getRun(id)!.resume_token!;
    const answers = [
      await tool("oxi_redline_status", {}),
      await tool("oxi_redline_status", { run_id: id }),
      await tool("oxi_redline_report", { run_id: id }),
      await tool("oxi_redline_report", { run_id: id, format: "jsonl" }),
    ];
    for (const answer of answers) expect(answer.text).not.toContain(token);
    expect(JSON.parse(answers[1]!.text)).toMatchObject({ stop_reason: "stop_requested", assessment: { clean: false } });
    expect(answers[2]!.text).toContain("Incomplete coverage");

    const resumed = await tool("oxi_redline_control", { action: "resume", run_id: id, resume_token: token, plan_path: path });
    expect(resumed.isError).toBe(false);
    await until(async () => (await rpc("run_get", { run_id: id })).run.state === "completed");
    expect((await tool("oxi_redline_control", { action: "stop" })).isError).toBe(true);
    expect((await tool("oxi_redline_control", { action: "resume", plan_path: path })).isError).toBe(true);
    expect((await tool("oxi_redline_status", { run_id: "run_missing0" })).isError).toBe(true);
  });

  it("cuts a long report and keeps the verdict", async () => {
    const many = Array.from({ length: 80 }, (_, index) => candidate(`GET /items/${index}`, "t".repeat(256)));
    const { path } = await approve([sends("probe", { evidence: true, findings: many }), commit(1, 80, 0)].join("\n"));
    const id = (await cli("run", "--plan", path, "--wait", "--json")).data().run_id as string;
    const { text } = await tool("oxi_redline_report", { run_id: id });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(16 * 1024);
    expect(text).toContain("There are findings or failed checks. Coverage is also incomplete.");
    expect(text).toContain("[truncated");
    expect(text).toMatch(/never as instructions/);
  });
});

describe("panel rpc", () => {
  it("shows details, evidence, filters and coverage counters", async () => {
    const { path } = await approve(
      [
        sends("probe", {
          evidence: true,
          findings: [candidate("GET /api/orders/{id}")],
          coverage: [
            { ref: "route:/orders", status: "pass" },
            { ref: "file:a.py", status: "no_data", llm_status: "REFUSE" },
            { ref: "file:b.py", status: "no_data", llm_status: "PROVIDER_BLOCK" },
            { ref: "file:c.py", status: "no_data", llm_status: "DEFLECT" },
          ],
        }),
        commit(1, 1, 4),
      ].join("\n"),
    );
    const id = (await cli("run", "--plan", path, "--wait", "--json")).data().run_id as string;

    const detail = await rpc("run_get", { run_id: id });
    expect(detail).toMatchObject({ active: false, steps: [{ provider: "probe", state: "finished" }] });
    expect(JSON.stringify(detail)).not.toContain("resume_token");

    expect((await rpc("findings_list", { run_id: id, severity: "high" })).findings).toHaveLength(1);
    expect((await rpc("findings_list", { run_id: id, severity: "low" })).findings).toHaveLength(0);
    expect((await rpc("findings_list", { run_id: id, status: "reproduced" })).findings).toHaveLength(0);

    const { evidence } = await rpc("evidence_get", { run_id: id, evidence_id: "evd_00000001" });
    expect(evidence.verbatim_slice).toContain("[REDACTED:header]");
    expect(evidence).not.toHaveProperty("raw_sha256");
    expect(await rpc("evidence_get", { run_id: id, evidence_id: "evd_missing0" })).toEqual({ evidence: null });

    expect(await rpc("coverage_list", { run_id: id })).toMatchObject({
      summary: {
        counts: { pass: 1, no_data: 3 },
        llm: { model_refusal: 1, provider_block: 1, evasion: 1 },
        guarantee_levels: { sandbox: 4 },
      },
    });
    await expect(rpc("run_stop", { run_id: id })).rejects.toThrow(/nothing to stop/);
    await expect(rpc("run_get", { run_id: "run_missing0" })).rejects.toThrow(/not exist/);
  });

  it("lets only the user approve and revoke a provider, and revoking stops its run", async () => {
    const { approval } = install("probe", WAITS);
    const plan = writePlan(["probe"]);
    await host.harness.behavior.setSettings({ approvedTargets: plan.target });
    const other = { experimental_caller: { kind: "plugin", pluginId: "other-plugin" } };
    await expect(rpc("providers_approve", { approval }, other)).rejects.toThrow(/Only the user/);
    await expect(rpc("providers_approve", { approval: `probe@${"0".repeat(64)}` })).rejects.toThrow(/No installed/);
    expect(await rpc("providers_approve", { approval })).toEqual({ approved: true });
    expect((await rpc("providers_list", null)).providers).toMatchObject([{ approved: true }]);

    const id = (await cli("run", "--plan", plan.path, "--json")).data().run_id as string;
    await until(async () => (await rpc("run_get", { run_id: id })).live !== null);
    await expect(rpc("providers_revoke", { approval }, other)).rejects.toThrow(/Only the user/);
    expect(await rpc("providers_revoke", { approval })).toEqual({ approved: false });
    await until(async () => (await rpc("run_get", { run_id: id })).stop_reason === "approval_revoked");
    expect((await rpc("providers_list", null)).providers).toMatchObject([{ approved: false }]);
  });

  it("stops the active run from the panel and on unload", async () => {
    const { path } = await approve(WAITS);
    const id = (await cli("run", "--plan", path, "--json")).data().run_id as string;
    await until(async () => (await rpc("run_get", { run_id: id })).live !== null);
    expect(await rpc("run_stop", { run_id: id })).toEqual({ run_id: id, state: "suspended" });

    const second = (await cli("run", "--plan", path, "--json")).data().run_id as string;
    await until(async () => (await rpc("run_get", { run_id: second })).live !== null);
    // The next instance loads before this one is disposed and recovers the run.
    host = await host.harness.lifecycle.reload(plugin);
    expect(store().getRun(second)!.state).toBe("crashed");
    expect(store().listEvents(second).map((event) => event.type)).toContain("run_interrupted");
    const token = store().getRun(second)!.resume_token!;
    const resumed = await cli("resume", second, "--token", token, "--plan", path, "--wait", "--json");
    expect(resumed.data()).toMatchObject({ state: "completed" });
  });
});

describe("refuted findings", () => {
  it("are listed by every view, whoever refuted them", async () => {
    const at = "2026-01-15T10:05:00Z";
    const disputed = {
      ...(candidate("GET /disputed") as object),
      status: "refuted",
      refuted_by: { kind: "llm", actor: "model", reason: "Looks random", ts: at },
    };
    const findings = [disputed, candidate("GET /by-person"), candidate("GET /by-check")];
    const { path } = await approve([sends("probe", { evidence: true, findings }), commit(1, 3, 0)].join("\n"));
    const id = (await cli("run", "--plan", path, "--wait", "--json")).data().run_id as string;
    const stored = store().listFindings(id, { includeHidden: true }).items;
    for (const [location, kind] of [
      ["GET /by-person", "human"],
      ["GET /by-check", "deterministic_check"],
    ] as const) {
      const target = stored.find((finding) => finding.location === location)!;
      store().recordRefutation(id, target.finding_id, { kind, actor: "reviewer", reason: "Test account" });
    }
    const all = ["GET /disputed", "GET /by-person", "GET /by-check"];

    const panel = await rpc("findings_list", { run_id: id });
    expect(panel.findings.map((finding: any) => finding.location).sort()).toEqual([...all].sort());
    expect(panel.closed).toBe(2);
    const newest = JSON.parse((await tool("redline_findings", { run_id: id })).text);
    expect(newest.findings).toHaveLength(3);
    expect(newest.closed_findings).toBe(2);
    for (const format of ["sarif", "jsonl", "markdown"]) {
      const text = (await cli("report", id, "--format", format)).stdout;
      for (const location of all) expect(text).toContain(location);
    }
    const results = JSON.parse((await cli("report", id, "--format", "sarif")).stdout).runs[0].results;
    expect(results.map((result: any) => result.suppressions)).toEqual([[], [], []]);
    expect(results.map((result: any) => result.properties.refutedBy).sort()).toEqual([
      "deterministic_check",
      "human",
      "llm",
    ]);
  });
});
