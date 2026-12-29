// @vitest-environment jsdom
// The whole path: register the built-in provider, approve it, run a plan of two
// dependent steps in a live child process, export the run and show it in the panel.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { fireEvent, within } from "@testing-library/react";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import {
  INJECTION,
  buildPluginRoot,
  labManifest,
  startLabTarget,
  writeCheckFile,
  writeConfigDirectory,
  type LabTarget,
} from "../builtin/testing";
import { startForwardProxy, type ForwardProxy } from "../probes/http/testing-proxy";
import plugin from "../server";
import { RedlineStore } from "../storage/index";
import { scanPlan } from "./cli";
import { parsePlan, targetApprovalKey } from "./plan";
import { validateSarif210 } from "./sarif-core";

const installed = vi.hoisted(() => ({ root: "" }));
// The tests run from source, where no built bundle exists.
vi.mock("../builtin/register", async (original) => ({
  ...(await original<typeof import("../builtin/register")>()),
  findPluginRoot: async () => installed.root,
}));

const ID = "redline-ts-security";

let host: ReturnType<typeof createFakePluginHost>;
let directory: string;
let lab: LabTarget;
let proxy: ForwardProxy;
let slot: ReturnType<typeof renderSlot> | undefined;

beforeAll(async () => {
  installed.root = await buildPluginRoot(mkdtempSync(join(tmpdir(), "redline-root-")));
}, 120_000);
afterAll(() => rmSync(installed.root, { recursive: true, force: true }));

beforeEach(async () => {
  directory = mkdtempSync(join(tmpdir(), "redline-e2e-"));
  host = createFakePluginHost({ pluginId: "oxi-redline" });
  await plugin(host.bb);
  lab = await startLabTarget();
  proxy = await startForwardProxy();
});

afterEach(async () => {
  slot?.lifecycle.unmount();
  slot = undefined;
  await host.harness.lifecycle.dispose();
  await proxy.close();
  await lab.close();
  rmSync(directory, { recursive: true, force: true });
});

const store = () =>
  RedlineStore.open(host.bb.storage.database(), (db, statements) => host.bb.storage.migrate(db, statements));

const cli = async (...argv: string[]) => {
  const result = await host.harness.behavior.runCli(argv);
  return { ...result, data: () => JSON.parse(result.stdout ?? "") as any };
};

const tool = async (name: string, input: unknown) => {
  const result = await host.harness.behavior.callAgentTool(name, input);
  return typeof result === "string" ? result : result.content.map((part) => ("text" in part ? part.text : "")).join("");
};

const rpc = (method: string, input: unknown) => host.harness.behavior.callRpc(method, input) as Promise<any>;

async function register(): Promise<string> {
  const written = await cli("providers", "register-builtin", "--json", "--binaries", join(directory, "none"));
  expect(written.exitCode, written.stderr).toBe(0);
  return written.data().registered[0].approval as string;
}

function writePlan(): { path: string; target: string } {
  const text = JSON.stringify({
    plan_version: 1,
    target_manifest: labManifest(lab.port),
    level: "L2",
    code_revision: "0123456",
    token_budget_usd: 0,
    steps: [
      {
        provider: ID,
        id: "config",
        parameters: { module: "config_audit", target_dir: writeConfigDirectory(directory) },
        produces_facts: ["config.reviewed"],
      },
      {
        provider: ID,
        id: "verify",
        depends_on: ["config"],
        requires_facts: ["config.reviewed"],
        parameters: { module: "http_verify", check_path: writeCheckFile(directory, lab.url), proxy_url: proxy.url },
      },
    ],
  });
  const path = join(directory, "plan.json");
  writeFileSync(path, text);
  return { path, target: targetApprovalKey(parsePlan(text).target_manifest) };
}

describe("full cycle with the built-in provider", () => {
  it("runs two dependent steps, exports them and shows them", async () => {
    const approval = await register();
    const { path, target } = writePlan();

    // Registration approved nothing.
    expect((await cli("providers", "--json")).data().providers).toMatchObject([{ id: ID, approved: false }]);
    await host.harness.behavior.setSettings({ approvedTargets: target });
    expect((await cli("run", "--plan", path, "--json")).data()).toMatchObject({ ok: false });
    expect(lab.seen).toEqual([]);

    await host.harness.behavior.setSettings({ approvedProviders: approval, approvedTargets: target });
    const finished = await cli("run", "--plan", path, "--wait", "--json");
    expect(finished.data(), finished.stderr).toMatchObject({ state: "completed", outcome: "findings" });
    const runId = finished.data().run_id as string;
    expect(host.bb.storage.database().pragma("journal_mode", { simple: true })).toBe("wal");

    const run = (await rpc("run_get", { run_id: runId })).run;
    expect(run).toMatchObject({ state: "completed", outcome: "findings" });
    expect((await rpc("run_get", { run_id: runId })).steps).toMatchObject([
      { id: "config", state: "finished" },
      { id: "verify", state: "finished" },
    ]);

    const data = store();
    const findings = data.listFindings(runId, { limit: 100, includeHidden: true }).items;
    const verified = findings.find((finding) => finding.attack_class === "mass-assignment")!;
    expect(verified).toMatchObject({ status: "reproduced", reproduced_by: { kind: "deterministic_reexecutor" } });
    expect(findings.length).toBeGreaterThan(1);
    const coverage = data.listCoverage(runId, { limit: 200 });
    expect(coverage).toContainEqual(
      expect.objectContaining({
        source: ID,
        coverage_ref: expect.stringMatching(/^route:PATCH \/api\/profile#cleanup \[http_verify [0-9a-f]{8}\] \[step verify\]$/),
        status: "fail",
      }),
    );
    const record = data.getEvidence(runId, verified.reproduced_by!.evidence_id)!;
    // Stored as received, so the hash of the record still holds.
    expect(record.verbatim_slice).toContain(INJECTION);
    expect(record.verbatim_slice).toContain("CLEANUP FAILED");

    const sarif = JSON.parse((await cli("report", runId, "--format", "sarif")).stdout!) as any;
    expect(validateSarif210(sarif)).toEqual({ ok: true, problems: [] });
    expect(sarif.runs[0].results).toHaveLength(findings.length);
    const jsonl = (await cli("report", runId, "--format", "jsonl")).stdout!.trim().split("\n").map((line) => JSON.parse(line));
    expect(jsonl.filter((line) => line.type === "evidence").map((line) => line.evidence_id)).toContain(record.evidence_id);
    const markdown = (await cli("report", runId, "--format", "markdown")).stdout!;
    expect(markdown).toContain("findings");
    expect(markdown).toContain("#cleanup");

    const report = await tool("oxi_redline_report", { run_id: runId });
    expect(report).toContain("im_start");
    for (const token of ["<|im_start|>", "<|im_end|>"]) expect(report).not.toContain(token);

    // The panel over the answers of the live server.
    const app = await loadPluginApp(() => import("../app"));
    const answer = (method: string) => (input: unknown) => rpc(method, input);
    slot = renderSlot(app.navPanels[0]!, { subPath: "" }, {
      rpc: Object.fromEntries(
        ["status", "runs_list", "run_get", "findings_list", "evidence_get", "coverage_list"].map((method) => [
          method,
          answer(method),
        ]),
      ),
    } as never);
    await slot.findByText("demo-lab");
    const row = document.querySelector<HTMLElement>(`li[data-run="${runId}"]`)!;
    within(row).getByText("completed");
    within(row).getByText("Findings");
    fireEvent.click(slot.getByRole("button", { name: `Show run ${runId}` }));
    await within(row).findByText("Outcome");
    within(row).getByText(ID + " (config)");
    within(row).getByText(ID + " (verify)");
    fireEvent.mouseDown(slot.getByRole("tab", { name: "Coverage" }), { button: 0 });
    await slot.findAllByText(/#cleanup/);
  }, 120_000);

  it("scans one module of an approved manifest and refuses without the approvals", async () => {
    const approval = await register();
    const manifest = join(directory, "manifest.json");
    writeFileSync(manifest, JSON.stringify(labManifest(lab.port)));
    const argv = [
      "scan",
      "--manifest",
      manifest,
      "--module",
      "config_audit",
      "--param",
      `target_dir=${writeConfigDirectory(directory)}`,
      "--wait",
      "--json",
    ];
    const refused = await cli(...argv);
    expect(refused.data()).toMatchObject({ ok: false, error: { code: "target_not_approved" } });

    const target = targetApprovalKey(JSON.parse(readFileSync(manifest, "utf8")));
    await host.harness.behavior.setSettings({ approvedTargets: target });
    expect((await cli(...argv)).data()).toMatchObject({ ok: false });
    expect(store().listRuns()).toEqual([]);

    await host.harness.behavior.setSettings({
      approvedProviders: approval,
      approvedTargets: target,
    });
    const finished = await cli(...argv);
    expect(finished.data(), finished.stderr).toMatchObject({ state: "completed", outcome: "findings" });
  }, 60_000);

  it.each([
    ["config_audit", "L0", []],
    ["sast", "L0", []],
    ["dast", "L1", []],
    ["dast", "L1", ["tool=katana"]],
    ["dast", "L1", ["tool=httpx"]],
    ["dast", "L2", ["tool=nuclei"]],
    ["dast", "L2", ["tool=schemathesis"]],
    ["dast", "L2", ["tool=playwright"]],
    ["http_verify", "L2", []],
  ])("plans a scan of %s at level %s (%j)", async (module, level, params) => {
    const manifest = join(directory, "manifest.json");
    writeFileSync(manifest, JSON.stringify(labManifest(lab.port)));
    expect((await scanPlan({ manifestPath: manifest, module, params })).level).toBe(level);
  });

  it.each([
    [["--param", "novalue"], "invalid_plan"],
    [["--param", "module=sast"], "invalid_plan"],
    [["--param", "a=1", "--param", "a=2"], "invalid_plan"],
  ])("refuses the scan parameters %j", async (extra, code) => {
    const manifest = join(directory, "manifest.json");
    writeFileSync(manifest, JSON.stringify(labManifest(lab.port)));
    const result = await cli("scan", "--manifest", manifest, "--module", "config_audit", ...extra, "--json");
    expect(result.data()).toMatchObject({ ok: false, error: { code } });
  });
});

it("refreshes an already open empty Providers tab after registration", async () => {
  const app = await loadPluginApp(() => import("../app"));
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, {
    rpc: Object.fromEntries(
      ["status", "runs_list", "providers_list"].map((method) => [method, (input: unknown) => rpc(method, input)]),
    ),
  } as never);
  vi.spyOn(host.bb.realtime, "publish").mockImplementation((topic, value) => {
    void slot!.behavior.emitRealtime(topic, value);
  });
  fireEvent.mouseDown(slot.getByRole("tab", { name: "Providers" }), { button: 0 });
  await slot.findByText("No providers are installed.");
  await register();
  await slot.findByText("waiting for approval");
});
