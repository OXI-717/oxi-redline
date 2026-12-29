// The panel methods for targets and launching. Only synthetic data.
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { TargetView } from "./api";
import type { TargetManifest } from "./contracts/index";
import { targetApprovalKey } from "./orchestrator/plan";
import { currentManifest, installProvider, passing, planDocument, progress } from "./orchestrator/testing";
import plugin from "./server";

const PLUGIN = { experimental_caller: { kind: "plugin", pluginId: "other-plugin" } } as const;
let host: ReturnType<typeof createFakePluginHost>;

beforeEach(async () => {
  host = createFakePluginHost({ pluginId: "oxi-redline" });
  await plugin(host.bb);
});

afterEach(() => host.harness.lifecycle.dispose());

const rpc = <T = unknown>(method: string, input: unknown, options?: object) =>
  host.harness.behavior.callRpc(method, input, options) as Promise<T>;
const save = (manifest: unknown) =>
  rpc<TargetView>("targets_save", { manifest: typeof manifest === "string" ? manifest : JSON.stringify(manifest) });
const list = async () => (await rpc<{ targets: TargetView[] }>("targets_list", null)).targets;

/** Installs a scripted provider under an id and approves it. */
async function approveProvider(id: string, behavior: string) {
  const directory = host.bb.storage.experimental_directory();
  const { approval } = installProvider(directory, id, behavior);
  await rpc("providers_approve", { approval });
  return join(directory, "providers.d", id);
}

const state = async (runId: string) =>
  (await rpc<{ run: { state: string }; stop_reason: string | null }>("run_get", { run_id: runId }));

async function until(runId: string, wanted: string): Promise<void> {
  for (let attempt = 0; attempt < 400; attempt += 1) {
    if ((await state(runId)).run.state === wanted) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`The run never became ${wanted}`);
}

describe("saved targets", () => {
  it("saves a valid manifest as not approved and redacts the contact address", async () => {
    const manifest = currentManifest();
    const view = await save(manifest);
    expect(view).toMatchObject({ target_id: "demo-shop", approved: false, approval: targetApprovalKey(manifest) });
    expect(view.manifest!.emergency_contact.address).toBe("[REDACTED:email]");
    // Redaction keeps the key: the saved manifest is the one that gets approved.
    expect(targetApprovalKey(view.manifest!)).toBe(view.approval);
    expect(await list()).toEqual([view]);
    expect(JSON.stringify(await host.bb.storage.kv.get("targets/demo-shop"))).not.toContain("oncall@");
  });

  it.each([
    ["not JSON", "{"],
    ["a duplicate key", '{"target_id":"a","target_id":"b"}'],
    ["a missing field", JSON.stringify({ schema_version: "1.0.0", target_id: "demo-shop" })],
    ["an unknown field", JSON.stringify({ ...currentManifest(), extra: true })],
    ["a reversed window", JSON.stringify({ ...currentManifest(), window_utc: { start: "2026-01-02T00:00:00Z", end: "2026-01-01T00:00:00Z" } })],
  ])("refuses %s and stores nothing", async (_name, text) => {
    await expect(save(text)).rejects.toThrow(/manifest/i);
    expect(await host.bb.storage.kv.list("targets/")).toEqual([]);
  });

  it("refuses a secret without repeating it", async () => {
    // Built in parts so that no token-shaped text is committed.
    const secret = ["ghp", "_", "A1b2".repeat(9)].join("");
    for (const manifest of [
      { ...currentManifest(), excluded_paths: [`/cb?access_token=${secret}`] },
      { ...currentManifest(), emergency_contact: { role: "operator", channel: "chat", address: secret } },
    ]) {
      const refused = await save(manifest).catch(String);
      expect(refused).toMatch(/secret/);
      expect(refused).not.toContain(secret);
    }
    expect(await host.bb.storage.kv.list("targets/")).toEqual([]);
  });

  it("bounds the number and the size of saved targets", async () => {
    const big = { ...currentManifest(), excluded_paths: Array.from({ length: 40 }, (_, i) => `/${i}/${"a".repeat(2000)}`) };
    await expect(save(big)).rejects.toThrow(/too large/);
    for (let index = 0; index < 64; index += 1) await save({ ...currentManifest(), target_id: `target-${index}` });
    await expect(save({ ...currentManifest(), target_id: "one-too-many" })).rejects.toThrow(/At most 64/);
    // Replacing a saved target still works.
    await save({ ...currentManifest(), target_id: "target-0", max_concurrency: 1 });
  });

  it("approves and revokes a saved manifest, and lists keys that have none", async () => {
    const { approval } = await save(currentManifest());
    await expect(rpc("targets_approve", { approval: `demo-shop@${"0".repeat(64)}` })).rejects.toThrow(/reload/);
    expect(await rpc("targets_approve", { approval })).toEqual({ approved: true });
    expect(await list()).toMatchObject([{ approval, approved: true }]);

    // A changed manifest needs a new approval; the old key stays revocable.
    const changed = await save({ ...currentManifest(), max_concurrency: 1 });
    expect(changed.approved).toBe(false);
    expect(await list()).toMatchObject([
      { approval: changed.approval, approved: false },
      { target_id: "demo-shop", approval, approved: true, manifest: null, updated_at: null },
    ]);
    expect(await rpc("targets_revoke", { approval })).toEqual({ approved: false });
    expect(await list()).toHaveLength(1);
  });

  it("deletes the manifest and keeps the approval visible", async () => {
    const { approval } = await save(currentManifest());
    await rpc("targets_approve", { approval });
    expect(await rpc("targets_delete", { target_id: "demo-shop" })).toEqual({ deleted: true });
    expect(await list()).toMatchObject([{ approval, approved: true, manifest: null }]);
    expect(await rpc("targets_delete", { target_id: "demo-shop" })).toEqual({ deleted: false });
  });

  it("lets only the app of the user change targets or start runs", async () => {
    const { approval } = await save(currentManifest());
    for (const [method, input] of [
      ["targets_save", { manifest: JSON.stringify(currentManifest()) }],
      ["targets_delete", { target_id: "demo-shop" }],
      ["targets_approve", { approval }],
      ["targets_revoke", { approval }],
      ["run_start", { mode: "scan", target_id: "demo-shop", module: "config_audit" }],
    ] as const) {
      await expect(rpc(method, input, PLUGIN)).rejects.toThrow(/Only the user/);
    }
    expect(await list()).toMatchObject([{ approved: false }]);
  });

  it("gives agents no tool that approves or saves a target", async () => {
    const names = host.harness.registrations.agentTools.map((tool) => tool.name);
    expect(names.sort()).toEqual(["oxi_redline_control", "oxi_redline_report", "oxi_redline_status", "redline_findings"]);
    const commands = await host.harness.behavior.runCli(["targets_approve"]);
    expect(commands.exitCode).not.toBe(0);
  });
});

describe("run_start", () => {
  const scan = (extra: object = {}) =>
    rpc<{ run_id: string; target_id: string; state: string }>("run_start", {
      mode: "scan",
      target_id: "demo-shop",
      module: "config_audit",
      parameters: { target_dir: "/nonexistent" },
      ...extra,
    });

  it("refuses a target that is not approved, then a provider that is not approved", async () => {
    await expect(scan()).rejects.toThrow(/No target/);
    const { approval } = await save(currentManifest());
    await expect(scan()).rejects.toThrow(/Approved targets/);
    await rpc("targets_approve", { approval });
    await expect(scan()).rejects.toThrow(/redline-ts-security is not installed/);
    installProvider(host.bb.storage.experimental_directory(), "redline-ts-security", passing("redline-ts-security"));
    await expect(scan()).rejects.toThrow(/redline-ts-security is not approved/);
    expect(await rpc("runs_list", {})).toEqual({ runs: [] });
  });

  it("starts one module of a provider against a saved target", async () => {
    const { approval } = await save(currentManifest());
    await rpc("targets_approve", { approval });
    await approveProvider("redline-ts-security", passing("redline-ts-security"));
    const started = await scan();
    expect(started).toMatchObject({ target_id: "demo-shop", state: "running" });
    await until(started.run_id, "completed");
  });

  it.each([
    ["tls_probe", "redline-engine"],
    ["self-test", "outpost-agent"],
  ])("sends %s to %s", async (module, provider) => {
    const { approval } = await save(currentManifest());
    await rpc("targets_approve", { approval });
    await approveProvider(provider, passing(provider));
    const started = await scan({ module, parameters: {} });
    await until(started.run_id, "completed");
  });

  it("keeps the level inside the manifest and refuses a second module selector", async () => {
    const { approval } = await save(currentManifest());
    await rpc("targets_approve", { approval });
    await expect(scan({ level: "L3" })).rejects.toThrow(/max_level/);
    await expect(scan({ module: "load", parameters: {} })).rejects.toThrow(/max_level/);
    await expect(scan({ parameters: { module: "dast" } })).rejects.toThrow(/module/);
    await expect(scan({ module: "tls_probe", parameters: { action: "load" } })).rejects.toThrow(/action/);
  });

  it("starts a full plan through the same gate", async () => {
    await approveProvider("probe", passing("probe"));
    const manifest = currentManifest();
    const start = (document: object) => rpc<{ run_id: string }>("run_start", { mode: "plan", plan: JSON.stringify(document) });
    await expect(start(planDocument(["probe"], { target_manifest: manifest }))).rejects.toThrow(/Approved targets/);
    await host.harness.behavior.setSettings({ approvedTargets: targetApprovalKey(manifest) });
    const past = { ...manifest, window_utc: { start: "2026-01-15T10:00:00Z", end: "2026-01-15T12:00:00Z" } };
    await expect(start(planDocument(["probe"], { target_manifest: past }))).rejects.toThrow(/window_utc/);
    await expect(start({ plan_version: 1 })).rejects.toThrow(/plan is invalid/);
    const { run_id } = await start(planDocument(["probe"], { target_manifest: manifest }));
    await until(run_id, "completed");
  });

  it("is stopped when the approval of its target is revoked", async () => {
    const { approval, manifest } = await save(currentManifest());
    await rpc("targets_approve", { approval });
    await approveProvider("probe", `${progress("waiting")}\nawait new Promise(() => {});`);
    const { run_id } = await rpc<{ run_id: string }>("run_start", {
      mode: "plan",
      plan: JSON.stringify(planDocument(["probe"], { target_manifest: manifest as TargetManifest })),
    });
    await rpc("targets_revoke", { approval });
    await until(run_id, "suspended");
    expect((await state(run_id)).stop_reason).toBe("approval_revoked");
  });
});
