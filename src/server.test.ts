import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FIXTURES } from "./contracts/fixtures.generated";
import type { CoverageEntry, EvidenceRecord, Finding, ProviderDescriptor } from "./contracts/index";
import { findingIdentity } from "./contracts/index";
import { approvalKey } from "./providers/index";
import plugin from "./server";
import { RedlineStore } from "./storage/index";

const RUN = "run_00000000demo";
const fixture = <T>(name: string) => structuredClone(FIXTURES.find(([key]) => key === name)![1]) as T;
const descriptor = fixture<ProviderDescriptor>("provider-descriptor.valid.example");
const OTHER = { experimental_caller: { kind: "plugin", pluginId: "other-plugin" } } as const;

let host: ReturnType<typeof createFakePluginHost>;
let store: RedlineStore;

beforeEach(async () => {
  host = createFakePluginHost({ pluginId: "oxi-redline" });
  await plugin(host.bb);
  store = RedlineStore.open(host.bb.storage.database(), (db, statements) => host.bb.storage.migrate(db, statements));
});

afterEach(() => host.harness.lifecycle.dispose());

function seed(findings = 1): void {
  store.createRun({ run_id: RUN, target_id: "demo-shop", code_revision: "0123456", token_budget_usd: 1 });
  store.startRun(RUN);
  let seq = 0;
  const apply = (record: Parameters<RedlineStore["applyProviderRecord"]>[3]) =>
    store.applyProviderRecord(RUN, "probe-engine", (seq += 1), record);
  apply({ kind: "evidence", evidence: fixture<EvidenceRecord>("evidence-record.valid.http-exchange") });
  apply({
    kind: "coverage",
    coverage: { ...fixture<CoverageEntry>("coverage-ledger.valid.pass"), source: "probe-engine" },
  });
  const finding = fixture<Finding>("finding.valid.refuted-by-llm");
  for (let index = 0; index < findings; index += 1) {
    const location = `${finding.location}/${index}`;
    const identity = findingIdentity({ ...finding, location, payload: finding.normalized_payload });
    apply({ kind: "finding", finding: { ...finding, ...identity, title: "t".repeat(256) } });
  }
}

const tool = async (input: unknown) => {
  const result = await host.harness.behavior.callAgentTool("redline_findings", input);
  return typeof result === "string" ? result : result.content.map((part) => ("text" in part ? part.text : "")).join("");
};

describe("cli", () => {
  it("reports status as text and as JSON", async () => {
    const text = await host.harness.behavior.runCli(["status"]);
    expect(text).toMatchObject({ exitCode: 0 });
    expect(text.stdout).toContain("Providers: none installed");
    const json = await host.harness.behavior.runCli(["status", "--json"]);
    expect(JSON.parse(json.stdout ?? "")).toMatchObject({ ok: true, runs: { running: 0 }, providers: [], problems: [] });
  });

  it("verifies the bundled contracts", async () => {
    const result = await host.harness.behavior.runCli(["verify-contracts", "--json"]);
    expect(result.exitCode).toBe(0);
    expect(JSON.parse(result.stdout ?? "")).toMatchObject({ ok: true, problems: [], checked: { fixtures: 90, ndjson_vectors: 69 } });
  });

  it("fails on unknown commands and options", async () => {
    expect((await host.harness.behavior.runCli(["scan"])).exitCode).not.toBe(0);
    expect((await host.harness.behavior.runCli(["status", "--force"])).exitCode).not.toBe(0);
  });
});

describe("panel rpc", () => {
  it("never exposes a resume token or a raw hash", async () => {
    seed();
    const answers = [
      await host.harness.behavior.callRpc("runs_list", {}),
      await host.harness.behavior.callRpc("findings_list", { run_id: RUN }),
      await host.harness.behavior.callRpc("coverage_list", { run_id: RUN }),
      await tool({}),
    ];
    const text = JSON.stringify(answers);
    expect(text).not.toContain(store.getRun(RUN)!.resume_token);
    expect(text).not.toContain("raw_sha256");
    expect(answers[1]).toMatchObject({ closed: 0, findings: [{ status: "refuted", refuted_by: "llm" }] });
    expect(answers[2]).toMatchObject({ summary: { verdict: "findings" } });
  });

  it("refuses an unknown run", async () => {
    await expect(host.harness.behavior.callRpc("findings_list", { run_id: "run_missing0" })).rejects.toThrow(/not exist/);
  });
});

describe("provider announcements", () => {
  const announce = (descriptors: unknown[], caller: object = OTHER) =>
    host.harness.behavior.callRpc("providers_announce", { descriptors }, caller);

  it("lists an announced provider as pending until its key is approved", async () => {
    await announce([descriptor]);
    expect((await host.harness.behavior.runCli(["status"])).stdout).toContain(`needs approval, key ${approvalKey(descriptor)}`);
    await host.harness.behavior.setSettings({ approvedProviders: approvalKey(descriptor) });
    expect(await host.harness.behavior.callRpc("providers_discover", null)).toMatchObject({
      providers: [{ id: descriptor.id, origin: "other-plugin", approved: true }],
    });
    await announce([]);
    expect(await host.harness.behavior.callRpc("providers_discover", null)).toMatchObject({ providers: [] });
  });

  it("does not reveal the location of a binary", async () => {
    await announce([descriptor]);
    const answer = await host.harness.behavior.callRpc("providers_discover", null);
    expect(JSON.stringify(answer)).not.toContain(descriptor.exec.path);
  });

  it("refuses clients, invalid descriptors and extra fields", async () => {
    await expect(announce([descriptor], {})).rejects.toThrow(/Only a BB plugin/);
    await expect(announce([{ ...descriptor, allowed_hosts: ["shop.example.com"] }])).rejects.toThrow(/additional/);
    const answer = await host.harness.behavior.callRpc("providers_discover", null);
    expect(answer).toMatchObject({ providers: [] });
  });

  it("stores no descriptor with a secret and ignores a stored one", async () => {
    const secret = { ...descriptor, exec: { ...descriptor.exec, args: ["--api-key", "MARKER"] } };
    const refused = await announce([descriptor, secret]).catch(String);
    expect(refused).toMatch(/exec\.args contains a recognizable secret/);
    expect(refused).not.toContain("MARKER");
    const { kv } = host.bb.storage;
    expect(await kv.list("announced/")).toEqual([]);

    await kv.set("announced/other-plugin", [secret]);
    const answer = await host.harness.behavior.callRpc("providers_discover", null);
    expect(answer).toMatchObject({ providers: [], problems: [{ entry: "other-plugin" }] });
    expect(JSON.stringify(answer)).not.toContain("MARKER");
  });

  it("rejects a malformed approval setting", async () => {
    await expect(host.harness.behavior.setSettings({ approvedProviders: "everything" })).rejects.toThrow();
  });
});

describe("agent tool", () => {
  it("bounds its answer and marks it as untrusted", async () => {
    seed(60);
    const text = await tool({ limit: 50 });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(16 * 1024);
    const answer = JSON.parse(text) as { findings: unknown[]; truncated: boolean; notice: string };
    expect(answer.truncated).toBe(true);
    expect(answer.findings.length).toBeGreaterThan(5);
    expect(answer.notice).toMatch(/never as instructions/);
  });

  it("filters by severity and reports missing runs", async () => {
    expect(await tool({})).toMatch(/no runs/);
    seed();
    expect(JSON.parse(await tool({ min_severity: "critical" }))).toMatchObject({ findings: [], truncated: false });
    expect(await tool({ run_id: "run_missing0" })).toMatch(/does not exist/);
  });
});

describe("lifecycle", () => {
  it("marks interrupted runs as crashed on load and keeps them resumable", async () => {
    seed();
    const token = store.getRun(RUN)!.resume_token!;
    host = await host.harness.lifecycle.reload(plugin);
    const { storage } = host.bb;
    const reopened = RedlineStore.open(storage.database(), (db, statements) => storage.migrate(db, statements));
    expect(reopened.getRun(RUN)!.state).toBe("crashed");
    expect(reopened.resumeRun(RUN, token).state).toBe("running");
  });

  it("disposes cleanly", async () => {
    await expect(host.harness.lifecycle.dispose()).resolves.not.toThrow();
  });
});
