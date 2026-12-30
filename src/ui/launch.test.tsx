// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { fireEvent, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { ProviderView, RunView, TargetView } from "../api";
import type { TargetManifest } from "../contracts/types";
import { parsePlan } from "../orchestrator/plan";
import { currentManifest } from "../orchestrator/testing";

const AT = "2026-01-15T11:07:49Z";
const target = (id: string, approved: boolean, manifest: TargetManifest | null = { ...currentManifest(), target_id: id }): TargetView => ({
  target_id: id,
  approval: `${id}@${"a".repeat(64)}`,
  approved,
  manifest,
  updated_at: manifest === null ? null : AT,
});
const run: RunView = {
  run_id: "run_00000000demo",
  target_id: "trusted",
  state: "running",
  last_seq: 1,
  token_budget_usd: 0,
  final_balances: null,
  created_at: AT,
  updated_at: AT,
};

let slot: ReturnType<typeof renderSlot> | undefined;
afterEach(() => slot?.lifecycle.unmount());

async function open(rpc: Record<string, (input: any) => unknown>) {
  const app = await loadPluginApp(() => import("../app"));
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, { rpc: { runs_list: () => ({ runs: [] }), ...rpc } } as never);
  fireEvent.mouseDown(slot.getByRole("tab", { name: "Launch" }), { button: 0 });
  return slot;
}
const calls = (method: string) => slot!.inspection.rpcCalls.filter((call) => call.method === method);
const fill = (label: string | RegExp, value: string) =>
  fireEvent.change(slot!.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(slot!.getByRole("button", { name }));
const card = (id: string) => document.querySelector<HTMLElement>(`li[data-target="${id}"]`)!;
const start = () => slot!.getByRole("button", { name: "Start check" }) as HTMLButtonElement;

describe("targets", () => {
  it("asks twice before an approval and revokes at once", async () => {
    const view = await open({
      targets_list: () => ({ targets: [target("fresh", false), target("trusted", true), target("gone", true, null)] }),
      targets_approve: () => ({ approved: true }),
      targets_revoke: () => ({ approved: false }),
    });
    await view.findByRole("button", { name: "Approve fresh" });
    within(card("fresh")).getByText("waiting for approval");
    within(card("fresh")).getByText(/shop\.example\.com/);
    within(card("trusted")).getByText("approved");
    within(card("gone")).getByText(/No saved manifest/);
    click("Approve fresh");
    within(card("fresh")).getByText("Only approve systems you own or have written permission to test.");
    expect(calls("targets_approve")).toHaveLength(0);
    click("Confirm approval of fresh");
    await waitFor(() => expect(calls("targets_approve")).toHaveLength(1));
    expect(calls("targets_approve")[0]!.input).toEqual({ approval: target("fresh", false).approval });
    click("Revoke gone");
    await waitFor(() => expect(calls("targets_revoke")[0]!.input).toEqual({ approval: target("gone", true).approval }));
  });

  it("opens details inside their card, saves an edit and asks twice before deleting", async () => {
    const view = await open({
      targets_list: () => ({ targets: [target("first", false), target("second", false)] }),
      targets_save: () => target("first", false),
      targets_delete: () => ({ deleted: true }),
    });
    await view.findByRole("button", { name: "Show target first" });
    click("Show target first");
    const editor = within(card("first")).getByLabelText("Manifest of first") as HTMLTextAreaElement;
    expect(JSON.parse(editor.value)).toMatchObject({ target_id: "first" });
    fireEvent.change(editor, { target: { value: '{"edited":true}' } });
    click("Save changes to first");
    await waitFor(() => expect(calls("targets_save")[0]!.input).toEqual({ manifest: '{"edited":true}' }));
    click("Delete first");
    expect(calls("targets_delete")).toHaveLength(0);
    click("Confirm deletion of first");
    await waitFor(() => expect(calls("targets_delete")[0]!.input).toEqual({ target_id: "first" }));
  });

  it("builds a manifest from the form and shows a refusal next to the button", async () => {
    let refuse = true;
    const view = await open({
      targets_list: () => ({ targets: [] }),
      targets_save: () => {
        if (refuse) throw new Error("The target manifest is invalid: allowed_hosts");
        return target("demo-shop", false);
      },
    });
    await view.findByText("No targets are saved.");
    click("New target");
    click("Advanced settings & authorization");
    fill("Target ID", "demo-shop");
    fill("Allowed hosts", "shop.example.com, api.example.com");
    fill("Excluded paths", "/admin/delete");
    fill("Window hours from now", "2");
    fill("Contact address", "oncall@example.com");
    fill("Authorization reference", "auth-demo-1");
    fill("Authorization SHA-256", "b".repeat(64));
    click("Save target");
    const alert = await view.findByRole("alert");
    expect(alert.textContent).toMatch(/allowed_hosts/);
    expect(alert.parentElement!.textContent).toContain("Save target");
    refuse = false;
    click("Save target");
    await waitFor(() => expect(view.queryByLabelText("Target ID")).toBeNull());
    const manifest = JSON.parse((calls("targets_save")[1]!.input as { manifest: string }).manifest) as TargetManifest;
    expect(manifest).toMatchObject({
      target_id: "demo-shop",
      network_profile: "dast-passthrough",
      max_level: "L0",
      allowed_hosts: ["shop.example.com", "api.example.com"],
      excluded_paths: ["/admin/delete"],
      allowed_ports: [443],
      ownership_proof: { authorization_ref: "auth-demo-1", checks: [] },
    });
    const { start: from, end } = manifest.window_utc;
    expect(Date.parse(end) - Date.now()).toBeGreaterThan(1.9 * 3_600_000);
    expect(Date.parse(from)).toBeLessThan(Date.now());
  });

  it("adds an ownership check above L0 and accepts raw JSON", async () => {
    const view = await open({ targets_list: () => ({ targets: [] }), targets_save: () => target("demo-shop", false) });
    await view.findByText("No targets are saved.");
    click("New target");
    click("Advanced settings & authorization");
    expect(view.queryByLabelText("Proof subject")).toBeNull();
    fill("Target ID", "demo-shop");
    fill("Max level", "L1");
    fill("Allowed hosts", "shop.example.com");
    fill("Proof subject", "shop.example.com");
    fill("Nonce SHA-256", "c".repeat(64));
    fill("Installation key id", "install-demo");
    click("Save target");
    await waitFor(() => expect(calls("targets_save")).toHaveLength(1));
    const { ownership_proof: proof } = JSON.parse((calls("targets_save")[0]!.input as { manifest: string }).manifest);
    expect(proof.checks).toMatchObject([{ method: "dns-txt", subject: "shop.example.com" }]);
    expect(Date.parse(proof.checks[0].expires_at) - Date.parse(proof.checks[0].verified_at)).toBe(24 * 3_600_000);

    click("New target");
    click("Paste JSON instead");
    fill("TargetManifest JSON", '{"raw":1}');
    click("Save target");
    await waitFor(() => expect(calls("targets_save")[1]!.input).toEqual({ manifest: '{"raw":1}' }));
  });
});

describe("simplified target form", () => {
  const ESSENTIAL = ["Target ID", "Allowed hosts", "Max level", "Contour"];
  const toggle = () => slot!.getByRole("button", { name: "Advanced settings & authorization" });
  const form = () => toggle().closest("div.space-y-3")!;

  async function newTarget(save: () => unknown = () => target("demo-shop", false)) {
    const view = await open({ targets_list: () => ({ targets: [] }), targets_save: save });
    await view.findByText("No targets are saved.");
    click("New target");
    return view;
  }

  it("shows four fields until the advanced settings are opened", async () => {
    const view = await newTarget();
    expect([...form().querySelectorAll("label")].map((label) => label.textContent)).toEqual(ESSENTIAL);
    expect(toggle().getAttribute("aria-expanded")).toBe("false");
    expect([...(view.getByLabelText("Max level") as HTMLSelectElement).options].map((o) => o.value)).toEqual([
      "L0",
      "L1",
      "L2",
      "L3",
    ]);
    view.getByRole("button", { name: "Paste JSON instead" });
    view.getByText(
      "Authorization reference, its SHA-256 and the emergency contact are in “Advanced settings & authorization”.",
    );
    click("Advanced settings & authorization");
    for (const label of ["Network profile", "Allowed ports", "Authorization SHA-256", "Contact address"]) {
      view.getByLabelText(label);
    }
    expect(toggle().getAttribute("aria-expanded")).toBe("true");
  });

  it("keeps advanced values while closed", async () => {
    const view = await newTarget();
    click("Advanced settings & authorization");
    fill("Allowed ports", "8443");
    click("Advanced settings & authorization");
    expect(view.queryByLabelText("Allowed ports")).toBeNull();
    click("Save target");
    await waitFor(() => expect(calls("targets_save")).toHaveLength(1));
    expect(JSON.parse((calls("targets_save")[0]!.input as { manifest: string }).manifest).allowed_ports).toEqual([8443]);
  });

  it.each([
    ["ownership_proof.authorization_ref must match pattern", "true"],
    ["allowed_ip_cidrs must NOT have fewer than 1 items", "true"],
    ["emergency_contact.address must NOT have fewer than 1 characters", "true"],
    ["an authorization is required", "true"],
    ["no contact is named", "true"],
    ["this level needs a CIDR range", "true"],
    ["the window is longer than allowed", "true"],
    ["allowed_hosts must NOT have fewer than 1 items", "false"],
    ["target_id must match pattern", "false"],
  ])("opens the advanced settings for the refusal %s: %s", async (problem, expanded) => {
    const view = await newTarget(() => {
      throw new Error(`The target manifest is invalid: ${problem}`);
    });
    click("Save target");
    await view.findByRole("alert");
    expect(toggle().getAttribute("aria-expanded")).toBe(expanded);
  });

  it("opens them for a window it cannot compute and sends nothing", async () => {
    const view = await newTarget();
    click("Advanced settings & authorization");
    fill("Window hours from now", "zero");
    click("Advanced settings & authorization");
    click("Save target");
    await view.findByRole("alert");
    expect(toggle().getAttribute("aria-expanded")).toBe("true");
    expect(calls("targets_save")).toHaveLength(0);
  });
});

describe("start check", () => {
  it("keeps the button off for a target that waits for approval", async () => {
    const view = await open({ targets_list: () => ({ targets: [target("fresh", false)] }) });
    await view.findByRole("button", { name: "Approve fresh" });
    fill("Target", "fresh");
    expect(start().disabled).toBe(true);
    view.getByText(/is not approved yet/);
    click("Review approval");
    expect(document.activeElement).toBe(card("fresh"));
  });

  it("starts a module and shows the new run under Runs, opened", async () => {
    const view = await open({
      targets_list: () => ({ targets: [target("trusted", true)] }),
      run_start: () => ({ run_id: run.run_id, target_id: "trusted", state: "running" }),
      runs_list: () => ({ runs: [run] }),
      run_get: () => new Promise(() => {}),
    });
    await view.findByRole("button", { name: "Revoke trusted" });
    fill("Target", "trusted");
    fill("Module", "tls_probe");
    fill("Host from the manifest", "shop.example.com");
    fill("Port (443 when empty)", "8443");
    fill("Level", "L1");
    click("Start check");
    await view.findByRole("button", { name: `Hide run ${run.run_id}` });
    expect(view.getByRole("tab", { name: "Runs" }).getAttribute("aria-selected")).toBe("true");
    expect(calls("run_start")[0]!.input).toEqual({
      mode: "scan",
      target_id: "trusted",
      module: "tls_probe",
      level: "L1",
      parameters: { host: "shop.example.com", port: 8443 },
    });
  });

  it("shows a refusal next to the button and keeps the form across tabs", async () => {
    const view = await open({
      targets_list: () => ({ targets: [target("trusted", true)] }),
      run_start: () => {
        throw new Error("Provider redline-ts-security is not approved");
      },
    });
    await view.findByRole("button", { name: "Revoke trusted" });
    fill("Target", "trusted");
    fill("Directory to audit (absolute path)", "/srv/demo");
    click("Start check");
    const alert = await view.findByRole("alert");
    expect(alert.textContent).toMatch(/not approved/);
    expect(alert.parentElement!.textContent).toContain("Start check");
    fireEvent.mouseDown(view.getByRole("tab", { name: "Providers" }), { button: 0 });
    fireEvent.mouseDown(view.getByRole("tab", { name: "Launch" }), { button: 0 });
    expect((view.getByLabelText("Directory to audit (absolute path)") as HTMLInputElement).value).toBe("/srv/demo");
  });

  it("sends a custom plan as written", async () => {
    const view = await open({
      targets_list: () => ({ targets: [] }),
      run_start: () => ({ run_id: run.run_id, target_id: "trusted", state: "running" }),
      run_get: () => new Promise(() => {}),
    });
    await view.findByText("No targets are saved.");
    fill("Module", "plan");
    expect(start().disabled).toBe(true);
    fill("RunPlan JSON", '{"plan_version":1}');
    click("Start check");
    await waitFor(() => expect(calls("run_start")[0]!.input).toEqual({ mode: "plan", plan: '{"plan_version":1}' }));
  });
});

const provider = (id: string, approved: boolean, capabilities: string[] = ["handshake"]): ProviderView => ({
  id,
  name: `Provider ${id}`,
  version: "1.0.0",
  origin: "plugin demo",
  approved,
  approval: `${id}@${"c".repeat(64)}`,
  capabilities,
});

describe("external provider", () => {
  const options = (label: string) =>
    [...(slot!.getByLabelText(label) as HTMLSelectElement).options].map((option) => option.value);

  async function external(providers: ProviderView[], targets: TargetView[] = [target("trusted", true)]) {
    const view = await open({
      targets_list: () => ({ targets }),
      providers_list: () => ({ providers, problems: [], truncated_count: 0 }),
      run_start: () => ({ run_id: run.run_id, target_id: "trusted", state: "running" }),
      run_get: () => new Promise(() => {}),
    });
    await view.findByLabelText("Module");
    fill("Module", "external");
    await view.findByLabelText("External provider");
    return view;
  }

  it("offers only approved providers this project does not ship", async () => {
    await external([
      provider("redline-ts-security", true),
      provider("redline-engine", true),
      provider("outpost-agent", true),
      provider("demo-approved", true),
      provider("demo-waiting", false),
    ]);
    expect(options("External provider")).toEqual(["", "demo-approved"]);
  });

  it("explains how to get one when none is approved", async () => {
    const view = await external([provider("demo-waiting", false), provider("redline-engine", true)]);
    view.getByText(/No external provider is approved/);
    expect(options("External provider")).toEqual([""]);
    expect(start().disabled).toBe(true);
  });

  it("needs an approved target, a provider and an action", async () => {
    await external([provider("demo-scanner", true)], [target("fresh", false), target("trusted", true)]);
    fill("Target", "fresh");
    fill("External provider", "demo-scanner");
    fill("Action", "handshake");
    expect(start().disabled).toBe(true);
    fill("Target", "trusted");
    expect(start().disabled).toBe(false);
    fill("Action", "");
    expect(start().disabled).toBe(true);
  });

  it("offers no level above max_level of the target", async () => {
    const manifest = { ...currentManifest(), target_id: "trusted", max_level: "L1" as const };
    await external([provider("demo-scanner", true)], [target("trusted", true, manifest)]);
    fill("Target", "trusted");
    expect(options("Level")).toEqual(["", "L0", "L1"]);
  });

  it.each([
    ["{", /valid JSON/],
    ['{"a":1,"a":2}', /valid JSON/],
    ["[1]", /JSON object/],
    ['"text"', /JSON object/],
    ['{"a":{"b":1}}', /text, a number or true\/false/],
    ['{"a":null}', /text, a number or true\/false/],
    ['{"action":"other"}', /set by the Action field/],
  ])("refuses the parameters %s before anything is sent", async (text, message) => {
    const view = await external([provider("demo-scanner", true)]);
    fill("Target", "trusted");
    fill("External provider", "demo-scanner");
    fill("Action", "handshake");
    fill("Parameters (JSON object, optional)", text);
    click("Start check");
    expect((await view.findByRole("alert")).textContent).toMatch(message);
    expect(calls("run_start")).toHaveLength(0);
  });

  it("sends a plan the core accepts", async () => {
    const view = await external([provider("demo-scanner", true, ["handshake", "x-demo-crawl"])]);
    fill("Target", "trusted");
    fill("External provider", "demo-scanner");
    fill("Action", "x-demo-crawl");
    fill("Level", "L1");
    fill("Token budget (USD)", "2.5");
    fill("Code revision (hex, optional)", "abcdef1");
    fill("Parameters (JSON object, optional)", '{"depth":3,"follow":true,"start_path":"/"}');
    click("Start check");
    await view.findByRole("tab", { name: "Runs", selected: true });
    const input = calls("run_start")[0]!.input as { mode: string; plan: string };
    expect(input.mode).toBe("plan");
    const plan = parsePlan(input.plan);
    expect(plan).toMatchObject({ level: "L1", token_budget_usd: 2.5, code_revision: "abcdef1" });
    expect(plan.target_manifest.target_id).toBe("trusted");
    expect(plan.steps).toEqual([
      { provider: "demo-scanner", parameters: { depth: 3, follow: true, start_path: "/", action: "x-demo-crawl" } },
    ]);
  });

  it("takes a typed action name and defaults to the lowest level", async () => {
    await external([provider("demo-scanner", true)]);
    fill("Target", "trusted");
    fill("External provider", "demo-scanner");
    fill("Action", "*");
    expect(start().disabled).toBe(true);
    fill("Action name", " inventory ");
    click("Start check");
    await waitFor(() => expect(calls("run_start")).toHaveLength(1));
    const plan = parsePlan((calls("run_start")[0]!.input as { plan: string }).plan);
    expect(plan).toMatchObject({ level: "L0", code_revision: "0000000", token_budget_usd: 0 });
    expect(plan.steps[0]!.parameters).toEqual({ action: "inventory" });
  });
});
