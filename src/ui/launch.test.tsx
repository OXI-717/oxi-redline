// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { fireEvent, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { RunView, TargetView } from "../api";
import type { TargetManifest } from "../contracts/types";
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
