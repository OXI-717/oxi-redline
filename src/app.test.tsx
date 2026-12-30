// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { fireEvent } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import type { CoverageView, FindingView, RunDetailView, RunView } from "./api";
import { CHANGED } from "./changed";

const run: RunView = {
  run_id: "run_00000000demo",
  target_id: "demo-shop",
  state: "completed",
  last_seq: 3,
  token_budget_usd: 1,
  final_balances: null,
  created_at: "2026-01-15T11:00:00Z",
  updated_at: "2026-01-15T11:00:00Z",
};
const counts = { pass: 0, fail: 0, no_data: 1, not_supported: 0 };
const detail: RunDetailView = {
  run,
  active: false,
  spent_usd: 0,
  stop_reason: null,
  steps: [],
  live: null,
  events: [],
  events_dropped: 0,
  assessment: {
    verdict: "incomplete",
    complete: false,
    clean: false,
    open_findings: null,
    closed_findings: 0,
    statement: "Incomplete coverage: this is not a clean result.",
  },
  coverage: counts,
};
const finding: FindingView = {
  finding_id: "0".repeat(64),
  severity: "high",
  status: "refuted",
  refuted_by: "llm",
  attack_class: "idor",
  asset: "shop.example.com",
  location: "/orders/{id}",
  title: "<img src=x onerror=alert(1)>",
  evidence_ids: [],
  updated_at: "2026-01-15T11:00:00Z",
};
const entry: CoverageView = {
  source: "probe-engine",
  coverage_ref: "route:/orders",
  status: "no_data",
  llm_status: "REFUSE",
  guarantee_level: "sandbox",
  reason: "The model refused",
  ts: "2026-01-15T11:00:00Z",
};

let slot: ReturnType<typeof renderSlot> | undefined;
afterEach(() => slot?.lifecycle.unmount());

async function open(rpc: Parameters<typeof renderSlot>[2] = {}) {
  const app = await loadPluginApp(() => import("./app"));
  expect(app.navPanels).toHaveLength(1);
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, rpc);
  return slot;
}

const rpc = {
  runs_list: () => ({ runs: [run] }),
  findings_list: () => ({
    findings: [
      finding,
      { ...finding, finding_id: "1".repeat(64), refuted_by: "human" },
      { ...finding, finding_id: "2".repeat(64), refuted_by: "deterministic_check" },
    ],
    closed: 2,
  }),
  run_get: () => detail,
  coverage_list: () => ({
    entries: [entry],
    summary: {
      counts,
      verdict: "incomplete",
      llm: { model_refusal: 1, provider_block: 0, evasion: 0, scope_violation: 0, failure: 0 },
      guarantee_levels: { sandbox: 1 },
    },
  }),
} as never;

const tab = (name: string) => fireEvent.mouseDown(slot!.getByRole("tab", { name }), { button: 0 });

describe("panel", () => {
  it("is scoped and has the six tabs", async () => {
    const view = await open({ rpc: { runs_list: () => ({ runs: [] }) } as never });
    await view.findByText("No runs yet.");
    expect(document.querySelector('[data-bb-plugin="oxi-redline"]')).not.toBeNull();
    expect(view.getAllByRole("tab").map((item) => item.textContent)).toEqual([
      "Runs",
      "Launch",
      "Findings",
      "Coverage",
      "Providers",
      "Sandbox",
    ]);
  });

  it("lists every refuted finding, counts closed ones and renders text safely", async () => {
    const view = await open({ rpc });
    fireEvent.click(await view.findByRole("button", { name: `Show run ${run.run_id}` }));
    tab("Findings");
    await view.findAllByText(finding.title);
    expect(document.querySelector("img")).toBeNull();
    view.getByText("disputed by a model");
    view.getByText("closed by a person");
    view.getByText("closed by a check");
    expect(view.getAllByText(finding.title)).toHaveLength(3);
    view.getByText(/Closed by a person or a deterministic check: 2/);
    expect(view.queryByRole("button", { name: "Show" })).toBeNull();
  });

  it("never calls incomplete coverage clean", async () => {
    const view = await open({ rpc });
    fireEvent.click(await view.findByRole("button", { name: `Show run ${run.run_id}` }));
    tab("Coverage");
    await view.findByText(/not a clean result/);
    view.getByText("The model refused");
  });

  it("shows errors and reloads on a change signal", async () => {
    let fail = true;
    const view = await open({
      rpc: {
        runs_list: () => {
          if (fail) throw new Error("store is locked");
          return { runs: [run] };
        },
      } as never,
    });
    await view.findByRole("alert");
    fail = false;
    await view.behavior.emitRealtime(CHANGED, null);
    await view.findByText("demo-shop");
  });
});
