// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { expect, it } from "vitest";
import type { RunView } from "../api";

it("renders local minutes and keeps the original instant in the time element", async () => {
  const created_at = "2026-01-15T11:07:49Z";
  const run: RunView = {
    run_id: "run_00000000demo", target_id: "example", state: "completed", created_at,
    updated_at: created_at, last_seq: 1, token_budget_usd: 1, final_balances: null,
  };
  const app = await loadPluginApp(() => import("../app"));
  const view = renderSlot(app.navPanels[0]!, { subPath: "" }, {
    rpc: { runs_list: () => ({ runs: [run] }) } as never,
  });
  try {
    await view.findByText(run.target_id);
    const time = document.querySelector("time");
    expect(time?.dateTime).toBe(created_at);
    expect(time?.textContent).toBe(new Date(created_at).toLocaleString(undefined, {
      dateStyle: "medium", timeStyle: "short",
    }));
  } finally {
    view.lifecycle.unmount();
  }
});
