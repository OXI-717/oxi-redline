// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { act, fireEvent, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CHANGED } from "../changed";
import type { CoverageDetail, EvidenceView, FindingView, ProviderView, RunDetailView, RunView } from "../api";

const AT = "2026-01-15T11:07:49Z";

const runOf = (index: number, state: RunView["state"] = "completed"): RunView => ({
  run_id: `run_${String(index).padStart(8, "0")}`,
  target_id: `target-${index}`,
  state,
  last_seq: 1,
  token_budget_usd: 1,
  final_balances: null,
  created_at: AT,
  updated_at: AT,
});

const detailOf = (run: RunView): RunDetailView => ({
  run,
  active: run.state === "running",
  spent_usd: 0.25,
  stop_reason: run.state === "suspended" ? "budget_exhausted" : null,
  steps: [{ provider: "probe", state: "finished", failures: 0 }],
  live: run.state === "running" ? { provider: "probe", phase: "crawl", completed: 3, total: 9 } : null,
  events: [{ type: "step_started", source: "probe", span_id: "00f067aa0ba902b7", detail: null, ts: AT }],
  events_dropped: 2,
  assessment: {
    verdict: "incomplete",
    complete: false,
    clean: false,
    open_findings: null,
    closed_findings: 0,
    statement: `Statement of ${run.target_id}`,
  },
  coverage: { pass: 1, fail: 0, no_data: 1, not_supported: 0 },
});

let slot: ReturnType<typeof renderSlot> | undefined;
afterEach(() => slot?.lifecycle.unmount());

async function open(rpc: Record<string, (input: any) => unknown>) {
  const app = await loadPluginApp(() => import("../app"));
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, { rpc } as never);
  return slot;
}

const tab = (name: string) => fireEvent.mouseDown(slot!.getByRole("tab", { name }), { button: 0 });
const row = (run: RunView) => document.querySelector<HTMLElement>(`li[data-run="${run.run_id}"]`)!;
const show = (run: RunView) => fireEvent.click(slot!.getByRole("button", { name: `Show run ${run.run_id}` }));
const calls = (method: string) => slot!.inspection.rpcCalls.filter((call) => call.method === method);

describe("run list", () => {
  const runs = Array.from({ length: 40 }, (_, index) => runOf(index));

  it.each([49, 50, 51, 100])("offers only real pages for %i runs", async (count) => {
    const all = Array.from({ length: count }, (_, i) => runOf(i));
    const view = await open({ runs_list: ({ offset, limit }) => ({ runs: all.slice(offset, offset + limit) }) });
    await view.findByText("target-0");
    expect(calls("runs_list")[0]!.input).toEqual({ offset: 0, limit: 51 });
    expect(document.querySelectorAll("li[data-run]")).toHaveLength(Math.min(50, count));
    if (count <= 50) {
      expect(view.queryByText("Next")).toBeNull();
      return;
    }
    fireEvent.click(view.getByText("Next"));
    await view.findByText("target-50");
    expect(document.querySelectorAll("li[data-run]")).toHaveLength(count - 50);
    expect(view.getByText("Next").hasAttribute("disabled")).toBe(true);
    fireEvent.click(view.getByText("Previous"));
    await view.findByText("target-0");
    expect(view.queryByText("target-50")).toBeNull();
  });

  it("publishes pending answers and coalesces changes while a request is in flight", async () => {
    const answers: ((answer: { runs: RunView[] }) => void)[] = [];
    const view = await open({ runs_list: () => new Promise((resolve) => answers.push(resolve)) });
    for (let index = 0; index < 3; index++) {
      await waitFor(() => expect(answers).toHaveLength(index + 1));
      for (let n = 0; n < 4; n++) await view.behavior.emitRealtime(CHANGED, null);
      expect(answers).toHaveLength(index + 1);
      await act(async () => answers[index]!({ runs: [runOf(index)] }));
      await view.findByText("target-" + index);
    }
    await act(async () => answers[3]!({ runs: [runOf(3)] }));
    await view.findByText("target-3");
    expect(answers).toHaveLength(4);
  });

  it("distinguishes steps of the same provider with different states", async () => {
    const run = runs[0]!;
    const view = await open({
      runs_list: () => ({ runs: [run] }),
      run_get: () => ({
        ...detailOf(run),
        steps: [
          { provider: "probe", id: "first", state: "finished", failures: 0 },
          { provider: "probe", id: "second", state: "skipped", failures: 0 },
        ],
      }),
    });
    await view.findByText(run.target_id);
    show(run);
    const first = await view.findByText("probe (first)");
    expect(first.closest("li")?.textContent).toContain("finished");
    expect(view.getByText("probe (second)").closest("li")?.textContent).toContain("skipped");
  });

  it("opens the details right under the selected row of a long list", async () => {
    const view = await open({
      runs_list: () => ({ runs }),
      run_get: ({ run_id }) => detailOf(runs.find((run) => run.run_id === run_id)!),
    });
    await view.findByText("target-0");
    show(runs[20]!);
    expect(await within(row(runs[20]!)).findByText("Statement of target-20")).toBeTruthy();
    within(row(runs[20]!)).getByText("none recorded, not confirmed");
    within(row(runs[20]!)).getByText(/2 older ones dropped/);
    expect(document.querySelectorAll("dl")).toHaveLength(1);

    show(runs[3]!);
    await within(row(runs[3]!)).findByText("Statement of target-3");
    expect(view.queryByText("Statement of target-20")).toBeNull();
    fireEvent.click(view.getByRole("button", { name: `Hide run ${runs[3]!.run_id}` }));
    expect(document.querySelector("dl")).toBeNull();
  });

  it("names the outcome next to the state, so a completed run never just looks clean", async () => {
    const incomplete: RunView = { ...runOf(1), outcome: "incomplete" };
    const aborted: RunView = { ...runOf(2, "suspended"), outcome: "aborted" };
    const running: RunView = { ...runOf(3, "running"), outcome: null };
    const view = await open({
      runs_list: () => ({ runs: [incomplete, aborted, running] }),
      run_get: () => detailOf(incomplete),
    });
    await view.findByText("target-1");
    within(row(incomplete)).getByText("completed");
    within(row(incomplete)).getByText("Incomplete");
    within(row(aborted)).getByText("Aborted");
    expect(within(row(running)).queryByText(/Clean|Findings|Incomplete|Aborted|No coverage/)).toBeNull();
    show(incomplete);
    await within(row(incomplete)).findByText("Outcome");
  });

  it("never shows the answer for the previous selection", async () => {
    const answers = new Map<string, (detail: RunDetailView) => void>();
    const view = await open({
      runs_list: () => ({ runs }),
      run_get: ({ run_id }) => new Promise((resolve) => answers.set(run_id, resolve)),
    });
    const answer = async (run: RunView) => {
      await waitFor(() => expect(answers.has(run.run_id)).toBe(true));
      await act(async () => answers.get(run.run_id)!(detailOf(run)));
    };
    await view.findByText("target-0");
    show(runs[1]!);
    await answer(runs[1]!);
    await view.findByText("Statement of target-1");

    show(runs[2]!);
    expect(view.queryByText("Statement of target-1")).toBeNull();
    within(row(runs[2]!)).getByText("Loading…");
    await waitFor(() => expect(answers.has(runs[2]!.run_id)).toBe(true));
    show(runs[3]!);
    await answer(runs[3]!);
    // The late answer for the row that was left behind.
    await answer(runs[2]!);
    within(row(runs[3]!)).getByText("Statement of target-3");
    expect(view.queryByText("Statement of target-2")).toBeNull();
  });

  it("offers a stop only for active runs and reports a failed stop", async () => {
    const active = runOf(1, "running");
    let fail = true;
    const view = await open({
      runs_list: () => ({ runs: [active, runOf(2), runOf(3, "suspended")] }),
      run_get: () => detailOf(active),
      run_stop: ({ run_id }) => {
        if (fail) throw new Error("The run is completed and has nothing to stop");
        return { run_id, state: "suspended" };
      },
    });
    const stop = await view.findByRole("button", { name: `Stop run ${active.run_id}` });
    expect(view.getAllByRole("button", { name: /^Stop run/ })).toHaveLength(1);
    fireEvent.click(stop);
    expect((await view.findByRole("alert")).textContent).toMatch(/nothing to stop/);
    fail = false;
    fireEvent.click(stop);
    await waitFor(() => expect(calls("run_stop")).toHaveLength(2));
    await waitFor(() => expect(view.queryByRole("alert")).toBeNull());
    expect(calls("run_stop")[1]!.input).toEqual({ run_id: active.run_id });

    show(active);
    await within(row(active)).findByText("probe: crawl 3 of 9");
    expect(document.querySelector("dl time")!.textContent).toBe(
      new Date(AT).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }),
    );
  });
});

const finding = (index: number, extra: Partial<FindingView>): FindingView => ({
  finding_id: String(index).repeat(64),
  severity: "high",
  status: "candidate",
  refuted_by: null,
  attack_class: "idor",
  asset: "shop.example.com",
  location: `/orders/${index}`,
  title: `Finding ${index}`,
  evidence_ids: [],
  updated_at: AT,
  ...extra,
});

const evidence: EvidenceView = {
  evidence_id: "evd_00000001",
  source_tool: "probe",
  source_version: "1.0.0",
  captured_at: AT,
  command: ["probe"],
  slice_encoding: "utf-8",
  verbatim_slice: "Authorization: [REDACTED:header]",
  redacted_sha256: "0".repeat(64),
};

describe("findings", () => {
  const all = [
    finding(1, { status: "reproduced", evidence_ids: ["evd_00000001"] }),
    finding(2, { status: "refuted", refuted_by: "llm" }),
    finding(3, { status: "blocked", severity: "low" }),
    finding(4, { status: "not_tested" }),
    finding(5, {}),
  ];

  async function openFindings() {
    const run = runOf(1);
    const view = await open({
      runs_list: () => ({ runs: [run] }),
      run_get: () => detailOf(run),
      findings_list: ({ severity, status }) => ({
        findings: all.filter(
          (item) =>
            (severity === undefined || item.severity === severity) && (status === undefined || item.status === status),
        ),
        closed: 0,
      }),
      evidence_get: () => ({ evidence }),
    });
    await view.findByText(run.target_id);
    show(run);
    fireEvent.click(await view.findByRole("button", { name: "Open findings" }));
    await view.findByText("Finding 1");
    expect(calls("findings_list")[0]!.input).toMatchObject({ limit: 51 });
    return view;
  }

  it("shows every evidence status, a model dispute included", async () => {
    const view = await openFindings();
    const card = (title: string) => within(view.getByText(title).parentElement!);
    card("Finding 1").getByText("reproduced");
    card("Finding 2").getByText("refuted");
    card("Finding 2").getByText("disputed by a model");
    card("Finding 3").getByText("blocked");
    card("Finding 4").getByText("not tested");
    card("Finding 5").getByText("candidate");
  });

  it("filters by severity and evidence status on the server", async () => {
    const view = await openFindings();
    fireEvent.change(view.getByLabelText("Evidence status"), { target: { value: "refuted" } });
    await view.findByText("Finding 2");
    await waitFor(() => expect(view.queryByText("Finding 1")).toBeNull());
    expect(calls("findings_list").at(-1)!.input).toMatchObject({ status: "refuted", offset: 0 });
    fireEvent.change(view.getByLabelText("Severity"), { target: { value: "low" } });
    await view.findByText(/No findings match these filters/);
    expect(calls("findings_list").at(-1)!.input).toMatchObject({ severity: "low", status: "refuted" });
  });

  it("opens sanitized evidence under its finding", async () => {
    const view = await openFindings();
    fireEvent.click(view.getByRole("button", { name: "evd_00000001" }));
    await view.findByText(evidence.verbatim_slice);
    expect(view.getByText("Finding 1").parentElement!.querySelector("pre")).not.toBeNull();
    expect(calls("evidence_get")[0]!.input).toEqual({ run_id: runOf(1).run_id, evidence_id: "evd_00000001" });
  });
});

describe("coverage", () => {
  it("labels coverage history separately from the latest verdict", async () => {
    const run = runOf(1);
    const entry = { source: "probe", coverage_ref: "module:one", guarantee_level: "none", ts: AT, llm_status: null };
    const pass = { ...entry, status: "pass", reason: null };
    const gap = { ...entry, status: "no_data", reason: "Earlier gap" };
    const view = await open({
      runs_list: () => ({ runs: [run] }),
      run_get: () => detailOf(run),
      coverage_list: ({ latest }) => ({
        entries: latest ? [pass] : [pass, gap],
        summary: {
          verdict: "clean", counts: { pass: 1, fail: 0, no_data: 0, not_supported: 0 },
          llm: { model_refusal: 0, provider_block: 0, evasion: 0, scope_violation: 0, failure: 0 },
          guarantee_levels: { none: 1 },
        },
      }),
    });
    await view.findByText(run.target_id);
    show(run);
    tab("Coverage");
    await view.findByText("Passed");
    expect(view.queryByText("Earlier gap")).toBeNull();
    expect(calls("coverage_list")[0]!.input).toMatchObject({ limit: 51, latest: true });
    fireEvent.click(view.getByRole("checkbox", { name: "Show coverage history" }));
    await view.findByText("Earlier gap");
    view.getByRole("list", { name: "Coverage history" });
    view.getByText(/latest result.*passed/i);
  });

  it("keeps the history switch in place while the other list loads", async () => {
    const run = runOf(1);
    const summary: CoverageDetail = {
      counts: { pass: 0, fail: 0, no_data: 0, not_supported: 0 },
      verdict: "no_coverage",
      llm: { model_refusal: 0, provider_block: 0, evasion: 0, scope_violation: 0, failure: 0 },
      guarantee_levels: {},
    };
    const view = await open({
      runs_list: () => ({ runs: [run] }),
      run_get: () => detailOf(run),
      coverage_list: ({ latest }) => (latest ? { entries: [], summary } : new Promise(() => {})),
    });
    await view.findByText(run.target_id);
    show(run);
    tab("Coverage");
    const box = (await view.findByRole("checkbox", { name: "Show coverage history" })) as HTMLInputElement;
    fireEvent.click(box);
    await view.findByText("Loading…");
    expect(view.getByRole("checkbox", { name: "Show coverage history" })).toBe(box);
    expect(box.checked).toBe(true);
  });

  it("shows all four statuses, model outcomes and the guarantee level", async () => {
    const run = runOf(1);
    const warnings = vi.spyOn(console, "error");
    const summary: CoverageDetail = {
      counts: { pass: 4, fail: 1, no_data: 2, not_supported: 1 },
      verdict: "findings",
      llm: { model_refusal: 3, provider_block: 2, evasion: 1, scope_violation: 0, failure: 0 },
      guarantee_levels: { "local-read-only": 5, none: 1 },
    };
    const view = await open({
      runs_list: () => ({ runs: [run] }),
      run_get: () => detailOf(run),
      coverage_list: () => ({ entries: [], summary }),
    });
    await view.findByText(run.target_id);
    show(run);
    fireEvent.click(await view.findByRole("button", { name: "Open coverage" }));
    for (const text of ["Passed: 4", "Failed: 1", "No data: 2", "Not supported: 1", "Model refusals: 3"]) {
      expect(await view.findByText(text)).toBeTruthy();
    }
    const errors = warnings.mock.calls.flat().join(" ");
    warnings.mockRestore();
    view.getByRole("group", { name: "Latest coverage" });
    view.getByRole("group", { name: "Model outcomes (all attempts)" });
    expect(errors).not.toMatch(/nesting|descendant|cannot contain/i);
    view.getByText("Provider blocks: 2");
    view.getByText("Evasions: 1");
    view.getByText("Coverage is incomplete: 3 references were not checked.");
    view.getByText(/local-read-only \(5\), none \(1\)/);
  });
});

describe("providers", () => {
  const provider = (id: string, approved: boolean): ProviderView => ({
    id,
    name: `Provider ${id}`,
    version: "1.2.3",
    origin: "providers.d",
    approved,
    approval: `${id}@${"a".repeat(64)}`,
    capabilities: ["handshake"],
  });

  it("asks twice before an approval, revokes at once and counts what is not listed", async () => {
    const view = await open({
      runs_list: () => ({ runs: [] }),
      providers_list: () => ({
        providers: [provider("fresh", false), provider("trusted", true)],
        problems: [{ entry: "broken", reason: "plugin.toml is not valid TOML" }],
        truncated_count: 7,
      }),
      providers_approve: () => ({ approved: true }),
      providers_revoke: () => ({ approved: false }),
    });
    tab("Providers");
    fireEvent.click(await view.findByRole("button", { name: "Approve fresh" }));
    expect(calls("providers_approve")).toHaveLength(0);
    fireEvent.click(view.getByRole("button", { name: "Confirm approval of fresh" }));
    await waitFor(() => expect(calls("providers_approve")).toHaveLength(1));
    expect(calls("providers_approve")[0]!.input).toEqual({ approval: provider("fresh", false).approval });
    fireEvent.click(view.getByRole("button", { name: "Revoke trusted" }));
    await waitFor(() => expect(calls("providers_revoke")).toHaveLength(1));
    view.getByText("broken");
    view.getByText("7 more are not listed.");
    expect(view.getAllByText("Requires: handshake")).toHaveLength(2);
    expect(document.querySelectorAll('[data-bb-plugin="oxi-redline"]')).toHaveLength(1);
  });
});
