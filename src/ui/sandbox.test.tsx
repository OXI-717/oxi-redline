// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { act, fireEvent, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { BUILT_IN_PRESETS } from "../sandbox-presets";
import { SANDBOX_REFUSALS, type SandboxState } from "../sandbox-api";
import { HOST_REFUSALS, en, ru, type MessageKey } from "./messages";

const AT = "2026-01-15T11:07:49Z";

const state = (extra: Partial<SandboxState> = {}): SandboxState => ({
  host_plugin_id: "demo-host",
  host_name: "Demo sandbox",
  host_error: null,
  capabilities: {
    proxy_groups: true,
    proxy_management: true,
    disposable_inbox: true,
    session_cleanup: true,
    session_reports: false,
  },
  available: true,
  default_project_id: "proj_default",
  allowed_providers: [
    {
      id: "sandboxed-agent",
      label: "Sandboxed agent",
      requires_proxy: true,
      supports_inbox: true,
      description: { en: "Runs in a container", ru: "Работает в контейнере" },
    },
  ],
  proxy_groups: [
    {
      name: "eu",
      strategy: "sticky",
      dynamic: false,
      total: 3,
      alive: 2,
      failed: 1,
      unchecked: 0,
      sample: "http://***@proxy.example.com:8080",
    },
    { name: "us", strategy: "random", dynamic: true, total: 1, alive: 0, failed: 0, unchecked: 1, sample: null },
  ],
  default_proxy_group: "eu",
  presets: BUILT_IN_PRESETS,
  sessions: [],
  ...extra,
});

const session = {
  session_id: "s1",
  thread_id: "thr_session",
  title: "Audit of the shop",
  status: "active",
  provider_id: "sandboxed-agent",
  model: "demo-model",
  proxy_group: "eu",
  mailbox: "box-1@mail.example.com",
  created_at: AT,
};

let slot: ReturnType<typeof renderSlot> | undefined;
let restore: (() => unknown[]) | undefined;
afterEach(() => {
  slot?.lifecycle.unmount();
  restore?.();
  restore = undefined;
  localStorage.clear();
});

async function open(rpc: Record<string, (input: any) => unknown>, options: object = {}) {
  const app = await loadPluginApp(() => import("../app"));
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, {
    rpc: { runs_list: () => ({ runs: [] }), ...rpc },
    ...options,
  } as never);
  fireEvent.mouseDown(slot.getByRole("tab", { name: /^(Sandbox|Песочница)$/ }), { button: 0 });
  return slot;
}

/** The composer drops a failed submission's promise; the host catches it, the fake does not. */
function collectRejections() {
  const listeners = process.listeners("unhandledRejection");
  const seen: unknown[] = [];
  process.removeAllListeners("unhandledRejection");
  process.on("unhandledRejection", (reason) => seen.push(reason));
  restore = () => {
    process.removeAllListeners("unhandledRejection");
    for (const listener of listeners) process.on("unhandledRejection", listener);
    return seen;
  };
  return seen;
}

const calls = (method: string) => slot!.inspection.rpcCalls.filter((call) => call.method === method);
const fill = (label: string, value: string) => fireEvent.change(slot!.getByLabelText(label), { target: { value } });
const click = (name: string) => fireEvent.click(slot!.getByRole("button", { name }));
const composer = () => slot!.getByTestId("bb-new-thread-composer");
const draft = () => (slot!.getByTestId("bb-new-thread-composer-input") as HTMLTextAreaElement).value;
const submit = () => fireEvent.click(slot!.getByTestId("bb-new-thread-composer-submit"));
const started = { session_id: "s9", thread_id: "thr_new", status: "starting" };

describe("launch card", () => {
  it("shows the providers and seeds the composer with the preset and project", async () => {
    const view = await open({ sandbox_state: () => state() });
    await view.findByText("Sandboxed agent");
    view.getByText("isolated");
    view.getByText("needs a proxy");
    // The description no longer takes a line of its own.
    expect(view.getByTitle("Runs in a container").textContent).toContain("Sandboxed agent");
    expect(view.queryByText("Runs in a container")).toBeNull();
    view.getByText(/Ordinary host providers are refused/);
    view.getByText("Provided by Demo sandbox (demo-host)");
    expect(composer().dataset).toMatchObject({
      defaultProjectId: "proj_default",
      defaultProviderId: "sandboxed-agent",
      layout: "contained",
    });
    expect(draft()).toContain("Target: <target>");
    expect([...(view.getByLabelText("Proxy group") as HTMLSelectElement).options].map((o) => o.textContent)).toEqual([
      "No proxy group",
      "eu (2/3)",
      "us (0/1)",
    ]);
  });

  it("falls back to the project of the app", async () => {
    await open({ sandbox_state: () => state({ default_project_id: null }) }, { context: { projectId: "proj_app" } });
    await slot!.findByTestId("bb-new-thread-composer");
    expect(composer().dataset.defaultProjectId).toBe("proj_app");
  });

  it("fills the target line and starts a fresh draft for another preset", async () => {
    const view = await open({ sandbox_state: () => state() });
    await view.findByTestId("bb-new-thread-composer");
    const first = composer().dataset.draftKey;
    fill("Target URL or host (optional)", "shop.example.com");
    await waitFor(() => expect(draft()).toContain("Target: shop.example.com"));
    expect(composer().dataset.draftKey).not.toBe(first);
    fill("Task preset", "blind");
    expect(draft()).toContain("without its source code");
    expect(draft()).toContain("Target: shop.example.com");
  });

  it("adds a target line to a prompt of a host that has no place for it", async () => {
    const preset = { ...BUILT_IN_PRESETS[0]!, prompt: { en: "Check it.", ru: "Проверь." } };
    const view = await open({ sandbox_state: () => state({ presets: [preset] }) });
    await view.findByTestId("bb-new-thread-composer");
    expect(draft()).toBe("Check it.");
    fill("Target URL or host (optional)", "shop.example.com");
    await waitFor(() => expect(draft()).toBe("Target: shop.example.com\n\nCheck it."));
  });

  it("launches with the chosen proxy and inbox, then opens the thread", async () => {
    const view = await open({ sandbox_state: () => state(), sandbox_launch: () => started });
    await view.findByTestId("bb-new-thread-composer");
    fill("Proxy group", "us");
    submit();
    await waitFor(() => expect(view.inspection.navigateCalls).toContainEqual({ method: "toThread", threadId: "thr_new" }));
    expect(calls("sandbox_launch")[0]!.input).toMatchObject({
      host_plugin_id: "demo-host",
      proxy_group: "us",
      enable_inbox: true,
      preset_id: "audit",
      request: { providerId: "sandboxed-agent", projectId: "proj_default" },
    });
    await waitFor(() => expect(calls("sandbox_state").length).toBeGreaterThan(1));
    expect(localStorage.getItem("oxi-redline.sandbox.proxyGroup")).toBe("us");
    // A default is not a choice: nothing is stored for the inbox.
    expect(localStorage.getItem("oxi-redline.sandbox.inbox")).toBeNull();
  });

  it("remembers the proxy group and the inbox", async () => {
    localStorage.setItem("oxi-redline.sandbox.proxyGroup", "us");
    localStorage.setItem("oxi-redline.sandbox.inbox", "1");
    const view = await open({ sandbox_state: () => state() });
    expect(((await view.findByLabelText("Proxy group")) as HTMLSelectElement).value).toBe("us");
    expect((view.getByLabelText("Disposable inbox") as HTMLInputElement).checked).toBe(true);
  });

  it("has the inbox on until the user turns it off, and remembers that", async () => {
    const handlers = { sandbox_state: () => state(), sandbox_launch: () => started };
    let view = await open(handlers);
    const inbox = () => view.getByLabelText("Disposable inbox") as HTMLInputElement;
    await view.findByTestId("bb-new-thread-composer");
    expect(inbox().checked).toBe(true);
    fireEvent.click(inbox());
    expect(localStorage.getItem("oxi-redline.sandbox.inbox")).toBe("0");
    view.lifecycle.unmount();
    view = await open(handlers);
    await view.findByTestId("bb-new-thread-composer");
    expect(inbox().checked).toBe(false);
    submit();
    await waitFor(() => expect(calls("sandbox_launch")).toHaveLength(1));
    expect(calls("sandbox_launch")[0]!.input).toMatchObject({ enable_inbox: false });
  });

  it.each([
    ["the host", "proj_default", "proj_app", "proj_default"],
    ["the app", null, "proj_app", "proj_app"],
    ["the last launch", null, null, "proj_last"],
  ])("takes the project of %s first", async (_name, host, app, expected) => {
    localStorage.setItem("oxi-redline.sandbox.projectId", "proj_last");
    const view = await open(
      { sandbox_state: () => state({ default_project_id: host }) },
      app === null ? {} : { context: { projectId: app } },
    );
    await view.findByTestId("bb-new-thread-composer");
    expect(composer().dataset.defaultProjectId).toBe(expected);
    expect(view.queryByText(/pick a project/)).toBeNull();
  });

  it("asks for a project once, then remembers the one that was sent", async () => {
    const rejected = collectRejections();
    const handlers = {
      sandbox_state: () => state({ default_project_id: null }),
      sandbox_launch: () => {
        throw new Error("the sandbox command failed");
      },
    };
    let view = await open(handlers);
    await view.findByTestId("bb-new-thread-composer");
    view.getByText("If Send is disabled, pick a project in the message box below.");
    expect(composer().dataset.defaultProjectId).toBe("");
    submit();
    await view.findByRole("alert");
    await waitFor(() => expect(rejected).toHaveLength(1));
    // Stored even though the launch failed.
    expect(localStorage.getItem("oxi-redline.sandbox.projectId")).toBe("project-test");
    // A changed default would reset the selections of the open composer.
    expect(composer().dataset.defaultProjectId).toBe("");
    view.lifecycle.unmount();
    view = await open(handlers);
    await view.findByTestId("bb-new-thread-composer");
    expect(composer().dataset.defaultProjectId).toBe("project-test");
    expect(view.queryByText(/pick a project/)).toBeNull();
  });

  it("keeps the composer short and the refusal above it", async () => {
    collectRejections();
    const view = await open({
      sandbox_state: () => state(),
      sandbox_launch: () => {
        throw new Error("the sandbox command failed");
      },
    });
    await view.findByTestId("bb-new-thread-composer");
    expect(composer().parentElement!.className).toContain("max-h-[13rem]");
    submit();
    const alert = await view.findByRole("alert");
    expect(alert.compareDocumentPosition(composer()) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it.each(Object.entries(HOST_REFUSALS))("explains the host refusal %s in both languages", async (key, text) => {
    const rejected = collectRejections();
    const view = await open({
      sandbox_state: () => state(),
      sandbox_launch: () => {
        throw new Error(text);
      },
    });
    await view.findByTestId("bb-new-thread-composer");
    submit();
    const name = `hostRefusal.${key}` as MessageKey;
    expect((await view.findByRole("alert")).textContent).toBe(en[name]);
    await waitFor(() => expect(rejected).toHaveLength(1));
    // The refusal on screen follows the language, without another attempt.
    click("RU");
    expect(view.getByRole("alert").textContent).toBe(ru[name]);
    expect(ru[name]).toMatch(/[а-я]/);
  });

  it("shows an unknown refusal as the host wrote it", async () => {
    collectRejections();
    const view = await open({
      sandbox_state: () => state(),
      sandbox_launch: () => {
        throw new Error("the disk of the sandbox host is full");
      },
    });
    await view.findByTestId("bb-new-thread-composer");
    click("RU");
    submit();
    expect((await view.findByRole("alert")).textContent).toBe("the disk of the sandbox host is full");
  });

  it.each([
    ["the proxy group", () => fill("Proxy group", "us")],
    ["the inbox", () => fireEvent.click(slot!.getByLabelText("Disposable inbox"))],
    ["the preset", () => fill("Task preset", "blind")],
    ["the target", () => fill("Target URL or host (optional)", "shop.example.com")],
  ])("drops an old refusal when %s changes", async (_name, change) => {
    const rejected = collectRejections();
    const view = await open({
      sandbox_state: () => state(),
      sandbox_launch: () => {
        throw new Error("the sandbox command failed");
      },
    });
    await view.findByTestId("bb-new-thread-composer");
    submit();
    await view.findByRole("alert");
    await waitFor(() => expect(rejected).toHaveLength(1));
    change();
    expect(view.queryByRole("alert")).toBeNull();
  });

  it("sends neither proxy nor inbox to a host without them", async () => {
    localStorage.setItem("oxi-redline.sandbox.proxyGroup", "us");
    localStorage.setItem("oxi-redline.sandbox.inbox", "1");
    const view = await open({
      sandbox_state: () =>
        state({
          capabilities: { proxy_groups: false, proxy_management: false, disposable_inbox: false, session_cleanup: false, session_reports: false },
          sessions: [session],
        }),
      sandbox_launch: () => started,
    });
    await view.findByTestId("bb-new-thread-composer");
    expect(view.queryByLabelText("Proxy group")).toBeNull();
    expect(view.queryByLabelText("Disposable inbox")).toBeNull();
    expect(view.queryByText("Proxy pools")).toBeNull();
    expect(view.queryByRole("button", { name: /^Stop and clean/ })).toBeNull();
    submit();
    await waitFor(() => expect(calls("sandbox_launch")).toHaveLength(1));
    expect(calls("sandbox_launch")[0]!.input).toMatchObject({ proxy_group: null, enable_inbox: false });
  });

  it("shows a refusal, stays and keeps the draft", async () => {
    const rejected = collectRejections();
    const view = await open({
      sandbox_state: () => state(),
      sandbox_launch: () => {
        throw new Error(SANDBOX_REFUSALS.providerNotAllowed);
      },
    });
    await view.findByTestId("bb-new-thread-composer");
    submit();
    expect((await view.findByRole("alert")).textContent).toBe(SANDBOX_REFUSALS.providerNotAllowed);
    await waitFor(() => expect(rejected).toHaveLength(1));
    expect(view.inspection.navigateCalls).toEqual([]);
    click("RU");
    submit();
    await waitFor(() =>
      expect(view.getByRole("alert").textContent).toBe(
        "Этот провайдер не входит в разрешённые провайдеры песочницы",
      ),
    );
  });

  it.each([
    ["host", "demo-host", /says sandboxes are not available/],
    ["standalone", null, /No sandbox is set up/],
  ])("offers no composer when the %s has no sandbox", async (_name, id, text) => {
    const view = await open({
      sandbox_state: () => state({ host_plugin_id: id, available: false, allowed_providers: [] }),
    });
    await view.findByText(text);
    expect(view.queryByTestId("bb-new-thread-composer")).toBeNull();
  });

  it("offers the staging L4 preset in both languages", async () => {
    const view = await open({ sandbox_state: () => state() });
    await view.findByTestId("bb-new-thread-composer");
    const select = () => view.getByLabelText("Task preset") as HTMLSelectElement;
    expect([...select().options].map((option) => option.value)).toContain("l4-staging");
    expect([...select().options].map((option) => option.textContent)).toContain("Staging · L4 Resilience & Chains");
    fill("Task preset", "l4-staging");
    expect(view.getByText(/Staging\/testbed only/)).toBeTruthy();
    expect(draft()).toContain("staging or testbed");
    expect(draft()).toContain("health check");
    expect(draft()).toContain("rollback");
    expect(draft()).toContain("STATUS.md");
    click("RU");
    await waitFor(() => {
      const russian = view.getByLabelText("Заготовка задачи") as HTMLSelectElement;
      expect([...russian.options].map((option) => option.textContent)).toContain(
        "Стенд · L4 устойчивость и цепочки",
      );
    });
    expect(draft()).toContain("STATUS.md");
    expect(draft()).toMatch(/[а-я]/);
  });

  it("offers the internal corporate audit preset in both languages", async () => {
    const view = await open({ sandbox_state: () => state() });
    await view.findByTestId("bb-new-thread-composer");
    const select = view.getByLabelText("Task preset") as HTMLSelectElement;
    expect([...select.options].map((option) => option.textContent)).toContain(
      "Internal corporate audit · LAN / AD / backups",
    );
    fill("Task preset", "internal-corporate-audit");
    expect(view.getByText(/Safe non-destructive ransomware-path simulation/)).toBeTruthy();
    expect(draft()).toContain("anti-lockout");
    click("RU");
    await waitFor(() => expect(view.getByLabelText("Заготовка задачи")).toBeTruthy());
    expect(view.getByText(/Безопасная имитация пути шифровальщика/)).toBeTruthy();
    expect(draft()).toContain("бэкап");
  });

  it("names a host that did not answer", async () => {
    const view = await open({
      sandbox_state: () => state({ host_error: SANDBOX_REFUSALS.hostSilent, available: false }),
    });
    expect((await view.findByRole("alert")).textContent).toMatch(/demo-host did not answer/);
    expect(view.queryByTestId("bb-new-thread-composer")).toBeNull();
  });
});

describe("sandbox list", () => {
  it("renders a progress row when present and omits it otherwise", async () => {
    const sessions = [
      { ...session, progress: "Phase 2/4 · API checks" },
      { ...session, session_id: "s2", thread_id: "thr_session_2", title: "Plain session" },
    ];
    const view = await open({ sandbox_state: () => state({ sessions }) });
    const title = await view.findByText("Audit of the shop");
    const card = within(title.closest("li")!);
    expect(card.getByText("Progress")).toBeTruthy();
    expect(card.getByText("Phase 2/4 · API checks")).toBeTruthy();
    const plain = within(view.getByText("Plain session").closest("li")!);
    expect(plain.queryByText("Progress")).toBeNull();
    expect(plain.queryByText("Phase 2/4 · API checks")).toBeNull();
    click("RU");
    await waitFor(() => expect(view.getByText("Прогресс")).toBeTruthy());
    expect(view.getByText("Phase 2/4 · API checks")).toBeTruthy();
  });

  it("shows a session, copies its mailbox, opens and cleans it", async () => {
    let sessions = [session];
    const view = await open({
      sandbox_state: () => state({ sessions }),
      sandbox_cleanup: ({ session_id }) => {
        sessions = [];
        return { cleaned: true, session_id };
      },
    });
    const title = await view.findByText("Audit of the shop");
    const card = within(title.closest("li")!);
    card.getByText("active");
    card.getByText("sandboxed-agent · demo-model");
    card.getByText("Proxy: eu");
    card.getByText(session.mailbox);
    expect(title.closest("li")!.querySelector("time")!.dateTime).toBe(AT);
    click(`Copy ${session.mailbox}`);
    await card.findByText("Copied");
    expect(view.inspection.experimental_clipboardWrites).toEqual([{ text: session.mailbox }]);
    click("Open thread of Audit of the shop");
    expect(view.inspection.navigateCalls).toEqual([{ method: "toThread", threadId: "thr_session" }]);
    click("Stop and clean Audit of the shop");
    await view.findByText("No sandboxes are running.");
    expect(calls("sandbox_cleanup")[0]!.input).toEqual({ host_plugin_id: "demo-host", session_id: "s1" });
  });
});

describe("session report", () => {
  const capabilities = { ...state().capabilities, session_reports: true };
  const reported = (extra: Record<string, unknown> = {}) => ({
    session_id: "s1",
    found: true,
    filename: "findings.md",
    markdown: "# Findings\n\n`/api/v1/auth/login`",
    truncated: false,
    bytes: 34,
    updated_at: AT,
    ...extra,
  });
  const withReport = (answer: () => unknown) =>
    open({ sandbox_state: () => state({ capabilities, sessions: [session] }), sandbox_report: answer });

  it("is not offered by a host without reports", async () => {
    const view = await open({ sandbox_state: () => state({ sessions: [session] }) });
    await view.findByText("Audit of the shop");
    expect(view.queryByRole("button", { name: /report/i })).toBeNull();
  });

  it("shows, copies, downloads and closes the report", async () => {
    const view = await withReport(() => reported());
    await view.findByText("Audit of the shop");
    click("Report of Audit of the shop");
    const body = await view.findByText(/# Findings/);
    expect(body.textContent).toBe(reported().markdown);
    expect(body.className).toContain("whitespace-pre-wrap");
    expect(view.queryByText(/The report is cut/)).toBeNull();
    expect(calls("sandbox_report")[0]!.input).toEqual({ session_id: "s1" });
    click("Copy report");
    await view.findByText("Copied");
    expect(view.inspection.experimental_clipboardWrites).toEqual([{ text: reported().markdown }]);

    const blobs: Blob[] = [];
    const names: string[] = [];
    URL.createObjectURL = (blob) => (blobs.push(blob as Blob), "blob:report");
    URL.revokeObjectURL = () => {};
    const anchor = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      names.push(this.download);
    });
    click("Download .md");
    anchor.mockRestore();
    expect(names).toEqual(["findings.md"]);
    expect(blobs[0]!.size).toBe(reported().markdown.length);

    click("Close");
    expect(view.queryByText(/# Findings/)).toBeNull();
  });

  it("notes a cut report, in both languages", async () => {
    const view = await withReport(() => reported({ truncated: true }));
    await view.findByText("Audit of the shop");
    click("Report of Audit of the shop");
    await view.findByText(/The report is cut/);
    click("RU");
    await view.findByText(/Отчёт обрезан/);
    view.getByRole("button", { name: "Отчёт: Audit of the shop" });
    view.getByRole("button", { name: "Скачать .md" });
    view.getByRole("button", { name: "Закрыть" });
  });

  it("says that there is no report yet, in both languages", async () => {
    const view = await withReport(() => reported({ found: false, markdown: "", bytes: 0, updated_at: null }));
    await view.findByText("Audit of the shop");
    click("Report of Audit of the shop");
    await view.findByText(/No report yet/);
    expect(view.queryByRole("button", { name: "Download .md" })).toBeNull();
    click("RU");
    await view.findByText(/Отчёт ещё не сформирован/);
  });

  it("shows a refusal", async () => {
    const view = await withReport(() => {
      throw new Error(SANDBOX_REFUSALS.noReports);
    });
    await view.findByText("Audit of the shop");
    click("Report of Audit of the shop");
    await view.findByRole("alert");
    click("RU");
    await view.findByText(ru["refusal.noReports"] as string);
  });
});

describe("proxy pools", () => {
  const counts = { group: "eu", total: 3, added: 3, rejected: 0, duplicates: null, checked: null, alive: null, failed: null };

  it("checks, and removes only after a second click", async () => {
    const view = await open({
      sandbox_state: () => state(),
      sandbox_proxies_check: () => counts,
      sandbox_proxies_remove: () => counts,
    });
    await view.findByText("Proxy pools");
    view.getByText("2 alive / 1 failed / 3 total");
    view.getByText("http://***@proxy.example.com:8080");
    click("Check eu");
    await waitFor(() => expect(calls("sandbox_proxies_check")[0]!.input).toEqual({ host_plugin_id: "demo-host", group: "eu" }));
    click("Remove eu");
    expect(calls("sandbox_proxies_remove")).toHaveLength(0);
    click("Confirm removal of eu");
    await waitFor(() => expect(calls("sandbox_proxies_remove")[0]!.input).toEqual({ host_plugin_id: "demo-host", group: "eu" }));
  });

  it.each([
    [{ checked: 20, alive: 20, failed: 0 }, "Checked 20: 20 alive, 0 failed", "Проверено 20: живых 20, нерабочих 0"],
    [{ checked: 3, alive: 2, failed: 1 }, "Checked 3: 2 alive, 1 failed", "Проверено 3: живых 2, нерабочих 1"],
    // A host that leaves a count out gets no invented number.
    [{ checked: null, alive: 2, failed: null }, "Check finished", "Проверка завершена"],
  ])("shows the result of a check in the card of its group: %o", async (result, english, russian) => {
    const view = await open({
      sandbox_state: () => state(),
      sandbox_proxies_check: () => ({ ...counts, ...result }),
    });
    await view.findByText("Proxy pools");
    const card = (name: string) => within(document.querySelector<HTMLElement>(`[data-proxy-group="${name}"]`)!);
    click("Check eu");
    expect((await card("eu").findByRole("status")).textContent).toBe(english);
    expect(card("us").queryByRole("status")).toBeNull();
    click("RU");
    expect(card("eu").getByRole("status").textContent).toBe(russian);
  });

  it("drops the earlier result when the next check fails", async () => {
    let refuse = false;
    const view = await open({
      sandbox_state: () => state(),
      sandbox_proxies_check: () => {
        if (refuse) throw new Error("the proxy command failed");
        return { ...counts, checked: 3, alive: 3, failed: 0 };
      },
    });
    await view.findByText("Proxy pools");
    click("Check eu");
    await view.findByText("Checked 3: 3 alive, 0 failed");
    refuse = true;
    click("Check eu");
    expect((await view.findByRole("alert")).textContent).toBe(en["hostRefusal.proxyFailed"]);
    expect(view.queryByText(/Checked 3/)).toBeNull();
  });

  it("clears the list only after a successful import", async () => {
    let refuse = true;
    const view = await open({
      sandbox_state: () => state(),
      sandbox_proxies_import: () => {
        if (refuse) throw new Error(SANDBOX_REFUSALS.proxyImportFailed);
        return counts;
      },
    });
    await view.findByText("Import proxy list");
    const list = () => (view.getByLabelText("Proxies, one per line") as HTMLTextAreaElement).value;
    fill("Group name", " eu ");
    fill("Proxies, one per line", "198.51.100.7:8080");
    click("Import");
    expect((await view.findByRole("alert")).textContent).toBe(SANDBOX_REFUSALS.proxyImportFailed);
    expect(list()).toBe("198.51.100.7:8080");
    refuse = false;
    click("Import");
    await view.findByText("Imported into eu.");
    expect(list()).toBe("");
    expect(calls("sandbox_proxies_import")[1]!.input).toEqual({
      host_plugin_id: "demo-host",
      group: "eu",
      text: "198.51.100.7:8080",
      strategy: "sticky",
      defaultScheme: "http",
      dynamic: false,
    });
    await act(async () => {});
  });
});
