// The sandbox methods of the server and the target-save command. Only synthetic data.
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { TargetView } from "./api";
import { currentManifest } from "./orchestrator/testing";
import { SANDBOX_REFUSALS, type SandboxState } from "./sandbox-api";
import { cleanMessage, cleanReportMarkdown, maskProxy } from "./sandbox";
import plugin from "./server";

const HOST = { experimental_caller: { kind: "plugin", pluginId: "demo-host" } } as const;
const ALL = {
  proxy_groups: true,
  proxy_management: true,
  disposable_inbox: true,
  session_cleanup: true,
  session_reports: true,
};

const request = (extra: Record<string, unknown> = {}) => ({
  projectId: "proj_demo",
  providerId: "sandboxed-agent",
  model: "demo-model",
  reasoningLevel: "medium",
  permissionMode: "auto",
  executionInputSources: {},
  environment: { type: "project-default" },
  input: [{ type: "text", text: "Audit shop.example.com", mentions: [] }],
  ...extra,
});

const snapshot = (extra: Record<string, unknown> = {}) => ({
  available: true,
  default_project_id: "proj_demo",
  allowed_providers: [{ id: "sandboxed-agent", label: "Agent", requires_proxy: true, supports_inbox: true }],
  proxy_groups: [
    {
      name: "eu",
      strategy: "sticky",
      dynamic: false,
      total: 2,
      alive: 1,
      failed: 1,
      unchecked: 0,
      sample: "http://demo:MARKER@proxy.example.com:8080",
    },
  ],
  default_proxy_group: "eu",
  presets: [],
  sessions: [],
  ...extra,
});

let host: ReturnType<typeof createFakePluginHost>;

beforeEach(async () => {
  host = createFakePluginHost({ pluginId: "oxi-redline" });
  await plugin(host.bb);
});

afterEach(() => host.harness.lifecycle.dispose());

const rpc = <T = any>(method: string, input: unknown, options?: object) =>
  host.harness.behavior.callRpc(method, input, options) as Promise<T>;
const state = () => rpc<SandboxState>("sandbox_state", null);
const announce = (capabilities = ALL, caller: object = HOST) =>
  rpc("sandbox_host_announce", { host: { name: "Demo sandbox", capabilities } }, caller);
const stub = (path: string, implementation: (args: any) => unknown) =>
  host.harness.sdk.stub(path, implementation as never);
const sdkCalls = (path: string) => host.harness.sdk.callsTo(path).map((args) => args[0] as any);

/** A scripted sandbox plugin behind `bb.sdk.plugins.callRpc`. */
function hostPlugin(methods: Record<string, (input: any) => unknown>) {
  stub("plugins.callRpc", async ({ method, input }) => {
    const handler = methods[method];
    if (handler === undefined) throw Object.assign(new Error("unknown"), { code: "unknown_method" });
    return handler(input);
  });
}
/** The shape BB gives a plugin when another one refuses or is gone. */
const refuse = (code: string, message: string) => () => {
  throw Object.assign(new Error(`HTTP 422: ${message}`), {
    code,
    status: 422,
    body: { ok: false, error: { code, message } },
  });
};

const BAD_SESSION_IDS = ["", "a/b", "a\\b", "..", "a..b", "a b", "a\nb", "x".repeat(81)];

function threads(extra: Record<string, unknown> = {}) {
  let number = 0;
  stub("threads.spawn", async (args) => ({ id: `thr_${(number += 1)}`, providerId: args.providerId, status: "starting" }));
  stub("threads.get", async ({ threadId }) => ({
    id: threadId,
    status: "idle",
    title: "Audit",
    archivedAt: null,
    deletedAt: null,
    ...extra,
  }));
  stub("threads.stop", async () => ({ ok: true, status: "idle" }));
}

describe("sandbox_host_announce", () => {
  it("is for plugins only and takes exact input", async () => {
    await expect(announce(ALL, {})).rejects.toThrow(SANDBOX_REFUSALS.pluginOnly);
    await expect(rpc("sandbox_host_announce", { host: { name: "x", capabilities: {} } }, HOST)).rejects.toThrow();
    await expect(
      rpc("sandbox_host_announce", { host: { name: "x", capabilities: ALL, url: "no" } }, HOST),
    ).rejects.toThrow();
    expect(await host.bb.storage.kv.list("sandbox_hosts/")).toEqual([]);
  });

  it("stores the host under its own id and withdraws it", async () => {
    expect(await announce()).toEqual({ registered: true, plugin_id: "demo-host" });
    expect(await host.bb.storage.kv.list("sandbox_hosts/")).toEqual(["sandbox_hosts/demo-host"]);
    expect(await rpc("sandbox_host_announce", { host: null }, HOST)).toEqual({
      registered: false,
      plugin_id: "demo-host",
    });
    expect(await host.bb.storage.kv.list("sandbox_hosts/")).toEqual([]);
  });
});

describe("sandbox_state", () => {
  it("falls back to the providers of the setting, with presets in both languages", async () => {
    expect(await state()).toMatchObject({ host_plugin_id: null, available: false, allowed_providers: [] });
    await host.harness.behavior.setSettings({ sandboxProviders: "sandboxed-agent\n\n  other-agent \nsandboxed-agent" });
    const found = await state();
    expect(found.available).toBe(true);
    expect(found.allowed_providers.map((provider) => provider.id)).toEqual(["sandboxed-agent", "other-agent"]);
    expect(found.capabilities).toMatchObject({ proxy_management: false, session_cleanup: true });
    expect(found.presets.map((preset) => preset.id)).toEqual([
      "audit",
      "blind",
      "free",
      "l4-staging",
      "autonomous-redteam",
      "internal-corporate-audit",
    ]);
    for (const preset of found.presets) {
      expect(preset.prompt.en).toContain("{target}");
      expect(preset.prompt.ru).toMatch(/[а-я]/);
    }
    await expect(host.harness.behavior.setSettings({ sandboxProviders: "two words" })).rejects.toThrow();
  });

  it("offers a safe internal corporate audit in both languages", async () => {
    const found = await state();
    const preset = found.presets.find((entry) => entry.id === "internal-corporate-audit")!;
    expect(preset.label).toEqual({
      en: "Internal corporate audit · LAN / AD / backups",
      ru: "Внутренний корпоративный аудит · LAN / AD / бэкапы",
    });
    expect(preset.description).toEqual({
      en: "Safe non-destructive ransomware-path simulation: LAN map, read-only AD/ADCS, anti-lockout hygiene, backup resilience and executive+IT report",
      ru: "Безопасная имитация пути шифровальщика без ущерба: карта LAN, разбор AD/ADCS на чтение, anti-lockout, проверка бэкапов и отчёт директору + ИТ",
    });
    for (const text of [preset.prompt.en, preset.prompt.ru]) {
      for (const part of ["{target}", "anti-lockout", "ADCS", "tmp/", "STATUS.md", "findings.md", "≤ 3"]) {
        expect(text).toContain(part);
      }
      expect(text.match(/^[1-5]\. /gm)).toHaveLength(5);
      // Neutral text: no addresses of any real system.
      expect(text).not.toMatch(/https?:|\d{1,3}(\.\d{1,3}){3}/);
    }
    expect(preset.prompt.en).toMatch(/backup servers and hypervisors/);
    expect(preset.prompt.en).toMatch(/threshold is 3 or lower \(≤ 3\) or unknown, domain authentication probes are forbidden/);
    expect(preset.prompt.ru).toMatch(/серверы бэкапов и гипервизоры/);
    expect(preset.prompt.ru).toMatch(/пороге ≤ 3 или неизвестном пороге доменные пробы запрещены/);
    expect(preset.prompt.ru).toMatch(/резервн[а-я]+ копи/);
  });

  it("shows what the host answers, without unknown fields or proxy passwords", async () => {
    await announce();
    hostPlugin({ sandbox_snapshot: () => snapshot({ secret_path: "/srv/demo/MARKER" }) });
    const found = await state();
    expect(found).toMatchObject({
      host_plugin_id: "demo-host",
      host_name: "Demo sandbox",
      host_error: null,
      capabilities: ALL,
      available: true,
    });
    expect(found.proxy_groups[0]!.sample).toBe("http://***@proxy.example.com:8080");
    expect(found.presets.length).toBe(6);
    expect(JSON.stringify(found)).not.toContain("MARKER");
    expect(sdkCalls("plugins.callRpc")[0]).toMatchObject({ pluginId: "demo-host", method: "sandbox_snapshot" });
  });

  it.each([
    ["is not running", refuse("plugin_not_running", "loading /srv/demo/MARKER")],
    ["answers nonsense", () => ({ available: "yes" })],
  ])("reports a host that %s instead of failing", async (_name, answer) => {
    await announce();
    hostPlugin({ sandbox_snapshot: answer });
    const found = await state();
    expect(found).toMatchObject({ host_plugin_id: "demo-host", host_error: SANDBOX_REFUSALS.hostSilent, available: false });
    expect(JSON.stringify(found)).not.toContain("MARKER");
  });

  const listed = (session_id: string) => ({
    session_id,
    thread_id: "thr_1",
    title: "Audit",
    status: "idle",
    provider_id: "sandboxed-agent",
    model: "demo-model",
    proxy_group: null,
    mailbox: null,
    created_at: "2026-01-01T00:00:00.000Z",
  });

  it("lists only sessions that can be cleaned up", async () => {
    await announce();
    let id = "sandbox:123";
    hostPlugin({
      sandbox_snapshot: () => snapshot({ sessions: [listed(id)] }),
      sandbox_cleanup: () => ({ cleaned: true }),
    });
    expect((await state()).sessions.map((session) => session.session_id)).toEqual([id]);
    expect(await rpc("sandbox_cleanup", { host_plugin_id: "demo-host", session_id: id })).toEqual({
      cleaned: true,
      session_id: id,
    });
    for (id of BAD_SESSION_IDS) {
      expect(await state()).toMatchObject({ host_error: SANDBOX_REFUSALS.hostSilent, sessions: [] });
    }
  });

  it("keeps an optional session progress string and stays compatible without it", async () => {
    await announce();
    const withProgress = { ...listed("s1"), progress: "Phase 2/4 · API checks" };
    const withoutProgress = listed("s2");
    const emptyProgress = { ...listed("s3"), progress: null };
    hostPlugin({
      sandbox_snapshot: () => snapshot({ sessions: [withProgress, withoutProgress, emptyProgress] }),
    });
    const found = await state();
    expect(found.sessions.map((session) => session.progress)).toEqual([
      "Phase 2/4 · API checks",
      undefined,
      null,
    ]);
    hostPlugin({
      sandbox_snapshot: () => snapshot({ sessions: [{ ...listed("s4"), progress: "x".repeat(241) }] }),
    });
    expect(await state()).toMatchObject({ host_error: SANDBOX_REFUSALS.hostSilent, sessions: [] });
  });

  it("redacts tokens, proxy credentials and emails in session progress", async () => {
    await announce();
    const token = ["ghp", "_", "A".repeat(36)].join("");
    const apiKey = ["sk", "-", "B".repeat(24)].join("");
    const email = ["analyst", "@", "example.com"].join("");
    const progress = `Phase 2/4 · API checks ${token} ${apiKey} http://proxyuser:proxypass@proxy.example.com:8080 ${email}`;
    hostPlugin({ sandbox_snapshot: () => snapshot({ sessions: [{ ...listed("s1"), progress }] }) });
    const value = (await state()).sessions[0]!.progress ?? "";
    expect(value).toContain("Phase 2/4 · API checks");
    expect(value).not.toContain(token);
    expect(value).not.toContain(apiKey);
    expect(value).not.toContain("proxyuser");
    expect(value).not.toContain("proxypass");
    expect(value).not.toContain(email);
    expect(value).toContain("[REDACTED:token]");
    expect(value).toContain("[REDACTED:email]");
    expect(value.length).toBeLessThanOrEqual(240);
  });

  it("forgets a host that was uninstalled", async () => {
    await announce();
    hostPlugin({ sandbox_snapshot: refuse("plugin_not_found", "gone") });
    expect(await state()).toMatchObject({ host_plugin_id: null, host_error: null });
    expect(await host.bb.storage.kv.list("sandbox_hosts/")).toEqual([]);
  });
});

describe("sandbox_launch", () => {
  const launch = (extra: Record<string, unknown> = {}, options?: object) =>
    rpc("sandbox_launch", { request: request(), ...extra }, options);

  beforeEach(async () => {
    threads();
    await host.harness.behavior.setSettings({ sandboxProviders: "sandboxed-agent" });
  });

  it("is for the user only", async () => {
    await expect(launch({}, HOST)).rejects.toThrow(SANDBOX_REFUSALS.userOnly);
    expect(sdkCalls("threads.spawn")).toEqual([]);
  });

  it("refuses a provider outside the setting and starts nothing", async () => {
    for (const providerId of ["claude-code", "sandboxed", "sandboxed-agent ", "SANDBOXED-AGENT"]) {
      await expect(rpc("sandbox_launch", { request: request({ providerId }) })).rejects.toThrow(
        SANDBOX_REFUSALS.providerNotAllowed,
      );
    }
    await host.harness.behavior.setSettings({ sandboxProviders: "" });
    await expect(launch()).rejects.toThrow(SANDBOX_REFUSALS.providerNotAllowed);
    expect(sdkCalls("threads.spawn")).toEqual([]);
  });

  it("marks the provider as chosen, so that BB cannot swap it for the default", async () => {
    const started = await launch({ host_plugin_id: null, preset_id: "audit", title: "Audit: shop.example.com" });
    expect(started).toMatchObject({ thread_id: "thr_1", status: "starting" });
    expect(started.session_id).toMatch(/^[A-Za-z0-9._-]{1,80}$/);
    expect(sdkCalls("threads.spawn")[0]).toMatchObject({
      providerId: "sandboxed-agent",
      title: "Audit: shop.example.com",
      executionInputSources: { providerId: "explicit", model: "explicit" },
      origin: "plugin",
    });
    expect((await state()).sessions).toMatchObject([
      { session_id: started.session_id, thread_id: "thr_1", status: "idle", provider_id: "sandboxed-agent" },
    ]);
  });

  it("stops a thread that BB started on another provider", async () => {
    stub("threads.spawn", async () => ({ id: "thr_other", providerId: "claude-code", status: "starting" }));
    await expect(launch()).rejects.toThrow(SANDBOX_REFUSALS.providerChanged);
    expect(sdkCalls("threads.stop")).toEqual([{ threadId: "thr_other" }]);
    expect((await state()).sessions).toEqual([]);
  });

  it("does not repeat why BB could not start a thread", async () => {
    stub("threads.spawn", async () => {
      throw new Error("no such file /srv/demo/MARKER");
    });
    const refused = await launch().catch(String);
    expect(refused).toContain(SANDBOX_REFUSALS.spawnFailed);
    expect(refused).not.toContain("MARKER");
  });

  it("starts nothing that needs a sandbox plugin without one", async () => {
    await expect(launch({ proxy_group: "eu" })).rejects.toThrow(SANDBOX_REFUSALS.standaloneOnly);
    await expect(launch({ enable_inbox: true })).rejects.toThrow(SANDBOX_REFUSALS.standaloneOnly);
    await expect(launch({ host_plugin_id: "demo-host" })).rejects.toThrow(SANDBOX_REFUSALS.hostGone);
    expect(sdkCalls("threads.spawn")).toEqual([]);
  });

  it.each([
    ["an unknown field", { cwd: "/srv/demo" }],
    ["a saved-draft submission", { pluginSubmission: { pluginId: "drafts", data: null } }],
    ["no input", { input: [] }],
    ["a permission mode BB does not list", { permissionMode: "workspace-write" }],
    ["an unknown environment", { environment: { type: "elsewhere" } }],
  ])("refuses a request with %s", async (_name, extra) => {
    await expect(rpc("sandbox_launch", { request: request(extra) })).rejects.toThrow();
    expect(sdkCalls("threads.spawn")).toEqual([]);
  });

  it("refuses a host answer with a session that could not be cleaned up", async () => {
    await announce();
    let session_id = "";
    hostPlugin({ sandbox_launch: () => ({ session_id, thread_id: "thr_host", status: "starting" }) });
    for (session_id of BAD_SESSION_IDS) {
      await expect(launch({ host_plugin_id: "demo-host" })).rejects.toThrow(SANDBOX_REFUSALS.hostSilent);
    }
    session_id = "sandbox:123";
    expect(await launch({ host_plugin_id: "demo-host" })).toMatchObject({ session_id });
  });

  it("forwards to the announced host and drops what it adds to the answer", async () => {
    await announce();
    const seen: unknown[] = [];
    hostPlugin({
      sandbox_launch: (input) => {
        seen.push(input);
        return { session_id: "s1", thread_id: "thr_host", status: "starting", workdir: "/srv/demo" };
      },
    });
    expect(await launch({ host_plugin_id: "demo-host", proxy_group: "eu", enable_inbox: true })).toEqual({
      session_id: "s1",
      thread_id: "thr_host",
      status: "starting",
    });
    expect(seen).toEqual([
      {
        proxy_group: "eu",
        enable_inbox: true,
        request: request({ executionInputSources: { providerId: "explicit", model: "explicit" } }),
      },
    ]);
    expect(sdkCalls("threads.spawn")).toEqual([]);
  });

  it("passes a refusal of the host on, cleaned, and hides other errors", async () => {
    await announce();
    hostPlugin({ sandbox_launch: refuse("invalid", "Proxy group required; see /srv/demo/MARKER") });
    const cleaned = await launch({ host_plugin_id: "demo-host" }).catch(String);
    expect(cleaned).toContain("Proxy group required; see <path>");
    expect(cleaned).not.toContain("HTTP 422");
    hostPlugin({ sandbox_launch: refuse("handler_error", "stack at /srv/demo/MARKER") });
    const refused = await launch({ host_plugin_id: "demo-host" }).catch(String);
    expect(refused).toContain(SANDBOX_REFUSALS.hostSilent);
    expect(refused).not.toContain("MARKER");
  });
});

describe("sandbox_cleanup", () => {
  const clean = (session_id: string, host_plugin_id: string | null = null, options?: object) =>
    rpc("sandbox_cleanup", { host_plugin_id, session_id }, options);
  const started = async () => {
    await host.harness.behavior.setSettings({ sandboxProviders: "sandboxed-agent" });
    return (await rpc("sandbox_launch", { request: request() })).session_id as string;
  };

  it("is for the user only and takes a plain session id", async () => {
    await expect(clean("s1", null, HOST)).rejects.toThrow(SANDBOX_REFUSALS.userOnly);
    await expect(clean("../targets/demo")).rejects.toThrow();
    await expect(clean("x".repeat(81))).rejects.toThrow();
  });

  it("stops the thread and drops the record", async () => {
    threads();
    const id = await started();
    expect(await clean(id)).toEqual({ cleaned: true, session_id: id });
    expect(sdkCalls("threads.stop")).toEqual([{ threadId: "thr_1" }]);
    expect((await state()).sessions).toEqual([]);
    expect(await clean(id)).toEqual({ cleaned: false, session_id: id });
  });

  it("keeps the record of a thread that could not be stopped", async () => {
    threads({ status: "active" });
    const id = await started();
    stub("threads.stop", async () => {
      throw new Error("host offline");
    });
    await expect(clean(id)).rejects.toThrow(SANDBOX_REFUSALS.stopFailed);
    expect((await state()).sessions).toHaveLength(1);
    stub("threads.get", async () => {
      throw Object.assign(new Error("not found"), { status: 404 });
    });
    expect(await clean(id)).toMatchObject({ cleaned: true });
  });

  it("forwards to the announced host", async () => {
    await expect(clean("s1", "demo-host")).rejects.toThrow(SANDBOX_REFUSALS.hostGone);
    await announce();
    hostPlugin({ sandbox_cleanup: ({ session_id }) => ({ cleaned: session_id === "s1" }) });
    expect(await clean("s1", "demo-host")).toEqual({ cleaned: true, session_id: "s1" });
  });
});

describe("proxy forwarding", () => {
  const line = "demo:MARKER@198.51.100.7:8080";
  const calls: [string, string, Record<string, unknown>][] = [
    ["sandbox_proxies_import", "proxiesImport", { group: "eu", text: line, strategy: "random", dynamic: true }],
    ["sandbox_proxies_check", "proxiesCheck", { group: "eu", limit: 10, timeoutMs: 5000 }],
    ["sandbox_proxies_remove", "proxiesRemove", { group: "eu" }],
  ];

  it.each(calls)("%s is for the user and a host that manages proxies", async (method, _hostMethod, input) => {
    const full = { host_plugin_id: "demo-host", ...input };
    await expect(rpc(method, full)).rejects.toThrow(SANDBOX_REFUSALS.hostGone);
    await announce();
    await expect(rpc(method, full, HOST)).rejects.toThrow(SANDBOX_REFUSALS.userOnly);
    await announce({ ...ALL, proxy_management: false });
    await expect(rpc(method, full)).rejects.toThrow(SANDBOX_REFUSALS.noProxyManagement);
    expect(sdkCalls("plugins.callRpc")).toEqual([]);
  });

  it.each(calls)("%s answers with counts only", async (method, hostMethod, input) => {
    await announce();
    const seen: unknown[] = [];
    hostPlugin({
      [hostMethod]: (sent) => {
        seen.push(sent);
        return { total: 3, added: 1, proxies: [line], echo: line };
      },
    });
    const answer = await rpc(method, { host_plugin_id: "demo-host", ...input });
    expect(answer).toMatchObject({ group: "eu", total: 3, added: 1, alive: null });
    expect(JSON.stringify(answer)).not.toContain("MARKER");
    expect(seen).toEqual([input]);
  });

  const counted = (method: string, answer: object) => {
    hostPlugin({ [method]: () => answer });
    return method === "proxiesImport"
      ? rpc("sandbox_proxies_import", { host_plugin_id: "demo-host", group: "eu", text: line })
      : rpc("sandbox_proxies_check", { host_plugin_id: "demo-host", group: "eu" });
  };

  it("reads the other names of import and check counts", async () => {
    await announce();
    expect(await counted("proxiesImport", { total: 4, invalid: 2, duplicates: 1 })).toMatchObject({
      added: 4,
      rejected: 2,
      duplicates: 1,
    });
    expect(await counted("proxiesImport", { total: 4, added: 3, rejected: 0, invalid: 9 })).toMatchObject({
      added: 3,
      rejected: 0,
    });
    expect(await counted("proxiesCheck", { checked: 5, healthy: 3, dead: 2 })).toMatchObject({
      checked: 5,
      alive: 3,
      failed: 2,
      added: null,
    });
    expect(await counted("proxiesCheck", { healthy: 3, cooldown: 1 })).toMatchObject({ alive: 3, failed: 1 });
    expect(await counted("proxiesCheck", { alive: 0, healthy: 3, failed: 0, dead: 2 })).toMatchObject({
      alive: 0,
      failed: 0,
    });
  });

  it.each([
    ["a longer timeout", { timeoutMs: 30_001 }],
    ["a shorter timeout", { timeoutMs: 99 }],
    ["a longer target", { target: "x".repeat(65) }],
  ])("refuses a check with %s than hosts take", async (_name, extra) => {
    await announce();
    await expect(rpc("sandbox_proxies_check", { host_plugin_id: "demo-host", group: "eu", ...extra })).rejects.toThrow();
    expect(sdkCalls("plugins.callRpc")).toEqual([]);
  });

  it.each(["socks4", "socks5h"])("refuses an import with the %s scheme", async (defaultScheme) => {
    await announce();
    const input = { host_plugin_id: "demo-host", group: "eu", text: line, defaultScheme };
    await expect(rpc("sandbox_proxies_import", input)).rejects.toThrow();
    expect(sdkCalls("plugins.callRpc")).toEqual([]);
  });

  it("never repeats a refused proxy list", async () => {
    await announce();
    hostPlugin({ proxiesImport: refuse("invalid", `bad line demo MARKER in ${line}`) });
    const refused = await rpc("sandbox_proxies_import", { host_plugin_id: "demo-host", group: "eu", text: line }).catch(
      String,
    );
    expect(refused).toContain(SANDBOX_REFUSALS.proxyImportFailed);
    expect(refused).not.toContain("MARKER");
  });
});

describe("text from another program", () => {
  it.each([
    "http://demo:MARKER@proxy.example.com:8080",
    "demo:MARKER@198.51.100.7:8080",
    "198.51.100.7:8080:demo:MARKER",
    "socks5://proxy.example.com:1080:demo:MARKER",
    "demo:MARKER:198.51.100.7:8080",
    "[2001:db8::1]:8080:demo:MARKER",
  ])("masks the sample %s", (sample) => expect(maskProxy(sample)).not.toContain("MARKER"));

  it("leaves an address without an account readable", () => {
    expect(maskProxy("http://proxy.example.com:8080")).toBe("http://proxy.example.com:8080");
    expect(maskProxy("proxy.example.com:1080")).toBe("proxy.example.com:1080");
  });

  it("drops paths, credentials and length from a message", () => {
    const text = cleanMessage(`cannot read /srv/demo/MARKER or demo:MARKER@198.51.100.7 ${"x".repeat(999)}`);
    expect(text).not.toContain("MARKER");
    expect(text.length).toBeLessThanOrEqual(300);
  });
});

// Token-shaped inputs are written in parts.
const SECRETS = {
  jwt: ["eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl"].join(""),
  bearer: ["abcdefgh", "12345678"].join(""),
  github: ["ghp", "_", "a".repeat(36)].join(""),
  key: ["sk", "-", "b".repeat(32)].join(""),
};

const dirty = [
  "# Report",
  "",
  "## Finding 1",
  "",
  "`POST /api/v1/auth/login` on http://app.example.com/api/v1/users accepts:",
  "",
  "```",
  `Authorization: Bearer ${SECRETS.bearer}`,
  `jwt ${SECRETS.jwt}`,
  `git ${SECRETS.github}`,
  `llm ${SECRETS.key}`,
  "curl http://demo:MARKERone@app.example.com/api/v1/me",
  "proxy demo:MARKERtwo!x@proxy.example.com:8080",
  "```",
  "- [link](ftp://demo:MARKERthree@files.example.com/a)",
].join("\n");

describe("cleanReportMarkdown", () => {
  it("hides secrets and keeps Markdown, line breaks and API paths", () => {
    const clean = cleanReportMarkdown(dirty).markdown;
    for (const secret of [...Object.values(SECRETS), "MARKER"]) expect(clean).not.toContain(secret);
    expect(clean.split("\n")).toHaveLength(dirty.split("\n").length);
    expect(clean).toContain("# Report\n\n## Finding 1\n\n`POST /api/v1/auth/login`");
    expect(clean).toContain("http://app.example.com/api/v1/users");
    expect(clean).toContain("@app.example.com/api/v1/me");
    expect(clean).toContain("@proxy.example.com:8080");
    expect(clean).toContain("- [link](ftp://");
    expect(cleanReportMarkdown(clean).markdown).toBe(clean);
  });

  it("is bounded", () => {
    const cut = cleanReportMarkdown("line\n".repeat(40_000));
    expect(cut.markdown).toHaveLength(131_072);
    expect(cut.truncated).toBe(true);
    expect(cleanReportMarkdown("line").truncated).toBe(false);
  });

  it("takes linear time on long runs without spaces", () => {
    const started = performance.now();
    cleanReportMarkdown("a:".repeat(200_000));
    cleanReportMarkdown("a".repeat(400_000));
    expect(performance.now() - started).toBeLessThan(10_000);
  });
});

describe("sandbox_report", () => {
  const answer = (extra: Record<string, unknown> = {}) => ({
    session_id: "s1",
    found: true,
    filename: "findings.md",
    markdown: dirty,
    truncated: false,
    bytes: dirty.length,
    updated_at: "2026-01-15T11:07:49Z",
    ...extra,
  });
  const report = (session_id = "s1") => rpc("sandbox_report", { session_id });

  /** A host that answers both the snapshot and the report. */
  const reporting = (method: (input: any) => unknown) =>
    hostPlugin({ sandbox_snapshot: () => snapshot(), sandbox_report: method });

  it("asks the active host and cleans what it answers", async () => {
    await announce();
    const seen: unknown[] = [];
    reporting((input) => {
      seen.push(input);
      return answer({ filename: "/srv/demo/findings.md", secret_path: "MARKER" });
    });
    const found = await report();
    expect(seen).toEqual([{ session_id: "s1" }]);
    expect(found).toMatchObject({ session_id: "s1", found: true, filename: "findings.md", truncated: false });
    expect(JSON.stringify(found)).not.toContain("MARKER");
    expect(found.markdown).toContain("/api/v1/auth/login");
  });

  it("marks a report it had to cut as truncated", async () => {
    await announce();
    reporting(() => answer({ markdown: "line\n".repeat(40_000) }));
    expect(await report()).toMatchObject({ truncated: true });
  });

  it("marks a report that only redaction made too long as truncated", async () => {
    await announce();
    reporting(() => answer({ markdown: `${"x".repeat(131_050)}\ntoken=a\nEND` }));
    const found = await report();
    // The cut falls inside the marker, so the marker goes as a whole.
    expect(found.markdown).not.toContain("END");
    expect(found.markdown.length).toBeLessThanOrEqual(131_072);
    expect(found.truncated).toBe(true);
  });

  it.each([
    ["a long secret", `token=${"z".repeat(110)}.md`],
    ["a long account", `demo:${"z".repeat(110)}@files.example.com.md`],
  ])("redacts %s in the whole file name before it shortens it", async (_name, filename) => {
    await announce();
    reporting(() => answer({ filename }));
    expect((await report()).filename).not.toContain("zzz");
  });

  it("refuses without the capability, also for a host that does not send the field", async () => {
    await expect(report()).rejects.toThrow(SANDBOX_REFUSALS.noReports);
    const { session_reports: _omitted, ...old } = ALL;
    await rpc("sandbox_host_announce", { host: { name: "Old sandbox", capabilities: old } }, HOST);
    const called: unknown[] = [];
    reporting((input) => called.push(input));
    expect((await state()).capabilities.session_reports).toBe(false);
    await expect(report()).rejects.toThrow(SANDBOX_REFUSALS.noReports);
    expect(called).toEqual([]);
  });

  it("is for the user only and takes a plain session id", async () => {
    await expect(rpc("sandbox_report", { session_id: "s1" }, HOST)).rejects.toThrow(SANDBOX_REFUSALS.userOnly);
    for (const id of [".", ...BAD_SESSION_IDS]) await expect(report(id)).rejects.toThrow();
    await expect(rpc("sandbox_report", { session_id: "s1", path: "x" })).rejects.toThrow();
  });

  it("refuses an answer for another session or of another shape", async () => {
    await announce();
    reporting(() => answer({ session_id: "s2" }));
    await expect(report()).rejects.toThrow(SANDBOX_REFUSALS.hostSilent);
    reporting(() => ({ found: true }));
    await expect(report()).rejects.toThrow(SANDBOX_REFUSALS.hostSilent);
  });

  it("names a host that did not answer", async () => {
    await announce();
    hostPlugin({});
    await expect(report()).rejects.toThrow(SANDBOX_REFUSALS.hostSilent);
  });
});

describe("target-save", () => {
  let directory: string;
  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "redline-target-"));
  });
  afterEach(() => rm(directory, { recursive: true, force: true }));

  const run = (...args: string[]) => host.harness.behavior.runCli(["target-save", ...args]);
  const file = async (content: string) => {
    const path = join(directory, "manifest.json");
    await writeFile(path, content);
    return path;
  };
  const targets = async () => (await rpc<{ targets: TargetView[] }>("targets_list", null)).targets;

  it("saves a draft and approves nothing", async () => {
    const path = await file(JSON.stringify(currentManifest()));
    const result = await run("--file", path);
    expect(result.exitCode).toBe(0);
    const [saved] = await targets();
    expect(saved).toMatchObject({ target_id: "demo-shop", approved: false });
    expect(result.stdout).toContain(saved!.approval);
    expect(result.stdout).toContain("A human must approve it");
    expect(JSON.parse((await run("--file", path, "--json")).stdout ?? "")).toEqual({
      ok: true,
      target_id: "demo-shop",
      approval: saved!.approval,
      approved: false,
    });
  });

  it.each([
    ["an invalid manifest", '{"target_id":"demo-shop"}'],
    ["a file above 1 MiB", " ".repeat(1024 * 1024 + 1)],
    ["a manifest above 64 KiB", `${JSON.stringify(currentManifest())}${" ".repeat(70_000)}`],
  ])("refuses %s", async (_name, content) => {
    expect((await run("--file", await file(content))).exitCode).not.toBe(0);
    expect(await targets()).toEqual([]);
  });

  it("refuses a relative path, a link, a directory and a missing option", async () => {
    const path = await file(JSON.stringify(currentManifest()));
    await symlink(path, join(directory, "link.json"));
    for (const args of [["--file", "manifest.json"], ["--file", join(directory, "link.json")], ["--file", directory], []]) {
      expect((await run(...args)).exitCode).not.toBe(0);
    }
    expect(await targets()).toEqual([]);
  });
});
