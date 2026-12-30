// The server side of the Sandbox tab. A sandbox plugin that announced itself
// does the work; without one, a thread is started on a provider the user listed.
import { randomUUID } from "node:crypto";
import { experimental_PluginRpcRefusal as RpcRefusal, type BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { CHANGED } from "./changed";
import { sanitizeBeforeHash, sanitizeField } from "./contracts/index";
import {
  SANDBOX_REFUSALS,
  capabilities,
  hostSnapshot,
  launchOutput,
  reportOutput,
  type SandboxCapabilities,
  type SandboxLaunchRequest,
  type SandboxSession,
  type SandboxState,
} from "./sandbox-api";
import { BUILT_IN_PRESETS } from "./sandbox-presets";

const HOSTS = "sandbox_hosts/";
const SESSIONS = "sandbox_sessions/";
/** Standalone records kept. An older one leaves the list; its thread stays in BB. */
const MAX_SESSIONS = 100;
const SNAPSHOT_TIMEOUT_MS = 15_000;
const ACTION_TIMEOUT_MS = 120_000;
const CHECK_TIMEOUT_MS = 600_000;
const MAX_REPORT_CHARACTERS = 131_072;
/** More than a host should ever send; a longer answer is refused unread. */
const MAX_HOST_REPORT_CHARACTERS = 1_048_576;
const RUNNING = new Set(["pending", "starting", "active", "stopping"]);

const NO_CAPABILITIES: SandboxCapabilities = {
  proxy_groups: false,
  proxy_management: false,
  disposable_inbox: false,
  session_cleanup: false,
  session_reports: false,
};

const hostRecord = z.object({ name: z.string(), capabilities });
type HostRecord = z.infer<typeof hostRecord>;

interface SessionRecord {
  session_id: string;
  thread_id: string;
  title: string;
  provider_id: string;
  model: string;
  created_at: string;
}

/** One provider id per line. A line with a space in it allows nothing. */
export const parseSandboxProviders = (text: string): string[] => [
  ...new Set(
    text
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line !== "" && line.length <= 128 && !/\s/.test(line)),
  ),
];

/** Text of another program before it is shown: no secrets, no paths, bounded. */
export function cleanMessage(text: string): string {
  return sanitizeBeforeHash(text)
    .replace(/\S+:\S*@\S+/g, "<credentials>")
    .replace(/[\w.-]+:\d{1,5}:[^\s:]+:\S+/g, "<proxy>")
    .replace(/(?<![\w.])(?:[A-Za-z]:\\|\\\\|~?\/)[^\s"'`,;()<>]+/g, "<path>")
    .slice(0, 300);
}

/** The `user:pass` of one word, kept host and path. Linear: no backtracking. */
function maskAccount(word: string): string {
  const at = word.lastIndexOf("@");
  if (at < 1 || at === word.length - 1) return word;
  const scheme = word.indexOf("://");
  const start = scheme !== -1 && scheme < at ? scheme + 3 : /^[([{<*_|`"']*/.exec(word)![0].length;
  const account = word.slice(start, at);
  if (!account.includes(":") || account.startsWith("[REDACTED:")) return word;
  return `${word.slice(0, start)}<credentials>${word.slice(at)}`;
}

const maskAccounts = (text: string) => text.replace(/\S+/g, maskAccount);

/**
 * A report of a host: redacted and bounded, with its lines, Markdown and API
 * paths kept. Accounts go first, or the e-mail rule would take the end of a
 * password for an address and leave its start.
 */
export function cleanReportMarkdown(text: string): { markdown: string; truncated: boolean } {
  const clean = sanitizeBeforeHash(maskAccounts(text));
  return {
    markdown: sanitizeField(clean, MAX_REPORT_CHARACTERS),
    // Told after redaction: a marker can be longer than the secret it replaces.
    truncated: Array.from(clean).length > MAX_REPORT_CHARACTERS,
  };
}

/** A file name to save a report under, without a directory. */
function reportName(filename: string): string {
  // Redacted whole: a cut first could take off the words that show a secret.
  const clean = sanitizeBeforeHash(maskAccounts(filename));
  const base = clean.slice(clean.lastIndexOf("/") + 1).slice(-100);
  return base.replace(/[^\p{L}\p{N}._-]/gu, "_").replace(/^\.+/, "") || "findings.md";
}

const hostReport = reportOutput.extend({
  filename: z.string().max(4096),
  markdown: z.string().max(MAX_HOST_REPORT_CHARACTERS),
});

/** A progress line from a host: redacted and bounded before the panel sees it. */
export function cleanProgress(progress: string | null | undefined): string | null | undefined {
  if (progress === undefined || progress === null) return progress;
  return sanitizeField(cleanMessage(progress), 240);
}

/** A sample proxy without its account, whatever form the host wrote it in. */
export function maskProxy(sample: string): string {
  const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(sample)?.[0] ?? "";
  const rest = sample.slice(scheme.length);
  const at = rest.lastIndexOf("@");
  if (at !== -1) return `${scheme}***@${rest.slice(at + 1)}`;
  const address = /^(\[[0-9a-fA-F:.]+\]|[\w*-]+(?:\.[\w*-]+)+)(:\d{1,5})?(:.*)?$/.exec(rest);
  if (address === null) return /^[\w.-]+(:\d{1,5})?$/.test(rest) ? sample : "***";
  const [, host, port = "", account] = address;
  return `${scheme}${host}${port}${account === undefined ? "" : ":***"}`;
}

const errorField = (error: unknown, field: string): unknown =>
  typeof error === "object" && error !== null ? Reflect.get(error, field) : undefined;
const REFUSAL_CODES = ["invalid", "conflict", "forbidden", "not_found"] as const;

/** BB throws an HTTP error: the words of the host are in its body. */
function refusalText(error: unknown): string | null {
  const said = errorField(errorField(errorField(error, "body"), "error"), "message");
  if (typeof said === "string") return said;
  const message = errorField(error, "message");
  return typeof message === "string" ? message.replace(/^HTTP \d{3}: /, "") : null;
}

export function sandboxService({
  bb,
  providers,
}: {
  bb: BbPluginApi;
  /** The "Sandbox providers" setting. */
  providers: () => Promise<string>;
}) {
  const { kv } = bb.storage;
  const changed = () => bb.realtime.publish(CHANGED, null);

  const hostOf = async (id: string): Promise<HostRecord | null> => {
    const stored = hostRecord.safeParse(await kv.get(HOSTS + id));
    return stored.success ? stored.data : null;
  };
  const requireHost = async (id: string): Promise<HostRecord> => {
    const host = await hostOf(id);
    if (host === null) throw new RpcRefusal({ code: "not_found", message: SANDBOX_REFUSALS.hostGone });
    return host;
  };

  const callHost = (pluginId: string, method: string, input: unknown, timeout: number): Promise<unknown> =>
    bb.sdk.plugins.callRpc({
      pluginId,
      method,
      input: input as never,
      outputSchema: z.unknown(),
      signal: AbortSignal.timeout(timeout),
    });

  /** A refusal of the host is passed on, cleaned. Anything else stays in the log. */
  const hostFailure = (pluginId: string, method: string, error: unknown, refusal?: string): RpcRefusal => {
    const code = REFUSAL_CODES.find((entry) => entry === errorField(error, "code"));
    const message = refusalText(error);
    if (code !== undefined && message !== null) {
      return new RpcRefusal({ code, message: refusal ?? cleanMessage(message) });
    }
    bb.log.warn(`sandbox plugin ${pluginId}: ${method} failed (${String(errorField(error, "code") ?? "unknown")})`);
    return new RpcRefusal({ code: "conflict", message: SANDBOX_REFUSALS.hostSilent });
  };

  const hostState = async (pluginId: string, host: HostRecord): Promise<SandboxState> => {
    const snapshot = hostSnapshot.parse(await callHost(pluginId, "sandbox_snapshot", null, SNAPSHOT_TIMEOUT_MS));
    return {
      ...snapshot,
      host_plugin_id: pluginId,
      host_name: host.name,
      host_error: null,
      capabilities: host.capabilities,
      presets: snapshot.presets.length === 0 ? BUILT_IN_PRESETS : snapshot.presets,
      proxy_groups: snapshot.proxy_groups.map((group) => ({
        ...group,
        sample: group.sample === null ? null : maskProxy(group.sample),
      })),
      sessions: snapshot.sessions.map((session) => ({
        ...session,
        title: sanitizeBeforeHash(session.title),
        ...(session.progress === undefined ? {} : { progress: cleanProgress(session.progress) }),
      })),
    };
  };

  const records = async (): Promise<SessionRecord[]> => {
    // Keys start with the creation time, so this order is newest first.
    const keys = (await kv.list(SESSIONS)).sort().reverse();
    const found = await Promise.all(keys.map((key) => kv.get<SessionRecord>(key)));
    return found.filter((record) => record !== undefined);
  };

  const liveSession = async (record: SessionRecord): Promise<SandboxSession> => {
    let status = "unavailable";
    let title = record.title;
    try {
      const thread = await bb.sdk.threads.get({ threadId: record.thread_id });
      status = thread.deletedAt ? "deleted" : thread.archivedAt ? "archived" : thread.status;
      title = thread.title ?? title;
    } catch {
      // The thread may be gone; its record can still be cleaned up.
    }
    return { ...record, title: sanitizeBeforeHash(title), status, proxy_group: null, mailbox: null };
  };

  const standaloneState = async (): Promise<SandboxState> => {
    const allowed = parseSandboxProviders(await providers());
    return {
      host_plugin_id: null,
      host_name: null,
      host_error: null,
      capabilities: { ...NO_CAPABILITIES, session_cleanup: true },
      available: allowed.length > 0,
      default_project_id: null,
      allowed_providers: allowed.map((id) => ({ id, label: id, requires_proxy: false, supports_inbox: false })),
      proxy_groups: [],
      default_proxy_group: null,
      presets: BUILT_IN_PRESETS,
      sessions: await Promise.all((await records()).map(liveSession)),
    };
  };

  const state = async (): Promise<SandboxState> => {
    let broken: { id: string; host: HostRecord } | null = null;
    for (const key of (await kv.list(HOSTS)).sort()) {
      const id = key.slice(HOSTS.length);
      const host = await hostOf(id);
      if (host === null) continue;
      try {
        return await hostState(id, host);
      } catch (error) {
        // An uninstalled plugin cannot withdraw its own announcement.
        if (errorField(error, "code") === "plugin_not_found") await kv.delete(key);
        else broken ??= { id, host };
      }
    }
    if (broken === null) return standaloneState();
    bb.log.warn(`sandbox plugin ${broken.id}: no snapshot`);
    return {
      host_plugin_id: broken.id,
      host_name: broken.host.name,
      host_error: SANDBOX_REFUSALS.hostSilent,
      capabilities: NO_CAPABILITIES,
      available: false,
      default_project_id: null,
      allowed_providers: [],
      proxy_groups: [],
      default_proxy_group: null,
      presets: [],
      sessions: [],
    };
  };

  const stopThread = (threadId: string) => bb.sdk.threads.stop({ threadId });

  const launchStandalone = async (request: SandboxLaunchRequest, title: string | undefined) => {
    if (!parseSandboxProviders(await providers()).includes(request.providerId)) {
      throw new RpcRefusal({ code: "forbidden", message: SANDBOX_REFUSALS.providerNotAllowed });
    }
    let thread;
    try {
      thread = await bb.sdk.threads.spawn({
        ...request,
        ...(title === undefined ? {} : { title }),
      } as unknown as Parameters<typeof bb.sdk.threads.spawn>[0]);
    } catch (error) {
      bb.log.warn(`sandbox thread was not started: ${cleanMessage(String(errorField(error, "message")))}`);
      throw new RpcRefusal({ code: "conflict", message: SANDBOX_REFUSALS.spawnFailed });
    }
    if (thread.providerId !== request.providerId) {
      await stopThread(thread.id).catch(() => bb.log.error(`sandbox thread ${thread.id} must be stopped by hand`));
      throw new RpcRefusal({ code: "conflict", message: SANDBOX_REFUSALS.providerChanged });
    }
    const now = Date.now();
    const record: SessionRecord = {
      session_id: `sbx-${now.toString(36).padStart(10, "0")}-${randomUUID().slice(0, 8)}`,
      thread_id: thread.id,
      title: sanitizeBeforeHash(title ?? "Sandbox"),
      provider_id: request.providerId,
      model: request.model,
      created_at: new Date(now).toISOString(),
    };
    await kv.set(SESSIONS + record.session_id, record);
    const keys = (await kv.list(SESSIONS)).sort();
    await Promise.all(keys.slice(0, -MAX_SESSIONS).map((key) => kv.delete(key)));
    return { session_id: record.session_id, thread_id: thread.id, status: thread.status };
  };

  const cleanStandalone = async (sessionId: string): Promise<boolean> => {
    const record = await kv.get<SessionRecord>(SESSIONS + sessionId);
    if (record === undefined) return false;
    try {
      await stopThread(record.thread_id);
    } catch {
      // The record is dropped only when the thread is surely not running.
      let running = true;
      try {
        const thread = await bb.sdk.threads.get({ threadId: record.thread_id });
        running = !thread.deletedAt && RUNNING.has(thread.status);
      } catch (error) {
        running = errorField(error, "status") !== 404;
      }
      if (running) throw new RpcRefusal({ code: "conflict", message: SANDBOX_REFUSALS.stopFailed });
    }
    await kv.delete(SESSIONS + sessionId);
    return true;
  };

  const managedHost = async (id: string): Promise<void> => {
    const host = await requireHost(id);
    if (!host.capabilities.proxy_management) {
      throw new RpcRefusal({ code: "forbidden", message: SANDBOX_REFUSALS.noProxyManagement });
    }
  };

  return {
    state,

    async announce(pluginId: string, host: HostRecord | null) {
      if (host === null) await kv.delete(HOSTS + pluginId);
      else await kv.set(HOSTS + pluginId, { ...host, name: sanitizeBeforeHash(host.name) });
      changed();
      return { registered: host !== null, plugin_id: pluginId };
    },

    async launch(input: {
      host_plugin_id?: string | null | undefined;
      proxy_group?: string | null | undefined;
      enable_inbox?: boolean | undefined;
      preset_id?: string | undefined;
      title?: string | undefined;
      request: SandboxLaunchRequest;
    }) {
      // BB drops a provider or model that is not marked as chosen and takes the
      // default of the project instead, which need not be a sandbox.
      const request: SandboxLaunchRequest = {
        ...input.request,
        executionInputSources: {
          ...input.request.executionInputSources,
          providerId: "explicit",
          model: "explicit",
        },
      };
      const hostId = input.host_plugin_id ?? null;
      if (hostId === null) {
        if (input.proxy_group || input.enable_inbox) {
          throw new RpcRefusal({ code: "invalid", message: SANDBOX_REFUSALS.standaloneOnly });
        }
        const result = await launchStandalone(request, input.title);
        changed();
        return result;
      }
      // A host that left never turns into a launch without its isolation.
      await requireHost(hostId);
      try {
        const answer = await callHost(
          hostId,
          "sandbox_launch",
          {
            proxy_group: input.proxy_group ?? null,
            enable_inbox: input.enable_inbox ?? false,
            ...(input.preset_id === undefined ? {} : { preset_id: input.preset_id }),
            ...(input.title === undefined ? {} : { title: input.title }),
            request,
          },
          ACTION_TIMEOUT_MS,
        );
        return launchOutput.parse(answer);
      } catch (error) {
        throw hostFailure(hostId, "sandbox_launch", error);
      } finally {
        // Also after a failure: a late answer may still have started a session.
        changed();
      }
    },

    async cleanup({ host_plugin_id: hostId, session_id }: { host_plugin_id: string | null; session_id: string }) {
      if (hostId === null) {
        const cleaned = await cleanStandalone(session_id);
        changed();
        return { cleaned, session_id };
      }
      await requireHost(hostId);
      try {
        const answer = await callHost(hostId, "sandbox_cleanup", { session_id }, ACTION_TIMEOUT_MS);
        return { cleaned: z.object({ cleaned: z.boolean() }).parse(answer).cleaned, session_id };
      } catch (error) {
        throw hostFailure(hostId, "sandbox_cleanup", error);
      } finally {
        changed();
      }
    },

    async reportSession(sessionId: string) {
      const active = await state();
      const hostId = active.host_plugin_id;
      if (active.host_error !== null) {
        throw new RpcRefusal({ code: "conflict", message: SANDBOX_REFUSALS.hostSilent });
      }
      if (hostId === null || !active.capabilities.session_reports) {
        throw new RpcRefusal({ code: "forbidden", message: SANDBOX_REFUSALS.noReports });
      }
      try {
        const report = hostReport.parse(
          await callHost(hostId, "sandbox_report", { session_id: sessionId }, SNAPSHOT_TIMEOUT_MS),
        );
        // The report of another session must never be shown under this one.
        if (report.session_id !== sessionId) throw new Error("another session");
        const { markdown, truncated } = cleanReportMarkdown(report.markdown);
        const updated = Date.parse(report.updated_at ?? "");
        return {
          ...report,
          filename: reportName(report.filename),
          markdown,
          truncated: report.truncated || truncated,
          updated_at: Number.isNaN(updated) ? null : new Date(updated).toISOString(),
        };
      } catch (error) {
        throw hostFailure(hostId, "sandbox_report", error);
      }
    },

    async proxies(
      method: "proxiesImport" | "proxiesCheck" | "proxiesRemove",
      { host_plugin_id: hostId, ...input }: { host_plugin_id: string; group: string },
    ) {
      await managedHost(hostId);
      let answer: unknown;
      try {
        answer = await callHost(
          hostId,
          method,
          input,
          method === "proxiesCheck" ? CHECK_TIMEOUT_MS : ACTION_TIMEOUT_MS,
        );
      } catch (error) {
        // A refused import may quote a line with its password: its text is dropped.
        throw hostFailure(
          hostId,
          method,
          error,
          method === "proxiesImport" ? SANDBOX_REFUSALS.proxyImportFailed : undefined,
        );
      } finally {
        changed();
      }
      // The first of these fields that holds a count. Hosts name some differently.
      const countOf = (...fields: string[]) =>
        fields
          .map((field) => errorField(answer, field))
          .find((value): value is number => typeof value === "number" && Number.isInteger(value) && value >= 0) ?? null;
      const imported = method === "proxiesImport";
      const checked = method === "proxiesCheck";
      return {
        group: input.group,
        total: countOf("total"),
        added: imported ? countOf("added", "total") : countOf("added"),
        rejected: imported ? countOf("rejected", "invalid") : countOf("rejected"),
        duplicates: countOf("duplicates"),
        checked: countOf("checked"),
        alive: checked ? countOf("alive", "healthy") : countOf("alive"),
        failed: checked ? countOf("failed", "dead", "cooldown") : countOf("failed"),
      };
    },
  };
}
