// The neutral sandbox contract: what a sandbox plugin announces, what the panel
// reads and what it may send. Redline runs no sandbox itself; it shows the one a
// host plugin provides, or starts threads on providers the user listed.
// Shared by the server and the browser, so it imports no Node module.
import { z } from "zod";
import { MAX_PROXY_TEXT, PROXY_SCHEMES, PROXY_STRATEGIES } from "./sandbox-shared";

export * from "./sandbox-shared";

const count = z.number().int().nonnegative();
const pluginId = z.string().max(80);
const projectId = z.string().max(128);

export const capabilities = z
  .object({
    proxy_groups: z.boolean(),
    proxy_management: z.boolean(),
    disposable_inbox: z.boolean(),
    session_cleanup: z.boolean(),
    /** A host that predates reports does not send it. */
    session_reports: z.boolean().default(false),
  })
  .strict();
export type SandboxCapabilities = z.infer<typeof capabilities>;

export const announceInput = z
  .object({
    host: z.object({ name: z.string().min(1).max(80), capabilities }).strict().nullable(),
  })
  .strict();
export const announceOutput = z.object({ registered: z.boolean(), plugin_id: z.string() });

const localized = z.object({ en: z.string().max(8192), ru: z.string().max(8192) });

const provider = z.object({
  id: z.string().min(1).max(128),
  label: z.string().max(200),
  requires_proxy: z.boolean(),
  supports_inbox: z.boolean(),
  description: localized.optional(),
});
const proxyGroup = z.object({
  name: z.string().min(1).max(64),
  strategy: z.enum(PROXY_STRATEGIES),
  dynamic: z.boolean(),
  total: count,
  alive: count,
  failed: count,
  unchecked: count,
  sample: z.string().max(512).nullable(),
});
export type ProxyGroup = z.infer<typeof proxyGroup>;
const preset = z.object({
  id: z.string().min(1).max(64),
  label: localized,
  description: localized,
  prompt: localized,
});
export type SandboxPreset = z.infer<typeof preset>;
/** One rule wherever a session is named, so every session shown can be cleaned up. */
const sessionId = z
  .string()
  .regex(/^[A-Za-z0-9._:-]{1,80}$/)
  .refine((id) => !id.includes(".."), "A session id cannot contain ..");
export const sandboxSessionSchema = z.object({
  session_id: sessionId,
  thread_id: z.string().max(128),
  title: z.string().max(400),
  status: z.string().max(40),
  provider_id: z.string().max(128),
  model: z.string().max(200),
  proxy_group: z.string().max(64).nullable(),
  mailbox: z.string().max(320).nullable(),
  created_at: z.string().max(64),
  progress: z.string().max(240).nullable().optional(),
});
export type SandboxSession = z.infer<typeof sandboxSessionSchema>;

/** What a host answers. Unknown keys are dropped, so nothing else reaches the panel. */
export const hostSnapshot = z.object({
  available: z.boolean(),
  default_project_id: projectId.nullable().default(null),
  allowed_providers: z.array(provider).max(64).default([]),
  proxy_groups: z.array(proxyGroup).max(128).default([]),
  default_proxy_group: z.string().max(64).nullable().default(null),
  presets: z.array(preset).max(32).default([]),
  sessions: z.array(sandboxSessionSchema).max(200).default([]),
});

export const sandboxState = z.object({
  host_plugin_id: z.string().nullable(),
  host_name: z.string().nullable(),
  host_error: z.string().nullable(),
  capabilities,
  available: z.boolean(),
  default_project_id: z.string().nullable(),
  allowed_providers: z.array(provider),
  proxy_groups: z.array(proxyGroup),
  default_proxy_group: z.string().nullable(),
  presets: z.array(preset),
  sessions: z.array(sandboxSessionSchema),
});
export type SandboxState = z.infer<typeof sandboxState>;

const MAX_REQUEST_CHARACTERS = 4 * 1024 * 1024;
const source = z.enum(["client-preference", "explicit"]).optional();

/** The NewThreadRequest of the BB composer. BB itself checks the parts in depth. */
export const sandboxLaunchRequestSchema = z
  .object({
    projectId: projectId.min(1),
    providerId: z.string().min(1).max(128),
    model: z.string().min(1).max(200),
    reasoningLevel: z.string().min(1).max(40),
    permissionMode: z.enum(["accept-edits", "auto", "full"]),
    serviceTier: z.string().max(40).optional(),
    sessionOptions: z.record(z.string().max(128), z.union([z.string().max(4096), z.boolean()])).optional(),
    executionInputSources: z
      .object({
        model: source,
        permissionMode: source,
        providerId: source,
        reasoningLevel: source,
        serviceTier: source,
      })
      .strict(),
    environment: z.object({ type: z.enum(["reuse", "host", "project-default", "provider"]) }).catchall(z.json()),
    input: z
      .array(z.object({ type: z.enum(["text", "image", "localImage", "localFile"]) }).catchall(z.json()))
      .min(1)
      .max(64),
    sendAt: count.optional(),
  })
  .strict()
  .refine((request) => JSON.stringify(request).length <= MAX_REQUEST_CHARACTERS, "The request is too large");
export type SandboxLaunchRequest = z.infer<typeof sandboxLaunchRequestSchema>;

export const launchInput = z
  .object({
    host_plugin_id: pluginId.nullable().optional(),
    proxy_group: z.string().max(64).nullable().optional(),
    enable_inbox: z.boolean().optional(),
    preset_id: z.string().max(64).optional(),
    title: z.string().max(120).optional(),
    request: sandboxLaunchRequestSchema,
  })
  .strict();
export const launchOutput = z.object({
  session_id: sessionId,
  thread_id: z.string().min(1).max(128),
  status: z.string().max(40),
});

export const cleanupInput = z.object({ host_plugin_id: pluginId.nullable(), session_id: sessionId }).strict();
export const cleanupOutput = z.object({ cleaned: z.boolean(), session_id: z.string() });

export const reportInput = z
  .object({ session_id: sessionId.refine((id) => id !== ".", "A session id cannot be .") })
  .strict();
export const reportOutput = z.object({
  session_id: z.string(),
  found: z.boolean(),
  filename: z.string(),
  markdown: z.string(),
  truncated: z.boolean(),
  bytes: z.number().int().nonnegative(),
  updated_at: z.string().nullable(),
});
export type SandboxReport = z.infer<typeof reportOutput>;

const group = z.string().min(1).max(64);
export const proxiesImportInput = z
  .object({
    host_plugin_id: pluginId,
    group,
    text: z.string().min(1).max(MAX_PROXY_TEXT),
    strategy: z.enum(PROXY_STRATEGIES).optional(),
    defaultScheme: z.enum(PROXY_SCHEMES).optional(),
    dynamic: z.boolean().optional(),
  })
  .strict();
export const proxiesCheckInput = z
  .object({
    host_plugin_id: pluginId,
    group,
    limit: z.number().int().min(1).max(1000).optional(),
    offset: count.optional(),
    timeoutMs: z.number().int().min(100).max(30_000).optional(),
    target: z.string().min(1).max(64).optional(),
  })
  .strict();
export const proxiesRemoveInput = z.object({ host_plugin_id: pluginId, group }).strict();
/** Counts only: an answer of the host can never carry a proxy or its password. */
export const proxiesOutput = z.object({
  group: z.string(),
  total: count.nullable(),
  added: count.nullable(),
  rejected: count.nullable(),
  duplicates: count.nullable(),
  checked: count.nullable(),
  alive: count.nullable(),
  failed: count.nullable(),
});
export type ProxiesResult = z.infer<typeof proxiesOutput>;
