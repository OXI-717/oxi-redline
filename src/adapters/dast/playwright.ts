import { nowUtc, parseJson, sanitizeBeforeHash } from "../../contracts/index";
import { asFiniteNumber, asRecord, asString, parseNdjsonLines } from "./ndjson";
import { validateArgv, verifyPinnedFile } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import { answeredByTarget } from "./reach";
import { buildCoverageEntry, buildEvidenceRecord, routeRef } from "./records";
import { assertUrlInScope } from "./scope";
import {
  DastAdapterError,
  type DastCommand,
  type DastConversionOptions,
  type DastConversionResult,
} from "./types";

const ROLE_LABEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_TARGETS = 100;

export interface PlaywrightRole {
  label: string;
  /** Path to a Playwright storage-state file. Its contents never enter argv. */
  storageStatePath?: string;
  /** Path to a JSON file with authorization headers. Its contents never enter argv. */
  headersFile?: string;
}

export interface PlaywrightOptions {
  proxyUrl: string;
  captureScriptPath: string;
  captureScriptSha256: string;
  outputPath: string;
  roles: readonly PlaywrightRole[];
  targetUrls: readonly string[];
  allowedHosts: readonly string[];
  headless?: boolean;
  timeoutSeconds?: number;
  binaryPath?: string;
}

function cleanPath(value: string, label: string): string {
  if (value.trim() === "" || /[\r\n\0]/.test(value)) {
    throw new DastAdapterError("invalid_option", `${label} is empty or contains control characters`);
  }
  return value;
}

function validateRoles(roles: readonly PlaywrightRole[]): void {
  if (roles.length !== 2) {
    throw new DastAdapterError("invalid_option", "Playwright capture requires exactly two authorized roles");
  }
  for (const role of roles) {
    if (!ROLE_LABEL.test(role.label)) {
      throw new DastAdapterError("invalid_option", "a capture role label must be a short lowercase identifier");
    }
    if (role.storageStatePath === undefined && role.headersFile === undefined) {
      throw new DastAdapterError("invalid_option", "a capture role needs a storage-state file or a headers file");
    }
    if (role.storageStatePath !== undefined) cleanPath(role.storageStatePath, "storageStatePath");
    if (role.headersFile !== undefined) cleanPath(role.headersFile, "headersFile");
  }
  if (roles[0]!.label === roles[1]!.label) {
    throw new DastAdapterError("invalid_option", "the two capture roles must have different labels");
  }
}

export function buildPlaywrightCaptureCommand(options: PlaywrightOptions): DastCommand {
  const proxyUrl = requireProxyUrl(options.proxyUrl);
  if (options.allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  if (options.targetUrls.length === 0 || options.targetUrls.length > MAX_TARGETS) {
    throw new DastAdapterError("invalid_option", `between 1 and ${MAX_TARGETS} target URLs are required`);
  }
  for (const target of options.targetUrls) assertUrlInScope(target, options.allowedHosts, "target URL");
  validateRoles(options.roles);
  const captureScriptPath = cleanPath(options.captureScriptPath, "captureScriptPath");
  const outputPath = cleanPath(options.outputPath, "outputPath");
  verifyPinnedFile(captureScriptPath, options.captureScriptSha256);
  const timeoutSeconds = options.timeoutSeconds ?? 60;
  if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1 || timeoutSeconds > 3_600) {
    throw new DastAdapterError("invalid_option", "timeoutSeconds must be an integer from 1 to 3600");
  }
  const binaryPath = options.binaryPath ?? process.execPath;
  const roleArgs = options.roles.flatMap((role) => [
    "--role",
    role.label,
    ...(role.storageStatePath === undefined ? [] : ["--storage-state", role.storageStatePath]),
    ...(role.headersFile === undefined ? [] : ["--headers-file", role.headersFile]),
  ]);
  const argv = [
    binaryPath,
    captureScriptPath,
    "--proxy",
    proxyUrl,
    "--output",
    outputPath,
    ...options.allowedHosts.flatMap((host) => ["--allowed-host", host]),
    ...options.targetUrls.flatMap((target) => ["--target", target]),
    ...roleArgs,
    "--headless",
    options.headless === false ? "false" : "true",
    "--timeout",
    String(timeoutSeconds),
  ];
  validateArgv(argv);
  return {
    tool: "playwright",
    argv,
    env: proxyEnvironment(proxyUrl),
    proxyUrl,
    outputFormat: "ndjson",
    templateSha256: options.captureScriptSha256,
  };
}

export interface CapturedSession {
  role: string;
  cookies: Record<string, unknown>[];
  origins: Record<string, unknown>[];
  headers: Record<string, string>;
}

export interface PlaywrightXhrEvent {
  role: string | null;
  method: string;
  url: string;
  host: string;
  path: string;
  status: number | null;
  error: string | null;
  requestHeaderNames: string[];
  responseHeaderNames: string[];
}

export type PlaywrightEvent =
  | { type: "session"; session: CapturedSession }
  | { type: "session_error"; role: string; error: string }
  | { type: "xhr"; xhr: PlaywrightXhrEvent }
  | { type: "error"; message: string }
  | { type: "done" };

function stringHeaders(value: unknown): Record<string, string> {
  const record = asRecord(value);
  if (record === null) return {};
  const result: Record<string, string> = {};
  for (const [name, child] of Object.entries(record)) {
    if (typeof child === "string") result[name] = child;
  }
  return result;
}

function headerNames(value: unknown): string[] {
  const record = asRecord(value);
  return record === null ? [] : Object.keys(record);
}

export function parsePlaywrightOutput(raw: string): PlaywrightEvent[] {
  return parseNdjsonLines(raw, "playwright").map((record) => {
    const type = asString(record.type);
    if (type === null) throw new DastAdapterError("parse_failed", "a Playwright capture event has no type");
    switch (type) {
      case "session": {
        const role = asString(record.role);
        if (role === null) throw new DastAdapterError("parse_failed", "a Playwright session event has no role");
        const cookies = Array.isArray(record.cookies)
          ? record.cookies.filter((entry): entry is Record<string, unknown> => asRecord(entry) !== null)
          : [];
        const origins = Array.isArray(record.origins)
          ? record.origins.filter((entry): entry is Record<string, unknown> => asRecord(entry) !== null)
          : [];
        return {
          type: "session",
          session: { role, cookies, origins, headers: stringHeaders(record.headers) },
        };
      }
      case "session_error": {
        const role = asString(record.role);
        if (role === null) throw new DastAdapterError("parse_failed", "a Playwright session_error has no role");
        const error = sanitizeBeforeHash(asString(record.error) ?? "session capture failed").slice(0, 512);
        return { type: "session_error", role, error };
      }
      case "xhr": {
        const urlText = asString(record.url);
        if (urlText === null) throw new DastAdapterError("parse_failed", "a Playwright XHR event has no URL");
        let url: URL;
        try {
          url = new URL(urlText);
        } catch {
          throw new DastAdapterError("parse_failed", "a Playwright XHR event has an invalid URL");
        }
        if (url.protocol !== "http:" && url.protocol !== "https:") {
          throw new DastAdapterError("parse_failed", "a Playwright XHR event has a non-HTTP URL");
        }
        const method = (asString(record.method) ?? "GET").trim().toUpperCase();
        if (!/^[A-Z]{1,16}$/.test(method)) {
          throw new DastAdapterError("parse_failed", "a Playwright XHR event has an invalid method");
        }
        const status = asFiniteNumber(record.status) ?? asFiniteNumber(record.status_code);
        const rawError = asString(record.error);
        return {
          type: "xhr",
          xhr: {
            role: asString(record.role),
            method,
            url: url.href,
            host: url.hostname.toLowerCase(),
            path: url.pathname === "" ? "/" : url.pathname,
            status: status === null ? null : Math.trunc(status),
            error: rawError === null ? null : sanitizeBeforeHash(rawError).slice(0, 512),
            requestHeaderNames: headerNames(record.request_headers ?? record.headers),
            responseHeaderNames: headerNames(record.response_headers),
          },
        };
      }
      case "error": {
        const message = sanitizeBeforeHash(asString(record.message) ?? asString(record.error) ?? "capture error").slice(
          0,
          512,
        );
        return { type: "error", message };
      }
      case "done":
        return { type: "done" };
      default:
        throw new DastAdapterError("parse_failed", `unknown Playwright capture event type ${type}`);
    }
  });
}

const SENSITIVE_KEY =
  /(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|api-key|token|secret|password|passwd|passphrase|session|sessionid|session_id|jwt|refresh_token|access_token|id_token|credential|value)/i;
const HEADER_MAP_KEYS = new Set(["headers", "request_headers", "response_headers"]);

function redactCaptureValue(value: unknown, keyHint = ""): unknown {
  if (Array.isArray(value)) return value.map((entry) => redactCaptureValue(entry, keyHint));
  if (typeof value !== "object" || value === null) {
    return typeof value === "string" && keyHint !== "" && (SENSITIVE_KEY.test(keyHint) || HEADER_MAP_KEYS.has(keyHint))
      ? "[REDACTED:session]"
      : value;
  }
  const record = value as Record<string, unknown>;
  if (HEADER_MAP_KEYS.has(keyHint)) {
    return Object.fromEntries(Object.keys(record).map((name) => [name, "[REDACTED:header]"]));
  }
  return Object.fromEntries(
    Object.entries(record).map(([key, child]) => [
      key,
      SENSITIVE_KEY.test(key) ? "[REDACTED:session]" : redactCaptureValue(child, key),
    ]),
  );
}

/** Structural redaction of session cookies, storage state and header values. */
export function redactPlaywrightRaw(raw: string): string {
  const lines = raw.split(/\r?\n/).filter((line) => line.trim() !== "");
  const redacted: string[] = [];
  for (const line of lines) {
    try {
      redacted.push(JSON.stringify(redactCaptureValue(parseJson(line))));
    } catch {
      redacted.push(sanitizeBeforeHash(line));
    }
  }
  return redacted.join("\n");
}

export interface PlaywrightCapture {
  sessions: CapturedSession[];
  xhr: PlaywrightXhrEvent[];
  errors: string[];
}

/** Statuses the scope proxy also refuses with. A capture keeps no body to tell them apart. */
const PROXY_REFUSAL_STATUSES: readonly number[] = [400, 403, 405, 408, 413, 431];

/** Why a status is no proof that the target answered, or null. */
function unanswered(status: number | null): string | null {
  if (answeredByTarget(status) && !PROXY_REFUSAL_STATUSES.includes(status!)) return null;
  return status === null ? "XHR got no status" : `XHR status ${status} does not show an answer of the target`;
}

export interface PlaywrightConversionOptions extends DastConversionOptions {
  expectedRoles?: readonly string[];
  command?: Pick<DastCommand, "argv">;
}

export interface PlaywrightConversionResult extends DastConversionResult {
  capture: PlaywrightCapture;
}

export function convertPlaywrightOutput(options: PlaywrightConversionOptions): PlaywrightConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const events = parsePlaywrightOutput(String(options.rawOutput));
  const evidence = buildEvidenceRecord({
    runId: options.runId,
    sourceTool: "playwright",
    sourceVersion: options.toolVersion,
    toolSemver: options.toolVersion,
    argv: options.command?.argv ?? options.argv,
    raw: options.rawOutput,
    capturedAt,
    targetRevision: options.targetRevision ?? null,
    templateSha256: options.templateSha256 ?? null,
    artifact: options.artifact ?? null,
    evidenceId: options.evidenceId,
    redact: redactPlaywrightRaw,
  });
  const guaranteeLevel = options.guaranteeLevel ?? "none";
  const capture: PlaywrightCapture = { sessions: [], xhr: [], errors: [] };
  const coverage = [];
  const sessionRoles = new Set<string>();
  for (const event of events) {
    if (event.type === "session") {
      capture.sessions.push(event.session);
      sessionRoles.add(event.session.role);
      coverage.push(
        buildCoverageEntry({
          runId: options.runId,
          source: "playwright",
          coverageRef: `module:playwright/session/${event.session.role}`,
          status: "pass",
          reason: null,
          evidenceId: evidence.evidence_id,
          guaranteeLevel,
          ts: capturedAt,
        }),
      );
    } else if (event.type === "session_error") {
      capture.errors.push(event.error);
      coverage.push(
        buildCoverageEntry({
          runId: options.runId,
          source: "playwright",
          coverageRef: `module:playwright/session/${event.role}`,
          status: "no_data",
          reason: event.error,
          evidenceId: evidence.evidence_id,
          guaranteeLevel,
          ts: capturedAt,
        }),
      );
    } else if (event.type === "xhr") {
      capture.xhr.push(event.xhr);
    } else if (event.type === "error") {
      capture.errors.push(event.message);
    }
  }
  const routes = new Map<string, { ok: boolean; error: string | null }>();
  for (const xhr of capture.xhr) {
    const ref = routeRef(xhr.method, xhr.path);
    const error = xhr.error ?? unanswered(xhr.status);
    const ok = error === null;
    const previous = routes.get(ref);
    if (previous === undefined || (!previous.ok && ok)) routes.set(ref, { ok, error });
  }
  for (const [ref, route] of routes) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: ref,
        status: route.ok ? "pass" : "no_data",
        reason: route.ok ? null : (route.error ?? "XHR request failed"),
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  for (const role of options.expectedRoles ?? []) {
    if (!sessionRoles.has(role)) {
      coverage.push(
        buildCoverageEntry({
          runId: options.runId,
          source: "playwright",
          coverageRef: `module:playwright/session/${role}`,
          status: "no_data",
          reason: "session was not captured",
          evidenceId: evidence.evidence_id,
          guaranteeLevel,
          ts: capturedAt,
        }),
      );
    }
  }
  if (capture.errors.length > 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright/errors",
        status: "no_data",
        reason: `${capture.errors.length} capture errors`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  const exitCode = options.exitCode ?? null;
  if (exitCode !== null && exitCode !== 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright",
        status: "no_data",
        reason: `playwright capture exited with code ${exitCode}`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (events.length === 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright",
        status: "no_data",
        reason: "playwright capture returned no events",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (capture.sessions.length === 0 && capture.xhr.length === 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright",
        status: "no_data",
        reason: "no session or XHR was captured",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (routes.size > 0 && [...routes.values()].every((route) => !route.ok)) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright",
        status: "no_data",
        reason: "no XHR was answered by the target",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "playwright",
        coverageRef: "module:playwright",
        status: "pass",
        reason: null,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  return { findings: [], evidence, coverage, capture };
}
