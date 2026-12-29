import { buildEvidenceRecord } from "../../adapters/dast/records";
import { sanitizeBeforeHash, type EvidenceRecord, type GuaranteeLevel } from "../../contracts/index";
import type { HttpExchange, ProbeCheck } from "./types";

export const PROBE_ENGINE_VERSION = "0.1.0";

const SENSITIVE_HEADER =
  /(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|api-key|token|secret|key|session|password|passwd|credential)/i;
const HEADER_LINE = /^([<>] )([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*)$/;

function addValue(set: Set<string>, value: string): void {
  const trimmed = value.trim();
  if (trimmed.length >= 3) set.add(trimmed);
  const bearer = /^(?:Bearer|Basic)\s+(.+)$/i.exec(trimmed);
  if (bearer !== null && bearer[1]!.length >= 3) set.add(bearer[1]!.trim());
  if (trimmed.includes(";")) {
    for (const part of trimmed.split(";")) {
      const equals = part.indexOf("=");
      if (equals !== -1) addValue(set, part.slice(equals + 1));
    }
  }
  const equals = trimmed.indexOf("=");
  if (equals !== -1 && equals < trimmed.length - 1) addValue(set, trimmed.slice(equals + 1));
}

function addHeaders(
  set: Set<string>,
  headers: Record<string, string> | undefined,
  allValues: boolean,
): void {
  if (headers === undefined) return;
  for (const [name, value] of Object.entries(headers)) {
    if (allValues || SENSITIVE_HEADER.test(name)) addValue(set, value);
  }
}

/** Values that must never survive into a stored evidence slice. */
export function collectProbeSecrets(check: ProbeCheck): string[] {
  const secrets = new Set<string>();
  if ("headers" in check) addHeaders(secrets, check.headers, false);
  switch (check.kind) {
    case "bola":
      addHeaders(secrets, check.sessions.a.headers, true);
      addHeaders(secrets, check.sessions.b.headers, true);
      break;
    case "mass-assignment":
      addHeaders(secrets, check.session.headers, true);
      break;
    case "session-revocation":
      addHeaders(secrets, check.session.headers, true);
      addHeaders(secrets, check.adminSession?.headers, true);
      addHeaders(secrets, check.block.headers, false);
      addHeaders(secrets, check.restore?.headers, false);
      addHeaders(secrets, check.confirm?.headers, false);
      break;
    case "rate-limit-xff":
      addHeaders(secrets, check.session?.headers, true);
      break;
    case "webhook-signature":
      break;
  }
  return [...secrets].sort((left, right) => right.length - left.length);
}

function redactSecrets(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    if (secret.length < 3) continue;
    result = result.split(secret).join("[REDACTED:secret]");
  }
  return result;
}

function redactHeaderLines(text: string): string {
  return text
    .split("\n")
    .map((line) => {
      const match = HEADER_LINE.exec(line);
      if (match === null) return line;
      const [, prefix, name] = match;
      return SENSITIVE_HEADER.test(name!) ? `${prefix}${name}: [REDACTED:header]` : line;
    })
    .join("\n");
}

/** Extra redaction before the shared sanitizer: known secrets and sensitive header lines. */
export function redactEvidenceText(text: string, secrets: readonly string[]): string {
  return redactHeaderLines(redactSecrets(text, secrets));
}

function formatOne(exchange: HttpExchange): string {
  let url: URL;
  try {
    url = new URL(exchange.request.url);
  } catch {
    url = new URL("http://example.invalid/");
  }
  const lines: string[] = [
    `> ${exchange.request.method} ${url.pathname}${url.search} HTTP/1.1`,
    `> Host: ${url.host}`,
  ];
  for (const [name, value] of Object.entries(exchange.request.headers)) {
    lines.push(`> ${name}: ${value}`);
  }
  lines.push(">");
  if (exchange.request.body !== null) lines.push(`> ${exchange.request.body}`);
  lines.push("");
  if (exchange.response !== null) {
    lines.push(`< HTTP/1.1 ${exchange.response.status}`);
    for (const [name, value] of Object.entries(exchange.response.headers)) {
      lines.push(`< ${name}: ${value}`);
    }
    lines.push("<");
    if (exchange.response.body !== "") {
      for (const line of exchange.response.body.split(/\r?\n/)) lines.push(`< ${line}`);
    }
    if (exchange.response.truncated) lines.push("< [truncated]");
  } else {
    lines.push(`< error: ${exchange.error ?? "network error"}`);
  }
  return lines.join("\n");
}

export function formatExchanges(exchanges: readonly HttpExchange[]): string {
  return exchanges.map(formatOne).join("\n\n---\n\n");
}

function originOf(baseUrl: string): string {
  try {
    return new URL(baseUrl).origin;
  } catch {
    return "http://example.invalid";
  }
}

export interface ProbeEvidenceInput {
  runId: string;
  check: ProbeCheck;
  exchanges: readonly HttpExchange[];
  capturedAt: string;
  secrets: readonly string[];
  targetRevision?: string | null;
  guaranteeLevel?: GuaranteeLevel;
  /** Placed before the exchanges, so a long transcript cannot cut them off. */
  notes?: readonly string[];
}

export function buildProbeEvidence(input: ProbeEvidenceInput): EvidenceRecord {
  const header = input.notes?.length ? `${input.notes.map((note) => `! ${note}\n`).join("")}\n` : "";
  const raw = header + formatExchanges(input.exchanges);
  return buildEvidenceRecord({
    runId: input.runId,
    sourceTool: "probe-engine",
    sourceVersion: PROBE_ENGINE_VERSION,
    toolSemver: PROBE_ENGINE_VERSION,
    argv: ["probe-engine", "--check", input.check.kind, "--target", originOf(input.check.baseUrl)],
    raw,
    capturedAt: input.capturedAt,
    targetRevision: input.targetRevision ?? null,
    templateSha256: null,
    artifact: null,
    // The header is the verifier's own text: redaction of target data must not alter it.
    redact: (text) => header + redactEvidenceText(text.slice(header.length), input.secrets),
  });
}

/** Exposed for tests: evidence slices are checked with the same redaction. */
export function sanitizeProbeText(text: string, secrets: readonly string[]): string {
  return sanitizeBeforeHash(redactEvidenceText(text, secrets));
}
