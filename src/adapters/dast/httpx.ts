import { nowUtc, sanitizeBeforeHash } from "../../contracts/index";
import { asFiniteNumber, asString, extractHostname, parseNdjsonLines } from "./ndjson";
import { validateArgv } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import { buildCoverageEntry, buildEvidenceRecord, hostRef } from "./records";
import { answeredByTarget, exitProblem, targetKey, targetReach } from "./reach";
import { assertUrlInScope } from "./scope";
import {
  DastAdapterError,
  type DastCommand,
  type DastConversionOptions,
  type DastConversionResult,
} from "./types";

const DEFAULT_BINARY = "/usr/local/bin/httpx";
const FORBIDDEN_FLAGS = ["-tls-probe", "-csp-probe", "-pd"];

export interface HttpxOptions {
  proxyUrl: string;
  targetUrls: readonly string[];
  allowedHosts: readonly string[];
  threads?: number;
  rateLimit?: number;
  timeoutSeconds?: number;
  binaryPath?: string;
}

export interface HttpxRecord {
  url: string;
  host: string;
  status: number | null;
  title: string | null;
  error: string | null;
  failed: boolean;
  /** Host and port of the target that was probed. */
  target: string | null;
  /** Start of the response body. */
  preview: string | null;
}

function boundedInteger(value: number | undefined, fallback: number, min: number, max: number, label: string): number {
  const chosen = value ?? fallback;
  if (!Number.isInteger(chosen) || chosen < min || chosen > max) {
    throw new DastAdapterError("invalid_option", `${label} must be an integer from ${min} to ${max}`);
  }
  return chosen;
}

function assertNoForbiddenFlags(argv: readonly string[], forbidden: readonly string[]): void {
  for (const flag of forbidden) {
    if (argv.some((argument) => argument === flag || argument.startsWith(`${flag}=`))) {
      throw new DastAdapterError("invalid_option", `forbidden flag ${flag} is not allowed`);
    }
  }
}

export function buildHttpxCommand(options: HttpxOptions): DastCommand {
  const proxyUrl = requireProxyUrl(options.proxyUrl);
  if (options.allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  if (options.targetUrls.length === 0) {
    throw new DastAdapterError("invalid_option", "at least one target URL is required");
  }
  for (const target of options.targetUrls) assertUrlInScope(target, options.allowedHosts, "target URL");
  const threads = boundedInteger(options.threads, 10, 1, 200, "threads");
  const rateLimit = boundedInteger(options.rateLimit, 10, 1, 1_000, "rateLimit");
  const timeoutSeconds = boundedInteger(options.timeoutSeconds, 10, 1, 600, "timeoutSeconds");
  const binaryPath = options.binaryPath ?? DEFAULT_BINARY;
  const argv = [
    binaryPath,
    ...options.targetUrls.flatMap((target) => ["-u", target]),
    "-proxy",
    proxyUrl,
    "-json",
    // A short preview tells the scope proxy's plain-text refusal from an answer of the target.
    "-bp",
    "64",
    "-duc",
    "-silent",
    "-nc",
    "-threads",
    String(threads),
    "-rl",
    String(rateLimit),
    "-timeout",
    String(timeoutSeconds),
  ];
  assertNoForbiddenFlags(argv, FORBIDDEN_FLAGS);
  validateArgv(argv);
  return {
    tool: "httpx",
    argv,
    env: proxyEnvironment(proxyUrl),
    proxyUrl,
    outputFormat: "ndjson",
    templateSha256: null,
  };
}

export function parseHttpxOutput(raw: string): HttpxRecord[] {
  return parseNdjsonLines(raw, "httpx").map((record) => {
    const urlText = asString(record.url) ?? asString(record.input);
    if (urlText === null) throw new DastAdapterError("parse_failed", "an httpx record has no URL");
    let url: URL;
    try {
      url = new URL(urlText);
    } catch {
      throw new DastAdapterError("parse_failed", "an httpx record has an invalid URL");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new DastAdapterError("parse_failed", "an httpx record has a non-HTTP URL");
    }
    const status = asFiniteNumber(record.status_code) ?? asFiniteNumber(record.status);
    const rawError = asString(record.error) ?? (record.failed === true ? "request failed" : null);
    const failed = record.failed === true || rawError !== null || status === null || status <= 0;
    const host = extractHostname(asString(record.host) ?? url.hostname) ?? url.hostname.toLowerCase();
    return {
      url: url.href,
      host,
      status: status === null ? null : Math.trunc(status),
      target: targetKey(asString(record.input) ?? urlText),
      preview: asString(record.body_preview),
      title: asString(record.title),
      error: failed ? sanitizeBeforeHash(rawError ?? "no HTTP response").slice(0, 512) : null,
      failed,
    };
  });
}

export interface HttpxConversionOptions extends DastConversionOptions {
  command?: Pick<DastCommand, "argv">;
}

export function convertHttpxOutput(options: HttpxConversionOptions): DastConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const records = parseHttpxOutput(String(options.rawOutput));
  const evidence = buildEvidenceRecord({
    runId: options.runId,
    sourceTool: "httpx",
    sourceVersion: options.toolVersion,
    toolSemver: options.toolVersion,
    argv: options.command?.argv ?? options.argv,
    raw: options.rawOutput,
    capturedAt,
    targetRevision: options.targetRevision ?? null,
    templateSha256: null,
    artifact: options.artifact ?? null,
    evidenceId: options.evidenceId,
    redact: options.redact,
  });
  const guaranteeLevel = options.guaranteeLevel ?? "none";
  const answered = new Set<string>();
  const failures = new Map<string, string>();
  const recordHosts = new Set<string>();
  for (const record of records) {
    recordHosts.add(record.host);
    if (!record.failed && answeredByTarget(record.status, record.preview)) {
      if (record.target !== null) answered.add(record.target);
    } else {
      failures.set(record.host, record.error ?? `a proxy or gateway answered with status ${record.status}`);
    }
  }
  const reach = targetReach(options.targets ?? [], answered);
  const problem = exitProblem("httpx", options.exitCode);
  const coverage = [];
  let unconfirmed = 0;
  for (const host of new Set([...reach.hosts, ...recordHosts])) {
    const missing = reach.unconfirmed(host);
    if (missing !== null && reach.hosts.includes(host)) unconfirmed += 1;
    const reason = missing === null ? problem : (failures.get(host) ?? missing);
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "httpx",
        coverageRef: hostRef(host),
        status: reason === null ? "pass" : "no_data",
        reason,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  const moduleReason =
    problem ??
    (reach.hosts.length === 0
      ? "no targets were recorded for this run"
      : unconfirmed > 0
        ? `no answer was recorded from ${unconfirmed} of ${reach.hosts.length} target hosts`
        : null);
  coverage.push(
    buildCoverageEntry({
      runId: options.runId,
      source: "httpx",
      coverageRef: "module:httpx",
      status: moduleReason === null ? "pass" : "no_data",
      reason: moduleReason,
      evidenceId: evidence.evidence_id,
      guaranteeLevel,
      ts: capturedAt,
    }),
  );
  return { findings: [], evidence, coverage };
}
