import { nowUtc, sanitizeBeforeHash } from "../../contracts/index";
import { asFiniteNumber, asRecord, asString, parseNdjsonLines } from "./ndjson";
import { validateArgv } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import { buildCoverageEntry, buildEvidenceRecord, hostRef, routeRef } from "./records";
import { assertUrlInScope } from "./scope";
import {
  DastAdapterError,
  type DastCommand,
  type DastConversionOptions,
  type DastConversionResult,
} from "./types";

const DEFAULT_BINARY = "/usr/local/bin/katana";
const FORBIDDEN_FLAGS = ["-aff", "-ada"];

export interface KatanaOptions {
  proxyUrl: string;
  targetUrls: readonly string[];
  allowedHosts: readonly string[];
  crawlScope?: string;
  depth?: number;
  rateLimit?: number;
  timeoutSeconds?: number;
  binaryPath?: string;
}

export interface KatanaEndpoint {
  method: string;
  url: string;
  host: string;
  path: string;
  status: number | null;
  error: string | null;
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

export function buildKatanaCommand(options: KatanaOptions): DastCommand {
  const proxyUrl = requireProxyUrl(options.proxyUrl);
  if (options.allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  if (options.targetUrls.length === 0) {
    throw new DastAdapterError("invalid_option", "at least one target URL is required");
  }
  for (const target of options.targetUrls) assertUrlInScope(target, options.allowedHosts, "target URL");
  const depth = boundedInteger(options.depth, 3, 1, 10, "depth");
  const rateLimit = boundedInteger(options.rateLimit, 10, 1, 1_000, "rateLimit");
  const timeoutSeconds = boundedInteger(options.timeoutSeconds, 30, 1, 3_600, "timeoutSeconds");
  const crawlScope = options.crawlScope ?? options.allowedHosts.join(",");
  if (crawlScope.trim() === "" || /[\r\n\0]/.test(crawlScope)) {
    throw new DastAdapterError("invalid_option", "crawlScope is empty or contains control characters");
  }
  const binaryPath = options.binaryPath ?? DEFAULT_BINARY;
  const argv = [
    binaryPath,
    ...options.targetUrls.flatMap((target) => ["-u", target]),
    "-proxy",
    proxyUrl,
    "-json",
    "-silent",
    "-nc",
    "-cs",
    crawlScope,
    "-rl",
    String(rateLimit),
    "-d",
    String(depth),
    "-timeout",
    String(timeoutSeconds),
  ];
  assertNoForbiddenFlags(argv, FORBIDDEN_FLAGS);
  validateArgv(argv);
  return {
    tool: "katana",
    argv,
    env: proxyEnvironment(proxyUrl),
    proxyUrl,
    outputFormat: "ndjson",
    templateSha256: null,
  };
}

function parseMethod(value: string | null): string {
  const method = (value ?? "GET").trim().toUpperCase();
  return /^[A-Z]{1,16}$/.test(method) ? method : "GET";
}

export function parseKatanaOutput(raw: string): KatanaEndpoint[] {
  return parseNdjsonLines(raw, "katana").map((record) => {
    const request = asRecord(record.request);
    const urlText = asString(record.url) ?? asString(request?.endpoint) ?? asString(record.endpoint);
    if (urlText === null) throw new DastAdapterError("parse_failed", "a katana record has no URL");
    let url: URL;
    try {
      url = new URL(urlText);
    } catch {
      throw new DastAdapterError("parse_failed", "a katana record has an invalid URL");
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new DastAdapterError("parse_failed", "a katana record has a non-HTTP URL");
    }
    const rawError = asString(record.error) ?? (record.failed === true ? "request failed" : null);
    return {
      method: parseMethod(asString(record.method) ?? asString(request?.method)),
      url: url.href,
      host: url.hostname.toLowerCase(),
      path: url.pathname === "" ? "/" : url.pathname,
      status: asFiniteNumber(record.status_code) ?? asFiniteNumber(record.status),
      error: rawError === null ? null : sanitizeBeforeHash(rawError).slice(0, 512),
    };
  });
}

export interface KatanaConversionOptions extends DastConversionOptions {
  /** The command that produced the output. */
  command?: Pick<DastCommand, "argv">;
}

export function convertKatanaOutput(options: KatanaConversionOptions): DastConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const endpoints = parseKatanaOutput(String(options.rawOutput));
  const evidence = buildEvidenceRecord({
    runId: options.runId,
    sourceTool: "katana",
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
  const guaranteeLevel = options.guaranteeLevel ?? "sandbox-proxy-passthrough";
  const routes = new Map<string, { method: string; path: string; ok: boolean; error: string | null }>();
  const hosts = new Map<string, { ok: boolean; error: string | null }>();
  for (const endpoint of endpoints) {
    const ok = endpoint.error === null;
    const previousHost = hosts.get(endpoint.host);
    if (previousHost === undefined || (!previousHost.ok && ok)) {
      hosts.set(endpoint.host, { ok, error: endpoint.error });
    }
    const ref = routeRef(endpoint.method, endpoint.path);
    const previous = routes.get(ref);
    if (previous === undefined || (!previous.ok && ok)) {
      routes.set(ref, { method: endpoint.method, path: endpoint.path, ok, error: endpoint.error });
    }
  }
  const exitCode = options.exitCode ?? null;
  const incomplete = exitCode !== null && exitCode !== 0;
  const coverage = [];
  for (const [ref, route] of routes) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: ref,
        status: route.ok ? "pass" : "no_data",
        reason: route.ok ? null : (route.error ?? "crawl request failed"),
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  for (const [host, result] of hosts) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: hostRef(host),
        status: incomplete ? "no_data" : result.ok ? "pass" : "no_data",
        reason: incomplete
          ? `katana exited with code ${exitCode} before coverage completed`
          : result.ok
            ? null
            : (result.error ?? "crawl request failed"),
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  const failed = endpoints.filter((endpoint) => endpoint.error !== null).length;
  if (failed > 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: "module:katana/errors",
        status: "no_data",
        reason: `${failed} crawl requests failed`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  if (incomplete) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: "module:katana",
        status: "no_data",
        reason: `katana exited with code ${exitCode}`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (endpoints.length === 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: "module:katana",
        status: "no_data",
        reason: "katana returned no endpoints",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "katana",
        coverageRef: "module:katana",
        status: "pass",
        reason: null,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  return { findings: [], evidence, coverage };
}
