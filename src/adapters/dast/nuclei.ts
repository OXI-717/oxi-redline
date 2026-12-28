import { SEVERITIES, nowUtc, type Severity } from "../../contracts/index";
import {
  asRecord,
  asString,
  asStringArray,
  extractHostname,
  parseNdjsonLines,
} from "./ndjson";
import { validateArgv, verifyPinnedFile } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import { buildCoverageEntry, buildEvidenceRecord, buildFinding, hostRef, routeRef } from "./records";
import { assertUrlInScope } from "./scope";
import {
  DastAdapterError,
  type DastCommand,
  type DastConversionOptions,
  type DastConversionResult,
} from "./types";

const DEFAULT_BINARY = "/usr/local/bin/nuclei";
const FORBIDDEN_FLAGS = ["-code", "-lfa"];
const EXCLUDED_TAGS = ["dos", "fuzz", "bruteforce"] as const;

export interface NucleiOptions {
  proxyUrl: string;
  targetUrls: readonly string[];
  allowedHosts: readonly string[];
  templatePath: string;
  templateSha256: string;
  rateLimit?: number;
  concurrency?: number;
  timeoutSeconds?: number;
  severity?: readonly Severity[];
  binaryPath?: string;
}

export interface NucleiResult {
  templateId: string;
  templatePath: string | null;
  name: string;
  severity: Severity;
  host: string;
  matchedAt: string;
  method: string;
  matcherName: string | null;
  extracted: string[];
  remediation: string | null;
  description: string | null;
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

export function buildNucleiCommand(options: NucleiOptions): DastCommand {
  const proxyUrl = requireProxyUrl(options.proxyUrl);
  if (options.allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  if (options.targetUrls.length === 0) {
    throw new DastAdapterError("invalid_option", "at least one target URL is required");
  }
  for (const target of options.targetUrls) assertUrlInScope(target, options.allowedHosts, "target URL");
  if (options.templatePath.trim() === "" || /[\r\n\0]/.test(options.templatePath)) {
    throw new DastAdapterError("invalid_option", "templatePath is empty or contains control characters");
  }
  verifyPinnedFile(options.templatePath, options.templateSha256);
  const rateLimit = boundedInteger(options.rateLimit, 10, 1, 1_000, "rateLimit");
  const concurrency = boundedInteger(options.concurrency, 10, 1, 200, "concurrency");
  const timeoutSeconds = boundedInteger(options.timeoutSeconds, 30, 1, 3_600, "timeoutSeconds");
  if (options.severity !== undefined && options.severity.length === 0) {
    throw new DastAdapterError("invalid_option", "severity must not be empty when given");
  }
  for (const severity of options.severity ?? []) {
    if (!(SEVERITIES as readonly string[]).includes(severity)) {
      throw new DastAdapterError("invalid_option", "unknown severity filter");
    }
  }
  const binaryPath = options.binaryPath ?? DEFAULT_BINARY;
  const argv = [
    binaryPath,
    ...options.targetUrls.flatMap((target) => ["-u", target]),
    "-proxy",
    proxyUrl,
    "-jsonl",
    "-silent",
    "-nc",
    "-pt",
    "http",
    "-ni",
    "-duc",
    "-etags",
    EXCLUDED_TAGS.join(","),
    "-lna",
    "-t",
    options.templatePath,
    "-rl",
    String(rateLimit),
    "-c",
    String(concurrency),
    "-timeout",
    String(timeoutSeconds),
    ...(options.severity === undefined ? [] : ["-severity", options.severity.join(",")]),
  ];
  assertNoForbiddenFlags(argv, FORBIDDEN_FLAGS);
  validateArgv(argv);
  return {
    tool: "nuclei",
    argv,
    env: proxyEnvironment(proxyUrl),
    proxyUrl,
    outputFormat: "ndjson",
    templateSha256: options.templateSha256,
  };
}

function mapSeverity(value: string | null): Severity {
  const normalized = (value ?? "").trim().toLowerCase();
  return (SEVERITIES as readonly string[]).includes(normalized) ? (normalized as Severity) : "info";
}

function requestMethod(record: Record<string, unknown>): string {
  const direct = asString(record.method)?.trim().toUpperCase();
  if (direct !== undefined && /^[A-Z]{1,16}$/.test(direct)) return direct;
  const request = asString(record.request);
  if (request !== null) {
    const match = /^([A-Z]{1,16})[ \t]+\S+/.exec(request);
    if (match !== null) return match[1]!;
  }
  return "GET";
}

export function parseNucleiOutput(raw: string): NucleiResult[] {
  return parseNdjsonLines(raw, "nuclei").map((record) => {
    const type = asString(record.type);
    if (type !== null && type !== "http") {
      throw new DastAdapterError("parse_failed", "nuclei returned a non-http result");
    }
    const templateId =
      asString(record["template-id"]) ?? asString(record.templateID) ?? asString(record.template_id);
    if (templateId === null) throw new DastAdapterError("parse_failed", "a nuclei record has no template-id");
    const info = asRecord(record.info) ?? {};
    const hostText = asString(record.host) ?? "";
    const matchedAt =
      asString(record["matched-at"]) ?? asString(record.matchedAt) ?? asString(record.url) ?? hostText;
    if (matchedAt.trim() === "") {
      throw new DastAdapterError("parse_failed", "a nuclei record has no matched-at or host");
    }
    const host = extractHostname(matchedAt) ?? extractHostname(hostText) ?? hostText.toLowerCase();
    if (host === "") throw new DastAdapterError("parse_failed", "a nuclei record has no host");
    return {
      templateId,
      templatePath: asString(record["template-path"]) ?? asString(record.templatePath),
      name: asString(info.name) ?? templateId,
      severity: mapSeverity(asString(info.severity)),
      host,
      matchedAt,
      method: requestMethod(record),
      matcherName: asString(record["matcher-name"]) ?? asString(record.matcher_name),
      extracted: asStringArray(record["extracted-results"]),
      remediation: asString(info.remediation),
      description: asString(info.description),
    };
  });
}

export interface NucleiConversionOptions extends DastConversionOptions {
  command?: Pick<DastCommand, "argv">;
}

function pathFromMatchedAt(matchedAt: string): string {
  try {
    const url = new URL(matchedAt.includes("://") ? matchedAt : `https://${matchedAt}`);
    return url.pathname === "" ? "/" : url.pathname;
  } catch {
    return "/";
  }
}

export function convertNucleiOutput(options: NucleiConversionOptions): DastConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const results = parseNucleiOutput(String(options.rawOutput));
  const evidence = buildEvidenceRecord({
    runId: options.runId,
    sourceTool: "nuclei",
    sourceVersion: options.toolVersion,
    toolSemver: options.toolVersion,
    argv: options.command?.argv ?? options.argv,
    raw: options.rawOutput,
    capturedAt,
    targetRevision: options.targetRevision ?? null,
    templateSha256: options.templateSha256 ?? null,
    artifact: options.artifact ?? null,
    evidenceId: options.evidenceId,
    redact: options.redact,
  });
  const guaranteeLevel = options.guaranteeLevel ?? "sandbox-proxy-passthrough";
  const findings = results.map((result) => {
    const payload = [
      `template=${result.templateId}`,
      ...(result.matcherName === null ? [] : [`matcher=${result.matcherName}`]),
      ...(result.extracted.length === 0 ? [] : [`extracted=${result.extracted.join(",")}`]),
    ].join(" ");
    return buildFinding({
      runId: options.runId,
      attackClass: `nuclei/${result.templateId}`,
      asset: result.host,
      location: `${result.method} ${result.matchedAt}`,
      payload,
      title: result.name,
      severity: result.severity,
      evidenceIds: [evidence.evidence_id],
      remediation: result.remediation,
      createdAt: capturedAt,
      updatedAt: capturedAt,
    });
  });
  const coverage = [];
  for (const result of results) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: routeRef(result.method, pathFromMatchedAt(result.matchedAt)),
        status: "fail",
        reason: `nuclei template ${result.templateId} matched`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  const exitCode = options.exitCode ?? null;
  const incomplete = exitCode !== null && exitCode !== 0;
  const findingHosts = new Set(results.map((result) => result.host));
  const targetHosts = new Set<string>();
  for (const target of options.targets ?? []) {
    const host = extractHostname(target);
    if (host !== null) targetHosts.add(host);
  }
  for (const host of new Set([...targetHosts, ...findingHosts])) {
    const count = results.filter((result) => result.host === host).length;
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: hostRef(host),
        status: count > 0 ? "fail" : incomplete ? "no_data" : "pass",
        reason:
          count > 0
            ? `${count} nuclei findings`
            : incomplete
              ? `nuclei exited with code ${exitCode} before coverage completed`
              : null,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  for (const tag of EXCLUDED_TAGS) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: `module:nuclei/${tag}`,
        status: "not_supported",
        reason: `tag excluded by policy: ${tag}`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  coverage.push(
    buildCoverageEntry({
      runId: options.runId,
      source: "nuclei",
      coverageRef: "module:nuclei/code",
      status: "not_supported",
      reason: "code protocol disabled",
      evidenceId: evidence.evidence_id,
      guaranteeLevel,
      ts: capturedAt,
    }),
  );
  coverage.push(
    buildCoverageEntry({
      runId: options.runId,
      source: "nuclei",
      coverageRef: "module:nuclei/interactsh",
      status: "not_supported",
      reason: "interactsh disabled",
      evidenceId: evidence.evidence_id,
      guaranteeLevel,
      ts: capturedAt,
    }),
  );
  if (incomplete) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: "module:nuclei",
        status: "no_data",
        reason: `nuclei exited with code ${exitCode}`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (findings.length > 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: "module:nuclei",
        status: "fail",
        reason: `${findings.length} nuclei findings`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if ((options.targets?.length ?? 0) === 0 && results.length === 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: "module:nuclei",
        status: "no_data",
        reason: "nuclei returned no records and no targets were recorded",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "nuclei",
        coverageRef: "module:nuclei",
        status: "pass",
        reason: null,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  return { findings, evidence, coverage };
}
