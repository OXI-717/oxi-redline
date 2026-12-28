import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { nowUtc, sanitizeBeforeHash, type CoverageEntry, type EvidenceRecord, type Finding } from "../../contracts/index";
import { asFiniteNumber, asRecord, asString, extractHostname, parseNdjsonLines } from "./ndjson";
import { OpenApiRefError, resolveOpenApiRefs, validateOpenApiRefs } from "./openapi-ref";
import { runDastCommand, validateArgv } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import {
  buildCoverageEntry,
  buildEvidenceRecord,
  buildFinding,
  normalizeAttackClass,
  routeRef,
} from "./records";
import { assertUrlInScope } from "./scope";
import {
  DastAdapterError,
  type DastCommand,
  type DastConversionOptions,
  type DastConversionResult,
  type DastExecutionOptions,
} from "./types";

const DEFAULT_BINARY = "/usr/local/bin/schemathesis";
export const SCHEMATHESIS_REQUIRED_CHECKS = ["ignored_auth", "ST402"] as const;
const ALLOWED_CHECKS = new Set<string>([
  ...SCHEMATHESIS_REQUIRED_CHECKS,
  "status_code_conformance",
  "content_type_conformance",
  "response_schema_conformance",
  "negative_data_rejection",
]);
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const ROLE_LABEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export interface SchemathesisRole {
  label: string;
  headers: Record<string, string>;
}

export interface SchemathesisOptions {
  proxyUrl: string;
  schemaPath: string;
  schemaDocument: unknown;
  baseUrl: string;
  allowedHosts: readonly string[];
  roles: readonly SchemathesisRole[];
  checks?: readonly string[];
  maxExamples?: number;
  workers?: number;
  binaryPath?: string;
}

function boundedInteger(value: number | undefined, fallback: number, min: number, max: number, label: string): number {
  const chosen = value ?? fallback;
  if (!Number.isInteger(chosen) || chosen < min || chosen > max) {
    throw new DastAdapterError("invalid_option", `${label} must be an integer from ${min} to ${max}`);
  }
  return chosen;
}

function validateRole(role: SchemathesisRole): void {
  if (!ROLE_LABEL.test(role.label)) {
    throw new DastAdapterError("invalid_option", "a test role label must be a short lowercase identifier");
  }
  const entries = Object.entries(role.headers);
  if (entries.length === 0) {
    throw new DastAdapterError("invalid_option", "a test role needs at least one header");
  }
  for (const [name, value] of entries) {
    if (!HEADER_NAME.test(name)) {
      throw new DastAdapterError("invalid_option", "a test role header name is not valid");
    }
    if (name.startsWith("-")) {
      throw new DastAdapterError("invalid_option", "a test role header name must not start with a hyphen");
    }
    if (typeof value !== "string" || value.trim() === "" || /[\r\n\0]/.test(value)) {
      throw new DastAdapterError("invalid_option", "a test role header value is empty or contains control characters");
    }
  }
}

function validateRoles(roles: readonly SchemathesisRole[]): void {
  if (roles.length !== 2) {
    throw new DastAdapterError("invalid_option", "Schemathesis BOLA checks require exactly two test roles");
  }
  for (const role of roles) validateRole(role);
  if (roles[0]!.label === roles[1]!.label) {
    throw new DastAdapterError("invalid_option", "the two test roles must have different labels");
  }
  const left = JSON.stringify(Object.entries(roles[0]!.headers).sort());
  const right = JSON.stringify(Object.entries(roles[1]!.headers).sort());
  if (left === right) {
    throw new DastAdapterError("invalid_option", "the two test roles must use different credentials");
  }
}

function validateChecks(checks: readonly string[] | undefined): string[] {
  const chosen = checks === undefined ? [...SCHEMATHESIS_REQUIRED_CHECKS] : [...checks];
  if (new Set(chosen).size !== chosen.length) {
    throw new DastAdapterError("invalid_option", "checks must not contain duplicates");
  }
  for (const check of chosen) {
    if (!ALLOWED_CHECKS.has(check)) {
      throw new DastAdapterError("invalid_option", `check ${check} is not allowed`);
    }
  }
  for (const required of SCHEMATHESIS_REQUIRED_CHECKS) {
    if (!chosen.includes(required)) {
      throw new DastAdapterError("invalid_option", `the ${required} check is required`);
    }
  }
  return chosen;
}

interface NormalizedSchemathesis {
  proxyUrl: string;
  baseUrl: string;
  checks: string[];
  maxExamples: number;
  workers: number;
  binaryPath: string;
}

function validateOptions(options: SchemathesisOptions): NormalizedSchemathesis {
  const proxyUrl = requireProxyUrl(options.proxyUrl);
  if (options.allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  assertUrlInScope(options.baseUrl, options.allowedHosts, "base URL");
  if (options.schemaPath.trim() === "" || /[\r\n\0]/.test(options.schemaPath)) {
    throw new DastAdapterError("invalid_option", "schemaPath is empty or contains control characters");
  }
  validateRoles(options.roles);
  const checks = validateChecks(options.checks);
  validateOpenApiRefs(options.schemaDocument, { allowedHosts: options.allowedHosts });
  return {
    proxyUrl,
    baseUrl: options.baseUrl,
    checks,
    maxExamples: boundedInteger(options.maxExamples, 10, 1, 1_000, "maxExamples"),
    workers: boundedInteger(options.workers, 1, 1, 32, "workers"),
    binaryPath: options.binaryPath ?? DEFAULT_BINARY,
  };
}

/** One invocation for one test role. Both roles must be present in the options. */
export function buildSchemathesisCommand(
  options: SchemathesisOptions,
  role: SchemathesisRole = options.roles[0]!,
): DastCommand {
  const normalized = validateOptions(options);
  if (!options.roles.includes(role)) {
    validateRole(role);
    throw new DastAdapterError("invalid_option", "the command role must be one of the configured roles");
  }
  validateRole(role);
  const headerArgs = Object.entries(role.headers).flatMap(([name, value]) => ["--header", `${name}: ${value}`]);
  const argv = [
    normalized.binaryPath,
    "run",
    options.schemaPath,
    "--base-url",
    normalized.baseUrl,
    "--proxy",
    normalized.proxyUrl,
    "--checks",
    normalized.checks.join(","),
    "--report",
    "ndjson",
    "--max-examples",
    String(normalized.maxExamples),
    "--workers",
    String(normalized.workers),
    ...headerArgs,
  ];
  validateArgv(argv);
  return {
    tool: "schemathesis",
    argv,
    env: proxyEnvironment(normalized.proxyUrl),
    proxyUrl: normalized.proxyUrl,
    outputFormat: "ndjson",
    templateSha256: null,
  };
}

/** One command per test role; both carry `--proxy` and the required checks. */
export function buildSchemathesisCommands(options: SchemathesisOptions): DastCommand[] {
  validateOptions(options);
  return options.roles.map((role) => buildSchemathesisCommand(options, role));
}

export interface SchemathesisFailure {
  check: string;
  operation: string;
  role: string | null;
  status: number | null;
  message: string;
  method: string | null;
  path: string | null;
  url: string | null;
}

export interface ParsedSchemathesis {
  failures: SchemathesisFailure[];
  passed: string[];
  events: number;
}

const FAILURE_TYPES = new Set(["failure", "case_failure", "check_failed", "check_failure"]);
const PASSED_TYPES = new Set(["case_passed", "case_ok", "success"]);
const IGNORED_TYPES = new Set([
  "suite_started",
  "suite_finished",
  "case_started",
  "case_skipped",
  "progress",
  "log",
  "summary",
  "info",
]);

function operationFrom(record: Record<string, unknown>, method: string | null, path: string | null): string | null {
  const direct = asString(record.operation) ?? asString(record.endpoint);
  if (direct !== null) return direct;
  if (path !== null) return `${(method ?? "GET").toUpperCase()} ${path}`;
  const request = asRecord(record.request) ?? asRecord(asRecord(record.case)?.request);
  const requestUrl = asString(record.url) ?? asString(request?.url);
  if (requestUrl !== null) {
    try {
      const parsed = new URL(requestUrl);
      return `${(method ?? "GET").toUpperCase()} ${parsed.pathname}`;
    } catch {
      return null;
    }
  }
  return null;
}

export function parseSchemathesisOutput(raw: string, defaultRole?: string): ParsedSchemathesis {
  const records = parseNdjsonLines(raw, "schemathesis");
  const failures: SchemathesisFailure[] = [];
  const passed: string[] = [];
  let events = 0;
  for (const record of records) {
    events += 1;
    const type = asString(record.type) ?? asString(record.event);
    if (type === null) throw new DastAdapterError("parse_failed", "a Schemathesis event has no type");
    if (FAILURE_TYPES.has(type)) {
      const check = asString(record.check) ?? asString(record.check_name) ?? asString(record.name);
      if (check === null) throw new DastAdapterError("parse_failed", "a Schemathesis failure has no check name");
      const request = asRecord(record.request) ?? asRecord(asRecord(record.case)?.request);
      const operationRecord = asRecord(asRecord(record.case)?.operation);
      const method =
        asString(record.method) ?? asString(request?.method) ?? asString(operationRecord?.method);
      const path = asString(record.path) ?? asString(operationRecord?.path);
      const operation = operationFrom(record, method, path);
      if (operation === null) {
        throw new DastAdapterError("parse_failed", "a Schemathesis failure has no operation");
      }
      const response = asRecord(record.response);
      const status =
        asFiniteNumber(response?.status_code) ??
        asFiniteNumber(response?.status) ??
        asFiniteNumber(record.status_code) ??
        asFiniteNumber(record.status);
      const rawMessage =
        asString(record.failure) ??
        asString(record.message) ??
        asString(record.error) ??
        (record.failure === undefined ? null : JSON.stringify(record.failure));
      const message = sanitizeBeforeHash(rawMessage ?? "check failed").slice(0, 1024);
      failures.push({
        check,
        operation,
        role: asString(record.role) ?? asString(record.auth) ?? asString(record.session) ?? defaultRole ?? null,
        status: status === null ? null : Math.trunc(status),
        message,
        method: method === null ? null : method.toUpperCase(),
        path,
        url: asString(record.url) ?? asString(request?.url),
      });
    } else if (PASSED_TYPES.has(type)) {
      const request = asRecord(record.request) ?? asRecord(asRecord(record.case)?.request);
      const operationRecord = asRecord(asRecord(record.case)?.operation);
      const method = asString(record.method) ?? asString(request?.method) ?? asString(operationRecord?.method);
      const path = asString(record.path) ?? asString(operationRecord?.path);
      const operation = operationFrom(record, method, path);
      if (operation !== null) passed.push(operation);
    } else if (!IGNORED_TYPES.has(type)) {
      throw new DastAdapterError("parse_failed", `unknown Schemathesis event type ${type}`);
    }
  }
  return { failures, passed, events };
}

export interface SchemathesisConversionOptions extends DastConversionOptions {
  baseUrl: string;
  command?: Pick<DastCommand, "argv">;
}

function splitOperation(
  operation: string,
  failure?: SchemathesisFailure,
): { method: string; path: string } {
  const match = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+)/i.exec(operation.trim());
  if (match !== null) return { method: match[1]!.toUpperCase(), path: match[2]! };
  if (failure?.path !== undefined && failure.path !== null) {
    return { method: (failure.method ?? "GET").toUpperCase(), path: failure.path };
  }
  const path = operation.trim().startsWith("/") ? operation.trim() : `/${operation.trim()}`;
  return { method: (failure?.method ?? "GET").toUpperCase(), path };
}

function checkAttackClass(check: string): string {
  const normalized = check.toLowerCase();
  if (normalized === "ignored_auth") return "schemathesis/ignored-auth";
  if (normalized === "st402") return "schemathesis/st402";
  return `schemathesis/${normalizeAttackClass(check)}`;
}

function checkSeverity(check: string): "high" | "medium" {
  const normalized = check.toLowerCase();
  return normalized === "ignored_auth" || normalized === "st402" ? "high" : "medium";
}

function failureTitle(check: string, operation: string): string {
  const normalized = check.toLowerCase();
  if (normalized === "ignored_auth") return `Authentication ignored on ${operation}`;
  if (normalized === "st402") return `BOLA (ST402) across test roles on ${operation}`;
  return `Schemathesis check ${check} failed on ${operation}`;
}

function failureRemediation(check: string): string | null {
  const normalized = check.toLowerCase();
  if (normalized === "ignored_auth") return "Require authentication on every protected operation.";
  if (normalized === "st402") return "Enforce object ownership checks for every test role.";
  return null;
}

export function convertSchemathesisOutput(options: SchemathesisConversionOptions): DastConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const parsed = parseSchemathesisOutput(String(options.rawOutput), options.role);
  const evidence = buildEvidenceRecord({
    runId: options.runId,
    sourceTool: "schemathesis",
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
  const fallbackHost = extractHostname(options.baseUrl) ?? "unknown.invalid";
  const findings = parsed.failures.map((failure) => {
    const asset =
      (failure.url === null ? null : extractHostname(failure.url)) ??
      (failure.operation.includes("://") ? extractHostname(failure.operation) : null) ??
      fallbackHost;
    const payload = [
      `check=${failure.check}`,
      ...(failure.role === null ? [] : [`role=${failure.role}`]),
      ...(failure.status === null ? [] : [`status=${failure.status}`]),
      `failure=${failure.message}`,
    ].join(" ");
    return buildFinding({
      runId: options.runId,
      attackClass: checkAttackClass(failure.check),
      asset,
      location: failure.operation,
      payload,
      title: failureTitle(failure.check, failure.operation),
      severity: checkSeverity(failure.check),
      evidenceIds: [evidence.evidence_id],
      remediation: failureRemediation(failure.check),
      createdAt: capturedAt,
      updatedAt: capturedAt,
    });
  });
  const routes = new Map<string, { status: "pass" | "fail"; reason: string | null }>();
  for (const operation of parsed.passed) {
    const { method, path } = splitOperation(operation);
    const ref = routeRef(method, path);
    if (!routes.has(ref)) routes.set(ref, { status: "pass", reason: null });
  }
  for (const failure of parsed.failures) {
    const { method, path } = splitOperation(failure.operation, failure);
    routes.set(routeRef(method, path), {
      status: "fail",
      reason: `schemathesis check ${failure.check} failed`,
    });
  }
  const coverage: CoverageEntry[] = [];
  for (const [ref, route] of routes) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "schemathesis",
        coverageRef: ref,
        status: route.status,
        reason: route.reason,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  }
  const exitCode = options.exitCode ?? null;
  const completed = parsed.passed.length + parsed.failures.length;
  if (exitCode !== null && exitCode !== 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "schemathesis",
        coverageRef: "module:schemathesis",
        status: "no_data",
        reason: `schemathesis exited with code ${exitCode}`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (findings.length > 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "schemathesis",
        coverageRef: "module:schemathesis",
        status: "fail",
        reason: `${findings.length} schemathesis failures`,
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else if (completed === 0) {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "schemathesis",
        coverageRef: "module:schemathesis",
        status: "no_data",
        reason: "schemathesis completed no checks",
        evidenceId: evidence.evidence_id,
        guaranteeLevel,
        ts: capturedAt,
      }),
    );
  } else {
    coverage.push(
      buildCoverageEntry({
        runId: options.runId,
        source: "schemathesis",
        coverageRef: "module:schemathesis",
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

export interface SchemathesisRunOptions extends Omit<SchemathesisOptions, "schemaPath" | "schemaDocument"> {
  schemaDocument: unknown;
  schemaPath?: string;
  fetchDocument?: (url: string) => Promise<string>;
  runId: string;
  toolVersion: string;
  capturedAt?: string;
  targetRevision?: string | null;
  guaranteeLevel?: CoverageEntry["guarantee_level"];
  clock?: () => string;
}

export interface SchemathesisRunResult {
  findings: Finding[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
}

/**
 * Validates and inlines the OpenAPI document, writes a private local copy,
 * then runs one Schemathesis invocation per test role. The scanner never
 * receives the original external document.
 */
export async function runSchemathesisAdapter(
  options: SchemathesisRunOptions,
  execution: DastExecutionOptions = {},
): Promise<SchemathesisRunResult> {
  const resolved = await resolveOpenApiRefs(options.schemaDocument, {
    allowedHosts: options.allowedHosts,
    fetchDocument: options.fetchDocument,
  });
  const directory = await mkdtemp(join(tmpdir(), "redline-openapi-"));
  try {
    const schemaPath = join(directory, "openapi.json");
    await writeFile(schemaPath, JSON.stringify(resolved.document), { encoding: "utf8", mode: 0o600 });
    const commands = buildSchemathesisCommands({ ...options, schemaDocument: resolved.document, schemaPath });
    const findings: Finding[] = [];
    const evidence: EvidenceRecord[] = [];
    const coverage: CoverageEntry[] = [];
    for (const [index, command] of commands.entries()) {
      const role = options.roles[index]!;
      const result = await runDastCommand(command, execution);
      const conversion = convertSchemathesisOutput({
        runId: options.runId,
        tool: "schemathesis",
        toolVersion: options.toolVersion,
        argv: command.argv,
        rawOutput: result.stdout,
        role: role.label,
        baseUrl: options.baseUrl,
        exitCode: result.exitCode,
        capturedAt: options.capturedAt,
        targetRevision: options.targetRevision ?? null,
        guaranteeLevel: options.guaranteeLevel,
        clock: options.clock,
      });
      findings.push(...conversion.findings);
      evidence.push(conversion.evidence);
      coverage.push(...conversion.coverage);
    }
    return { findings, evidence, coverage };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export { OpenApiRefError };
