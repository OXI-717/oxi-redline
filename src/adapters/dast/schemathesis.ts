// Schemathesis adapter, checked against Schemathesis 4.36.5: its command line,
// its `[auth.wfc]` configuration and its NDJSON report file.
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { nowUtc, sanitizeBeforeHash, type CoverageEntry, type EvidenceRecord, type Finding } from "../../contracts/index";
import { asFiniteNumber, asRecord, asString, extractHostname, parseNdjsonLines } from "./ndjson";
import { OpenApiRefError, resolveOpenApiRefs, validateOpenApiRefs } from "./openapi-ref";
import { runDastCommand, validateArgv } from "./process";
import { proxyEnvironment, requireProxyUrl } from "./proxy";
import {
  buildCoverageEntry,
  buildEvidenceRecord,
  buildFinding,
  headerSecrets,
  normalizeAttackClass,
  routeRef,
  scrubSecrets,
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
export const SCHEMATHESIS_TESTED_VERSION = "4.36.5";
export const SCHEMATHESIS_REQUIRED_CHECKS = ["ignored_auth", "object_level_authorization"] as const;
const ALLOWED_CHECKS = new Set<string>([
  ...SCHEMATHESIS_REQUIRED_CHECKS,
  "status_code_conformance",
  "content_type_conformance",
  "response_schema_conformance",
  "negative_data_rejection",
]);
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const ROLE_LABEL = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_REPORT_BYTES = 32 * 1024 * 1024;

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
  /** Private directory for the configuration, credential and report files of this run. */
  workDirectory: string;
}

/** The files of one role inside the work directory. */
export function schemathesisPaths(workDirectory: string, label: string): { auth: string; config: string; report: string } {
  return {
    auth: join(workDirectory, "auth.json"),
    config: join(workDirectory, `schemathesis-${label}.toml`),
    report: join(workDirectory, `report-${label}.ndjson`),
  };
}

/**
 * `object_level_authorization` runs only with two users listed as peers in the
 * configuration. Credentials live in these files, never in the argument vector.
 */
export function schemathesisConfigFiles(
  options: SchemathesisOptions,
  role: SchemathesisRole,
): { path: string; content: string }[] {
  const paths = schemathesisPaths(options.workDirectory, role.label);
  const auth = {
    auth: options.roles.map((entry) => ({
      name: entry.label,
      fixedHeaders: Object.entries(entry.headers).map(([name, value]) => ({ name, value })),
    })),
  };
  const config = [
    "[auth.wfc]",
    `path = ${JSON.stringify(paths.auth)}`,
    `user = ${JSON.stringify(role.label)}`,
    `peers = ${JSON.stringify(options.roles.map((entry) => entry.label))}`,
    "",
  ].join("\n");
  return [
    { path: paths.auth, content: JSON.stringify(auth) },
    { path: paths.config, content: config },
  ];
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
  if (!isAbsolute(options.workDirectory) || /[\r\n\0]/.test(options.workDirectory)) {
    throw new DastAdapterError("invalid_option", "workDirectory must be an absolute path");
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
  const paths = schemathesisPaths(options.workDirectory, role.label);
  const argv = [
    normalized.binaryPath,
    // An explicit file also stops a `schemathesis.toml` found near the working directory.
    "--config-file",
    paths.config,
    "run",
    options.schemaPath,
    "--url",
    normalized.baseUrl,
    "--proxy",
    normalized.proxyUrl,
    "--checks",
    normalized.checks.join(","),
    "--report",
    "ndjson",
    "--report-ndjson-path",
    paths.report,
    "--generation-database",
    "none",
    "--max-examples",
    String(normalized.maxExamples),
    "--workers",
    String(normalized.workers),
    "--no-color",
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
  code: string | null;
  operation: string;
  role: string | null;
  status: number | null;
  message: string;
}

export interface SchemathesisError {
  operation: string | null;
  type: string;
  message: string;
}

export interface SchemathesisOperation {
  operation: string;
  statuses: number[];
  checks: string[];
  /** A request with the role's credentials got a 2xx answer and every check on it succeeded. */
  answered: boolean;
}

export interface ParsedSchemathesis {
  failures: SchemathesisFailure[];
  errors: SchemathesisError[];
  operations: SchemathesisOperation[];
  /** The report ends with `EngineFinished` and `stop_reason: completed`. */
  completed: boolean;
  version: string | null;
}

const SCENARIO_EVENTS = new Set(["ScenarioFinished", "FuzzScenarioFinished"]);
const ERROR_EVENTS = new Set(["NonFatalError", "FatalError", "Interrupted"]);
const IGNORED_EVENTS = new Set([
  "LoadingStarted",
  "LoadingFinished",
  "EngineStarted",
  "PhaseStarted",
  "PhaseFinished",
  "SetupWarnings",
  "SuiteStarted",
  "SuiteFinished",
  "ScenarioStarted",
  "FuzzScenarioStarted",
  "RateLimitRetry",
]);
const OPERATION_LABEL = /^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|TRACE) (\/\S*)$/i;

function bounded(text: string): string {
  return sanitizeBeforeHash(text).slice(0, 1024);
}

/** Reads the NDJSON report: one object per line whose only key names the event. */
export function parseSchemathesisOutput(raw: string, role?: string): ParsedSchemathesis {
  const failures = new Map<string, SchemathesisFailure>();
  const errors: SchemathesisError[] = [];
  const operations = new Map<string, { statuses: Set<number>; checks: Set<string>; answered: boolean }>();
  let completed = false;
  let version: string | null = null;

  const operationEntry = (operation: string) => {
    let entry = operations.get(operation);
    if (entry === undefined) {
      entry = { statuses: new Set(), checks: new Set(), answered: false };
      operations.set(operation, entry);
    }
    return entry;
  };

  const readScenario = (payload: Record<string, unknown>): void => {
    const recorder = asRecord(payload.recorder);
    if (recorder === null) throw new DastAdapterError("parse_failed", "a Schemathesis scenario has no recorder");
    const label = asString(recorder.label);
    const status = asString(payload.status);
    if (status === "error" || status === "interrupted") {
      errors.push({
        operation: label !== null && OPERATION_LABEL.test(label) ? label : null,
        type: `scenario_${status}`,
        message: "",
      });
    }
    const cases = asRecord(recorder.cases) ?? {};
    const interactions = asRecord(recorder.interactions) ?? {};
    for (const [caseId, list] of Object.entries(asRecord(recorder.checks) ?? {})) {
      if (!Array.isArray(list)) throw new DastAdapterError("parse_failed", "Schemathesis checks are not a list");
      const value = asRecord(asRecord(cases[caseId])?.value);
      const method = asString(value?.method);
      const path = asString(value?.path);
      const operation = method !== null && path !== null ? `${method.toUpperCase()} ${path}` : label;
      const response = asRecord(asRecord(interactions[caseId])?.response);
      const statusCode = asFiniteNumber(response?.status_code);
      let allPassed = list.length > 0;
      for (const item of list) {
        const check = asRecord(item);
        const name = asString(check?.name);
        if (name === null) throw new DastAdapterError("parse_failed", "a Schemathesis check has no name");
        if (operation !== null) operationEntry(operation).checks.add(name);
        if (check?.status === "success") continue;
        allPassed = false;
        if (check?.status !== "failure") continue;
        const failure = asRecord(asRecord(check.failure_info)?.failure);
        const target = asString(failure?.operation) ?? operation;
        if (target === null) {
          throw new DastAdapterError("parse_failed", "a Schemathesis failure has no operation");
        }
        const key = `${name}\n${target}`;
        if (failures.has(key)) continue;
        failures.set(key, {
          check: name,
          code: asString(failure?.code),
          operation: target,
          role: role ?? null,
          status: statusCode === null ? null : Math.trunc(statusCode),
          message: bounded(asString(failure?.message) ?? asString(failure?.title) ?? "check failed"),
        });
      }
      if (operation === null) continue;
      const entry = operationEntry(operation);
      if (statusCode !== null) entry.statuses.add(Math.trunc(statusCode));
      const asRole = role === undefined || value?.auth_identity === role;
      if (allPassed && asRole && statusCode !== null && statusCode >= 200 && statusCode < 300) {
        entry.answered = true;
      }
    }
  };

  for (const record of parseNdjsonLines(raw, "schemathesis")) {
    const keys = Object.keys(record);
    const event = keys.length === 1 ? keys[0]! : null;
    const payload = event === null ? null : asRecord(record[event]);
    if (event === null || payload === null) {
      throw new DastAdapterError("parse_failed", "a Schemathesis report line is not a single event");
    }
    if (SCENARIO_EVENTS.has(event)) {
      readScenario(payload);
    } else if (ERROR_EVENTS.has(event)) {
      const info = asRecord(payload.value) ?? asRecord(payload.exception) ?? {};
      const label = asString(payload.label);
      errors.push({
        operation: label !== null && OPERATION_LABEL.test(label) ? label : null,
        type: asString(info.type) ?? event,
        message: bounded(asString(info.message) ?? ""),
      });
    } else if (event === "EngineFinished") {
      completed = payload.stop_reason === "completed";
    } else if (event === "Initialize") {
      version = asString(payload.schemathesis_version);
    } else if (!IGNORED_EVENTS.has(event)) {
      throw new DastAdapterError("parse_failed", "unknown Schemathesis event type");
    }
  }
  return {
    failures: [...failures.values()],
    errors,
    operations: [...operations].map(([operation, entry]) => ({
      operation,
      statuses: [...entry.statuses].sort((left, right) => left - right),
      checks: [...entry.checks].sort(),
      answered: entry.answered,
    })),
    completed,
    version,
  };
}

export interface SchemathesisConversionOptions extends DastConversionOptions {
  baseUrl: string;
  /** Both test roles: every header value is removed from whatever gets recorded. */
  roles: readonly SchemathesisRole[];
  command?: Pick<DastCommand, "argv">;
}

function splitOperation(operation: string): { method: string; path: string } {
  const match = OPERATION_LABEL.exec(operation.trim());
  if (match !== null) return { method: match[1]!.toUpperCase(), path: match[2]! };
  const path = operation.trim().startsWith("/") ? operation.trim() : `/${operation.trim()}`;
  return { method: "GET", path };
}

function checkAttackClass(check: string): string {
  if (check === "ignored_auth") return "schemathesis/ignored-auth";
  if (check === "object_level_authorization") return "schemathesis/object-level-authorization";
  return `schemathesis/${normalizeAttackClass(check)}`;
}

function isAccessControl(check: string): boolean {
  return check === "ignored_auth" || check === "object_level_authorization";
}

function failureTitle(check: string, operation: string): string {
  if (check === "ignored_auth") return `Authentication ignored on ${operation}`;
  if (check === "object_level_authorization") return `BOLA across test roles on ${operation}`;
  return `Schemathesis check ${check} failed on ${operation}`;
}

function failureRemediation(check: string): string | null {
  if (check === "ignored_auth") return "Require authentication on every protected operation.";
  if (check === "object_level_authorization") return "Enforce object ownership checks for every test role.";
  return null;
}

/**
 * The report holds request headers and base64 response bodies, so the evidence
 * keeps only what a verdict rests on: failures, errors and answered operations.
 */
function reportProjection(parsed: ParsedSchemathesis, exitCode: number | null): string {
  const lines: object[] = [
    { event: "run", schemathesis_version: parsed.version, completed: parsed.completed, exit_code: exitCode },
    ...parsed.failures.map((failure) => ({ event: "failure", ...failure })),
    ...parsed.errors.map((error) => ({ event: "error", ...error })),
    ...parsed.operations.map((operation) => ({ event: "operation", ...operation })),
  ];
  return lines.map((line) => JSON.stringify(line)).join("\n");
}

export function convertSchemathesisOutput(options: SchemathesisConversionOptions): DastConversionResult {
  const capturedAt = options.capturedAt ?? options.clock?.() ?? nowUtc();
  const parsed = parseSchemathesisOutput(String(options.rawOutput), options.role);
  const secrets = headerSecrets(options.roles.map((role) => role.headers));
  const exitCode = options.exitCode ?? null;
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
    redact: () => {
      const projection = reportProjection(parsed, exitCode);
      return options.redact === undefined ? projection : options.redact(projection);
    },
    secrets,
  });
  const guaranteeLevel = options.guaranteeLevel ?? "none";
  const asset = extractHostname(options.baseUrl) ?? "unknown.invalid";
  const findings = parsed.failures.map((failure) => {
    const operation = scrubSecrets(failure.operation, secrets);
    const payload = [
      `check=${failure.check}`,
      ...(failure.role === null ? [] : [`role=${failure.role}`]),
      ...(failure.status === null ? [] : [`status=${failure.status}`]),
      `failure=${scrubSecrets(failure.message, secrets)}`,
    ].join(" ");
    return buildFinding({
      runId: options.runId,
      attackClass: checkAttackClass(failure.check),
      asset,
      location: operation,
      payload,
      title: failureTitle(failure.check, operation),
      severity: isAccessControl(failure.check) ? "high" : "medium",
      evidenceIds: [evidence.evidence_id],
      remediation: failureRemediation(failure.check),
      createdAt: capturedAt,
      updatedAt: capturedAt,
    });
  });

  // Exit code 1 means failures or errors; which of the two is in the report.
  const failedRun = exitCode !== null && exitCode !== 0 && exitCode !== 1;
  const incomplete = failedRun
    ? `schemathesis exited with code ${exitCode}`
    : !parsed.completed
      ? "the schemathesis report does not show a completed run"
      : null;
  const routes = new Map<string, { status: "pass" | "fail" | "no_data"; reason: string | null }>();
  const rank = { pass: 0, no_data: 1, fail: 2 } as const;
  const record = (operation: string, status: "pass" | "fail" | "no_data", reason: string | null): void => {
    const { method, path } = splitOperation(scrubSecrets(operation, secrets));
    const ref = routeRef(method, path);
    const previous = routes.get(ref);
    if (previous === undefined || rank[status] > rank[previous.status]) routes.set(ref, { status, reason });
  };
  for (const operation of parsed.operations) {
    // Stateful scenarios without a request record carry a title, not an operation.
    if (!OPERATION_LABEL.test(operation.operation)) continue;
    const reason =
      incomplete ?? (operation.answered ? null : "no successful answer was recorded with the role credentials");
    record(operation.operation, reason === null ? "pass" : "no_data", reason);
  }
  for (const error of parsed.errors) {
    if (error.operation !== null) record(error.operation, "no_data", `schemathesis error: ${error.type}`);
  }
  for (const failure of parsed.failures) {
    record(failure.operation, "fail", `schemathesis check ${failure.check} failed`);
  }
  const coverageEntry = (coverageRef: string, status: "pass" | "fail" | "no_data", reason: string | null) =>
    buildCoverageEntry({
      runId: options.runId,
      source: "schemathesis",
      coverageRef,
      status,
      reason,
      evidenceId: evidence.evidence_id,
      guaranteeLevel,
      ts: capturedAt,
    });
  const coverage: CoverageEntry[] = [...routes].map(([ref, route]) => coverageEntry(ref, route.status, route.reason));

  const unexplained =
    parsed.errors.length > 0
      ? `schemathesis recorded ${parsed.errors.length} errors`
      : exitCode === null
        ? "the exit code of schemathesis is unknown"
        : exitCode === 1
          ? "schemathesis reported a problem that the report does not explain"
          : !parsed.operations.some((operation) => operation.answered)
            ? "no operation was answered successfully with the role credentials"
            : null;
  if (!failedRun && findings.length > 0) {
    coverage.push(coverageEntry("module:schemathesis", "fail", `${findings.length} schemathesis failures`));
  } else {
    const reason = incomplete ?? unexplained;
    coverage.push(coverageEntry("module:schemathesis", reason === null ? "pass" : "no_data", reason));
  }
  return { findings, evidence, coverage };
}

export interface SchemathesisRunOptions
  extends Omit<SchemathesisOptions, "schemaPath" | "schemaDocument" | "workDirectory"> {
  schemaDocument: unknown;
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

async function readReport(path: string, maxBytes: number): Promise<string> {
  let size: number;
  try {
    size = (await stat(path)).size;
  } catch {
    // No report: the run is recorded as incomplete.
    return "";
  }
  if (size > maxBytes) {
    throw new DastAdapterError("output_too_large", "the schemathesis report exceeded the byte limit");
  }
  return readFile(path, "utf8");
}

function writePrivate(path: string, content: string): Promise<void> {
  return writeFile(path, content, { encoding: "utf8", mode: 0o600 });
}

/**
 * Validates and inlines the OpenAPI document, writes private local copies,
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
    proxyUrl: options.proxyUrl,
  });
  const directory = await mkdtemp(join(tmpdir(), "redline-openapi-"));
  try {
    const schemaPath = join(directory, "openapi.json");
    await writePrivate(schemaPath, JSON.stringify(resolved.document));
    const prepared = { ...options, schemaDocument: resolved.document, schemaPath, workDirectory: directory };
    const commands = buildSchemathesisCommands(prepared);
    const findings: Finding[] = [];
    const evidence: EvidenceRecord[] = [];
    const coverage: CoverageEntry[] = [];
    for (const [index, command] of commands.entries()) {
      const role = options.roles[index]!;
      for (const file of schemathesisConfigFiles(prepared, role)) await writePrivate(file.path, file.content);
      const result = await runDastCommand(command, { ...execution, cwd: directory });
      const report = await readReport(
        schemathesisPaths(directory, role.label).report,
        execution.maxOutputBytes ?? MAX_REPORT_BYTES,
      );
      const conversion = convertSchemathesisOutput({
        runId: options.runId,
        tool: "schemathesis",
        toolVersion: options.toolVersion,
        argv: command.argv,
        rawOutput: report,
        roles: options.roles,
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
