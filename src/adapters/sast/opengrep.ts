import { basename } from "node:path";
import {
  SCHEMA_VERSION,
  findingIdentity,
  nowUtc,
  parseContract,
  parseJson,
  prepareEvidence,
  sanitizeArgv,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
  type Severity,
} from "../../contracts/index";
import { SafeArgvRunner, verifyMinimumSemver } from "./exec";
import { coverageRelevantSkips, createIsolatedCopy, type IsolatedWorkspace, type IsolationOptions } from "./isolation";
import { describeFailure, resolveOutsideTarget } from "./paths";
import {
  SastExecutionError,
  type CommandRunner,
  type ExecResult,
  type SarifLead,
  type SastAdapterResult,
  type ToolPin,
} from "./types";

export const OPENGREP_MIN_VERSION = "2.2.0";
export const OPENGREP_DEFAULT_TIMEOUT_MS = 120_000;
/**
 * Longest message and snippet of one lead. Minified code puts a whole file on
 * one line, and both texts go into bounded contract fields.
 */
const MAX_MESSAGE_CHARACTERS = 2_048;
const MAX_SNIPPET_CHARACTERS = 4_096;

export interface OpengrepOptions {
  runId: string;
  asset: string;
  targetDir: string;
  /** Absolute rule files or directories outside `targetDir`. */
  rulesPaths: readonly string[];
  pin: ToolPin;
  timeoutMs?: number;
  perFileTimeoutSec?: number;
  targetRevision?: string | null;
  templateSha256?: string | null;
  capturedAt?: string;
  guaranteeLevel?: GuaranteeLevel;
  isolation?: IsolationOptions;
  runner?: CommandRunner;
  /** Skip creating a real filesystem copy only when testing with a synthetic targetDir. */
  skipIsolationCopy?: boolean;
}

interface SarifRuleInfo {
  severity: Severity;
  cwe: string | null;
  shortDescription: string | null;
}

function mapSarifLevelToSeverity(level: unknown, tagSeverity?: unknown): Severity {
  if (typeof tagSeverity === "string") {
    const upper = tagSeverity.toUpperCase();
    if (upper === "CRITICAL") return "critical";
    if (upper === "ERROR" || upper === "HIGH") return "high";
    if (upper === "WARNING" || upper === "MEDIUM") return "medium";
    if (upper === "LOW") return "low";
    if (upper === "INFO" || upper === "NOTE") return "info";
  }
  if (level === "error") return "high";
  if (level === "warning") return "medium";
  if (level === "note") return "low";
  return "medium";
}

function normalizeRuleIdToAttackClass(ruleId: string): string {
  const cleaned = ruleId
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const prefixed = cleaned.startsWith("sast/") ? cleaned : `sast/${cleaned || "opengrep-rule"}`;
  return prefixed.slice(0, 128);
}

function extractCweFromTags(tags: unknown): string | null {
  if (!Array.isArray(tags)) return null;
  for (const tag of tags) {
    if (typeof tag === "string") {
      const match = /CWE-\d+/i.exec(tag);
      if (match) return match[0].toUpperCase();
    }
  }
  return null;
}

/**
 * Parses untrusted SARIF 2.1.0 output from Opengrep via strict `parseJson`
 * (never bare `JSON.parse`) and returns sanitized `SarifLead[]`.
 */
export function parseOpengrepSarif(rawJson: string): SarifLead[] {
  const doc = parseJson(rawJson);
  if (typeof doc !== "object" || doc === null || !("runs" in doc) || !Array.isArray(doc.runs)) {
    throw new Error("Opengrep SARIF output is missing runs[]");
  }

  const leads: SarifLead[] = [];

  for (const run of doc.runs as unknown[]) {
    if (typeof run !== "object" || run === null) continue;
    const runObj = run as Record<string, unknown>;
    const ruleMap = new Map<string, SarifRuleInfo>();

    const driver = (runObj.tool as Record<string, unknown> | undefined)?.driver as Record<string, unknown> | undefined;
    const rules = Array.isArray(driver?.rules) ? (driver.rules as unknown[]) : [];
    for (const ruleEntry of rules) {
      if (typeof ruleEntry !== "object" || ruleEntry === null) continue;
      const r = ruleEntry as Record<string, unknown>;
      const id = typeof r.id === "string" ? r.id : "";
      if (!id) continue;
      const props = (r.properties as Record<string, unknown> | undefined) ?? {};
      const defaultConfig = (r.defaultConfiguration as Record<string, unknown> | undefined) ?? {};
      const shortDesc = (r.shortDescription as Record<string, unknown> | undefined)?.text;
      ruleMap.set(id, {
        severity: mapSarifLevelToSeverity(defaultConfig.level, props["security-severity"] ?? props.severity),
        cwe: extractCweFromTags(props.tags),
        shortDescription: typeof shortDesc === "string" ? shortDesc : null,
      });
    }

    const results = Array.isArray(runObj.results) ? (runObj.results as unknown[]) : [];
    for (const resEntry of results) {
      if (typeof resEntry !== "object" || resEntry === null) continue;
      const res = resEntry as Record<string, unknown>;
      const ruleId = typeof res.ruleId === "string" ? res.ruleId : "opengrep.unknown";
      const ruleInfo = ruleMap.get(ruleId);
      const messageObj = res.message as Record<string, unknown> | undefined;
      const rawMessage = typeof messageObj?.text === "string" ? messageObj.text : ruleInfo?.shortDescription ?? ruleId;

      const locations = Array.isArray(res.locations) ? (res.locations as unknown[]) : [];
      const primary = (locations[0] as Record<string, unknown> | undefined)?.physicalLocation as
        | Record<string, unknown>
        | undefined;
      const artifactLoc = primary?.artifactLocation as Record<string, unknown> | undefined;
      const region = primary?.region as Record<string, unknown> | undefined;
      const snippetObj = region?.snippet as Record<string, unknown> | undefined;

      const rawUri = typeof artifactLoc?.uri === "string" ? artifactLoc.uri : "unknown";
      const file = sanitizeBeforeHash(rawUri.replace(/^file:\/\//, "").replace(/^\/+/, ""));
      const startLine = typeof region?.startLine === "number" && region.startLine >= 1 ? Math.floor(region.startLine) : 1;
      const endLine =
        typeof region?.endLine === "number" && region.endLine >= startLine ? Math.floor(region.endLine) : startLine;
      const rawSnippet = typeof snippetObj?.text === "string" ? snippetObj.text : "";

      leads.push({
        ruleId: sanitizeBeforeHash(ruleId),
        message: sanitizeField(rawMessage, MAX_MESSAGE_CHARACTERS),
        severity: ruleInfo?.severity ?? mapSarifLevelToSeverity(res.level),
        file,
        startLine,
        endLine,
        snippet: sanitizeField(rawSnippet, MAX_SNIPPET_CHARACTERS),
        cwe: ruleInfo?.cwe ?? null,
      });
    }
  }

  return leads;
}

export function buildOpengrepArgv(
  rulesPaths: readonly string[],
  perFileTimeoutSec: number,
  maxTargetBytes: number,
): string[] {
  const argv: string[] = [
    "scan",
    "--enable-interfile",
    "--sarif",
    // A `nosemgrep` comment in the scanned code must not hide a finding.
    "--disable-nosem",
    // Keep rule ids verbatim: opengrep 2.x otherwise prefixes them with the
    // absolute rules path (host-specific, and the 128-char attack-class cap
    // then amputates the actual rule name).
    "--no-rewrite-rule-ids",
    // Pin the project root to the isolated workspace so the scanner never
    // indexes directories above the copy (a shared /tmp would otherwise be
    // walked, producing projidx noise, cross-project taint and timeouts).
    // The adapter always sets cwd to the isolated root, so "." is that root.
    "--project-root",
    ".",
    "--no-git-ignore",
    // Align the scanner's per-file size cap with the isolation copy cap so a
    // staged file is never silently skipped by the smaller default (1 MB).
    "--max-target-bytes",
    String(Math.max(1, Math.floor(maxTargetBytes))),
    "--timeout",
    String(Math.max(1, Math.floor(perFileTimeoutSec))),
  ];
  for (const rulePath of rulesPaths) {
    argv.push("--config", rulePath);
  }
  // Target is "." (the isolated root, which is also cwd) so every reported
  // location is relative and host temp paths never leak into findings.
  argv.push(".");
  return argv;
}

export interface OpengrepExecutionHealth {
  /** `invocations[0].executionSuccessful`; null when the field is absent. */
  executionSuccessful: boolean | null;
  /** Human-readable warning/error notifications (e.g. per-file syntax errors). */
  notifications: string[];
  /** True when stderr shows opengrep skipped files during the scan. */
  skippedFiles: boolean;
  /** True when stderr says there was nothing to scan at all. */
  nothingToScan: boolean;
}

/**
 * Reads execution honesty signals out of opengrep's SARIF `invocations` and
 * stderr. A scan that exited 0 with zero findings is only "clean" when every
 * candidate file was actually parsed and scanned; notifications like syntax
 * errors, "skipped: N files larger than X" or "nothing to scan" mean parts of
 * the target were never analyzed.
 */
export function parseOpengrepExecutionHealth(rawJson: string, stderr: string): OpengrepExecutionHealth {
  const health: OpengrepExecutionHealth = {
    executionSuccessful: null,
    notifications: [],
    skippedFiles: /\bskipped:\s+\d+\s+files?\b/i.test(stderr),
    nothingToScan: /\bnothing to scan\b/i.test(stderr),
  };

  let doc: unknown;
  try {
    doc = parseJson(rawJson);
  } catch {
    return health;
  }
  if (typeof doc !== "object" || doc === null) return health;
  const runs = (doc as Record<string, unknown>).runs;
  if (!Array.isArray(runs)) return health;

  for (const run of runs as unknown[]) {
    if (typeof run !== "object" || run === null) continue;
    const invocations = (run as Record<string, unknown>).invocations;
    if (!Array.isArray(invocations)) continue;
    for (const inv of invocations as unknown[]) {
      if (typeof inv !== "object" || inv === null) continue;
      const invObj = inv as Record<string, unknown>;
      if (typeof invObj.executionSuccessful === "boolean") {
        health.executionSuccessful = health.executionSuccessful === false ? false : invObj.executionSuccessful;
      }
      const notifications = invObj.toolExecutionNotifications;
      if (!Array.isArray(notifications)) continue;
      for (const note of notifications as unknown[]) {
        if (typeof note !== "object" || note === null) continue;
        const noteObj = note as Record<string, unknown>;
        const level = typeof noteObj.level === "string" ? noteObj.level.toLowerCase() : "";
        if (level !== "warning" && level !== "error") continue;
        const text = (noteObj.message as Record<string, unknown> | undefined)?.text;
        if (typeof text === "string" && text.trim().length > 0) {
          health.notifications.push(text.trim());
        }
      }
    }
  }
  return health;
}

function makeEvidence(
  options: OpengrepOptions,
  toolVersion: string,
  argv: readonly string[],
  rawText: string,
  capturedAt: string,
): EvidenceRecord {
  const slice = prepareEvidence(rawText);
  const idSeed = `${options.runId}\nopengrep\n${slice.redacted_sha256}\n${argv.join("\0")}`;
  return parseContract("evidence-record", {
    schema_version: SCHEMA_VERSION,
    evidence_id: `evd_${sha256Hex(idSeed).slice(0, 24)}`,
    run_id: options.runId,
    source_tool: "opengrep",
    source_version: toolVersion,
    environment_fingerprint: {
      tool_semver: toolVersion,
      target_revision: options.targetRevision ?? null,
      template_sha256: options.templateSha256 ?? null,
      captured_on: capturedAt.slice(0, 10),
    },
    command_argv_sanitized: sanitizeArgv(argv),
    slice_encoding: slice.slice_encoding,
    verbatim_slice: slice.verbatim_slice,
    slice_start: slice.slice_start,
    slice_end: slice.slice_end,
    full_artifact_ref: null,
    redacted_sha256: slice.redacted_sha256,
    raw_sha256: slice.raw_sha256,
    captured_at: capturedAt,
  });
}

function makeCoverage(
  options: OpengrepOptions,
  ref: string,
  status: CoverageEntry["status"],
  reason: string | null,
  evidenceId: string | null,
  capturedAt: string,
): CoverageEntry {
  return parseContract("coverage-ledger", {
    schema_version: SCHEMA_VERSION,
    run_id: options.runId,
    source: "opengrep",
    coverage_ref: sanitizeBeforeHash(ref).replace(/[\r\n]+/g, " "),
    status,
    llm_status: null,
    guarantee_level: options.guaranteeLevel ?? "local-read-only",
    reason: status === "pass" ? null : sanitizeField(reason ?? `opengrep ended with ${status}`, 2048),
    ts: capturedAt,
    evidence_id: evidenceId,
  });
}

export async function runOpengrepAdapter(options: OpengrepOptions): Promise<SastAdapterResult> {
  const capturedAt = options.capturedAt ?? nowUtc();
  const runner = options.runner ?? new SafeArgvRunner();
  const timeoutMs = options.timeoutMs ?? OPENGREP_DEFAULT_TIMEOUT_MS;
  const perFileTimeoutSec = options.perFileTimeoutSec ?? Math.max(5, Math.floor(timeoutMs / 2000));
  const guaranteeLevel = options.guaranteeLevel ?? "local-read-only";
  const maxTargetBytes = options.isolation?.maxFileBytes ?? 10 * 1024 * 1024;

  if (options.rulesPaths.length === 0) {
    return {
      tool: "opengrep",
      toolVersion: options.pin.expectedVersion,
      findings: [],
      evidence: [],
      coverage: [makeCoverage(options, "module:opengrep", "no_data", "no Opengrep rule paths configured", null, capturedAt)],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  const abort = (status: CoverageEntry["status"], reason: string): SastAdapterResult => ({
    tool: "opengrep",
    toolVersion: options.pin.expectedVersion,
    findings: [],
    evidence: [],
    coverage: [makeCoverage(options, "module:opengrep", status, reason, null, capturedAt)],
    sarifLeads: [],
    guaranteeLevel,
  });

  // Rules are resolved and refused before anything is staged or started.
  let rulesPaths: string[];
  let workspace: IsolatedWorkspace;
  try {
    rulesPaths = await Promise.all(
      options.rulesPaths.map((path) => resolveOutsideTarget(path, options.targetDir, "opengrep rules path")),
    );
    workspace = options.skipIsolationCopy
      ? { rootDir: options.targetDir, copiedFiles: [], skippedEntries: [], cleanup: async () => {} }
      : await createIsolatedCopy(options.targetDir, options.isolation);
  } catch (error) {
    return abort("no_data", `opengrep scan could not be prepared: ${describeFailure(error)}`);
  }

  try {
    // 1. Verify pinned Opengrep version before scanning.
    let actualVersion = options.pin.expectedVersion;
    try {
      const versionRes = await runner.run({
        binaryPath: options.pin.binaryPath,
        expectedSha256: options.pin.expectedSha256,
        argv: ["--version"],
        cwd: workspace.rootDir,
        timeoutMs: Math.min(timeoutMs, 15_000),
      });
      if (versionRes.timedOut || versionRes.exitCode !== 0) {
        return {
          tool: "opengrep",
          toolVersion: options.pin.expectedVersion,
          findings: [],
          evidence: [],
          coverage: [
            makeCoverage(
              options,
              "module:opengrep",
              "no_data",
              versionRes.timedOut ? "opengrep --version timed out" : `opengrep --version exited with code ${versionRes.exitCode ?? "signal"}`,
              null,
              capturedAt,
            ),
          ],
          sarifLeads: [],
          guaranteeLevel,
        };
      }
      const verMatch = /(\d+\.\d+\.\d+)/.exec(versionRes.stdout.trim() || versionRes.stderr.trim());
      actualVersion = verMatch?.[1] ?? versionRes.stdout.trim();
      verifyMinimumSemver(actualVersion, options.pin.minimumVersion || OPENGREP_MIN_VERSION, "opengrep");
    } catch (error) {
      const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
      const reason = describeFailure(error);
      return {
        tool: "opengrep",
        toolVersion: options.pin.expectedVersion,
        findings: [],
        evidence: [],
        coverage: [makeCoverage(options, "module:opengrep", status, reason, null, capturedAt)],
        sarifLeads: [],
        guaranteeLevel,
      };
    }

    // 2. Execute Opengrep strictly on the isolated root: cwd IS the root and
    // the scan target is ".", with the project root pinned to the same place,
    // so the scanner can never walk anything outside the staged copy.
    const argv = buildOpengrepArgv(rulesPaths, perFileTimeoutSec, maxTargetBytes);
    let scanRes: ExecResult;
    try {
      scanRes = await runner.run({
        binaryPath: options.pin.binaryPath,
        expectedSha256: options.pin.expectedSha256,
        argv,
        cwd: workspace.rootDir,
        timeoutMs,
      });
    } catch (error) {
      const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
      const reason = `opengrep execution failed: ${describeFailure(error)}`;
      return {
        tool: "opengrep",
        toolVersion: actualVersion,
        findings: [],
        evidence: [],
        coverage: [makeCoverage(options, "module:opengrep", status, reason, null, capturedAt)],
        sarifLeads: [],
        guaranteeLevel,
      };
    }

    if (scanRes.timedOut) {
      return {
        tool: "opengrep",
        toolVersion: actualVersion,
        findings: [],
        evidence: [],
        coverage: [
          makeCoverage(
            options,
            "module:opengrep",
            "no_data",
            `opengrep scan exceeded hard timeout of ${timeoutMs}ms`,
            null,
            capturedAt,
          ),
        ],
        sarifLeads: [],
        guaranteeLevel,
      };
    }

    // Opengrep returns 0 (clean) or 1 (findings when --error used); >1 indicates tool error.
    if (scanRes.exitCode !== 0 && scanRes.exitCode !== 1) {
      return {
        tool: "opengrep",
        toolVersion: actualVersion,
        findings: [],
        evidence: [],
        coverage: [
          makeCoverage(
            options,
            "module:opengrep",
            "no_data",
            `opengrep exited with code ${scanRes.exitCode ?? "signal"}: ${sanitizeField(scanRes.stderr, 256)}`,
            null,
            capturedAt,
          ),
        ],
        sarifLeads: [],
        guaranteeLevel,
      };
    }

    let sarifLeads: SarifLead[];
    try {
      sarifLeads = parseOpengrepSarif(scanRes.stdout);
    } catch (error) {
      return {
        tool: "opengrep",
        toolVersion: actualVersion,
        findings: [],
        evidence: [],
        coverage: [
          makeCoverage(
            options,
            "module:opengrep",
            "no_data",
            `opengrep SARIF output could not be parsed: ${error instanceof Error ? error.message : "invalid JSON"}`,
            null,
            capturedAt,
          ),
        ],
        sarifLeads: [],
        guaranteeLevel,
      };
    }

    // Execution honesty: a zero-finding exit 0 is only a pass when every
    // candidate file was actually parsed and scanned. Syntax errors reported
    // as notifications, skipped files, "nothing to scan", or an unsuccessful
    // invocation mean parts of the target were never analyzed.
    const health = parseOpengrepExecutionHealth(scanRes.stdout, scanRes.stderr);
    const coverageProblems: string[] = [];
    if (health.executionSuccessful === false) {
      coverageProblems.push("opengrep reported executionSuccessful=false");
    }
    if (health.notifications.length > 0) {
      coverageProblems.push(`scanner notifications: ${health.notifications.join(" | ").slice(0, 512)}`);
    }
    if (health.skippedFiles) {
      coverageProblems.push(`opengrep skipped file(s) during the scan: ${sanitizeField(scanRes.stderr, 256)}`);
    }
    if (health.nothingToScan) {
      coverageProblems.push("opengrep reported nothing to scan for the configured rules and languages");
    }

    // Isolation honesty: source files that were never staged (size cap, file
    // count cap, symlinks) were never scanned by anything.
    const unstagedSources = coverageRelevantSkips(workspace.skippedEntries);
    if (unstagedSources.length > 0) {
      const listed = unstagedSources
        .slice(0, 25)
        .map((s) => `${s.path} (${s.reason})`)
        .join("; ");
      coverageProblems.push(
        `${unstagedSources.length} source file(s) were not staged for scanning: ${listed}${
          unstagedSources.length > 25 ? "; …" : ""
        }`,
      );
    }

    // Replace host-specific argv values before recording evidence so neither
    // the temp root nor the host rules directory leaks, and evidence ids stay
    // stable across machines.
    const rulesPathSet = new Set(rulesPaths);
    const sanitizedCommandArgv = argv.map((arg) => {
      if (arg === workspace.rootDir) return "<isolated-root>";
      if (rulesPathSet.has(arg)) return `rules/opengrep/${basename(arg)}`;
      return arg;
    });
    const findings: Finding[] = [];
    const evidence: EvidenceRecord[] = [];
    const evidenceIds = new Set<string>();

    let unrecorded = 0;
    for (const lead of sarifLeads) {
      try {
        const evdRaw = [
          `rule: ${lead.ruleId}`,
          `location: ${lead.file}:${lead.startLine}-${lead.endLine}`,
          lead.cwe ? `cwe: ${lead.cwe}` : null,
          `message: ${lead.message}`,
          lead.snippet ? `snippet:\n${lead.snippet}` : null,
        ]
          .filter((line): line is string => line !== null)
          .join("\n");

        const evd = makeEvidence(options, actualVersion, sanitizedCommandArgv, evdRaw, capturedAt);

        const identity = findingIdentity({
          attack_class: normalizeRuleIdToAttackClass(lead.ruleId),
          asset: options.asset,
          location: `${lead.file}:${lead.startLine}`,
          payload: `${lead.ruleId}: ${lead.snippet || lead.message}`,
        });

        const finding = parseContract("finding", {
          schema_version: SCHEMA_VERSION,
          finding_id: identity.finding_id,
          dedup_key: identity.dedup_key,
          run_id: options.runId,
          attack_class: identity.attack_class,
          asset: identity.asset,
          location: identity.location,
          normalized_payload: identity.normalized_payload,
          title: sanitizeField(`[Opengrep:${lead.ruleId}] ${lead.message}`, 256),
          severity: lead.severity,
          status: "candidate",
          reproduced_by: null,
          refuted_by: null,
          evidence_ids: [evd.evidence_id],
          remediation: sanitizeField(
            `Review interfile taint or control flow flagged by Opengrep rule ${lead.ruleId}${lead.cwe ? ` (${lead.cwe})` : ""} and apply defensive validation/authorization.`,
            16_384,
          ),
          regression_test_ref: null,
          created_at: capturedAt,
          updated_at: capturedAt,
        });

        if (!evidenceIds.has(evd.evidence_id)) {
          evidenceIds.add(evd.evidence_id);
          evidence.push(evd);
        }
        findings.push(finding);
      } catch {
        unrecorded += 1;
      }
    }
    if (unrecorded > 0) {
      coverageProblems.push(`${unrecorded} lead(s) could not be recorded as findings`);
    }

    const coverage: CoverageEntry[] = [
      makeCoverage(
        options,
        "module:opengrep",
        coverageProblems.length > 0
          ? unstagedSources.length > 0 || !health.nothingToScan
            ? "no_data"
            : "not_supported"
          : findings.length > 0
            ? "fail"
            : "pass",
        coverageProblems.length > 0
          ? `opengrep run did not analyze the full target: ${coverageProblems.join("; ")}`
          : findings.length > 0
            ? `opengrep detected ${findings.length} static security lead(s)`
            : null,
        evidence[0]?.evidence_id ?? null,
        capturedAt,
      ),
    ];

    return {
      tool: "opengrep",
      toolVersion: actualVersion,
      findings,
      evidence,
      coverage,
      sarifLeads,
      guaranteeLevel,
    };
  } finally {
    await workspace.cleanup();
  }
}
