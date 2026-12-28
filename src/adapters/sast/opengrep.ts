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
import { createIsolatedCopy, type IsolationOptions } from "./isolation";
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

export interface OpengrepOptions {
  runId: string;
  asset: string;
  targetDir: string;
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
        message: sanitizeBeforeHash(rawMessage),
        severity: ruleInfo?.severity ?? mapSarifLevelToSeverity(res.level),
        file,
        startLine,
        endLine,
        snippet: sanitizeBeforeHash(rawSnippet),
        cwe: ruleInfo?.cwe ?? null,
      });
    }
  }

  return leads;
}

export function buildOpengrepArgv(rulesPaths: readonly string[], scanRoot: string, perFileTimeoutSec: number): string[] {
  const argv: string[] = [
    "scan",
    "--enable-interfile",
    "--sarif",
    "--metrics=off",
    "--no-git-ignore",
    "--timeout",
    String(Math.max(1, Math.floor(perFileTimeoutSec))),
  ];
  for (const rulePath of rulesPaths) {
    argv.push("--config", rulePath);
  }
  argv.push(scanRoot);
  return argv;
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

  const workspace = options.skipIsolationCopy
    ? { rootDir: options.targetDir, copiedFiles: [], skippedEntries: [], cleanup: async () => {} }
    : await createIsolatedCopy(options.targetDir, options.isolation);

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
      const reason = error instanceof Error ? error.message : "opengrep preflight check failed";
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

    // 2. Execute Opengrep strictly on the isolated root (zero parent .git).
    const argv = buildOpengrepArgv(options.rulesPaths, workspace.rootDir, perFileTimeoutSec);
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
      const reason = error instanceof Error ? error.message : "opengrep execution failed";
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

    // Replace isolated temp root prefix in argv before recording evidence so no host temp path leaks.
    const sanitizedCommandArgv = argv.map((arg) => (arg === workspace.rootDir ? "<isolated-root>" : arg));
    const findings: Finding[] = [];
    const evidence: EvidenceRecord[] = [];
    const evidenceIds = new Set<string>();

    for (const lead of sarifLeads) {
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
      if (!evidenceIds.has(evd.evidence_id)) {
        evidenceIds.add(evd.evidence_id);
        evidence.push(evd);
      }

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

      findings.push(finding);
    }

    const coverage: CoverageEntry[] = [
      makeCoverage(
        options,
        "module:opengrep",
        findings.length > 0 ? "fail" : "pass",
        findings.length > 0 ? `opengrep detected ${findings.length} static security lead(s)` : null,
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
