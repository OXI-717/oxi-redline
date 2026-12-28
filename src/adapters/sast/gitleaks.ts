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
} from "../../contracts/index";
import { SafeArgvRunner, verifyMinimumSemver } from "./exec";
import { SastExecutionError, type CommandRunner, type ExecResult, type SastAdapterResult, type ToolPin } from "./types";

export const GITLEAKS_MIN_VERSION = "8.24.0";
export const GITLEAKS_DEFAULT_TIMEOUT_MS = 60_000;

export interface GitleaksOptions {
  runId: string;
  asset: string;
  targetDir: string;
  mode: "detect" | "git";
  pin: ToolPin;
  /** Optional git log range for mode === "git" (e.g. "origin/main..HEAD"). */
  logOpts?: string;
  /** Optional path to .gitleaks.toml config. */
  configPath?: string;
  timeoutMs?: number;
  targetRevision?: string | null;
  capturedAt?: string;
  guaranteeLevel?: GuaranteeLevel;
  runner?: CommandRunner;
}

export interface SanitizedGitleaksMatch {
  ruleId: string;
  description: string;
  file: string;
  startLine: number;
  endLine: number;
  commit: string | null;
  redactedSnippet: string;
}

const SAFE_LOG_OPTS = /^[A-Za-z0-9._/^~:-]+$/;

export function buildGitleaksArgv(options: Pick<GitleaksOptions, "mode" | "targetDir" | "logOpts" | "configPath">): string[] {
  const argv: string[] = [options.mode];
  if (options.configPath) {
    argv.push("--config", options.configPath);
  }
  if (options.mode === "git" && options.logOpts) {
    if (!SAFE_LOG_OPTS.test(options.logOpts) || options.logOpts.startsWith("-")) {
      throw new SastExecutionError("invalid_path", "gitleaks logOpts contains disallowed characters");
    }
    argv.push("--log-opts", options.logOpts);
  }
  argv.push("--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--exit-code", "1");
  if (options.mode === "detect") {
    argv.push("--no-git", "--source", options.targetDir);
  } else {
    argv.push(options.targetDir);
  }
  return argv;
}

/**
 * Parses Gitleaks JSON output via `parseJson` and IMMEDIATELY scrubs raw `Secret`,
 * `Match`, and `Line` fields with `sanitizeBeforeHash` and explicit token replacement
 * BEFORE any EvidenceRecord or Finding is constructed.
 */
export function parseAndSanitizeGitleaksOutput(rawJson: string): SanitizedGitleaksMatch[] {
  const trimmed = rawJson.trim();
  if (trimmed === "" || trimmed === "null" || trimmed === "[]") {
    return [];
  }
  const parsed = parseJson(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error("Gitleaks JSON report must be an array");
  }

  const matches: SanitizedGitleaksMatch[] = [];
  for (const item of parsed as unknown[]) {
    if (typeof item !== "object" || item === null) continue;
    const rec = item as Record<string, unknown>;
    const ruleId = sanitizeBeforeHash(typeof rec.RuleID === "string" ? rec.RuleID : "generic-secret");
    const description = sanitizeBeforeHash(typeof rec.Description === "string" ? rec.Description : ruleId);
    const file = sanitizeBeforeHash(typeof rec.File === "string" ? rec.File : "unknown");
    const startLine = typeof rec.StartLine === "number" && rec.StartLine >= 1 ? Math.floor(rec.StartLine) : 1;
    const endLine = typeof rec.EndLine === "number" && rec.EndLine >= startLine ? Math.floor(rec.EndLine) : startLine;
    const commit = typeof rec.Commit === "string" && rec.Commit.length > 0 ? sanitizeBeforeHash(rec.Commit) : null;

    // Never retain the raw secret value even if Gitleaks was invoked without --redact.
    const rawSecret = typeof rec.Secret === "string" ? rec.Secret : "";
    let rawLine = typeof rec.Match === "string" ? rec.Match : "";
    if (rawSecret.length > 0 && rawLine.includes(rawSecret)) {
      rawLine = rawLine.split(rawSecret).join("[REDACTED:secret]");
    }
    const redactedSnippet = sanitizeBeforeHash(rawLine || "[REDACTED:secret]");

    matches.push({
      ruleId,
      description,
      file,
      startLine,
      endLine,
      commit,
      redactedSnippet,
    });
  }

  return matches;
}

function makeEvidence(
  options: GitleaksOptions,
  toolVersion: string,
  argv: readonly string[],
  sanitizedText: string,
  capturedAt: string,
): EvidenceRecord {
  const slice = prepareEvidence(sanitizedText);
  const idSeed = `${options.runId}\ngitleaks\n${slice.redacted_sha256}\n${argv.join("\0")}`;
  return parseContract("evidence-record", {
    schema_version: SCHEMA_VERSION,
    evidence_id: `evd_${sha256Hex(idSeed).slice(0, 24)}`,
    run_id: options.runId,
    source_tool: "gitleaks",
    source_version: toolVersion,
    environment_fingerprint: {
      tool_semver: toolVersion,
      target_revision: options.targetRevision ?? null,
      template_sha256: null,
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
  options: GitleaksOptions,
  status: CoverageEntry["status"],
  reason: string | null,
  evidenceId: string | null,
  capturedAt: string,
): CoverageEntry {
  return parseContract("coverage-ledger", {
    schema_version: SCHEMA_VERSION,
    run_id: options.runId,
    source: "gitleaks",
    coverage_ref: `module:gitleaks-${options.mode}`,
    status,
    llm_status: null,
    guarantee_level: options.guaranteeLevel ?? "local-read-only",
    reason: status === "pass" ? null : sanitizeField(reason ?? `gitleaks ended with ${status}`, 2048),
    ts: capturedAt,
    evidence_id: evidenceId,
  });
}

export async function runGitleaksAdapter(options: GitleaksOptions): Promise<SastAdapterResult> {
  const capturedAt = options.capturedAt ?? nowUtc();
  const runner = options.runner ?? new SafeArgvRunner();
  const timeoutMs = options.timeoutMs ?? GITLEAKS_DEFAULT_TIMEOUT_MS;
  const guaranteeLevel = options.guaranteeLevel ?? "local-read-only";

  let actualVersion = options.pin.expectedVersion;
  try {
    const verRes = await runner.run({
      binaryPath: options.pin.binaryPath,
      expectedSha256: options.pin.expectedSha256,
      argv: ["version"],
      cwd: options.targetDir,
      timeoutMs: Math.min(timeoutMs, 10_000),
    });
    if (verRes.timedOut || verRes.exitCode !== 0) {
      return {
        tool: "gitleaks",
        toolVersion: options.pin.expectedVersion,
        findings: [],
        evidence: [],
        coverage: [
          makeCoverage(
            options,
            "no_data",
            verRes.timedOut ? "gitleaks version timed out" : `gitleaks version exited with code ${verRes.exitCode ?? "signal"}`,
            null,
            capturedAt,
          ),
        ],
        sarifLeads: [],
        guaranteeLevel,
      };
    }
    const verMatch = /(\d+\.\d+\.\d+)/.exec(verRes.stdout.trim() || verRes.stderr.trim());
    actualVersion = verMatch?.[1] ?? verRes.stdout.trim();
    verifyMinimumSemver(actualVersion, options.pin.minimumVersion || GITLEAKS_MIN_VERSION, "gitleaks");
  } catch (error) {
    const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
    const reason = error instanceof Error ? error.message : "gitleaks preflight failed";
    return {
      tool: "gitleaks",
      toolVersion: options.pin.expectedVersion,
      findings: [],
      evidence: [],
      coverage: [makeCoverage(options, status, reason, null, capturedAt)],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  let argv: string[];
  try {
    argv = buildGitleaksArgv(options);
  } catch (error) {
    return {
      tool: "gitleaks",
      toolVersion: actualVersion,
      findings: [],
      evidence: [],
      coverage: [
        makeCoverage(options, "no_data", error instanceof Error ? error.message : "invalid gitleaks arguments", null, capturedAt),
      ],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  let res: ExecResult;
  try {
    res = await runner.run({
      binaryPath: options.pin.binaryPath,
      expectedSha256: options.pin.expectedSha256,
      argv,
      cwd: options.targetDir,
      timeoutMs,
    });
  } catch (error) {
    const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
    return {
      tool: "gitleaks",
      toolVersion: actualVersion,
      findings: [],
      evidence: [],
      coverage: [
        makeCoverage(options, status, error instanceof Error ? error.message : "gitleaks execution failed", null, capturedAt),
      ],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  if (res.timedOut) {
    return {
      tool: "gitleaks",
      toolVersion: actualVersion,
      findings: [],
      evidence: [],
      coverage: [makeCoverage(options, "no_data", `gitleaks exceeded hard timeout of ${timeoutMs}ms`, null, capturedAt)],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  if (res.exitCode !== 0 && res.exitCode !== 1) {
    return {
      tool: "gitleaks",
      toolVersion: actualVersion,
      findings: [],
      evidence: [],
      coverage: [
        makeCoverage(
          options,
          "no_data",
          `gitleaks failed with exit code ${res.exitCode ?? "signal"}: ${sanitizeField(res.stderr, 256)}`,
          null,
          capturedAt,
        ),
      ],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  let matches: SanitizedGitleaksMatch[];
  try {
    matches = parseAndSanitizeGitleaksOutput(res.stdout);
  } catch (error) {
    return {
      tool: "gitleaks",
      toolVersion: actualVersion,
      findings: [],
      evidence: [],
      coverage: [
        makeCoverage(
          options,
          "no_data",
          `gitleaks output could not be parsed: ${error instanceof Error ? error.message : "invalid JSON"}`,
          null,
          capturedAt,
        ),
      ],
      sarifLeads: [],
      guaranteeLevel,
    };
  }

  const sanitizedCommandArgv = argv.map((arg) => (arg === options.targetDir ? "<target-dir>" : arg));
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  const seenEvidence = new Set<string>();

  for (const match of matches) {
    // Sanitized text ONLY — raw secrets are never passed to prepareEvidence or findingIdentity.
    const safeEvidenceBody = [
      `rule: ${match.ruleId}`,
      `description: ${match.description}`,
      `file: ${match.file}:${match.startLine}-${match.endLine}`,
      match.commit ? `commit: ${match.commit}` : null,
      `redacted_match: ${match.redactedSnippet}`,
    ]
      .filter((line): line is string => line !== null)
      .join("\n");

    const evd = makeEvidence(options, actualVersion, sanitizedCommandArgv, safeEvidenceBody, capturedAt);
    if (!seenEvidence.has(evd.evidence_id)) {
      seenEvidence.add(evd.evidence_id);
      evidence.push(evd);
    }

    const attackClass = `sast/secret-${match.ruleId.toLowerCase().replace(/[^a-z0-9._/-]+/g, "-")}`.slice(0, 128);
    const identity = findingIdentity({
      attack_class: attackClass,
      asset: options.asset,
      location: `${match.file}:${match.startLine}`,
      payload: `${match.ruleId}: ${match.redactedSnippet}`,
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
      title: sanitizeField(`Secret detected by Gitleaks (${match.ruleId}) in ${match.file}`, 256),
      severity: "critical",
      status: "candidate",
      reproduced_by: null,
      refuted_by: null,
      evidence_ids: [evd.evidence_id],
      remediation:
        "Revoke and rotate the leaked credential immediately, remove it from source and Git history, and load secrets exclusively from a secret manager.",
      regression_test_ref: null,
      created_at: capturedAt,
      updated_at: capturedAt,
    });
    findings.push(finding);
  }

  return {
    tool: "gitleaks",
    toolVersion: actualVersion,
    findings,
    evidence,
    coverage: [
      makeCoverage(
        options,
        findings.length > 0 ? "fail" : "pass",
        findings.length > 0 ? `gitleaks found ${findings.length} credential leak(s)` : null,
        evidence[0]?.evidence_id ?? null,
        capturedAt,
      ),
    ],
    sarifLeads: [],
    guaranteeLevel,
  };
}
