import {
  SCHEMA_VERSION,
  findingIdentity,
  nowUtc,
  parseContract,
  prepareEvidence,
  sanitizeArgv,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
  type Severity,
} from "../../contracts/index";

export const CONFIG_PROBE_TOOL = "redline-config-probe";
export const CONFIG_PROBE_VERSION = "0.1.0";

export type ConfigFileKind = "nginx" | "docker-compose" | "docker-user" | "js-bundle";

export interface ConfigFileInput {
  /** Repository-relative or synthetic asset path (never a host-absolute private path). */
  path: string;
  content: string;
  kind?: ConfigFileKind;
}

export interface ConfigAuditOptions {
  runId: string;
  asset?: string;
  targetRevision?: string | null;
  capturedAt?: string;
  guaranteeLevel?: GuaranteeLevel;
}

export interface ConfigAuditResult {
  findings: Finding[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
}

export interface FindingDraft {
  attackClass: string;
  asset: string;
  location: string;
  payload: string;
  title: string;
  severity: Severity;
  remediation: string;
  rawEvidence: string;
  sourceTool?: string;
  commandArgv?: readonly string[];
}

export function normalizeAssetPath(rawPath: string): string {
  const cleaned = sanitizeBeforeHash(rawPath)
    .replaceAll("\\", "/")
    .replace(/^\/+/, "")
    .replace(/^\.\//, "");
  return cleaned.length > 0 ? cleaned : "config";
}

export function buildEvidenceRecord(
  options: ConfigAuditOptions,
  rawEvidence: string,
  sourceTool = CONFIG_PROBE_TOOL,
  commandArgv: readonly string[] = [sourceTool, "--static-audit"],
): EvidenceRecord {
  const capturedAt = options.capturedAt ?? nowUtc();
  const capturedOn = capturedAt.slice(0, 10);
  const slice = prepareEvidence(rawEvidence);
  const idSeed = `${options.runId}\n${sourceTool}\n${slice.redacted_sha256}\n${commandArgv.join("\0")}`;
  const evidenceId = `evd_${sha256Hex(idSeed).slice(0, 24)}`;

  return parseContract("evidence-record", {
    schema_version: SCHEMA_VERSION,
    evidence_id: evidenceId,
    run_id: options.runId,
    source_tool: sourceTool,
    source_version: CONFIG_PROBE_VERSION,
    environment_fingerprint: {
      tool_semver: CONFIG_PROBE_VERSION,
      target_revision: options.targetRevision ?? null,
      template_sha256: null,
      captured_on: capturedOn,
    },
    command_argv_sanitized: sanitizeArgv(commandArgv),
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

export function buildFindingAndEvidence(
  options: ConfigAuditOptions,
  draft: FindingDraft,
): { finding: Finding; evidence: EvidenceRecord } {
  const capturedAt = options.capturedAt ?? nowUtc();
  const evidence = buildEvidenceRecord(
    options,
    draft.rawEvidence,
    draft.sourceTool ?? CONFIG_PROBE_TOOL,
    draft.commandArgv ?? [draft.sourceTool ?? CONFIG_PROBE_TOOL, "--file", draft.location],
  );
  const identity = findingIdentity({
    attack_class: draft.attackClass,
    asset: draft.asset,
    location: draft.location,
    payload: draft.payload,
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
    title: sanitizeField(draft.title, 256),
    severity: draft.severity,
    status: "candidate",
    reproduced_by: null,
    refuted_by: null,
    evidence_ids: [evidence.evidence_id],
    remediation: sanitizeField(draft.remediation, 16_384),
    regression_test_ref: null,
    created_at: capturedAt,
    updated_at: capturedAt,
  });

  return { finding, evidence };
}

export function buildCoverageEntry(
  options: ConfigAuditOptions,
  coverageRef: string,
  status: CoverageStatus,
  reason: string | null,
  evidenceId: string | null,
  source = CONFIG_PROBE_TOOL,
): CoverageEntry {
  const ts = options.capturedAt ?? nowUtc();
  const safeReason = status === "pass" ? null : sanitizeField(reason ?? `check ended with ${status}`, 2048);
  return parseContract("coverage-ledger", {
    schema_version: SCHEMA_VERSION,
    run_id: options.runId,
    source,
    coverage_ref: sanitizeBeforeHash(coverageRef).replace(/[\r\n]+/g, " "),
    status,
    llm_status: null,
    guarantee_level: options.guaranteeLevel ?? "local-read-only",
    reason: safeReason,
    ts,
    evidence_id: evidenceId,
  });
}

export function deduplicateResult(result: ConfigAuditResult): ConfigAuditResult {
  const findingMap = new Map<string, Finding>();
  for (const item of result.findings) {
    const existing = findingMap.get(item.finding_id);
    if (existing === undefined) {
      findingMap.set(item.finding_id, item);
    } else {
      const mergedIds = Array.from(new Set([...existing.evidence_ids, ...item.evidence_ids]));
      findingMap.set(item.finding_id, { ...existing, evidence_ids: mergedIds });
    }
  }

  const evidenceMap = new Map<string, EvidenceRecord>();
  for (const item of result.evidence) {
    if (!evidenceMap.has(item.evidence_id)) {
      evidenceMap.set(item.evidence_id, item);
    }
  }

  return {
    findings: [...findingMap.values()],
    evidence: [...evidenceMap.values()],
    coverage: result.coverage,
  };
}
