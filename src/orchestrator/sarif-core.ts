// What both SARIF 2.1.0 exporters agree on: levels, fingerprints, suppressions
// and one rule above all others — a model can dispute a finding and can never
// hide it. Only a decision of a human, of a deterministic check or an unexpired
// baseline waiver becomes a `suppressions[]` entry.
import { sanitizeBeforeHash, type Finding, type Severity } from "../contracts/index";

export const SARIF_210_SCHEMA_URI =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
export const SARIF_TOOL_INFO_URI = "https://github.com/OXI-717/oxi-redline";

export type SarifLevel = "error" | "warning" | "note";

const LEVEL: Record<Severity, SarifLevel> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

export interface SarifSuppression {
  kind: "external";
  status: "accepted";
  justification: string;
}

export interface SarifResultContext {
  /** Covered by an unexpired waiver of the audit baseline, which a human wrote. */
  baselined?: boolean;
  /** A dispute by a model that did not change the recorded verdict. */
  lockedDispute?: string | undefined;
}

const suppression = (justification: string): SarifSuppression => ({
  kind: "external",
  status: "accepted",
  justification: sanitizeBeforeHash(justification),
});

/** The part of a result that does not depend on who exports it. */
export function sarifResultCore(finding: Finding, { baselined = false, lockedDispute }: SarifResultContext = {}) {
  const refuted = finding.refuted_by;
  const llmDisputed = refuted?.kind === "llm" || lockedDispute !== undefined;
  const decided = finding.status === "refuted" && refuted !== null && refuted.kind !== "llm";
  return {
    ruleId: finding.attack_class,
    level: LEVEL[finding.severity],
    partialFingerprints: {
      "redlineFindingId/v1": finding.finding_id,
      "redlineDedupKey/v1": finding.dedup_key,
    },
    // Always present: an empty list says "reviewed and not suppressed".
    suppressions: decided
      ? [suppression(`${refuted.kind} (${refuted.actor}): ${refuted.reason}`)]
      : baselined
        ? [suppression("Active unexpired entry in incremental audit baseline")]
        : ([] as SarifSuppression[]),
    properties: {
      severity: finding.severity,
      status: finding.status,
      refutedBy: refuted?.kind ?? null,
      llmDisputed,
      baselined,
    },
  };
}

const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;

function resultProblems(item: Record<string, unknown>, ruleIds: ReadonlySet<string>): string[] {
  const problems: string[] = [];
  if (typeof item.ruleId !== "string" || !ruleIds.has(item.ruleId)) {
    problems.push("ruleId must match a declared driver rule");
  }
  if (item.level !== "error" && item.level !== "warning" && item.level !== "note") {
    problems.push("level must be error, warning, or note");
  }
  const text = record(item.message)?.text;
  if (typeof text !== "string" || text.length === 0) problems.push("message.text is required");
  if (!Array.isArray(item.locations) || item.locations.length === 0) problems.push("locations must be non-empty");
  const fingerprints = item.partialFingerprints;
  if (fingerprints !== undefined && Object.values(record(fingerprints) ?? { invalid: null }).some((v) => typeof v !== "string")) {
    problems.push("partialFingerprints must map names to strings");
  }
  const suppressions = item.suppressions;
  if (suppressions === undefined) return problems;
  if (
    !Array.isArray(suppressions) ||
    suppressions.some((entry) => !["inSource", "external"].includes(record(entry)?.kind as string))
  ) {
    problems.push("suppressions[].kind must be inSource or external");
  } else if (suppressions.length > 0) {
    const properties = record(item.properties);
    if (properties?.refutedBy === "llm" && properties.baselined !== true) {
      problems.push("a finding that only a model disputed must never be suppressed");
    }
  }
  return problems;
}

/** Structural validator of SARIF 2.1.0 that needs no network access. */
export function validateSarif210(doc: unknown): { ok: boolean; problems: string[] } {
  const sarif = record(doc);
  if (sarif === undefined) return { ok: false, problems: ["SARIF document must be an object"] };
  const problems: string[] = [];
  if (sarif.version !== "2.1.0") problems.push("SARIF version must be 2.1.0");
  if (typeof sarif.$schema !== "string" || !sarif.$schema.includes("sarif")) {
    problems.push("SARIF $schema must reference a SARIF 2.1.0 schema URI");
  }
  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    problems.push("SARIF runs must be a non-empty array");
    return { ok: false, problems };
  }
  for (const [index, entry] of (sarif.runs as unknown[]).entries()) {
    const run = record(entry);
    if (run === undefined) {
      problems.push(`runs[${index}] must be an object`);
      continue;
    }
    const driver = record(record(run.tool)?.driver);
    if (typeof driver?.name !== "string" || driver.name.length === 0) {
      problems.push(`runs[${index}].tool.driver.name is required`);
    }
    if (!Array.isArray(driver?.rules)) problems.push(`runs[${index}].tool.driver.rules must be an array`);
    if (!Array.isArray(run.results)) {
      problems.push(`runs[${index}].results must be an array`);
      continue;
    }
    const rules = Array.isArray(driver?.rules) ? (driver.rules as unknown[]) : [];
    const ruleIds = new Set(rules.map((rule) => record(rule)?.id).filter((id): id is string => typeof id === "string"));
    for (const [at, result] of (run.results as unknown[]).entries()) {
      const item = record(result);
      const found = item === undefined ? ["must be an object"] : resultProblems(item, ruleIds);
      problems.push(...found.map((problem) => `runs[${index}].results[${at}].${problem}`));
    }
  }
  return { ok: problems.length === 0, problems };
}
