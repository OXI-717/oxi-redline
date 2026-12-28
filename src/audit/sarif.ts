import { sanitizeBeforeHash, type Finding, type Severity } from "../contracts/index";
import type { AuditGateSummary, BaselineDiff, SarifLog, SarifResult, SarifRule } from "./types";

/**
 * Official OASIS SARIF 2.1.0 schema URI hosted on raw.githubusercontent.com.
 */
export const SARIF_210_SCHEMA_URI =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
export const SARIF_TOOL_INFO_URI = "https://github.com/OXI-717/oxi-redline";

function severityToSarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function splitLocation(location: string): { uri: string; startLine: number } {
  const match = /^(.+):(\d+)(?:-\d+)?$/.exec(location);
  if (match) {
    return {
      uri: sanitizeBeforeHash(match[1]!).replace(/^\/+/, ""),
      startLine: Math.max(1, Number(match[2])),
    };
  }
  return {
    uri: sanitizeBeforeHash(location).replace(/^\/+/, "") || "unknown",
    startLine: 1,
  };
}

export interface ExportSarifOptions {
  toolVersion?: string;
  findings: readonly Finding[];
  baselineDiff: BaselineDiff;
  gate: AuditGateSummary;
  /** Model disputes by finding id that did not change the finding's verdict. */
  llmDisputes?: ReadonlyMap<string, string>;
}

/**
 * Exports audit findings to SARIF 2.1.0.
 *
 * Critical non-hiding invariant:
 * - A finding disputed by an LLM (`refuted_by.kind === "llm"`) is NEVER marked suppressed
 *   or omitted. It remains an active SARIF result with `properties.llmDisputed = true`.
 * - Only human/deterministic refutations or active unexpired baseline waivers receive
 *   explicit SARIF `suppressions[]` entries.
 */
export function exportSarif210(options: ExportSarifOptions): SarifLog {
  const baselinedIds = new Set(options.baselineDiff.baselinedFindings.map((f) => f.finding_id));
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of options.findings) {
    const level = severityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.attack_class)) {
      ruleMap.set(finding.attack_class, {
        id: finding.attack_class,
        shortDescription: { text: sanitizeBeforeHash(finding.title) },
        defaultConfiguration: { level },
        properties: {
          severity: finding.severity,
          tags: ["security", "oxi-redline", finding.attack_class],
        },
      });
    }

    const { uri, startLine } = splitLocation(finding.location);
    const lockedDispute = options.llmDisputes?.get(finding.finding_id);
    const llmRefuted = finding.refuted_by?.kind === "llm";
    const llmDisputed = llmRefuted || lockedDispute !== undefined;
    const disputeReason = llmRefuted ? (finding.refuted_by?.reason ?? "") : (lockedDispute ?? "");

    const suppressions: NonNullable<SarifResult["suppressions"]> = [];
    if (finding.status === "refuted" && finding.refuted_by && finding.refuted_by.kind !== "llm") {
      suppressions.push({
        kind: "external",
        status: "accepted",
        justification: sanitizeBeforeHash(`${finding.refuted_by.kind} (${finding.refuted_by.actor}): ${finding.refuted_by.reason}`),
      });
    } else if (baselinedIds.has(finding.finding_id)) {
      suppressions.push({
        kind: "external",
        status: "accepted",
        justification: "Active unexpired entry in incremental audit baseline",
      });
    }

    const result: SarifResult = {
      ruleId: finding.attack_class,
      level,
      message: {
        text: sanitizeBeforeHash(
          llmRefuted
            ? `${finding.title} [LLM disputed; remains visible pending human or deterministic verification]`
            : llmDisputed
              ? `${finding.title} [LLM disputed; the recorded verdict stands]`
              : finding.title,
        ),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine },
          },
        },
      ],
      partialFingerprints: {
        redlineFindingId: finding.finding_id,
        redlineDedupKey: finding.dedup_key,
      },
      ...(suppressions.length > 0 ? { suppressions } : {}),
      properties: {
        severity: finding.severity,
        status: finding.status,
        evidence_ids: [...finding.evidence_ids],
        llmDisputed,
        llmRefutationReason: llmDisputed ? sanitizeBeforeHash(disputeReason) : null,
      },
    };
    results.push(result);
  }

  return {
    $schema: SARIF_210_SCHEMA_URI,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "oxi-redline",
            version: options.toolVersion ?? "0.1.0",
            informationUri: SARIF_TOOL_INFO_URI,
            rules: [...ruleMap.values()],
          },
        },
        invocations: [
          {
            executionSuccessful: options.gate.outcome !== "review_failed",
            properties: {
              gateOutcome: options.gate.outcome,
              coverageTotals: options.gate.coverageTotals,
            },
          },
        ],
        results,
      },
    ],
  };
}

/** Structural validator verifying SARIF 2.1.0 compliance without external network calls. */
export function validateSarif210(doc: unknown): { ok: boolean; problems: string[] } {
  const problems: string[] = [];
  if (typeof doc !== "object" || doc === null) {
    return { ok: false, problems: ["SARIF document must be an object"] };
  }
  const sarif = doc as Record<string, unknown>;
  if (sarif.version !== "2.1.0") problems.push("SARIF version must be 2.1.0");
  if (typeof sarif.$schema !== "string" || !sarif.$schema.includes("sarif")) {
    problems.push("SARIF $schema must reference a SARIF 2.1.0 schema URI");
  }
  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    problems.push("SARIF runs must be a non-empty array");
    return { ok: false, problems };
  }

  for (const [idx, run] of (sarif.runs as unknown[]).entries()) {
    if (typeof run !== "object" || run === null) {
      problems.push(`runs[${idx}] must be an object`);
      continue;
    }
    const r = run as Record<string, unknown>;
    const driver = (r.tool as Record<string, unknown> | undefined)?.driver as Record<string, unknown> | undefined;
    if (!driver || typeof driver.name !== "string" || driver.name.length === 0) {
      problems.push(`runs[${idx}].tool.driver.name is required`);
    }
    if (!Array.isArray(driver?.rules)) {
      problems.push(`runs[${idx}].tool.driver.rules must be an array`);
    }
    if (!Array.isArray(r.results)) {
      problems.push(`runs[${idx}].results must be an array`);
      continue;
    }
    const ruleIds = new Set(
      (Array.isArray(driver?.rules) ? driver.rules : [])
        .map((rule) => (typeof rule === "object" && rule !== null ? (rule as Record<string, unknown>).id : null))
        .filter((id): id is string => typeof id === "string"),
    );

    for (const [rIdx, res] of (r.results as unknown[]).entries()) {
      if (typeof res !== "object" || res === null) {
        problems.push(`runs[${idx}].results[${rIdx}] must be an object`);
        continue;
      }
      const item = res as Record<string, unknown>;
      if (typeof item.ruleId !== "string" || !ruleIds.has(item.ruleId)) {
        problems.push(`runs[${idx}].results[${rIdx}].ruleId must match a declared driver rule`);
      }
      if (item.level !== "error" && item.level !== "warning" && item.level !== "note") {
        problems.push(`runs[${idx}].results[${rIdx}].level must be error, warning, or note`);
      }
      const msg = item.message as Record<string, unknown> | undefined;
      if (typeof msg?.text !== "string" || msg.text.length === 0) {
        problems.push(`runs[${idx}].results[${rIdx}].message.text is required`);
      }
      if (!Array.isArray(item.locations) || item.locations.length === 0) {
        problems.push(`runs[${idx}].results[${rIdx}].locations must be non-empty`);
      }
    }
  }

  return { ok: problems.length === 0, problems };
}
