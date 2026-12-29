import { sanitizeBeforeHash, type Finding } from "../contracts/index";
import { SARIF_210_SCHEMA_URI, SARIF_TOOL_INFO_URI, sarifResultCore } from "../orchestrator/sarif-core";
import type { AuditGateSummary, BaselineDiff, SarifLog, SarifResult, SarifRule } from "./types";

export { SARIF_210_SCHEMA_URI, SARIF_TOOL_INFO_URI, validateSarif210 } from "../orchestrator/sarif-core";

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
    const lockedDispute = options.llmDisputes?.get(finding.finding_id);
    const core = sarifResultCore(finding, { baselined: baselinedIds.has(finding.finding_id), lockedDispute });
    if (!ruleMap.has(core.ruleId)) {
      ruleMap.set(core.ruleId, {
        id: core.ruleId,
        shortDescription: { text: sanitizeBeforeHash(finding.title) },
        defaultConfiguration: { level: core.level },
        properties: { severity: finding.severity, tags: ["security", "oxi-redline", core.ruleId] },
      });
    }

    const { uri, startLine } = splitLocation(finding.location);
    const llmRefuted = finding.refuted_by?.kind === "llm";
    const { llmDisputed } = core.properties;
    const disputeReason = llmRefuted ? (finding.refuted_by?.reason ?? "") : (lockedDispute ?? "");

    results.push({
      ...core,
      message: {
        text: sanitizeBeforeHash(
          llmRefuted
            ? `${finding.title} [LLM disputed; remains visible pending human or deterministic verification]`
            : llmDisputed
              ? `${finding.title} [LLM disputed; the recorded verdict stands]`
              : finding.title,
        ),
      },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }],
      properties: {
        ...core.properties,
        evidence_ids: [...finding.evidence_ids],
        llmRefutationReason: llmDisputed ? sanitizeBeforeHash(disputeReason) : null,
      },
    });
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
