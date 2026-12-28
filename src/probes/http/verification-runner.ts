import {
  nowUtc,
  parseContract,
  sanitizeField,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
} from "../../contracts/index";
import { buildCoverageEntry } from "../../adapters/dast/records";
import { coverageRefForCheck, runProbeCheck } from "./checks/index";
import { buildProbeEvidence, collectProbeSecrets, PROBE_ENGINE_VERSION } from "./evidence";
import type { ProbeCheck, ProbeOutcome, ProbeVerdict } from "./types";

export const REEXECUTOR_VERSION = PROBE_ENGINE_VERSION;

export interface EvidenceSink {
  put(record: EvidenceRecord): Promise<void> | void;
  has?(evidenceId: string): boolean | Promise<boolean>;
}

export interface VerificationRunnerOptions {
  sink: EvidenceSink;
  clock?: () => string;
  version?: string;
  targetRevision?: string | null;
  guaranteeLevel?: GuaranteeLevel;
}

export interface VerificationResult {
  finding: Finding;
  evidence: EvidenceRecord | null;
  outcome: ProbeOutcome;
  coverage: CoverageEntry;
}

function laterTimestamp(now: string, floor: string): string {
  return now >= floor ? now : floor;
}

/**
 * Deterministic re-executor for HTTP probe candidates. Only a reproducible
 * criterion match sets `reproduced`; the sanitized evidence record is stored
 * before a finding may reference it.
 */
export class VerificationRunner {
  private readonly clock: () => string;
  private readonly version: string;

  constructor(private readonly options: VerificationRunnerOptions) {
    this.clock = options.clock ?? nowUtc;
    this.version = options.version ?? REEXECUTOR_VERSION;
  }

  async verify(runId: string, candidate: Finding, check: ProbeCheck): Promise<VerificationResult> {
    const finding = parseContract("finding", candidate);
    const outcome = await runProbeCheck(check);
    const capturedAt = this.clock();
    const evidence = buildProbeEvidence({
      runId,
      check,
      exchanges: outcome.exchanges,
      capturedAt,
      secrets: collectProbeSecrets(check),
      targetRevision: this.options.targetRevision ?? null,
      guaranteeLevel: this.options.guaranteeLevel,
    });

    let stored = true;
    try {
      await this.options.sink.put(evidence);
      if (this.options.sink.has !== undefined && !(await this.options.sink.has(evidence.evidence_id))) {
        stored = false;
      }
    } catch {
      stored = false;
    }

    if (!stored) {
      const now = this.clock();
      const blockedFinding = parseContract("finding", {
        ...finding,
        status: "blocked",
        reproduced_by: null,
        refuted_by: null,
        updated_at: laterTimestamp(now, finding.created_at),
      });
      const coverage = buildCoverageEntry({
        runId,
        source: "probe-engine",
        coverageRef: coverageRefForCheck(check),
        status: "no_data",
        reason: "the evidence record could not be stored",
        evidenceId: null,
        guaranteeLevel: this.options.guaranteeLevel ?? "none",
        ts: now,
      });
      return {
        finding: blockedFinding,
        evidence: null,
        outcome: {
          ...outcome,
          verdict: "blocked",
          reason: "the evidence record could not be stored",
        },
        coverage,
      };
    }

    const now = this.clock();
    const updatedAt = laterTimestamp(now, finding.created_at);
    const reason = sanitizeField(outcome.reason, 4096) || "deterministic check finished";
    const evidenceIds = [...new Set([...finding.evidence_ids, evidence.evidence_id])];
    let updated: Finding;
    let coverageStatus: "pass" | "fail" | "no_data";
    let coverageReason: string | null;
    switch (outcome.verdict) {
      case "reproduced":
        updated = parseContract("finding", {
          ...finding,
          status: "reproduced",
          reproduced_by: {
            kind: "deterministic_reexecutor",
            version: this.version,
            evidence_id: evidence.evidence_id,
            ts: now,
          },
          refuted_by: null,
          evidence_ids: evidenceIds,
          updated_at: updatedAt,
        });
        coverageStatus = "fail";
        coverageReason = reason;
        break;
      case "refuted":
        updated = parseContract("finding", {
          ...finding,
          status: "refuted",
          reproduced_by: null,
          refuted_by: {
            kind: "deterministic_check",
            actor: "probe-engine",
            reason,
            ts: now,
          },
          evidence_ids: evidenceIds,
          updated_at: updatedAt,
        });
        coverageStatus = "pass";
        coverageReason = null;
        break;
      case "blocked":
        updated = parseContract("finding", {
          ...finding,
          status: "blocked",
          reproduced_by: null,
          refuted_by: null,
          evidence_ids: evidenceIds,
          updated_at: updatedAt,
        });
        coverageStatus = "no_data";
        coverageReason = reason;
        break;
    }
    const coverage = buildCoverageEntry({
      runId,
      source: "probe-engine",
      coverageRef: coverageRefForCheck(check),
      status: coverageStatus,
      reason: coverageReason,
      evidenceId: evidence.evidence_id,
      guaranteeLevel: this.options.guaranteeLevel ?? "none",
      ts: now,
    });
    return { finding: updated, evidence, outcome, coverage };
  }
}

export type { ProbeVerdict };
