import {
  nowUtc,
  parseContract,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
} from "../../contracts/index";
import { buildCoverageEntry } from "../../adapters/dast/records";
import { coverageRefForCheck, runProbeCheck } from "./checks/index";
import { bindCandidate } from "./binding";
import { completionLine, completionMarker } from "./completion";
import {
  buildProbeEvidence,
  collectProbeSecrets,
  formatExchanges,
  PROBE_ENGINE_VERSION,
  sanitizeProbeText,
} from "./evidence";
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
  /** Present when a change made by the check could not be undone. */
  cleanupCoverage: CoverageEntry | null;
  /** Set when the check ran to `reproduced` or `refuted` and its evidence is stored. */
  completionMarker: string | null;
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
    // Refuse before the first request: a check may only judge its own candidate.
    bindCandidate(runId, finding, check);
    let outcome = await runProbeCheck(check);
    if (outcome.verdict === "reproduced" && outcome.control?.passed !== true) {
      const why = outcome.control?.detail ?? "no control was run";
      outcome = { ...outcome, verdict: "blocked", reason: `negative control failed: ${why}` };
    }
    const capturedAt = this.clock();
    const notRestored = outcome.cleanup?.attempted === true && !outcome.cleanup.restored ? outcome.cleanup : null;
    const cleanupNote =
      notRestored === null
        ? null
        : `CLEANUP FAILED: ${notRestored.detail ?? "not restored"}; the target may still hold the changed state`;
    const secrets = collectProbeSecrets(check);
    const completion =
      outcome.verdict === "blocked"
        ? null
        : {
            runId,
            findingId: finding.finding_id,
            verdict: outcome.verdict,
            check: check.kind,
            transcript: sha256Hex(sanitizeProbeText(formatExchanges(outcome.exchanges), secrets)),
          };
    const evidence = buildProbeEvidence({
      runId,
      check,
      exchanges: outcome.exchanges,
      capturedAt,
      secrets,
      targetRevision: this.options.targetRevision ?? null,
      guaranteeLevel: this.options.guaranteeLevel,
      notes: [
        ...(cleanupNote === null ? [] : [cleanupNote]),
        ...(completion === null ? [] : [completionLine(completion)]),
      ],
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

    // A change known to have been applied is a failure; an unconfirmed one is unknown.
    const { confirmed, blockStatus } = outcome.details;
    const changeApplied = confirmed === true || (typeof blockStatus === "number" && blockStatus >= 200 && blockStatus < 300);
    const cleanupEntry = (evidenceId: string | null): CoverageEntry | null =>
      cleanupNote === null
        ? null
        : buildCoverageEntry({
            runId,
            source: "probe-engine",
            coverageRef: `${coverageRefForCheck(check)}#cleanup`,
            status: changeApplied ? "fail" : "no_data",
            reason: cleanupNote,
            evidenceId,
            guaranteeLevel: this.options.guaranteeLevel ?? "none",
            ts: this.clock(),
          });
    // An earlier reproduction or refutation is never erased by a weaker result.
    const settled = finding.status === "reproduced" || finding.status === "refuted";

    if (!stored) {
      const now = this.clock();
      const blockedFinding = settled
        ? finding
        : parseContract("finding", {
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
        cleanupCoverage: cleanupEntry(null),
        completionMarker: null,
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
        if (finding.status === "reproduced") {
          updated = parseContract("finding", { ...finding, evidence_ids: evidenceIds, updated_at: updatedAt });
          coverageStatus = "no_data";
          coverageReason = `this check did not reproduce an earlier reproduced finding, which is kept: ${reason}`;
          break;
        }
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
          ...(settled ? {} : { status: "blocked", reproduced_by: null, refuted_by: null }),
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
    return {
      finding: updated,
      evidence,
      outcome,
      coverage,
      cleanupCoverage: cleanupEntry(evidence.evidence_id),
      completionMarker: completion === null ? null : completionMarker(completion),
    };
  }
}

export type { ProbeVerdict };
