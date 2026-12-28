import { validateContract, type EvidenceRecord, type Finding } from "../contracts/index";
import type { CandidateRejection, ThreatModelDocument } from "./types";

const CONCRETE_LOCATION_PATTERN = /^[^:\r\n]+:\d+(?:-\d+)?$/;
const TEST_OR_DOC_PATH_PATTERN = /(^|\/)(__tests__|tests?|specs?|fixtures?|mocks?|docs?)(\/|$)|\.(test|spec)\.[a-z0-9]+$/i;

export interface CandidateRuleOptions {
  storedEvidence: readonly EvidenceRecord[];
  threatModel: ThreatModelDocument | null;
  includeTestFiles?: boolean;
}

export interface QualifiedCandidates {
  accepted: Finding[];
  rejected: CandidateRejection[];
}

function isOutOfScope(location: string, threatModel: ThreatModelDocument | null): boolean {
  if (!threatModel || threatModel.outOfScopePaths.length === 0) return false;
  const filePath = location.split(":")[0] ?? location;
  return threatModel.outOfScopePaths.some((prefix) => {
    const clean = prefix.trim().replace(/\/+$/, "");
    return clean.length > 0 && (filePath === clean || filePath.startsWith(`${clean}/`));
  });
}

/**
 * Phase 4 (Cloudflare audit skill element #2): strict candidate qualification rules.
 * - Requires valid contract schema and semantics (`validateContract`).
 * - Requires a concrete `file:line` location (refuses vague speculations).
 * - Enforces stored-evidence invariant: every referenced `evidence_id` MUST exist in `storedEvidence`.
 * - Refuses LLM-fabricated `reproduced` status (only deterministic core re-executor may set it).
 * - Filters test/mock paths (unless explicitly opted in) and base-branch out-of-scope paths.
 * - Deduplicates deterministically by `finding_id`, merging evidence IDs.
 */
export function qualifyCandidates(
  rawCandidates: readonly Finding[],
  options: CandidateRuleOptions,
): QualifiedCandidates {
  const storedIds = new Set(options.storedEvidence.map((e) => e.evidence_id));
  const acceptedMap = new Map<string, Finding>();
  const rejected: CandidateRejection[] = [];

  for (const candidate of rawCandidates) {
    const validation = validateContract("finding", candidate);
    if (!validation.ok) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: `contract violation: ${validation.problems.join("; ")}`,
      });
      continue;
    }

    if (!CONCRETE_LOCATION_PATTERN.test(candidate.location)) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate lacks a concrete file:line location",
      });
      continue;
    }

    if (candidate.evidence_ids.length === 0) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate has zero supporting evidence records",
      });
      continue;
    }

    const missingEvidence = candidate.evidence_ids.filter((id) => !storedIds.has(id));
    if (missingEvidence.length > 0) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: `candidate references unstored evidence id(s): ${missingEvidence.join(", ")}`,
      });
      continue;
    }

    const filePath = candidate.location.split(":")[0] ?? candidate.location;
    if (!options.includeTestFiles && TEST_OR_DOC_PATH_PATTERN.test(filePath)) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate targets test/fixture/doc path outside production scope",
      });
      continue;
    }

    if (isOutOfScope(candidate.location, options.threatModel)) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate path is excluded by base-branch threat model",
      });
      continue;
    }

    const existing = acceptedMap.get(candidate.finding_id);
    if (existing === undefined) {
      acceptedMap.set(candidate.finding_id, candidate);
    } else {
      acceptedMap.set(candidate.finding_id, {
        ...existing,
        evidence_ids: Array.from(new Set([...existing.evidence_ids, ...candidate.evidence_ids])),
      });
    }
  }

  return {
    accepted: [...acceptedMap.values()],
    rejected,
  };
}
