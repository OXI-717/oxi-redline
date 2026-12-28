import { validateContract, type EvidenceRecord, type Finding } from "../contracts/index";
import type { CandidateRejection, ThreatModelDocument } from "./types";

const CONCRETE_LOCATION_PATTERN = /^[^:\r\n]+:\d+(?:-\d+)?$/;
/**
 * Test/doc paths only count when the segment is a TOP-LEVEL directory
 * (`tests/…`, `docs/…`): a route in `src/api/docs/route.ts` is production
 * code that happens to sit in a folder named "docs" and must stay in scope.
 * `.test.`/`.spec.` suffixes apply at any depth.
 */
const TEST_OR_DOC_PATH_PATTERN = /^(?:__tests__|tests?|specs?|fixtures?|mocks?|docs?)\/|(?:^|\/)[^/\r\n]+\.(?:test|spec)\.[a-z0-9]+$/i;
/**
 * Attack classes whose findings must NEVER be dropped by the test/doc path
 * filter: leaked secrets are leaked wherever they live, and a tampered
 * threat model is precisely an attack on the audit itself.
 */
const PATH_FILTER_EXEMPT_ATTACK_CLASS_PATTERN = /^sast\/secret-|^audit\/threat-model-tampering$/;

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
 * - Filters TOP-LEVEL test/mock/doc paths (unless explicitly opted in, never for
 *   secrets and threat-model tampering) and base-branch out-of-scope paths.
 * - Deduplicates deterministically by `finding_id`, merging evidence IDs.
 * - Classifies every rejection: "hard" rejections (the pipeline could not
 *   honestly process the candidate) must fail the gate, never yield `clean`.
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
        kind: "hard",
      });
      continue;
    }

    if (!CONCRETE_LOCATION_PATTERN.test(candidate.location)) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate lacks a concrete file:line location",
        kind: "hard",
      });
      continue;
    }

    if (candidate.evidence_ids.length === 0) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate has zero supporting evidence records",
        kind: "hard",
      });
      continue;
    }

    const missingEvidence = candidate.evidence_ids.filter((id) => !storedIds.has(id));
    if (missingEvidence.length > 0) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: `candidate references unstored evidence id(s): ${missingEvidence.join(", ")}`,
        kind: "hard",
      });
      continue;
    }

    const filePath = candidate.location.split(":")[0] ?? candidate.location;
    const exemptFromPathFilter = PATH_FILTER_EXEMPT_ATTACK_CLASS_PATTERN.test(candidate.attack_class);
    if (
      !options.includeTestFiles &&
      !exemptFromPathFilter &&
      TEST_OR_DOC_PATH_PATTERN.test(filePath)
    ) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate targets top-level test/fixture/doc path outside production scope",
        kind: "out_of_scope",
      });
      continue;
    }

    if (isOutOfScope(candidate.location, options.threatModel)) {
      rejected.push({
        findingId: candidate.finding_id,
        location: candidate.location,
        reason: "candidate path is excluded by base-branch threat model",
        kind: "out_of_scope",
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
