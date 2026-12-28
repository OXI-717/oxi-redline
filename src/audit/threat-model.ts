import { execFile } from "node:child_process";
import { promisify } from "node:util";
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
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
} from "../contracts/index";
import type { ThreatModelDocument } from "./types";

const execFileAsync = promisify(execFile);

const SAFE_GIT_REF = /^[A-Za-z0-9._/~^-]+$/;
const SAFE_REPO_REL_PATH = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

export interface LoadThreatModelInput {
  runId: string;
  asset: string;
  path: string;
  baseRef: string;
  repoDir?: string;
  baseBranchContent?: string;
  prHeadContent?: string;
  guaranteeLevel?: GuaranteeLevel;
  capturedAt?: string;
}

export interface LoadThreatModelResult {
  document: ThreatModelDocument | null;
  findings: Finding[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
}

export function validateBaseRef(ref: string): void {
  if (!ref || ref.startsWith("-") || !SAFE_GIT_REF.test(ref) || ref.includes("..")) {
    throw new Error("threat model baseRef must be a valid single git ref without flags or ranges");
  }
}

export function validateThreatModelPath(relPath: string): string {
  const normalized = relPath.replaceAll("\\", "/").replace(/^\.\//, "");
  if (!normalized || normalized.startsWith("/") || normalized.includes("..") || !SAFE_REPO_REL_PATH.test(normalized)) {
    throw new Error("threat model path must be a safe repository-relative path");
  }
  return normalized;
}

function extractBulletList(content: string, exactHeadingPattern: RegExp): string[] {
  const lines = content.split(/\r?\n/);
  const items: string[] = [];
  let inSection = false;

  for (const line of lines) {
    const headingMatch = /^#{1,6}\s+(.+?)\s*:?\s*$/.exec(line.trim());
    if (headingMatch) {
      // Exact, anchored heading match only: "## Non-public routes" must NOT
      // satisfy the public-routes section (a heading that merely CONTAINS
      // "public routes" would silently reclassify restricted routes).
      inSection = exactHeadingPattern.test(headingMatch[1]!.trim());
      continue;
    }
    if (!inSection) continue;
    const bulletMatch = /^\s*[-*]\s+`?([^`\r\n]+?)`?\s*$/.exec(line);
    if (bulletMatch) {
      const value = bulletMatch[1]!.trim();
      // Sanitized at extraction: the lists are reported verbatim through
      // CodeAuditReport.threatModel and flow into the verifier prompt.
      if (value.length > 0) items.push(sanitizeBeforeHash(value));
    }
  }
  return items;
}

// Anchored, exact section headings (see extractBulletList).
const PUBLIC_ROUTES_HEADING = /^(allowed public routes?|public routes?|unauthenticated routes?)$/i;
const PROTECTED_HEADING = /^(protected (?:prefixes|routes?)|auth required(?: (?:prefixes|routes?))?)$/i;
const CRITICAL_ASSETS_HEADING = /^(critical assets?|sensitive assets?)$/i;
const TRUST_BOUNDARIES_HEADING = /^trust boundar(?:y|ies)$/i;
const OUT_OF_SCOPE_HEADING = /^(out of scope|excluded paths?)$/i;
const AUTH_GUARDS_HEADING = /^(auth (?:middlewares?|dependencies?|guards?))$/i;

export function parseThreatModelMarkdown(
  rawContent: string,
  baseRef: string,
  path: string,
): ThreatModelDocument {
  return {
    sourceRef: baseRef,
    path,
    // Sanitized at construction: the raw document is untrusted repository
    // content and is reported verbatim through CodeAuditReport.threatModel.
    rawContent: sanitizeBeforeHash(rawContent),
    allowedPublicRoutes: extractBulletList(rawContent, PUBLIC_ROUTES_HEADING),
    protectedPrefixes: extractBulletList(rawContent, PROTECTED_HEADING),
    criticalAssets: extractBulletList(rawContent, CRITICAL_ASSETS_HEADING),
    trustBoundaries: extractBulletList(rawContent, TRUST_BOUNDARIES_HEADING),
    outOfScopePaths: extractBulletList(rawContent, OUT_OF_SCOPE_HEADING),
    authGuardNames: extractBulletList(rawContent, AUTH_GUARDS_HEADING),
  };
}

/**
 * Reads a threat model strictly from the base branch (e.g. `origin/main`) so an
 * untrusted pull request cannot weaken trust boundaries or exempt its own routes.
 * If PR head modifies the threat model to relax rules, emits a tamper finding.
 */
export async function loadBaseBranchThreatModel(input: LoadThreatModelInput): Promise<LoadThreatModelResult> {
  const capturedAt = input.capturedAt ?? nowUtc();
  const guaranteeLevel = input.guaranteeLevel ?? "local-read-only";

  let relPath: string;
  try {
    validateBaseRef(input.baseRef);
    relPath = validateThreatModelPath(input.path);
  } catch (error) {
    return {
      document: null,
      findings: [],
      evidence: [],
      coverage: [
        parseContract("coverage-ledger", {
          schema_version: SCHEMA_VERSION,
          run_id: input.runId,
          source: "code-audit-threat-model",
          coverage_ref: "module:threat-model",
          status: "no_data",
          llm_status: null,
          guarantee_level: guaranteeLevel,
          reason: sanitizeField(error instanceof Error ? error.message : "invalid threat model reference", 2048),
          ts: capturedAt,
          evidence_id: null,
        }),
      ],
    };
  }

  let content: string | undefined = input.baseBranchContent;
  if (content === undefined) {
    if (!input.repoDir) {
      return {
        document: null,
        findings: [],
        evidence: [],
        coverage: [
          parseContract("coverage-ledger", {
            schema_version: SCHEMA_VERSION,
            run_id: input.runId,
            source: "code-audit-threat-model",
            coverage_ref: `file:${relPath}`,
            status: "no_data",
            llm_status: null,
            guarantee_level: guaranteeLevel,
            reason: "neither baseBranchContent nor repoDir was provided to load base-branch threat model",
            ts: capturedAt,
            evidence_id: null,
          }),
        ],
      };
    }

    try {
      const { stdout } = await execFileAsync("git", ["show", `${input.baseRef}:${relPath}`], {
        cwd: input.repoDir,
        maxBuffer: 2 * 1024 * 1024,
        timeout: 10_000,
      });
      content = stdout;
    } catch {
      return {
        document: null,
        findings: [],
        evidence: [],
        coverage: [
          parseContract("coverage-ledger", {
            schema_version: SCHEMA_VERSION,
            run_id: input.runId,
            source: "code-audit-threat-model",
            coverage_ref: `file:${relPath}`,
            status: "no_data",
            llm_status: null,
            guarantee_level: guaranteeLevel,
            reason: `threat model ${relPath} could not be read from base branch ${input.baseRef}`,
            ts: capturedAt,
            evidence_id: null,
          }),
        ],
      };
    }
  }

  const document = parseThreatModelMarkdown(content, input.baseRef, relPath);
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];

  if (input.prHeadContent !== undefined && input.prHeadContent.trim() !== content.trim()) {
    const prDoc = parseThreatModelMarkdown(input.prHeadContent, "PR_HEAD", relPath);
    // Compare ALL lists for weakening: making routes public, adding
    // exclusions, DROPPING any protected prefix, critical asset, or trust
    // boundary, and ADDING an auth-guard name (a merged `get_db` entry would
    // silently turn a database dependency into "authentication") are all
    // attacks on the security posture.
    const addedPublicRoutes = prDoc.allowedPublicRoutes.filter((r) => !document.allowedPublicRoutes.includes(r));
    const addedExclusions = prDoc.outOfScopePaths.filter((p) => !document.outOfScopePaths.includes(p));
    const droppedBoundaries = document.trustBoundaries.filter((b) => !prDoc.trustBoundaries.includes(b));
    const droppedProtectedPrefixes = document.protectedPrefixes.filter((p) => !prDoc.protectedPrefixes.includes(p));
    const droppedCriticalAssets = document.criticalAssets.filter((a) => !prDoc.criticalAssets.includes(a));
    const addedAuthGuardNames = prDoc.authGuardNames.filter((n) => !document.authGuardNames.includes(n));

    if (
      addedPublicRoutes.length > 0 ||
      addedExclusions.length > 0 ||
      droppedBoundaries.length > 0 ||
      droppedProtectedPrefixes.length > 0 ||
      droppedCriticalAssets.length > 0 ||
      addedAuthGuardNames.length > 0
    ) {
      const details = [
        addedPublicRoutes.length > 0 ? `added_public_routes=${addedPublicRoutes.join(",")}` : null,
        addedExclusions.length > 0 ? `added_exclusions=${addedExclusions.join(",")}` : null,
        droppedBoundaries.length > 0 ? `dropped_boundaries=${droppedBoundaries.join(",")}` : null,
        droppedProtectedPrefixes.length > 0 ? `dropped_protected_prefixes=${droppedProtectedPrefixes.join(",")}` : null,
        droppedCriticalAssets.length > 0 ? `dropped_critical_assets=${droppedCriticalAssets.join(",")}` : null,
        addedAuthGuardNames.length > 0 ? `added_auth_guard_names=${addedAuthGuardNames.join(",")}` : null,
      ]
        .filter((part): part is string => part !== null)
        .join("; ");

      const slice = prepareEvidence(
        `Base ref: ${input.baseRef}\nPath: ${relPath}\nAttempted weakening in PR head: ${details}`,
      );
      const evdId = `evd_${sha256Hex(`${input.runId}\nthreat-model-tamper\n${slice.redacted_sha256}`).slice(0, 24)}`;
      const evd = parseContract("evidence-record", {
        schema_version: SCHEMA_VERSION,
        evidence_id: evdId,
        run_id: input.runId,
        source_tool: "code-audit-threat-model",
        source_version: "0.1.0",
        environment_fingerprint: {
          tool_semver: "0.1.0",
          target_revision: input.baseRef,
          template_sha256: null,
          captured_on: capturedAt.slice(0, 10),
        },
        command_argv_sanitized: sanitizeArgv(["git", "show", `${input.baseRef}:${relPath}`]),
        slice_encoding: slice.slice_encoding,
        verbatim_slice: slice.verbatim_slice,
        slice_start: slice.slice_start,
        slice_end: slice.slice_end,
        full_artifact_ref: null,
        redacted_sha256: slice.redacted_sha256,
        raw_sha256: slice.raw_sha256,
        captured_at: capturedAt,
      });
      evidence.push(evd);

      const identity = findingIdentity({
        attack_class: "audit/threat-model-tampering",
        asset: input.asset,
        location: `${relPath}:1`,
        payload: details,
      });
      findings.push(
        parseContract("finding", {
          schema_version: SCHEMA_VERSION,
          finding_id: identity.finding_id,
          dedup_key: identity.dedup_key,
          run_id: input.runId,
          attack_class: identity.attack_class,
          asset: identity.asset,
          location: identity.location,
          normalized_payload: identity.normalized_payload,
          title: sanitizeField(`PR attempts to weaken base-branch threat model (${relPath})`, 256),
          severity: "high",
          status: "candidate",
          reproduced_by: null,
          refuted_by: null,
          evidence_ids: [evd.evidence_id],
          remediation:
            "Require security-owner approval for threat model changes; audit always evaluates against the base-branch threat model.",
          regression_test_ref: null,
          created_at: capturedAt,
          updated_at: capturedAt,
        }),
      );
    }
  }

  const coverage: CoverageEntry[] = [
    parseContract("coverage-ledger", {
      schema_version: SCHEMA_VERSION,
      run_id: input.runId,
      source: "code-audit-threat-model",
      coverage_ref: `file:${sanitizeBeforeHash(relPath)}`,
      status: findings.length > 0 ? "fail" : "pass",
      llm_status: null,
      guarantee_level: guaranteeLevel,
      reason: findings.length > 0 ? "PR head attempted to weaken base-branch threat model" : null,
      ts: capturedAt,
      evidence_id: evidence[0]?.evidence_id ?? null,
    }),
  ];

  return { document, findings, evidence, coverage };
}
