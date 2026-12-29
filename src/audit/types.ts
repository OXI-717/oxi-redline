import type { CoverageEntry, EvidenceRecord, Finding, GuaranteeLevel, LlmStatus, Severity } from "../contracts/index";
import type { SarifLead } from "../adapters/sast/types";
import type { ModelFamily, ModelProfile, PrivacyClass, RouterPolicy } from "../models/types";
import type { UntrustedEnvelope } from "../models/untrusted";

export type AuditPhaseName =
  | "threat-model"
  | "entry-point-pass"
  | "sast-leads"
  | "candidate-rules"
  | "independent-verification"
  | "gate-and-export";

export type AuditGateOutcome = "clean" | "blocking" | "review_failed" | "incomplete_coverage";

export interface AuditSourceFile {
  path: string;
  content: string;
}

export interface ThreatModelDocument {
  sourceRef: string;
  path: string;
  rawContent: string;
  allowedPublicRoutes: string[];
  protectedPrefixes: string[];
  criticalAssets: string[];
  trustBoundaries: string[];
  outOfScopePaths: string[];
  /**
   * Middleware/dependency names the base-branch threat model explicitly
   * declares as authentication guards (e.g. `requireAuth`). Route analysis
   * only accepts these plus the built-in allowlist as auth guards.
   */
  authGuardNames: string[];
}

export interface EntryPointRecord {
  file: string;
  line: number;
  framework: "express-like" | "fastapi-flask" | "django" | "go-http";
  method: string;
  routePath: string;
  hasAuthGuard: boolean;
  authGuardName: string | null;
  isPublicByThreatModel: boolean;
  rawSnippet: string;
}

export interface BaselineEntry {
  dedup_key: string;
  finding_id: string;
  attack_class: string;
  location: string;
  added_at: string;
  expires_at: string | null;
  reason: string;
}

export interface AuditBaseline {
  schema_version: "1.0.0";
  generated_at: string;
  entries: BaselineEntry[];
}

export interface BaselineDiff {
  newFindings: Finding[];
  baselinedFindings: Finding[];
  expiredWaiverFindings: Finding[];
  resolvedDedupKeys: string[];
}

export interface CandidateRejection {
  findingId: string;
  location: string;
  reason: string;
  /**
   * "hard": the pipeline could not honestly process the candidate (contract
   * violation, missing evidence, vague location) — the gate must never claim
   * clean while such rejections exist.
   * "out_of_scope": a policy filter (test/doc path, threat-model scope) —
   * acceptable to exclude without failing the run.
   */
  kind: "hard" | "out_of_scope";
}

export interface VerifierInvocation {
  finding: Finding;
  untrustedLead: UntrustedEnvelope;
  verifierModel: ModelProfile;
  threatModel: ThreatModelDocument | null;
}

export interface VerifierResponse {
  llmStatus: LlmStatus;
  /**
   * A verifier may confirm as "still_candidate" or dispute as "refuted".
   * It may NEVER set status to "reproduced" (only deterministic re-executor can).
   */
  verdict: "confirm_candidate" | "refuted" | "inconclusive";
  reason: string;
}

export type IndependentVerifierFn = (invocation: VerifierInvocation) => Promise<VerifierResponse>;

export interface AuditGateSummary {
  outcome: AuditGateOutcome;
  reasons: string[];
  blockingFindingIds: string[];
  llmDisputedBlockingIds: string[];
  coverageTotals: {
    pass: number;
    fail: number;
    no_data: number;
    not_supported: number;
  };
  reviewFailedSources: string[];
}

export interface SarifLog {
  $schema: string;
  version: "2.1.0";
  runs: SarifRun[];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: SarifRule[];
    };
  };
  invocations: {
    executionSuccessful: boolean;
    properties: {
      gateOutcome: AuditGateOutcome;
      coverageTotals: AuditGateSummary["coverageTotals"];
    };
  }[];
  results: SarifResult[];
}

export interface SarifRule {
  id: string;
  shortDescription: { text: string };
  defaultConfiguration: { level: "error" | "warning" | "note" };
  properties: {
    severity: Severity;
    tags: string[];
  };
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: { text: string };
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number };
    };
  }[];
  partialFingerprints: {
    "redlineFindingId/v1": string;
    "redlineDedupKey/v1": string;
  };
  /** Empty when the result is not suppressed. */
  suppressions: {
    kind: "inSource" | "external";
    status?: "accepted" | "underReview";
    justification: string;
  }[];
  properties: {
    severity: Severity;
    status: Finding["status"];
    evidence_ids: string[];
    refutedBy: NonNullable<Finding["refuted_by"]>["kind"] | null;
    llmDisputed: boolean;
    baselined: boolean;
    llmRefutationReason: string | null;
  };
}

export interface GeneratedPytestFile {
  filename: string;
  findingIds: string[];
  requiresHumanReview: true;
  prohibitsProductionSecrets: true;
  content: string;
}

export interface CodeAuditOptions {
  runId: string;
  asset: string;
  privacyClass: PrivacyClass;
  routerPolicy?: RouterPolicy;
  primaryAuditorFamily?: ModelFamily;
  files: readonly AuditSourceFile[];
  /** Base-branch threat model source (either explicit snapshot or git repo + baseRef). */
  threatModel?: {
    path: string;
    baseRef: string;
    repoDir?: string;
    /** Explicit base-branch content for offline/deterministic execution. */
    baseBranchContent?: string;
    /** Optional PR head content to detect unauthorized threat model weakening. */
    prHeadContent?: string;
  };
  /** Opengrep SARIF leads fed as untrusted hints into Phase 3. */
  opengrepLeads?: readonly SarifLead[];
  /** Pre-existing findings/evidence/coverage from SAST/config probes. */
  externalFindings?: readonly Finding[];
  externalEvidence?: readonly EvidenceRecord[];
  externalCoverage?: readonly CoverageEntry[];
  baseline?: AuditBaseline | null;
  /** Minimum severity that causes the gate to return "blocking" (default: "high"). */
  blockingSeverities?: readonly Severity[];
  /** Whether to require independent cross-family LLM verification when privacyClass !== "deterministic-only". */
  requireIndependentVerification?: boolean;
  verifier?: IndependentVerifierFn;
  includeTestFiles?: boolean;
  generatePytest?: boolean;
  /** Also generate pytest for unverified candidate findings (default: only reproduced + high/critical opt-in). */
  generatePytestForCandidates?: boolean;
  guaranteeLevel?: GuaranteeLevel;
  capturedAt?: string;
}

export interface CodeAuditReport {
  runId: string;
  phasesCompleted: AuditPhaseName[];
  threatModel: ThreatModelDocument | null;
  entryPoints: EntryPointRecord[];
  findings: Finding[];
  rejectedCandidates: CandidateRejection[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
  baselineDiff: BaselineDiff;
  gate: AuditGateSummary;
  sarif: SarifLog;
  pytestFiles: GeneratedPytestFile[];
}
