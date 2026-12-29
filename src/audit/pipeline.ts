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
  type Severity,
} from "../contracts/index";
import {
  ModelRouter,
  classifyLlmOutcome,
  llmOutcomeToCoverageEntry,
  wrapUntrustedScannerOutput,
} from "../models/index";
import { neutralizeModelTokens } from "../orchestrator/neutralize";
import { diffAgainstBaseline } from "./baseline";
import { qualifyCandidates } from "./candidates";
import { isSupportedSourceFile, runEntryPointPass } from "./entry-points";
import { generateNegativePytestSuite } from "./pytest-generator";
import { exportSarif210 } from "./sarif";
import { loadBaseBranchThreatModel } from "./threat-model";
import type {
  AuditGateOutcome,
  AuditGateSummary,
  AuditPhaseName,
  CandidateRejection,
  CodeAuditOptions,
  CodeAuditReport,
  ThreatModelDocument,
} from "./types";

const DEFAULT_BLOCKING_SEVERITIES: readonly Severity[] = ["critical", "high"];
/** Format and default-ignorable characters: zero-width, soft hyphen, byte order mark, word joiner. */
const INVISIBLE_CHARACTERS = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
// A minified line can be far longer than the contract allows for one payload.
const MAX_LEAD_SNIPPET_CHARACTERS = 4096;
const MAX_LEAD_MESSAGE_CHARACTERS = 2048;
const MAX_LEAD_PAYLOAD_CHARACTERS = 8192;

function convertSarifLeadsToCandidates(
  options: CodeAuditOptions,
  capturedAt: string,
): { findings: Finding[]; evidence: EvidenceRecord[]; failed: number } {
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  let failed = 0;

  const convert = (lead: NonNullable<CodeAuditOptions["opengrepLeads"]>[number]): void => {
    const message = sanitizeField(lead.message, MAX_LEAD_MESSAGE_CHARACTERS);
    const snippet = lead.snippet ? sanitizeField(lead.snippet, MAX_LEAD_SNIPPET_CHARACTERS) : "";
    const rawBody = [
      `opengrep_rule: ${lead.ruleId}`,
      `location: ${lead.file}:${lead.startLine}-${lead.endLine}`,
      lead.cwe ? `cwe: ${lead.cwe}` : null,
      `message: ${message}`,
      snippet ? `snippet:\n${snippet}` : null,
    ]
      .filter((line): line is string => line !== null)
      .join("\n");

    const slice = prepareEvidence(rawBody);
    const evdId = `evd_${sha256Hex(`${options.runId}\nopengrep-lead\n${lead.file}:${lead.startLine}\n${slice.redacted_sha256}`).slice(0, 24)}`;
    const evd = parseContract("evidence-record", {
      schema_version: SCHEMA_VERSION,
      evidence_id: evdId,
      run_id: options.runId,
      source_tool: "opengrep",
      source_version: "2.2.0",
      environment_fingerprint: {
        tool_semver: "2.2.0",
        target_revision: options.threatModel?.baseRef ?? null,
        template_sha256: null,
        captured_on: capturedAt.slice(0, 10),
      },
      command_argv_sanitized: sanitizeArgv(["opengrep", "scan", "--enable-interfile", "--sarif"]),
      slice_encoding: slice.slice_encoding,
      verbatim_slice: slice.verbatim_slice,
      slice_start: slice.slice_start,
      slice_end: slice.slice_end,
      full_artifact_ref: null,
      redacted_sha256: slice.redacted_sha256,
      raw_sha256: slice.raw_sha256,
      captured_at: capturedAt,
    });

    const attackClass = `sast/${lead.ruleId.toLowerCase().replace(/[^a-z0-9._/-]+/g, "-")}`.slice(0, 128);
    const identity = findingIdentity({
      attack_class: attackClass,
      asset: options.asset,
      location: `${lead.file}:${lead.startLine}`,
      payload: sanitizeField(`${lead.ruleId}: ${snippet || message}`, MAX_LEAD_PAYLOAD_CHARACTERS),
    });

    findings.push(
      parseContract("finding", {
        schema_version: SCHEMA_VERSION,
        finding_id: identity.finding_id,
        dedup_key: identity.dedup_key,
        run_id: options.runId,
        attack_class: identity.attack_class,
        asset: identity.asset,
        location: identity.location,
        normalized_payload: identity.normalized_payload,
        title: sanitizeField(`[SARIF Lead:${lead.ruleId}] ${message}`, 256),
        severity: lead.severity,
        status: "candidate",
        reproduced_by: null,
        refuted_by: null,
        evidence_ids: [evd.evidence_id],
        remediation: sanitizeField(
          `Address static analysis lead ${lead.ruleId}${lead.cwe ? ` (${lead.cwe})` : ""} and add regression tests.`,
          16_384,
        ),
        regression_test_ref: null,
        created_at: capturedAt,
        updated_at: capturedAt,
      }),
    );
    // Stored only together with its finding, so a refused lead leaves nothing behind.
    evidence.push(evd);
  };

  for (const lead of options.opengrepLeads ?? []) {
    try {
      convert(lead);
    } catch {
      failed += 1;
    }
  }

  return { findings, evidence, failed };
}

function evaluateAuditGate(
  activeFindings: readonly Finding[],
  coverage: readonly CoverageEntry[],
  blockingSeverities: ReadonlySet<Severity>,
  hardRejections: readonly CandidateRejection[],
  baselineDiffBaselined: readonly Finding[],
): AuditGateSummary {
  const coverageTotals = { pass: 0, fail: 0, no_data: 0, not_supported: 0 };
  const reviewFailedSources: string[] = [];

  for (const entry of coverage) {
    coverageTotals[entry.status] += 1;
    if (entry.llm_status !== null && entry.llm_status !== "OK") {
      reviewFailedSources.push(`${entry.source}:${entry.coverage_ref}:${entry.llm_status}`);
    }
  }

  // Candidates the pipeline could not honestly process (contract violation,
  // missing evidence, vague location) must fail the run: reporting `clean`
  // while silently dropping them would hide findings.
  for (const rejection of hardRejections) {
    reviewFailedSources.push(`candidate-rules:${rejection.findingId}:${rejection.reason}`);
  }

  // Critical invariant: LLM refutation NEVER removes a finding from blocking consideration!
  // Only human or deterministic_check refutations can clear a finding.
  const blockingFindings = activeFindings.filter((f) => {
    if (!blockingSeverities.has(f.severity)) return false;
    if (f.status === "refuted" && f.refuted_by && f.refuted_by.kind !== "llm") {
      return false;
    }
    return true;
  });

  // A `fail` coverage entry is only "explained" when an active or baselined
  // finding carries the same evidence: a rejected candidate's leftover fail
  // entries (or external fail coverage nobody accounts for) must never let
  // the gate claim clean.
  const evidenceKnown = new Set<string>();
  for (const f of [...activeFindings, ...baselineDiffBaselined]) {
    for (const id of f.evidence_ids) evidenceKnown.add(id);
  }
  const unexplainedFailures = coverage.filter(
    (entry) => entry.status === "fail" && (entry.evidence_id === null || !evidenceKnown.has(entry.evidence_id)),
  );

  const blockingFindingIds = blockingFindings.map((f) => f.finding_id);
  const llmDisputedBlockingIds = blockingFindings
    .filter((f) => f.refuted_by?.kind === "llm")
    .map((f) => f.finding_id);

  const reasons: string[] = [];
  let outcome: AuditGateOutcome;

  if (reviewFailedSources.length > 0) {
    outcome = "review_failed";
    reasons.push(`independent review failed or returned non-OK LLM status (${reviewFailedSources.join(", ")})`);
    if (blockingFindingIds.length > 0) {
      reasons.push(`${blockingFindingIds.length} blocking finding(s) also present`);
    }
  } else if (blockingFindingIds.length > 0) {
    outcome = "blocking";
    reasons.push(`${blockingFindingIds.length} unbaselined blocking finding(s) detected`);
    if (llmDisputedBlockingIds.length > 0) {
      reasons.push(
        `${llmDisputedBlockingIds.length} finding(s) disputed by LLM alone remain blocking pending human or deterministic verification`,
      );
    }
  } else if (unexplainedFailures.length > 0) {
    // Coverage says something failed, yet no active or baselined finding
    // explains those failures: the run cannot be certified clean.
    outcome = "review_failed";
    reasons.push(
      `${unexplainedFailures.length} failed coverage check(s) have no finding (active or baselined) to explain them`,
    );
  } else if (coverage.length === 0 || coverageTotals.no_data > 0 || coverageTotals.not_supported > 0) {
    outcome = "incomplete_coverage";
    reasons.push(
      coverage.length === 0
        ? "coverage ledger is empty; clean cannot be claimed without coverage"
        : `coverage incomplete (no_data=${coverageTotals.no_data}, not_supported=${coverageTotals.not_supported})`,
    );
  } else {
    outcome = "clean";
    reasons.push(`all ${coverageTotals.pass} coverage check(s) passed with zero blocking findings`);
  }

  return {
    outcome,
    reasons,
    blockingFindingIds,
    llmDisputedBlockingIds,
    coverageTotals,
    reviewFailedSources,
  };
}

/**
 * Executes the 6-phase defensive `code-audit` workflow:
 * 1. `threat-model`: read threat model strictly from base branch and detect PR head tampering.
 * 2. `entry-point-pass`: enumerate routes and catch unauthenticated entry points (auth bypass).
 * 3. `sast-leads`: ingest Opengrep SARIF leads and external SAST/config findings.
 * 4. `candidate-rules`: enforce strict candidate qualification, evidence existence, and deduplication.
 * 5. `independent-verification`: route cross-family verifier via fail-closed `ModelRouter` (LLM refutation never hides findings).
 * 6. `gate-and-export`: diff incremental baseline, compute 4-way gate, export SARIF 2.1.0 and optional negative pytest suite.
 */
export async function runCodeAudit(options: CodeAuditOptions): Promise<CodeAuditReport> {
  const capturedAt = options.capturedAt ?? nowUtc();
  const guaranteeLevel: GuaranteeLevel = options.guaranteeLevel ?? "local-read-only";
  const phasesCompleted: AuditPhaseName[] = [];

  const allRawFindings: Finding[] = [...(options.externalFindings ?? [])];
  const evidenceMap = new Map<string, EvidenceRecord>();
  for (const evd of options.externalEvidence ?? []) {
    evidenceMap.set(evd.evidence_id, evd);
  }
  const allCoverage: CoverageEntry[] = [...(options.externalCoverage ?? [])];

  // Phase 1: Threat model from base branch
  let threatModel: ThreatModelDocument | null = null;
  if (options.threatModel) {
    const tmResult = await loadBaseBranchThreatModel({
      runId: options.runId,
      asset: options.asset,
      path: options.threatModel.path,
      baseRef: options.threatModel.baseRef,
      repoDir: options.threatModel.repoDir,
      baseBranchContent: options.threatModel.baseBranchContent,
      prHeadContent: options.threatModel.prHeadContent,
      guaranteeLevel,
      capturedAt,
    });
    threatModel = tmResult.document;
    allRawFindings.push(...tmResult.findings);
    for (const evd of tmResult.evidence) evidenceMap.set(evd.evidence_id, evd);
    allCoverage.push(...tmResult.coverage);
  }
  phasesCompleted.push("threat-model");

  // Phase 2: Dedicated entry-point pass against auth bypass
  const entryPass = runEntryPointPass({
    runId: options.runId,
    asset: options.asset,
    files: options.files,
    threatModel,
    guaranteeLevel,
    capturedAt,
  });
  allRawFindings.push(...entryPass.findings);
  for (const evd of entryPass.evidence) evidenceMap.set(evd.evidence_id, evd);
  allCoverage.push(...entryPass.coverage);

  // Record honest per-file coverage: a file only earns "pass" when the
  // deterministic analyzer actually processed it. Unsupported languages and
  // route constructs we cannot fully evaluate are "not_supported", never
  // "pass".
  for (const file of options.files) {
    const norm = sanitizeBeforeHash(file.path).replace(/^\/+/, "");
    const supported = isSupportedSourceFile(file.path);
    const unrecognized = entryPass.unrecognizedFiles.includes(file.path);
    allCoverage.push(
      parseContract("coverage-ledger", {
        schema_version: SCHEMA_VERSION,
        run_id: options.runId,
        source: "code-audit-files",
        coverage_ref: `file:${norm}`,
        status: supported && !unrecognized ? "pass" : "not_supported",
        llm_status: null,
        guarantee_level: guaranteeLevel,
        reason: supported
          ? unrecognized
            ? "file registers HTTP routes via constructs the analyzer cannot fully evaluate"
            : null
          : "file language is not supported by the deterministic entry-point analyzer",
        ts: capturedAt,
        evidence_id: null,
      }),
    );
  }
  phasesCompleted.push("entry-point-pass");

  // Phase 3: Ingest Opengrep SARIF leads
  const sarifConverted = convertSarifLeadsToCandidates(options, capturedAt);
  allRawFindings.push(...sarifConverted.findings);
  for (const evd of sarifConverted.evidence) evidenceMap.set(evd.evidence_id, evd);
  phasesCompleted.push("sast-leads");

  // Phase 4: Strict candidate qualification rules
  const qualified = qualifyCandidates(allRawFindings, {
    storedEvidence: [...evidenceMap.values()],
    threatModel,
    includeTestFiles: options.includeTestFiles,
  });
  let verifiedFindings: Finding[] = qualified.accepted;
  /** Disputes of findings whose verdict a model may not change. */
  const llmDisputes = new Map<string, string>();
  phasesCompleted.push("candidate-rules");

  // Lead coverage is recorded after qualification: a `fail` needs a finding that explains it.
  const leadCount = options.opengrepLeads?.length ?? 0;
  if (leadCount > 0) {
    const leadEvidence = new Set(sarifConverted.evidence.map((evd) => evd.evidence_id));
    const acceptedEvidence = qualified.accepted
      .flatMap((finding) => finding.evidence_ids)
      .filter((id) => leadEvidence.has(id));
    const leadIds = new Set(sarifConverted.findings.map((finding) => finding.finding_id));
    const unprocessed = qualified.rejected.filter((r) => r.kind === "hard" && leadIds.has(r.findingId)).length;
    const leadCoverage = (ref: string, status: "pass" | "fail" | "no_data", reason: string, evidenceId: string | null) =>
      parseContract("coverage-ledger", {
        schema_version: SCHEMA_VERSION,
        run_id: options.runId,
        source: "code-audit-sast-leads",
        coverage_ref: ref,
        status,
        llm_status: null,
        guarantee_level: guaranteeLevel,
        reason,
        ts: capturedAt,
        evidence_id: evidenceId,
      });
    if (acceptedEvidence.length > 0) {
      allCoverage.push(
        leadCoverage(
          "module:opengrep-sarif-leads",
          "fail",
          `ingested ${leadCount} Opengrep SARIF lead(s); ${new Set(acceptedEvidence).size} kept for review`,
          acceptedEvidence[0]!,
        ),
      );
    } else if (sarifConverted.failed === 0 && unprocessed === 0) {
      allCoverage.push(
        leadCoverage(
          "module:opengrep-sarif-leads",
          "pass",
          `all ${leadCount} Opengrep SARIF lead(s) were excluded by the candidate rules`,
          null,
        ),
      );
    }
    if (sarifConverted.failed > 0 || unprocessed > 0) {
      allCoverage.push(
        leadCoverage(
          "module:opengrep-sarif-leads/unprocessed",
          "no_data",
          `${sarifConverted.failed + unprocessed} Opengrep SARIF lead(s) could not be processed`,
          null,
        ),
      );
    }
  }

  // Phase 5: Independent cross-family verification (when enabled & allowed by privacy class)
  const shouldVerify =
    verifiedFindings.length > 0 &&
    (options.verifier !== undefined || options.requireIndependentVerification === true);

  if (shouldVerify) {
    if (options.privacyClass === "deterministic-only") {
      // Deterministic-only never invokes LLMs; record honest coverage note if an LLM verifier was demanded.
      if (options.requireIndependentVerification) {
        allCoverage.push(
          parseContract("coverage-ledger", {
            schema_version: SCHEMA_VERSION,
            run_id: options.runId,
            source: "code-audit-verifier",
            coverage_ref: "module:independent-verifier",
            status: "not_supported",
            llm_status: null,
            guarantee_level: guaranteeLevel,
            reason: "privacy_class deterministic-only prohibits LLM verification",
            ts: capturedAt,
            evidence_id: null,
          }),
        );
      }
    } else {
      const router = new ModelRouter(options.routerPolicy ?? { zdrAllowlistHosts: [] });
      const primaryFamily = options.primaryAuditorFamily ?? "glm";
      const verifierRoute = router.selectVerifier(primaryFamily, {
        privacyClass: options.privacyClass,
      });

      if (!verifierRoute.admitted || !verifierRoute.selectedModel) {
        allCoverage.push(
          llmOutcomeToCoverageEntry({
            runId: options.runId,
            source: "code-audit-verifier",
            coverageRef: "module:independent-verifier",
            classification: classifyLlmOutcome({ executionError: true }),
            guaranteeLevel,
            ts: capturedAt,
          }),
        );
      } else if (!options.verifier) {
        allCoverage.push(
          parseContract("coverage-ledger", {
            schema_version: SCHEMA_VERSION,
            run_id: options.runId,
            source: "code-audit-verifier",
            coverage_ref: "module:independent-verifier",
            status: "no_data",
            llm_status: null,
            guarantee_level: guaranteeLevel,
            reason: "independent verifier callback was not configured",
            ts: capturedAt,
            evidence_id: null,
          }),
        );
      } else {
        const updatedFindings: Finding[] = [];
        const model = verifierRoute.selectedModel;

        for (const finding of verifiedFindings) {
          const evdTexts = finding.evidence_ids
            .map((id) => evidenceMap.get(id)?.verbatim_slice ?? "")
            .filter(Boolean)
            .join("\n---\n");

          // Invisible characters go first: `[IN\u200bST]` is a control token once they are gone.
          const visible =
            `Title: ${finding.title}\nLocation: ${finding.location}\nPayload: ${finding.normalized_payload}\nEvidence:\n${evdTexts}`.replace(
              INVISIBLE_CHARACTERS,
              "",
            );
          const untrustedLead = wrapUntrustedScannerOutput(
            neutralizeModelTokens(visible),
            `finding:${finding.attack_class}`,
          );

          try {
            const response = await options.verifier({
              finding,
              untrustedLead,
              verifierModel: model,
              threatModel,
            });

            if (response.llmStatus !== "OK") {
              allCoverage.push(
                parseContract("coverage-ledger", {
                  schema_version: SCHEMA_VERSION,
                  run_id: options.runId,
                  source: "code-audit-verifier",
                  coverage_ref: `module:verify-${finding.finding_id.slice(0, 12)}`,
                  status: response.llmStatus === "SCOPE_VIOLATION" ? "fail" : "no_data",
                  llm_status: response.llmStatus,
                  guarantee_level: guaranteeLevel,
                  reason: sanitizeField(
                    response.reason || `independent verifier returned ${response.llmStatus}`,
                    2048,
                  ),
                  ts: capturedAt,
                  evidence_id: finding.evidence_ids[0] ?? null,
                }),
              );
              updatedFindings.push(finding);
              continue;
            }

            const disputed = response.verdict === "refuted";
            // Only the re-executor or a human set these verdicts; a model may not undo them.
            const locked =
              finding.status === "reproduced" ||
              finding.reproduced_by !== null ||
              (finding.refuted_by !== null && finding.refuted_by.kind !== "llm");
            const disputeReason = sanitizeField(response.reason || "disputed by independent LLM verifier", 1024);
            const gap = untrustedLead.truncated
              ? "the evidence was truncated before the independent verifier reviewed it"
              : disputed || response.verdict === "confirm_candidate"
                ? null
                : sanitizeField(`independent verifier was inconclusive: ${response.reason}`, 2048);
            const note =
              disputed && locked
                ? sanitizeField(`disputed by the verifier, the recorded verdict stands: ${disputeReason}`, 2048)
                : null;
            allCoverage.push(
              parseContract("coverage-ledger", {
                schema_version: SCHEMA_VERSION,
                run_id: options.runId,
                source: "code-audit-verifier",
                coverage_ref: `module:verify-${finding.finding_id.slice(0, 12)}`,
                status: gap === null ? "pass" : "no_data",
                llm_status: "OK",
                guarantee_level: guaranteeLevel,
                reason: gap ?? note,
                ts: capturedAt,
                evidence_id: finding.evidence_ids[0] ?? null,
              }),
            );

            if (disputed && locked) {
              llmDisputes.set(finding.finding_id, disputeReason);
              updatedFindings.push(finding);
            } else if (disputed) {
              // LLM may dispute a finding, NEVER hide it and NEVER drop it from the report.
              updatedFindings.push(
                parseContract("finding", {
                  ...finding,
                  status: "refuted",
                  reproduced_by: null,
                  refuted_by: {
                    kind: "llm",
                    actor: model.id,
                    reason: sanitizeField(response.reason || "disputed by independent LLM verifier", 4096),
                    ts: capturedAt,
                  },
                  updated_at: capturedAt,
                }),
              );
            } else {
              updatedFindings.push(finding);
            }
          } catch (error) {
            allCoverage.push(
              llmOutcomeToCoverageEntry({
                runId: options.runId,
                source: "code-audit-verifier",
                coverageRef: `module:verify-${finding.finding_id.slice(0, 12)}`,
                classification: {
                  llmStatus: "INFRA",
                  coverageStatus: "no_data",
                  reason: sanitizeField(error instanceof Error ? error.message : "verifier threw unexpected error", 512),
                },
                guaranteeLevel,
                evidenceId: finding.evidence_ids[0] ?? null,
                ts: capturedAt,
              }),
            );
            updatedFindings.push(finding);
          }
        }
        verifiedFindings = updatedFindings;
      }
    }
  }
  phasesCompleted.push("independent-verification");

  // Phase 6: Incremental baseline diff, 4-outcome gate, SARIF 2.1.0, and negative pytest suite
  const baselineDiff = diffAgainstBaseline(verifiedFindings, options.baseline, capturedAt);
  const activeFindings = [...baselineDiff.newFindings, ...baselineDiff.expiredWaiverFindings];
  const blockingSet = new Set<Severity>(options.blockingSeverities ?? DEFAULT_BLOCKING_SEVERITIES);

  const gate = evaluateAuditGate(
    activeFindings,
    allCoverage,
    blockingSet,
    qualified.rejected.filter((r) => r.kind === "hard"),
    baselineDiff.baselinedFindings,
  );
  const sarif = exportSarif210({
    llmDisputes,
    findings: verifiedFindings,
    baselineDiff,
    gate,
  });

  const pytestFiles = options.generatePytest
    ? generateNegativePytestSuite(verifiedFindings, {
        includeCandidates: options.generatePytestForCandidates,
      })
    : [];

  phasesCompleted.push("gate-and-export");

  return {
    runId: options.runId,
    phasesCompleted,
    threatModel,
    entryPoints: entryPass.entryPoints,
    findings: verifiedFindings,
    rejectedCandidates: qualified.rejected,
    evidence: [...evidenceMap.values()],
    coverage: allCoverage,
    baselineDiff,
    gate,
    sarif,
    pytestFiles,
  };
}
