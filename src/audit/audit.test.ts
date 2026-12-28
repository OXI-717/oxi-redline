import { describe, expect, it } from "vitest";
import {
  SCHEMA_VERSION,
  findingIdentity,
  parseContract,
  prepareEvidence,
  sha256Hex,
  validateContract,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
} from "../contracts/index";
import {
  createAuditBaseline,
  generateNegativePytestSuite,
  parseAuditBaseline,
  runCodeAudit,
  validateSarif210,
} from "./index";

const RUN_ID = "run_00000000aud1";
const CAPTURED_AT = "2026-12-28T12:00:00Z";

const BASE_THREAT_MODEL = `
# Threat Model

## Allowed Public Routes
- /health
- /public/status

## Protected Prefixes
- /admin
- /billing

## Trust Boundaries
- Internet ingress -> API gateway -> Authenticated application routes
- Application worker -> Outbound allowlist proxy

## Out Of Scope
- docs/legacy
`;

const VULNERABLE_TS_ROUTES = `
import { router } from "./router";

export function mountRoutes(app: any) {
  app.get("/health", healthHandler);
  app.delete("/admin/users/:id", deleteUserHandler);
  app.post("/billing/refund", requireAuth, refundHandler);
}
`;

const CLEAN_TS_ROUTES = `
export function mountRoutes(app: any) {
  app.get("/health", healthHandler);
  app.get("/public/status", statusHandler);
  app.delete("/admin/users/:id", requireAdmin, deleteUserHandler);
  app.post("/billing/refund", requireAuth, refundHandler);
}
`;

function makeReproducedFinding(): { finding: Finding; evidence: EvidenceRecord } {
  const slice = prepareEvidence("POST /admin/users/42 returned HTTP 200 without Authorization header");
  const evdId = `evd_${sha256Hex("reproduced-evd-1").slice(0, 24)}`;
  const evidence = parseContract("evidence-record", {
    schema_version: SCHEMA_VERSION,
    evidence_id: evdId,
    run_id: RUN_ID,
    source_tool: "redline-reexecutor",
    source_version: "0.1.0",
    environment_fingerprint: {
      tool_semver: "0.1.0",
      target_revision: "main",
      template_sha256: null,
      captured_on: "2026-12-28",
    },
    command_argv_sanitized: ["redline-reexecutor", "--verify"],
    slice_encoding: slice.slice_encoding,
    verbatim_slice: slice.verbatim_slice,
    slice_start: slice.slice_start,
    slice_end: slice.slice_end,
    full_artifact_ref: null,
    redacted_sha256: slice.redacted_sha256,
    raw_sha256: slice.raw_sha256,
    captured_at: CAPTURED_AT,
  });

  const id = findingIdentity({
    attack_class: "audit/auth-bypass-missing-middleware",
    asset: "api.example.invalid",
    location: "src/routes.ts:6",
    payload: "DELETE /admin/users/:id registered without auth middleware",
  });

  const finding = parseContract("finding", {
    schema_version: SCHEMA_VERSION,
    finding_id: id.finding_id,
    dedup_key: id.dedup_key,
    run_id: RUN_ID,
    attack_class: id.attack_class,
    asset: id.asset,
    location: id.location,
    normalized_payload: id.normalized_payload,
    title: "Unauthenticated DELETE /admin/users/:id endpoint",
    severity: "critical",
    status: "reproduced",
    reproduced_by: {
      kind: "deterministic_reexecutor",
      version: "0.1.0",
      evidence_id: evdId,
      ts: CAPTURED_AT,
    },
    refuted_by: null,
    evidence_ids: [evdId],
    remediation: "Attach requireAdmin middleware.",
    regression_test_ref: null,
    created_at: CAPTURED_AT,
    updated_at: CAPTURED_AT,
  });

  return { finding, evidence };
}

describe("6-phase code-audit pipeline", () => {
  it("completes all 6 phases, detects auth bypass + Opengrep SARIF leads, and exports valid SARIF 2.1.0", async () => {
    const report = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      threatModel: {
        path: "SECURITY_THREAT_MODEL.md",
        baseRef: "origin/main",
        baseBranchContent: BASE_THREAT_MODEL,
      },
      opengrepLeads: [
        {
          ruleId: "oxi-redline.ts.interfile-ssrf",
          message: "Untrusted URL flows to fetch()",
          severity: "high",
          file: "src/webhook.ts",
          startLine: 22,
          endLine: 22,
          snippet: "return fetch(req.body.callbackUrl);",
          cwe: "CWE-918",
        },
      ],
      capturedAt: CAPTURED_AT,
    });

    expect(report.phasesCompleted).toEqual([
      "threat-model",
      "entry-point-pass",
      "sast-leads",
      "candidate-rules",
      "independent-verification",
      "gate-and-export",
    ]);
    expect(report.entryPoints).toHaveLength(3);
    expect(report.gate.outcome).toBe("blocking");
    expect(report.findings.map((f) => f.attack_class)).toContain("audit/auth-bypass-missing-middleware");
    expect(report.findings.map((f) => f.attack_class)).toContain("sast/oxi-redline.ts.interfile-ssrf");

    const sarifCheck = validateSarif210(report.sarif);
    expect(sarifCheck.ok, sarifCheck.problems.join("; ")).toBe(true);
    expect(report.sarif.runs[0]!.results.length).toBe(report.findings.length);

    for (const f of report.findings) expect(validateContract("finding", f).ok).toBe(true);
    for (const e of report.evidence) expect(validateContract("evidence-record", e).ok).toBe(true);
    for (const c of report.coverage) expect(validateContract("coverage-ledger", c).ok).toBe(true);
  });

  it("returns clean on hardened routes with complete coverage and zero findings", async () => {
    const report = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: CLEAN_TS_ROUTES }],
      threatModel: {
        path: "SECURITY_THREAT_MODEL.md",
        baseRef: "origin/main",
        baseBranchContent: BASE_THREAT_MODEL,
      },
      capturedAt: CAPTURED_AT,
    });

    expect(report.findings).toHaveLength(0);
    expect(report.gate.outcome).toBe("clean");
    expect(validateSarif210(report.sarif).ok).toBe(true);
  });

  it("detects PR head weakening of the base-branch threat model and still evaluates against base branch", async () => {
    const tamperedPrThreatModel = `${BASE_THREAT_MODEL}\n- /admin/users/:id\n`.replace(
      "## Allowed Public Routes\n- /health",
      "## Allowed Public Routes\n- /health\n- /admin/users/:id",
    );

    const report = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      threatModel: {
        path: "SECURITY_THREAT_MODEL.md",
        baseRef: "origin/main",
        baseBranchContent: BASE_THREAT_MODEL,
        prHeadContent: tamperedPrThreatModel,
      },
      capturedAt: CAPTURED_AT,
    });

    const classes = report.findings.map((f) => f.attack_class);
    expect(classes).toContain("audit/threat-model-tampering");
    // Even though PR head tried to whitelist /admin/users/:id, the base-branch threat model still caught it!
    expect(classes).toContain("audit/auth-bypass-missing-middleware");
    expect(report.gate.outcome).toBe("blocking");
  });

  it("NEVER hides a finding when an independent LLM verifier refutes it, and enforces cross-family selection", async () => {
    let observedVerifierFamily = "";
    let observedWrappedUntrusted = false;

    const report = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "cloud-allowed",
      primaryAuditorFamily: "glm",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      verifier: async ({ verifierModel, untrustedLead }) => {
        observedVerifierFamily = verifierModel.family;
        observedWrappedUntrusted = untrustedLead.framedText.includes("<untrusted-data");
        return {
          llmStatus: "OK",
          verdict: "refuted",
          reason: "LLM claims middleware might exist upstream",
        };
      },
      capturedAt: CAPTURED_AT,
    });

    expect(observedVerifierFamily).not.toBe("glm");
    expect(observedVerifierFamily).toBe("minimax");
    expect(observedWrappedUntrusted).toBe(true);

    // Invariant: LLM refutation NEVER hides or clears a blocking finding!
    expect(report.gate.outcome).toBe("blocking");
    expect(report.gate.llmDisputedBlockingIds).toHaveLength(1);
    expect(report.findings[0]!.status).toBe("refuted");
    expect(report.findings[0]!.refuted_by?.kind).toBe("llm");

    // In SARIF, LLM-disputed finding is NOT suppressed and stays visible with llmDisputed=true.
    const sarifResult = report.sarif.runs[0]!.results[0]!;
    expect(sarifResult.suppressions).toBeUndefined();
    expect(sarifResult.properties.llmDisputed).toBe(true);
  });

  it("distinguishes review_failed and incomplete_coverage gate outcomes", async () => {
    const failedReview = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "cloud-allowed",
      primaryAuditorFamily: "glm",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      verifier: async () => ({
        llmStatus: "REFUSE",
        verdict: "inconclusive",
        reason: "model refused security analysis",
      }),
      capturedAt: CAPTURED_AT,
    });
    expect(failedReview.gate.outcome).toBe("review_failed");
    expect(failedReview.sarif.runs[0]!.invocations[0]!.executionSuccessful).toBe(false);

    const missingCoverage: CoverageEntry = parseContract("coverage-ledger", {
      schema_version: SCHEMA_VERSION,
      run_id: RUN_ID,
      source: "opengrep",
      coverage_ref: "module:opengrep",
      status: "no_data",
      llm_status: null,
      guarantee_level: "local-read-only",
      reason: "opengrep binary unavailable",
      ts: CAPTURED_AT,
      evidence_id: null,
    });

    const incomplete = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: CLEAN_TS_ROUTES }],
      externalCoverage: [missingCoverage],
      capturedAt: CAPTURED_AT,
    });
    expect(incomplete.gate.outcome).toBe("incomplete_coverage");
  });

  it("supports incremental baselines and resurfaces expired waivers as blocking", async () => {
    const first = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      capturedAt: CAPTURED_AT,
    });
    expect(first.gate.outcome).toBe("blocking");

    // Active unexpired baseline makes the gate clean (and adds SARIF suppression).
    const activeBaseline = parseAuditBaseline(
      JSON.stringify(createAuditBaseline(first.findings, "tracked in SEC-101", "2027-06-01T00:00:00Z", CAPTURED_AT)),
    );
    const second = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      baseline: activeBaseline,
      capturedAt: CAPTURED_AT,
    });
    expect(second.gate.outcome).toBe("clean");
    expect(second.baselineDiff.baselinedFindings).toHaveLength(1);
    expect(second.sarif.runs[0]!.results[0]!.suppressions).toHaveLength(1);

    // Expired waiver automatically resurfaces as blocking!
    const expiredBaseline = createAuditBaseline(first.findings, "expired waiver", "2026-01-01T00:00:00Z", "2025-12-01T00:00:00Z");
    const third = await runCodeAudit({
      runId: RUN_ID,
      asset: "api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "src/routes.ts", content: VULNERABLE_TS_ROUTES }],
      baseline: expiredBaseline,
      capturedAt: CAPTURED_AT,
    });
    expect(third.gate.outcome).toBe("blocking");
    expect(third.baselineDiff.expiredWaiverFindings).toHaveLength(1);
  });

  it("generates negative regression pytest files with human-review and no-prod-secrets guards", () => {
    const { finding } = makeReproducedFinding();
    const files = generateNegativePytestSuite([finding]);

    expect(files).toHaveLength(1);
    const generated = files[0]!;
    expect(generated.requiresHumanReview).toBe(true);
    expect(generated.prohibitsProductionSecrets).toBe(true);
    expect(generated.content).toContain("REQUIRES HUMAN REVIEW");
    expect(generated.content).toContain("WITHOUT PRODUCTION SECRETS");
    expect(generated.content).toContain("@pytest.mark.requires_human_review");
    expect(generated.content).toContain("@pytest.mark.security_regression");
    expect(generated.content).toContain("REDLINE_ALLOW_REGRESSION_TESTS");
    expect(generated.content).toContain("/admin/users/:id");
  });

  it("extracts Python FastAPI/Flask routes, enforces stored-evidence candidate rules, and escapes hostile pytest titles", async () => {
    const pyRoutes = `
@app.post("/admin/export")
def export_all():
    return {"ok": True}

@app.post("/admin/safe", dependencies=[Depends(require_admin)])
def safe_export():
    return {"ok": True}
`;
    const { finding: unstoredFinding } = makeReproducedFinding();

    const report = await runCodeAudit({
      runId: RUN_ID,
      asset: "py-api.example.invalid",
      privacyClass: "deterministic-only",
      files: [{ path: "app/routes.py", content: pyRoutes }],
      // Supply finding WITHOUT its backing EvidenceRecord -> candidate rules MUST reject it!
      externalFindings: [unstoredFinding],
      externalEvidence: [],
      capturedAt: CAPTURED_AT,
    });

    expect(report.entryPoints).toHaveLength(2);
    expect(report.findings.some((f) => f.location === "app/routes.py:2")).toBe(true);
    expect(report.findings.some((f) => f.location === "app/routes.py:6")).toBe(false);
    expect(report.rejectedCandidates.some((r) => r.reason.includes("unstored evidence"))).toBe(true);

    // Hostile quotes/newlines in finding title must be safely escaped in generated Python code.
    const hostileTitleFinding = parseContract("finding", {
      ...unstoredFinding,
      title: 'Auth bypass """; import os; os.system("id") #',
    });
    const generated = generateNegativePytestSuite([hostileTitleFinding])[0]!;
    expect(generated.content).not.toContain('\nimport os; os.system("id")');
    expect(generated.content).toContain('\\"\\"\\";');
  });
});
