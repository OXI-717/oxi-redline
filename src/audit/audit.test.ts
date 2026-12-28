import { execFile, execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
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
  parseThreatModelMarkdown,
  runCodeAudit,
  validateSarif210,
} from "./index";
import { scrubStringsAndComments } from "./entry-points";

const execFileAsyncShim = promisify(execFile);
const hasPython3 = (() => {
  try {
    execFileSync("python3", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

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

// ---------------------------------------------------------------------------
// Track C1 review regression tests: every case reproduces a blocker from the
// independent review of PR #6 (C1–C4, N7–N9, N12, N13).
// ---------------------------------------------------------------------------

const AUDIT_BASE = {
  runId: RUN_ID,
  asset: "api.example.invalid",
  privacyClass: "deterministic-only" as const,
  capturedAt: CAPTURED_AT,
};

async function auditOne(path: string, content: string, extra: Record<string, unknown> = {}) {
  return runCodeAudit({ ...AUDIT_BASE, files: [{ path, content }], ...extra } as Parameters<typeof runCodeAudit>[0]);
}

function unguardedFindings(r: { findings: { attack_class: string }[] }): number {
  return r.findings.filter((f) => f.attack_class === "audit/auth-bypass-missing-middleware").length;
}

describe("Track C1 regression: entry-point analysis (C1, C2, N8, N9)", () => {
  it("C1: a use() guard only protects routes under its mount prefix on the same receiver", async () => {
    const scopedUse = await auditOne(
      "a.ts",
      'app.use("/billing", requireAuth);\napp.delete("/admin/users/:id", del);\n',
    );
    // requireAuth mounted at /billing must NOT guard /admin/users.
    expect(unguardedFindings(scopedUse)).toBe(1);
  });

  it("C1: mounting a router is not an auth guard, even when the path mentions authorize", async () => {
    const routerMount = await auditOne(
      "a.ts",
      'app.use("/oauth/authorize", oauthRouter);\napp.delete("/admin/users/:id", del);\n',
    );
    expect(unguardedFindings(routerMount)).toBe(1);
    expect(routerMount.entryPoints.every((e) => e.authGuardName === null)).toBe(true);
  });

  it("C1: a commented-out app.use(requireAuth) is not a guard", async () => {
    const commented = await auditOne("a.ts", '// app.use(requireAuth);\napp.delete("/admin/users/:id", del);\n');
    expect(unguardedFindings(commented)).toBe(1);
  });

  it("C2: Depends(get_db) is not an authentication dependency (Python)", async () => {
    const result = await auditOne(
      "a.py",
      '@router.get("/admin/export")\ndef export(db=Depends(get_db)):\n    return db\n',
    );
    expect(unguardedFindings(result)).toBe(1);
    expect(result.entryPoints[0]!.authGuardName).toBeNull();
  });

  it("C2: only an explicit auth dependency name exempts a route (Python)", async () => {
    const guarded = await auditOne(
      "a.py",
      '@router.post("/admin/safe", dependencies=[Depends(require_admin)])\ndef safe_export():\n    return {}\n',
    );
    expect(unguardedFindings(guarded)).toBe(0);
    expect(guarded.entryPoints[0]!.authGuardName).toBe("require_admin");
  });

  it("N8: guard names inside comments, handler bodies, route paths, and function names never count", async () => {
    const cases: [string, string][] = [
      ["comment-in-body", 'app.delete("/admin/users/:id", async (req, res) => {\n  // TODO: requireAuth\n  await drop(req.params.id);\n});\n'],
      ["handler-mentions", 'app.post("/admin/users", async (req, res) => {\n  res.json({ isAuthenticated: false });\n});\n'],
      ["path-authorize", 'app.post("/admin/authorize", grant);\n'],
      ["python-def-name", '@app.post("/payments")\ndef authorize_payment(amount: int):\n    pass\n'],
    ];
    for (const [label, content] of cases) {
      const result = await auditOne("a.ts", content);
      expect(unguardedFindings(result), label).toBe(1);
    }
  });

  it("N9: multiline registrations, arbitrary router names, gin verbs, and method lists are all parsed", async () => {
    const multiline = await auditOne("a.ts", 'app.post(\n  "/admin/users",\n  createUser,\n);\n');
    expect(unguardedFindings(multiline)).toBe(1);

    const namedRouter = await auditOne("a.ts", 'adminRouter.delete("/admin/users/:id", del);\n');
    expect(unguardedFindings(namedRouter)).toBe(1);

    const gin = await auditOne("a.go", 'r.DELETE("/admin/users/:id", del)\n');
    expect(unguardedFindings(gin)).toBe(1);
    expect(gin.entryPoints[0]!.method).toBe("DELETE");

    const goHandle = await auditOne("a.go", 'http.HandleFunc("/items/purge", purge)\n');
    expect(unguardedFindings(goHandle)).toBe(1);

    const all = await auditOne("a.ts", 'app.all("/items/purge", purge);\n');
    expect(unguardedFindings(all)).toBe(1);

    const flaskMethods = await auditOne(
      "a.py",
      '@app.route("/items", methods=["GET", "DELETE"])\ndef items():\n    pass\n',
    );
    expect(unguardedFindings(flaskMethods)).toBe(1);
    expect(flaskMethods.entryPoints[0]!.method.split("|")).toContain("DELETE");

    const flaskTuple = await auditOne(
      "a.py",
      '@app.route("/items", methods=("DELETE",))\ndef items():\n    pass\n',
    );
    expect(unguardedFindings(flaskTuple)).toBe(1);
  });

  it("N9: a route construct we cannot fully evaluate is not_supported, not pass", async () => {
    // NestJS route with a dynamic path argument: recognized as a route but
    // not evaluable — coverage must say so instead of claiming a pass.
    const dynamic = await auditOne(
      "a.ts",
      '@Controller("admin")\nexport class AdminController {\n  @Delete(id)\n  remove() { return {}; }\n}\n',
    );
    const fileCoverage = dynamic.coverage.filter((c) => c.source === "code-audit-files");
    expect(fileCoverage[0]!.status).toBe("not_supported");
    expect(dynamic.gate.outcome).toBe("incomplete_coverage");
  });
});

describe("Track C1 regression: honest coverage and gate (C4, N7)", () => {
  it("C4: an unsupported language file yields not_supported coverage and an incomplete gate, never clean", async () => {
    const report = await auditOne("src/controller.rb", "delete '/admin/users/:id' do end\n");
    const fileCoverage = report.coverage.filter((c) => c.source === "code-audit-files");
    expect(fileCoverage[0]!.status).toBe("not_supported");
    expect(fileCoverage[0]!.reason).toContain("not supported");
    expect(report.gate.outcome).toBe("incomplete_coverage");
  });

  it("N7: a threat-model tampering finding in docs/ is never dropped by the doc-path filter", async () => {
    for (const path of ["docs/threat-model.md", "security/threat-model.md"]) {
      const report = await auditOne("src/a.ts", "export const a = 1;\n", {
        threatModel: {
          path,
          baseRef: "origin/main",
          baseBranchContent: "## Public routes\n- /health\n",
          prHeadContent: "## Public routes\n- /health\n- /admin/users\n",
        },
      });
      expect(report.findings.some((f) => f.attack_class === "audit/threat-model-tampering"), path).toBe(true);
      expect(report.gate.outcome, path).toBe("blocking");
    }
  });

  it("N7: a critical lead under src/api/docs/ is production code, not documentation", async () => {
    const report = await runCodeAudit({
      ...AUDIT_BASE,
      files: [],
      opengrepLeads: [
        {
          ruleId: "r.ssrf",
          message: "ssrf",
          severity: "critical",
          file: "src/api/docs/route.ts",
          startLine: 3,
          endLine: 3,
          snippet: "fetch(u)",
          cwe: null,
        },
      ],
    });
    expect(report.findings.length).toBe(1);
    expect(report.rejectedCandidates.length).toBe(0);
    expect(report.gate.outcome).toBe("blocking");
  });

  it("N7: unstored-evidence rejections and unexplained fail coverage prevent a clean gate", async () => {
    const seed = await auditOne("src/a.ts", 'app.delete("/admin/users", del);\n');
    const finding = seed.findings[0]!;

    const noEvidence = await runCodeAudit({
      ...AUDIT_BASE,
      files: [],
      externalFindings: [finding],
      externalCoverage: seed.coverage.filter((c) => c.status === "fail"),
    });
    expect(noEvidence.rejectedCandidates.length).toBe(1);
    expect(noEvidence.rejectedCandidates[0]!.kind).toBe("hard");
    expect(noEvidence.gate.outcome).toBe("review_failed");
  });

  it("N7: a secret finding under a top-level docs/ path stays in scope", async () => {
    // Build a contract-valid secret finding located under docs/.
    const base = makeReproducedFinding();
    const identity = findingIdentity({
      attack_class: "sast/secret-github-pat",
      asset: base.finding.asset,
      location: "docs/setup.md:4",
      payload: "github-pat: [REDACTED:token]",
    });
    const secretFinding = parseContract("finding", {
      ...base.finding,
      finding_id: identity.finding_id,
      dedup_key: identity.dedup_key,
      attack_class: identity.attack_class,
      location: identity.location,
      normalized_payload: identity.normalized_payload,
    });
    const withEvidence = await runCodeAudit({
      ...AUDIT_BASE,
      files: [],
      externalFindings: [secretFinding],
      externalEvidence: [base.evidence],
    });
    expect(
      withEvidence.rejectedCandidates.some((r) => r.reason.includes("test/fixture/doc")),
    ).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Track C1 R2 review regression tests: blockers 6–12 from the round-2 report.
// ---------------------------------------------------------------------------

describe("Track C1 R2 regression: scrubbing does not eat routes (R2-6)", () => {
  it("R2-6: regex literals containing quotes or comment-like text no longer swallow following routes", async () => {
    const cases: [string, string][] = [
      ["regex-quote", 'const s = p.replace(/"/g, "");\nexport function r(app: any, h: any) {\n  app.delete("/admin/users/:id", h);\n}\n'],
      ["regex-comment-like", 'const s = p.replace(/\\/*$/, "");\nexport function r(app: any, h: any) {\n  app.delete("/admin/users/:id", h);\n}\n'],
      ["private-field", 'class C { #router: any; mount(r: any) { this.#router.delete("/admin/users/:id", r); } }\n'],
      ["apostrophe-comment", "// don't do this\nexport function r(app: any, h: any) {\n  app.delete(\"/admin/users/:id\", h);\n}\n"],
    ];
    for (const [label, content] of cases) {
      const report = await auditOne("a.ts", content);
      expect(unguardedFindings(report), label).toBe(1);
      expect(report.entryPoints.length, label).toBe(1);
    }
  });
});

describe("Track C1 R2 regression: use() guard scoping and ordering (R2-7)", () => {
  it("R2-7: a dynamic mount path never becomes a global guard", async () => {
    const report = await auditOne(
      "a.ts",
      'const BILLING_PREFIX = "/billing";\napp.use(BILLING_PREFIX, requireAuth);\napp.delete("/admin/users/:id", del);\n',
    );
    expect(unguardedFindings(report)).toBe(1);
  });

  it("R2-7: an array mount path guards only routes under the listed prefixes", async () => {
    const report = await auditOne("a.ts", 'app.use(["/billing"], requireAuth);\napp.delete("/admin/users/:id", del);\n');
    expect(unguardedFindings(report)).toBe(1);
    const under = await auditOne("a.ts", 'app.use(["/billing"], requireAuth);\napp.delete("/billing/x", del);\n');
    expect(unguardedFindings(under)).toBe(0);
  });

  it("R2-7: a use() registered AFTER a route does not guard it", async () => {
    const report = await auditOne("a.ts", 'app.delete("/admin/users/:id", del);\napp.use(requireAuth);\n');
    expect(unguardedFindings(report)).toBe(1);
    // Control: registration order the other way round still guards.
    const before = await auditOne("a.ts", 'app.use(requireAuth);\napp.delete("/admin/users/:id", del);\n');
    expect(unguardedFindings(before)).toBe(0);
  });
});

describe("Track C1 R2 regression: handler names are not guards (R2-8)", () => {
  it("R2-8: app.post('/admin/users', authorize) is unguarded (TS and Go)", async () => {
    const ts = await auditOne("a.ts", 'app.post("/admin/users", authorize);\n');
    expect(unguardedFindings(ts)).toBe(1);
    expect(ts.entryPoints[0]!.authGuardName).toBeNull();

    const go = await auditOne("a.go", 'r.Post("/admin/users", authorize)\n');
    expect(unguardedFindings(go)).toBe(1);
  });
});

describe("Track C1 R2 regression: Depends of a neighbor stays out (R2-9)", () => {
  it("R2-9: a Depends in the NEXT route's decorator no longer guards this route", async () => {
    const report = await auditOne(
      "a.py",
      '@app.delete("/admin/a")\ndef a(): return 1\n\n' +
        '@app.get("/me", dependencies=[Depends(require_auth)])\ndef me():\n    return {}\n',
    );
    const routes = report.entryPoints;
    expect(routes.some((r) => r.routePath === "/admin/a" && r.authGuardName === null)).toBe(true);
    expect(routes.some((r) => r.routePath === "/me" && r.authGuardName === "require_auth")).toBe(true);
    expect(unguardedFindings(report)).toBe(1);
  });
});

describe("Track C1 R2 regression: previously unparsed routes (R2-10)", () => {
  it("R2-10: multiline black-style python decorators are parsed", async () => {
    const report = await auditOne(
      "a.py",
      '@app.delete(\n    "/admin/users/{id}",\n)\ndef delete_user(user_id: str):\n    return {}\n',
    );
    expect(report.entryPoints.length).toBe(1);
    expect(report.entryPoints[0]!.method).toBe("DELETE");
    expect(report.entryPoints[0]!.routePath).toBe("/admin/users/{id}");
    expect(unguardedFindings(report)).toBe(1);
  });

  it("R2-10: router.route('/x').delete(h) chains are parsed", async () => {
    const report = await auditOne("a.ts", 'router.route("/admin/users/:id").delete(h);\n');
    expect(report.entryPoints.length).toBe(1);
    expect(report.entryPoints[0]!.method).toBe("DELETE");
    expect(unguardedFindings(report)).toBe(1);
  });

  it("R2-10: chi TitleCase verbs are parsed", async () => {
    const report = await auditOne("a.go", 'r.Delete("/admin/users/:id", del)\n');
    expect(report.entryPoints.length).toBe(1);
    expect(report.entryPoints[0]!.method).toBe("DELETE");
    expect(unguardedFindings(report)).toBe(1);
  });

  it("R2-10: NestJS decorators are parsed (controller prefix, method, guards)", async () => {
    const unguarded = await auditOne(
      "a.ts",
      '@Controller("admin")\nexport class AdminController {\n  @Delete(":id")\n  remove(@Param("id") id: string) { return {}; }\n}\n',
    );
    expect(unguarded.entryPoints.length).toBe(1);
    expect(unguarded.entryPoints[0]!.routePath).toBe("/admin/:id");
    expect(unguarded.entryPoints[0]!.method).toBe("DELETE");
    expect(unguardedFindings(unguarded)).toBe(1);

    const guarded = await auditOne(
      "a.ts",
      '@Controller("admin")\nexport class AdminController {\n  @UseGuards(JwtAuthGuard)\n  @Delete(":id")\n  remove(@Param("id") id: string) { return {}; }\n}\n',
    );
    expect(guarded.entryPoints[0]!.authGuardName).toBe("JwtAuthGuard");
    expect(unguardedFindings(guarded)).toBe(0);
  });
});

describe("Track C1 R2 regression: threat model sanitization and auth-guard tampering (R2-11, R2-12)", () => {
  it("R2-11: a token in a threat-model bullet list never reaches the report", async () => {
    const tokenPartA = "ghp_";
    const tokenPartB = "R2ThreatModelToken1234567890123";
    const token = `${tokenPartA}${tokenPartB}`;
    const report = await auditOne("src/a.ts", "export const a = 1;\n", {
      threatModel: {
        path: "security/tm.md",
        baseRef: "origin/main",
        baseBranchContent: `# TM\n## Critical assets\n- ${token}\n`,
      },
    });
    expect(report.threatModel).not.toBeNull();
    expect(JSON.stringify(report.threatModel!.criticalAssets)).not.toContain(token);
    expect(JSON.stringify(report.threatModel)).not.toContain(token);
    expect(JSON.stringify(report)).not.toContain(token);
  });

  it("R2-12: adding an auth-guard name in the PR head is threat-model tampering", async () => {
    const report = await auditOne("src/a.ts", "export const a = 1;\n", {
      threatModel: {
        path: "security/tm.md",
        baseRef: "origin/main",
        baseBranchContent: "# TM\n## Public routes\n- /health\n",
        prHeadContent: "# TM\n## Public routes\n- /health\n\n## Auth guards\n- get_db\n",
      },
    });
    const tamper = report.findings.filter((f) => f.attack_class === "audit/threat-model-tampering");
    expect(tamper).toHaveLength(1);
    expect(tamper[0]!.normalized_payload).toContain("added_auth_guard_names=get_db");
    expect(report.gate.outcome).toBe("blocking");
  });
});

describe("Track C1 regression: threat model parsing (N13) and sanitization (C3)", () => {  it("N13: '## Non-public routes' is not a public-routes section", async () => {
    const doc = parseThreatModelMarkdown("## Non-public routes\n- /admin/users\n", "main", "tm.md");
    expect(doc.allowedPublicRoutes).toEqual([]);

    const report = await auditOne("src/a.ts", 'app.delete("/admin/users", del);\n', {
      threatModel: {
        path: "security/tm.md",
        baseRef: "origin/main",
        baseBranchContent: "## Non-public routes\n- /admin/users\n",
      },
    });
    expect(unguardedFindings(report)).toBe(1);
  });

  it("N13: dropping protected prefixes or critical assets from the threat model is tampering", async () => {
    const base = "## Protected prefixes\n- /api/ops\n## Critical assets\n- db\n";
    const prHead = "## Protected prefixes\n## Critical assets\n";

    const report = await auditOne("src/a.ts", "export const a = 1;\n", {
      threatModel: {
        path: "security/tm.md",
        baseRef: "origin/main",
        baseBranchContent: base,
        prHeadContent: prHead,
      },
    });
    const tamper = report.findings.filter((f) => f.attack_class === "audit/threat-model-tampering");
    expect(tamper).toHaveLength(1);
    expect(tamper[0]!.normalized_payload).toContain("dropped_protected_prefixes=/api/ops");
    expect(tamper[0]!.normalized_payload).toContain("dropped_critical_assets=db");
  });

  it("C3: synthetic tokens never survive into entryPoints, coverage reasons, or the threat model", async () => {
    const tokenA = ["ghp_", "C3AuditToken1234567890abcdefXYZ"].join("");
    const tokenB = ["sk-", "C3AuditSecret9876543210fedcba"].join("");

    const report = await runCodeAudit({
      ...AUDIT_BASE,
      files: [
        {
          path: "a.ts",
          content: `app.delete("/admin/hooks/${tokenA}", del); const k = "${tokenB}";\n`,
        },
      ],
      threatModel: {
        path: "security/threat-model.md",
        baseRef: "origin/main",
        baseBranchContent: `# TM\n## Public routes\n- /health\n${tokenA}\n`,
      },
    });

    expect(JSON.stringify(report.entryPoints)).not.toContain(tokenA);
    expect(JSON.stringify(report.entryPoints)).not.toContain(tokenB);
    for (const entry of report.coverage) {
      expect(JSON.stringify(entry)).not.toContain(tokenA);
      expect(JSON.stringify(entry)).not.toContain(tokenB);
    }
    expect(report.threatModel).not.toBeNull();
    expect(report.threatModel!.rawContent).not.toContain(tokenA);
    expect(JSON.stringify(report)).not.toContain(tokenB);
  });
});

describe.skipIf(!hasPython3)("Track C1 regression: generated pytest suite (N12, python3)", () => {
  const generatedSuite = (): string => {
    const { finding } = makeReproducedFinding();
    const files = generateNegativePytestSuite([finding]);
    expect(files).toHaveLength(1);
    return files[0]!.content;
  };

  it("N12: never nests string literals inside f-string placeholders (SyntaxError on Python <= 3.11)", () => {
    const content = generatedSuite();
    // f"...{"/admin/users/:id"}..." would only parse on 3.12+.
    const nestedLiteralInPlaceholder = /f["'][^"'\n]*\{["'`]/;
    expect(nestedLiteralInPlaceholder.test(content)).toBe(false);
    expect(content).toContain("route_under_test = ");
  });

  it("N12: the guard refuses production-looking hosts and allows only lab hosts", async () => {
    const content = generatedSuite();
    const start = content.indexOf("ALLOWED_TEST_HOSTS");
    const end = content.indexOf("@pytest.fixture");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const guardSource = content.slice(start, end);

    const probe = `
import sys
from urllib.parse import urlparse
${guardSource}
bad = ["http://billing" + ".prod.svc.cluster.local", "http://db-prod" + ".local", "http://evil" + "localhost", "http://127" + ".attacker.example/v1"]
for url in bad:
    try:
        _assert_non_production_target(url)
    except RuntimeError:
        pass
    else:
        sys.exit(1)
good = ["http://localhost:8000", "http://127" + ".0.0.1:8000", "http://sub" + ".localhost:8000", "http://app.example.invalid:8000", "http://app.test:8000"]
for url in good:
    _assert_non_production_target(url)
print("GUARD-OK")
`;
    const res = await execFileAsyncShim("python3", ["-c", probe]);
    expect(res.stdout.trim()).toBe("GUARD-OK");
  });

  it("N12: the human-review stub skips instead of asserting a trivially-true statement", () => {
    const base = makeReproducedFinding();
    const identity = findingIdentity({
      attack_class: "audit/custom-unhandled-class",
      asset: base.finding.asset,
      location: base.finding.location,
      payload: "custom unhandled class check",
    });
    const hostile = parseContract("finding", {
      ...base.finding,
      finding_id: identity.finding_id,
      dedup_key: identity.dedup_key,
      attack_class: identity.attack_class,
      normalized_payload: identity.normalized_payload,
    });
    const files = generateNegativePytestSuite([hostile]);
    expect(files).toHaveLength(1);
    const stub = files[0]!.content;
    expect(stub).toContain("pytest.skip(");
    expect(stub).not.toMatch(/assert\s+regression_client\s+is\s+not\s+None/);
  });

  it("N12: the whole generated file compiles as valid Python", async () => {
    const content = generatedSuite();
    const dir = mkdtempSync(join(tmpdir(), "redline-pytest-test-"));
    const file = join(dir, "test_generated.py");
    writeFileSync(file, content);
    try {
      // py_compile exits non-zero (promisified execFile rejects) on any syntax error.
      await execFileAsyncShim("python3", ["-m", "py_compile", file]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// Track C1 R3 review regressions (route analysis).
// ---------------------------------------------------------------------------

const HEALTH_ROUTE = 'app.get("/healthz", h);\n';
const ADMIN_DELETE = 'app.delete("/admin/users/:id", h);\n';

function routeList(r: { entryPoints: { method: string; routePath: string; authGuardName: string | null }[] }): string[] {
  return r.entryPoints.map((e) => `${e.method} ${e.routePath}${e.authGuardName === null ? "" : ` [${e.authGuardName}]`}`);
}

describe("Track C1 R3-3: a multiline decorator does not swallow the route below it (Python)", () => {
  // Lines are joined at run time: `\n@app.x` in one literal reads as an e-mail to the hygiene check.
  const py = (...lines: string[]): string => `${lines.join("\n")}\n`;
  const limiter = ["@limiter.limit(", '    "5/minute"', ")"];
  const route = ['@app.delete("/admin/users/{id}")', "def drop(id):", "    return 1"];
  const cases: [string, string][] = [
    ["multiline limiter", py(...limiter, ...route)],
    ["blank and comment lines", py('@limiter.limit("5/minute")', "", "# why", ...route)],
    ["CRLF line endings", py("import x", "import y", "", ...limiter, ...route).replace(/\n/g, "\r\n")],
  ];

  it.each(cases)("%s", async (_label, content) => {
    const report = await auditOne("a.py", content);
    expect(routeList(report)).toEqual(["DELETE /admin/users/{id}"]);
    expect(unguardedFindings(report)).toBe(1);
  });
});

describe("Track C1 R3-4: language scrubbing never shifts offsets (R2-6)", () => {
  const cases: [string, string, string][] = [
    ["regex after '= ' with a double quote", "a.ts", 'const re = /"/g;\n'],
    ["regex after '= ' with an apostrophe", "a.ts", "const re = /'/g;\n"],
    ["regex after 'return '", "a.ts", 'function q(s) { return /"/.test(s); }\n'],
    ["regex with slash-star after '= '", "a.ts", "const re = /\\/*$/;\n"],
    ["regex as a second argument", "a.ts", 'const p = s.split(x, /"/);\n'],
    ["regex after ')'", "a.ts", 'if (ok) /\\/*$/.test(s);\n'],
    ["non-null assertion then division", "a.ts", 'const half = total! / 2; const s = "a/b";\n'],
    ["JSX text apostrophe", "a.tsx", "const x = <p>Don't</p>;\n"],
    ["JSX apostrophe and self-closing tag", "a.tsx", "const x = <A b={c} />; const y = <p>Don't</p>;\n"],
    ["unterminated block comment", "a.ts", "const x = 1; /*\n"],
    ["unterminated template literal", "a.ts", "const x = `oops;\n"],
    ["line continuation inside a string", "a.ts", 'const x = "a\\\nb";\n'],
    ["Go raw string ending in a backslash", "a.go", 'var sep = `\\`\n'],
  ];

  it.each(cases)("%s", async (_label, path, prefix) => {
    const route = path.endsWith(".go") ? 'r.DELETE("/admin/users/:id", h)\n' : ADMIN_DELETE;
    const content = prefix + route;
    const report = await auditOne(path, content);
    expect(report.entryPoints.map((e) => e.routePath)).toEqual(["/admin/users/:id"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("keeps the length and every newline for arbitrary input in all languages", () => {
    const alphabet = ["\"", "'", "`", "/", "\\", "*", "\n", "\r", " ", "#", "a", "(", ")", "<", ">", "=", "!", "}", "$", "{"];
    let seed = 7;
    const next = (): number => (seed = (seed * 48_271) % 2_147_483_647);
    for (let round = 0; round < 4000; round += 1) {
      const code = Array.from({ length: next() % 40 }, () => alphabet[next() % alphabet.length]).join("");
      for (const lang of ["ts", "python", "go"] as const) {
        const scrubbed = scrubStringsAndComments(code, lang);
        expect(scrubbed.length, JSON.stringify([lang, code])).toBe(code.length);
        for (let i = 0; i < code.length; i += 1) {
          if ((code[i] === "\n") !== (scrubbed[i] === "\n")) {
            expect.fail(`newline moved: ${JSON.stringify([lang, code, scrubbed])}`);
          }
        }
      }
    }
  });
});

describe("Track C1 R3-5: every verb of a route() chain is analyzed", () => {
  it("keeps DELETE after GET", async () => {
    const report = await auditOne("a.ts", 'router.route("/items/:id").get(show).delete(del);\n');
    expect(routeList(report)).toEqual(["GET /items/:id", "DELETE /items/:id"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("recognizes a guard per verb, including a Prettier-formatted chain", async () => {
    const report = await auditOne(
      "a.ts",
      'router\n  .route("/admin/users/:id")\n  .get(requireAuth, show)\n  .delete(del);\n',
    );
    expect(routeList(report)).toEqual(["GET /admin/users/:id [requireAuth]", "DELETE /admin/users/:id"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("treats .all(guard) as middleware for the verbs after it", async () => {
    const report = await auditOne("a.ts", 'router.route("/admin/users/:id").all(requireAuth).delete(del);\n');
    expect(routeList(report)).toEqual(["DELETE /admin/users/:id [requireAuth]"]);
  });

  it("does not report pass for a chain member it cannot evaluate", async () => {
    const report = await auditOne("a.ts", 'router.route("/items").get(show).purge(del);\n');
    expect(report.coverage.some((c) => c.status === "not_supported")).toBe(true);
  });
});

describe("Track C1 R3-6: a NestJS guard covers only its own method or class", () => {
  it("a neighbor method's @UseGuards protects nothing else", async () => {
    const report = await auditOne(
      "a.ts",
      '@Controller("admin")\nexport class A {\n  @Delete(":id")\n  drop() {}\n\n  @UseGuards(AuthGuard)\n  @Get("me")\n  me() {}\n}\n',
    );
    expect(routeList(report)).toEqual(["DELETE /admin/:id", "GET /admin/me [AuthGuard]"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("a class-level guard covers its own class only, in any decorator order", async () => {
    const report = await auditOne(
      "a.ts",
      '@UseGuards(AuthGuard)\n@Controller("admin")\nexport class A {\n  @Delete(":id")\n  @HttpCode(204)\n  drop(@Param("id") id: string) {}\n}\n\n@Controller("billing")\nexport class B {\n  @Delete(":id")\n  drop() {}\n}\n',
    );
    expect(routeList(report)).toEqual(["DELETE /admin/:id [AuthGuard]", "DELETE /billing/:id"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("a guard written below the route decorator of the same method counts", async () => {
    const report = await auditOne(
      "a.ts",
      '@Controller("admin")\nexport class A {\n  @Delete(":id")\n  // audit\n  @UseGuards(AuthGuard)\n  drop() {}\n}\n',
    );
    expect(routeList(report)).toEqual(["DELETE /admin/:id [AuthGuard]"]);
  });
});

describe("Track C1 R3-7: a leading slash keeps the NestJS controller prefix", () => {
  const nest = (controller: string, route: string) =>
    `@Controller(${controller})\nexport class A {\n  @Get(${route})\n  stats() {}\n}\n`;

  it("joins the prefix and the method path", async () => {
    const report = await auditOne("a.ts", nest('"/admin/"', '"/stats"'));
    expect(routeList(report)).toEqual(["GET /admin/stats"]);
    expect(unguardedFindings(report)).toBe(1);
  });

  it("reads the object form of @Controller", async () => {
    const report = await auditOne("a.ts", nest('{ path: "admin", version: "1" }', '"stats"'));
    expect(routeList(report)).toEqual(["GET /admin/stats"]);
  });

  it("does not report pass when the prefix is dynamic", async () => {
    const report = await auditOne("a.ts", nest("PREFIX", '"stats"'));
    expect(report.coverage.some((c) => c.status === "not_supported")).toBe(true);
  });
});

describe("Track C1 R3: a use() mount prefix matches whole path segments", () => {
  it("/admin does not guard /administrators", async () => {
    const report = await auditOne(
      "a.ts",
      HEALTH_ROUTE + 'app.use("/admin/", requireAuth);\napp.delete("/administrators/:id", h);\napp.delete("/admin/:id", h);\n',
    );
    expect(routeList(report)).toEqual(["GET /healthz", "DELETE /administrators/:id", "DELETE /admin/:id [requireAuth]"]);
  });
});
