// Regression tests for review findings F13-F17, F31, F32, F34 and F35.
import { describe, expect, it } from "vitest";
import {
  SCHEMA_VERSION,
  findingIdentity,
  parseContract,
  prepareEvidence,
  type Finding,
} from "../contracts/index";
import { ModelRouter } from "../models/router";
import type { ModelProfile } from "../models/types";
import { runEntryPointPass } from "./entry-points";
import { runCodeAudit } from "./pipeline";
import type { CodeAuditOptions, VerifierResponse } from "./types";

const LOOPBACK = "127.0.0.1";

const RUN = "run_00000000demo";
const TS = "2026-01-15T10:00:00.000Z";
const EVIDENCE_ID = "evd_000000000000000000000001";

const slice = prepareEvidence("synthetic evidence body");
const evidence = parseContract("evidence-record", {
  schema_version: SCHEMA_VERSION,
  evidence_id: EVIDENCE_ID,
  run_id: RUN,
  source_tool: "probe",
  source_version: "1.0.0",
  environment_fingerprint: {
    tool_semver: "1.0.0",
    target_revision: null,
    template_sha256: null,
    captured_on: "2026-01-15",
  },
  command_argv_sanitized: ["probe"],
  slice_encoding: slice.slice_encoding,
  verbatim_slice: slice.verbatim_slice,
  slice_start: slice.slice_start,
  slice_end: slice.slice_end,
  full_artifact_ref: null,
  redacted_sha256: slice.redacted_sha256,
  raw_sha256: slice.raw_sha256,
  captured_at: TS,
});

function finding(extra: Partial<Finding> = {}): Finding {
  const id = findingIdentity({
    attack_class: "audit/auth-bypass-missing-middleware",
    asset: "app",
    location: "src/routes.ts:1",
    payload: "DELETE /admin/users/:id registered without auth middleware",
  });
  return parseContract("finding", {
    schema_version: SCHEMA_VERSION,
    run_id: RUN,
    ...id,
    title: "Unauthenticated entry point",
    severity: "critical",
    status: "candidate",
    reproduced_by: null,
    refuted_by: null,
    evidence_ids: [EVIDENCE_ID],
    remediation: null,
    regression_test_ref: null,
    created_at: TS,
    updated_at: TS,
    ...extra,
  });
}

const base: CodeAuditOptions = { runId: RUN, asset: "app", files: [], capturedAt: TS, privacyClass: "cloud-allowed" };
const answer = (verdict: VerifierResponse["verdict"]) => async (): Promise<VerifierResponse> => ({
  llmStatus: "OK",
  verdict,
  reason: "synthetic reason",
});
const verifierEntry = (report: Awaited<ReturnType<typeof runCodeAudit>>) =>
  report.coverage.find((entry) => entry.source === "code-audit-verifier")!;

describe("F13: a model dispute never replaces a deterministic or human verdict", () => {
  const reproduced = finding({
    status: "reproduced",
    reproduced_by: { kind: "deterministic_reexecutor", version: "0.1.0", evidence_id: EVIDENCE_ID, ts: TS },
  });
  const humanRefuted = finding({
    status: "refuted",
    refuted_by: { kind: "human", actor: "reviewer", reason: "accepted by design", ts: TS },
  });

  it.each([
    ["reproduced", reproduced],
    ["refuted by a human", humanRefuted],
  ])("keeps a finding that is %s and records the dispute", async (_name, input) => {
    const report = await runCodeAudit({
      ...base,
      externalFindings: [input],
      externalEvidence: [evidence],
      verifier: answer("refuted"),
      generatePytest: true,
    });
    const [kept] = report.findings;
    expect(kept!.status).toBe(input.status);
    expect(kept!.reproduced_by).toEqual(input.reproduced_by);
    expect(kept!.refuted_by).toEqual(input.refuted_by);
    expect(report.pytestFiles).toHaveLength(input.status === "reproduced" ? 1 : 0);
    expect(verifierEntry(report).reason).toContain("synthetic reason");
    expect(report.sarif.runs[0]!.results[0]!.properties).toMatchObject({
      llmDisputed: true,
      llmRefutationReason: "synthetic reason",
    });
  });
});

describe("F14 and F32: an unfinished review is no_data", () => {
  const audit = (verdict: VerifierResponse["verdict"], records = [evidence], input = finding({ severity: "low" })) =>
    runCodeAudit({
      ...base,
      externalFindings: [input],
      externalEvidence: records,
      requireIndependentVerification: true,
      verifier: answer(verdict),
    });

  it("records an inconclusive verdict as no_data", async () => {
    const report = await audit("inconclusive");
    expect(verifierEntry(report).status).toBe("no_data");
    expect(report.gate.outcome).toBe("incomplete_coverage");
  });

  it("records a review of truncated evidence as no_data", async () => {
    const long = prepareEvidence("a line of synthetic scanner output\n".repeat(1_500));
    const big = {
      ...evidence,
      verbatim_slice: long.verbatim_slice,
      slice_end: long.slice_end,
      redacted_sha256: long.redacted_sha256,
      raw_sha256: long.raw_sha256,
    };
    const report = await audit("confirm_candidate", [big]);
    expect(verifierEntry(report)).toMatchObject({ status: "no_data", reason: expect.stringContaining("truncated") });
  });
});

const routes = (content: string, path = "src/a.ts") =>
  runEntryPointPass({
    runId: RUN,
    asset: "app",
    files: [{ path, content }],
    threatModel: null,
    guaranteeLevel: "local-read-only",
    capturedAt: TS,
  });

describe("F15: client calls are not server routes", () => {
  it.each([
    'const res = await axios.post("/admin/users", payload);',
    'const res = await api.delete("/users/1");',
    'await this.http.post("/admin/users", { name }).toPromise();',
  ])("reports nothing and does not pass the file: %s", (content) => {
    const result = routes(content);
    expect(result.findings).toEqual([]);
    expect(result.entryPoints).toEqual([]);
    expect(result.unrecognizedFiles).toEqual(["src/a.ts"]);
  });

  it.each([
    'const r = express.Router();\nr.post("/admin/users", createUser);',
    'const api = express();\napi.delete("/admin/users/:id");',
    'mounted.post("/admin/users", async (req, res) => res.end());',
    'app.post("/admin/users", createUser);',
  ])("still finds a real registration: %s", (content) => {
    expect(routes(content).findings).toHaveLength(1);
  });
});

describe("F16: a guard of another scope protects nothing", () => {
  it.each([
    "function a(){ const router = Router(); router.use(requireAuth); }\n" +
      'function b(){ const router = Router(); router.delete("/admin/users", h); }',
    'function a(){ router.use(requireAuth); }\nfunction b(){ const router = Router(); router.post("/admin/users", h); }',
    'const router = Router();\nif (flag) { router.use(requireAuth); }\nrouter.post("/admin/users", h);',
    "function a(router) { router.use(requireAuth); }\nfunction b(router) { router.post(\"/admin/users\", h); }",
    'app.post("/admin/users", passport.authenticate("anonymous"), createUser);',
    'app.use(passport.authenticate(["jwt", "anonymous"]));\napp.post("/admin/users", createUser);',
  ])("reports the route: %s", (content) => {
    expect(routes(content).findings).toHaveLength(1);
  });

  it.each([
    'const router = Router();\nrouter.use(requireAuth);\nfunction mount() { router.post("/admin/users", h); }',
    'function b(){ const router = Router(); router.use(requireAuth); router.delete("/admin/users", h); }',
    'app.post("/admin/users", passport.authenticate("jwt"), createUser);',
  ])("keeps a guard that does apply: %s", (content) => {
    expect(routes(content).findings).toEqual([]);
  });
});

const lead = (file: string, snippet: string, ruleId = "ssrf") => ({
  ruleId,
  message: "synthetic lead",
  severity: "high" as const,
  file,
  startLine: 3,
  endLine: 3,
  snippet,
  cwe: null,
});

describe("F17: one long line does not end the run", () => {
  it("bounds the snippet and keeps the other leads", async () => {
    const report = await runCodeAudit({
      ...base,
      opengrepLeads: [lead("src/a.ts", "a ".repeat(9_000)), lead("src/b.ts", "fetch(url)")],
    });
    expect(report.findings).toHaveLength(2);
  });

  it("records a lead that cannot be converted as no_data", async () => {
    const report = await runCodeAudit({
      ...base,
      opengrepLeads: [lead(`src/${"deep/".repeat(2_000)}a.ts`, "fetch(url)"), lead("src/b.ts", "fetch(url)")],
    });
    expect(report.findings).toHaveLength(1);
    expect(report.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:opengrep-sarif-leads/unprocessed", status: "no_data" }),
    );
  });
});

describe("F35: a filtered lead does not fail the audit", () => {
  it("records lead coverage after the candidate rules", async () => {
    const report = await runCodeAudit({ ...base, opengrepLeads: [lead("tests/a.ts", "fetch(url)")] });
    expect(report.findings).toEqual([]);
    expect(report.gate.outcome).toBe("clean");
    expect(report.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:opengrep-sarif-leads", status: "pass" }),
    );
  });
});

describe("F31: pytest never invents a route", () => {
  it("skips a finding that names no method and path", async () => {
    const report = await runCodeAudit({
      ...base,
      opengrepLeads: [
        lead("src/a.ts", 'const u = base + "/tmp/cache";', "unauthenticated-route"),
        lead("src/b.ts", "fetch(url)", "ssrf"),
      ],
      generatePytest: true,
      generatePytestForCandidates: true,
    });
    const content = report.pytestFiles[0]!.content;
    expect(content.match(/pytest\.skip\(\n {8}f"Negative/g)).toHaveLength(2);
    expect(content).not.toContain("route_under_test =");
    expect(content).not.toContain("/admin/protected");
  });
});

describe("F34: contracted data does not travel in clear text", () => {
  const model: ModelProfile = {
    id: "synthetic-zdr",
    displayName: "synthetic",
    family: "mistral",
    privacyClass: "zdr-contract",
    roles: ["field_executor"],
    endpoint: "",
    directChineseVendorApi: false,
    license: "MIT",
    nonChineseStack: true,
    priority: 1,
    estimatedCostUsd: 0,
  };
  const admitted = (endpoint: string) =>
    new ModelRouter({ zdrAllowlistHosts: ["zdr.example.invalid", "127.0.0.1"] }, [{ ...model, endpoint }]).preflight({
      privacyClass: "zdr-contract",
      role: "field_executor",
    }).admitted;

  it("requires https unless the endpoint is loopback", () => {
    expect(admitted("http://zdr.example.invalid/v1")).toBe(false);
    expect(admitted("https://zdr.example.invalid/v1")).toBe(true);
    expect(admitted(`http://${LOOPBACK}:8080/v1`)).toBe(true);
  });
});
