import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { buildFinding } from "../../adapters/dast/records";
import { MAX_SLICE_BYTES, parseJson, validateContract, type EvidenceRecord, type Finding, type Severity } from "../../contracts/index";
import {
  VerificationRunner,
  type BolaSpec,
  type EvidenceSink,
  type MassAssignmentSpec,
  type ProbeCheck,
  type RateLimitSpoofSpec,
  type SessionRevocationSpec,
  type WebhookSignatureSpec,
} from "./index";
import { startForwardProxy, type ForwardProxy } from "./testing-proxy";

const LOOPBACK = "127.0.0.1";
const RUN = "run_00000000demo";
const FIXED_NOW = "2026-01-15T10:05:00.250Z";
const CREATED = "2026-01-15T10:00:00Z";
const TOKEN_A = ["synthetic", "session", "role-a"].join("-");
const TOKEN_B = ["synthetic", "session", "role-b"].join("-");
const TOKEN_ADMIN = ["synthetic", "session", "admin"].join("-");
const MARKER_A = ["owner", "marker", "alpha"].join("-");
const MARKER_B = ["owner", "marker", "beta"].join("-");

interface TestState {
  mode: "vulnerable" | "fixed";
  accountRole: string;
  blocked: Set<string>;
  rateByKey: Map<string, number>;
  requests: { method: string; path: string; headers: IncomingMessage["headers"]; body: string }[];
  webhookHeaders: IncomingMessage["headers"] | null;
}

const ORDERS: Record<string, { owner: "a" | "b"; marker: string }> = {
  "1001": { owner: "a", marker: MARKER_A },
  "1002": { owner: "b", marker: MARKER_B },
};

let state: TestState;
let server: Server;
let baseUrl: string;
let proxy: ForwardProxy;

function resetState(mode: "vulnerable" | "fixed"): void {
  state = {
    mode,
    accountRole: "user",
    blocked: new Set(),
    rateByKey: new Map(),
    requests: [],
    webhookHeaders: null,
  };
}

function respond(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(payload));
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string));
  return Buffer.concat(chunks).toString("utf8");
}

function tokenRole(token: string): "a" | "b" | "admin" | null {
  if (token === TOKEN_A) return "a";
  if (token === TOKEN_B) return "b";
  if (token === TOKEN_ADMIN) return "admin";
  return null;
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const method = req.method ?? "GET";
  const url = new URL(req.url ?? "/", `http://${LOOPBACK}`);
  const body = await readBody(req);
  state.requests.push({ method, path: url.pathname, headers: req.headers, body });
  const authorization = typeof req.headers.authorization === "string" ? req.headers.authorization : "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice("Bearer ".length) : "";
  const role = tokenRole(token);

  const orderMatch = /^\/api\/orders\/([^/]+)$/.exec(url.pathname);
  if (orderMatch !== null && method === "GET") {
    const id = orderMatch[1]!;
    const order = ORDERS[id];
    if (order === undefined) return respond(res, 404, { error: "not found" });
    if (role !== "a" && role !== "b") return respond(res, 401, { error: "unauthorized" });
    if (state.mode === "vulnerable" || role === order.owner) {
      return respond(res, 200, { id, marker: order.marker });
    }
    return respond(res, 403, { error: "forbidden" });
  }

  if (url.pathname === "/api/account" && method === "GET") {
    if (role !== "a") return respond(res, 401, { error: "unauthorized" });
    return respond(res, 200, { role: state.accountRole });
  }
  if (url.pathname === "/api/account" && (method === "PATCH" || method === "PUT" || method === "POST")) {
    if (role !== "a") return respond(res, 401, { error: "unauthorized" });
    let parsed: unknown;
    try {
      parsed = parseJson(body === "" ? "{}" : body);
    } catch {
      return respond(res, 400, { error: "invalid json" });
    }
    const fields = typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
    if (state.mode === "vulnerable" && typeof fields.role === "string") {
      state.accountRole = fields.role;
    }
    return respond(res, 200, { role: state.accountRole });
  }

  if (url.pathname === "/api/me" && method === "GET") {
    if (role !== "a") return respond(res, 401, { error: "unauthorized" });
    if (state.blocked.has(TOKEN_A) && state.mode === "fixed") {
      return respond(res, 401, { error: "session revoked" });
    }
    return respond(res, 200, { ok: true });
  }

  if (url.pathname === "/api/admin/account" && method === "GET") {
    if (role !== "admin") return respond(res, 403, { error: "admin only" });
    return respond(res, 200, { blocked: state.blocked.has(TOKEN_A) });
  }

  if ((url.pathname === "/api/admin/block" || url.pathname === "/api/admin/unblock") && method === "POST") {
    if (role !== "admin") return respond(res, 403, { error: "admin only" });
    if (url.pathname === "/api/admin/block") state.blocked.add(TOKEN_A);
    else state.blocked.delete(TOKEN_A);
    return respond(res, 200, { ok: true });
  }

  if (url.pathname === "/api/webhook" && method === "POST") {
    state.webhookHeaders = req.headers;
    if (state.mode === "vulnerable") return respond(res, 200, { accepted: true });
    const signature = req.headers["x-signature"];
    if (typeof signature === "string" && signature === "synthetic-signature") {
      return respond(res, 200, { accepted: true });
    }
    return respond(res, 401, { error: "signature required" });
  }

  if (url.pathname === "/api/rate-limited") {
    const forwarded = typeof req.headers["x-forwarded-for"] === "string" ? req.headers["x-forwarded-for"] : "none";
    const key = state.mode === "vulnerable" ? forwarded : "global";
    const count = (state.rateByKey.get(key) ?? 0) + 1;
    state.rateByKey.set(key, count);
    if (count > 3) return respond(res, 429, { error: "rate limited" });
    return respond(res, 200, { ok: true });
  }

  return respond(res, 404, { error: "not found" });
}

beforeAll(async () => {
  server = createServer((req, res) => {
    handle(req, res).catch(() => respond(res, 500, { error: "test server failed" }));
  });
  await new Promise<void>((resolve) => server.listen(0, LOOPBACK, resolve));
  const address = server.address() as AddressInfo;
  baseUrl = `http://${LOOPBACK}:${address.port}`;
  proxy = await startForwardProxy();
});

afterAll(async () => {
  await proxy.close();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  resetState("vulnerable");
});

class MemorySink implements EvidenceSink {
  readonly records = new Map<string, EvidenceRecord>();
  put(record: EvidenceRecord): void {
    this.records.set(record.evidence_id, record);
  }
  has(evidenceId: string): boolean {
    return this.records.has(evidenceId);
  }
}

function makeRunner(sink: EvidenceSink = new MemorySink()): VerificationRunner {
  return new VerificationRunner({
    sink,
    clock: () => FIXED_NOW,
    targetRevision: "test-rev-1",
    guaranteeLevel: "none",
  });
}

function session(token: string) {
  return { headers: { authorization: `Bearer ${token}` } };
}

function base() {
  return { baseUrl, allowedHosts: [LOOPBACK], proxyUrl: proxy.url };
}

function candidate(attackClass: string, location: string, title: string, severity: Severity = "high"): Finding {
  return buildFinding({
    runId: RUN,
    attackClass,
    asset: LOOPBACK,
    location,
    payload: `probe=${attackClass}`,
    title,
    severity,
    evidenceIds: [],
    createdAt: CREATED,
    updatedAt: CREATED,
  });
}

function bolaSpec(): BolaSpec {
  return {
    kind: "bola",
    ...base(),
    pathTemplate: "/api/orders/{id}",
    resources: {
      a: { id: "1001", marker: MARKER_A },
      b: { id: "1002", marker: MARKER_B },
    },
    sessions: { a: session(TOKEN_A), b: session(TOKEN_B) },
  };
}

function massAssignmentSpec(): MassAssignmentSpec {
  return {
    kind: "mass-assignment",
    ...base(),
    path: "/api/account",
    method: "PATCH",
    session: session(TOKEN_A),
    field: "role",
    baselineValue: "user",
    assignedValue: "admin",
  };
}

function revocationSpec(): SessionRevocationSpec {
  return {
    kind: "session-revocation",
    ...base(),
    checkPath: "/api/me",
    session: session(TOKEN_A),
    adminSession: session(TOKEN_ADMIN),
    block: { method: "POST", path: "/api/admin/block" },
    restore: { method: "POST", path: "/api/admin/unblock" },
    confirm: { path: "/api/admin/account", field: "blocked", blockedValue: true },
  };
}

function webhookSpec(): WebhookSignatureSpec {
  return {
    kind: "webhook-signature",
    ...base(),
    path: "/api/webhook",
    payload: { event: "order.created", id: "1001" },
    headers: { "x-signature": "stale-signature" },
  };
}

function rateLimitSpec(): RateLimitSpoofSpec {
  return {
    kind: "rate-limit-xff",
    ...base(),
    path: "/api/rate-limited",
    maxRequests: 5,
    spoofAddresses: ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"],
    session: session(TOKEN_A),
  };
}

function expectValid(kind: "finding" | "evidence-record" | "coverage-ledger", record: unknown): void {
  const result = validateContract(kind, record);
  expect(result.ok, result.ok ? "" : result.problems.join("; ")).toBe(true);
}

function expectNoSecrets(evidence: EvidenceRecord, secrets: readonly string[]): void {
  expect(Buffer.byteLength(evidence.verbatim_slice, "utf8")).toBeLessThanOrEqual(MAX_SLICE_BYTES);
  const serialized = JSON.stringify(evidence);
  for (const secret of secrets) {
    expect(evidence.verbatim_slice, `slice leaked ${secret}`).not.toContain(secret);
    expect(serialized, `record leaked ${secret}`).not.toContain(secret);
    expect(evidence.command_argv_sanitized.join(" ")).not.toContain(secret);
  }
}

describe("BOLA/IDOR matrix", () => {
  it("reproduces on the vulnerable server with stored, sanitized evidence", async () => {
    resetState("vulnerable");
    const sink = new MemorySink();
    const runner = makeRunner(sink);
    const result = await runner.verify(RUN, candidate("bola", "GET /api/orders/{id}", "Order of another user is readable"), bolaSpec());
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.finding.status).toBe("reproduced");
    expect(result.finding.reproduced_by).toEqual({
      kind: "deterministic_reexecutor",
      version: "0.1.0",
      evidence_id: result.evidence!.evidence_id,
      ts: FIXED_NOW,
    });
    expect(result.finding.refuted_by).toBeNull();
    expect(result.finding.evidence_ids).toContain(result.evidence!.evidence_id);
    expect(result.evidence).not.toBeNull();
    expect(sink.records.has(result.evidence!.evidence_id)).toBe(true);
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(result.coverage.status).toBe("fail");
    expect(result.coverage.coverage_ref).toBe("route:GET /api/orders/{id}");
    expect(result.coverage.evidence_id).toBe(result.evidence!.evidence_id);
    expect(result.evidence!.verbatim_slice).toContain("GET /api/orders/1001");
    expect(result.evidence!.verbatim_slice).toContain("HTTP/1.1 200");
    expect(result.evidence!.verbatim_slice).toContain("[REDACTED:header]");
    expectNoSecrets(result.evidence!, [TOKEN_A, TOKEN_B]);
  });

  it("refutes on the fixed server without a false reproduced", async () => {
    resetState("fixed");
    const sink = new MemorySink();
    const runner = makeRunner(sink);
    const result = await runner.verify(RUN, candidate("bola", "GET /api/orders/{id}", "Order of another user is readable"), bolaSpec());
    expect(result.outcome.verdict).toBe("refuted");
    expect(result.finding.status).toBe("refuted");
    expect(result.finding.reproduced_by).toBeNull();
    expect(result.finding.refuted_by).toMatchObject({ kind: "deterministic_check", actor: "probe-engine" });
    expect(result.finding.evidence_ids).toContain(result.evidence!.evidence_id);
    expect(result.coverage.status).toBe("pass");
    expect(result.coverage.evidence_id).toBe(result.evidence!.evidence_id);
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(sink.records.has(result.evidence!.evidence_id)).toBe(true);
    expectNoSecrets(result.evidence!, [TOKEN_A, TOKEN_B]);
  });

  it("blocks honestly when an owner baseline is not established", async () => {
    resetState("fixed");
    const spec = bolaSpec();
    spec.sessions.b = session(["not", "a", "valid", "token"].join("-"));
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("bola", "GET /api/orders/{id}", "Order of another user is readable"), spec);
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.finding.status).toBe("blocked");
    expect(result.finding.reproduced_by).toBeNull();
    expect(result.finding.refuted_by).toBeNull();
    expect(result.coverage.status).toBe("no_data");
    expect(result.coverage.reason).not.toBeNull();
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
  });
});

describe("mass-assignment on own account", () => {
  it("reproduces and rolls the account back on the vulnerable server", async () => {
    resetState("vulnerable");
    const sink = new MemorySink();
    const runner = makeRunner(sink);
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /api/account", "Role can be assigned"), massAssignmentSpec());
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.finding.status).toBe("reproduced");
    expect(result.outcome.cleanup).toEqual({ attempted: true, restored: true, detail: null });
    expect(state.accountRole, "rollback restored the original role").toBe("user");
    const patches = state.requests.filter((request) => request.method === "PATCH" && request.path === "/api/account");
    expect(patches).toHaveLength(2);
    expect(parseJson(patches[1]!.body)).toEqual({ role: "user" });
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(result.coverage.status).toBe("fail");
    expectNoSecrets(result.evidence!, [TOKEN_A]);
  });

  it("refutes when the fixed server ignores the field", async () => {
    resetState("fixed");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /api/account", "Role can be assigned"), massAssignmentSpec());
    expect(result.outcome.verdict).toBe("refuted");
    expect(result.finding.status).toBe("refuted");
    expect(state.accountRole).toBe("user");
    expect(result.outcome.cleanup?.restored).toBe(true);
    expect(result.coverage.status).toBe("pass");
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expectNoSecrets(result.evidence!, [TOKEN_A]);
  });
});

describe("session invalidation after block", () => {
  it("reproduces when the old session still works after the block", async () => {
    resetState("vulnerable");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("session-revocation", "GET /api/me", "Session survives block"), revocationSpec());
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.finding.status).toBe("reproduced");
    expect(result.outcome.cleanup).toEqual({ attempted: true, restored: true, detail: null });
    expect(state.blocked.size).toBe(0);
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(result.coverage.status).toBe("fail");
    expectNoSecrets(result.evidence!, [TOKEN_A, TOKEN_ADMIN]);
  });

  it("refutes when the fixed server rejects the old session with 401", async () => {
    resetState("fixed");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("session-revocation", "GET /api/me", "Session survives block"), revocationSpec());
    expect(result.outcome.verdict).toBe("refuted");
    expect(result.finding.status).toBe("refuted");
    expect(result.outcome.details.afterStatus).toBe(401);
    expect(state.blocked.size).toBe(0);
    expect(result.coverage.status).toBe("pass");
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expectNoSecrets(result.evidence!, [TOKEN_A, TOKEN_ADMIN]);
  });
});

describe("webhook signature", () => {
  it("reproduces when an unsigned event is accepted", async () => {
    resetState("vulnerable");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("webhook-signature", "POST /api/webhook", "Unsigned webhook accepted"), webhookSpec());
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.finding.status).toBe("reproduced");
    expect(state.webhookHeaders).not.toBeNull();
    expect(Object.keys(state.webhookHeaders!).some((name) => name.includes("signature"))).toBe(false);
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(result.coverage.status).toBe("fail");
  });

  it("refutes when the fixed server rejects the unsigned event with 401", async () => {
    resetState("fixed");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("webhook-signature", "POST /api/webhook", "Unsigned webhook accepted"), webhookSpec());
    expect(result.outcome.verdict).toBe("refuted");
    expect(result.finding.status).toBe("refuted");
    expect(result.outcome.details.status).toBe(401);
    expect(result.coverage.status).toBe("pass");
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
  });
});

describe("rate limit against X-Forwarded-For spoofing", () => {
  it("reproduces when rotating X-Forwarded-For bypasses the limit", async () => {
    resetState("vulnerable");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("rate-limit-xff", "GET /api/rate-limited", "Rate limit trusts XFF"), rateLimitSpec());
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.finding.status).toBe("reproduced");
    expect(result.outcome.details.statuses).toEqual([200, 200, 200, 200, 200]);
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expect(result.coverage.status).toBe("fail");
    expectNoSecrets(result.evidence!, [TOKEN_A]);
  });

  it("refutes when the fixed server enforces the limit across spoofed addresses", async () => {
    resetState("fixed");
    const runner = makeRunner();
    const result = await runner.verify(RUN, candidate("rate-limit-xff", "GET /api/rate-limited", "Rate limit trusts XFF"), rateLimitSpec());
    expect(result.outcome.verdict).toBe("refuted");
    expect(result.finding.status).toBe("refuted");
    expect(result.outcome.details.controlStatuses).toEqual([200, 200, 200, 429]);
    expect(result.outcome.details.statuses).toEqual([429, 429, 429, 429, 429]);
    expect(result.coverage.status).toBe("pass");
    expectValid("finding", result.finding);
    expectValid("evidence-record", result.evidence);
    expectValid("coverage-ledger", result.coverage);
    expectNoSecrets(result.evidence!, [TOKEN_A]);
  });
});

describe("verification invariants", () => {
  it("never sets reproduced in the fixed mode across every check", async () => {
    resetState("fixed");
    const checks: [ProbeCheck, string][] = [
      [bolaSpec(), "GET /api/orders/{id}"],
      [massAssignmentSpec(), "PATCH /api/account"],
      [revocationSpec(), "GET /api/me"],
      [webhookSpec(), "POST /api/webhook"],
      [rateLimitSpec(), "GET /api/rate-limited"],
    ];
    const sink = new MemorySink();
    const runner = makeRunner(sink);
    for (const [check, location] of checks) {
      const result = await runner.verify(RUN, candidate(check.kind, location, "Fixed target candidate"), check);
      expect(result.finding.status, check.kind).toBe("refuted");
      expect(result.finding.reproduced_by, check.kind).toBeNull();
      expect(result.outcome.verdict, check.kind).toBe("refuted");
      expect(result.evidence, check.kind).not.toBeNull();
      expectValid("finding", result.finding);
      expectValid("evidence-record", result.evidence);
      expectValid("coverage-ledger", result.coverage);
      expectNoSecrets(result.evidence!, [TOKEN_A, TOKEN_B, TOKEN_ADMIN]);
    }
    expect(sink.records.size).toBe(checks.length);
  });

  it("does not reference evidence that was not stored", async () => {
    resetState("vulnerable");
    const failingSink: EvidenceSink = {
      put() {
        throw new Error("disk full");
      },
      has() {
        return false;
      },
    };
    const runner = makeRunner(failingSink);
    const result = await runner.verify(RUN, candidate("bola", "GET /api/orders/{id}", "Order of another user is readable"), bolaSpec());
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.finding.status).toBe("blocked");
    expect(result.finding.reproduced_by).toBeNull();
    expect(result.finding.evidence_ids).toEqual([]);
    expect(result.evidence).toBeNull();
    expect(result.coverage.status).toBe("no_data");
    expect(result.coverage.evidence_id).toBeNull();
    expectValid("finding", result.finding);
    expectValid("coverage-ledger", result.coverage);
  });

  it("refuses targets outside the allowed hosts", async () => {
    resetState("vulnerable");
    const spec = bolaSpec();
    spec.allowedHosts = ["example.com"];
    const runner = makeRunner();
    await expect(
      runner.verify(RUN, candidate("bola", "GET /api/orders/{id}", "Order of another user is readable"), spec),
    ).rejects.toMatchObject({ code: "scope_violation" });
  });
});
