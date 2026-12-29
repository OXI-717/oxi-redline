import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { createServer as createTcpServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildFinding } from "../../adapters/dast/records";
import type { EvidenceRecord, Finding } from "../../contracts/index";
import { sendHttp } from "./client";
import { startForwardProxy, type ForwardProxy } from "./testing-proxy";
import type { ProbeCheck } from "./types";
import { VerificationRunner } from "./verification-runner";

const LOOPBACK = "127.0.0.1";

const RUN = "run_00000000rvw1";
const HOST = "127.0.0.1";
const NOW = "2026-12-28T12:00:00Z";
const AUTH = { authorization: ["Bearer", "synthetic-review-session"].join(" ") };

let proxy: ForwardProxy;
const servers: http.Server[] = [];
beforeAll(async () => {
  proxy = await startForwardProxy();
});
afterAll(async () => {
  await proxy.close();
  for (const server of servers) {
    server.closeAllConnections();
    server.close();
  }
});

interface Target {
  baseUrl: string;
  allowedHosts: string[];
  proxyUrl: string;
  requests: string[];
}

async function target(handler: http.RequestListener): Promise<Target> {
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    handler(req, res);
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, HOST, resolve));
  const baseUrl = `http://${HOST}:${(server.address() as AddressInfo).port}`;
  return { baseUrl, allowedHosts: [HOST], proxyUrl: proxy.url, requests };
}

function candidate(attackClass: string, location: string, extra: Partial<Finding> = {}, asset = HOST): Finding {
  const finding = buildFinding({
    runId: RUN,
    attackClass,
    asset,
    location,
    payload: `probe=${attackClass}`,
    title: "candidate",
    severity: "high",
    createdAt: NOW,
  });
  return { ...finding, ...extra };
}

const stored: EvidenceRecord[] = [];
const runner = new VerificationRunner({ sink: { put: (record) => void stored.push(record) }, clock: () => NOW });

const base = (t: Target) => ({ baseUrl: t.baseUrl, allowedHosts: t.allowedHosts, proxyUrl: t.proxyUrl });
const bola = (t: Target): ProbeCheck => ({
  kind: "bola",
  ...base(t),
  pathTemplate: "/o/{id}",
  resources: { a: { id: "1", marker: "marker-1" }, b: { id: "2", marker: "marker-2" } },
  sessions: { a: { headers: { "x-user": "1" } }, b: { headers: { "x-user": "2" } } },
});
const massAssignment = (t: Target, extra: Record<string, unknown> = {}): ProbeCheck => ({
  kind: "mass-assignment",
  ...base(t),
  path: "/me",
  session: { headers: AUTH },
  field: "role",
  baselineValue: "user",
  assignedValue: "admin",
  ...extra,
});
const rateLimit = (t: Target, maxRequests: number): ProbeCheck => ({
  kind: "rate-limit-xff",
  ...base(t),
  path: "/x",
  maxRequests,
  spoofAddresses: ["198.51.100.1", "198.51.100.2"],
});

const body = async (req: http.IncomingMessage): Promise<string> => {
  let text = "";
  for await (const chunk of req) text += String(chunk);
  return text;
};

describe("F2: no request bypasses the proxy", () => {
  it("sends http targets in absolute form", async () => {
    const t = await target((_req, res) => res.end("ok"));
    const before = proxy.seen.length;
    const exchange = await sendHttp({ ...base(t), method: "GET", path: "/a?b=1" });
    expect(exchange.response?.status).toBe(200);
    expect(proxy.seen.slice(before)).toEqual([`GET ${t.baseUrl}/a?b=1`]);
  });

  it.each([undefined, "", "ftp://127.0.0.1:1", "not a url"])("fails closed for proxy %j", async (proxyUrl) => {
    const t = await target((_req, res) => res.end("ok"));
    const check = { ...rateLimit(t, 3), proxyUrl: proxyUrl as string };
    await expect(runner.verify(RUN, candidate("rate-limit", "GET /x"), check)).rejects.toMatchObject({
      code: "invalid_config",
    });
    expect(t.requests).toEqual([]);
  });

  it("does not fall back to a direct request when the proxy is down", async () => {
    const t = await target((_req, res) => res.end("ok"));
    const exchange = await sendHttp({ ...base(t), proxyUrl: `http://${LOOPBACK}:1`, method: "GET", path: "/" });
    expect(exchange.response).toBeNull();
    expect(t.requests).toEqual([]);
  });

  it("tunnels https targets through CONNECT and speaks TLS inside it", async () => {
    let first: number | undefined;
    const raw = createTcpServer((socket) => socket.once("data", (data) => ((first = data[0]), socket.destroy())));
    await new Promise<void>((resolve) => raw.listen(0, HOST, resolve));
    const port = (raw.address() as AddressInfo).port;
    const before = proxy.seen.length;
    const exchange = await sendHttp({
      baseUrl: `https://${HOST}:${port}`,
      allowedHosts: [HOST],
      proxyUrl: proxy.url,
      method: "GET",
      path: "/",
    });
    raw.close();
    expect(exchange.response).toBeNull();
    expect(proxy.seen.slice(before)).toEqual([`CONNECT ${HOST}:${port}`]);
    expect(first).toBe(0x16); // TLS handshake record
  });

  it("reports a refused CONNECT without trying another route", async () => {
    const refusing = await target((_req, res) => res.end());
    servers.at(-1)!.on("connect", (_req, socket) => socket.end("HTTP/1.1 403 Forbidden\r\n\r\n"));
    const exchange = await sendHttp({
      baseUrl: "https://example.invalid",
      allowedHosts: ["example.invalid"],
      proxyUrl: refusing.baseUrl,
      method: "GET",
      path: "/",
    });
    expect(exchange.error).toBe("proxy_connect_refused_403");
  });

  // Runtime CA injection needs Node 22.19 or later.
  it.skipIf(typeof tls.setDefaultCACertificates !== "function")("completes an https exchange through the tunnel", async () => {
    const dir = mkdtempSync(join(tmpdir(), "redline-tls-"));
    const previous = tls.getCACertificates("default");
    try {
      const [key, cert] = [join(dir, "key.pem"), join(dir, "cert.pem")];
      execFileSync("openssl", [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
        "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", key, "-out", cert,
      ], { stdio: "ignore" });
      tls.setDefaultCACertificates([...previous, readFileSync(cert, "utf8")]);
      const server = https.createServer({ key: readFileSync(key), cert: readFileSync(cert) }, async (req, res) => {
        res.end(`${req.method} ${req.url} ${req.headers.host} ${await body(req)}`);
      });
      await new Promise<void>((resolve) => server.listen(0, HOST, resolve));
      const port = (server.address() as AddressInfo).port;
      const exchange = await sendHttp({
        baseUrl: `https://${HOST}:${port}`,
        allowedHosts: [HOST],
        proxyUrl: proxy.url,
        method: "POST",
        path: "/p",
        body: "{}",
      });
      server.closeAllConnections();
      server.close();
      expect(exchange.error).toBeNull();
      expect(exchange.response?.body).toBe(`POST /p ${HOST}:${port} {}`);
    } finally {
      tls.setDefaultCACertificates(previous);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("F28: one deadline for the whole exchange", () => {
  it("stops a response that drips forever", async () => {
    const timers: NodeJS.Timeout[] = [];
    const t = await target((_req, res) => {
      const timer = setInterval(() => res.write("x"), 50);
      timers.push(timer);
      res.on("close", () => clearInterval(timer));
    });
    const started = Date.now();
    const exchange = await sendHttp({ ...base(t), method: "GET", path: "/", timeoutMs: 300 });
    timers.forEach((timer) => clearInterval(timer));
    expect(exchange).toMatchObject({ response: null, error: "timeout" });
    expect(Date.now() - started).toBeLessThan(2_000);
  });
});

describe("F9: reproduced needs a control run", () => {
  it("blocks when no limit shows without spoofing", async () => {
    const t = await target((_req, res) => res.end("ok"));
    for (const maxRequests of [1, 4]) {
      const result = await runner.verify(RUN, candidate("rate-limit", "GET /x"), rateLimit(t, maxRequests));
      expect(result.outcome.verdict).toBe("blocked");
      expect(result.coverage.status).toBe("no_data");
    }
  });

  it("blocks when the limit window resets before the confirmation", async () => {
    let count = 0;
    const t = await target((_req, res) => {
      count += 1;
      res.statusCode = count === 2 ? 429 : 200;
      res.end();
    });
    const result = await runner.verify(RUN, candidate("rate-limit", "GET /x"), rateLimit(t, 3));
    expect(result.outcome.verdict).toBe("blocked");
  });

  it("does not count the proxy's own rate limit as the target's", async () => {
    const t = await target((_req, res) => {
      res.statusCode = 429;
      res.end("429 request rate limit exceeded\n");
    });
    const result = await runner.verify(RUN, candidate("rate-limit", "GET /x"), rateLimit(t, 3));
    expect(result.outcome.verdict).toBe("blocked");
  });

  it("does not block an account when the path is public", async () => {
    const t = await target((_req, res) => res.end("{}"));
    const result = await runner.verify(RUN, candidate("session-revocation", "GET /public"), {
      kind: "session-revocation",
      ...base(t),
      checkPath: "/public",
      session: { headers: AUTH },
      block: { method: "POST", path: "/admin/block" },
    });
    expect(result.outcome.verdict).toBe("blocked");
    expect(t.requests).toEqual(["GET /public"]);
  });
});

describe("F10: refuted needs an explicit denial", () => {
  const owned = (cross: (res: http.ServerResponse, id: string) => void) =>
    target((req, res) => {
      const id = req.url!.split("/").pop()!;
      if (req.headers["x-user"] === id) res.end(`marker-${id}`);
      else cross(res, id);
    });

  it.each([500, 401, 405, 429, 200, 302])("BOLA stays undecided for status %i", async (status) => {
    const t = await owned((res) => {
      res.statusCode = status;
      res.end("other");
    });
    const result = await runner.verify(RUN, candidate("bola", "GET /o/{id}"), bola(t));
    expect(result.finding.status).toBe("blocked");
    expect(result.coverage.status).toBe("no_data");
  });

  it("BOLA stays undecided when the marker may be past the cut", async () => {
    const t = await owned((res, id) => res.end(`${"x".repeat(200_000)}marker-${id}`));
    const result = await runner.verify(RUN, candidate("bola", "GET /o/{id}"), bola(t));
    expect(result.finding.status).toBe("blocked");
  });

  it.each([403, 404])("BOLA is refuted by status %i", async (status) => {
    const t = await owned((res) => {
      res.statusCode = status;
      res.end();
    });
    const result = await runner.verify(RUN, candidate("bola", "GET /o/{id}"), bola(t));
    expect(result.finding.status).toBe("refuted");
  });

  const writeAnswers = (status: number, readbackStatus = 200, rollbackStatus = status) => {
    let writes = 0;
    return target((req, res) => {
      if (req.method === "GET") {
        res.statusCode = writes > 0 ? readbackStatus : 200;
        res.end(JSON.stringify({ role: "user" }));
        return;
      }
      writes += 1;
      res.statusCode = writes === 1 ? status : rollbackStatus;
      res.end("{}");
    });
  };

  it.each([401, 404, 405, 415, 429, 500, 202])("mass assignment stays undecided for write status %i", async (status) => {
    const t = await writeAnswers(status);
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.finding.status).toBe("blocked");
  });

  it("mass assignment stays undecided when the readback fails", async () => {
    const t = await writeAnswers(200, 500);
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.finding.status).toBe("blocked");
  });

  it.each([400, 403, 422])("mass assignment is refuted by status %i when the rollback is accepted", async (status) => {
    const t = await writeAnswers(status, 200, 200);
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.finding.status).toBe("refuted");
  });

  it.each([400, 403, 422])("mass assignment stays undecided when every write gets %i", async (status) => {
    const t = await writeAnswers(status);
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.finding.status).toBe("blocked");
  });
});

describe("F11: a failed rollback is recorded", () => {
  it("adds a fail coverage entry and marks the evidence", async () => {
    let role = "user";
    let writes = 0;
    const t = await target((req, res) => {
      if (req.method === "GET") return void res.end(JSON.stringify({ role }));
      writes += 1;
      if (writes === 1) role = "admin";
      else res.statusCode = 500;
      res.end("{}");
    });
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.outcome.cleanup).toMatchObject({ attempted: true, restored: false });
    expect(result.cleanupCoverage).toMatchObject({
      status: "fail",
      coverage_ref: "route:PATCH /me#cleanup",
      evidence_id: result.evidence!.evidence_id,
    });
    expect(result.evidence!.verbatim_slice.startsWith("! CLEANUP FAILED")).toBe(true);
  });

  it("has no cleanup entry after a successful rollback", async () => {
    let role = "user";
    const t = await target(async (req, res) => {
      if (req.method !== "GET") role = (JSON.parse(await body(req)) as { role: string }).role;
      res.end(JSON.stringify({ role }));
    });
    const result = await runner.verify(RUN, candidate("mass-assignment", "PATCH /me"), massAssignment(t));
    expect(result.cleanupCoverage).toBeNull();
  });

  it("refuses POST and sends the whole snapshot with PUT", async () => {
    const written: unknown[] = [];
    let resource = { role: "user", name: "synthetic", quota: 3 };
    const t = await target(async (req, res) => {
      if (req.method === "PUT") {
        resource = JSON.parse(await body(req)) as typeof resource;
        written.push(resource);
      }
      res.end(JSON.stringify(resource));
    });
    const post = massAssignment(t, { method: "POST" });
    await expect(runner.verify(RUN, candidate("mass-assignment", "POST /me"), post)).rejects.toMatchObject({
      code: "invalid_config",
    });
    expect(t.requests).toEqual([]);
    await runner.verify(RUN, candidate("mass-assignment", "PUT /me"), massAssignment(t, { method: "PUT" }));
    expect(written).toEqual([
      { role: "admin", name: "synthetic", quota: 3 },
      { role: "user", name: "synthetic", quota: 3 },
    ]);
  });
});

describe("F12: a candidate is bound to its check", () => {
  const cases: [string, Finding][] = [
    ["another run", { ...candidate("rate-limit", "GET /x"), run_id: "run_00000000oth1" }],
    ["another asset", candidate("rate-limit", "GET /x", {}, "other-app")],
    ["another attack class", candidate("sql-injection", "GET /x")],
    ["another route", candidate("rate-limit", "GET /y")],
    ["another method", candidate("rate-limit", "DELETE /x")],
    ["a source location", candidate("rate-limit", "src/db.py:10")],
    ["another origin", candidate("rate-limit", "GET https://example.com/x")],
  ];

  it.each(cases)("refuses %s before any request", async (_name, finding) => {
    const t = await target((_req, res) => res.end());
    await expect(runner.verify(RUN, finding, rateLimit(t, 3))).rejects.toMatchObject({ code: "candidate_mismatch" });
    expect(t.requests).toEqual([]);
  });

  it("accepts a declared asset and an equivalent route template", async () => {
    const t = await target((_req, res) => {
      res.statusCode = 403;
      res.end();
    });
    const result = await runner.verify(RUN, candidate("bola", "GET /o/:orderId", {}, "shop"), {
      ...bola(t),
      asset: "shop",
    });
    expect(result.outcome.verdict).toBe("blocked");
  });

  it.each(["refuted", "blocked"])("keeps an earlier reproduction when this run ends %s", async (ending) => {
    const t = await target((req, res) => {
      const id = req.url!.split("/").pop()!;
      if (req.headers["x-user"] === id) return void res.end(`marker-${id}`);
      res.statusCode = ending === "refuted" ? 403 : 500;
      res.end();
    });
    const earlier = candidate("bola", "GET /o/{id}", {
      status: "reproduced",
      evidence_ids: ["evd_00000000rvw1"],
      reproduced_by: { kind: "deterministic_reexecutor", version: "0.1.0", evidence_id: "evd_00000000rvw1", ts: NOW },
    });
    const result = await runner.verify(RUN, earlier, bola(t));
    expect(result.finding.status).toBe("reproduced");
    expect(result.finding.reproduced_by).toEqual(earlier.reproduced_by);
    expect(result.coverage.status).toBe("no_data");
  });
});
