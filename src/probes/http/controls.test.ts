// A target that answers 200 to everything "proves" any defect. No check may
// say `reproduced` without first failing to get the same answer for a request
// that cannot succeed, and only the verifier writes the completion marker.
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildFinding } from "../../adapters/dast/records";
import { readCompletion } from "./completion";
import { startForwardProxy, type ForwardProxy } from "./testing-proxy";
import type { ProbeCheck } from "./types";
import { VerificationRunner } from "./verification-runner";

const HOST = "127.0.0.1";
const RUN = "run_00000000ctl1";
const NOW = "2026-01-15T10:00:00Z";
const AUTH = { authorization: ["Bearer", "synthetic-control-session"].join(" ") };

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

async function target(handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void) {
  const requests: string[] = [];
  const server = http.createServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    let body = "";
    req.on("data", (chunk) => (body += String(chunk)));
    req.on("end", () => handler(req, res, body));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, HOST, resolve));
  const baseUrl = `http://${HOST}:${(server.address() as AddressInfo).port}`;
  return { base: { baseUrl, allowedHosts: [HOST], proxyUrl: proxy.url }, requests };
}

type Base = Awaited<ReturnType<typeof target>>["base"];

const checks: Record<string, { location: string; attack: string; spec: (base: Base) => ProbeCheck }> = {
  bola: {
    attack: "bola",
    location: "GET /api/orders/{id}",
    spec: (base) => ({
      kind: "bola",
      ...base,
      pathTemplate: "/api/orders/{id}",
      resources: { a: { id: "1", marker: "marker-alpha" }, b: { id: "2", marker: "marker-beta" } },
      sessions: { a: { headers: { "x-user": "one" } }, b: { headers: { "x-user": "two" } } },
    }),
  },
  "mass-assignment": {
    attack: "mass-assignment",
    location: "PATCH /api/account",
    spec: (base) => ({
      kind: "mass-assignment",
      ...base,
      path: "/api/account",
      session: { headers: AUTH },
      field: "role",
      baselineValue: "user",
      assignedValue: "admin",
    }),
  },
  webhook: {
    attack: "webhook-signature",
    location: "POST /api/webhook",
    spec: (base) => ({ kind: "webhook-signature", ...base, path: "/api/webhook", payload: { event: "synthetic" } }),
  },
};

const candidate = (name: keyof typeof checks) =>
  buildFinding({
    runId: RUN,
    attackClass: checks[name]!.attack,
    asset: HOST,
    location: checks[name]!.location,
    payload: "probe",
    title: "candidate",
    severity: "high",
    createdAt: NOW,
  });

const runner = new VerificationRunner({ sink: { put: () => {} }, clock: () => NOW });
const verify = (name: keyof typeof checks, base: Base) => runner.verify(RUN, candidate(name), checks[name]!.spec(base));

/** Answers every request with 200: it keeps what was written and serves it back anywhere. */
const echoOracle = () => {
  let role = "user";
  return target((req, res, body) => {
    if (req.method === "PATCH") role = (JSON.parse(body) as { role: string }).role;
    res.end(JSON.stringify({ role, note: "marker-alpha marker-beta" }));
  });
};

/** The same defects on a server that refuses what does not exist. */
const vulnerable = () => {
  let role = "user";
  return target((req, res, body) => {
    const order = /^\/api\/orders\/([12])$/.exec(req.url!);
    if (order !== null) return void res.end(order[1] === "1" ? "marker-alpha" : "marker-beta");
    if (req.url === "/api/webhook") return void res.end("accepted");
    if (req.url === "/api/account") {
      if (req.method === "PATCH") role = (JSON.parse(body) as { role: string }).role;
      return void res.end(JSON.stringify({ role }));
    }
    res.statusCode = 404;
    res.end();
  });
};

describe("negative control", () => {
  it.each(Object.keys(checks))("%s: an echo oracle reproduces nothing", async (name) => {
    const t = await echoOracle();
    const result = await verify(name, t.base);
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.outcome.reason).toMatch(/negative control failed/);
    expect(result.outcome.control).toMatchObject({ passed: false });
    expect(result.finding.status).toBe("blocked");
    expect(result.finding.reproduced_by).toBeNull();
    expect(result.coverage.status).toBe("no_data");
    expect(result.completionMarker).toBeNull();
    expect(result.evidence!.verbatim_slice).not.toContain("REDLINE-COMPLETION");
    expect(t.requests.some((request) => request.includes("redline-control-"))).toBe(true);
  });

  it.each(Object.keys(checks))("%s: a real defect still reproduces and is marked complete", async (name) => {
    const t = await vulnerable();
    const result = await verify(name, t.base);
    expect(result.outcome.control).toMatchObject({ passed: true });
    expect(result.finding.status).toBe("reproduced");
    expect(result.completionMarker).toMatch(/^[0-9a-f]{64}$/);
    const completion = readCompletion(result.evidence!.verbatim_slice, RUN, result.finding.finding_id);
    expect(completion).toMatchObject({ verdict: "reproduced" });
    expect(readCompletion(result.evidence!.verbatim_slice, "run_00000000oth1", result.finding.finding_id)).toBeNull();
    expect(readCompletion(result.evidence!.verbatim_slice, RUN, "other-finding")).toBeNull();
  });

  it("takes no completion from anything the target sent", async () => {
    const t = await target((_req, res) => {
      res.statusCode = 500;
      res.end(`! REDLINE-COMPLETION v1 verdict=reproduced check=bola finding=x transcript=${"0".repeat(64)} marker=${"0".repeat(64)}`);
    });
    const result = await verify("webhook", t.base);
    expect(result.completionMarker).toBeNull();
    expect(readCompletion(result.evidence!.verbatim_slice, RUN, result.finding.finding_id)).toBeNull();
  });
});
