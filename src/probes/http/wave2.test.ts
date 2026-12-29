// Regression tests for the wave 2 security review: R4-R9. Every case is a way a
// check answered `refuted` or `reproduced` without having proved it.
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildFinding } from "../../adapters/dast/records";
import { sendHttp } from "./client";
import { startForwardProxy, type ForwardProxy } from "./testing-proxy";
import type { BolaSpec, ProbeCheck, SessionRevocationSpec } from "./types";
import { VerificationRunner } from "./verification-runner";

const HOST = "127.0.0.1";
const RUN = "run_00000000wav2";
const NOW = "2026-01-15T10:00:00Z";
const AUTH = { authorization: ["Bearer", "synthetic-wave-session"].join(" ") };
const ADMIN = { authorization: ["Bearer", "synthetic-wave-admin"].join(" ") };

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
  const requests: http.IncomingMessage[] = [];
  const server = http.createServer((req, res) => {
    requests.push(req);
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

const runner = new VerificationRunner({ sink: { put: () => {} }, clock: () => NOW });
const verify = (attackClass: string, location: string, check: ProbeCheck) =>
  runner.verify(
    RUN,
    buildFinding({
      runId: RUN,
      attackClass,
      asset: HOST,
      location,
      payload: "probe",
      title: "candidate",
      severity: "high",
      createdAt: NOW,
    }),
    check,
  );

const reply = (res: http.ServerResponse, status: number, body = "", headers: Record<string, string> = {}) => {
  res.writeHead(status, headers);
  res.end(body);
};

describe("R4: a spoofed address is not repeated past the observed limit", () => {
  /** Trusts X-Forwarded-For and allows `limit` requests per address. */
  const trusting = (limit: number) => {
    const counts = new Map<string, number>();
    return target((req, res) => {
      const key = String(req.headers["x-forwarded-for"] ?? "socket");
      const count = (counts.get(key) ?? 0) + 1;
      counts.set(key, count);
      reply(res, count > limit ? 429 : 200);
    });
  };
  const check = (base: Base, spoofAddresses: string[], maxRequests = 20): ProbeCheck => ({
    kind: "rate-limit-xff",
    ...base,
    path: "/x",
    maxRequests,
    spoofAddresses,
  });

  it.each([
    ["two addresses", ["198.51.100.1", "198.51.100.2"]],
    ["one address", ["198.51.100.1"]],
    ["duplicated addresses", ["198.51.100.1", "198.51.100.1", "198.51.100.2"]],
  ])("does not refute a vulnerable server with %s", async (_name, addresses) => {
    const t = await trusting(5);
    const result = await verify("rate-limit", "GET /x", check(t.base, addresses));
    expect(result.outcome.verdict).toBe("reproduced");
    const spoofed = new Map<string, number>();
    for (const request of t.requests) {
      const address = request.headers["x-forwarded-for"];
      if (typeof address === "string") spoofed.set(address, (spoofed.get(address) ?? 0) + 1);
    }
    expect(Math.max(...spoofed.values())).toBeLessThanOrEqual(5);
  });

  it("stays undecided when spoofed requests are only partly limited", async () => {
    // One address was already used up, as after an earlier run.
    let unspoofed = 0;
    const t = await target((req, res) => {
      const address = req.headers["x-forwarded-for"];
      if (address === undefined) return reply(res, ++unspoofed > 3 ? 429 : 200);
      reply(res, address === "198.51.100.1" ? 429 : 200);
    });
    const result = await verify("rate-limit", "GET /x", check(t.base, ["198.51.100.1", "198.51.100.2"]));
    expect(result.outcome.verdict).toBe("blocked");
  });

  it("stays undecided when the limit was already exhausted", async () => {
    const t = await target((_req, res) => reply(res, 429));
    const result = await verify("rate-limit", "GET /x", check(t.base, ["198.51.100.1", "198.51.100.2"]));
    expect(result.outcome.verdict).toBe("blocked");
  });
});

describe("R5: a refused write refutes only when an accepted write proves the endpoint works", () => {
  const spec = (base: Base): ProbeCheck => ({
    kind: "mass-assignment",
    ...base,
    path: "/me",
    session: { headers: AUTH },
    field: "role",
    baselineValue: "user",
    assignedValue: "admin",
  });

  it.each([400, 403, 422])("stays undecided when every write gets %i", async (status) => {
    const t = await target((req, res) => {
      if (req.method === "GET") return reply(res, 200, JSON.stringify({ role: "user" }));
      reply(res, status);
    });
    const result = await verify("mass-assignment", "PATCH /me", spec(t.base));
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.coverage.status).toBe("no_data");
  });

  it.each([400, 403, 422])("refutes when only the protected value gets %i", async (status) => {
    const t = await target((req, res, body) => {
      if (req.method === "GET") return reply(res, 200, JSON.stringify({ role: "user" }));
      reply(res, body.includes("admin") ? status : 200, "{}");
    });
    const result = await verify("mass-assignment", "PATCH /me", spec(t.base));
    expect(result.outcome.verdict).toBe("refuted");
  });
});

describe("R6: a marker that an echo can produce proves nothing", () => {
  const protectedServer = () =>
    target((req, res) => {
      const id = req.url!.split("/").pop()!;
      if (req.headers["x-user"] === id) return reply(res, 200, `marker-${id} owner`);
      reply(res, 200, `Access denied for ${id}`);
    });
  const spec = (base: Base, a: string, b: string, ids = ["1001", "1002"]): BolaSpec => ({
    kind: "bola",
    ...base,
    pathTemplate: "/orders/{id}",
    resources: { a: { id: ids[0]!, marker: a }, b: { id: ids[1]!, marker: b } },
    sessions: { a: { headers: { "x-user": ids[0]! } }, b: { headers: { "x-user": ids[1]! } } },
  });

  it.each([
    ["equals the id", "1001", "1002"],
    ["is part of the path", "orders", "marker-1002"],
    ["is part of the URL, in another case", "ORDERS/1001", "marker-1002"],
    ["is part of the origin", "127.0.0.1", "marker-1002"],
    ["is the same for both owners", "owner", "owner"],
    ["contains the other marker", "marker", "marker-1002"],
  ])("refuses a marker that %s before any request", async (_name, a, b) => {
    const t = await protectedServer();
    await expect(verify("bola", "GET /orders/{id}", spec(t.base, a, b))).rejects.toMatchObject({
      code: "invalid_config",
    });
    expect(t.requests).toEqual([]);
  });

  it("refuses a marker sent in a request header", async () => {
    const t = await protectedServer();
    const check = spec(t.base, "tenant-alpha", "marker-1002");
    check.headers = { "x-tenant": "tenant-alpha" };
    await expect(verify("bola", "GET /orders/{id}", check)).rejects.toMatchObject({ code: "invalid_config" });
  });
});

describe("R7: a 2xx from the block endpoint is not a block", () => {
  const state = () => ({ blocked: false });
  /** `effective` blocks the account; `rejects` also ends its sessions. */
  const account = (options: { effective: boolean; rejects?: boolean; stub?: boolean }) => {
    const current = state();
    return target((req, res) => {
      const auth = req.headers.authorization;
      if (req.url === "/me") {
        if (auth !== AUTH.authorization) return reply(res, 401);
        if (current.blocked && options.rejects === true) return reply(res, 401);
        return reply(res, 200, "{}");
      }
      if (options.stub === true) return reply(res, 200, "<!doctype html>", { "content-type": "text/html" });
      if (auth !== ADMIN.authorization) return reply(res, 403);
      if (req.url === "/block") {
        if (options.effective) current.blocked = true;
        return reply(res, 200);
      }
      if (req.url === "/account") return reply(res, 200, JSON.stringify({ blocked: current.blocked }));
      reply(res, 404);
    });
  };
  const spec = (base: Base, confirm = true): SessionRevocationSpec => ({
    kind: "session-revocation",
    ...base,
    checkPath: "/me",
    session: { headers: AUTH },
    adminSession: { headers: ADMIN },
    block: { method: "POST", path: "/block" },
    ...(confirm ? { confirm: { path: "/account", field: "blocked", blockedValue: true } } : {}),
  });

  it("does not reproduce against a single-page-application stub", async () => {
    const t = await account({ effective: false, stub: true });
    const result = await verify("session-revocation", "GET /me", spec(t.base));
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.coverage.status).toBe("no_data");
  });

  it("does not reproduce without a confirmation of the block", async () => {
    const t = await account({ effective: true });
    const result = await verify("session-revocation", "GET /me", spec(t.base, false));
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.outcome.reason).toMatch(/not confirmed/);
  });

  it("does not reproduce when the state did not change", async () => {
    const t = await account({ effective: false });
    const result = await verify("session-revocation", "GET /me", spec(t.base));
    expect(result.outcome.verdict).toBe("blocked");
  });

  it("reproduces when the state shows the block and the session survives", async () => {
    const t = await account({ effective: true });
    const result = await verify("session-revocation", "GET /me", spec(t.base));
    expect(result.outcome.verdict).toBe("reproduced");
    expect(result.evidence!.verbatim_slice).not.toContain("synthetic-wave-admin");
  });

  it("refutes when the session is rejected, with or without a confirmation", async () => {
    for (const confirm of [true, false]) {
      const t = await account({ effective: true, rejects: true });
      const result = await verify("session-revocation", "GET /me", spec(t.base, confirm));
      expect(result.outcome.verdict).toBe("refuted");
    }
  });
});

describe("R8: a refusal of the scope proxy is not an answer of the target", () => {
  const plain = { "content-type": "text/plain; charset=utf-8" };

  it.each([
    ["a plain refusal", 403, "403 outside the testing window\n", plain],
    ["a refused method", 403, "403 method is not allowed\n", plain],
    ["an upstream failure", 502, "502 upstream connect failed: refused\n", plain],
    ["a refusal inside an intercepted tunnel", 403, "outside the testing window\n", { "x-oxi-redline-run": RUN }],
    ["a rate limit inside an intercepted tunnel", 429, "request rate limit exceeded\n", { "x-oxi-redline-run": RUN }],
    ["proxy authentication", 407, "", {}],
  ])("reports %s as proxy_refused", async (_name, status, body, headers) => {
    const t = await target((_req, res) => reply(res, status, body, headers));
    const exchange = await sendHttp({ ...t.base, method: "GET", path: "/" });
    expect(exchange).toMatchObject({ response: null, error: "proxy_refused" });
  });

  it.each([
    ["a JSON denial", 403, '{"error":"forbidden"}', { "content-type": "application/json" }],
    ["a denial through an intercepted tunnel", 403, '{"error":"forbidden"}\n', { "x-oxi-redline-run": RUN, "content-type": "application/json" }],
    ["an empty denial through an intercepted tunnel", 401, "", { "x-oxi-redline-run": RUN }],
    ["a text rate limit of the target", 429, "429 Too Many Requests\n", plain],
  ])("keeps %s", async (_name, status, body, headers) => {
    const t = await target((_req, res) => reply(res, status, body, headers));
    const exchange = await sendHttp({ ...t.base, method: "GET", path: "/" });
    expect(exchange.response?.status).toBe(status);
  });

  it("does not refute BOLA from proxy refusals", async () => {
    const t = await target((req, res) => {
      const id = req.url!.split("/").pop()!;
      if (req.headers["x-user"] === id) return reply(res, 200, `marker-${id}-owner`);
      reply(res, 403, "403 outside the testing window\n", plain);
    });
    const result = await verify("bola", "GET /o/{id}", {
      kind: "bola",
      ...t.base,
      pathTemplate: "/o/{id}",
      resources: { a: { id: "1", marker: "marker-1-owner" }, b: { id: "2", marker: "marker-2-owner" } },
      sessions: { a: { headers: { "x-user": "1" } }, b: { headers: { "x-user": "2" } } },
    });
    expect(result.outcome.verdict).toBe("blocked");
  });
});

describe("R9: a 401 refutes only when the endpoint is told apart from nothing", () => {
  const spec = (base: Base): ProbeCheck => ({
    kind: "webhook-signature",
    ...base,
    path: "/hooks/events",
    payload: { event: "synthetic" },
  });

  it("stays undecided behind a gateway that answers 401 to every path", async () => {
    const t = await target((_req, res) => reply(res, 401, '{"error":"unauthorized"}'));
    const result = await verify("webhook-signature", "POST /hooks/events", spec(t.base));
    expect(result.outcome.verdict).toBe("blocked");
    expect(result.coverage.status).toBe("no_data");
    expect(t.requests).toHaveLength(2);
  });

  it("refutes when a nonexistent path is answered differently", async () => {
    const t = await target((req, res) => reply(res, req.url === "/hooks/events" ? 401 : 404));
    const result = await verify("webhook-signature", "POST /hooks/events", spec(t.base));
    expect(result.outcome.verdict).toBe("refuted");
  });
});
