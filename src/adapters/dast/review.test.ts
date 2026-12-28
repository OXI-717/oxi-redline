// Regression tests for review findings F18, F20-F23 and the default guarantee level.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { sha256Hex } from "../../contracts/index";
import { startForwardProxy, type ForwardProxy } from "../../probes/http/testing-proxy";
import {
  buildCoverageEntry,
  buildHttpxCommand,
  buildKatanaCommand,
  buildNucleiCommand,
  buildSchemathesisCommands,
  convertHttpxOutput,
  convertKatanaOutput,
  convertNucleiOutput,
  convertSchemathesisOutput,
  OpenApiRefError,
  resolveOpenApiRefs,
  runDastCommand,
  runSchemathesisAdapter,
  schemathesisConfigFiles,
  validateOpenApiRefs,
  type SchemathesisRole,
} from "./index";

const LOOPBACK = "127.0.0.1";

const RUN = "run_00000000demo";
const PROXY = `http://${LOOPBACK}:18080`;
const TARGET = "https://example.com";
const HOSTS = ["example.com"];
const CLOCK = "2026-01-15T10:05:00.250Z";
const VERSION = "1.2.3";

let directory: string;
beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-dast-review-"));
});
afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

const ndjson = (...records: unknown[]) => records.map((record) => JSON.stringify(record)).join("\n");
const statusOf = (coverage: { coverage_ref: string; status: string }[], ref: string) =>
  coverage.find((entry) => entry.coverage_ref === ref)?.status;

describe("F18: every reference field of the Rust prevalidator is checked", () => {
  const refused: [string, unknown][] = [
    ["$id file", { a: { $id: "file:///etc/" } }],
    ["$id http", { a: { $id: "http://example.com/base" } }],
    ["externalValue", { a: { externalValue: "file:///etc/passwd" } }],
    ["$dynamicRef", { a: { $dynamicRef: "https://other.example.net/s.json" } }],
    ["$recursiveRef", { a: { $recursiveRef: "./local.json" } }],
    ["operationRef", { a: { operationRef: "file:///etc/passwd" } }],
    ["discriminator.mapping", { a: { discriminator: { mapping: { cat: "https://other.example.net/c" } } } }],
    ["discriminator.defaultMapping", { a: { discriminator: { defaultMapping: "../outside" } } }],
    ["$schema", { a: { $schema: "http://other.example.net/meta" } }],
    ["jsonSchemaDialect", { jsonSchemaDialect: "https://other.example.net/dialect" }],
    ["plain http", { a: { $ref: "http://example.com/s.json" } }],
    ["backslash", { a: { $ref: "https://example.com\\@other.example.net/s" } }],
    ["whitespace", { a: { $ref: "https://exa\tmple.com/s" } }],
  ];

  it.each(refused)("refuses %s", (_name, document) => {
    expect(() => validateOpenApiRefs(document, { allowedHosts: HOSTS })).toThrow(OpenApiRefError);
  });

  it("keeps known dialects, component names and allowlisted https references", () => {
    expect(() =>
      validateOpenApiRefs(
        {
          jsonSchemaDialect: "https://spec.openapis.org/oas/3.1/dialect/base",
          components: { schemas: { Cat: { type: "object" } } },
          a: { discriminator: { mapping: { cat: "Cat", dog: "#/components/schemas/Cat" } } },
          b: { externalValue: "https://example.com/example.json" },
        },
        { allowedHosts: HOSTS },
      ),
    ).not.toThrow();
  });

  it("checks the fetched document too, not only the document of the caller", async () => {
    await expect(
      resolveOpenApiRefs(
        { a: { $ref: "https://example.com/s.json" } },
        { allowedHosts: HOSTS, fetchDocument: async () => JSON.stringify({ $id: "file:///etc/" }) },
      ),
    ).rejects.toBeInstanceOf(OpenApiRefError);
  });
});

describe("F20: the depth limit counts references, not JSON levels", () => {
  it("accepts an ordinary deeply nested request body", async () => {
    let schema: unknown = { type: "number" };
    for (const name of ["lat", "point", "geo", "address", "user", "account", "order", "batch", "root"]) {
      schema = { type: "object", properties: { [name]: schema } };
    }
    const document = {
      openapi: "3.0.0",
      paths: { "/x": { post: { requestBody: { content: { "application/json": { schema } } } } } },
    };
    const resolved = await resolveOpenApiRefs(document, { allowedHosts: HOSTS });
    expect(resolved.document).toEqual(document);
  });

  it("still refuses a long chain of references", async () => {
    await expect(
      resolveOpenApiRefs(
        { a: { $ref: "https://example.com/0.json" } },
        {
          allowedHosts: HOSTS,
          fetchDocument: async (url) => {
            const index = Number(/(\d+)\.json$/.exec(url)![1]);
            return JSON.stringify(index < 30 ? { $ref: `https://example.com/${index + 1}.json` } : {});
          },
        },
      ),
    ).rejects.toMatchObject({ reason: "too_deep" });
  });
});

const roles = (): SchemathesisRole[] => [
  { label: "role-a", headers: { "X-Auth": ["synthetic", "alpha", "value"].join("-") } },
  { label: "role-b", headers: { Cookie: `sid=${["synthetic", "beta", "cookie"].join("-")}` } },
];
const SECRETS = [["synthetic", "alpha", "value"].join("-"), ["synthetic", "beta", "cookie"].join("-")];
const schema = { openapi: "3.0.0", paths: { "/x": { get: { responses: { "200": { description: "ok" } } } } } };

describe("F21: the command and the configuration match Schemathesis", () => {
  const options = () => ({
    proxyUrl: PROXY,
    workDirectory: directory,
    schemaPath: join(directory, "openapi.json"),
    schemaDocument: schema,
    baseUrl: TARGET,
    allowedHosts: HOSTS,
    roles: roles(),
    binaryPath: "/opt/tools/schemathesis",
  });

  it("uses real flags and lists both roles as peers", () => {
    const input = options();
    const argv = buildSchemathesisCommands(input)[1]!.argv;
    expect(argv[argv.indexOf("--checks") + 1]).toBe("ignored_auth,object_level_authorization");
    expect(argv).toContain("--url");
    expect(argv).toContain("--report-ndjson-path");
    expect(argv).not.toContain("--header");
    const [auth, config] = schemathesisConfigFiles(input, input.roles[1]!);
    expect(JSON.parse(auth!.content).auth.map((entry: { name: string }) => entry.name)).toEqual(["role-a", "role-b"]);
    expect(config!.content).toContain('user = "role-b"');
    expect(config!.content).toContain('peers = ["role-a","role-b"]');
  });

  it("does not pass a run that could not reach the target", () => {
    // Exit code 1 and `NonFatalError` events are what 4.36.5 writes for a refused connection.
    const raw = ndjson(
      { Initialize: { schemathesis_version: "4.36.5" } },
      {
        NonFatalError: {
          value: { type: "ConnectionError", message: "Connection refused" },
          label: "GET /x",
          phase: "coverage",
        },
      },
      { EngineFinished: { stop_reason: "completed" } },
    );
    const result = convertSchemathesisOutput({
      runId: RUN,
      tool: "schemathesis",
      toolVersion: "4.36.5",
      argv: buildSchemathesisCommands(options())[0]!.argv,
      rawOutput: raw,
      roles: roles(),
      baseUrl: TARGET,
      capturedAt: CLOCK,
      exitCode: 1,
    });
    expect(statusOf(result.coverage, "module:schemathesis")).toBe("no_data");
    expect(statusOf(result.coverage, "route:GET /x")).toBe("no_data");
  });
});

describe("F23: role header values never reach a record", () => {
  it("drops values of any header name from argv and from the recorded report", () => {
    const [alpha, beta] = SECRETS as [string, string];
    const raw = ndjson(
      {
        NonFatalError: {
          value: { type: "Error", message: `sent X-Auth ${alpha} and {"Cookie":["sid=${beta}"]}` },
          label: "GET /x",
        },
      },
      { EngineFinished: { stop_reason: "completed" } },
    );
    const result = convertSchemathesisOutput({
      runId: RUN,
      tool: "schemathesis",
      toolVersion: VERSION,
      argv: ["/opt/tools/schemathesis", "--header", `X-Auth: ${alpha}`, "-H", `X-Session: ${beta}`],
      rawOutput: raw,
      roles: roles(),
      baseUrl: TARGET,
      capturedAt: CLOCK,
      exitCode: 1,
    });
    const recorded = JSON.stringify(result);
    expect(recorded).not.toContain(alpha);
    expect(recorded).not.toContain(beta);
    expect(result.evidence.command_argv_sanitized).toContain("X-Auth: [REDACTED:header]");
    expect(result.evidence.command_argv_sanitized).toContain("X-Session: [REDACTED:header]");
  });
});

describe("F22: silence and proxy errors are not a pass", () => {
  const dead = "HTTP/1.0 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
  const base = { runId: RUN, toolVersion: VERSION, capturedAt: CLOCK, targets: [TARGET] };
  const nucleiArgv = ["/opt/tools/nuclei"];
  const nucleiRecord = (extra: Record<string, unknown>) => ({
    "template-id": "example-template",
    type: "http",
    host: "example.com",
    port: "443",
    url: TARGET,
    "matcher-status": false,
    ...extra,
  });
  const nuclei = (rawOutput: string, exitCode?: number) =>
    convertNucleiOutput({ ...base, tool: "nuclei", argv: nucleiArgv, rawOutput, exitCode });

  it.each([
    ["empty output", "", 0],
    ["a gateway error page", ndjson(nucleiRecord({ response: dead })), 0],
    ["a request error", ndjson(nucleiRecord({ error: "denied address found for host" })), 0],
    [
      "a plain-text refusal of the scope proxy",
      ndjson(nucleiRecord({ response: "HTTP/1.1 403 Forbidden\r\n\r\n403 host is not in scope\n" })),
      0,
    ],
    ["an unknown exit code", ndjson(nucleiRecord({ response: "HTTP/1.1 200 OK\r\n\r\nok" })), undefined],
  ])("records no_data for nuclei on %s", (_name, raw, exitCode) => {
    const result = nuclei(raw, exitCode);
    expect(result.findings).toEqual([]);
    expect(statusOf(result.coverage, "host:example.com")).toBe("no_data");
    expect(statusOf(result.coverage, "module:nuclei")).toBe("no_data");
  });

  it("asks nuclei for match status, so a clean target leaves a record", () => {
    const templatePath = join(directory, "t.yaml");
    writeFileSync(templatePath, "id: example\n");
    const argv = buildNucleiCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: HOSTS,
      templatePath,
      templateSha256: sha256Hex("id: example\n"),
    }).argv;
    expect(argv).toContain("-ms");
  });

  it.each([
    ["httpx", convertHttpxOutput, { url: TARGET, input: TARGET, status_code: 502, failed: false }],
    ["katana", convertKatanaOutput, { request: { endpoint: TARGET }, response: { status_code: 502 } }],
  ] as const)("records no_data for %s on a gateway error and on no record", (tool, convert, record) => {
    for (const rawOutput of [ndjson(record), ""]) {
      const result = convert({ ...base, tool, argv: [`/opt/tools/${tool}`], rawOutput, exitCode: 0 });
      expect(statusOf(result.coverage, "host:example.com")).toBe("no_data");
      expect(statusOf(result.coverage, `module:${tool}`)).toBe("no_data");
    }
  });

  it("does not pass the module while one target has no record", () => {
    const rawOutput = ndjson({ url: TARGET, input: TARGET, status_code: 200, failed: false });
    const result = convertHttpxOutput({
      ...base,
      targets: [TARGET, "https://api.example.com"],
      tool: "httpx",
      argv: ["/opt/tools/httpx"],
      rawOutput,
      exitCode: 0,
    });
    expect(statusOf(result.coverage, "host:example.com")).toBe("pass");
    expect(statusOf(result.coverage, "host:api.example.com")).toBe("no_data");
    expect(statusOf(result.coverage, "module:httpx")).toBe("no_data");
  });

  it("passes katana flags that katana accepts", () => {
    const argv = buildKatanaCommand({ proxyUrl: PROXY, targetUrls: [TARGET], allowedHosts: HOSTS }).argv;
    expect(argv).toContain("-jsonl");
    expect(argv).not.toContain("-json");
  });
});

describe("guarantee level", () => {
  it("claims no sandbox unless the caller does", () => {
    const entry = buildCoverageEntry({ runId: RUN, source: "httpx", coverageRef: "host:example.com", status: "pass" });
    expect(entry.guarantee_level).toBe("none");
    const result = convertHttpxOutput({
      runId: RUN,
      tool: "httpx",
      toolVersion: VERSION,
      argv: buildHttpxCommand({ proxyUrl: PROXY, targetUrls: [TARGET], allowedHosts: HOSTS }).argv,
      rawOutput: "",
      capturedAt: CLOCK,
    });
    expect(result.coverage.map((item) => item.guarantee_level)).toEqual(["none"]);
  });
});

// Live tests run only when the real scanners are named in the environment.
const LIVE = {
  schemathesis: process.env.REDLINE_SCHEMATHESIS_BIN,
  httpx: process.env.REDLINE_HTTPX_BIN,
  katana: process.env.REDLINE_KATANA_BIN,
};

describe("live scanners", () => {
  const ORDERS: Record<string, { id: number; owner: string }> = {
    "101": { id: 101, owner: "role-a" },
    "202": { id: 202, owner: "role-b" },
  };
  const alpha = ["synthetic", "alpha", "session"].join("-");
  const beta = ["synthetic", "beta", "session"].join("-");
  let server: http.Server;
  let proxy: ForwardProxy;
  let base: string;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const user = req.headers["x-auth"] === alpha ? "role-a" : req.headers["x-auth"] === beta ? "role-b" : null;
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(body));
      };
      const path = req.url!.split("?")[0]!;
      if (path === "/open") return send(200, { ok: true });
      if (user === null) return send(401, { error: "auth" });
      if (path === "/orders") return send(200, Object.values(ORDERS).filter((order) => order.owner === user));
      const order = ORDERS[path.slice("/orders/".length)];
      // The defect under test: no ownership check.
      return order === undefined ? send(404, { error: "none" }) : send(200, order);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    base = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
    proxy = await startForwardProxy();
  });
  afterAll(async () => {
    await proxy.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it.skipIf(!LIVE.schemathesis)(
    "schemathesis finds BOLA through the proxy without recording credentials",
    async () => {
      const order = { $ref: "#/components/schemas/Order" };
      const ok = (body: unknown) => ({
        "200": { description: "ok", content: { "application/json": { schema: body } } },
      });
      const result = await runSchemathesisAdapter({
        proxyUrl: proxy.url,
        binaryPath: LIVE.schemathesis,
        baseUrl: base,
        allowedHosts: ["127.0.0.1"],
        roles: [
          { label: "role-a", headers: { "X-Auth": alpha } },
          { label: "role-b", headers: { "X-Auth": beta } },
        ],
        runId: RUN,
        toolVersion: "4.36.5",
        schemaDocument: {
          openapi: "3.0.0",
          info: { title: "demo", version: "1" },
          components: {
            securitySchemes: { key: { type: "apiKey", in: "header", name: "X-Auth" } },
            schemas: {
              Order: {
                type: "object",
                properties: { id: { type: "integer" }, owner: { type: "string" } },
                required: ["id"],
              },
            },
          },
          security: [{ key: [] }],
          paths: {
            "/orders": { get: { operationId: "list", responses: ok({ type: "array", items: order }) } },
            "/orders/{id}": {
              get: {
                operationId: "get",
                parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
                responses: ok(order),
              },
            },
          },
        },
      });
      expect(result.findings.map((finding) => finding.attack_class)).toContain(
        "schemathesis/object-level-authorization",
      );
      expect(statusOf(result.coverage, "module:schemathesis")).toBe("fail");
      expect(proxy.seen.some((line) => line.includes("/orders/"))).toBe(true);
      expect(JSON.stringify(result)).not.toContain(alpha);
      expect(JSON.stringify(result)).not.toContain(beta);
    },
    180_000,
  );

  const probes = [
    ["httpx", LIVE.httpx, buildHttpxCommand, convertHttpxOutput],
    ["katana", LIVE.katana, buildKatanaCommand, convertKatanaOutput],
  ] as const;
  for (const [tool, binaryPath, build, convert] of probes) {
    it.skipIf(!binaryPath)(
      `${tool} passes a target that answers and not one that is down`,
      async () => {
        const run = async (url: string) => {
          const command = build({
            proxyUrl: proxy.url,
            targetUrls: [url],
            allowedHosts: ["127.0.0.1"],
            binaryPath: binaryPath!,
          });
          const output = await runDastCommand(command);
          return convert({
            runId: RUN,
            tool,
            toolVersion: VERSION,
            argv: command.argv,
            rawOutput: output.stdout,
            targets: [url],
            exitCode: output.exitCode,
          });
        };
        expect(statusOf((await run(`${base}/open`)).coverage, `module:${tool}`)).toBe("pass");
        expect(statusOf((await run(`http://${LOOPBACK}:9/`)).coverage, `module:${tool}`)).toBe("no_data");
      },
      180_000,
    );
  }
});
