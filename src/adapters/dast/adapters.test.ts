import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { sha256Hex, validateContract } from "../../contracts/index";
import {
  buildHttpxCommand,
  buildKatanaCommand,
  buildNucleiCommand,
  buildPlaywrightCaptureCommand,
  buildSchemathesisCommands,
  convertHttpxOutput,
  convertKatanaOutput,
  convertNucleiOutput,
  convertPlaywrightOutput,
  convertSchemathesisOutput,
  DastAdapterError,
  OpenApiRefError,
  parseHttpxOutput,
  parseKatanaOutput,
  parseNucleiOutput,
  parsePlaywrightOutput,
  parseSchemathesisOutput,
  resolveOpenApiRefs,
  validateOpenApiRefs,
} from "./index";

const RUN = "run_00000000demo";
const LOOPBACK = "127.0.0.1";
const PROXY = `http://${LOOPBACK}:18080`;
const TARGET = "https://example.com";
const ALLOWED = ["example.com"];
const VERSION = "1.2.3";
const CLOCK = "2026-01-15T10:05:00.250Z";
const TOKEN_A = ["synthetic", "role-a", "session"].join("-");
const TOKEN_B = ["synthetic", "role-b", "session"].join("-");
const NUCLEI_VALUE = ["ghp_", "a".repeat(24)].join("");

let directory: string;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-dast-"));
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

function expectValid(kind: "finding" | "evidence-record" | "coverage-ledger", record: unknown): void {
  const result = validateContract(kind, record);
  expect(result.ok, result.ok ? "" : result.problems.join("; ")).toBe(true);
}

function codeOf(action: () => unknown): string | undefined {
  try {
    action();
  } catch (error) {
    return error instanceof DastAdapterError ? error.code : "not-a-dast-error";
  }
  return undefined;
}

describe("proxy fail-closed", () => {
  const template = () => {
    const path = join(directory, "template.yaml");
    writeFileSync(path, "id: example\n");
    return path;
  };
  const script = () => {
    const path = join(directory, "capture.cjs");
    writeFileSync(path, "console.log('[]');\n");
    return path;
  };

  it("refuses every adapter without a proxy URL", () => {
    const templatePath = template();
    const scriptPath = script();
    const base = { proxyUrl: "", targetUrls: [TARGET], allowedHosts: ALLOWED };
    expect(codeOf(() => buildKatanaCommand(base))).toBe("proxy_required");
    expect(codeOf(() => buildHttpxCommand(base))).toBe("proxy_required");
    expect(
      codeOf(() =>
        buildNucleiCommand({
          ...base,
          templatePath,
          templateSha256: sha256Hex("id: example\n"),
        }),
      ),
    ).toBe("proxy_required");
    expect(
      codeOf(() =>
        buildSchemathesisCommands({
          proxyUrl: "",
          workDirectory: directory,
          schemaPath: join(directory, "openapi.json"),
          schemaDocument: { openapi: "3.0.0", paths: {} },
          baseUrl: TARGET,
          allowedHosts: ALLOWED,
          roles: [
            { label: "role-a", headers: { authorization: `Bearer ${TOKEN_A}` } },
            { label: "role-b", headers: { authorization: `Bearer ${TOKEN_B}` } },
          ],
        }),
      ),
    ).toBe("proxy_required");
    expect(
      codeOf(() =>
        buildPlaywrightCaptureCommand({
          proxyUrl: "",
          captureScriptPath: scriptPath,
          captureScriptSha256: sha256Hex("console.log('[]');\n"),
          outputPath: join(directory, "capture.ndjson"),
          roles: [
            { label: "role-a", storageStatePath: join(directory, "state-a.json") },
            { label: "role-b", storageStatePath: join(directory, "state-b.json") },
          ],
          targetUrls: [TARGET],
          allowedHosts: ALLOWED,
        }),
      ),
    ).toBe("proxy_required");
  });

  it("refuses non-http proxies and targets outside the allowlist", () => {
    const base = { targetUrls: [TARGET], allowedHosts: ALLOWED };
    expect(codeOf(() => buildKatanaCommand({ ...base, proxyUrl: `socks5://${LOOPBACK}:1080` }))).toBe("invalid_proxy");
    expect(codeOf(() => buildKatanaCommand({ ...base, proxyUrl: `http://${LOOPBACK}:18080/path` }))).toBe("invalid_proxy");
    expect(
      codeOf(() =>
        buildHttpxCommand({ proxyUrl: PROXY, targetUrls: ["https://other.example.org"], allowedHosts: ALLOWED }),
      ),
    ).toBe("invalid_option");
  });
});

describe("katana adapter", () => {
  it("builds safe argv with -cs and -rl and without automatic form flags", () => {
    const command = buildKatanaCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      rateLimit: 7,
      depth: 2,
      timeoutSeconds: 15,
      binaryPath: "/opt/tools/katana",
    });
    expect(command.argv[0]).toBe("/opt/tools/katana");
    expect(command.argv).toContain("-proxy");
    expect(command.argv).toContain(PROXY);
    expect(command.argv).toContain("-cs");
    expect(command.argv).toContain("-rl");
    expect(command.argv[command.argv.indexOf("-rl") + 1]).toBe("7");
    expect(command.argv).toContain("-jsonl");
    expect(command.argv).not.toContain("-aff");
    expect(command.argv).not.toContain("-ada");
    expect(command.env.HTTP_PROXY).toBe(PROXY);
    expect(command.env.HTTPS_PROXY).toBe(PROXY);
    expect(command.outputFormat).toBe("ndjson");
  });

  it("parses JSONL endpoints and records honest coverage", () => {
    const raw = [
      JSON.stringify({ url: "https://example.com/api/orders", method: "GET", status_code: 200 }),
      JSON.stringify({ request: { endpoint: "https://example.com/api/users", method: "POST" }, status_code: 201 }),
      JSON.stringify({ url: "https://example.com/broken", error: "connection reset" }),
    ].join("\n");
    expect(parseKatanaOutput(raw)).toHaveLength(3);
    const command = buildKatanaCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/katana",
    });
    const result = convertKatanaOutput({
      runId: RUN,
      tool: "katana",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: raw,
      capturedAt: CLOCK,
      targets: [TARGET],
      exitCode: 0,
    });
    expect(result.findings).toEqual([]);
    expectValid("evidence-record", result.evidence);
    const refs = result.coverage.map((entry) => [entry.coverage_ref, entry.status]);
    expect(refs).toContainEqual(["route:GET /api/orders", "pass"]);
    expect(refs).toContainEqual(["route:POST /api/users", "pass"]);
    expect(refs).toContainEqual(["route:GET /broken", "no_data"]);
    expect(refs).toContainEqual(["host:example.com", "pass"]);
    expect(refs).toContainEqual(["module:katana", "pass"]);
    expect(refs).toContainEqual(["module:katana/errors", "no_data"]);
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });

  it("reports no_data when no endpoints are returned and refuses malformed JSON", () => {
    const command = buildKatanaCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/katana",
    });
    const result = convertKatanaOutput({
      runId: RUN,
      tool: "katana",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: "",
      capturedAt: CLOCK,
    });
    expect(result.coverage).toMatchObject([{ coverage_ref: "module:katana", status: "no_data" }]);
    expect(() => parseKatanaOutput("{not json}\n")).toThrow(/not valid JSON/);
  });

  it("never marks a host pass when requests failed or the process exited non-zero", () => {
    const command = buildKatanaCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/katana",
    });
    const failedOnly = JSON.stringify({ url: "https://example.com/broken", error: "connection reset" });
    const failedResult = convertKatanaOutput({
      runId: RUN,
      tool: "katana",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: failedOnly,
      capturedAt: CLOCK,
    });
    expect(failedResult.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "host:example.com", status: "no_data" }),
    );
    const ok = JSON.stringify({ url: "https://example.com/api/orders", method: "GET", status_code: 200 });
    const exitResult = convertKatanaOutput({
      runId: RUN,
      tool: "katana",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: ok,
      capturedAt: CLOCK,
      exitCode: 1,
    });
    expect(exitResult.coverage).toContainEqual(
      expect.objectContaining({
        coverage_ref: "host:example.com",
        status: "no_data",
        reason: expect.stringContaining("exited with code 1"),
      }),
    );
    expect(exitResult.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:katana", status: "no_data" }),
    );
    for (const entry of [...failedResult.coverage, ...exitResult.coverage]) {
      expectValid("coverage-ledger", entry);
    }
  });
});

describe("httpx adapter", () => {
  it("builds argv without tls-probe, csp-probe or pd", () => {
    const command = buildHttpxCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/httpx",
    });
    expect(command.argv).toContain("-proxy");
    expect(command.argv).toContain(PROXY);
    expect(command.argv).toContain("-json");
    expect(command.argv).toContain("-threads");
    for (const forbidden of ["-tls-probe", "-csp-probe", "-pd"]) {
      expect(command.argv).not.toContain(forbidden);
    }
    expect(command.env.http_proxy).toBe(PROXY);
  });

  it("parses probe records and separates passing and failed hosts", () => {
    const raw = [
      JSON.stringify({ url: "https://example.com/login", status_code: 200, title: "Login" }),
      JSON.stringify({ url: "https://api.example.com/health", status_code: 0, error: "dial timeout" }),
    ].join("\n");
    expect(parseHttpxOutput(raw)).toHaveLength(2);
    const command = buildHttpxCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/httpx",
    });
    const result = convertHttpxOutput({
      runId: RUN,
      tool: "httpx",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: raw,
      capturedAt: CLOCK,
      targets: [TARGET],
      exitCode: 0,
    });
    expect(result.findings).toEqual([]);
    expectValid("evidence-record", result.evidence);
    const refs = result.coverage.map((entry) => [entry.coverage_ref, entry.status]);
    expect(refs).toContainEqual(["host:example.com", "pass"]);
    expect(refs).toContainEqual(["host:api.example.com", "no_data"]);
    expect(refs).toContainEqual(["module:httpx", "pass"]);
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });
});

describe("nuclei adapter", () => {
  const templateText = "id: example-template\ninfo:\n  name: Example\n";
  let templatePath: string;
  let templateSha: string;

  beforeEach(() => {
    templatePath = join(directory, "template.yaml");
    templateSha = sha256Hex(templateText);
    writeFileSync(templatePath, templateText);
  });

  it("pins templates and builds the exact safe flag set", () => {
    const command = buildNucleiCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      templatePath,
      templateSha256: templateSha,
      binaryPath: "/opt/tools/nuclei",
    });
    const argv = command.argv;
    expect(argv).toContain("-proxy");
    expect(argv).toContain(PROXY);
    expect(argv).toContain("-ni");
    expect(argv).toContain("-duc");
    expect(argv).toContain("-etags");
    expect(argv[argv.indexOf("-etags") + 1]).toBe("dos,fuzz,bruteforce");
    expect(argv).toContain("-lna");
    expect(argv).toContain("-pt");
    expect(argv[argv.indexOf("-pt") + 1]).toBe("http");
    expect(argv).toContain("-t");
    expect(argv[argv.indexOf("-t") + 1]).toBe(templatePath);
    expect(argv).not.toContain("-code");
    expect(argv).not.toContain("-lfa");
    expect(command.templateSha256).toBe(templateSha);
    expect(
      codeOf(() =>
        buildNucleiCommand({
          proxyUrl: PROXY,
          targetUrls: [TARGET],
          allowedHosts: ALLOWED,
          templatePath,
          templateSha256: sha256Hex("tampered"),
          binaryPath: "/opt/tools/nuclei",
        }),
      ),
    ).toBe("pin_mismatch");
  });

  it("converts findings with sanitized evidence and honest excluded coverage", () => {
    const raw = JSON.stringify({
      "template-id": "example-path-disclosure",
      type: "http",
      host: "https://example.com",
      "matched-at": "https://example.com/api/orders/1002?token=redacted-query-value",
      "matcher-name": "status",
      "extracted-results": [NUCLEI_VALUE],
      info: {
        name: "Example path disclosure",
        severity: "high",
        remediation: "Restrict the endpoint.",
      },
      request: "GET /api/orders/1002 HTTP/1.1\nHost: example.com",
    });
    const command = buildNucleiCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      templatePath,
      templateSha256: templateSha,
      binaryPath: "/opt/tools/nuclei",
    });
    expect(parseNucleiOutput(raw)).toHaveLength(1);
    const result = convertNucleiOutput({
      runId: RUN,
      tool: "nuclei",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: raw,
      capturedAt: CLOCK,
      templateSha256: templateSha,
      targets: [TARGET],
    });
    expect(result.findings).toHaveLength(1);
    const finding = result.findings[0]!;
    expectValid("finding", finding);
    expectValid("evidence-record", result.evidence);
    expect(finding.status).toBe("candidate");
    expect(finding.reproduced_by).toBeNull();
    expect(finding.attack_class).toBe("nuclei/example-path-disclosure");
    expect(finding.severity).toBe("high");
    expect(finding.evidence_ids).toEqual([result.evidence.evidence_id]);
    expect(finding.location).not.toContain("redacted-query-value");
    expect(finding.location).not.toContain(NUCLEI_VALUE);
    expect(result.evidence.verbatim_slice).not.toContain("redacted-query-value");
    expect(result.evidence.verbatim_slice).not.toContain(NUCLEI_VALUE);
    const refs = result.coverage.map((entry) => [entry.coverage_ref, entry.status]);
    expect(refs).toContainEqual(["route:GET /api/orders/1002", "fail"]);
    expect(refs).toContainEqual(["host:example.com", "fail"]);
    expect(refs).toContainEqual(["module:nuclei", "fail"]);
    for (const tag of ["dos", "fuzz", "bruteforce"]) {
      expect(refs).toContainEqual([`module:nuclei/${tag}`, "not_supported"]);
    }
    expect(refs).toContainEqual(["module:nuclei/code", "not_supported"]);
    expect(refs).toContainEqual(["module:nuclei/interactsh", "not_supported"]);
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });

  it("records a pass only for a target that answered and refuses malformed records", () => {
    const command = buildNucleiCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      templatePath,
      templateSha256: templateSha,
      binaryPath: "/opt/tools/nuclei",
    });
    const unmatched = JSON.stringify({
      "template-id": "example-template",
      type: "http",
      host: "example.com",
      port: "443",
      url: "https://example.com",
      "matcher-status": false,
      response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok",
    });
    const result = convertNucleiOutput({
      runId: RUN,
      tool: "nuclei",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: unmatched,
      capturedAt: CLOCK,
      templateSha256: templateSha,
      targets: [TARGET],
      exitCode: 0,
    });
    expect(result.findings).toEqual([]);
    expect(result.coverage).toContainEqual(expect.objectContaining({ coverage_ref: "host:example.com", status: "pass" }));
    expect(result.coverage).toContainEqual(expect.objectContaining({ coverage_ref: "module:nuclei", status: "pass" }));
    expect(() => parseNucleiOutput('{"type":"http","host":"example.com"}')).toThrow(/template-id/);
  });

  it("marks target hosts no_data when nuclei exits non-zero, including empty output", () => {
    const command = buildNucleiCommand({
      proxyUrl: PROXY,
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      templatePath,
      templateSha256: templateSha,
      binaryPath: "/opt/tools/nuclei",
    });
    const empty = convertNucleiOutput({
      runId: RUN,
      tool: "nuclei",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: "",
      capturedAt: CLOCK,
      templateSha256: templateSha,
      targets: [TARGET],
      exitCode: 1,
    });
    expect(empty.findings).toEqual([]);
    expect(empty.coverage).toContainEqual(
      expect.objectContaining({
        coverage_ref: "host:example.com",
        status: "no_data",
        reason: expect.stringContaining("exited with code 1"),
      }),
    );
    expect(empty.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:nuclei", status: "no_data" }),
    );
    for (const entry of empty.coverage) expectValid("coverage-ledger", entry);

    const partialRaw = JSON.stringify({
      "template-id": "example-path-disclosure",
      type: "http",
      host: "https://example.com",
      "matched-at": "https://example.com/api/orders/1002",
      info: { name: "Example path disclosure", severity: "high" },
    });
    const partial = convertNucleiOutput({
      runId: RUN,
      tool: "nuclei",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: partialRaw,
      capturedAt: CLOCK,
      templateSha256: templateSha,
      targets: [TARGET, "https://other.example.org"],
      exitCode: 1,
    });
    expect(partial.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "host:example.com", status: "fail" }),
    );
    expect(partial.coverage).toContainEqual(
      expect.objectContaining({
        coverage_ref: "host:other.example.org",
        status: "no_data",
        reason: expect.stringContaining("exited with code 1"),
      }),
    );
    for (const entry of partial.coverage) expectValid("coverage-ledger", entry);
  });
});

describe("Schemathesis adapter", () => {
  const schema = {
    openapi: "3.0.0",
    paths: {
      "/api/orders/{id}": {
        get: {
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Order" },
                },
              },
            },
          },
        },
      },
    },
    components: { schemas: { Order: { type: "object", properties: { id: { type: "string" } } } } },
  };
  const roles = () => [
    { label: "role-a", headers: { authorization: `Bearer ${TOKEN_A}` } },
    { label: "role-b", headers: { authorization: `Bearer ${TOKEN_B}` } },
  ];

  it("builds one proxied command per test role with both required checks", () => {
    const commands = buildSchemathesisCommands({
      proxyUrl: PROXY,
      workDirectory: directory,
      schemaPath: join(directory, "openapi.json"),
      schemaDocument: schema,
      baseUrl: TARGET,
      allowedHosts: ALLOWED,
      roles: roles(),
      binaryPath: "/opt/tools/schemathesis",
    });
    expect(commands).toHaveLength(2);
    for (const [index, command] of commands.entries()) {
      expect(command.argv[0]).toBe("/opt/tools/schemathesis");
      expect(command.argv[1]).toBe("--config-file");
      expect(command.argv[3]).toBe("run");
      expect(command.argv).toContain("--proxy");
      expect(command.argv[command.argv.indexOf("--proxy") + 1]).toBe(PROXY);
      expect(command.argv).not.toContain("--base-url");
      expect(command.argv[command.argv.indexOf("--url") + 1]).toBe(TARGET);
      expect(command.argv).toContain("--checks");
      expect(command.argv[command.argv.indexOf("--checks") + 1]).toBe("ignored_auth,object_level_authorization");
      expect(command.argv).toContain("--report");
      expect(command.argv[command.argv.indexOf("--report") + 1]).toBe("ndjson");
      expect(command.argv[command.argv.indexOf("--report-ndjson-path") + 1]).toBe(
        join(directory, `report-role-${index === 0 ? "a" : "b"}.ndjson`),
      );
      expect(command.env.HTTP_PROXY).toBe(PROXY);
      expect(command.env.HTTPS_PROXY).toBe(PROXY);
      expect(command.argv.join(" ")).not.toContain(TOKEN_A);
      expect(command.argv.join(" ")).not.toContain(TOKEN_B);
    }
  });

  it("requires exactly two roles with distinct credentials", () => {
    expect(
      codeOf(() =>
        buildSchemathesisCommands({
          proxyUrl: PROXY,
          workDirectory: directory,
          schemaPath: join(directory, "openapi.json"),
          schemaDocument: schema,
          baseUrl: TARGET,
          allowedHosts: ALLOWED,
          roles: [{ label: "role-a", headers: { authorization: `Bearer ${TOKEN_A}` } }],
          binaryPath: "/opt/tools/schemathesis",
        }),
      ),
    ).toBe("invalid_option");
    expect(
      codeOf(() =>
        buildSchemathesisCommands({
          proxyUrl: PROXY,
          workDirectory: directory,
          schemaPath: join(directory, "openapi.json"),
          schemaDocument: schema,
          baseUrl: TARGET,
          allowedHosts: ALLOWED,
          roles: [
            { label: "role-a", headers: { authorization: `Bearer ${TOKEN_A}` } },
            { label: "role-b", headers: { authorization: `Bearer ${TOKEN_A}` } },
          ],
          binaryPath: "/opt/tools/schemathesis",
        }),
      ),
    ).toBe("invalid_option");
  });

  it("rejects role header names that start with a hyphen", () => {
    expect(
      codeOf(() =>
        buildSchemathesisCommands({
          proxyUrl: PROXY,
          workDirectory: directory,
          schemaPath: join(directory, "openapi.json"),
          schemaDocument: schema,
          baseUrl: TARGET,
          allowedHosts: ALLOWED,
          roles: [
            { label: "role-a", headers: { "-x": "value" } },
            { label: "role-b", headers: { authorization: `Bearer ${TOKEN_B}` } },
          ],
          binaryPath: "/opt/tools/schemathesis",
        }),
      ),
    ).toBe("invalid_option");
  });

  it("blocks file://, relative and non-allowlisted external $ref before any fetch", async () => {
    const withRef = (ref: string) => ({ openapi: "3.0.0", paths: { "/x": { get: { $ref: ref } } } });
    for (const [ref, reason] of [
      ["file:///etc/passwd", "file_ref_forbidden"],
      ["./other.json#/x", "relative_ref_forbidden"],
      ["https://other.example.net/schema.json", "host_not_allowed"],
      ["data:application/json,{}", "scheme_forbidden"],
    ] as const) {
      const document = withRef(ref);
      let caught: unknown;
      try {
        validateOpenApiRefs(document, { allowedHosts: ALLOWED });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(OpenApiRefError);
      expect((caught as OpenApiRefError).reason).toBe(reason);
      expect((caught as OpenApiRefError).code).toBe("unsafe_openapi_ref");
      expect(
        codeOf(() =>
          buildSchemathesisCommands({
            proxyUrl: PROXY,
            workDirectory: directory,
            schemaPath: join(directory, "openapi.json"),
            schemaDocument: document,
            baseUrl: TARGET,
            allowedHosts: ALLOWED,
            roles: roles(),
            binaryPath: "/opt/tools/schemathesis",
          }),
        ),
      ).toBe("unsafe_openapi_ref");
      let fetched = false;
      await expect(
        resolveOpenApiRefs(document, {
          allowedHosts: ALLOWED,
          fetchDocument: async () => {
            fetched = true;
            return "{}";
          },
        }),
      ).rejects.toBeInstanceOf(OpenApiRefError);
      expect(fetched).toBe(false);
    }
  });

  it("inlines an external ref on an allowlisted host through the injected transport", async () => {
    const document = {
      openapi: "3.0.0",
      paths: { "/x": { get: { $ref: "https://example.com/schemas/order.json" } } },
    };
    const calls: string[] = [];
    const resolved = await resolveOpenApiRefs(document, {
      allowedHosts: ALLOWED,
      fetchDocument: async (url) => {
        calls.push(url);
        return JSON.stringify({ type: "object", properties: { id: { type: "string" } } });
      },
    });
    expect(resolved.externalRefs).toBe(1);
    expect(calls).toEqual(["https://example.com/schemas/order.json"]);
    expect(JSON.stringify(resolved.document)).not.toContain("$ref");
    expect(JSON.stringify(resolved.document)).toContain('"id":{"type":"string"}');
  });

  it("resolves local $ref inside an inlined external document against that document's root", async () => {
    const document = {
      openapi: "3.0.0",
      paths: {
        "/orders": {
          get: {
            responses: {
              "200": {
                content: {
                  "application/json": {
                    schema: { $ref: "https://example.com/models.json#/components/schemas/Order" },
                  },
                },
              },
            },
          },
        },
      },
    };
    const calls: string[] = [];
    const resolved = await resolveOpenApiRefs(document, {
      allowedHosts: ALLOWED,
      fetchDocument: async (url) => {
        calls.push(url);
        return JSON.stringify({
          components: {
            schemas: {
              Order: { type: "object", properties: { user: { $ref: "#/components/schemas/User" } } },
              User: { type: "object", properties: { id: { type: "string" } } },
            },
          },
        });
      },
    });
    expect(calls).toEqual(["https://example.com/models.json"]);
    expect(resolved.externalRefs).toBe(1);
    const serialized = JSON.stringify(resolved.document);
    expect(serialized).not.toContain("$ref");
    expect(serialized).toContain('"user":{"type":"object","properties":{"id":{"type":"string"}}}');
  });

  const scenario = (
    checks: { id: string; name: string; failure?: Record<string, unknown>; status?: number; role?: string }[],
  ) => ({
    ScenarioFinished: {
      phase: "coverage",
      status: checks.some((check) => check.failure !== undefined) ? "failure" : "success",
      recorder: {
        label: "GET /api/orders/{id}",
        cases: Object.fromEntries(
          checks.map((check) => [
            check.id,
            { value: { method: "GET", path: "/api/orders/{id}", auth_identity: check.role ?? "role-a" } },
          ]),
        ),
        checks: Object.fromEntries(
          checks.map((check) => [
            check.id,
            [
              check.failure === undefined
                ? { name: check.name, status: "success" }
                : { name: check.name, status: "failure", failure_info: { failure: check.failure } },
            ],
          ]),
        ),
        interactions: Object.fromEntries(
          checks.map((check) => [check.id, { response: { status_code: check.status ?? 200 } }]),
        ),
      },
    },
  });
  const report = (...events: unknown[]) =>
    [
      { Initialize: { command: "st run", schemathesis_version: "4.36.5" } },
      ...events,
      { EngineFinished: { stop_reason: "completed" } },
    ]
      .map((event) => JSON.stringify(event))
      .join("\n");
  const convert = (raw: string, exitCode: number) => {
    const commands = buildSchemathesisCommands({
      proxyUrl: PROXY,
      workDirectory: directory,
      schemaPath: join(directory, "openapi.json"),
      schemaDocument: schema,
      baseUrl: TARGET,
      allowedHosts: ALLOWED,
      roles: roles(),
      binaryPath: "/opt/tools/schemathesis",
    });
    return convertSchemathesisOutput({
      runId: RUN,
      tool: "schemathesis",
      toolVersion: VERSION,
      argv: commands[0]!.argv,
      rawOutput: raw,
      roles: roles(),
      baseUrl: TARGET,
      capturedAt: CLOCK,
      role: "role-a",
      exitCode,
    });
  };

  it("parses report failures into candidate findings without leaking role tokens", () => {
    const raw = report(
      scenario([
        {
          id: "one",
          name: "ignored_auth",
          failure: { operation: "GET /api/orders/{id}", code: "ignored_auth", message: "answered without auth" },
        },
        {
          id: "two",
          name: "object_level_authorization",
          failure: {
            operation: "GET /api/orders/{id}",
            code: "ST402",
            message: `role-b received the Order that role-a owns ${TOKEN_A}`,
          },
        },
      ]),
    );
    expect(parseSchemathesisOutput(raw, "role-a").failures).toHaveLength(2);
    const result = convert(raw, 1);
    expect(result.findings.map((finding) => finding.attack_class)).toEqual([
      "schemathesis/ignored-auth",
      "schemathesis/object-level-authorization",
    ]);
    expect(result.findings.map((finding) => finding.severity)).toEqual(["high", "high"]);
    for (const finding of result.findings) {
      expectValid("finding", finding);
      expect(finding.status).toBe("candidate");
      expect(finding.reproduced_by).toBeNull();
    }
    expectValid("evidence-record", result.evidence);
    expect(JSON.stringify(result)).not.toContain(TOKEN_A);
    const refs = result.coverage.map((entry) => [entry.coverage_ref, entry.status]);
    expect(refs).toContainEqual(["route:GET /api/orders/{id}", "fail"]);
    expect(refs).toContainEqual(["module:schemathesis", "fail"]);
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
    expect(() => parseSchemathesisOutput('{"Unknown":{}}')).toThrow(/unknown/);
  });

  it("marks the module no_data when no check was recorded", () => {
    const result = convert(report(), 0);
    expect(result.findings).toEqual([]);
    expect(result.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:schemathesis", status: "no_data" }),
    );
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });

  it("marks the module pass only when an operation answered the role", () => {
    const result = convert(report(scenario([{ id: "one", name: "ignored_auth" }])), 0);
    expect(result.findings).toEqual([]);
    expect(result.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:schemathesis", status: "pass" }),
    );
    expect(result.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "route:GET /api/orders/{id}", status: "pass" }),
    );
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });
});

describe("Playwright capture adapter", () => {
  const scriptText = "process.stdout.write('');\n";
  let scriptPath: string;
  let scriptSha: string;

  beforeEach(() => {
    scriptPath = join(directory, "capture.cjs");
    scriptSha = sha256Hex(scriptText);
    writeFileSync(scriptPath, scriptText);
  });

  const roles = () => [
    { label: "role-a", storageStatePath: join(directory, "state-a.json") },
    { label: "role-b", storageStatePath: join(directory, "state-b.json"), headersFile: join(directory, "headers-b.json") },
  ];

  it("builds a proxied capture contract with two authorized roles", () => {
    const command = buildPlaywrightCaptureCommand({
      proxyUrl: PROXY,
      captureScriptPath: scriptPath,
      captureScriptSha256: scriptSha,
      outputPath: join(directory, "capture.ndjson"),
      roles: roles(),
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/node",
    });
    expect(command.argv[0]).toBe("/opt/tools/node");
    expect(command.argv).toContain("--proxy");
    expect(command.argv[command.argv.indexOf("--proxy") + 1]).toBe(PROXY);
    expect(command.argv).toContain("--allowed-host");
    expect(command.argv).toContain("--target");
    expect(command.argv).toContain("--role");
    expect(command.argv.filter((argument) => argument === "--role")).toHaveLength(2);
    expect(command.argv).toContain("--storage-state");
    expect(command.argv).toContain("--headers-file");
    expect(command.env.HTTP_PROXY).toBe(PROXY);
    expect(command.templateSha256).toBe(scriptSha);
    expect(
      codeOf(() =>
        buildPlaywrightCaptureCommand({
          proxyUrl: PROXY,
          captureScriptPath: scriptPath,
          captureScriptSha256: sha256Hex("tampered"),
          outputPath: join(directory, "capture.ndjson"),
          roles: roles(),
          targetUrls: [TARGET],
          allowedHosts: ALLOWED,
          binaryPath: "/opt/tools/node",
        }),
      ),
    ).toBe("pin_mismatch");
  });

  it("parses sessions and the XHR map and keeps tokens out of evidence", () => {
    const raw = [
      JSON.stringify({
        type: "session",
        role: "role-a",
        headers: { authorization: `Bearer ${TOKEN_A}` },
        cookies: [{ name: "session", value: TOKEN_A }],
        origins: [{ origin: "https://example.com", localStorage: [{ name: "token", value: TOKEN_A }] }],
      }),
      JSON.stringify({ type: "session", role: "role-b", headers: { cookie: `session=${TOKEN_B}` } }),
      JSON.stringify({
        type: "xhr",
        role: "role-a",
        method: "GET",
        url: "https://example.com/api/orders",
        status: 200,
        request_headers: { authorization: `Bearer ${TOKEN_A}` },
        response_headers: { "content-type": "application/json" },
      }),
      JSON.stringify({ type: "xhr", role: "role-b", method: "POST", url: "https://example.com/api/orders", status: 201 }),
      JSON.stringify({ type: "done" }),
    ].join("\n");
    expect(parsePlaywrightOutput(raw)).toHaveLength(5);
    const command = buildPlaywrightCaptureCommand({
      proxyUrl: PROXY,
      captureScriptPath: scriptPath,
      captureScriptSha256: scriptSha,
      outputPath: join(directory, "capture.ndjson"),
      roles: roles(),
      targetUrls: [TARGET],
      allowedHosts: ALLOWED,
      binaryPath: "/opt/tools/node",
    });
    const result = convertPlaywrightOutput({
      runId: RUN,
      tool: "playwright",
      toolVersion: VERSION,
      argv: command.argv,
      rawOutput: raw,
      capturedAt: CLOCK,
      templateSha256: scriptSha,
      expectedRoles: ["role-a", "role-b"],
    });
    expect(result.findings).toEqual([]);
    expect(result.capture.sessions).toHaveLength(2);
    expect(result.capture.xhr).toHaveLength(2);
    expect(result.capture.sessions[0]!.headers.authorization).toContain(TOKEN_A);
    expectValid("evidence-record", result.evidence);
    expect(result.evidence.verbatim_slice).not.toContain(TOKEN_A);
    expect(result.evidence.verbatim_slice).not.toContain(TOKEN_B);
    expect(JSON.stringify(result.evidence)).not.toContain(TOKEN_A);
    expect(JSON.stringify(result.evidence)).not.toContain(TOKEN_B);
    const refs = result.coverage.map((entry) => [entry.coverage_ref, entry.status]);
    expect(refs).toContainEqual(["route:GET /api/orders", "pass"]);
    expect(refs).toContainEqual(["route:POST /api/orders", "pass"]);
    expect(refs).toContainEqual(["module:playwright/session/role-a", "pass"]);
    expect(refs).toContainEqual(["module:playwright/session/role-b", "pass"]);
    expect(refs).toContainEqual(["module:playwright", "pass"]);
    for (const entry of result.coverage) expectValid("coverage-ledger", entry);
  });

  it("marks missing sessions as no_data", () => {
    const raw = JSON.stringify({ type: "session", role: "role-a", headers: {} });
    const result = convertPlaywrightOutput({
      runId: RUN,
      tool: "playwright",
      toolVersion: VERSION,
      argv: ["/opt/tools/node", "capture.cjs"],
      rawOutput: raw,
      capturedAt: CLOCK,
      expectedRoles: ["role-a", "role-b"],
    });
    expect(result.coverage).toContainEqual(
      expect.objectContaining({ coverage_ref: "module:playwright/session/role-b", status: "no_data" }),
    );
    expect(parsePlaywrightOutput("")).toEqual([]);
    expect(() => parsePlaywrightOutput('{"type":"mystery"}')).toThrow(/unknown/);
  });
});
