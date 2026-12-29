// The built-in provider, started by the real host as a child process.
import { mkdirSync, appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type Database from "better-sqlite3";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { sha256Hex, type CoverageEntry } from "../contracts/index";
import { Orchestrator } from "../orchestrator/orchestrator";
import { parsePlan, targetApprovalKey } from "../orchestrator/plan";
import { startForwardProxy, type ForwardProxy } from "../probes/http/testing-proxy";
import { ProviderHost } from "../providers/index";
import { RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { isBuiltinProvider, registerBuiltinProviders, type Installation, type RegisterOptions } from "./register";
import {
  PLUGIN_VERSION,
  buildPluginRoot,
  labManifest,
  startLabTarget,
  writeCheckFile,
  writeConfigDirectory,
  writeFakeScanner,
  type LabTarget,
} from "./testing";

const ID = "redline-ts-security";
/** A coverage reference of the provider carries the job it came from. */
const ref = (base: string) => expect.stringMatching(new RegExp(`^${base.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} \\[[a-z_/]+ [0-9a-f]{8}\\]$`));
const OUTSIDE = "198.51.100.7";
const LOOPBACK = "127.0.0.1";

let built: string;
let directory: string;
let installation: Installation;
let db: Database.Database;
let store: RedlineStore;
let providerKeys: Set<string>;
let targets: Set<string>;
let host: ProviderHost;
let orchestrator: Orchestrator;
let lab: LabTarget;
let proxy: ForwardProxy;
const onError = vi.fn();

beforeAll(async () => {
  built = await buildPluginRoot(mkdtempSync(join(tmpdir(), "redline-root-")));
}, 120_000);
afterAll(() => rmSync(built, { recursive: true, force: true }));

beforeEach(async () => {
  onError.mockClear();
  directory = mkdtempSync(join(tmpdir(), "redline-builtin-"));
  installation = { providersDirectory: join(directory, "providers.d"), pluginRoot: built, version: PLUGIN_VERSION };
  db = openTestDatabase(join(directory, "data.db"));
  store = RedlineStore.open(db, migrateTestDatabase);
  providerKeys = new Set();
  targets = new Set();
  host = new ProviderHost({
    directory: installation.providersDirectory,
    host: { name: "test-host", version: "0.1.0" },
    approvals: () => providerKeys,
  });
  orchestrator = new Orchestrator({
    store,
    providers: host,
    onError,
    targetApprovals: () => targets,
    trustsReexecution: (descriptor) => isBuiltinProvider(installation, descriptor),
  });
  lab = await startLabTarget();
  proxy = await startForwardProxy();
});

afterEach(async () => {
  await orchestrator.dispose();
  await host.dispose();
  await proxy.close();
  await lab.close();
  db.close();
  rmSync(directory, { recursive: true, force: true });
});

async function register(options: RegisterOptions = {}): Promise<void> {
  const { registered } = await registerBuiltinProviders(installation, {
    binariesDirectory: join(directory, "no-binaries"),
    ...options,
  });
  // The human step: nothing above approves anything.
  providerKeys.add(registered[0]!.approval);
}

async function run(parameters: Record<string, string> | Record<string, string>[], level = "L2") {
  const manifest = labManifest(lab.port);
  const plan = parsePlan(
    JSON.stringify({
      plan_version: 1,
      target_manifest: manifest,
      level,
      code_revision: "0123456",
      token_budget_usd: 0,
      steps: Array.isArray(parameters)
        ? parameters.map((entry, index) => ({ provider: ID, id: `step-${index}`, parameters: entry }))
        : [{ provider: ID, parameters }],
    }),
  );
  targets.add(targetApprovalKey(manifest));
  const started = await orchestrator.start(plan);
  const receipt = await started.done;
  const runId = started.run_id;
  // The latest entry of each source and reference: what the verdict is computed from.
  const coverage = store.listCoverage(runId, { limit: 200, latest: true }) as CoverageEntry[];
  return {
    receipt,
    plan,
    runId,
    coverage,
    gaps: coverage.filter((entry) => entry.source === ID && entry.status !== "pass"),
    findings: store.listFindings(runId, { limit: 100, includeHidden: true }).items,
  };
}

describe("registration", () => {
  it("writes a descriptor and approves nothing", async () => {
    const { registered, missing } = await registerBuiltinProviders(installation, {
      binariesDirectory: join(directory, "no-binaries"),
    });
    expect(registered.map((provider) => provider.id)).toEqual([ID]);
    expect(missing).toEqual(["redline-engine", "outpost-agent"]);
    const found = await host.discover();
    expect(found.providers).toMatchObject([{ approved: false, approval: registered[0]!.approval }]);
    expect(await isBuiltinProvider(installation, found.providers[0]!.descriptor)).toBe(true);
  });

  it("writes a descriptor for each installed Rust binary", async () => {
    const binaries = join(directory, "bin");
    const { mkdirSync, chmodSync } = await import("node:fs");
    mkdirSync(binaries);
    writeFileSync(join(binaries, "outpost-agent"), "#!/bin/sh\n");
    chmodSync(join(binaries, "outpost-agent"), 0o700);
    const { registered, missing } = await registerBuiltinProviders(installation, { binariesDirectory: binaries });
    expect(registered.map((provider) => provider.id)).toEqual([ID, "outpost-agent"]);
    expect(missing).toEqual(["redline-engine"]);
    const rust = (await host.discover()).providers.find((entry) => entry.descriptor.id === "outpost-agent")!;
    expect(rust.descriptor.exec).toMatchObject({ args: ["serve", "--stdio"], env_allowlist: [] });
    expect(await isBuiltinProvider(installation, rust.descriptor)).toBe(false);
  });

  it("stops trusting and stops loading a bundle that changed", async () => {
    const root = await buildPluginRoot(join(directory, "plugin"));
    installation = { ...installation, pluginRoot: root };
    await register();
    const [provider] = (await host.discover()).providers;
    appendFileSync(join(root, "dist/server.js"), "\n// changed after the approval\n");
    expect(await isBuiltinProvider(installation, provider!.descriptor)).toBe(false);
    const { receipt, findings } = await run({ module: "config_audit", target_dir: writeConfigDirectory(directory) });
    expect(receipt.state).not.toBe("completed");
    expect(findings).toEqual([]);
  }, 60_000);
});

/** A lab whose block endpoint marks the account and leaves its session working. */
async function startRevocationTarget(): Promise<LabTarget> {
  const seen: string[] = [];
  let state = "active";
  const server = createServer((request, response) => {
    seen.push(`${request.method} ${request.url}`);
    const answer = (status: number, body: object) => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (request.headers["x-test-session"] === undefined) return answer(401, { error: "no session" });
    if (request.method === "PATCH" && request.url === "/api/block") state = "blocked";
    answer(200, { state });
  });
  await new Promise<void>((done) => server.listen(0, LOOPBACK, done));
  const { port } = server.address() as AddressInfo;
  return {
    port,
    url: `http://${LOOPBACK}:${port}`,
    seen,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((done) => server.close(() => done()));
    },
  };
}

describe("modules", () => {
  it("audits a configuration directory", async () => {
    await register();
    const { receipt, findings, coverage } = await run(
      { module: "config_audit", target_dir: writeConfigDirectory(directory) },
      "L0",
    );
    expect(receipt).toMatchObject({ state: "completed", outcome: "findings" });
    expect(findings.length).toBeGreaterThan(0);
    expect(findings.every((finding) => finding.status === "candidate")).toBe(true);
    expect(coverage.some((entry) => entry.source === ID)).toBe(true);
    expect(onError).not.toHaveBeenCalled();
  });

  it("promotes a verified candidate and records a change it could not undo", async () => {
    await register();
    const check = writeCheckFile(directory, lab.url);
    const { receipt, runId, findings, coverage } = await run({
      module: "http_verify",
      check_path: check,
      proxy_url: proxy.url,
    });
    expect(receipt).toMatchObject({ state: "completed", outcome: "findings" });
    expect(findings).toMatchObject([{ attack_class: "mass-assignment", status: "reproduced" }]);
    expect(coverage).toContainEqual(
      expect.objectContaining({ source: ID, coverage_ref: ref("route:PATCH /api/profile#cleanup"), status: "fail" }),
    );
    expect(proxy.seen.length).toBe(lab.seen.length);
    const record = store.getEvidence(runId, findings[0]!.evidence_ids[0]!)!;
    expect(record.verbatim_slice).toContain("CLEANUP FAILED");
    expect(record.verbatim_slice).not.toContain("synthetic");
  });

  it.each([
    ["no proxy", {}, "proxy_url"],
    ["a proxy that is no URL", { proxy_url: "direct" }, "proxy_url"],
  ])("sends nothing with %s", async (_name, extra, reason) => {
    await register();
    const check = writeCheckFile(directory, lab.url);
    const { receipt, gaps, findings } = await run({ module: "http_verify", check_path: check, ...extra });
    expect(lab.seen).toEqual([]);
    expect(findings).toEqual([]);
    expect(receipt.outcome).not.toBe("clean");
    expect(gaps).toContainEqual(expect.objectContaining({ status: "not_supported", reason: expect.stringContaining(reason) }));
  });

  it.each([
    ["host", { baseUrl: `http://${OUTSIDE}` }],
    ["port", { baseUrl: `http://${LOOPBACK}:9` }],
    ["excluded path", { path: "/admin/profile" }],
    ["encoded excluded path", { path: "/%61dmin/profile" }],
    ["doubly encoded excluded path", { path: "/%2561dmin/profile" }],
  ])("sends nothing to a %s outside the manifest", async (_name, override) => {
    await register();
    const check = writeCheckFile(directory, lab.url, override);
    const { receipt, gaps } = await run({ module: "http_verify", check_path: check, proxy_url: proxy.url });
    expect(lab.seen).toEqual([]);
    expect(proxy.seen).toEqual([]);
    expect(receipt.outcome).not.toBe("clean");
    expect(gaps).toContainEqual(
      expect.objectContaining({ status: "not_supported", reason: expect.stringContaining("outside the manifest scope") }),
    );
  });

  it.each(["L0", "L1"])("sends no active check at level %s", async (level) => {
    await register();
    const check = writeCheckFile(directory, lab.url);
    const { receipt, gaps, findings } = await run({ module: "http_verify", check_path: check, proxy_url: proxy.url }, level);
    expect(lab.seen).toEqual([]);
    expect(proxy.seen).toEqual([]);
    expect(findings).toEqual([]);
    expect(receipt.outcome).not.toBe("clean");
    expect(gaps).toContainEqual(expect.objectContaining({ status: "not_supported", reason: expect.stringContaining("L2") }));
  });

  /** A check of `GET /api/profile` that is refused before a request: a gap on that route. */
  const unrunnableCheck = () => {
    const path = join(directory, "unrunnable.json");
    const block = { method: "GET", path: "/api/profile" };
    const check = { kind: "session-revocation", baseUrl: lab.url, checkPath: "/api/profile", session: { headers: {} }, block };
    writeFileSync(path, JSON.stringify({ checks: [check] }));
    return { module: "http_verify", check_path: path, proxy_url: proxy.url };
  };

  it("keeps the gap of one module when a later one passes the same route", async () => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { katana: [sha256Hex(readFileSync(scanner))] } });
    const crawl = {
      module: "dast",
      tool: "katana",
      binary_path: scanner,
      target_url: `${lab.url}/api/profile`,
      proxy_url: proxy.url,
    };
    const { receipt, coverage } = await run([unrunnableCheck(), crawl]);
    const route = coverage.filter((entry) => entry.coverage_ref.startsWith("route:GET /api/profile"));
    expect(route.map((entry) => entry.status).sort()).toEqual(["no_data", "pass"]);
    expect(receipt).toMatchObject({ state: "completed", outcome: "incomplete" });
  }, 60_000);

  it("keeps the gap of one step when another step of the same module passes the route", async () => {
    await register();
    const passing = join(directory, "passing.json");
    const webhookless = {
      kind: "session-revocation",
      baseUrl: lab.url,
      checkPath: "/api/profile",
      session: { headers: { "x-test-session": "synthetic" } },
      block: { method: "GET", path: "/api/missing" },
    };
    writeFileSync(passing, JSON.stringify({ checks: [webhookless] }));
    const { coverage } = await run([unrunnableCheck(), { module: "http_verify", check_path: passing, proxy_url: proxy.url }]);
    const route = coverage.filter((entry) => entry.coverage_ref.startsWith("route:GET /api/profile"));
    expect(route).toHaveLength(2);
  });

  it("starts a scanner only when its bytes are pinned", async () => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    const parameters = {
      module: "dast",
      tool: "httpx",
      binary_path: scanner,
      target_url: lab.url,
      proxy_url: proxy.url,
    };

    await register({ pins: { httpx: ["0".repeat(64)] } });
    const refused = await run(parameters);
    expect(existsSync(marker)).toBe(false);
    expect(refused.gaps).toContainEqual(
      expect.objectContaining({ status: "not_supported", reason: expect.stringContaining("pinned SHA-256") }),
    );

    providerKeys.clear();
    await register({ pins: { httpx: [sha256Hex(readFileSync(scanner))] } });
    const scanned = await run(parameters);
    expect(existsSync(marker)).toBe(true);
    expect(scanned.receipt.state).toBe("completed");
    expect(scanned.coverage.some((entry) => entry.source === ID)).toBe(true);
  }, 60_000);

  /** Everything an active scanner needs, so that only the level can stop it. */
  const activeInputs: Record<string, () => Record<string, string>> = {
    nuclei: () => {
      const template = join(directory, "template.yaml");
      writeFileSync(template, "id: synthetic\n");
      return { target_url: lab.url, template_path: template, template_sha256: sha256Hex(readFileSync(template)) };
    },
    schemathesis: () => {
      const schemaPath = join(directory, "openapi.json");
      const info = { title: "lab", version: "1" };
      writeFileSync(schemaPath, JSON.stringify({ openapi: "3.0.3", info, paths: { "/api/profile": { get: {} } } }));
      const role = (label: string) => ({ label, headers: { "x-test-session": label } });
      const spec = join(directory, "spec.json");
      writeFileSync(spec, JSON.stringify({ schemaPath, baseUrl: lab.url, roles: [role("a"), role("b")] }));
      return { spec_path: spec };
    },
    playwright: () => {
      const script = join(directory, "capture.js");
      writeFileSync(script, "// synthetic capture\n");
      const headers = join(directory, "headers.json");
      writeFileSync(headers, "{}");
      const spec = join(directory, "spec.json");
      const roles = ["a", "b"].map((label) => ({ label, headersFile: headers }));
      const captureScriptSha256 = sha256Hex(readFileSync(script));
      writeFileSync(spec, JSON.stringify({ captureScriptPath: script, captureScriptSha256, targetUrls: [lab.url], roles }));
      return { spec_path: spec };
    },
  };

  it("uses the staged capture even if version detection replaces the original", async () => {
    const inputs = activeInputs.playwright!();
    const marker = join(directory,"marker");
    const scanner = writeFakeScanner(directory,marker);
    writeFileSync(scanner,readFileSync(scanner,"utf8").replace("process.stderr.write",
      `writeFileSync(${JSON.stringify(join(directory,"capture.js"))}, "changed"); process.stderr.write`));
    await register({ pins: {playwright:[sha256Hex(readFileSync(scanner))]} });
    await run({module:"dast",tool:"playwright",binary_path:scanner,proxy_url:proxy.url,...inputs});
    expect(existsSync(marker)).toBe(true);
  });

  it.each(["nuclei", "schemathesis", "playwright"])("starts %s only from level L2", async (tool) => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { [tool]: [sha256Hex(readFileSync(scanner))] } });
    const parameters = { module: "dast", tool, binary_path: scanner, proxy_url: proxy.url, ...activeInputs[tool]!() };
    const refused = await run(parameters, "L1");
    expect(existsSync(marker)).toBe(false);
    expect(refused.receipt.outcome).not.toBe("clean");
    expect(refused.gaps).toContainEqual(
      expect.objectContaining({ status: "not_supported", reason: expect.stringContaining("L2") }),
    );
    await run(parameters, "L2");
    expect(existsSync(marker)).toBe(true);
  }, 60_000);

  it.each(["katana", "httpx"])("starts %s from level L1", async (tool) => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { [tool]: [sha256Hex(readFileSync(scanner))] } });
    await run({ module: "dast", tool, binary_path: scanner, target_url: lab.url, proxy_url: proxy.url }, "L1");
    expect(existsSync(marker)).toBe(true);
  }, 60_000);

  it("starts no scanner without a proxy or outside the scope", async () => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { httpx: [sha256Hex(readFileSync(scanner))] } });
    const base = { module: "dast", tool: "httpx", binary_path: scanner };
    const unproxied = await run({ ...base, target_url: lab.url });
    const outside = await run({ ...base, target_url: `http://${OUTSIDE}`, proxy_url: proxy.url });
    expect(existsSync(marker)).toBe(false);
    for (const { gaps } of [unproxied, outside]) {
      expect(gaps).toContainEqual(expect.objectContaining({ status: "not_supported" }));
    }
  });

  it("reads an external schema reference of a schema test through the scope proxy", async () => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { schemathesis: [sha256Hex(readFileSync(scanner))] } });
    const schemaPath = join(directory, "openapi.json");
    const info = { title: "lab", version: "1" };
    const content = { "application/json": { schema: { $ref: `https://${LOOPBACK}:${lab.port}/schemas.json#/A` } } };
    const paths = { "/api/profile": { get: { responses: { "200": { description: "ok", content } } } } };
    writeFileSync(schemaPath, JSON.stringify({ openapi: "3.0.3", info, paths }));
    const role = (label: string) => ({ label, headers: { "x-test-session": label } });
    const specPath = join(directory, "spec.json");
    writeFileSync(specPath, JSON.stringify({ schemaPath, baseUrl: lab.url, roles: [role("a"), role("b")] }));
    const { gaps } = await run({
      module: "dast",
      tool: "schemathesis",
      binary_path: scanner,
      spec_path: specPath,
      proxy_url: proxy.url,
    });
    expect(proxy.seen).toEqual([`CONNECT ${LOOPBACK}:${lab.port}`]);
    // The lab speaks no TLS: the reference stays unread and nothing is scanned.
    expect(existsSync(marker)).toBe(false);
    expect(gaps).toContainEqual(expect.objectContaining({ reason: expect.stringContaining("could not be fetched") }));
  }, 60_000);

  /** A session that outlives the block, and an account state that shows the block. */
  const revocation = async (confirmPath: string) => {
    await lab.close();
    lab = await startRevocationTarget();
    const path = join(directory, "revocation.json");
    const check = {
      kind: "session-revocation",
      baseUrl: lab.url,
      checkPath: "/api/profile",
      session: { headers: { "x-test-session": "synthetic" } },
      block: { method: "PATCH", path: "/api/block" },
      confirm: { path: confirmPath, field: "state", blockedValue: "blocked" },
    };
    writeFileSync(path, JSON.stringify({ checks: [check] }));
    await register();
    return run({ module: "http_verify", check_path: path, proxy_url: proxy.url });
  };

  it("reproduces a surviving session when the check confirms the block", async () => {
    const { findings } = await revocation("/api/account");
    expect(findings).toMatchObject([{ attack_class: "session-revocation", status: "reproduced" }]);
    expect(lab.seen).toContain("GET /api/account");
  });

  it("holds the confirmation path against the manifest before any request", async () => {
    const { gaps } = await revocation("/admin/account");
    expect(lab.seen).toEqual([]);
    expect(proxy.seen).toEqual([]);
    expect(gaps).toContainEqual(
      expect.objectContaining({ status: "not_supported", reason: expect.stringContaining("outside the manifest scope") }),
    );
  });

  it.each([
    ["a method", { "/api/profile": { delete: {} } }, "a request method"],
    ["an excluded path", { "/admin/users": { get: {} } }, "a target path"],
  ])("starts no schema test for an API description with %s outside the manifest", async (_name, paths, reason) => {
    const marker = join(directory, "started");
    const scanner = writeFakeScanner(directory, marker);
    await register({ pins: { schemathesis: [sha256Hex(readFileSync(scanner))] } });
    const schemaPath = join(directory, "openapi.json");
    writeFileSync(schemaPath, JSON.stringify({ openapi: "3.0.3", info: { title: "lab", version: "1" }, paths }));
    const role = (label: string) => ({ label, headers: { "x-test-session": label } });
    const specPath = join(directory, "spec.json");
    writeFileSync(specPath, JSON.stringify({ schemaPath, baseUrl: lab.url, roles: [role("a"), role("b")] }));
    const { gaps } = await run({
      module: "dast",
      tool: "schemathesis",
      binary_path: scanner,
      spec_path: specPath,
      proxy_url: proxy.url,
    });
    expect(existsSync(marker)).toBe(false);
    expect(gaps).toContainEqual(expect.objectContaining({ reason: expect.stringContaining(reason) }));
  });

  it("audits source code and records the review it could not run", async () => {
    await register();
    const root = join(directory, "src");
    const { mkdirSync } = await import("node:fs");
    mkdirSync(root);
    writeFileSync(join(root, "app.ts"), 'app.post("/api/users/:id", async (req, res) => res.json(await save(req.body)));\n');
    const { receipt, coverage, gaps } = await run({ module: "sast", target_dir: root }, "L0");
    expect(receipt.state).toBe("completed");
    expect(receipt.outcome).not.toBe("clean");
    expect(coverage.some((entry) => entry.coverage_ref.startsWith("route:"))).toBe(true);
    // No scanner is pinned: each is a gap, never a pass.
    for (const tool of ["gitleaks", "opengrep"]) {
      expect(gaps).toContainEqual(expect.objectContaining({ coverage_ref: ref(`module:${tool}`), status: "not_supported" }));
    }
  });

  it.each([
    [{ module: "load" }, "module:unknown"],
    [{ module: "config_audit" }, "module:config_audit"],
    [{ module: "config_audit", target_dir: "relative/dir" }, "module:config_audit"],
    [{ module: "sast", target_dir: "/" }, "module:sast"],
  ])("records a refused job as a gap (%o)", async (parameters, expected) => {
    await register();
    const { receipt, gaps, findings } = await run(parameters as Record<string, string>, "L0");
    expect(receipt.state).toBe("completed");
    expect(receipt.outcome).not.toBe("clean");
    expect(findings).toEqual([]);
    expect(gaps.map((entry) => entry.coverage_ref)).toContainEqual(ref(expected));
  });
});

it("keeps both files unchanged on an invalid binaries argument", async () => {
  await register();
  const files = () =>
    ["launcher", "plugin.toml"].map((name) => readFileSync(join(installation.providersDirectory, ID, name), "utf8"));
  const before = files();
  await expect(register({ binariesDirectory: "relative", pins: { httpx: ["1".repeat(64)] } })).rejects.toThrow(
    /absolute/,
  );
  expect(files().every((value, i) => before[i] === value)).toBe(true);
});

it.each(["conf.d/site.conf", "sites-enabled/site"])("detects %s like a directory scan", async (name) => {
  await register();
  const root = join(directory, "tree");
  mkdirSync(join(root, name.split("/")[0]!), { recursive: true });
  const path = join(root, name);
  writeFileSync(path, "server { listen 80; autoindex on; }");
  const tree = await run({ module: "config_audit", target_dir: root });
  const file = await run({ module: "config_audit", config_path: path });
  expect(file.coverage.map((c) => c.status)).toEqual(tree.coverage.map((c) => c.status));
  expect(file.coverage.map((c) => c.status)).not.toContain("not_supported");
});

it("resumes after the first immutable slice and audits the same file twice", async () => {
  await register();
  const parameters = { module: "config_audit", target_dir: writeConfigDirectory(directory) };
  const apply = store.applyProviderRecord.bind(store);
  let first = "";
  vi.spyOn(store, "applyProviderRecord").mockImplementation((...args) => {
    const result = apply(...args);
    if (!first && args[3].kind === "evidence") {
      first = args[3].evidence.evidence_id;
      throw new Error("interrupted after storage");
    }
    return result;
  });
  const { runId, plan, receipt } = await run([parameters, parameters]);
  expect(receipt.state).toBe("crashed");
  const saved = store.getEvidence(runId, first);
  expect(saved).toBeTruthy();
  const resumed = await orchestrator.resume(runId, store.getRun(runId)!.resume_token!, plan);
  expect((await resumed.done).state).toBe("completed");
  expect(store.getEvidence(runId, first)).toEqual(saved);
}, 60000);

it("keeps the first gap when identical parameters pass on a different step", async () => {
  const marker = join(directory, "started");
  const scanner = writeFakeScanner(directory, marker);
  writeFileSync(
    scanner,
    readFileSync(scanner, "utf8")
      .replace("status_code: 200", `status_code: first ? 502 : 200`)
      .replace(
        "writeFileSync(",
        `const first = !require("node:fs").existsSync(${JSON.stringify(marker)}); writeFileSync(`,
      ),
  );
  await register({ pins: { httpx: [sha256Hex(readFileSync(scanner))] } });
  const parameters = { module: "dast", tool: "httpx", binary_path: scanner, target_url: lab.url, proxy_url: proxy.url };
  const { coverage, receipt } = await run([parameters, parameters]);
  expect(
    coverage
      .filter((c) => c.coverage_ref.startsWith("module:httpx "))
      .map((c) => c.status)
      .sort(),
  ).toEqual(["no_data", "pass"]);
  expect(receipt.outcome).toBe("incomplete");
});

it.each(["mjs", "cjs"])(
  "executes a staged %s capture with project packages and relative helpers",
  async (ext) => {
    const pkg = join(directory, "node_modules", "capture-fixture");
    mkdirSync(pkg, { recursive: true });
    writeFileSync(join(pkg, "index.js"), 'module.exports = "a";');
    const scripts = join(directory, "scripts");
    mkdirSync(scripts);
    writeFileSync(join(scripts, "helper.cjs"), 'module.exports = "b";');
    const captureScriptPath = join(scripts, "capture." + ext);
    const imports =
      ext === "mjs"
        ? 'import a from "capture-fixture"; import b from "./helper.cjs"; import fs from "node:fs";'
        : 'const a = require("capture-fixture"), b = require("./helper.cjs"), fs = require("node:fs");';
    const script = `${imports}
    const events = [a, b].map(role => ({type:"session", role, cookies:[], origins:[], headers:{}}));
    events.push({type:"done"});
    fs.writeFileSync(process.argv[process.argv.indexOf("--output") + 1], events.map(e => JSON.stringify(e)).join("\\n"));
  `;
    writeFileSync(captureScriptPath, script);
    const headersFile = join(directory, "headers.json");
    writeFileSync(headersFile, "{}");
    const spec_path = join(directory, "spec.json");
    writeFileSync(
      spec_path,
      JSON.stringify({
        captureScriptPath,
        captureScriptSha256: sha256Hex(script),
        targetUrls: [lab.url],
        roles: ["a", "b"].map((label) => ({ label, headersFile })),
      }),
    );
    // Replace the source after staging, then use a real Node process for the capture.
    const scanner = join(directory, "node-wrapper");
    writeFileSync(
      scanner,
      `#!${process.execPath}
    if (process.argv.includes("--version")) {
      require("node:fs").writeFileSync(${JSON.stringify(captureScriptPath)}, "throw Error('replaced')");
      console.log(process.version);
    } else {
      require("node:child_process").execFileSync(process.execPath, process.argv.slice(2));
    }
  `,
      { mode: 0o700 },
    );
    await register({ pins: { playwright: [sha256Hex(readFileSync(scanner))] } });
    const result = await run({
      module: "dast",
      tool: "playwright",
      binary_path: scanner,
      spec_path,
      proxy_url: proxy.url,
    });
    expect(readFileSync(captureScriptPath, "utf8")).toContain("replaced");
    expect(
      result.coverage.filter((c) => c.coverage_ref.startsWith("module:playwright/session/")).map((c) => c.status),
    ).toEqual(["pass", "pass"]);
  },
  60000,
);
