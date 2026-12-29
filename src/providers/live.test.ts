// Starts the real Rust binaries. Build them first:
//   cargo build --manifest-path rust/Cargo.toml
//   cargo build --manifest-path rust/Cargo.toml -p redline-engine --example lab-engine --features lab-loopback
// `cargo test --workspace` builds the second one too.
// `npm run test:live` fails when they are missing; `npm test` skips.
//
// The released engine refuses loopback, so the runs that send traffic to local
// servers go through `lab-engine`: the same session code with that one rule
// relaxed, built only with the `lab-loopback` feature.
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createSecureServer } from "node:http2";
import type { AddressInfo, Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  BUILT_IN_CAPABILITIES,
  SCHEMA_VERSION,
  sha256Hex,
  type OnCoverage,
  type OnEvidence,
  type OnMetric,
  type ProviderDescriptor,
  type TargetManifest,
} from "../contracts/index";
import { ProviderSession, type DataFrame, type RunRequest } from "./session";

// The binaries and the plugin are released together, under one version.
const { version: VERSION } = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string };
const root = fileURLToPath(new URL("../../rust/target", import.meta.url));
const suffix = process.platform === "win32" ? ".exe" : "";

function locate(name: string): string | undefined {
  const explicit = process.env["REDLINE_BIN_DIR"];
  const target = process.env["CARGO_TARGET_DIR"] ?? root;
  const directories = explicit === undefined ? [join(target, "debug"), join(target, "release")] : [explicit];
  return directories.map((directory) => join(directory, `${name}${suffix}`)).find((path) => existsSync(path));
}

// What each binary does today. A capability that changes state changes this list.
const AVAILABLE: Record<string, readonly string[]> = {
  "redline-engine": [
    "handshake",
    "proxy-dast-passthrough",
    "proxy-dast-mitm",
    "proxy-load",
    "load-http2",
    "load-websocket",
    "tls-probe",
    "watchdog",
  ],
  "outpost-agent": ["handshake", "outpost-check", "outpost-self-test"],
};

const IDENTITY = {
  run_id: "run_0000000000live",
  span_id: "00f067aa0ba902b7",
  host: { name: "bb-plugin-oxi-redline", version: VERSION },
};

describe.each(["redline-engine", "outpost-agent"])("live %s", (name) => {
  const path = locate(name);

  it.runIf(process.env["REDLINE_REQUIRE_BINARIES"] === "1")("is built", () => {
    expect(path, `${name} was not found`).toBeDefined();
  });

  const descriptor = (required: string[]): ProviderDescriptor => ({
    schema_version: SCHEMA_VERSION,
    id: name,
    name,
    version: VERSION,
    license: "Apache-2.0",
    exec: { path: path!, args: ["hello", "--stdio"], sha256: sha256Hex(readFileSync(path!)), env_allowlist: [] },
    limits: { handshake_timeout_ms: 10_000, idle_timeout_ms: 10_000, kill_grace_ms: 500 },
    required_capabilities: required,
  });

  it.runIf(path !== undefined)("answers hello with a valid, correlated welcome", async () => {
    const session = await ProviderSession.open(descriptor(["handshake"]), IDENTITY);
    try {
      expect(session.welcome).toMatchObject({
        type: "welcome",
        run_id: IDENTITY.run_id,
        span_id: IDENTITY.span_id,
        source: name,
        seq: 0,
        provider: { name, version: VERSION },
        accepted_schema_version: SCHEMA_VERSION,
      });
      const available = session.welcome.capabilities
        .filter((entry) => entry.state === "available")
        .map((entry) => entry.name);
      expect(available).toEqual(AVAILABLE[name]);
      const expectedBitmap = available.reduce(
        (bits, entry) => bits | (1 << (BUILT_IN_CAPABILITIES as readonly string[]).indexOf(entry)),
        0,
      );
      expect(session.welcome.capability_bitmap).toBe(expectedBitmap);
      const unfinished = session.welcome.capabilities.filter((entry) => entry.state === "contract-only");
      expect(unfinished.length, "nothing built in is left unfinished").toBe(0);
    } finally {
      await session.close();
    }
  });

  it.runIf(path !== undefined)("is refused when it is of another release", async () => {
    const stale = { ...descriptor(["handshake"]), version: "999.0.0" };
    await expect(ProviderSession.open(stale, IDENTITY)).rejects.toThrow("the provider version differs from its descriptor");
  });

  it.runIf(path !== undefined && name === "outpost-agent")("accepts its available outpost capabilities", async () => {
    const session = await ProviderSession.open(
      descriptor(["handshake", "outpost-check", "outpost-self-test"]),
      IDENTITY,
    );
    try {
      expect(session.welcome.provider.name).toBe("outpost-agent");
    } finally {
      await session.close();
    }
  });

  it.runIf(path !== undefined)("refuses a capability it does not have", async () => {
    // The engine never does the work of the agent, and the agent never does the work of the engine.
    const missing = name === "redline-engine" ? "outpost-check" : "proxy-load";
    await expect(ProviderSession.open(descriptor([missing]), IDENTITY)).rejects.toMatchObject({
      name: "ProviderFailure",
      code: "missing-capability",
    });
  });
});

// The window of the fixture is moved around now.
function manifest(ports: number[], hosts = ["lab-web"]): TargetManifest {
  const fixture = new URL("../../schemas/v1/fixtures/target-manifest.valid.local-lab-load.json", import.meta.url);
  const value = JSON.parse(readFileSync(fixture, "utf8")) as TargetManifest;
  const utc = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  value.allowed_hosts = hosts;
  value.allowed_ports = ports;
  value.window_utc = { start: utc(-60), end: utc(600) };
  value.ownership_proof.approved_at = utc(-120);
  return value;
}

function job(target: TargetManifest, parameters: RunRequest["parameters"]): RunRequest {
  return {
    target_manifest: target,
    level: "L2",
    resume_token: null,
    resume_from_seq: 0,
    deadline_utc: new Date(Date.now() + 30_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    parameters,
  };
}

/** One whole job: handshake, run, commit and a clean exit. */
async function execute(path: string, name: string, args: string[], request: RunRequest) {
  const session = await ProviderSession.open(
    {
      schema_version: SCHEMA_VERSION,
      id: name,
      name,
      version: VERSION,
      license: "Apache-2.0",
      exec: { path, args, sha256: sha256Hex(readFileSync(path)), env_allowlist: [] },
      limits: { handshake_timeout_ms: 10_000, idle_timeout_ms: 10_000, kill_grace_ms: 500 },
      required_capabilities: ["handshake"],
    },
    IDENTITY,
  );
  const records: DataFrame[] = [];
  const metrics: OnMetric[] = [];
  try {
    const result = await session.run(request, {
      onRecord: (frame) => void records.push(frame),
      onMetric: (frame) => void metrics.push(frame),
    });
    const evidence = records.filter((frame): frame is OnEvidence => frame.type === "on_evidence");
    const coverage = records.filter((frame): frame is OnCoverage => frame.type === "on_coverage");
    const status = (ref: string) => coverage.find((frame) => frame.coverage.coverage_ref === ref)?.coverage.status;
    return { result, records, metrics, evidence, coverage, status };
  } finally {
    await session.close();
  }
}

const listen = async (server: Server): Promise<number> => {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return (server.address() as AddressInfo).port;
};

describe("live jobs", () => {
  const engine = locate("redline-engine");
  const agent = locate("outpost-agent");
  const lab = locate(join("examples", "lab-engine"));

  let directory = "";
  let certificate = "";
  let targetPort = 0;
  let metricsPort = 0;
  let connections = 0;
  let requests = 0;
  const servers: Server[] = [];

  it.runIf(process.env["REDLINE_REQUIRE_BINARIES"] === "1")("the lab rig is built", () => {
    expect(lab, "examples/lab-engine was not found").toBeDefined();
  });

  beforeAll(async () => {
    directory = mkdtempSync(join(tmpdir(), "rl-live-"));
    if (engine === undefined && agent === undefined) return;
    certificate = join(directory, "cert.pem");
    const key = join(directory, "key.pem");
    execFileSync(
      "openssl",
      [
        ..."req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30".split(" "),
        ...["-subj", "/CN=lab-web", "-addext", "subjectAltName=DNS:lab-web"],
        ...["-addext", "basicConstraints=critical,CA:FALSE", "-keyout", key, "-out", certificate],
      ],
      { stdio: "ignore" },
    );
    const target = createSecureServer(
      { cert: readFileSync(certificate), key: readFileSync(key), allowHTTP1: true },
      (_request, response) => {
        requests += 1;
        response.end("ok");
      },
    );
    target.on("connection", () => (connections += 1));
    const health = createHttpServer((_request, response) => response.end('{"value":1}'));
    servers.push(target, health);
    targetPort = await listen(target);
    metricsPort = await listen(health);
  });

  afterAll(() => {
    for (const server of servers) server.close();
    rmSync(directory, { recursive: true, force: true });
  });

  const labArgs = () => ["serve", "--stdio", "--lab-host", "lab-web", "--lab-root", certificate];

  it.runIf(engine !== undefined)("the released engine sends nothing to loopback", async () => {
    const before = connections;
    const parameters = { action: "tls_probe", host: "127.0.0.1", port: targetPort };
    await expect(
      execute(engine!, "redline-engine", ["serve", "--stdio"], job(manifest([targetPort], ["127.0.0.1"]), parameters)),
    ).rejects.toMatchObject({ name: "ProviderFailure", code: "scope-refused" });
    expect(connections).toBe(before);
  });

  it.runIf(lab !== undefined)("probes the TLS of a local server", async () => {
    const parameters = { action: "tls_probe", host: "lab-web", port: targetPort };
    const run = await execute(lab!, "redline-engine", labArgs(), job(manifest([targetPort]), parameters));
    expect(run.result.outcome).toBe("completed");
    expect(run.result.counts).toEqual({ evidence: 1, findings: 0, coverage: run.coverage.length });
    expect(JSON.parse(run.evidence[0]!.evidence.verbatim_slice)).toMatchObject({ host: "lab-web", chain_valid: true });
    for (const check of ["tls-handshake", "certificate-chain", "certificate-expiry", "protocol-versions"]) {
      expect(run.status(`host:lab-web:${targetPort}#${check}`), check).toBe("pass");
    }
  });

  it.runIf(lab !== undefined)("loads a local server through its own proxy", async () => {
    const scenario = join(directory, "scenario.yaml");
    writeFileSync(
      scenario,
      [
        "host: lab-web",
        `port: ${targetPort}`,
        "request_timeout_ms: 2000",
        "duration_ms: 600",
        "window_ms: 100",
        "model: {type: closed, expected_interval_ms: 20}",
        "watchdog:",
        `  target_metrics: 127.0.0.1:${metricsPort}`,
        "  interval_ms: 300",
        "  timeout_ms: 250",
        "  max_misses: 5",
        "  max_value: 10",
        "scenarios:",
        "  - weight: 1",
        "    steps:",
        "      - method: GET",
        "        path: /item",
        "",
      ].join("\n"),
    );
    const before = requests;
    const parameters = { action: "load", scenario_path: scenario, virtual_users: 1 };
    const run = await execute(lab!, "redline-engine", labArgs(), job(manifest([targetPort]), parameters));
    expect(run.result.outcome).toBe("completed");
    expect(requests).toBeGreaterThan(before);
    expect(run.metrics.length).toBeGreaterThan(0);
    expect(run.evidence).toHaveLength(1);
    expect(JSON.parse(run.evidence[0]!.evidence.verbatim_slice)).toMatchObject({ own_proxy: true, completed: true });
    expect(run.status(`host:lab-web:${targetPort}#load`)).toBe("pass");
  });

  it.runIf(agent !== undefined)("runs the self-test of the outpost agent", async () => {
    const parameters = { module: "self-test" };
    const run = await execute(agent!, "outpost-agent", ["serve", "--stdio"], job(manifest([targetPort]), parameters));
    expect(run.result.outcome).toBe("completed");
    expect(run.evidence).toHaveLength(1);
    expect(run.status("module:self-test/envelope_gpg")).toBe("no_data");
  });

  it.runIf(agent !== undefined)("reads a docker-user report and repeats nothing of it", async () => {
    const secret = ["password=", "Live", "Marker", "4711"].join("");
    const input = join(directory, "docker-user.txt");
    writeFileSync(
      input,
      [
        "runtime docker",
        "cap_net_admin present",
        `v4 -A DOCKER-USER -m comment --comment ${secret} -j RETURN`,
        "v6 -A DOCKER-USER -j DROP",
        "conntrack max 65536 count 10",
        "",
      ].join("\n"),
    );
    const parameters = { module: "docker-user", input_path: input };
    const run = await execute(agent!, "outpost-agent", ["serve", "--stdio"], job(manifest([targetPort]), parameters));
    expect(run.result.outcome).toBe("completed");
    expect(run.result.counts.findings).toBeGreaterThan(0);
    expect(run.evidence).toHaveLength(1);
    expect(run.status("module:docker-user")).toBe("fail");
    const output = JSON.stringify(run.records);
    expect(output).not.toContain(secret);
    expect(output).not.toContain("LiveMarker");
  });
});
