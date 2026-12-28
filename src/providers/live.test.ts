// Starts the real Rust binaries. Build them first:
//   cargo build --manifest-path rust/Cargo.toml
// `npm run test:live` fails when they are missing; `npm test` skips.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BUILT_IN_CAPABILITIES, SCHEMA_VERSION, sha256Hex, type ProviderDescriptor } from "../contracts/index";
import { ProviderSession } from "./session";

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
