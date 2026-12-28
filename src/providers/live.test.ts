// Starts the real Rust binaries. Build them first:
//   cargo build --manifest-path rust/Cargo.toml
// `npm run test:live` fails when they are missing; `npm test` skips.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { SCHEMA_VERSION, sha256Hex, type ProviderDescriptor } from "../contracts/index";
import { ProviderSession } from "./session";

const VERSION = "0.1.0";
const root = fileURLToPath(new URL("../../rust/target", import.meta.url));
const suffix = process.platform === "win32" ? ".exe" : "";

function locate(name: string): string | undefined {
  const explicit = process.env["REDLINE_BIN_DIR"];
  const target = process.env["CARGO_TARGET_DIR"] ?? root;
  const directories = explicit === undefined ? [join(target, "debug"), join(target, "release")] : [explicit];
  return directories.map((directory) => join(directory, `${name}${suffix}`)).find((path) => existsSync(path));
}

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
      const expectedBitmap = name === "outpost-agent" ? 769 : 1 | (1 << 4) | (1 << 5);
      expect(session.welcome).toMatchObject({
        type: "welcome",
        run_id: IDENTITY.run_id,
        span_id: IDENTITY.span_id,
        source: name,
        seq: 0,
        provider: { name, version: VERSION },
        accepted_schema_version: SCHEMA_VERSION,
        capability_bitmap: expectedBitmap,
      });
      const unfinished = session.welcome.capabilities.filter((entry) => entry.state === "contract-only");
      if (name === "outpost-agent") {
        expect(unfinished.length, "outpost capabilities are available").toBe(0);
        expect(session.welcome.capabilities).toEqual(
          expect.arrayContaining([
            { name: "handshake", state: "available" },
            { name: "outpost-check", state: "available" },
            { name: "outpost-self-test", state: "available" },
          ]),
        );
      } else {
        expect(unfinished.length, "unfinished features are announced as such").toBeGreaterThan(0);
      }
    } finally {
      await session.close();
    }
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

  it.runIf(path !== undefined)("refuses a capability it does not have yet", async () => {
    const missing = "proxy-load";
    await expect(ProviderSession.open(descriptor([missing]), IDENTITY)).rejects.toMatchObject({
      name: "ProviderFailure",
      code: "missing-capability",
    });
  });
});
