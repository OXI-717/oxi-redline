import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { SCHEMA_VERSION, sha256Hex, type ProviderDescriptor } from "../contracts/index";

/**
 * Source of a scripted provider. `behavior` is the body of an async function
 * that runs after the handshake with these helpers in scope:
 * `start` (the run_start frame), `send(type, fields)`, `raw(text)`,
 * `sleep(ms)` and `exit(code)`.
 */
function script(id: string, version: string, behavior: string): string {
  return `#!${process.execPath}
const { spawn } = require("node:child_process");
const lines = require("node:readline").createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const read = async () => JSON.parse((await lines.next()).value);
const raw = (text) => new Promise((resolve) => process.stdout.write(text, resolve));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const exit = (code) => process.exit(code);
(async () => {
  const hello = await read();
  const base = { schema_version: "${SCHEMA_VERSION}", run_id: hello.run_id, span_id: hello.span_id, source: "${id}" };
  await raw(JSON.stringify({ ...base, type: "welcome", seq: 0, provider: { name: "${id}", version: "${version}" },
    accepted_schema_version: "${SCHEMA_VERSION}", capabilities: [{ name: "handshake", state: "available" }],
    capability_bitmap: 1, max_line_bytes: 1048576 }) + "\\n");
  const start = await read();
  let seq = start.resume_from_seq;
  const send = (type, fields) => raw(JSON.stringify({ ...base, type, seq: ++seq, ...fields }) + "\\n");
  ${behavior}
})();
`;
}

/** Writes a scripted provider and returns a matching descriptor. */
export function scriptedProvider(
  directory: string,
  id: string,
  behavior: string,
  limits: Partial<ProviderDescriptor["limits"]> = {},
): ProviderDescriptor {
  const source = script(id, "1.2.3", behavior);
  const path = join(directory, `${id}.cjs`);
  writeFileSync(path, source);
  chmodSync(path, 0o700);
  return {
    schema_version: SCHEMA_VERSION,
    id,
    name: "Scripted provider",
    version: "1.2.3",
    license: "Apache-2.0",
    exec: { path, args: [], sha256: sha256Hex(source), env_allowlist: [] },
    limits: { handshake_timeout_ms: 10_000, idle_timeout_ms: 10_000, kill_grace_ms: 200, ...limits },
    required_capabilities: ["handshake"],
  };
}

/** Renders a descriptor as plugin.toml. JSON scalars and arrays are valid TOML. */
export function toToml(descriptor: ProviderDescriptor): string {
  const { exec, limits, ...top } = descriptor;
  const table = (values: object) =>
    Object.entries(values)
      .map(([key, value]) => `${key} = ${JSON.stringify(value)}`)
      .join("\n");
  return `${table(top)}\n\n[exec]\n${table(exec)}\n\n[limits]\n${table(limits)}\n`;
}
