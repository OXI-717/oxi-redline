import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFakePluginHost } from "@get-bb/plugin-sdk/testing";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { version } from "../../package.json";
import fixture from "../../schemas/v1/fixtures/binaries-manifest.valid.release.json";
import plugin from "../server";
import { verifyOfficialArtifact } from "./release";

const check = vi.hoisted(() => vi.fn());
vi.mock("node:child_process", async (original) => ({
  ...await original<typeof import("node:child_process")>(),
  execFile: (cmd: string, args: string[], _: unknown, done: (error: unknown) => void) =>
    void check(cmd, args).then(() => done(null), done),
}));

let directory: string;
let path: string;
const bytes = Buffer.from("synthetic release");
const artifact = { ...fixture.artifacts[0]!, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
const identity = "https://github.com/OXI-717/oxi-redline/.github/workflows/release.yml@refs/tags/v" + version;
const manifest = { ...fixture, release: "v" + version, minimum_version: version, workflow_identity: identity,
  channel: version.startsWith("0.") ? "current" : "stable", artifacts: [artifact] };

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), "release-test-"));
  path = join(directory, artifact.file);
  await writeFile(path, bytes);
  await writeFile(join(directory, "binaries.json"), JSON.stringify(manifest));
  await writeFile(join(directory, "binaries.json.sigstore.json"), "synthetic bundle");
  check.mockReset().mockImplementation(async (cmd: string, args: string[]) => {
    expect(cmd).toBe("cosign");
    expect(args).toEqual(["verify-blob", "--bundle", expect.any(String), "--certificate-identity", identity,
      "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com", expect.any(String)]);
    expect(await readFile(args[2]!, "utf8")).toBe("synthetic bundle");
    expect(await readFile(args[7]!, "utf8")).toBe(JSON.stringify(manifest));
  });
});

afterEach(async () => {
  await rm(directory, { recursive: true, force: true });
});

it("returns a CLI receipt only after Cosign accepts the exact signed bytes", async () => {
  const host = createFakePluginHost({ pluginId: "oxi-redline" });
  try {
    await plugin(host.bb);
    const result = await host.harness.behavior.runCli(["verify-release", "--file", path, "--json"]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(artifact.sha256);
    expect(result.stdout).toContain("official-release");
    expect(check).toHaveBeenCalledOnce();
  } finally {
    await host.harness.lifecycle.dispose();
  }
});

it("rejects a foreign workflow even for the correct tag", async () => {
  await writeFile(join(directory, "binaries.json"), JSON.stringify(manifest).replace("OXI-717", "example"));
  await expect(verifyOfficialArtifact(path)).rejects.toThrow("workflow");
  expect(check).not.toHaveBeenCalled();
});

it("rejects rollback below a trusted floor", async () => {
  await expect(verifyOfficialArtifact(path, "999999999.0.0")).rejects.toThrow("minimum");
});

it("fails closed on signature failure", async () => {
  check.mockRejectedValueOnce(new Error("invalid signature"));
  await expect(verifyOfficialArtifact(path)).rejects.toThrow("Cosign");
});

it("rejects substituted bytes of the same size", async () => {
  await writeFile(path, Buffer.alloc(bytes.length));
  await expect(verifyOfficialArtifact(path)).rejects.toThrow("digest");
});
