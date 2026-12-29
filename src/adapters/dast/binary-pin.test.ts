import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseScannerPins, pinScannerBinary } from "./binary-pin";
import { buildNucleiCommand } from "./nuclei";

const LOOPBACK = "127.0.0.1";

let directory: string;
let staging: string;
const content = "#!/bin/sh\nexit 0\n";
const sha = createHash("sha256").update(content).digest("hex");

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-pin-"));
  staging = mkdtempSync(join(tmpdir(), "redline-pin-stage-"));
  writeFileSync(join(directory, "nuclei"), content, { mode: 0o755 });
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
  rmSync(staging, { recursive: true, force: true });
});

const binary = () => join(directory, "nuclei");

describe("scanner binary pin", () => {
  it("runs a private copy of exactly the pinned bytes", async () => {
    const pinned = await pinScannerBinary("nuclei", binary(), { nuclei: ["0".repeat(64), sha] }, staging);
    expect(pinned).toEqual({ path: join(staging, "nuclei"), sha256: sha, covers: "entry-point" });
    writeFileSync(binary(), "#!/bin/sh\necho swapped\n");
    expect(readFileSync(pinned.path, "utf8")).toBe(content);
    expect(statSync(pinned.path).mode & 0o777).toBe(0o500);
  });

  it.each([
    ["another hash", () => ({ nuclei: ["0".repeat(64)] }), binary],
    ["no pin for the tool", () => ({ httpx: [sha] }), binary],
    ["an empty allowlist", () => ({}), binary],
    ["a relative path", () => ({ nuclei: [sha] }), () => "nuclei"],
    ["a missing file", () => ({ nuclei: [sha] }), () => join(directory, "absent")],
    [
      "a symbolic link",
      () => ({ nuclei: [sha] }),
      () => {
        symlinkSync(binary(), join(directory, "link"));
        return join(directory, "link");
      },
    ],
  ])("refuses %s and leaves nothing to start", async (_name, pins, path) => {
    await expect(pinScannerBinary("nuclei", path(), pins(), staging)).rejects.toMatchObject({ code: "pin_mismatch" });
    expect(existsSync(join(staging, "nuclei"))).toBe(false);
  });

  it("reads only a well-formed pin manifest", () => {
    expect(parseScannerPins(JSON.stringify({ nuclei: [sha] }))).toEqual({ nuclei: [sha] });
    for (const text of ["[]", `{"nmap":["${sha}"]}`, '{"nuclei":["ABC"]}', `{"nuclei":"${sha}"}`, "{", '{"nuclei":[],"nuclei":[]}']) {
      expect(() => parseScannerPins(text), text).toThrow(/pin manifest/);
    }
  });
});

describe("nuclei -lna", () => {
  const argv = (contour: string | undefined, url: string, host: string) => {
    const template = join(directory, "t.yaml");
    writeFileSync(template, "id: synthetic\n");
    chmodSync(template, 0o600);
    return buildNucleiCommand({
      proxyUrl: `http://${LOOPBACK}:8899`,
      targetUrls: [url],
      allowedHosts: [host],
      templatePath: template,
      templateSha256: createHash("sha256").update("id: synthetic\n").digest("hex"),
      ...(contour === undefined ? {} : { contour: contour as never }),
    }).argv;
  };

  it("is dropped only for a loopback target of a local lab", () => {
    expect(argv("local-lab", `http://${LOOPBACK}:8080`, "127.0.0.1")).not.toContain("-lna");
    expect(argv("local-lab", "http://lab.example.invalid", "lab.example.invalid")).toContain("-lna");
    for (const contour of [undefined, "external-owned", "staging-copy", "internal-contour"]) {
      expect(argv(contour, `http://${LOOPBACK}:8080`, "127.0.0.1"), String(contour)).toContain("-lna");
    }
  });
});
