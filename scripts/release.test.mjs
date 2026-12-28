import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { publishProblems } from "./check-publish.mjs";

describe("binaries manifest", () => {
  const script = fileURLToPath(new URL("build-binaries-manifest.mjs", import.meta.url));
  let directory;

  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), "redline-release-"));
    for (const name of ["aarch64-apple-darwin", "aarch64-unknown-linux-musl", "x86_64-pc-windows-msvc.exe", "x86_64-unknown-linux-musl"]) {
      writeFileSync(join(directory, `outpost-agent-${name}`), name);
    }
    for (const name of ["aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"]) {
      writeFileSync(join(directory, `redline-engine-${name}`), name);
    }
  });

  afterEach(() => rmSync(directory, { recursive: true, force: true }));

  const build = (tag) => {
    const identity = `https://github.com/example/redline/.github/workflows/release.yml@refs/tags/${tag}`;
    return spawnSync(process.execPath, [script, directory, tag, "0123456789".repeat(4), identity], { encoding: "utf8" });
  };

  it.each([
    ["v0.1.0", "current"],
    ["v0.999999999.0", "current"],
    ["v1.0.0", "stable"],
    ["v10.2.3", "stable"],
  ])("puts %s into the %s channel", (tag, channel) => {
    expect(build(tag)).toMatchObject({ status: 0 });
    const manifest = JSON.parse(readFileSync(join(directory, "binaries.json"), "utf8"));
    expect(manifest).toMatchObject({ release: tag, channel, minimum_version: tag.slice(1) });
  });

  it.each(["v1.0.0-rc.1", "v1.0.0+build", "1.0.0", "v1.0", "v01.0.0", "v1000000000.0.0", "v1.0.0\n"])(
    "refuses the tag %j",
    (tag) => {
      expect(build(tag)).toMatchObject({ status: 1, stderr: expect.stringContaining("without a suffix") });
    },
  );
});

describe("publish check", () => {
  const report = (findings, github = {}) => ({
    ok: !findings.some((finding) => finding.severity === "error"),
    github: { headTag: null, tagPushed: null, ...github },
    findings: findings.map((finding) => ({ message: "text", ...finding })),
  });
  const untagged = { severity: "warning", code: "no-release-tag" };
  const tagged = { headTag: "v0.1.0", tagPushed: true };

  it("expects a missing tag on a branch only", () => {
    expect(publishProblems(report([untagged]))).toEqual([]);
    expect(publishProblems(report([untagged], tagged), "v0.1.0")).toEqual(["warning no-release-tag: text"]);
  });

  it("fails on every other warning and on every error", () => {
    for (const code of ["uncommitted-changes", "not-opted-in", "keywords-dropped", "offline", "something-new"]) {
      expect(publishProblems(report([untagged, { severity: "warning", code }])), code).toHaveLength(1);
    }
    expect(publishProblems(report([{ severity: "error", code: "no-release-tag" }]))).toHaveLength(1);
    expect(publishProblems(report([{ severity: "unknown", code: "x" }]))).toHaveLength(1);
    expect(publishProblems({ ...report([]), ok: false })).toHaveLength(1);
    expect(publishProblems({})).toHaveLength(1);
  });

  it("needs the exact, pushed tag for a release", () => {
    expect(publishProblems(report([{ severity: "info", code: "last-crawl" }], tagged), "v0.1.0")).toEqual([]);
    expect(publishProblems(report([], tagged), "v0.1.1")).toHaveLength(1);
    expect(publishProblems(report([], { ...tagged, tagPushed: null }), "v0.1.0")).toHaveLength(1);
  });
});
