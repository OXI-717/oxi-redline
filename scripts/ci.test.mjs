// The CI and packaging rules a change could drop without any other test failing.
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));
const directory = join(root, ".github", "workflows");
const workflows = Object.fromEntries(readdirSync(directory).map((name) => [name, readFileSync(join(directory, name), "utf8")]));

/** The `paths` filter of one trigger, written inline or as a block. */
function paths(name, trigger) {
  const block = (workflows[name] ?? "").split(/^ {2}(?=\S)/m).find((part) => part.startsWith(`${trigger}:`)) ?? "";
  const list = block.match(/paths: \[(.*)\]/)?.[1] ?? block.match(/paths:\n((?: {6}- .*\n)+)/)?.[1] ?? "";
  return [...list.matchAll(/'([^']+)'/g)].map((match) => match[1]);
}

/** The shell text of the step with this name. */
function script(name, step) {
  const rest = workflows[name].split(`- name: ${step}\n`)[1] ?? "";
  const block = rest.match(/^(?: {8}env:\n(?: {10}.*\n)+)? {8}run: \|\n((?: {10}.*\n|\n)+)/);
  return (block?.[1] ?? rest.match(/^ {8}run: (.*)\n/)?.[1] ?? "").replace(/^ {10}/gm, "").replace(/^'(.*)'$/s, "$1");
}

describe("workflow filters", () => {
  it.each([
    // The restore envelope and the collectors are tested by the Rust workspace.
    ["ci-rust.yml", ["scripts/outpost/**"]],
    ["ci-ts.yml", ["rules/opengrep/**"]],
    ["ci-schemas.yml", ["scripts/validate-schemas.mjs", "scripts/generate-contract-index.mjs", "package.json", "package-lock.json"]],
    ["ci-sandbox.yml", ["docker/**", ".github/workflows/ci-sandbox.yml"]],
  ])("%s runs for everything it checks", (name, needed) => {
    for (const trigger of ["pull_request", "push"]) {
      expect(paths(name, trigger), trigger).toEqual(expect.arrayContaining(needed));
    }
  });

  it("builds the sandbox image", () => {
    expect(workflows["ci-sandbox.yml"]).toContain("docker build --tag oxi-redline-sandbox:ci docker/sandbox");
  });

  it("pins every action to a commit and never trusts a pull request target", () => {
    for (const [name, text] of Object.entries(workflows)) {
      expect(text, name).not.toContain("pull_request_target");
      for (const [, action] of text.matchAll(/^\s*(?:- )?uses: (\S+)/gm)) {
        expect(action, name).toMatch(/@[0-9a-f]{40}$/);
      }
    }
  });
});

describe.skipIf(process.platform === "win32")("secret scan", () => {
  const scan = (event) => {
    const temporary = mkdtempSync(join(tmpdir(), "redline-scan-"));
    try {
      const gitleaks = join(temporary, "gitleaks");
      writeFileSync(gitleaks, '#!/bin/sh\nprintf "%s\\n" "$@"\n');
      chmodSync(gitleaks, 0o755);
      const run = spawnSync("bash", ["-eo", "pipefail", "-c", script("ci-security.yml", "Scan the history")], {
        encoding: "utf8",
        env: { PATH: `${temporary}${delimiter}${process.env.PATH}`, RUNNER_TEMP: temporary, EVENT: event },
      });
      expect(run.status, run.stderr).toBe(0);
      return run.stdout.trim().split("\n");
    } finally {
      rmSync(temporary, { recursive: true, force: true });
    }
  };
  const common = ["git", "--config", ".gitleaks.toml", "--redact", "--no-banner", "--verbose"];

  it("reads the history of a pull request and no other remote branch", () => {
    expect(scan("pull_request")).toEqual([...common, "--log-opts=HEAD", "."]);
    expect(workflows["ci-security.yml"]).toContain("EVENT: ${{ github.event_name }}");
    expect(workflows["ci-security.yml"]).toContain("fetch-depth: 0");
  });

  it("reads everything on main", () => {
    expect(scan("push")).toEqual([...common, "."]);
  });
});

describe("npm package", () => {
  it("ships every rule the plugin loads", () => {
    const rules = readdirSync(join(root, "rules"), { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => posix.join(...join(entry.parentPath, entry.name).slice(root.length).split(/[\\/]/).filter(Boolean)));
    expect(rules.length).toBeGreaterThan(0);
    const pack = spawnSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8", shell: process.platform === "win32" });
    expect(pack.status, pack.stderr).toBe(0);
    const shipped = JSON.parse(pack.stdout)[0].files.map((file) => file.path);
    expect(shipped).toEqual(expect.arrayContaining(rules));
  }, 60_000);
});
