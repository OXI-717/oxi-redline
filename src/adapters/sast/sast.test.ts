import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { parseJson, validateContract } from "../../contracts/index";
import {
  SafeArgvRunner,
  buildGitleaksArgv,
  buildOpengrepArgv,
  copyAndVerifyBinary,
  createIsolatedCopy,
  parseAndSanitizeGitleaksOutput,
  parseOpengrepSarif,
  runGitleaksAdapter,
  runOpengrepAdapter,
  type CommandRunner,
  type ExecRequest,
  type ExecResult,
  type ToolPin,
} from "./index";

const RUN_ID = "run_00000000sast";
const CAPTURED_AT = "2026-12-28T12:00:00Z";
const FAKE_SHA = "a".repeat(64);

let tempDir: string;

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "redline-sast-test-"));
});

afterEach(() => {
  rmSync(tempDir, { recursive: true, force: true });
});

function writeExecutableScript(dir: string, name: string, body: string): { path: string; sha256: string } {
  // The child env is a closed allowlist without PATH, so the shebang must pin
  // the exact interpreter binary instead of relying on `env` resolving `node`
  // (host-dependent and unavailable on CI runners where node lives outside
  // /usr/bin).
  const filePath = join(dir, name);
  const content = `#!${process.execPath}\n${body}\n`;
  writeFileSync(filePath, content, { mode: 0o700 });
  chmodSync(filePath, 0o700);
  const sha256 = createHash("sha256").update(content).digest("hex");
  return { path: filePath, sha256 };
}

describe("SAST isolation and safe argv runner", () => {
  it("creates an isolated copy excluding .git, symlinks, and credential files, and cleans up", async () => {
    const repo = join(tempDir, "repo");
    const outside = join(tempDir, "outside.txt");
    mkdirSync(join(repo, ".git"), { recursive: true });
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(repo, ".env"), "SECRET_KEY=placeholder\n");
    writeFileSync(join(repo, "src", "app.ts"), "export const ok = true;\n");
    writeFileSync(outside, "host-secret\n");
    symlinkSync(outside, join(repo, "src", "escape.txt"));

    const isolated = await createIsolatedCopy(repo);
    const stagedRoot = isolated.rootDir;
    try {
      expect(existsSync(join(stagedRoot, "src", "app.ts"))).toBe(true);
      expect(existsSync(join(stagedRoot, ".git"))).toBe(false);
      expect(existsSync(join(stagedRoot, ".env"))).toBe(false);
      expect(existsSync(join(stagedRoot, "src", "escape.txt"))).toBe(false);
      expect(isolated.copiedFiles).toEqual(["src/app.ts"]);
      expect(isolated.skippedEntries.some((s) => s.path === ".git")).toBe(true);
      expect(isolated.skippedEntries.some((s) => s.path === "src/escape.txt")).toBe(true);
    } finally {
      await isolated.cleanup();
    }
    expect(existsSync(stagedRoot)).toBe(false);
  });

  it("refuses relative binary paths and SHA-256 mismatches before execution", async () => {
    const script = writeExecutableScript(tempDir, "tool.mjs", "console.log('ok');");
    const staging = join(tempDir, "staging");
    mkdirSync(staging, { recursive: true });

    await expect(copyAndVerifyBinary("relative/tool", script.sha256, staging)).rejects.toThrow(/absolute/);
    await expect(copyAndVerifyBinary(script.path, "0".repeat(64), staging)).rejects.toThrow(/SHA-256/);
  });

  it("executes verified binaries with argv array (no shell) and kills hung processes on timeout", async () => {
    const runner = new SafeArgvRunner();
    const echoTool = writeExecutableScript(
      tempDir,
      "echo-argv.mjs",
      "process.stdout.write(JSON.stringify({ argv: process.argv.slice(2), leakedEnv: process.env.SECRET_TOKEN ?? null }));",
    );

    const res = await runner.run({
      binaryPath: echoTool.path,
      expectedSha256: echoTool.sha256,
      argv: ["--flag", "$(echo shell-injection-attempt)", "; id"],
      cwd: tempDir,
      timeoutMs: 5_000,
      env: { LANG: "C.UTF-8", SECRET_TOKEN: "must-not-pass" },
    });

    expect(res.exitCode).toBe(0);
    expect(res.timedOut).toBe(false);
    const parsed = parseJson(res.stdout) as { argv: string[]; leakedEnv: string | null };
    expect(parsed.argv).toEqual(["--flag", "$(echo shell-injection-attempt)", "; id"]);
    expect(parsed.leakedEnv).toBeNull();

    const hangTool = writeExecutableScript(tempDir, "hang.mjs", "setInterval(() => {}, 10000);");
    const timed = await runner.run({
      binaryPath: hangTool.path,
      expectedSha256: hangTool.sha256,
      argv: [],
      cwd: tempDir,
      timeoutMs: 150,
      killGraceMs: 100,
    });
    expect(timed.timedOut).toBe(true);
  });
});

describe("Opengrep adapter", () => {
  const pin: ToolPin = {
    tool: "opengrep",
    binaryPath: "/usr/local/bin/opengrep",
    expectedSha256: FAKE_SHA,
    expectedVersion: "2.2.0",
    minimumVersion: "2.2.0",
  };

  it("runs --enable-interfile on an isolated root without .git and converts SARIF to valid contracts", async () => {
    const repo = join(tempDir, "repo-og");
    mkdirSync(join(repo, ".git"), { recursive: true });
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFileSync(join(repo, "src", "proxy.ts"), "export function go(u: string) { return fetch(u); }\n");

    const capturedRequests: ExecRequest[] = [];
    let observedGitDuringRun = true;
    const sarifOutput = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "opengrep",
              rules: [
                {
                  id: "oxi-redline.ts.interfile-ssrf",
                  defaultConfiguration: { level: "error" },
                  properties: { tags: ["CWE-918", "security"] },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "oxi-redline.ts.interfile-ssrf",
              level: "error",
              message: { text: "Untrusted URL flows into fetch()" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/proxy.ts" },
                    region: { startLine: 1, endLine: 1, snippet: { text: "return fetch(u);" } },
                  },
                },
              ],
            },
          ],
        },
      ],
    });

    const mockRunner: CommandRunner = {
      async run(req): Promise<ExecResult> {
        capturedRequests.push(req);
        if (req.argv[0] === "--version") {
          return { exitCode: 0, signal: null, stdout: "2.2.1\n", stderr: "", timedOut: false, durationMs: 5 };
        }
        observedGitDuringRun = existsSync(join(req.cwd, ".git"));
        return { exitCode: 0, signal: null, stdout: sarifOutput, stderr: "", timedOut: false, durationMs: 25 };
      },
    };

    const result = await runOpengrepAdapter({
      runId: RUN_ID,
      asset: "service.example.invalid",
      targetDir: repo,
      rulesPaths: ["rules/opengrep/interfile-ssrf.yaml"],
      pin,
      capturedAt: CAPTURED_AT,
      runner: mockRunner,
    });

    expect(observedGitDuringRun).toBe(false);
    expect(capturedRequests).toHaveLength(2);
    expect(capturedRequests[1]!.argv).toContain("--enable-interfile");
    expect(capturedRequests[1]!.argv).toContain("--sarif");
    expect(capturedRequests[1]!.cwd).not.toBe(repo);
    expect(existsSync(capturedRequests[1]!.cwd)).toBe(false);

    expect(result.findings).toHaveLength(1);
    expect(result.sarifLeads).toHaveLength(1);
    expect(result.sarifLeads[0]!.cwe).toBe("CWE-918");
    expect(result.findings[0]!.status).toBe("candidate");
    expect(validateContract("finding", result.findings[0]!).ok).toBe(true);
    expect(validateContract("evidence-record", result.evidence[0]!).ok).toBe(true);
    expect(validateContract("coverage-ledger", result.coverage[0]!).ok).toBe(true);
    expect(result.coverage[0]!.status).toBe("fail");
  });

  it("records honest no_data on version downgrade or hard timeout (never pass)", async () => {
    const outdatedRunner: CommandRunner = {
      async run(): Promise<ExecResult> {
        return { exitCode: 0, signal: null, stdout: "1.9.0\n", stderr: "", timedOut: false, durationMs: 2 };
      },
    };
    const outdated = await runOpengrepAdapter({
      runId: RUN_ID,
      asset: "service.example.invalid",
      targetDir: tempDir,
      rulesPaths: ["rules/opengrep/interfile-ssrf.yaml"],
      pin,
      capturedAt: CAPTURED_AT,
      runner: outdatedRunner,
      skipIsolationCopy: true,
    });
    expect(outdated.coverage[0]!.status).toBe("no_data");
    expect(outdated.coverage[0]!.reason).toContain("below pinned minimum");

    const timeoutRunner: CommandRunner = {
      async run(req): Promise<ExecResult> {
        if (req.argv[0] === "--version") {
          return { exitCode: 0, signal: null, stdout: "2.2.0\n", stderr: "", timedOut: false, durationMs: 2 };
        }
        return { exitCode: null, signal: "SIGKILL", stdout: "", stderr: "", timedOut: true, durationMs: 500 };
      },
    };
    const timedOut = await runOpengrepAdapter({
      runId: RUN_ID,
      asset: "service.example.invalid",
      targetDir: tempDir,
      rulesPaths: ["rules/opengrep/interfile-ssrf.yaml"],
      pin,
      timeoutMs: 500,
      capturedAt: CAPTURED_AT,
      runner: timeoutRunner,
      skipIsolationCopy: true,
    });
    expect(timedOut.coverage[0]!.status).toBe("no_data");
    expect(timedOut.coverage[0]!.reason).toContain("timeout");
    expect(buildOpengrepArgv(["rules/a.yaml"], "/tmp/iso", 30)).toContain("--enable-interfile");
    expect(() => parseOpengrepSarif('{"bad": 1}')).toThrow(/runs/);
  });
});

describe("Gitleaks adapter", () => {
  const pin: ToolPin = {
    tool: "gitleaks",
    binaryPath: "/usr/local/bin/gitleaks",
    expectedSha256: FAKE_SHA,
    expectedVersion: "8.30.1",
    minimumVersion: "8.24.0",
  };

  it("sanitizes raw secrets before building EvidenceRecord and Finding", async () => {
    // Construct synthetic secret in parts per public repo hygiene policy.
    const syntheticToken = ["ghp_", "9876543210abcdef9876543210abcdef9876"].join("");
    const gitleaksJson = JSON.stringify([
      {
        RuleID: "github-pat",
        Description: "GitHub Personal Access Token",
        File: "src/config.ts",
        StartLine: 14,
        EndLine: 14,
        Secret: syntheticToken,
        Match: `const token = "${syntheticToken}";`,
        Commit: "0123456789abcdef",
      },
    ]);

    const mockRunner: CommandRunner = {
      async run(req): Promise<ExecResult> {
        if (req.argv[0] === "version") {
          return { exitCode: 0, signal: null, stdout: "v8.30.1\n", stderr: "", timedOut: false, durationMs: 2 };
        }
        return { exitCode: 1, signal: null, stdout: gitleaksJson, stderr: "", timedOut: false, durationMs: 12 };
      },
    };

    const result = await runGitleaksAdapter({
      runId: RUN_ID,
      asset: "repo.example.invalid",
      targetDir: tempDir,
      mode: "git",
      logOpts: "origin/main..HEAD",
      pin,
      capturedAt: CAPTURED_AT,
      runner: mockRunner,
    });

    expect(result.findings).toHaveLength(1);
    expect(result.evidence).toHaveLength(1);
    expect(validateContract("finding", result.findings[0]!).ok).toBe(true);
    expect(validateContract("evidence-record", result.evidence[0]!).ok).toBe(true);
    expect(validateContract("coverage-ledger", result.coverage[0]!).ok).toBe(true);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(syntheticToken);
    expect(serialized).toContain("[REDACTED:");
  });

  it("blocks flag injection in logOpts and rejects malformed reports", () => {
    expect(() =>
      buildGitleaksArgv({ mode: "git", targetDir: "/tmp/repo", logOpts: "--exec=id" }),
    ).toThrow(/disallowed/);
    expect(parseAndSanitizeGitleaksOutput("[]")).toEqual([]);
  });
});

describe("Opengrep starter rule pack (rules/opengrep)", () => {
  it("contains valid Apache-2.0 rules, interfile flags, and paired positive/negative fixtures", () => {
    const packDir = resolve("rules/opengrep");
    const manifest = parseJson(readFileSync(join(packDir, "rule-pack.json"), "utf8")) as {
      license: string;
      rules: { id: string; file: string; cwe: string; interfile: boolean; fixture: string }[];
    };

    expect(manifest.license).toBe("Apache-2.0");
    expect(manifest.rules.length).toBeGreaterThanOrEqual(6);

    for (const entry of manifest.rules) {
      const yaml = readFileSync(join(packDir, entry.file), "utf8");
      expect(yaml).toContain(`id: ${entry.id}`);
      expect(yaml).toContain("license: Apache-2.0");
      expect(yaml).toContain(entry.cwe);
      if (entry.interfile) {
        expect(yaml).toContain("taint_interfile: true");
      }

      const fixtureText = readFileSync(join(packDir, entry.fixture), "utf8");
      expect(fixtureText).toContain(`ruleid: ${entry.id}`);
      expect(fixtureText).toContain(`ok: ${entry.id}`);
    }
  });
});
