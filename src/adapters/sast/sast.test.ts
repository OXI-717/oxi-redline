import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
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
  stageTrustedGitleaksPaths,
  type CommandRunner,
  type ExecRequest,
  type ExecResult,
  type ToolPin,
} from "./index";

const RUN_ID = "run_00000000sast";
const CAPTURED_AT = "2026-12-28T12:00:00Z";
const FAKE_SHA = "a".repeat(64);

let tempDir: string;
/** Operator rule files live outside every scanned target. */
let ruleDir: string;
const ruleFile = (name: string): string => {
  const path = join(ruleDir, name);
  writeFileSync(path, "rules: []\n");
  return path;
};

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "redline-sast-test-"));
  ruleDir = mkdtempSync(join(tmpdir(), "redline-sast-rules-"));
});

afterEach(() => {
  rmSync(tempDir, { recursive: true, force: true });
  rmSync(ruleDir, { recursive: true, force: true });
});

/** Runs git for throwaway repositories, isolated from the host's git configuration. */
function git(cwd: string, ...args: string[]): void {
  execFileSync("git", ["-C", cwd, "-c", "protocol.file.allow=always", ...args], {
    env: {
      PATH: process.env.PATH ?? "/usr/bin:/bin",
      // Bypasses a host git wrapper for this throwaway repository.
      GH_NO_AUTOSWITCH: "1",
      GIT_AUTHOR_NAME: "probe",
      GIT_AUTHOR_EMAIL: "probe@example.invalid",
      GIT_COMMITTER_NAME: "probe",
      GIT_COMMITTER_EMAIL: "probe@example.invalid",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      HOME: tempDir,
    },
    stdio: "ignore",
  });
}

function commitFile(repo: string, path: string, content: string): void {
  mkdirSync(join(repo, path, ".."), { recursive: true });
  writeFileSync(join(repo, path), content);
  git(repo, "add", "-A");
  git(repo, "commit", "-qm", "c");
}

/** A repository with one commit, holding `content` in `path`. */
function initRepo(name: string, path = "src/c.ts", content = "export const a = 1;\n"): string {
  const repo = join(tempDir, name);
  mkdirSync(repo, { recursive: true });
  git(repo, "init", "-q", "-b", "main");
  commitFile(repo, path, content);
  return repo;
}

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
      rulesPaths: [resolve("rules/opengrep/interfile-ssrf.yaml")],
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
      rulesPaths: [resolve("rules/opengrep/interfile-ssrf.yaml")],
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
      rulesPaths: [resolve("rules/opengrep/interfile-ssrf.yaml")],
      pin,
      timeoutMs: 500,
      capturedAt: CAPTURED_AT,
      runner: timeoutRunner,
      skipIsolationCopy: true,
    });
    expect(timedOut.coverage[0]!.status).toBe("no_data");
    expect(timedOut.coverage[0]!.reason).toContain("timeout");
    expect(buildOpengrepArgv(["rules/a.yaml"], 30, 10 * 1024 * 1024)).toContain("--enable-interfile");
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
      targetDir: initRepo("sanitize"),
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
      buildGitleaksArgv(
        { mode: "git", targetDir: "/tmp/repo", logOpts: "--exec=id" },
        { configPath: "/etc/trusted.toml", ignoreDirPath: "/etc/empty" },
      ),
    ).toThrow(/disallowed/);
    expect(parseAndSanitizeGitleaksOutput("[]")).toEqual([]);
    expect(parseAndSanitizeGitleaksOutput("")).toEqual([]);
    expect(parseAndSanitizeGitleaksOutput("null")).toEqual([]);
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

// ---------------------------------------------------------------------------
// Track C1 review regression tests (N1–N6, C5): every case reproduces a
// blocker from the independent review of PR #6 with a deterministic mock
// runner, so CI needs no real scanner binaries.
// ---------------------------------------------------------------------------

const TRACK_C1_PIN: ToolPin = {
  tool: "opengrep",
  binaryPath: "/usr/local/bin/opengrep",
  expectedSha256: FAKE_SHA,
  expectedVersion: "2.2.0",
  minimumVersion: "2.2.0",
};

const TRACK_C1_GL_PIN: ToolPin = {
  tool: "gitleaks",
  binaryPath: "/usr/local/bin/gitleaks",
  expectedSha256: FAKE_SHA,
  expectedVersion: "8.30.1",
  minimumVersion: "8.24.0",
};

const CLEAN_SARIF = JSON.stringify({
  version: "2.1.0",
  runs: [{ tool: { driver: { name: "opengrep", rules: [] } }, invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }], results: [] }],
});

function okVersionRunner(version: string, respond: (req: ExecRequest) => ExecResult): CommandRunner {
  return {
    async run(req): Promise<ExecResult> {
      if (req.argv[0] === "--version" || req.argv[0] === "version") {
        return { exitCode: 0, signal: null, stdout: `${version}\n`, stderr: "", timedOut: false, durationMs: 2 };
      }
      return respond(req);
    },
  };
}

describe("Track C1 regression: SAST adapter honesty (N1–N6, C5)", () => {
  it("N2/N3/N4: opengrep argv has no invalid --metrics flag, pins the project root, scans '.', and rewrites no rule ids", () => {
    const argv = buildOpengrepArgv(["/host/rules/ssrf.yaml", "/host/rules/mass-assign.yaml"], 30, 10 * 1024 * 1024);
    expect(argv).not.toContain("--metrics=off");
    expect(argv).not.toContain("--metrics");
    expect(argv).toContain("--no-rewrite-rule-ids");
    expect(argv).toContain("--max-target-bytes");
    const projectRootIdx = argv.indexOf("--project-root");
    expect(projectRootIdx).toBeGreaterThan(-1);
    expect(argv[projectRootIdx + 1]).toBe(".");
    expect(argv[argv.length - 1]).toBe(".");
  });

  it("N3: findings keep relative locations and stable rule ids; argv records no host temp root", async () => {
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "opengrep", rules: [{ id: "oxi-redline.ts.interfile-ssrf", defaultConfiguration: { level: "error" } }] } },
          invocations: [{ executionSuccessful: true, toolExecutionNotifications: [] }],
          results: [
            {
              ruleId: "oxi-redline.ts.interfile-ssrf",
              level: "error",
              message: { text: "Untrusted URL flows into fetch()" },
              locations: [{ physicalLocation: { artifactLocation: { uri: "src/proxy.ts" }, region: { startLine: 1, endLine: 1 } } }],
            },
          ],
        },
      ],
    });

    const captured: ExecRequest[] = [];
    const runner: CommandRunner = okVersionRunner("2.2.0", (req) => {
      captured.push(req);
      return { exitCode: 0, signal: null, stdout: sarif, stderr: "", timedOut: false, durationMs: 5 };
    });

    const repo = join(tempDir, "n3-repo");
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "src", "proxy.ts"), "export function go(u: string) { return fetch(u); }\n");

    const result = await runOpengrepAdapter({
      runId: RUN_ID,
      asset: "service.example.invalid",
      targetDir: repo,
      rulesPaths: [ruleFile("ssrf.yaml")],
      pin: TRACK_C1_PIN,
      capturedAt: CAPTURED_AT,
      runner,
    });

    const scanReq = captured.find((r) => r.argv[0] === "scan")!;
    expect(scanReq.argv[scanReq.argv.length - 1]).toBe(".");
    expect(scanReq.cwd).not.toBe(repo);
    expect(JSON.stringify(result.findings)).not.toContain(tempDir);
    expect(result.findings[0]!.location).toBe("src/proxy.ts:1");
    expect(result.findings[0]!.attack_class).toBe("sast/oxi-redline.ts.interfile-ssrf");
    // Evidence argv records a stable placeholder for the rules path, not a host path.
    const argvFlat = result.evidence[0]!.command_argv_sanitized.join(" ");
    expect(argvFlat).not.toContain(ruleDir);
    expect(argvFlat).toContain("rules/opengrep/ssrf.yaml");
  });

  it("N6: opengrep reports no_data on execution notifications (syntax errors) instead of pass", async () => {
    const sarif = JSON.stringify({
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "opengrep", rules: [] } },
          invocations: [
            {
              executionSuccessful: true,
              toolExecutionNotifications: [
                { descriptor: { id: "Syntax error" }, level: "warning", message: { text: "Syntax error at line b.ts:1" } },
              ],
            },
          ],
          results: [],
        },
      ],
    });
    const runner: CommandRunner = okVersionRunner("2.2.0", () => ({
      exitCode: 0, signal: null, stdout: sarif, stderr: "", timedOut: false, durationMs: 5,
    }));

    const result = await runOpengrepAdapter({
      runId: RUN_ID, asset: "a.example.invalid", targetDir: tempDir, rulesPaths: [ruleFile("r.yaml")],
      pin: TRACK_C1_PIN, capturedAt: CAPTURED_AT, runner, skipIsolationCopy: true,
    });
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("Syntax error");
  });

  it("N6: opengrep reports no_data when stderr shows skipped files and not_supported on nothing-to-scan", async () => {
    const skippedRunner: CommandRunner = okVersionRunner("2.2.0", () => ({
      exitCode: 0, signal: null, stdout: CLEAN_SARIF, stderr: "skipped: 1 files larger than 1 MB\n\nno findings\n",
      timedOut: false, durationMs: 5,
    }));
    const skipped = await runOpengrepAdapter({
      runId: RUN_ID, asset: "a.example.invalid", targetDir: tempDir, rulesPaths: [ruleFile("r.yaml")],
      pin: TRACK_C1_PIN, capturedAt: CAPTURED_AT, runner: skippedRunner, skipIsolationCopy: true,
    });
    expect(skipped.coverage[0]!.status).toBe("no_data");
    expect(skipped.coverage[0]!.reason).toContain("skipped");

    const nothingRunner: CommandRunner = okVersionRunner("2.2.0", () => ({
      exitCode: 0, signal: null, stdout: CLEAN_SARIF, stderr: "nothing to scan\n\nno findings\n",
      timedOut: false, durationMs: 5,
    }));
    const nothing = await runOpengrepAdapter({
      runId: RUN_ID, asset: "a.example.invalid", targetDir: tempDir, rulesPaths: [ruleFile("r.yaml")],
      pin: TRACK_C1_PIN, capturedAt: CAPTURED_AT, runner: nothingRunner, skipIsolationCopy: true,
    });
    expect(nothing.coverage[0]!.status).toBe("not_supported");
    expect(nothing.coverage[0]!.reason).toContain("nothing to scan");
  });

  it("N6: opengrep reports no_data when executionSuccessful is false", async () => {
    const failed = JSON.stringify({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "opengrep", rules: [] } }, invocations: [{ executionSuccessful: false, toolExecutionNotifications: [] }], results: [] }],
    });
    const runner: CommandRunner = okVersionRunner("2.2.0", () => ({
      exitCode: 0, signal: null, stdout: failed, stderr: "", timedOut: false, durationMs: 5,
    }));
    const result = await runOpengrepAdapter({
      runId: RUN_ID, asset: "a.example.invalid", targetDir: tempDir, rulesPaths: [ruleFile("r.yaml")],
      pin: TRACK_C1_PIN, capturedAt: CAPTURED_AT, runner, skipIsolationCopy: true,
    });
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("executionSuccessful");
  });

  it("C5: opengrep reports no_data when isolation skipped source files (size cap, symlink)", async () => {
    const runner: CommandRunner = okVersionRunner("2.2.0", () => ({
      exitCode: 0, signal: null, stdout: CLEAN_SARIF, stderr: "no findings\n", timedOut: false, durationMs: 5,
    }));

    const repo = join(tempDir, "c5-repo");
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "src", "ok.ts"), "export const a = 1;\n");
    // Oversized for a deliberately small isolation cap.
    writeFileSync(join(repo, "src", "big.ts"), "export const b = 1;\n" + "// " + "x".repeat(2048) + "\n");
    const outside = join(tempDir, "outside.txt");
    writeFileSync(outside, "host file\n");
    symlinkSync(outside, join(repo, "src", "linked.ts"));

    const result = await runOpengrepAdapter({
      runId: RUN_ID, asset: "a.example.invalid", targetDir: repo, rulesPaths: [ruleFile("r.yaml")],
      pin: TRACK_C1_PIN, capturedAt: CAPTURED_AT, runner,
      isolation: { maxFileBytes: 1024 },
    });
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("big.ts");
    expect(result.coverage[0]!.reason).toContain("linked.ts");
  });

  it("N5: isolation never stages the target's .semgrepignore and writes its own empty one", async () => {
    const repo = join(tempDir, "n5-repo");
    mkdirSync(join(repo, "src"), { recursive: true });
    writeFileSync(join(repo, "src", "app.ts"), "export const a = 1;\n");
    // A repo-controlled ignore file that would disable the whole scan.
    writeFileSync(join(repo, ".semgrepignore"), "*\n");

    const isolated = await createIsolatedCopy(repo);
    try {
      expect(existsSync(join(isolated.rootDir, ".semgrepignore"))).toBe(true);
      expect(readFileSync(join(isolated.rootDir, ".semgrepignore"), "utf8")).toBe("");
      expect(isolated.skippedEntries.some((s) => s.path === ".semgrepignore")).toBe(true);
      expect(existsSync(join(isolated.rootDir, "src", "app.ts"))).toBe(true);
    } finally {
      await isolated.cleanup();
    }
  });

  it("N1: gitleaks empty stdout with exit 1 is no_data, never pass (git mode without executable git)", async () => {
    const runner: CommandRunner = okVersionRunner("8.30.1", () => ({
      exitCode: 1, signal: null, stdout: "", stderr: 'FTL could not create Git log cmd error="exec: \\"git\\": executable file not found in $PATH"',
      timedOut: false, durationMs: 5,
    }));

    const result = await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: initRepo("n1-empty"), mode: "git",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT, runner,
    });
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("no JSON report");
  });

  it("N1: gitleaks git mode passes a fixed trusted PATH to the child (not the host PATH)", async () => {
    const captured: ExecRequest[] = [];
    const runner: CommandRunner = okVersionRunner("8.30.1", (req) => {
      captured.push(req);
      return { exitCode: 0, signal: null, stdout: "[]\n", stderr: "", timedOut: false, durationMs: 5 };
    });

    await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: initRepo("n1-path"), mode: "git",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT, runner,
    });

    const scanReq = captured.find((r) => r.argv[0] === "git")!;
    expect(scanReq.trustedPathDirs).toBeDefined();
    expect(scanReq.trustedPathDirs!.length).toBeGreaterThan(0);
    expect(scanReq.trustedPathDirs!.every((d) => d === "/usr/bin" || d === "/usr/local/bin" || d === "/bin")).toBe(true);
  });

  it("N3/N5: gitleaks always scans under a trusted config outside the target, ignores repo suppressions, and uses relative source", async () => {
    const captured: ExecRequest[] = [];
    let markerSeenDuringScan = false;
    let ignoreSeenDuringScan = true;
    const runner: CommandRunner = okVersionRunner("8.30.1", (req) => {
      captured.push(req);
      if (req.argv[0] === "detect") {
        markerSeenDuringScan = existsSync(join(req.cwd, "marker.txt"));
        ignoreSeenDuringScan = existsSync(join(req.cwd, ".gitleaksignore"));
      }
      return { exitCode: 0, signal: null, stdout: "[]\n", stderr: "", timedOut: false, durationMs: 5 };
    });

    const repo = join(tempDir, "gl-repo");
    mkdirSync(repo, { recursive: true });
    writeFileSync(join(repo, "marker.txt"), "scan-copy marker\n");
    writeFileSync(join(repo, ".gitleaksignore"), "marker.txt:rule:1\n");

    await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: repo, mode: "detect",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT, runner,
    });

    const scanReq = captured.find((r) => r.argv[0] === "detect")!;
    const configIdx = scanReq.argv.indexOf("--config");
    expect(configIdx).toBeGreaterThan(-1);
    const configPath = scanReq.argv[configIdx + 1]!;
    // The trusted config is staged OUTSIDE the scanned target.
    expect(configPath.startsWith(repo)).toBe(false);
    expect(scanReq.argv).toContain("--ignore-gitleaks-allow");
    const ignoreIdx = scanReq.argv.indexOf("--gitleaks-ignore-path");
    expect(ignoreIdx).toBeGreaterThan(-1);
    expect(scanReq.argv[ignoreIdx + 1]!.startsWith(repo)).toBe(false);
    // The scan target is "." with cwd = an isolated copy of the repo (without
    // .gitleaksignore/.gitattributes), so reported paths stay relative and
    // repo suppression files cannot apply.
    expect(scanReq.argv[scanReq.argv.length - 1]).toBe(".");
    expect(scanReq.cwd).not.toBe(repo);
    expect(markerSeenDuringScan).toBe(true);
    expect(ignoreSeenDuringScan).toBe(false);
  });

  it("N5: gitleaks refuses an operator config placed inside the scanned target", async () => {
    const runner: CommandRunner = okVersionRunner("8.30.1", () => ({
      exitCode: 0, signal: null, stdout: "[]\n", stderr: "", timedOut: false, durationMs: 5,
    }));
    const repo = join(tempDir, "gl-evil-config");
    mkdirSync(join(repo, ".gitleaks.toml"), { recursive: true });

    const result = await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: repo, mode: "detect",
      pin: TRACK_C1_GL_PIN, configPath: join(repo, ".gitleaks.toml"),
      capturedAt: CAPTURED_AT, runner,
    });
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("inside the scanned target");
  });

  it("N3: gitleaks findings use relative file paths (no host absolute target path)", () => {
    const matches = parseAndSanitizeGitleaksOutput(
      JSON.stringify([{ RuleID: "github-pat", Description: "GitHub PAT", File: "./src/config.ts", StartLine: 3, EndLine: 3, Secret: "REDACTED", Match: "REDACTED", Commit: "" }]),
    );
    expect(matches[0]!.file).toBe("src/config.ts");
  });

  it("R2-1: the trusted gitleaks config extends the default ruleset", async () => {
    const staged = await stageTrustedGitleaksPaths();
    try {
      const toml = readFileSync(staged.configPath, "utf8");
      expect(toml).toContain("[extend]");
      expect(toml).toContain("useDefault = true");
      expect(toml).toContain("oxi-redline-github-pat");
    } finally {
      await staged.cleanup();
    }
  });

  it("R2-4: nested target/ and dist/ directories are staged and scanned, not silently excluded", async () => {
    const repo = join(tempDir, "r2-nested");
    mkdirSync(join(repo, "src", "target"), { recursive: true });
    mkdirSync(join(repo, "src", "dist"), { recursive: true });
    writeFileSync(join(repo, "src", "target", "routes.ts"), "export const a = 1;\n");
    writeFileSync(join(repo, "src", "dist", "bundle.js"), "export const b = 2;\n");

    const isolated = await createIsolatedCopy(repo);
    try {
      expect(isolated.copiedFiles).toContain("src/target/routes.ts");
      expect(isolated.copiedFiles).toContain("src/dist/bundle.js");
      expect(existsSync(join(isolated.rootDir, "src", "target", "routes.ts"))).toBe(true);
    } finally {
      await isolated.cleanup();
    }

    // Top-level build-output directories remain excluded by design.
    mkdirSync(join(repo, "target"), { recursive: true });
    writeFileSync(join(repo, "target", "debug"), "binary-ish\n");
    const isolated2 = await createIsolatedCopy(repo);
    try {
      expect(isolated2.copiedFiles).not.toContain("target/debug");
      expect(isolated2.copiedFiles).toContain("src/target/routes.ts");
    } finally {
      await isolated2.cleanup();
    }
  });
});

// ---------------------------------------------------------------------------
// Track C1 R3 review regressions (gitleaks coverage).
// ---------------------------------------------------------------------------

/**
 * Stands in for `gitleaks git`: reads the history of the staged copy with a
 * real git and reports a leak when the marker is in it.
 */
function historyRunner(marker: string, scans: ExecRequest[] = []): CommandRunner {
  return okVersionRunner("8.30.1", (req) => {
    scans.push(req);
    const log = execFileSync("/usr/bin/git", ["-C", req.cwd, "log", "-p", "--full-history", "--all"], {
      env: { PATH: "/usr/bin:/bin", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" },
      encoding: "utf8",
    });
    const leak = { RuleID: "github-pat", Description: "PAT", File: "src/c.ts", StartLine: 1, EndLine: 1, Match: "REDACTED", Secret: "REDACTED" };
    const found = log.includes(marker);
    return {
      exitCode: found ? 1 : 0, signal: null, stdout: found ? JSON.stringify([leak]) : "[]", stderr: "",
      timedOut: false, durationMs: 5,
    };
  });
}

describe("Track C1 R3-1: gitleaks git mode scans the real history", () => {
  const MARKER = "history-marker-0f3a";
  const scan = (targetDir: string, scans: ExecRequest[] = []) =>
    runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir, mode: "git",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT, runner: historyRunner(MARKER, scans),
    });

  /** A repository whose marker exists only in history, not in any checked-out file. */
  function repoWithHistory(name: string): string {
    const repo = initRepo(name, "pkg/c.ts", `export const t = "${MARKER}";\n`);
    commitFile(repo, "pkg/c.ts", "export const t = null;\n");
    return repo;
  }

  async function expectFound(targetDir: string): Promise<void> {
    const result = await scan(targetDir);
    expect(result.coverage[0]!.reason).toContain("found 1 credential leak");
    expect(result.coverage[0]!.status).toBe("fail");
  }

  async function expectNoData(targetDir: string, reason: RegExp): Promise<void> {
    const result = await scan(targetDir);
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toMatch(reason);
  }

  it("main checkout", async () => {
    await expectFound(repoWithHistory("main-checkout"));
  });

  it("linked worktree, including commits only its detached HEAD reaches", async () => {
    const repo = initRepo("wt-main");
    const worktree = join(tempDir, "wt-linked");
    git(repo, "worktree", "add", "-q", "--detach", worktree);
    commitFile(worktree, "src/only-here.ts", `export const t = "${MARKER}";\n`);
    await expectFound(worktree);
  });

  it("subdirectory of a repository", async () => {
    await expectFound(join(repoWithHistory("sub-repo"), "pkg"));
  });

  it("submodule checkout", async () => {
    const library = repoWithHistory("library");
    const parent = initRepo("superproject");
    git(parent, "submodule", "add", "-q", library, "vendor/library");
    await expectFound(join(parent, "vendor", "library"));
  });

  it("a directory outside any repository is no_data", async () => {
    const plain = join(tempDir, "plain");
    mkdirSync(plain);
    writeFileSync(join(plain, "a.ts"), "export const a = 1;\n");
    await expectNoData(plain, /not a git repository/);
  });

  it("a repository without commits is no_data", async () => {
    const repo = join(tempDir, "empty");
    mkdirSync(repo);
    git(repo, "init", "-q");
    await expectNoData(repo, /no commit/);
  });

  it("an untracked directory inside a repository is no_data", async () => {
    const repo = initRepo("untracked-parent");
    mkdirSync(join(repo, "scratch"));
    writeFileSync(join(repo, "scratch", "a.ts"), "export const a = 1;\n");
    await expectNoData(join(repo, "scratch"), /no commit/);
  });

  it("a shallow clone is no_data: older history is missing", async () => {
    const origin = repoWithHistory("shallow-origin");
    const clone = join(tempDir, "shallow-clone");
    git(tempDir, "clone", "-q", "--depth", "1", `file://${origin}`, clone);
    await expectNoData(clone, /shallow/);
  });

  it("a .git file pointing at another repository is refused", async () => {
    const foreign = repoWithHistory("foreign");
    const hostile = join(tempDir, "hostile");
    mkdirSync(hostile);
    writeFileSync(join(hostile, ".git"), `gitdir: ${join(foreign, ".git")}\n`);
    const scans: ExecRequest[] = [];
    const result = await scan(hostile, scans);
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.findings).toHaveLength(0);
    expect(scans).toHaveLength(0);
  });

  it("a dangling .git file is no_data and leaks no host path", async () => {
    const hostile = join(tempDir, "dangling");
    mkdirSync(hostile);
    writeFileSync(join(hostile, ".git"), `gitdir: ${join(tempDir, "nowhere")}\n`);
    const result = await scan(hostile);
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("ENOENT");
    expect(result.coverage[0]!.reason).not.toContain(tempDir);
  });

  it("never copies the repository's own git config or hooks", async () => {
    const repo = repoWithHistory("hostile-config");
    git(repo, "config", "diff.external", "/bin/false");
    mkdirSync(join(repo, ".git", "hooks"), { recursive: true });
    writeFileSync(join(repo, ".git", "hooks", "post-checkout"), "#!/bin/sh\n");
    let stagedConfig = "";
    let hooksStaged = true;
    await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: repo, mode: "git",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT,
      runner: okVersionRunner("8.30.1", (req) => {
        stagedConfig = readFileSync(join(req.cwd, ".git", "config"), "utf8");
        hooksStaged = existsSync(join(req.cwd, ".git", "hooks"));
        return { exitCode: 0, signal: null, stdout: "[]", stderr: "", timedOut: false, durationMs: 1 };
      }),
    });
    expect(stagedConfig).toContain("repositoryformatversion");
    expect(stagedConfig).not.toContain("external");
    expect(hooksStaged).toBe(false);
  });
});

describe("Track C1 R3-2: gitleaks detect stages build outputs and environments", () => {
  it("scans top-level dist/, target/, .venv/ and __pycache__/", async () => {
    const repo = join(tempDir, "r3-dist");
    const paths = ["dist/bundle.js", "target/out.txt", ".venv/pyvenv.cfg", "__pycache__/a.pyc"];
    for (const path of paths) {
      mkdirSync(join(repo, path, ".."), { recursive: true });
      writeFileSync(join(repo, path), "const k = 1;\n");
    }
    let staged: boolean[] = [];
    await runGitleaksAdapter({
      runId: RUN_ID, asset: "repo.example.invalid", targetDir: repo, mode: "detect",
      pin: TRACK_C1_GL_PIN, capturedAt: CAPTURED_AT,
      runner: okVersionRunner("8.30.1", (req) => {
        staged = paths.map((path) => existsSync(join(req.cwd, path)));
        return { exitCode: 0, signal: null, stdout: "[]", stderr: "", timedOut: false, durationMs: 1 };
      }),
    });
    expect(staged).toEqual([true, true, true, true]);
  });
});

// ---------------------------------------------------------------------------
// Live tests against REAL opengrep 2.2.0 / gitleaks 8.30.1 binaries. Skipped
// unless the binaries + digests are provided via environment variables, so
// CI keeps fast deterministic unit coverage above.
// ---------------------------------------------------------------------------

const LIVE_OPENGREP_BIN = process.env.REDLINE_OPENGREP_BIN;
const LIVE_OPENGREP_SHA = process.env.REDLINE_OPENGREP_SHA256;
const LIVE_GITLEAKS_BIN = process.env.REDLINE_GITLEAKS_BIN;
const LIVE_GITLEAKS_SHA = process.env.REDLINE_GITLEAKS_SHA256;

const liveOpengrep = LIVE_OPENGREP_BIN && LIVE_OPENGREP_SHA;
const liveGitleaks = LIVE_GITLEAKS_BIN && LIVE_GITLEAKS_SHA;

describe.skipIf(!liveOpengrep)("Track C1 live: real opengrep 2.2.0", () => {
  const livePin: ToolPin = {
    tool: "opengrep",
    binaryPath: LIVE_OPENGREP_BIN!,
    expectedSha256: LIVE_OPENGREP_SHA!,
    expectedVersion: "2.2.0",
    minimumVersion: "2.2.0",
  };
  const rulesDir = resolve("rules/opengrep");
  const liveRules = ["interfile-ssrf.yaml", "mass-assignment.yaml", "unauthenticated-route.yaml"].map((f) => join(rulesDir, f));

  it(
    "N2/N3/N4: scans all shipped fixtures with relative paths and clean rule ids, quickly",
    async () => {
      const target = join(tempDir, "live-fx");
      mkdirSync(target, { recursive: true });
      for (const fixture of ["unauthenticated-route.ts", "interfile-ssrf.py", "mass-assignment.ts"]) {
        writeFileSync(join(target, fixture), readFileSync(join(rulesDir, "fixtures", fixture)));
      }

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: liveRules,
        pin: livePin, timeoutMs: 120_000,
      });

      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.length).toBeGreaterThanOrEqual(3);
      for (const f of result.findings) {
        expect(f.location.startsWith("/")).toBe(false);
        expect(f.location).not.toContain("redline-isolated");
        expect(f.attack_class.startsWith("sast/oxi-redline.")).toBe(true);
      }
    },
    180_000,
  );

  it(
    "N5: a repo .semgrepignore of '*' cannot disable the scan",
    async () => {
      const target = join(tempDir, "live-ignore");
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "routes.ts"), readFileSync(join(rulesDir, "fixtures", "unauthenticated-route.ts")));
      writeFileSync(join(target, ".semgrepignore"), "*\n");

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.length).toBeGreaterThanOrEqual(1);
    },
    180_000,
  );

  it(
    "F5: a nosemgrep comment in the scanned code hides nothing",
    async () => {
      const target = join(tempDir, "live-nosem");
      mkdirSync(target, { recursive: true });
      writeFileSync(
        join(target, "routes.ts"),
        'export function r(app: any, h: any) {\n  app.delete("/admin/users/:id", h); // nosemgrep\n}\n',
      );

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.some((f) => f.location === "routes.ts:2")).toBe(true);
    },
    180_000,
  );

  it(
    "N6: a file with a syntax error yields no_data, not pass",
    async () => {
      const target = join(tempDir, "live-syntax");
      mkdirSync(target, { recursive: true });
      // Reviewer repro: a syntax error in a file that otherwise registers a
      // sensitive route — opengrep emits a toolExecutionNotification that the
      // adapter must read instead of reporting a clean pass.
      writeFileSync(
        join(target, "b.ts"),
        'export function ( {{{{\nexport function r(app: any, h: any) {\n  app.delete("/admin/users/:id", h);\n}\n',
      );

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe("no_data");
      expect(result.coverage[0]!.reason).toContain("Syntax error");
    },
    180_000,
  );

  it(
    "C5: an oversized source file yields no_data with the skipped file listed",
    async () => {
      const target = join(tempDir, "live-huge");
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "big.ts"), "// " + "x".repeat(2048) + "\nexport function r(app: any, h: any) {\n  app.delete(\"/admin/users/:id\", h);\n}\n");

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000, isolation: { maxFileBytes: 1024 },
      });
      expect(result.coverage[0]!.status).toBe("no_data");
      expect(result.coverage[0]!.reason).toContain("big.ts");
    },
    180_000,
  );

  it(
    "R2-4: an unprotected route under src/target/ is scanned and reported, not excluded",
    async () => {
      const target = join(tempDir, "live-nested-target");
      mkdirSync(join(target, "src", "target"), { recursive: true });
      writeFileSync(join(target, "ok.ts"), "export const x = 1;\n");
      writeFileSync(
        join(target, "src", "target", "routes.ts"),
        'export function r(app: any, h: any) {\n  app.delete("/admin/users/:id", h);\n}\n',
      );

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.some((f) => f.location === "src/target/routes.ts:2")).toBe(true);
    },
    180_000,
  );

  it(
    "R2-5: a body comment mentioning Depends(require_auth) cannot suppress the opengrep rule",
    async () => {
      const target = join(tempDir, "live-py-comment");
      mkdirSync(target, { recursive: true });
      writeFileSync(
        join(target, "a.py"),
        '@app.delete("/admin/users")\ndef delete_user(user_id: str):\n    # TODO: add Depends(require_auth)\n    return {}\n',
      );

      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.some((f) => f.location === "a.py:1")).toBe(true);
    },
    180_000,
  );
  it.each([
    ["a body comment naming dependencies=[...]", '@app.delete("/admin/users")\ndef f(user_id: str):\n    # TODO: dependencies=[Depends(require_auth)]\n    return {}\n', "fail"],
    ["a trailing decorator comment", '@app.delete("/admin/users")  # dependencies=[Depends(require_auth)]\ndef f(user_id: str):\n    return {}\n', "fail"],
    ["a docstring naming the guard", '@app.delete("/admin/users")\ndef f(user_id: str):\n    """dependencies=[Depends(require_auth)]"""\n    return {}\n', "fail"],
    ["a guard call inside the body", '@app.delete("/admin/users")\ndef f(user_id: str):\n    g(user=Depends(require_auth))\n    return {}\n', "fail"],
    ["a guarded neighbor only", ['@app.delete("/admin/users")', "def f(user_id: str):", "    return {}", "", '@app.delete("/admin/keys")', "def g(user = Depends(require_auth)):", "    return {}", ""].join("\n"), "fail"],
    ["a typed Security dependency", '@app.delete("/admin/users")\ndef f(user: User = Security(require_admin)):\n    return {}\n', "pass"],
    ["a generic dependency", '@app.delete("/admin/users")\ndef f(db = Depends(get_db)):\n    return {}\n', "fail"],
    ["a multiline dependencies list", '@app.delete(\n    "/admin/users",\n    dependencies=[\n        Depends(require_auth),\n    ],\n)\ndef f(user_id: str):\n    return {}\n', "pass"],
    ["a default-value dependency", '@app.delete("/admin/users")\ndef f(user = Depends(require_auth)):\n    return {}\n', "pass"],
    ["a typed dependency", '@app.delete("/admin/users")\nasync def f(user_id: str, user: User = Depends(get_current_user)):\n    return {}\n', "pass"],
    ["an Annotated dependency", '@app.delete("/admin/users")\ndef f(user: Annotated[User, Depends(verify_jwt)]):\n    return {}\n', "pass"],
    ["a Security dependency", '@app.delete("/admin/users")\ndef f(user = Security(require_auth, scopes=["x"])):\n    return {}\n', "pass"],
  ])(
    "R3-8: %s -> %s",
    async (_label, source, expected) => {
      const target = join(tempDir, "live-r3-py");
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "a.py"), source);
      const result = await runOpengrepAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, rulesPaths: [join(rulesDir, "unauthenticated-route.yaml")],
        pin: livePin, timeoutMs: 120_000,
      });
      expect(result.coverage[0]!.status).toBe(expected);
    },
    180_000,
  );
});

describe.skipIf(!liveGitleaks)("Track C1 live: real gitleaks 8.30.1", () => {
  const livePin: ToolPin = {
    tool: "gitleaks",
    binaryPath: LIVE_GITLEAKS_BIN!,
    expectedSha256: LIVE_GITLEAKS_SHA!,
    expectedVersion: "8.30.1",
    minimumVersion: "8.24.0",
  };

  it(
    "N5: repo .gitleaks.toml allowlist, gitleaks:allow comment, and .gitleaksignore (real fingerprints) cannot hide a token",
    async () => {
      // Generated at runtime (never a high-entropy literal in source) and
      // shaped exactly like a classic GitHub PAT so the trusted rule fires.
      const secret = `ghp_${randomBytes(32).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 36)}`;

      const target = join(tempDir, "live-gl");
      mkdirSync(join(target, "src"), { recursive: true });
      // Token plus a "gitleaks:allow" comment that must be ignored.
      writeFileSync(
        join(target, "src", "config.ts"),
        `export const githubToken = "${secret}"; // gitleaks:allow\n`,
      );
      // Repo config allowlisting everything.
      writeFileSync(
        join(target, ".gitleaks.toml"),
        '[allowlist]\n  description = "global"\n  regexes = [".*"]\n',
      );
      // Repo ignore file with the REAL fingerprints of both rules that match
      // this token (custom + default) — the copy-based scan never reads it.
      writeFileSync(
        join(target, ".gitleaksignore"),
        "src/config.ts:oxi-redline-github-pat:1\nsrc/config.ts:github-pat:1\n",
      );

      const result = await runGitleaksAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, mode: "detect",
        pin: livePin, timeoutMs: 60_000,
      });

      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.length).toBeGreaterThanOrEqual(1);
      expect(result.findings[0]!.location).toBe("src/config.ts:1");
      expect(JSON.stringify(result)).not.toContain(secret);
    },
    120_000,
  );

  it(
    "R2-1: the trusted config extends the default ruleset (stripe/google/npm/gho/unquoted api keys all found)",
    async () => {
      const rnd = (n: number): string => randomBytes(n * 2).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, n);
      const target = join(tempDir, "live-gl-defaults");
      mkdirSync(join(target, "src"), { recursive: true });
      writeFileSync(
        join(target, "src", "secrets.ts"),
        `export const stripe = "sk_live_${rnd(40)}";\n` +
          `export const google = "AIza${rnd(35)}";\n` +
          `export const npmTok = "npm_${rnd(36)}";\n` +
          `export const gho = "gho_${rnd(36)}";\n`,
      );
      writeFileSync(join(target, "ci.yml"), `api_key: ${rnd(40)}\n`);

      const result = await runGitleaksAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, mode: "detect",
        pin: livePin, timeoutMs: 60_000,
      });

      expect(result.coverage[0]!.status).toBe("fail");
      const files = new Set(result.findings.map((f) => f.location));
      // The unquoted api_key line must be caught too (generic-api-key).
      expect(files.has("ci.yml:1")).toBe(true);
      expect(result.findings.length).toBeGreaterThanOrEqual(5);
      expect(JSON.stringify(result)).not.toContain("sk_live_");
    },
    120_000,
  );

  it(
    "R2-3: a repo .gitattributes of '* -diff' cannot blank git-history scanning",
    async () => {
      const secret = `ghp_${randomBytes(32).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 36)}`;
      const target = join(tempDir, "live-gl-attrs");
      mkdirSync(join(target, "src"), { recursive: true });
      writeFileSync(join(target, "src", "c.ts"), `export const t = "${secret}";\n`);
      writeFileSync(join(target, ".gitattributes"), "* -diff\n");
      // A real git history containing the secret (GH_NO_AUTOSWITCH bypasses
      // the host's git wrapper for this throwaway probe repository).
      const env = {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        GH_NO_AUTOSWITCH: "1",
        GIT_AUTHOR_NAME: "probe",
        GIT_AUTHOR_EMAIL: "probe@example.invalid",
        GIT_COMMITTER_NAME: "probe",
        GIT_COMMITTER_EMAIL: "probe@example.invalid",
        HOME: target,
      };
      execFileSync("git", ["-C", target, "init", "-q"], { env, stdio: "ignore" });
      execFileSync("git", ["-C", target, "add", "-A"], { env, stdio: "ignore" });
      execFileSync("git", ["-C", target, "commit", "-qm", "c"], { env, stdio: "ignore" });

      const result = await runGitleaksAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, mode: "git",
        pin: livePin, timeoutMs: 90_000,
      });

      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings.length).toBeGreaterThanOrEqual(1);
      expect(result.findings.some((f) => f.location.startsWith("src/"))).toBe(true);
      expect(JSON.stringify(result)).not.toContain(secret);
    },
    180_000,
  );

  it(
    "R3-1: git mode finds a token in history from a checkout, a worktree and a subdirectory",
    async () => {
      const secret = `ghp_${randomBytes(48).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 36)}`;
      const repo = initRepo("live-gl-layouts", "pkg/c.ts", `export const t = "${secret}";\n`);
      commitFile(repo, "pkg/c.ts", "export const t = null;\n");
      const worktree = join(tempDir, "live-gl-worktree");
      git(repo, "worktree", "add", "-q", "--detach", worktree);

      for (const targetDir of [repo, worktree, join(repo, "pkg")]) {
        const result = await runGitleaksAdapter({
          runId: RUN_ID, asset: "live.example.invalid", targetDir, mode: "git",
          pin: livePin, timeoutMs: 90_000,
        });
        expect(result.coverage[0]!.status, targetDir).toBe("fail");
        expect(result.findings.some((f) => f.location === "pkg/c.ts:1"), targetDir).toBe(true);
        expect(JSON.stringify(result)).not.toContain(secret);
      }
    },
    240_000,
  );

  it(
    "R3-2: a token in top-level dist/ is found",
    async () => {
      const secret = `ghp_${randomBytes(48).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 36)}`;
      const target = join(tempDir, "live-gl-dist");
      mkdirSync(join(target, "dist"), { recursive: true });
      writeFileSync(join(target, "dist", "bundle.js"), `const k="${secret}";\n`);
      const result = await runGitleaksAdapter({
        runId: RUN_ID, asset: "live.example.invalid", targetDir: target, mode: "detect",
        pin: livePin, timeoutMs: 60_000,
      });
      expect(result.coverage[0]!.status).toBe("fail");
      expect(result.findings[0]!.location).toBe("dist/bundle.js:1");
      expect(JSON.stringify(result)).not.toContain(secret);
    },
    120_000,
  );
});
