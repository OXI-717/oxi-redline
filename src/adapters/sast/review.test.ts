import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runGitleaksAdapter } from "./gitleaks";
import { buildOpengrepArgv, runOpengrepAdapter } from "./opengrep";
import type { CommandRunner, ExecRequest, ToolPin } from "./types";

const RUN = "run_00000000sast";
let root: string;
let target: string;
let operator: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "redline-sast-review-"));
  target = join(root, "target");
  operator = join(root, "operator");
  mkdirSync(join(target, "rules"), { recursive: true });
  mkdirSync(operator);
  writeFileSync(join(target, "app.js"), "x\n");
  writeFileSync(join(target, "rules", "r.yaml"), "rules: []\n");
  writeFileSync(join(operator, "r.yaml"), "rules: []\n");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const pin = (tool: "opengrep" | "gitleaks"): ToolPin => ({
  tool,
  binaryPath: "/opt/tool",
  expectedSha256: "0".repeat(64),
  expectedVersion: "8.30.1",
  minimumVersion: "1.0.0",
});

function runner(stdout: string, seen: ExecRequest[] = []): CommandRunner {
  return {
    async run(request) {
      seen.push(request);
      const version = request.argv[0] === "--version" || request.argv[0] === "version";
      return { exitCode: 0, signal: null, stdout: version ? "8.30.1\n" : stdout, stderr: "", timedOut: false, durationMs: 1 };
    },
  };
}

const sarif = (snippet: string, message = "m") =>
  JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "opengrep", rules: [] } },
        invocations: [{ executionSuccessful: true }],
        results: [
          {
            ruleId: "r1",
            level: "error",
            message: { text: message },
            locations: [{ physicalLocation: { artifactLocation: { uri: "app.js" }, region: { startLine: 1, snippet: { text: snippet } } } }],
          },
        ],
      },
    ],
  });

const opengrep = (rulesPaths: string[], run: CommandRunner, targetDir = target) =>
  runOpengrepAdapter({ runId: RUN, asset: "a.example.invalid", targetDir, rulesPaths, pin: pin("opengrep"), runner: run });
const gitleaks = (configPath: string | undefined, run: CommandRunner, targetDir = target) =>
  runGitleaksAdapter({ runId: RUN, asset: "a.example.invalid", targetDir, mode: "detect", configPath, pin: pin("gitleaks"), runner: run });

describe("F4/F6: rules and config come from outside the target", () => {
  const refused = () => [
    ["relative", relative(process.cwd(), join(operator, "r.yaml"))],
    ["name also present in the target", "rules/r.yaml"],
    ["inside the target", join(target, "rules", "r.yaml")],
    ["a link into the target", (symlinkSync(join(target, "rules", "r.yaml"), join(operator, "link.yaml")), join(operator, "link.yaml"))],
    ["missing", join(operator, "absent.yaml")],
  ];

  it("refuses such opengrep rules before the tool starts", async () => {
    for (const [name, path] of refused()) {
      const seen: ExecRequest[] = [];
      const result = await opengrep([path!], runner(sarif("s"), seen));
      expect(result.coverage.map((c) => c.status), name).toEqual(["no_data"]);
      expect(result.coverage[0]!.reason, name).not.toContain(root);
      expect(seen, name).toEqual([]);
    }
  });

  it("refuses such a gitleaks config before the tool starts", async () => {
    for (const [name, path] of refused()) {
      const seen: ExecRequest[] = [];
      const result = await gitleaks(path!, runner("[]", seen));
      expect(result.coverage.map((c) => c.status), name).toEqual(["no_data"]);
      expect(result.coverage[0]!.reason, name).not.toContain(root);
      expect(seen, name).toEqual([]);
    }
  });

  it("passes the real path of operator files to the tool", async () => {
    symlinkSync(join(operator, "r.yaml"), join(operator, "alias.yaml"));
    const seen: ExecRequest[] = [];
    await opengrep([join(operator, "alias.yaml")], runner(sarif("s"), seen));
    await gitleaks(join(operator, "alias.yaml"), runner("[]", seen));
    const configured = seen.flatMap((r) => r.argv.filter((_, i) => r.argv[i - 1] === "--config"));
    expect(configured).toEqual([join(operator, "r.yaml"), join(operator, "r.yaml")]);
  });
});

describe("F5: inline suppression comments", () => {
  it("disables nosemgrep", () => {
    expect(buildOpengrepArgv(["/opt/rules"], 5, 1000)).toContain("--disable-nosem");
  });
});

describe("F25: filesystem failures are no_data without host paths", () => {
  it.each([
    ["opengrep", (dir: string) => opengrep([join(operator, "r.yaml")], runner(sarif("s")), dir)],
    ["gitleaks", (dir: string) => gitleaks(undefined, runner("[]"), dir)],
  ])("%s with a missing target", async (_tool, run) => {
    const result = await run(join(root, "absent"));
    expect(result.coverage.map((c) => c.status)).toEqual(["no_data"]);
    expect(result.coverage[0]!.reason).toContain("ENOENT");
    expect(result.coverage[0]!.reason).not.toContain(root);
  });
});

describe("F17: one long line does not lose the run", () => {
  it.each([
    ["snippet", sarif("a".repeat(10_000))],
    ["message", sarif("", "m".repeat(20_000))],
  ])("records a lead with a long %s", async (_name, output) => {
    const result = await opengrep([join(operator, "r.yaml")], runner(output));
    expect(result.findings).toHaveLength(1);
    expect(result.coverage.map((c) => c.status)).toEqual(["fail"]);
    expect(result.sarifLeads[0]!.snippet.length).toBeLessThanOrEqual(4_096);
  });
});

describe("R13: gitleaks exit code 1 without findings is not a clean run", () => {
  const exiting = (exitCode: number, stdout: string): CommandRunner => ({
    async run(request) {
      const version = request.argv[0] === "version";
      return { exitCode: version ? 0 : exitCode, signal: null, stdout: version ? "8.30.1\n" : stdout, stderr: "", timedOut: false, durationMs: 1 };
    },
  });

  it("records exit code 1 with an empty report as no_data", async () => {
    const result = await gitleaks(undefined, exiting(1, "[]"));
    expect(result.coverage.map((c) => c.status)).toEqual(["no_data"]);
    expect(result.findings).toEqual([]);
  });

  it("passes exit code 0 with an empty report", async () => {
    const result = await gitleaks(undefined, exiting(0, "[]"));
    expect(result.coverage.map((c) => c.status)).toEqual(["pass"]);
  });
});

// Needs a real binary: REDLINE_OPENGREP_BIN=/path/to/opengrep.
describe.skipIf(!process.env.REDLINE_OPENGREP_BIN)("R1 live: opengrep and a guard above the route decorator", () => {
  const routes = [
    ["above", '@login_required\n' + '@app.delete("/admin/above")\ndef above():\n    pass\n'],
    ["above-multiline", '@login_required\n' + '@app.delete(\n    "/admin/above-multiline",\n)\ndef above_multiline():\n    pass\n'],
    ["below", '@app.delete("/admin/below")\n@login_required\ndef below():\n    pass\n'],
    ["below-multiline", '@app.post(\n    "/admin/below-multiline",\n    tags=["a"],\n)\n# why\n@audit("x")\n\n@login_required\nasync def below_multiline():\n    pass\n'],
    ["neighbor", '@app.delete("/admin/neighbor")\ndef neighbor():\n    pass\n'],
    ["next", '@login_required\n' + '@app.get("/me")\ndef me():\n    pass\n'],
  ] as const;

  it("reports exactly the routes without a guard below them", () => {
    const file = join(target, "routes.py");
    writeFileSync(file, routes.map(([, code]) => code).join("\n"));
    const output = execFileSync(
      process.env.REDLINE_OPENGREP_BIN!,
      ["scan", "--config", resolve("rules/opengrep/unauthenticated-route.yaml"), "--json", file],
      { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
    );
    const lines = routes.map(([, code]) => code).join("\n").split("\n");
    const reported = (JSON.parse(output) as { results: { start: { line: number }; end: { line: number } }[] }).results.map(
      (result) => /\/admin\/[a-z-]+/.exec(lines.slice(result.start.line - 1, result.end.line).join("\n"))![0],
    );
    expect(reported).toEqual(["/admin/above", "/admin/above-multiline", "/admin/neighbor"]);
  });
});
