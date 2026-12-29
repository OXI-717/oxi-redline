// Static analysis of a local source tree: gitleaks, Opengrep with the rule pack
// of this plugin and the code audit. A scanner starts only when its SHA-256 was
// pinned at registration.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runGitleaksAdapter } from "../adapters/sast/gitleaks";
import { OPENGREP_MIN_VERSION, runOpengrepAdapter } from "../adapters/sast/opengrep";
import type { SastAdapterResult, ToolPin } from "../adapters/sast/types";
import { runCodeAudit } from "../audit/pipeline";
import { sha256Hex } from "../contracts/index";
import { collectFiles, optionalString, requiredString, resolveInput } from "./input";
import type { BuiltinOptions } from "./options";
import { Refusal, type Job } from "./runtime";

const TOOLS = ["gitleaks", "opengrep", "code_audit"] as const;
const SOURCE_FILE = /\.(c?js|mjs|jsx|c?ts|mts|tsx|py|go|rb|java|kt|php|rs|cs)$/i;
const BUILD_OUTPUT = new Set(["dist", "build", "target"]);

async function fileSha256(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
  return hash.digest("hex");
}

/** The binary of a scanner, when its bytes are on the pinned list. */
async function toolPin(job: Job, options: BuiltinOptions, tool: ToolPin["tool"]): Promise<ToolPin | null> {
  const refuse = (why: string) => job.gap(`module:${tool}`, "not_supported", `${tool}: ${why}`);
  const allowed = options.pins[tool] ?? [];
  if (allowed.length === 0) {
    refuse("no SHA-256 is pinned for this scanner");
    return null;
  }
  const configured = optionalString(job.start.parameters, `${tool}_path`) ?? `/usr/local/bin/${tool}`;
  const binaryPath = await realpath(configured).catch(() => null);
  const digest = binaryPath === null ? null : await fileSha256(binaryPath).catch(() => null);
  if (binaryPath === null || digest === null) {
    refuse("the binary cannot be read");
    return null;
  }
  if (!allowed.includes(digest)) {
    refuse("the binary does not match a pinned SHA-256");
    return null;
  }
  const minimumVersion = tool === "opengrep" ? OPENGREP_MIN_VERSION : "8.24.0";
  return { tool, binaryPath, expectedSha256: digest, expectedVersion: minimumVersion, minimumVersion };
}

/** A private copy of the registered rule pack: what was checked is what runs. */
async function stageRules(options: BuiltinOptions, directory: string): Promise<string[] | null> {
  const names = Object.keys(options.rules?.files ?? {}).sort();
  if (names.length === 0) return null;
  const staged: string[] = [];
  for (const name of names) {
    const content = await readFile(join(options.rules!.directory, name)).catch(() => null);
    if (content === null || sha256Hex(content) !== options.rules!.files[name]) return null;
    const path = join(directory, name);
    await writeFile(path, content, { mode: 0o600 });
    staged.push(path);
  }
  return staged;
}

function requestedTools(job: Job): Set<string> {
  const value = optionalString(job.start.parameters, "tools");
  const chosen = value === null ? [...TOOLS] : value.split(",").map((name) => name.trim());
  if (chosen.some((name) => !(TOOLS as readonly string[]).includes(name))) {
    throw new Refusal("no_data", `the parameter tools lists ${TOOLS.join(", ")}`);
  }
  return new Set(chosen);
}

export async function sastModule(job: Job, options: BuiltinOptions): Promise<void> {
  const { parameters, run_id: runId, target_manifest: manifest } = job.start;
  const targetDir = await resolveInput(requiredString(parameters, "target_dir"), "target_dir", "directory");
  const asset = optionalString(parameters, "asset") ?? manifest.target_id;
  const tools = requestedTools(job);
  const results: SastAdapterResult[] = [];
  const staging = await mkdtemp(join(tmpdir(), "redline-rules-"));
  try {
    if (tools.has("gitleaks")) {
      await job.progress("gitleaks", 0, null);
      const pin = await toolPin(job, options, "gitleaks");
      if (pin !== null) results.push(await runGitleaksAdapter({ runId, asset, targetDir, mode: "detect", pin }));
    }
    if (tools.has("opengrep")) {
      await job.progress("opengrep", 0, null);
      const pin = await toolPin(job, options, "opengrep");
      if (pin !== null) {
        const rulesPaths = await stageRules(options, staging);
        if (rulesPaths === null) {
          job.gap("module:opengrep", "not_supported", "the rule pack differs from the registered one");
        } else {
          results.push(await runOpengrepAdapter({ runId, asset, targetDir, rulesPaths, pin }));
        }
      }
    }
  } finally {
    await rm(staging, { recursive: true, force: true });
  }

  let records = {
    findings: results.flatMap((result) => result.findings),
    evidence: results.flatMap((result) => result.evidence),
    coverage: results.flatMap((result) => result.coverage),
  };
  if (tools.has("code_audit")) {
    await job.progress("code-audit", 0, null);
    const { files, unread } = await collectFiles(targetDir, (path) => SOURCE_FILE.test(path), BUILD_OUTPUT);
    // The router decides by privacy_class whether a model may see anything. This
    // provider has no model client, so an independent review is recorded as a gap.
    records = await runCodeAudit({
      runId,
      asset,
      privacyClass: manifest.privacy_class,
      routerPolicy: { zdrAllowlistHosts: [] },
      requireIndependentVerification: true,
      files,
      opengrepLeads: results.flatMap((result) => result.sarifLeads),
      externalFindings: records.findings,
      externalEvidence: records.evidence,
      externalCoverage: records.coverage,
    });
    if (unread > 0) job.gap("module:code_audit", "no_data", `${unread} source files were not read`);
    await job.metric("files_scanned", files.length);
  }
  for (const record of records.evidence) await job.evidence(record);
  for (const finding of records.findings) await job.finding(finding);
  for (const entry of records.coverage) job.coverage(entry);
}
