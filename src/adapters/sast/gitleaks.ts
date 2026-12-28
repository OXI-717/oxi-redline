import { constants } from "node:fs";
import { access, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import {
  SCHEMA_VERSION,
  findingIdentity,
  nowUtc,
  parseContract,
  parseJson,
  prepareEvidence,
  sanitizeArgv,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
} from "../../contracts/index";
import { SafeArgvRunner, verifyMinimumSemver } from "./exec";
import { GitHistoryError, stageGitHistory } from "./git-history";
import { coverageRelevantSkips, createEmptyWorkspace, createIsolatedCopy, type IsolatedWorkspace } from "./isolation";
import { SastExecutionError, type CommandRunner, type ExecResult, type SastAdapterResult, type ToolPin } from "./types";

export const GITLEAKS_MIN_VERSION = "8.24.0";
export const GITLEAKS_DEFAULT_TIMEOUT_MS = 60_000;

/** Fixed candidate locations for a trusted `git` binary (never a PATH lookup). */
const TRUSTED_GIT_CANDIDATES = ["/usr/bin/git", "/usr/local/bin/git", "/bin/git"] as const;

/**
 * Repo-controlled scanner-suppression files that are never staged into the
 * isolated scan copy: gitleaks honors `.gitleaksignore` fingerprints from the
 * scanned source, and `.gitattributes` can mark every file `-diff` so git
 * mode sees no text at all.
 */
const GITLEAKS_EXCLUDED_FILES = [".gitleaksignore", ".gitattributes", ".gitleaks.toml"] as const;

/**
 * Trusted gitleaks ruleset staged OUTSIDE every scanned target so a repository
 * can never weaken secret detection through its own `.gitleaks.toml` (e.g. an
 * allowlist of `.*`). Extends the FULL default ruleset: without
 * `[extend] useDefault = true` a custom config silently drops every default
 * rule (Stripe, Google, npm, `gho_`, generic api keys, …).
 */
const TRUSTED_GITLEAKS_CONFIG_TOML = `title = "OXI Redline trusted gitleaks ruleset"

# Keep the complete built-in ruleset active in addition to the rules below.
[extend]
useDefault = true

# Rules staged by the adapter from a constant string; the scanned repository
# has no way to influence, replace, or allowlist them.

[[rules]]
id = "oxi-redline-github-pat"
description = "GitHub Personal Access Token (classic)"
regex = '''\\bghp_[0-9a-zA-Z]{36}\\b'''
keywords = ["ghp_"]
tags = ["secret", "github"]

[[rules]]
id = "oxi-redline-github-fine-grained-pat"
description = "GitHub fine-grained personal access token"
regex = '''\\bgithub_pat_[0-9A-Za-z_]{59,255}\\b'''
keywords = ["github_pat_"]
tags = ["secret", "github"]

[[rules]]
id = "oxi-redline-gitlab-pat"
description = "GitLab personal access token"
regex = '''\\bglpat-[0-9a-zA-Z\\-]{20,64}\\b'''
keywords = ["glpat-"]
tags = ["secret", "gitlab"]

[[rules]]
id = "oxi-redline-aws-access-key"
description = "AWS access key identifier"
regex = '''\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b'''
keywords = ["AKIA", "ASIA"]
tags = ["secret", "aws"]

[[rules]]
id = "oxi-redline-slack-token"
description = "Slack bot/user/workspace token"
regex = '''\\bxox[baprs]-[0-9a-zA-Z-]{10,250}\\b'''
keywords = ["xox"]
tags = ["secret", "slack"]

[[rules]]
id = "oxi-redline-private-key"
description = "Private key material in source"
regex = '''-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----'''
keywords = ["PRIVATE KEY"]
tags = ["secret", "key"]

[[rules]]
id = "oxi-redline-generic-api-key"
description = "High-entropy generic API key or token assignment"
regex = '''(?i)(?:api[_-]?key|apikey|secret|token|passwd|password)["']?\\s*(?:[:=]|=>)\\s*["']([0-9a-zA-Z_\\-]{24,64})["']'''
entropy = 3.7
secretGroup = 1
keywords = ["api_key", "apikey", "secret", "token", "passwd", "password"]
tags = ["secret", "generic"]
`;

export interface GitleaksOptions {
  runId: string;
  asset: string;
  targetDir: string;
  mode: "detect" | "git";
  pin: ToolPin;
  /** Optional git log range for mode === "git" (e.g. "origin/main..HEAD"). */
  logOpts?: string;
  /**
   * Operator-supplied config path override. Must resolve OUTSIDE the target
   * directory; a config inside the scanned tree is refused (fail-closed).
   */
  configPath?: string;
  timeoutMs?: number;
  targetRevision?: string | null;
  capturedAt?: string;
  guaranteeLevel?: GuaranteeLevel;
  runner?: CommandRunner;
}

export interface SanitizedGitleaksMatch {
  ruleId: string;
  description: string;
  file: string;
  startLine: number;
  endLine: number;
  commit: string | null;
  redactedSnippet: string;
}

const SAFE_LOG_OPTS = /^[A-Za-z0-9._/^~:-]+$/;

export interface GitleaksTrustedPaths {
  /** Trusted ruleset file, always outside the scanned target. */
  configPath: string;
  /** Empty directory so the target's `.gitleaksignore` is never consulted. */
  ignoreDirPath: string;
  cleanup(): Promise<void>;
}

/**
 * Stages the trusted gitleaks config and an empty ignore directory in a fresh
 * temp dir outside every scanned target.
 */
export async function stageTrustedGitleaksPaths(): Promise<GitleaksTrustedPaths> {
  const staging = await mkdtemp(join(tmpdir(), "redline-gitleaks-trusted-"));
  let ok = false;
  try {
    const configPath = join(staging, "trusted-rules.toml");
    await writeFile(configPath, TRUSTED_GITLEAKS_CONFIG_TOML, { mode: 0o600 });
    const ignoreDirPath = join(staging, "empty-ignore");
    await mkdir(ignoreDirPath, { mode: 0o700 });
    ok = true;
    return {
      configPath,
      ignoreDirPath,
      async cleanup(): Promise<void> {
        await rm(staging, { recursive: true, force: true });
      },
    };
  } finally {
    if (!ok) {
      await rm(staging, { recursive: true, force: true });
    }
  }
}

/** Resolves a fixed, trusted `git` binary without consulting the host PATH. */
export async function findTrustedGitBinary(): Promise<string | null> {
  for (const candidate of TRUSTED_GIT_CANDIDATES) {
    try {
      await access(candidate, constants.X_OK);
      return candidate;
    } catch {
      // try next fixed candidate
    }
  }
  return null;
}

export function buildGitleaksArgv(
  options: Pick<GitleaksOptions, "mode" | "targetDir" | "logOpts">,
  trusted: Pick<GitleaksTrustedPaths, "configPath" | "ignoreDirPath">,
): string[] {
  const argv: string[] = [options.mode];
  // Always scan under OUR trusted ruleset: the repository's own
  // .gitleaks.toml (allowlists!) must never disable secret detection.
  argv.push("--config", trusted.configPath);
  if (options.mode === "git" && options.logOpts) {
    if (!SAFE_LOG_OPTS.test(options.logOpts) || options.logOpts.startsWith("-")) {
      throw new SastExecutionError("invalid_path", "gitleaks logOpts contains disallowed characters");
    }
    argv.push("--log-opts", options.logOpts);
  }
  argv.push("--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--exit-code", "1");
  // The scanned repository must not suppress findings either through
  // "gitleaks:allow" comments or through a .gitleaksignore file: comments are
  // ignored and the ignore path is redirected to an empty directory.
  argv.push("--ignore-gitleaks-allow", "--gitleaks-ignore-path", trusted.ignoreDirPath);
  if (options.mode === "detect") {
    // Directory scan without git history.
    argv.push("--no-git");
  }
  // Scan "." with cwd = the scan root, so every reported File path is
  // relative and the host's absolute target path never leaks into findings.
  argv.push(".");
  return argv;
}

/**
 * Parses Gitleaks JSON output via `parseJson` and IMMEDIATELY scrubs raw `Secret`,
 * `Match`, and `Line` fields with `sanitizeBeforeHash` and explicit token replacement
 * BEFORE any EvidenceRecord or Finding is constructed.
 */
export function parseAndSanitizeGitleaksOutput(rawJson: string): SanitizedGitleaksMatch[] {
  const trimmed = rawJson.trim();
  if (trimmed === "" || trimmed === "null" || trimmed === "[]") {
    return [];
  }
  const parsed = parseJson(trimmed);
  if (!Array.isArray(parsed)) {
    throw new Error("Gitleaks JSON report must be an array");
  }

  const matches: SanitizedGitleaksMatch[] = [];
  for (const item of parsed as unknown[]) {
    if (typeof item !== "object" || item === null) continue;
    const rec = item as Record<string, unknown>;
    const ruleId = sanitizeBeforeHash(typeof rec.RuleID === "string" ? rec.RuleID : "generic-secret");
    const description = sanitizeBeforeHash(typeof rec.Description === "string" ? rec.Description : ruleId);
    // Scans run with cwd = target and source ".", so File is relative already;
    // normalize a possible "./" prefix defensively.
    const file = sanitizeBeforeHash(typeof rec.File === "string" ? rec.File.replace(/^\.\//, "") : "unknown");
    const startLine = typeof rec.StartLine === "number" && rec.StartLine >= 1 ? Math.floor(rec.StartLine) : 1;
    const endLine = typeof rec.EndLine === "number" && rec.EndLine >= startLine ? Math.floor(rec.EndLine) : startLine;
    const commit = typeof rec.Commit === "string" && rec.Commit.length > 0 ? sanitizeBeforeHash(rec.Commit) : null;

    // Never retain the raw secret value even if Gitleaks was invoked without --redact.
    const rawSecret = typeof rec.Secret === "string" ? rec.Secret : "";
    let rawLine = typeof rec.Match === "string" ? rec.Match : "";
    if (rawSecret.length > 0 && rawLine.includes(rawSecret)) {
      rawLine = rawLine.split(rawSecret).join("[REDACTED:secret]");
    }
    const redactedSnippet = sanitizeBeforeHash(rawLine || "[REDACTED:secret]");

    matches.push({
      ruleId,
      description,
      file,
      startLine,
      endLine,
      commit,
      redactedSnippet,
    });
  }

  return matches;
}

function makeEvidence(
  options: GitleaksOptions,
  toolVersion: string,
  argv: readonly string[],
  sanitizedText: string,
  capturedAt: string,
): EvidenceRecord {
  const slice = prepareEvidence(sanitizedText);
  const idSeed = `${options.runId}\ngitleaks\n${slice.redacted_sha256}\n${argv.join("\0")}`;
  return parseContract("evidence-record", {
    schema_version: SCHEMA_VERSION,
    evidence_id: `evd_${sha256Hex(idSeed).slice(0, 24)}`,
    run_id: options.runId,
    source_tool: "gitleaks",
    source_version: toolVersion,
    environment_fingerprint: {
      tool_semver: toolVersion,
      target_revision: options.targetRevision ?? null,
      template_sha256: null,
      captured_on: capturedAt.slice(0, 10),
    },
    command_argv_sanitized: sanitizeArgv(argv),
    slice_encoding: slice.slice_encoding,
    verbatim_slice: slice.verbatim_slice,
    slice_start: slice.slice_start,
    slice_end: slice.slice_end,
    full_artifact_ref: null,
    redacted_sha256: slice.redacted_sha256,
    raw_sha256: slice.raw_sha256,
    captured_at: capturedAt,
  });
}

function makeCoverage(
  options: GitleaksOptions,
  status: CoverageEntry["status"],
  reason: string | null,
  evidenceId: string | null,
  capturedAt: string,
): CoverageEntry {
  return parseContract("coverage-ledger", {
    schema_version: SCHEMA_VERSION,
    run_id: options.runId,
    source: "gitleaks",
    coverage_ref: `module:gitleaks-${options.mode}`,
    status,
    llm_status: null,
    guarantee_level: options.guaranteeLevel ?? "local-read-only",
    reason: status === "pass" ? null : sanitizeField(reason ?? `gitleaks ended with ${status}`, 2048),
    ts: capturedAt,
    evidence_id: evidenceId,
  });
}

export async function runGitleaksAdapter(options: GitleaksOptions): Promise<SastAdapterResult> {
  const capturedAt = options.capturedAt ?? nowUtc();
  const runner = options.runner ?? new SafeArgvRunner();
  const timeoutMs = options.timeoutMs ?? GITLEAKS_DEFAULT_TIMEOUT_MS;

  // Resolve the target once; the actual scan runs on an isolated copy so the
  // repository cannot suppress findings through .gitleaksignore or
  // .gitattributes, and so every reported path stays relative.
  const canonicalTarget = resolve(options.targetDir);

  // An operator config inside the scanned tree would let the repository
  // control its own rules: refuse it up front (fail-closed).
  if (options.configPath) {
    const resolvedConfig = resolve(options.configPath);
    if (!isAbsolute(resolvedConfig)) {
      return gitleaksFailure(options, "no_data", "gitleaks configPath must be an absolute path", null, capturedAt);
    }
    if (resolvedConfig === canonicalTarget || resolvedConfig.startsWith(`${canonicalTarget}${sep}`)) {
      return gitleaksFailure(
        options,
        "no_data",
        "gitleaks configPath is inside the scanned target; a repository must not control its own secret-scanning rules",
        null,
        capturedAt,
      );
    }
  }

  // git mode shells out to `git` through the child PATH: resolve a fixed
  // trusted binary and build the child PATH only from its directory.
  let trustedGit: string | null = null;
  if (options.mode === "git") {
    trustedGit = await findTrustedGitBinary();
    if (trustedGit === null) {
      return gitleaksFailure(
        options,
        "no_data",
        "gitleaks git mode requires a trusted git binary; none of the fixed candidate paths was executable",
        null,
        capturedAt,
      );
    }
  }
  const trustedPathDirs = trustedGit === null ? undefined : [dirname(trustedGit)];

  // git mode reads history only: the scan root holds a staged object database
  // and nothing else. detect mode scans an isolated copy of the tree without
  // .gitleaksignore/.gitattributes/.gitleaks.toml. Credential-looking files
  // (.env, keys) and build outputs ARE staged — finding secrets in them is the
  // point.
  let workspace: IsolatedWorkspace | null = null;
  let historyGaps: string[] = [];
  try {
    if (trustedGit === null) {
      workspace = await createIsolatedCopy(options.targetDir, {
        excludeFiles: GITLEAKS_EXCLUDED_FILES,
        skipSensitiveFiles: false,
        excludeBuildOutputs: false,
      });
    } else {
      workspace = await createEmptyWorkspace();
      const history = await stageGitHistory({ target: options.targetDir, destination: workspace.rootDir, gitBinary: trustedGit });
      historyGaps = history.gaps;
    }
  } catch (error) {
    await workspace?.cleanup();
    return gitleaksFailure(
      options,
      "no_data",
      // Raw filesystem errors from the history walk carry host paths.
      `gitleaks scan copy could not be staged: ${
        trustedGit !== null && !(error instanceof GitHistoryError)
          ? `filesystem error ${(error as NodeJS.ErrnoException).code ?? "while reading the repository"}`
          : error instanceof Error
            ? error.message
            : "isolation failed"
      }`,
      null,
      capturedAt,
    );
  }

  const trusted = await stageTrustedGitleaksPaths();
  const effectiveConfig = options.configPath ?? trusted.configPath;

  try {
    return await runGitleaksWithTrustedPaths(
      options,
      runner,
      trusted,
      effectiveConfig,
      trustedPathDirs,
      workspace,
      historyGaps,
      capturedAt,
      timeoutMs,
    );
  } finally {
    await trusted.cleanup();
    await workspace.cleanup();
  }
}

async function runGitleaksWithTrustedPaths(
  options: GitleaksOptions,
  runner: CommandRunner,
  trusted: GitleaksTrustedPaths,
  effectiveConfig: string,
  trustedPathDirs: readonly string[] | undefined,
  workspace: IsolatedWorkspace,
  historyGaps: readonly string[],
  capturedAt: string,
  timeoutMs: number,
): Promise<SastAdapterResult> {
  const scanRoot = workspace.rootDir;
  let actualVersion = options.pin.expectedVersion;
  try {
    const verRes = await runner.run({
      binaryPath: options.pin.binaryPath,
      expectedSha256: options.pin.expectedSha256,
      argv: ["version"],
      cwd: scanRoot,
      timeoutMs: Math.min(timeoutMs, 10_000),
    });
    if (verRes.timedOut || verRes.exitCode !== 0) {
      return gitleaksFailure(options, "no_data", verRes.timedOut ? "gitleaks version timed out" : `gitleaks version exited with code ${verRes.exitCode ?? "signal"}`, null, capturedAt);
    }
    const verMatch = /(\d+\.\d+\.\d+)/.exec(verRes.stdout.trim() || verRes.stderr.trim());
    actualVersion = verMatch?.[1] ?? verRes.stdout.trim();
    verifyMinimumSemver(actualVersion, options.pin.minimumVersion || GITLEAKS_MIN_VERSION, "gitleaks");
  } catch (error) {
    const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
    const reason = error instanceof Error ? error.message : "gitleaks preflight failed";
    return gitleaksFailure(options, status, reason, null, capturedAt);
  }

  let argv: string[];
  try {
    argv = buildGitleaksArgv(
      { mode: options.mode, targetDir: scanRoot, logOpts: options.logOpts },
      { configPath: effectiveConfig, ignoreDirPath: trusted.ignoreDirPath },
    );
  } catch (error) {
    return gitleaksFailure(options, "no_data", error instanceof Error ? error.message : "invalid gitleaks arguments", null, capturedAt);
  }

  let res: ExecResult;
  try {
    res = await runner.run({
      binaryPath: options.pin.binaryPath,
      expectedSha256: options.pin.expectedSha256,
      argv,
      cwd: scanRoot,
      timeoutMs,
      trustedPathDirs,
    });
  } catch (error) {
    const status = error instanceof SastExecutionError && error.code === "not_supported" ? "not_supported" : "no_data";
    return gitleaksFailure(
      options,
      status,
      error instanceof Error ? error.message : "gitleaks execution failed",
      null,
      capturedAt,
    );
  }

  if (res.timedOut) {
    return gitleaksFailure(options, "no_data", `gitleaks exceeded hard timeout of ${timeoutMs}ms`, null, capturedAt);
  }

  if (res.exitCode !== 0 && res.exitCode !== 1) {
    return gitleaksFailure(options, "no_data", `gitleaks failed with exit code ${res.exitCode ?? "signal"}: ${sanitizeField(res.stderr, 256)}`, null, capturedAt);
  }

  // A clean gitleaks run always writes a JSON array (at minimum "[]") to
  // --report-path -. Empty stdout means the tool died before producing a
  // report — e.g. git mode on a host where git cannot be executed. Exit code
  // 1 with no report must never be read as "zero leaks".
  if (res.stdout.trim() === "") {
    return gitleaksFailure(options, "no_data", `gitleaks produced no JSON report on stdout (exit code ${res.exitCode ?? "signal"}): ${sanitizeField(res.stderr, 256)}`, null, capturedAt);
  }

  let matches: SanitizedGitleaksMatch[];
  try {
    matches = parseAndSanitizeGitleaksOutput(res.stdout);
  } catch (error) {
    return gitleaksFailure(options, "no_data", `gitleaks output could not be parsed: ${error instanceof Error ? error.message : "invalid JSON"}`, null, capturedAt);
  }

  // Normalize host-specific argv values before recording evidence: the scan
  // root, the trusted config and the ignore dir are all machine-local.
  const sanitizedCommandArgv = argv.map((arg) => {
    if (arg === scanRoot) return "<scan-root>";
    if (arg === effectiveConfig) return "<trusted-gitleaks-config>";
    if (arg === trusted.ignoreDirPath) return "<empty-gitleaks-ignore-dir>";
    return arg;
  });
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  const seenEvidence = new Set<string>();

  for (const match of matches) {
    // Sanitized text ONLY — raw secrets are never passed to prepareEvidence or findingIdentity.
    const safeEvidenceBody = [
      `rule: ${match.ruleId}`,
      `description: ${match.description}`,
      `file: ${match.file}:${match.startLine}-${match.endLine}`,
      match.commit ? `commit: ${match.commit}` : null,
      `redacted_match: ${match.redactedSnippet}`,
    ]
      .filter((line): line is string => line !== null)
      .join("\n");

    const evd = makeEvidence(options, actualVersion, sanitizedCommandArgv, safeEvidenceBody, capturedAt);
    if (!seenEvidence.has(evd.evidence_id)) {
      seenEvidence.add(evd.evidence_id);
      evidence.push(evd);
    }

    const attackClass = `sast/secret-${match.ruleId.toLowerCase().replace(/[^a-z0-9._/-]+/g, "-")}`.slice(0, 128);
    const identity = findingIdentity({
      attack_class: attackClass,
      asset: options.asset,
      location: `${match.file}:${match.startLine}`,
      payload: `${match.ruleId}: ${match.redactedSnippet}`,
    });

    const finding = parseContract("finding", {
      schema_version: SCHEMA_VERSION,
      finding_id: identity.finding_id,
      dedup_key: identity.dedup_key,
      run_id: options.runId,
      attack_class: identity.attack_class,
      asset: identity.asset,
      location: identity.location,
      normalized_payload: identity.normalized_payload,
      title: sanitizeField(`Secret detected by Gitleaks (${match.ruleId}) in ${match.file}`, 256),
      severity: "critical",
      status: "candidate",
      reproduced_by: null,
      refuted_by: null,
      evidence_ids: [evd.evidence_id],
      remediation:
        "Revoke and rotate the leaked credential immediately, remove it from source and Git history, and load secrets exclusively from a secret manager.",
      regression_test_ref: null,
      created_at: capturedAt,
      updated_at: capturedAt,
    });
    findings.push(finding);
  }

  // Isolation honesty: source files and history that were never staged (size
  // cap, file count cap, symlinks, shallow clone) were never scanned.
  const unstagedSources = coverageRelevantSkips(workspace.skippedEntries);
  const coverageProblems: string[] = [...historyGaps];
  if (unstagedSources.length > 0) {
    const listed = unstagedSources
      .slice(0, 25)
      .map((s) => `${s.path} (${s.reason})`)
      .join("; ");
    coverageProblems.push(
      `${unstagedSources.length} source file(s) were not staged for scanning: ${listed}${unstagedSources.length > 25 ? "; …" : ""}`,
    );
  }

  return {
    tool: "gitleaks",
    toolVersion: actualVersion,
    findings,
    evidence,
    coverage: [
      makeCoverage(
        options,
        coverageProblems.length > 0 ? "no_data" : findings.length > 0 ? "fail" : "pass",
        coverageProblems.length > 0
          ? `gitleaks run did not scan the full target: ${coverageProblems.join("; ")}`
          : findings.length > 0
            ? `gitleaks found ${findings.length} credential leak(s)`
            : null,
        evidence[0]?.evidence_id ?? null,
        capturedAt,
      ),
    ],
    sarifLeads: [],
    guaranteeLevel: options.guaranteeLevel ?? "local-read-only",
  };
}

function gitleaksFailure(
  options: GitleaksOptions,
  status: CoverageEntry["status"],
  reason: string,
  evidenceId: string | null,
  capturedAt: string,
): SastAdapterResult {
  return {
    tool: "gitleaks",
    toolVersion: options.pin.expectedVersion,
    findings: [],
    evidence: [],
    coverage: [makeCoverage(options, status, reason, evidenceId, capturedAt)],
    sarifLeads: [],
    guaranteeLevel: options.guaranteeLevel ?? "local-read-only",
  };
}
