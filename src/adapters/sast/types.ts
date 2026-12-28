import type { CoverageEntry, EvidenceRecord, Finding, GuaranteeLevel, Severity } from "../../contracts/index";

export interface ToolPin {
  tool: "opengrep" | "gitleaks";
  /** Absolute path to the binary. PATH lookups are never used by default. */
  binaryPath: string;
  /** Expected lowercase hex SHA-256 of the executable binary. */
  expectedSha256: string;
  /** Pinned or expected semantic version string (e.g. "2.2.0" or "8.30.1"). */
  expectedVersion: string;
  /** Minimum allowed semantic version (prevents downgrade attacks). */
  minimumVersion: string;
}

export interface ExecRequest {
  binaryPath: string;
  expectedSha256: string;
  argv: readonly string[];
  cwd: string;
  timeoutMs: number;
  killGraceMs?: number;
  maxOutputBytes?: number;
  env?: Readonly<Record<string, string>>;
  /**
   * Explicit fixed PATH for the child process, built only from absolute
   * directories the caller has vetted. Never inherits the host PATH. Required
   * when the tool shells out to another binary (e.g. gitleaks `git` mode).
   */
  trustedPathDirs?: readonly string[];
}

export interface ExecResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  durationMs: number;
}

export interface CommandRunner {
  run(request: ExecRequest): Promise<ExecResult>;
}

export interface SarifLead {
  ruleId: string;
  message: string;
  severity: Severity;
  file: string;
  startLine: number;
  endLine: number;
  snippet: string;
  cwe: string | null;
}

export interface SastAdapterResult {
  tool: "opengrep" | "gitleaks";
  toolVersion: string;
  findings: Finding[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
  sarifLeads: SarifLead[];
  guaranteeLevel: GuaranteeLevel;
}

export class SastExecutionError extends Error {
  override readonly name = "SastExecutionError";
  constructor(
    readonly code: "invalid_path" | "sha256_mismatch" | "version_mismatch" | "spawn_failed" | "timeout" | "not_supported",
    message: string,
  ) {
    super(message);
  }
}
