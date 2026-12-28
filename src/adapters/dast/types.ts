import type { CoverageEntry, EvidenceRecord, Finding, GuaranteeLevel } from "../../contracts/index";

export type DastTool = "katana" | "httpx" | "nuclei" | "schemathesis" | "playwright";
export type DastOutputFormat = "json" | "ndjson";

export type DastErrorCode =
  | "proxy_required"
  | "invalid_proxy"
  | "invalid_option"
  | "pin_mismatch"
  | "unsafe_openapi_ref"
  | "parse_failed"
  | "process_failed"
  | "timeout"
  | "output_too_large"
  | "not_supported";

export class DastAdapterError extends Error {
  override readonly name: string = "DastAdapterError";
  constructor(
    readonly code: DastErrorCode,
    message: string,
  ) {
    super(message);
  }
}

export interface DastCommand {
  tool: DastTool;
  /** Full argument vector: argv[0] is an absolute executable path. Never passed through a shell. */
  argv: string[];
  /** Closed environment for the child: proxy variables and explicitly allowed variables only. */
  env: Record<string, string>;
  proxyUrl: string;
  outputFormat: DastOutputFormat;
  /** SHA-256 of pinned templates or a capture script, when the tool uses one. */
  templateSha256: string | null;
}

export interface DastExecutionOptions {
  cwd?: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  signal?: AbortSignal;
}

export interface DastExecutionResult {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  /** Sanitized and bounded. */
  stderr: string;
}

export interface DastEvidenceOptions {
  runId: string;
  tool: DastTool;
  /** Semver reported by the scanner binary. */
  toolVersion: string;
  argv: readonly string[];
  rawOutput: string | Uint8Array;
  capturedAt?: string;
  targetRevision?: string | null;
  templateSha256?: string | null;
  artifact?: { path: string; sha256: string; bytes: number } | null;
  evidenceId?: string;
  guaranteeLevel?: GuaranteeLevel;
  clock?: () => string;
  /** Extra tool-specific redaction applied before the shared sanitizer. */
  redact?: (raw: string) => string;
}

export interface DastConversionOptions extends DastEvidenceOptions {
  /** Target URLs that were in scope; used for honest coverage entries. */
  targets?: readonly string[];
  /** Exit code of the scanner process, when known. */
  exitCode?: number | null;
  /** Test-role label when one output belongs to a single role. */
  role?: string;
}

export interface DastConversionResult {
  findings: Finding[];
  evidence: EvidenceRecord;
  coverage: CoverageEntry[];
}
