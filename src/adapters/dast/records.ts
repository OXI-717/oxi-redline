// Builders shared by the DAST adapters and the deterministic HTTP probes.
// Every text field passes through the shared sanitizer and every record is
// validated against schemas/v1 before it leaves this module.
import {
  SCHEMA_VERSION,
  findingIdentity,
  nowUtc,
  parseContract,
  prepareEvidence,
  sanitizeArgv,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
  type Severity,
} from "../../contracts/index";
import { DastAdapterError } from "./types";

const MAX_ARGV_ENTRIES = 256;
const MAX_ARGUMENT_CHARACTERS = 4096;

export interface EvidenceBuildInput {
  runId: string;
  sourceTool: string;
  sourceVersion: string;
  toolSemver: string;
  argv: readonly string[];
  raw: string | Uint8Array;
  capturedAt: string;
  capturedOn?: string;
  targetRevision?: string | null;
  templateSha256?: string | null;
  artifact?: { path: string; sha256: string; bytes: number } | null;
  evidenceId?: string;
  /** Extra tool-specific redaction. `raw_sha256` still covers the unredacted input. */
  redact?: (raw: string) => string;
  /** Credential values the run used. They are removed before the shared sanitizer runs. */
  secrets?: readonly string[];
}

const SECRET_MARKER = "[REDACTED:role-credential]";
const HEADER_FLAGS = new Set(["-H", "--header"]);

/** Values of role headers plus the credential parts a tool may print on their own. */
export function headerSecrets(headers: readonly Record<string, string>[]): string[] {
  const secrets = new Set<string>();
  for (const [name, value] of headers.flatMap((entry) => Object.entries(entry))) {
    secrets.add(value);
    const parts: string[] = [];
    const scheme = /^(?:bearer|basic|token|apikey)\s+(.+)$/i.exec(value.trim());
    if (scheme !== null) parts.push(scheme[1]!);
    if (name.toLowerCase() === "cookie") {
      for (const pair of value.split(";")) parts.push(pair.slice(pair.indexOf("=") + 1).trim());
    }
    for (const part of parts) if (part.length >= 6) secrets.add(part);
  }
  return [...secrets];
}

/** Removes each secret in its plain, JSON-escaped, URL-encoded and base64 spellings. */
export function scrubSecrets(text: string, secrets: readonly string[]): string {
  const spellings = new Set<string>();
  for (const secret of secrets) {
    if (secret === "") continue;
    spellings.add(secret);
    spellings.add(JSON.stringify(secret).slice(1, -1));
    spellings.add(encodeURIComponent(secret));
    if (secret.length >= 6) spellings.add(Buffer.from(secret, "utf8").toString("base64"));
  }
  let scrubbed = text;
  for (const spelling of [...spellings].sort((left, right) => right.length - left.length)) {
    scrubbed = scrubbed.replaceAll(spelling, SECRET_MARKER);
  }
  return scrubbed;
}

/** A header argument keeps its name only: any header may carry a credential. */
function dropHeaderValues(argv: readonly string[]): string[] {
  const keepName = (header: string): string => `${header.split(":", 1)[0]}: [REDACTED:header]`;
  return argv.map((argument, index) => {
    if (index > 0 && HEADER_FLAGS.has(argv[index - 1]!)) return keepName(argument);
    const inline = /^(--header=|-H=?)(.*:.*)$/s.exec(argument);
    return inline === null ? argument : `${inline[1]}${keepName(inline[2]!)}`;
  });
}

/**
 * Sanitizes the artifact before hashing the public slice. `raw_sha256` covers
 * the original bytes and is local integrity metadata only.
 */
export function buildEvidenceRecord(input: EvidenceBuildInput): EvidenceRecord {
  const original = typeof input.raw === "string" ? Buffer.from(input.raw, "utf8") : Buffer.from(input.raw);
  const rawSha256 = sha256Hex(original);
  let prepared: string | Uint8Array = input.raw;
  if (input.redact !== undefined) {
    if (typeof input.raw !== "string") {
      throw new DastAdapterError("invalid_option", "tool-specific redaction requires text output");
    }
    prepared = input.redact(input.raw);
  }
  const secrets = input.secrets ?? [];
  if (secrets.length > 0) {
    const text = typeof prepared === "string" ? prepared : Buffer.from(prepared).toString("utf8");
    prepared = scrubSecrets(text, secrets);
  }
  const slice = prepareEvidence(prepared);
  const argv = sanitizeArgv(dropHeaderValues(input.argv).map((argument) => scrubSecrets(argument, secrets))).map(
    (argument) => sanitizeField(argument, MAX_ARGUMENT_CHARACTERS),
  );
  if (argv.length > MAX_ARGV_ENTRIES) {
    throw new DastAdapterError("invalid_option", `argv must not exceed ${MAX_ARGV_ENTRIES} entries`);
  }
  const evidenceId =
    input.evidenceId ??
    `evd_${sha256Hex(
      `${input.runId}\n${input.sourceTool}\n${slice.redacted_sha256}\n${slice.slice_start}:${slice.slice_end}`,
    ).slice(0, 24)}`;
  const capturedOn = input.capturedOn ?? input.capturedAt.slice(0, 10);
  const record: EvidenceRecord = {
    schema_version: SCHEMA_VERSION,
    evidence_id: evidenceId,
    run_id: input.runId,
    source_tool: input.sourceTool,
    source_version: sanitizeField(input.sourceVersion, 64),
    environment_fingerprint: {
      tool_semver: input.toolSemver,
      target_revision: input.targetRevision == null ? null : sanitizeField(input.targetRevision, 128),
      template_sha256: input.templateSha256 ?? null,
      captured_on: capturedOn,
    },
    command_argv_sanitized: argv,
    slice_encoding: slice.slice_encoding,
    verbatim_slice: slice.verbatim_slice,
    slice_start: slice.slice_start,
    slice_end: slice.slice_end,
    full_artifact_ref: input.artifact ?? null,
    redacted_sha256: slice.redacted_sha256,
    raw_sha256: rawSha256,
    captured_at: input.capturedAt,
  };
  return parseContract("evidence-record", record);
}

export function normalizeAttackClass(value: string): string {
  const normalized = value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .slice(0, 128);
  return normalized === "" ? "unknown" : normalized;
}

export interface FindingBuildInput {
  runId: string;
  attackClass: string;
  asset: string;
  location: string;
  payload: string;
  title: string;
  severity: Severity;
  evidenceIds?: readonly string[];
  remediation?: string | null;
  regressionTestRef?: string | null;
  createdAt?: string;
  updatedAt?: string;
}

/** Always produces a candidate: only the deterministic re-executor sets `reproduced`. */
export function buildFinding(input: FindingBuildInput): Finding {
  const identity = findingIdentity({
    attack_class: normalizeAttackClass(input.attackClass),
    asset: sanitizeField(input.asset, 512),
    location: sanitizeField(input.location.replace(/[\r\n]+/g, " "), 4096),
    payload: sanitizeField(input.payload.replace(/\r\n?/g, "\n"), 8192),
  });
  const createdAt = input.createdAt ?? nowUtc();
  const updatedAt = input.updatedAt ?? createdAt;
  const title = sanitizeField(input.title.trim(), 256) || identity.attack_class;
  const remediation =
    input.remediation == null ? null : sanitizeField(input.remediation, 16_384) || null;
  const regressionTestRef =
    input.regressionTestRef == null ? null : sanitizeField(input.regressionTestRef, 1024) || null;
  const finding: Finding = {
    schema_version: SCHEMA_VERSION,
    finding_id: identity.finding_id,
    dedup_key: identity.dedup_key,
    run_id: input.runId,
    attack_class: identity.attack_class,
    asset: identity.asset,
    location: identity.location,
    normalized_payload: identity.normalized_payload,
    title,
    severity: input.severity,
    status: "candidate",
    reproduced_by: null,
    refuted_by: null,
    evidence_ids: [...new Set(input.evidenceIds ?? [])],
    remediation,
    regression_test_ref: regressionTestRef,
    created_at: createdAt,
    updated_at: updatedAt,
  };
  return parseContract("finding", finding);
}

export interface CoverageBuildInput {
  runId: string;
  source: string;
  coverageRef: string;
  status: CoverageStatus;
  reason?: string | null;
  evidenceId?: string | null;
  guaranteeLevel?: GuaranteeLevel;
  ts?: string;
}

/** Anything that is not a pass must carry a reason; no model takes part here. */
export function buildCoverageEntry(input: CoverageBuildInput): CoverageEntry {
  const reason =
    input.reason == null ? null : sanitizeField(input.reason.replace(/[\r\n]+/g, " "), 2048) || null;
  if (input.status !== "pass" && reason === null) {
    throw new DastAdapterError("invalid_option", "coverage that is not a pass needs a reason");
  }
  const coverageRef = sanitizeField(input.coverageRef.replace(/[\r\n]+/g, " "), 2048);
  if (!/^(file|route|host|module):[^\r\n]+$/.test(coverageRef)) {
    throw new DastAdapterError(
      "invalid_option",
      "coverage_ref must start with file:, route:, host: or module:",
    );
  }
  const entry: CoverageEntry = {
    schema_version: SCHEMA_VERSION,
    run_id: input.runId,
    source: sanitizeField(input.source, 64),
    coverage_ref: coverageRef,
    status: input.status,
    llm_status: null,
    // No sandbox starts these tools, so a caller has to claim a level explicitly.
    guarantee_level: input.guaranteeLevel ?? "none",
    reason,
    ts: input.ts ?? nowUtc(),
    evidence_id: input.evidenceId ?? null,
  };
  return parseContract("coverage-ledger", entry);
}

/** Unique route reference from a method and a path without query or credentials. */
export function routeRef(method: string, path: string): string {
  const cleanPath = path.split("?", 1)[0] ?? "/";
  return `route:${method.toUpperCase()} ${cleanPath}`;
}

export function hostRef(hostname: string): string {
  return `host:${hostname.toLowerCase()}`;
}
