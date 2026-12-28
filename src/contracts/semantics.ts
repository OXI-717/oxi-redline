// Rules that JSON Schema cannot express. redline-core enforces the same set,
// and the `semantic` fixtures prove it on both sides.
import { findingIdentity } from "./identity";
import { sanitizeArgv, sanitizeBeforeHash, sanitizeBytes, sha256Hex } from "./sanitize";
import { isDate, parseUtc } from "./time";
import {
  BUILT_IN_CAPABILITIES,
  LEVELS,
  MAX_SLICE_BYTES,
  type BinariesManifest,
  type CapabilityEntry,
  type ContractKind,
  type ContractTypes,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type Message,
  type ProviderDescriptor,
  type RunState,
  type TargetManifest,
} from "./types";

const DAY_NS = 24n * 60n * 60n * 1_000_000_000n;

type Report = (problem: string) => void;

function time(report: Report, field: string, value: string): bigint {
  const parsed = parseUtc(value);
  if (parsed === null) report(`${field} is not a valid UTC timestamp`);
  return parsed ?? 0n;
}

function manifest(value: TargetManifest, report: Report): void {
  time(report, "approved_at", value.ownership_proof.approved_at);
  for (const check of value.ownership_proof.checks) {
    const verified = time(report, "verified_at", check.verified_at);
    const expires = time(report, "expires_at", check.expires_at);
    if (expires <= verified || expires > verified + DAY_NS) {
      report("an ownership check must expire within 24 hours");
    }
  }
  if (time(report, "window_utc.start", value.window_utc.start) >= time(report, "window_utc.end", value.window_utc.end)) {
    report("window_utc must end after it starts");
  }
}

function ordered(value: { created_at: string; updated_at: string }, report: Report): void {
  if (time(report, "created_at", value.created_at) > time(report, "updated_at", value.updated_at)) {
    report("updated_at is before created_at");
  }
}

function finding(value: Finding, report: Report): void {
  const identity = findingIdentity({ ...value, payload: value.normalized_payload });
  if (value.finding_id !== identity.finding_id || value.dedup_key !== identity.dedup_key) {
    report("finding_id or dedup_key does not match the content");
  }
  if (value.reproduced_by !== null) {
    time(report, "reproduced_by.ts", value.reproduced_by.ts);
    if (!value.evidence_ids.includes(value.reproduced_by.evidence_id)) {
      report("the proof must be listed in evidence_ids");
    }
  }
  if (value.refuted_by !== null) time(report, "refuted_by.ts", value.refuted_by.ts);
  ordered(value, report);
}

/** Decoded slice bytes, or null when the base64 is not canonical. */
export function sliceBytes(value: Pick<EvidenceRecord, "slice_encoding" | "verbatim_slice">): Buffer | null {
  if (value.slice_encoding === "utf-8") return Buffer.from(value.verbatim_slice, "utf8");
  const bytes = Buffer.from(value.verbatim_slice, "base64");
  return bytes.toString("base64") === value.verbatim_slice ? bytes : null;
}

function evidence(value: EvidenceRecord, report: Report): void {
  if (!isDate(value.environment_fingerprint.captured_on)) report("captured_on is not a valid date");
  time(report, "captured_at", value.captured_at);
  if (Buffer.byteLength(value.verbatim_slice, "utf8") > MAX_SLICE_BYTES) {
    report("verbatim_slice exceeds 65536 bytes");
  }
  const bytes = sliceBytes(value);
  if (bytes === null) {
    report("verbatim_slice is not canonical base64");
    return;
  }
  if (value.slice_start + bytes.length !== value.slice_end) {
    report("slice_end must equal slice_start plus the slice length");
  }
  // Hashing comes last: the public hash must never cover a secret.
  if (!sanitizeBytes(bytes).equals(bytes)) report("verbatim_slice is not sanitized");
  else if (sha256Hex(bytes) !== value.redacted_sha256) report("redacted_sha256 does not match the slice");
}

export function capabilityBitmap(entries: readonly CapabilityEntry[]): number {
  return entries.reduce((bits, entry) => {
    const position = (BUILT_IN_CAPABILITIES as readonly string[]).indexOf(entry.name);
    return entry.state === "available" && position !== -1 ? bits | (1 << position) : bits;
  }, 0);
}

function message(value: Message, report: Report): void {
  const sameRun = (runId: string) => {
    if (runId !== value.run_id) report("the nested record belongs to another run");
  };
  switch (value.type) {
    case "welcome":
      if (new Set(value.capabilities.map((entry) => entry.name)).size !== value.capabilities.length) {
        report("capabilities must not contain duplicates");
      }
      if (value.capability_bitmap !== capabilityBitmap(value.capabilities)) {
        report("capability_bitmap does not match capabilities");
      }
      return;
    case "run_start":
      manifest(value.target_manifest, report);
      time(report, "deadline_utc", value.deadline_utc);
      if (LEVELS.indexOf(value.level) > LEVELS.indexOf(value.target_manifest.max_level)) {
        report("level exceeds max_level of the manifest");
      }
      // Integers beyond 2^53 mean different values in different readers.
      if (Object.values(value.parameters).some((entry) => Number.isInteger(entry) && !Number.isSafeInteger(entry))) {
        report("an integral parameter is out of range");
      }
      return;
    case "on_evidence":
      sameRun(value.evidence.run_id);
      evidence(value.evidence, report);
      return;
    case "on_finding":
      sameRun(value.finding.run_id);
      finding(value.finding, report);
      return;
    case "on_coverage":
      sameRun(value.coverage.run_id);
      time(report, "ts", value.coverage.ts);
      return;
    default:
      return;
  }
}

function releaseNumbers(text: string): number[] {
  return text.replace(/^v/, "").split(/[-+]/, 1)[0]!.split(".").map(Number);
}

/**
 * A descriptor is stored, shown for approval and started: a secret must not get
 * that far. Problems name the field, never the value.
 */
function descriptor(value: ProviderDescriptor, report: Report): void {
  const refuse = (field: string) => report(`${field} contains a recognizable secret`);
  const { id, name, version, license, exec } = value;
  const texts: [string, string][] = [
    ["id", id],
    ["name", name],
    // Build metadata such as +20260115103000 is not a phone number.
    ["version", version.replaceAll("+", " ")],
    ["license", license],
    ["exec.path", exec.path],
    ...value.required_capabilities.map((entry): [string, string] => ["required_capabilities", entry]),
  ];
  for (const [field, text] of texts) if (sanitizeBeforeHash(text) !== text) refuse(field);
  if (sanitizeArgv(exec.args).some((argument, index) => argument !== exec.args[index])) refuse("exec.args");
}

/** Negative when `left` is older than `right`. Suffixes are ignored. */
export function compareReleases(left: string, right: string): number {
  const [a, b] = [releaseNumbers(left), releaseNumbers(right)];
  for (let index = 0; index < 3; index += 1) {
    const difference = (a[index] ?? 0) - (b[index] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

function binaries(value: BinariesManifest, report: Report): void {
  time(report, "generated_at", value.generated_at);
  if (!value.workflow_identity.endsWith(`refs/tags/${value.release}`)) {
    report("workflow_identity belongs to another release");
  }
  if (compareReleases(value.minimum_version, value.release) > 0) report("minimum_version is above the release");
  const keys = new Set(value.artifacts.map((artifact) => `${artifact.name} ${artifact.target}`));
  const files = new Set(value.artifacts.map((artifact) => artifact.file));
  if (keys.size !== value.artifacts.length || files.size !== value.artifacts.length) {
    report("artifacts must not contain duplicates");
  }
}

const CHECKS: { [Kind in ContractKind]: (value: ContractTypes[Kind], report: Report) => void } = {
  "target-manifest": manifest,
  "run-state": (value: RunState, report) => ordered(value, report),
  finding,
  "evidence-record": evidence,
  "coverage-ledger": (value: CoverageEntry, report) => void time(report, "ts", value.ts),
  "provider-protocol": message,
  "provider-descriptor": descriptor,
  "binaries-manifest": binaries,
};

/** Runs the semantic rules on a value that already passed its schema. */
export function semanticProblems<Kind extends ContractKind>(kind: Kind, value: ContractTypes[Kind]): string[] {
  const problems: string[] = [];
  CHECKS[kind](value, (problem) => problems.push(problem));
  return problems;
}
