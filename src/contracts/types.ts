// TypeScript mirror of schemas/v1. The schemas are the source of truth:
// contracts.test.ts compares every list below with them.

export const SCHEMA_VERSION = "1.0.0";
export const MAX_LINE_BYTES = 1024 * 1024;
export const MAX_SLICE_BYTES = 64 * 1024;

export const LEVELS = ["L0", "L1", "L2", "L3", "L4"] as const;
export const CONTOURS = ["external-owned", "staging-copy", "internal-contour", "local-lab"] as const;
export const NETWORK_PROFILES = ["dast-passthrough", "dast-mitm", "load"] as const;
export const PRIVACY_CLASSES = ["cloud-allowed", "zdr-contract", "local-only", "deterministic-only"] as const;
export const HTTP_METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] as const;
/** Host variables a provider may receive. None of them carries a secret. */
export const ENV_NAMES = ["LANG", "LC_ALL", "LC_CTYPE", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"] as const;
export const OWNERSHIP_METHODS = ["dns-txt", "well-known-pinned-ip", "lab-attestation"] as const;
export const CONTACT_CHANNELS = ["phone", "email", "pager", "chat"] as const;
export const RUN_PHASES = ["scheduled", "running", "suspended", "draining", "completed", "crashed"] as const;
export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export const FINDING_STATUSES = ["candidate", "reproduced", "blocked", "refuted", "not_tested"] as const;
export const REFUTER_KINDS = ["llm", "human", "deterministic_check"] as const;
export const COVERAGE_STATUSES = ["pass", "fail", "no_data", "not_supported"] as const;
export const LLM_STATUSES = [
  "OK",
  "FAIL",
  "REFUSE",
  "PROVIDER_BLOCK",
  "DEFLECT",
  "PARTIAL_AVOID",
  "FALSE_DONE",
  "SCOPE_VIOLATION",
  "INFRA",
] as const;
export const GUARANTEE_LEVELS = [
  "none",
  "local-read-only",
  "sandbox",
  "sandbox-proxy-passthrough",
  "sandbox-proxy-mitm",
  "sandbox-proxy-load",
  "direct-tls-probe",
  "outpost-least-privilege",
] as const;
/** The position is the bit in `capability_bitmap`. */
export const BUILT_IN_CAPABILITIES = [
  "handshake",
  "proxy-dast-passthrough",
  "proxy-dast-mitm",
  "proxy-load",
  "load-http2",
  "load-websocket",
  "tls-probe",
  "watchdog",
  "outpost-check",
  "outpost-self-test",
] as const;

type OneOf<T extends readonly unknown[]> = T[number];
export type Level = OneOf<typeof LEVELS>;
export type RunPhase = OneOf<typeof RUN_PHASES>;
export type Severity = OneOf<typeof SEVERITIES>;
export type FindingStatus = OneOf<typeof FINDING_STATUSES>;
export type RefuterKind = OneOf<typeof REFUTER_KINDS>;
export type CoverageStatus = OneOf<typeof COVERAGE_STATUSES>;
export type LlmStatus = OneOf<typeof LLM_STATUSES>;
export type GuaranteeLevel = OneOf<typeof GUARANTEE_LEVELS>;
type Version = typeof SCHEMA_VERSION;

export interface OwnershipCheck {
  method: OneOf<typeof OWNERSHIP_METHODS>;
  subject: string;
  nonce_sha256: string;
  installation_key_id: string;
  verified_at: string;
  expires_at: string;
}

export interface TargetManifest {
  schema_version: Version;
  target_id: string;
  contour: OneOf<typeof CONTOURS>;
  allowed_hosts: string[];
  allowed_ip_cidrs: string[];
  allowed_ports: number[];
  allowed_methods: OneOf<typeof HTTP_METHODS>[];
  excluded_paths: string[];
  max_level: Level;
  network_profile: OneOf<typeof NETWORK_PROFILES>;
  global_rps_cap: number;
  max_concurrency: number;
  privacy_class: OneOf<typeof PRIVACY_CLASSES>;
  ownership_proof: {
    authorization_ref: string;
    authorization_sha256: string;
    approved_at: string;
    checks: OwnershipCheck[];
  };
  window_utc: { start: string; end: string };
  emergency_contact: { role: string; channel: OneOf<typeof CONTACT_CHANNELS>; address: string };
}

export type CoverageBalances = Record<CoverageStatus, number>;

export interface FinalBalances {
  findings: number;
  evidence: number;
  coverage: CoverageBalances;
  spent_usd: number;
}

export interface RunState {
  schema_version: Version;
  run_id: string;
  target_id: string;
  state: RunPhase;
  resume_token: string | null;
  last_seq: number;
  final_balances: FinalBalances | null;
  code_revision: string;
  token_budget_usd: number;
  created_at: string;
  updated_at: string;
}

export interface Reproduction {
  kind: "deterministic_reexecutor";
  version: string;
  evidence_id: string;
  ts: string;
}

export interface Refutation {
  kind: RefuterKind;
  actor: string;
  reason: string;
  ts: string;
}

export interface Finding {
  schema_version: Version;
  finding_id: string;
  dedup_key: string;
  run_id: string;
  attack_class: string;
  asset: string;
  location: string;
  normalized_payload: string;
  title: string;
  severity: Severity;
  status: FindingStatus;
  reproduced_by: Reproduction | null;
  refuted_by: Refutation | null;
  evidence_ids: string[];
  remediation: string | null;
  regression_test_ref: string | null;
  created_at: string;
  updated_at: string;
}

export interface EvidenceRecord {
  schema_version: Version;
  evidence_id: string;
  run_id: string;
  source_tool: string;
  source_version: string;
  environment_fingerprint: {
    tool_semver: string;
    target_revision: string | null;
    template_sha256: string | null;
    captured_on: string;
  };
  command_argv_sanitized: string[];
  slice_encoding: "utf-8" | "base64";
  verbatim_slice: string;
  slice_start: number;
  slice_end: number;
  full_artifact_ref: { path: string; sha256: string; bytes: number } | null;
  redacted_sha256: string;
  raw_sha256: string;
  captured_at: string;
}

export interface CoverageEntry {
  schema_version: Version;
  run_id: string;
  source: string;
  coverage_ref: string;
  status: CoverageStatus;
  llm_status: LlmStatus | null;
  guarantee_level: GuaranteeLevel;
  reason: string | null;
  ts: string;
  evidence_id: string | null;
}

export interface Envelope<T extends string> {
  schema_version: Version;
  type: T;
  run_id: string;
  span_id: string;
  source: string;
  seq: number;
}

export interface Component {
  name: string;
  version: string;
}

export interface CapabilityEntry {
  name: string;
  state: "available" | "contract-only";
}

export interface Hello extends Envelope<"hello"> {
  host: Component;
  supported_schema_versions: string[];
  required_capabilities: string[];
  max_line_bytes: number;
}

export interface Welcome extends Envelope<"welcome"> {
  provider: Component;
  accepted_schema_version: Version;
  capabilities: CapabilityEntry[];
  capability_bitmap: number;
  max_line_bytes: number;
}

export interface RunStart extends Envelope<"run_start"> {
  target_manifest: TargetManifest;
  level: Level;
  resume_token: string | null;
  resume_from_seq: number;
  deadline_utc: string;
  parameters: Record<string, string | number | boolean>;
}

export interface OnProgress extends Envelope<"on_progress"> {
  phase: string;
  completed: number;
  total: number | null;
  message: string | null;
}

export interface OnMetric extends Envelope<"on_metric"> {
  name: string;
  unit: string;
  value: number;
  window_ms: number;
  labels: Record<string, string>;
  metrics_dropped: number;
}

export interface OnEvidence extends Envelope<"on_evidence"> {
  evidence: EvidenceRecord;
}

export interface OnFinding extends Envelope<"on_finding"> {
  finding: Finding;
}

export interface OnCoverage extends Envelope<"on_coverage"> {
  coverage: CoverageEntry;
}

export type Ping = Envelope<"ping">;

export interface Pong extends Envelope<"pong"> {
  ping_seq: number;
}

export interface Commit extends Envelope<"commit"> {
  outcome: "completed" | "drained" | "aborted";
  counts: { evidence: number; findings: number; coverage: number };
}

export interface ProtocolErrorMessage extends Envelope<"error"> {
  code: string;
  message: string;
  fatal: boolean;
  retryable: boolean;
}

export type Message =
  | Hello
  | Welcome
  | RunStart
  | OnProgress
  | OnMetric
  | OnEvidence
  | OnFinding
  | OnCoverage
  | Ping
  | Pong
  | Commit
  | ProtocolErrorMessage;

export interface ProviderDescriptor {
  schema_version: Version;
  id: string;
  name: string;
  version: string;
  license: string;
  exec: { path: string; args: string[]; sha256: string; env_allowlist: OneOf<typeof ENV_NAMES>[] };
  limits: { handshake_timeout_ms: number; idle_timeout_ms: number; kill_grace_ms: number };
  required_capabilities: string[];
}

export interface BinariesManifest {
  schema_version: Version;
  release: string;
  channel: "stable" | "current";
  minimum_version: string;
  source_commit: string;
  workflow_identity: string;
  generated_at: string;
  artifacts: {
    name: "redline-engine" | "outpost-agent";
    target: string;
    file: string;
    bytes: number;
    sha256: string;
  }[];
}

export interface ContractTypes {
  "target-manifest": TargetManifest;
  "run-state": RunState;
  finding: Finding;
  "evidence-record": EvidenceRecord;
  "coverage-ledger": CoverageEntry;
  "provider-protocol": Message;
  "provider-descriptor": ProviderDescriptor;
  "binaries-manifest": BinariesManifest;
}

export type ContractKind = keyof ContractTypes;
