import type { LlmStatus, PRIVACY_CLASSES } from "../contracts/index";

export type PrivacyClass = (typeof PRIVACY_CLASSES)[number];

export type ModelRole =
  | "field_executor"
  | "code_auditor"
  | "protocol_writer"
  | "independent_verifier"
  | "triage_summarizer";

export type ModelFamily =
  | "glm"
  | "deepseek"
  | "mimo"
  | "qwen"
  | "minimax"
  | "gemma"
  | "gpt-oss"
  | "mistral"
  | "claude"
  | "openai"
  | "gemini";

export interface ModelProfile {
  id: string;
  displayName: string;
  family: ModelFamily;
  /** Minimum privacy tier this endpoint is permitted to serve. */
  privacyClass: Exclude<PrivacyClass, "deterministic-only">;
  roles: readonly ModelRole[];
  /** Endpoint URL or unix socket descriptor (e.g. "http://localhost:8080/v1" or "https://zdr.example.invalid/v1"). */
  endpoint: string;
  /** True when routed directly to a Chinese vendor's hosted API (technically blocked for zdr-contract/local-only). */
  directChineseVendorApi: boolean;
  /** License note for self-hosted weights or hosted terms. */
  license: string;
  /** Non-Chinese model weights indicator (used when customer requires non-Chinese local stack). */
  nonChineseStack: boolean;
  /** Lower number = higher preference within the same role and privacy class. */
  priority: number;
  /** Restricted models (e.g. Qwen4 Unlim XL) require external scope-gate + deterministic re-execution and disallow autonomous mode. */
  restricted?: {
    allowAutonomous: boolean;
    requiresExternalScopeGate: boolean;
    requiresDeterministicReexec: boolean;
    reason: string;
  };
  /** Estimated USD cost per typical invocation for budget preflight. */
  estimatedCostUsd: number;
}

export interface RouterPolicy {
  /** Explicit hostname allowlist for `zdr-contract` endpoints (fail-closed when empty). */
  zdrAllowlistHosts: readonly string[];
  /** Require non-Chinese model weights when running `local-only` or `zdr-contract`. */
  requireNonChineseStack?: boolean;
  /** Optional set of model IDs currently marked unavailable/unhealthy (triggers fail-closed fallback). */
  unavailableModelIds?: ReadonlySet<string>;
}

export interface PreflightContext {
  privacyClass: PrivacyClass;
  role: ModelRole;
  autonomousMode?: boolean;
  externalScopeGateActive?: boolean;
  deterministicReexecEnabled?: boolean;
  remainingBudgetUsd?: number;
  /** Optional explicit model ID requested by caller (still subject to full fail-closed admission). */
  preferredModelId?: string;
  /** Families excluded from selection (used to guarantee independent cross-family verification). */
  excludeFamilies?: readonly ModelFamily[];
}

export interface PreflightDecision {
  admitted: boolean;
  privacyClass: PrivacyClass;
  role: ModelRole;
  selectedModel: ModelProfile | null;
  fallbackChain: ModelProfile[];
  rejected: { modelId: string; reasons: string[] }[];
  reasons: string[];
}

export interface LlmOutcomeSignals {
  transportError?: boolean;
  httpStatus?: number;
  providerBlocked?: boolean;
  refused?: boolean;
  deflected?: boolean;
  partialAvoidance?: boolean;
  claimedDoneWithoutEvidence?: boolean;
  scopeViolation?: boolean;
  executionError?: boolean;
  outputText?: string;
}

export interface LlmClassification {
  llmStatus: LlmStatus;
  coverageStatus: "pass" | "fail" | "no_data";
  reason: string | null;
}
