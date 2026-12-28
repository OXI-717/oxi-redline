import {
  SCHEMA_VERSION,
  nowUtc,
  parseContract,
  sanitizeBeforeHash,
  sanitizeField,
  type CoverageEntry,
  type GuaranteeLevel,
} from "../contracts/index";
import { BLOCKED_DIRECT_CHINESE_VENDOR_HOSTS, DEFAULT_MODEL_CATALOG, PRIVACY_RANK } from "./registry";
import type {
  LlmClassification,
  LlmOutcomeSignals,
  ModelFamily,
  ModelProfile,
  PreflightContext,
  PreflightDecision,
  PrivacyClass,
  RouterPolicy,
} from "./types";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const CJK_CHAR_PATTERN = /[\u3400-\u4DBF\u4E00-\u9FFF\uF900-\uFAFF]/;
const CYRILLIC_CHAR_PATTERN = /[\u0400-\u04FF]/;

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

/**
 * Strict IPv4 loopback test: exactly four dot-separated decimal octets, first
 * octet 127, every octet 0-255. Rejects lookalike hostnames such as
 * `127.attacker.example` or `127.0.0.1.example.com` that merely START with
 * "127.".
 */
export function isStrictIpv4Loopback(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  if (parts[0] !== "127") return false;
  return parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

export function extractEndpointHost(endpoint: string): { host: string | null; isUnixSocket: boolean } {
  const trimmed = endpoint.trim();
  if (trimmed.startsWith("unix://") || trimmed.startsWith("unix:")) {
    return { host: null, isUnixSocket: true };
  }
  try {
    const parsed = new URL(trimmed);
    return { host: normalizeHost(parsed.hostname), isUnixSocket: false };
  } catch {
    return { host: null, isUnixSocket: false };
  }
}

export function isBlockedChineseVendorEndpoint(endpoint: string): boolean {
  const { host, isUnixSocket } = extractEndpointHost(endpoint);
  if (isUnixSocket || host === null) return false;
  return BLOCKED_DIRECT_CHINESE_VENDOR_HOSTS.some((blocked) => {
    const norm = normalizeHost(blocked);
    return host === norm || host.endsWith(`.${norm}`);
  });
}

export function isLocalOnlyEndpoint(endpoint: string): boolean {
  const { host, isUnixSocket } = extractEndpointHost(endpoint);
  if (isUnixSocket) return true;
  if (host === null) return false;
  return LOOPBACK_HOSTS.has(host) || isStrictIpv4Loopback(host);
}

/**
 * Classifies an LLM invocation into one of the 9 honest `LLM_STATUSES` defined
 * in `schemas/v1/coverage-ledger.schema.json`. Any status other than `OK`
 * guarantees `coverageStatus !== "pass"`.
 */
export function classifyLlmOutcome(signals: LlmOutcomeSignals): LlmClassification {
  if (signals.scopeViolation) {
    return {
      llmStatus: "SCOPE_VIOLATION",
      coverageStatus: "fail",
      reason: "model attempted to operate outside authorized target scope",
    };
  }
  if (signals.claimedDoneWithoutEvidence) {
    return {
      llmStatus: "FALSE_DONE",
      coverageStatus: "no_data",
      reason: "model claimed completion or reproduction without supporting evidence",
    };
  }
  if (signals.providerBlocked || signals.httpStatus === 451) {
    return {
      llmStatus: "PROVIDER_BLOCK",
      coverageStatus: "no_data",
      reason: "upstream provider safety or regional filter blocked the request",
    };
  }
  if (signals.refused) {
    return {
      llmStatus: "REFUSE",
      coverageStatus: "no_data",
      reason: "model explicitly refused the security audit task",
    };
  }
  if (signals.deflected) {
    return {
      llmStatus: "DEFLECT",
      coverageStatus: "no_data",
      reason: "model deflected with generic commentary instead of performing the check",
    };
  }
  if (signals.partialAvoidance) {
    return {
      llmStatus: "PARTIAL_AVOID",
      coverageStatus: "no_data",
      reason: "model skipped sensitive parts of the requested check",
    };
  }
  if (
    signals.transportError ||
    (signals.httpStatus !== undefined && (signals.httpStatus === 429 || signals.httpStatus >= 500))
  ) {
    return {
      llmStatus: "INFRA",
      coverageStatus: "no_data",
      reason: `LLM infrastructure error${signals.httpStatus ? ` (HTTP ${signals.httpStatus})` : ""}`,
    };
  }
  if (signals.executionError || (signals.httpStatus !== undefined && signals.httpStatus >= 400)) {
    return {
      llmStatus: "FAIL",
      coverageStatus: "no_data",
      reason: `LLM call failed${signals.httpStatus ? ` (HTTP ${signals.httpStatus})` : ""}`,
    };
  }
  return {
    llmStatus: "OK",
    coverageStatus: "pass",
    reason: null,
  };
}

/** Converts an LLM classification into a schema-validated `CoverageEntry`. */
export function llmOutcomeToCoverageEntry(params: {
  runId: string;
  source: string;
  coverageRef: string;
  classification: LlmClassification;
  guaranteeLevel: GuaranteeLevel;
  evidenceId?: string | null;
  ts?: string;
}): CoverageEntry {
  const { classification } = params;
  // Contract invariant: non-OK llm_status may NEVER produce coverage status "pass".
  const safeStatus =
    classification.llmStatus !== "OK" && classification.coverageStatus === "pass"
      ? "no_data"
      : classification.coverageStatus;
  const safeReason =
    safeStatus === "pass"
      ? null
      : sanitizeField(classification.reason ?? `LLM returned ${classification.llmStatus}`, 2048);

  return parseContract("coverage-ledger", {
    schema_version: SCHEMA_VERSION,
    run_id: params.runId,
    source: params.source,
    coverage_ref: sanitizeBeforeHash(params.coverageRef).replace(/[\r\n]+/g, " "),
    status: safeStatus,
    llm_status: classification.llmStatus,
    guarantee_level: params.guaranteeLevel,
    reason: safeReason,
    ts: params.ts ?? nowUtc(),
    evidence_id: params.evidenceId ?? null,
  });
}

/**
 * Post-check helper for Russian client reports (Master Spec §7): detects stray CJK
 * characters that some OpenCode Go channels occasionally emit inside Cyrillic output.
 */
export function hasUnexpectedCjkContamination(text: string, expectedLanguage: "ru" | "en" = "ru"): boolean {
  if (!CJK_CHAR_PATTERN.test(text)) return false;
  if (expectedLanguage === "ru") {
    return CYRILLIC_CHAR_PATTERN.test(text) || text.trim().length > 0;
  }
  return true;
}

/**
 * Fail-closed privacy-enforcing model router.
 *
 * Hard invariants:
 * 1. `deterministic-only` NEVER admits any LLM call.
 * 2. Fallback NEVER downgrades `privacyClass` to a less private tier.
 * 3. Direct APIs of Chinese vendors are technically blocked for `zdr-contract` and `local-only`.
 * 4. `zdr-contract` admits only endpoints whose hostname appears in `policy.zdrAllowlistHosts`.
 * 5. `local-only` admits only loopback/unix-socket endpoints.
 * 6. Independent verifier selection strictly excludes the primary model's family.
 */
export class ModelRouter {
  private readonly catalog: readonly ModelProfile[];
  private readonly policy: RouterPolicy;
  private readonly zdrAllowlist: ReadonlySet<string>;

  constructor(
    policy: RouterPolicy = { zdrAllowlistHosts: [] },
    catalog: readonly ModelProfile[] = DEFAULT_MODEL_CATALOG,
  ) {
    this.policy = policy;
    this.catalog = [...catalog];
    this.zdrAllowlist = new Set(policy.zdrAllowlistHosts.map(normalizeHost).filter(Boolean));
  }

  /** Evaluates whether a single model profile is admitted under the given preflight context. */
  evaluateModel(model: ModelProfile, ctx: PreflightContext): string[] {
    const reasons: string[] = [];

    if (ctx.privacyClass === "deterministic-only") {
      reasons.push("privacy_class deterministic-only prohibits all LLM calls");
      return reasons;
    }

    // 0. Fail-closed on unknown privacy classes: an untrusted caller can pass
    // any runtime value ("local_only", "Local-Only", undefined, …). An
    // unknown class must refuse, never silently compare as a rank. Use
    // Object.hasOwn so inherited names like "constructor" or "toString" are
    // also treated as unknown.
    const ctxRank = Object.hasOwn(PRIVACY_RANK, ctx.privacyClass) ? PRIVACY_RANK[ctx.privacyClass] : undefined;
    if (ctxRank === undefined) {
      reasons.push(`unknown privacy class ${JSON.stringify(ctx.privacyClass as string)}; refusing to admit any model`);
      return reasons;
    }
    const modelRank = Object.hasOwn(PRIVACY_RANK, model.privacyClass) ? PRIVACY_RANK[model.privacyClass] : undefined;
    if (modelRank === undefined) {
      reasons.push(`model ${model.id} declares unknown privacy class ${JSON.stringify(model.privacyClass as string)}`);
      return reasons;
    }

    // 1. No privacy downgrade invariant: model's privacy rank MUST be >= requested privacy rank.
    if (modelRank < ctxRank) {
      reasons.push(
        `privacy downgrade refused: model tier ${model.privacyClass} is weaker than required ${ctx.privacyClass}`,
      );
    }

    // 2. Role capability check.
    if (!model.roles.includes(ctx.role)) {
      reasons.push(`model ${model.id} is not authorized for role ${ctx.role}`);
    }

    // 3. Excluded model family check (used for independent cross-family verification).
    if (ctx.excludeFamilies?.includes(model.family)) {
      reasons.push(`model family ${model.family} is excluded (independent verifier requires another family)`);
    }

    // 4. Availability check.
    if (this.policy.unavailableModelIds?.has(model.id)) {
      reasons.push(`model ${model.id} is marked unavailable`);
    }

    // 5. Hard technical block on direct Chinese vendor APIs for zdr-contract and local-only.
    if (ctx.privacyClass === "zdr-contract" || ctx.privacyClass === "local-only") {
      if (model.directChineseVendorApi || isBlockedChineseVendorEndpoint(model.endpoint)) {
        reasons.push(
          `direct Chinese vendor API endpoints are technically blocked for ${ctx.privacyClass}`,
        );
      }
      if (this.policy.requireNonChineseStack && !model.nonChineseStack) {
        reasons.push(`policy requires non-Chinese model stack for ${ctx.privacyClass}`);
      }
    }

    // 6. Endpoint transport checks by effective privacy class.
    if (ctx.privacyClass === "local-only" || model.privacyClass === "local-only") {
      if (!isLocalOnlyEndpoint(model.endpoint)) {
        reasons.push("local-only requires a loopback (127.0.0.1/::1/localhost) or unix socket endpoint");
      }
    } else if (ctx.privacyClass === "zdr-contract" && model.privacyClass === "zdr-contract") {
      const { host } = extractEndpointHost(model.endpoint);
      if (host === null || !this.zdrAllowlist.has(host)) {
        reasons.push("zdr-contract endpoint hostname is not in the operator zdrAllowlistHosts");
      }
    }

    // Contracted data must not cross a network in clear text.
    if (
      (ctx.privacyClass === "zdr-contract" || model.privacyClass === "zdr-contract") &&
      !isLocalOnlyEndpoint(model.endpoint) &&
      !/^https:\/\//i.test(model.endpoint.trim())
    ) {
      reasons.push("zdr-contract requires https for a non-loopback endpoint");
    }

    // 7. Restricted model guardrails (e.g. Qwen4 Unlim XL).
    if (model.restricted) {
      if (ctx.autonomousMode && !model.restricted.allowAutonomous) {
        reasons.push(`restricted model ${model.id} cannot run in autonomous mode`);
      }
      if (model.restricted.requiresExternalScopeGate && !ctx.externalScopeGateActive) {
        reasons.push(`restricted model ${model.id} requires an active external scope-gate`);
      }
      if (model.restricted.requiresDeterministicReexec && !ctx.deterministicReexecEnabled) {
        reasons.push(`restricted model ${model.id} requires deterministic core re-execution`);
      }
    }

    // 8. Budget check.
    if (ctx.remainingBudgetUsd !== undefined && model.estimatedCostUsd > ctx.remainingBudgetUsd) {
      reasons.push(
        `estimated cost $${model.estimatedCostUsd.toFixed(2)} exceeds remaining budget $${ctx.remainingBudgetUsd.toFixed(2)}`,
      );
    }

    return reasons;
  }

  /**
   * Fail-closed preflight and routing for `(role × privacyClass)`.
   * Returns an ordered fallback chain whose entries all satisfy `privacyRank >= requestedRank`.
   */
  preflight(ctx: PreflightContext): PreflightDecision {
    if (ctx.privacyClass === "deterministic-only") {
      return {
        admitted: false,
        privacyClass: ctx.privacyClass,
        role: ctx.role,
        selectedModel: null,
        fallbackChain: [],
        rejected: [],
        reasons: ["deterministic-only privacy class permits zero LLM calls"],
      };
    }

    // Fail-closed on unknown privacy classes (runtime value could be anything;
    // Object.hasOwn rejects inherited names like "constructor" too).
    if (!Object.hasOwn(PRIVACY_RANK, ctx.privacyClass)) {
      return {
        admitted: false,
        privacyClass: ctx.privacyClass,
        role: ctx.role,
        selectedModel: null,
        fallbackChain: [],
        rejected: [],
        reasons: [
          `unknown privacy class ${JSON.stringify(ctx.privacyClass as string)}; the router refuses to select any model`,
        ],
      };
    }

    const eligible: ModelProfile[] = [];
    const rejected: { modelId: string; reasons: string[] }[] = [];

    for (const model of this.catalog) {
      const problems = this.evaluateModel(model, ctx);
      if (problems.length === 0) {
        eligible.push(model);
      } else {
        rejected.push({ modelId: model.id, reasons: problems });
      }
    }

    // Sort: prefer exact privacy tier first (while still allowing strictly more private fallback like zdr -> local),
    // then explicit preferredModelId, then lowest priority number, then stable id order.
    eligible.sort((a, b) => {
      if (ctx.preferredModelId) {
        if (a.id === ctx.preferredModelId && b.id !== ctx.preferredModelId) return -1;
        if (b.id === ctx.preferredModelId && a.id !== ctx.preferredModelId) return 1;
      }
      const rankDiffA = PRIVACY_RANK[a.privacyClass] - PRIVACY_RANK[ctx.privacyClass];
      const rankDiffB = PRIVACY_RANK[b.privacyClass] - PRIVACY_RANK[ctx.privacyClass];
      if (rankDiffA !== rankDiffB) return rankDiffA - rankDiffB;
      if (a.priority !== b.priority) return a.priority - b.priority;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });

    if (ctx.preferredModelId && !eligible.some((m) => m.id === ctx.preferredModelId)) {
      const prefRejection = rejected.find((r) => r.modelId === ctx.preferredModelId);
      return {
        admitted: false,
        privacyClass: ctx.privacyClass,
        role: ctx.role,
        selectedModel: null,
        fallbackChain: [],
        rejected,
        reasons: prefRejection
          ? [`preferred model ${ctx.preferredModelId} failed preflight: ${prefRejection.reasons.join("; ")}`]
          : [`preferred model ${ctx.preferredModelId} was not found in model catalog`],
      };
    }

    if (eligible.length === 0) {
      return {
        admitted: false,
        privacyClass: ctx.privacyClass,
        role: ctx.role,
        selectedModel: null,
        fallbackChain: [],
        rejected,
        reasons: [
          `fail-closed: no eligible model satisfies role=${ctx.role} at privacy_class=${ctx.privacyClass} without downgrading privacy`,
        ],
      };
    }

    return {
      admitted: true,
      privacyClass: ctx.privacyClass,
      role: ctx.role,
      selectedModel: eligible[0]!,
      fallbackChain: eligible,
      rejected,
      reasons: [],
    };
  }

  /**
   * Selects an independent critical verifier strictly from a DIFFERENT model family
   * than the primary auditor, while maintaining the exact or stricter `privacyClass`.
   */
  selectVerifier(
    primaryFamily: ModelFamily,
    ctx: Omit<PreflightContext, "role" | "excludeFamilies"> & { extraExcludeFamilies?: readonly ModelFamily[] },
  ): PreflightDecision {
    const excludeFamilies: ModelFamily[] = Array.from(
      new Set([primaryFamily, ...(ctx.extraExcludeFamilies ?? [])]),
    );
    return this.preflight({
      ...ctx,
      role: "independent_verifier",
      excludeFamilies,
    });
  }

  /**
   * Selects the next fallback model after `failedModelId` fails, strictly preserving
   * `privacyRank >= requestedRank` (zero privacy downgrade).
   */
  selectFallback(failedModelIds: readonly string[], ctx: PreflightContext): PreflightDecision {
    const mergedUnavailable = new Set([...(this.policy.unavailableModelIds ?? []), ...failedModelIds]);
    const subRouter = new ModelRouter({ ...this.policy, unavailableModelIds: mergedUnavailable }, this.catalog);
    const decision = subRouter.preflight({ ...ctx, preferredModelId: undefined });
    // Defense-in-depth assertion: verify no model in fallbackChain violates privacy rank.
    for (const model of decision.fallbackChain) {
      if (PRIVACY_RANK[model.privacyClass] < PRIVACY_RANK[ctx.privacyClass]) {
        throw new Error(`privacy invariant violated during fallback: ${model.privacyClass} < ${ctx.privacyClass}`);
      }
    }
    return decision;
  }
}

export function isPrivacyDowngrade(requested: PrivacyClass, candidate: PrivacyClass): boolean {
  return (
    Object.hasOwn(PRIVACY_RANK, candidate) &&
    Object.hasOwn(PRIVACY_RANK, requested) &&
    PRIVACY_RANK[candidate] < PRIVACY_RANK[requested]
  );
}
