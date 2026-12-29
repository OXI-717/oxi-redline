// Runs a plan step by step on top of the store. The store holds what happened;
// the orchestrator decides what runs, when it stops and what was not covered.
import { createHash, randomBytes } from "node:crypto";
import { createReadStream } from "node:fs";
import { BUILTIN_PROVIDER_ID } from "../builtin/options";
import { stepCoverageRef } from "../builtin/runtime";
import { z } from "zod";
import {
  SCHEMA_VERSION,
  sanitizeField,
  sha256Hex,
  type CoverageStatus,
  type ProviderDescriptor,
  type RunPhase,
} from "../contracts/index";
import {
  HandshakeDeadline,
  ProviderNotApproved,
  ProviderNotInstalled,
  ProviderPlatformError,
  ProviderTimeout,
  SPEND_METRIC,
  type DataFrame,
  type DiscoveredProvider,
  type ProviderHost,
} from "../providers/index";
import { StoreError, type PlanClaim, type RedlineStore } from "../storage/index";
import { LoopMonitor } from "./loop";
import { runOutcome, type RunOutcome } from "./outcome";
import {
  ORCHESTRATOR_SOURCE,
  planDigest,
  requireAuthorizedNow,
  requireConsistentPolicy,
  targetApprovalKey,
  type RunPlan,
} from "./plan";
import { stepKey, stepOrder, stepRef } from "./policy-compiler";
import { recordCompletions } from "./reexecution";

export const MAX_ACTIVE_RUNS = 4;
const NOTIFY_INTERVAL_MS = 250;
/**
 * Sums of small costs must not exceed a budget by rounding alone. The tolerance
 * is relative, so it is nothing for a budget of 0.
 */
const ROUNDING = 1e-9;

const exceeds = (spent: number, budget: number) => spent > budget * (1 + ROUNDING);

/**
 * Nothing is left to spend. No new paid work may begin then, and whether a step
 * costs is only known afterwards. A budget of 0 lets free steps run.
 */
function usedUp(spent: number, budget: number): boolean {
  return budget > 0 ? spent >= budget * (1 - ROUNDING) : spent > 0;
}

export const STOP_REASONS = [
  "stop_requested",
  "budget_exhausted",
  "loop_detected",
  "record_limit",
  "spend_frame_limit",
  "deadline",
  "provider_failed",
  "provider_unavailable",
  "missing_evidence",
  "approval_revoked",
  "plugin_unloaded",
  "plan_mismatch",
] as const;
export type StopReason = (typeof STOP_REASONS)[number];

const WHY: Record<StopReason, string> = {
  stop_requested: "the run was stopped on request",
  budget_exhausted: "the token budget is exhausted",
  loop_detected: "a provider repeated itself in a loop",
  spend_frame_limit: "the step exceeded its limit of spend frames",
  record_limit: "the record limit of the run was reached",
  deadline: "the authorized time ran out",
  provider_failed: "a provider failed",
  provider_unavailable: "a provider is not installed or not approved",
  missing_evidence: "a record names evidence that was never stored",
  approval_revoked: "a human withdrew an approval",
  plugin_unloaded: "the plugin was unloaded",
  plan_mismatch: "the plan of the run changed",
};

const progressSchema = z.object({
  steps: z.array(
    z.object({
      provider: z.string(),
      id: z.string().optional(),
      state: z.enum(["pending", "finished", "given_up", "skipped"]),
      failures: z.number().int().nonnegative(),
      /** The step sent a coverage entry, in this or an earlier attempt. */
      reported: z.boolean().optional(),
      /** A sample of unchecked references. SQLite holds the full set. */
      gaps: z.array(z.string()).optional(),
    }),
  ),
  facts: z.record(z.string(), z.enum(["established", "revoked"])).optional(),
  stop_reason: z.enum(STOP_REASONS).nullable(),
});
export type Progress = z.infer<typeof progressSchema>;
export type Step = Progress["steps"][number];

function evidenceOwner(progress: Progress, ref: { source: string | null; step_id: string | null }): Step | undefined {
  const candidates = progress.steps.filter(step =>
    (ref.source === null || step.provider === ref.source) && (ref.step_id === null || stepKey(step) === ref.step_id),
  );
  return candidates.length === 1 ? candidates[0] : undefined;
}

const FACT_REF = "module:fact:";

/** A withdrawn fact takes with it every fact that was derived from it. */
function revoke(plan: RunPlan, progress: Progress, fact: string): void {
  progress.facts ??= {};
  if (progress.facts[fact] === "revoked") return;
  progress.facts[fact] = "revoked";
  for (const step of plan.steps) {
    if (step.requires_facts?.includes(fact) !== true) continue;
    for (const derived of step.produces_facts ?? []) revoke(plan, progress, derived);
  }
}

/** Why a step must not start, or null when everything it relies on holds. */
function unmetPrerequisite(plan: RunPlan, progress: Progress, index: number): string | null {
  const spec = plan.steps[index]!;
  for (const key of spec.depends_on ?? []) {
    const needed = progress.steps[plan.steps.findIndex((entry) => stepKey(entry) === key)]!;
    if (needed.state !== "finished") return `step ${key} is ${needed.state.replace("_", " ")}`;
    if ((needed.gaps?.length ?? 0) > 0) return `step ${key} left references unchecked`;
  }
  for (const fact of spec.requires_facts ?? []) {
    const state = progress.facts?.[fact];
    if (state !== "established") return `fact ${fact} is ${state ?? "not established"}`;
  }
  return null;
}

/** Null when the file cannot be read: it then differs from any digest. */
async function fileDigest(path: string): Promise<string | null> {
  const hash = createHash("sha256");
  try {
    for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
  } catch {
    return null;
  }
  return hash.digest("hex");
}

export function readProgress(store: RedlineStore, runId: string): Progress | null {
  const record = store.getPlan(runId);
  return record === null ? null : progressSchema.parse(record.progress);
}

export class OrchestratorError extends Error {
  override readonly name = "OrchestratorError";
  constructor(
    readonly code:
      | "not_found"
      | "invalid_state"
      | "invalid_token"
      | "target_not_approved"
      | "provider_unavailable"
      | "plan_mismatch"
      | "budget_exhausted"
      | "record_limit"
      | "spend_frame_limit"
      | "missing_evidence"
      | "busy",
    message: string,
  ) {
    super(message);
  }
}

export interface Receipt {
  run_id: string;
  state: RunPhase;
  stop_reason: StopReason | null;
  /** What the run found. Null while it has not stopped. */
  outcome: RunOutcome | null;
}

export interface Started {
  run_id: string;
  /** Resolves when the run is completed, suspended or crashed. Never rejects. */
  done: Promise<Receipt>;
}

export interface LiveStep {
  provider: string;
  phase: string;
  completed: number;
  total: number | null;
}

interface Active {
  plan: RunPlan;
  /** The plan as this executor took it from the store. */
  claim: PlanClaim;
  controller: AbortController;
  reason: StopReason | undefined;
  live: LiveStep | null;
  done: Promise<Receipt>;
}

export interface OrchestratorOptions {
  store: RedlineStore;
  providers: ProviderHost;
  /** Target keys confirmed by a human. Read again before every start. */
  targetApprovals: () => ReadonlySet<string> | Promise<ReadonlySet<string>>;
  /** Something in the store changed. */
  onChange?: () => void;
  onError?: (message: string) => void;
  now?: () => Date;
  /**
   * True for the one provider whose completion markers the core may record:
   * the built-in re-executor, identified by its exact bytes.
   */
  trustsReexecution?: (descriptor: ProviderDescriptor) => boolean | Promise<boolean>;
}

function fingerprint(frame: DataFrame): string {
  switch (frame.type) {
    case "on_evidence":
      return `evidence ${frame.evidence.evidence_id}`;
    case "on_finding":
      return `finding ${frame.finding.finding_id} ${frame.finding.status} ${frame.finding.severity}`;
    case "on_coverage": {
      const { coverage_ref: ref, status, llm_status: llm } = frame.coverage;
      return `coverage ${status} ${llm} ${ref}`;
    }
  }
}

export class Orchestrator {
  private readonly active = new Map<string, Active>();
  private disposed = false;
  private timer: NodeJS.Timeout | undefined;
  private readonly now: () => Date;

  constructor(private readonly options: OrchestratorOptions) {
    this.now = options.now ?? (() => new Date());
  }

  isActive(runId: string): boolean {
    return this.active.has(runId);
  }

  /** What the running step of an active run last reported. */
  live(runId: string): LiveStep | null {
    return this.active.get(runId)?.live ?? null;
  }

  /** Resolves when the run leaves the running state, at once when it already has. */
  async wait(runId: string): Promise<Receipt> {
    return this.active.get(runId)?.done ?? this.receipt(runId);
  }

  async start(plan: RunPlan): Promise<Started> {
    await this.gate(plan);
    const { store } = this.options;
    const runId = `run_${randomBytes(12).toString("hex")}`;
    const sha = planDigest(plan);
    const revision = store.startPlannedRun(
      {
        run_id: runId,
        target_id: plan.target_manifest.target_id,
        code_revision: plan.code_revision,
        token_budget_usd: plan.token_budget_usd,
      },
      sha,
      {
        steps: plan.steps.map(({ provider, id }) => ({
          provider,
          ...(id === undefined ? {} : { id }),
          state: "pending",
          failures: 0,
        })),
        stop_reason: null,
      } satisfies Progress,
      {
        type: "run_started",
        source: ORCHESTRATOR_SOURCE,
        span_id: null,
        detail: `level ${plan.level}, ${plan.steps.length} steps`,
      },
    );
    return this.launch(runId, plan, null, { sha, revision });
  }

  /** Continues a suspended or crashed run. Every check of a start applies again. */
  async resume(runId: string, token: string, plan: RunPlan): Promise<Started> {
    this.requireResumable(runId, plan);
    await this.gate(plan);
    // The gate yields: check again before the token is used.
    this.requireResumable(runId, plan);
    const { store } = this.options;
    try {
      const sha = planDigest(plan);
      const revision = store.resumePlan(runId, token, sha, { ...readProgress(store, runId)!, stop_reason: null }, {
        type: "run_resumed", source: ORCHESTRATOR_SOURCE, span_id: null, detail: null,
      });
      return this.launch(runId, plan, token, { sha, revision });
    } catch (error) {
      if (error instanceof StoreError && error.code === "invalid_token") {
        throw new OrchestratorError("invalid_token", "The resume token does not match. It works only once.");
      }
      throw error;
    }
  }

  /** The kill switch: ends the provider process group and suspends the run. */
  async stop(runId: string): Promise<Receipt> {
    const active = this.active.get(runId);
    if (active === undefined) {
      const run = this.options.store.getRun(runId);
      if (run === null) throw new OrchestratorError("not_found", "The run does not exist");
      throw new OrchestratorError("invalid_state", `The run is ${run.state} and has nothing to stop`);
    }
    this.halt(active, "stop_requested");
    this.event(runId, "stop_requested", null);
    return active.done;
  }

  /** Stops the runs whose target or provider is no longer approved. */
  async revalidate(): Promise<void> {
    if (this.active.size === 0) return;
    const targets = await this.options.targetApprovals();
    const { providers } = await this.options.providers.discover();
    const approved = new Set(providers.filter((entry) => entry.approved).map((entry) => entry.descriptor.id));
    for (const [runId, active] of this.active) {
      const { target_manifest: manifest, steps } = active.plan;
      if (targets.has(targetApprovalKey(manifest)) && steps.every((step) => approved.has(step.provider))) continue;
      this.halt(active, "approval_revoked");
      this.event(runId, "approval_revoked", null);
    }
  }

  /** Stops every run and waits until its state is stored. */
  async dispose(): Promise<void> {
    this.disposed = true;
    const running = [...this.active.values()];
    for (const active of running) this.halt(active, "plugin_unloaded");
    await Promise.allSettled(running.map((active) => active.done));
    clearTimeout(this.timer);
    this.timer = undefined;
  }

  private requireResumable(runId: string, plan: RunPlan): void {
    const { store } = this.options;
    const run = store.getRun(runId);
    if (run === null) throw new OrchestratorError("not_found", "The run does not exist");
    if (this.active.has(runId) || (run.state !== "suspended" && run.state !== "crashed")) {
      throw new OrchestratorError("invalid_state", `The run is ${run.state}; only a stopped run can be resumed`);
    }
    const record = store.getPlan(runId);
    if (record === null) throw new OrchestratorError("invalid_state", "The run was not started from a plan");
    if (record.plan_sha256 !== planDigest(plan)) {
      throw new OrchestratorError("plan_mismatch", "The plan differs from the one the run started with");
    }
    const progress = progressSchema.parse(record.progress);
    if (progress.stop_reason === "spend_frame_limit" || progress.stop_reason === "record_limit") {
      throw new OrchestratorError(progress.stop_reason, WHY[progress.stop_reason]);
    }
    if (progress.stop_reason === "missing_evidence") {
      const missing = store.missingEvidence(runId);
      const owners = missing.map(ref => evidenceOwner(progress, ref));
      if (owners.includes(undefined)) {
        throw new OrchestratorError("missing_evidence", "Missing evidence has no unambiguous step owner");
      }
      if (!owners.length || owners.some(step => step?.state !== "pending" || step.failures >= plan.limits.max_attempts)) {
        throw new OrchestratorError("missing_evidence", "Missing evidence has no responsible step with attempts left");
      }
    }
    if (usedUp(store.spent(runId), run.token_budget_usd)) {
      throw new OrchestratorError("budget_exhausted", "The run has used up its token budget");
    }
    if (record.frames >= plan.limits.max_records) {
      throw new OrchestratorError("record_limit", "The run has used up its record limit");
    }
  }

  /** Everything that must hold before a provider may see the target. */
  private async gate(plan: RunPlan): Promise<void> {
    requireConsistentPolicy(plan);
    requireAuthorizedNow(plan, this.now());
    const key = targetApprovalKey(plan.target_manifest);
    if (!(await this.options.targetApprovals()).has(key)) {
      throw new OrchestratorError(
        "target_not_approved",
        `A human must add this key to the "Approved targets" setting first: ${key}`,
      );
    }
    const { providers } = await this.options.providers.discover();
    for (const { provider: id } of plan.steps) {
      const found = providers.find((provider) => provider.descriptor.id === id);
      if (found === undefined) throw new OrchestratorError("provider_unavailable", `Provider ${id} is not installed`);
      if (!found.approved) {
        throw new OrchestratorError("provider_unavailable", `Provider ${id} is not approved, key ${found.approval}`);
      }
    }
    if (this.disposed) throw new OrchestratorError("busy", "The plugin is unloading");
    if (this.active.size >= MAX_ACTIVE_RUNS) {
      throw new OrchestratorError("busy", `${MAX_ACTIVE_RUNS} runs are already active`);
    }
  }

  private launch(runId: string, plan: RunPlan, token: string | null, claim: PlanClaim): Started {
    const active: Active = {
      plan,
      claim,
      controller: new AbortController(),
      reason: undefined,
      live: null,
      done: undefined as never,
    };
    this.active.set(runId, active);
    // The plugin may have started to unload while the run was being prepared.
    if (this.disposed) this.halt(active, "plugin_unloaded");
    active.done = this.drive(active, runId, plan, token)
      .catch((error: unknown) => {
        if (error instanceof StoreError && error.code === "lost_claim") this.halt(active, "plan_mismatch");
        try {
          return this.owned(runId, () => this.fail(runId, error));
        } catch (failure) {
          if (failure instanceof StoreError && failure.code === "lost_claim") return this.receipt(runId);
          throw failure;
        }
      })
      .finally(() => {
        this.active.delete(runId);
        this.notify(true);
      });
    this.notify(true);
    return { run_id: runId, done: active.done };
  }

  private owned<T>(runId: string, write: () => T): T {
    return this.options.store.withClaim(runId, this.active.get(runId)!.claim, write);
  }

  private halt(active: Active, reason: StopReason): void {
    active.reason ??= reason;
    active.controller.abort(new Error(WHY[reason]));
  }

  /** An error of the host itself. The run must not stay `running`. */
  private fail(runId: string, error: unknown): Receipt {
    const message = sanitizeField(error instanceof Error ? error.message : "unknown error", 512);
    this.options.onError?.(`run ${runId} failed: ${message}`);
    const { store } = this.options;
    const state = store.getRun(runId)?.state;
    if (state === "running" || state === "draining") store.crashRun(runId);
    this.terminalEvent(runId, "run_crashed", message);
    return this.receipt(runId);
  }

  private receipt(runId: string): Receipt {
    const run = this.options.store.getRun(runId);
    if (run === null) throw new OrchestratorError("not_found", "The run does not exist");
    const reason = readProgress(this.options.store, runId)?.stop_reason ?? null;
    const outcome = runOutcome(run.state, reason, this.options.store.coverageSummary(runId).verdict);
    return { run_id: runId, state: run.state, stop_reason: reason, outcome };
  }

  private async drive(active: Active, runId: string, plan: RunPlan, token: string | null): Promise<Receipt> {
    const { store } = this.options;
    const progress = readProgress(store, runId)!;
    const monitor = new LoopMonitor(plan.limits.max_repeats);
    const windowEnd = requireAuthorizedNow(plan, this.now());
    const deadline = Math.min(this.now().getTime() + plan.limits.max_duration_s * 1000, windowEnd);
    const save = () => this.owned(runId, () => store.saveProgress(runId, progress));

    let reason: StopReason | null = null;
    // Dependencies first. The gate has refused a graph with a cycle.
    for (const index of stepOrder(plan.steps)!) {
      const step = progress.steps[index]!;
      const spec = plan.steps[index]!;
      if (step.state !== "pending") continue;
      if (active.controller.signal.aborted) break;
      if (usedUp(store.spent(runId), plan.token_budget_usd)) reason = "budget_exhausted";
      else if (store.getPlan(runId)!.frames >= plan.limits.max_records) reason = "record_limit";
      else if (this.now().getTime() >= deadline) reason = "deadline";
      if (reason !== null) break;
      if (step.failures >= plan.limits.max_attempts) {
        step.state = "given_up";
        this.cover(runId, stepRef(spec), "no_data", `gave up after ${step.failures} failed attempts`);
        this.event(runId, "step_given_up", null, step.provider);
        save();
        continue;
      }
      const unmet = unmetPrerequisite(plan, progress, index);
      if (unmet !== null) {
        step.state = "skipped";
        this.cover(runId, stepRef(spec), "no_data", `prerequisite_unmet: ${unmet}`);
        this.event(runId, "step_skipped", `prerequisite_unmet: ${unmet}`, step.provider);
        save();
        continue;
      }
      const check = await this.authorizeStep(runId, active, spec.provider);
      if (active.controller.signal.aborted) break;
      if ("reason" in check) {
        reason = check.reason;
        this.event(runId, "step_refused", check.detail, step.provider);
        break;
      }
      reason = await this.runStep(active, runId, index, progress, check.provider, { monitor, deadline, token, save });
      active.live = null;
      save();
      if (reason !== null) break;
    }

    // On a reload the next instance loads first and takes over: it marks the run
    // as crashed. This one then only ends its providers.
    if (store.getRun(runId)?.state !== "running") return this.receipt(runId);

    return this.owned(runId, () => {
      const pending = () => progress.steps.filter((step) => step.state === "pending");
      // A stop that arrives after the last step has nothing left to stop.
      reason = pending().length === 0 ? null : (active.reason ?? reason);
      if (reason === null) {
        try {
          store.completeRun(runId);
          this.terminalEvent(runId, "run_completed", null);
        } catch (error) {
          if (!(error instanceof StoreError) || error.code !== "missing_evidence") throw error;
          reason = "missing_evidence";
          const owners = new Set(store.missingEvidence(runId).map(ref => evidenceOwner(progress, ref)));
          for (const [index, step] of progress.steps.entries()) {
            if (step.state !== "finished" || !owners.has(step)) continue;
            step.failures += 1;
            step.state = step.failures >= plan.limits.max_attempts ? "given_up" : "pending";
            if (step.state === "given_up") {
              this.cover(runId, stepRef(plan.steps[index]!), "no_data", WHY.missing_evidence);
            }
          }
          this.event(runId, "step_failed", error.message);
        }
      }
      if (reason !== null) {
        for (const [index, step] of progress.steps.entries()) {
          if (step.state !== "pending") continue;
          this.cover(runId, stepRef(plan.steps[index]!), "no_data", `incomplete_coverage: ${WHY[reason]}`);
        }
        progress.stop_reason = reason;
        save();
        if (reason === "provider_failed") {
          store.crashRun(runId);
          this.terminalEvent(runId, "run_crashed", WHY[reason]);
        } else {
          store.drainRun(runId);
          store.suspendRun(runId);
          this.terminalEvent(runId, "run_suspended", WHY[reason]);
        }
      }
      return this.receipt(runId);
    });
  }

  /**
   * Everything the start checked, again before each step: approvals, the time
   * window, the provider binary and the stored plan can all change mid-run.
   */
  private async authorizeStep(
    runId: string,
    { plan, claim }: Active,
    providerId: string,
  ): Promise<{ provider: DiscoveredProvider } | { reason: StopReason; detail: string }> {
    const { store, providers } = this.options;
    const targets = await this.options.targetApprovals();
    const found = (await providers.discover()).providers.find((entry) => entry.descriptor.id === providerId);
    const intact =
      found !== undefined && (await fileDigest(found.descriptor.exec.path)) === found.descriptor.exec.sha256;
    // Read after the waits above, so that nothing changes between this and the start.
    const record = store.getPlan(runId);
    const refuse = (reason: StopReason, detail = WHY[reason]) => ({ reason, detail });
    if (
      record === null ||
      record.plan_sha256 !== claim.sha ||
      record.plan_revision !== claim.revision ||
      planDigest(plan) !== claim.sha
    ) {
      return refuse("plan_mismatch");
    }
    if (!targets.has(targetApprovalKey(plan.target_manifest))) {
      return refuse("approval_revoked", "the approval of the target is gone");
    }
    try {
      requireAuthorizedNow(plan, this.now());
    } catch {
      return refuse("deadline", "the authorization of the manifest no longer holds");
    }
    if (found === undefined) return refuse("provider_unavailable", "the provider is no longer installed");
    if (!found.approved) return refuse("approval_revoked", "the approval of the provider is gone");
    if (!intact) return refuse("provider_unavailable", "the provider binary differs from its descriptor");
    return { provider: found };
  }

  /** Runs one provider. Returns why the run must stop, or null to go on. */
  private async runStep(
    active: Active,
    runId: string,
    index: number,
    progress: Progress,
    provider: DiscoveredProvider,
    context: { monitor: LoopMonitor; deadline: number; token: string | null; save: () => void },
  ): Promise<StopReason | null> {
    const { store, providers } = this.options;
    const { monitor, deadline, token, save } = context;
    const { plan } = active;
    const step = progress.steps[index]!;
    const spec = plan.steps[index]!;
    const id = spec.provider;
    const { parameters } = spec;
    const trusted = (await this.options.trustsReexecution?.(provider.descriptor)) ?? false;
    const findings = new Set<string>();
    /** Facts and gaps of the step, kept as they arrive: a crash must not lose them. */
    const note = (ref: string, status: CoverageStatus) => {
      if (ref.startsWith(FACT_REF) && status !== "pass") revoke(plan, progress, ref.slice(FACT_REF.length));
      step.reported = true;
      save();
    };
    let span: string | null = null;
    // Counted before the start, so that a crash of the host counts as well.
    step.failures += 1;
    save();
    const stop = (reason: StopReason): never => {
      this.halt(active, reason);
      throw new Error(WHY[reason]);
    };
    const observe = (print: string) => {
      if (monitor.observe(`${stepKey(spec)} ${print}`)) stop("loop_detected");
    };
    // Costs have their own counter: the record limit must never lose one.
    let costs = 0;
    const failed = (message: string) => {
      this.cover(runId, stepRef(spec), "no_data", `the provider failed: ${message}`);
      this.event(runId, "step_failed", message, id, span);
      return "provider_failed" as const;
    };

    // A silent provider might otherwise keep working until the idle timeout.
    const watch = setInterval(() => {
      try {
        store.requireClaim(runId, active.claim);
      } catch {
        this.halt(active, "plan_mismatch");
      }
    }, NOTIFY_INTERVAL_MS);
    try {
      const result = await providers.execute(
        store,
        runId,
        id,
        {
          target_manifest: plan.target_manifest,
          level: plan.level,
          resume_token: token,
          deadline_utc: new Date(deadline).toISOString(),
          parameters,
        },
        {
          claim: active.claim,
          stepId: stepKey(spec),
          ...(id === BUILTIN_PROVIDER_ID && spec.id !== undefined
            ? { coverageRef: (ref: string) => stepCoverageRef(ref, stepKey(spec)) }
            : {}),
          frameLimit: plan.limits.max_records,
          onOpen: (welcome) => {
            span = welcome.span_id;
            this.event(runId, "step_started", null, id, span);
            this.notify(true);
          },
          onApplied: (frame) => {
            if (frame.type === "on_finding") findings.add(frame.finding.finding_id);
            if (frame.type === "on_coverage") note(frame.coverage.coverage_ref, frame.coverage.status);
            observe(fingerprint(frame));
            this.notify();
          },
          onProgress: (frame) => {
            if (!this.owned(runId, () => store.countFrame(runId, plan.limits.max_records))) stop("record_limit");
            const message = frame.message ?? "";
            observe(`progress ${frame.phase} ${frame.completed} ${frame.total} ${message}`);
            active.live = { provider: id, phase: frame.phase, completed: frame.completed, total: frame.total };
            // One event per phase: a replay after a resume adds nothing.
            this.event(runId, "progress", `${frame.phase} ${message}`.trim(), id, span, `${id} ${frame.phase}`);
            this.notify();
          },
          onMetric: (metric) => {
            if (metric.name !== SPEND_METRIC.name) return;
            // The host committed this delta and its cursor before notifying us.
            costs += 1;
            if (exceeds(store.spent(runId), plan.token_budget_usd)) {
              this.event(runId, "budget_exhausted", null, id, span);
              stop("budget_exhausted");
            }
            if (costs > plan.limits.max_records) stop("spend_frame_limit");
          },
        },
        active.controller.signal,
      );
      if (result.outcome !== "completed") return failed(`it ended with outcome ${result.outcome}`);
      step.failures -= 1;
      step.state = "finished";
      const ref = stepRef(spec);
      if (step.reported !== true) {
        step.gaps = [sha256Hex(ref).slice(0, 16)];
        this.cover(runId, ref, "no_data", "the provider reported no coverage");
      } else {
        step.gaps = store.stepGaps(runId, stepKey(spec));
        // Supersedes the gap that an earlier attempt recorded.
        const earlier = store.coverageStatus(runId, ORCHESTRATOR_SOURCE, ref);
        if (earlier !== null && earlier !== "pass") this.cover(runId, ref, "pass", "the step finished later");
      }
      // A fact holds only after a step that checked everything it set out to.
      if ((step.gaps?.length ?? 0) === 0) {
        for (const fact of spec.produces_facts ?? []) {
          progress.facts ??= {};
          progress.facts[fact] ??= "established";
        }
      }
      this.event(runId, "step_finished", null, id, span);
      return null;
    } catch (error) {
      // The store refused a record: the run stops, the provider did not fail.
      if (error instanceof StoreError && error.code === "record_limit") this.halt(active, "record_limit");
      if (active.reason !== undefined) {
        // Our own stop is not a failure of the provider. A loop is.
        if (active.reason !== "loop_detected") step.failures -= 1;
        this.event(runId, "step_stopped", WHY[active.reason], id, span);
        return active.reason;
      }
      if (error instanceof ProviderPlatformError) {
        step.failures -= 1;
        step.state = "finished";
        step.gaps = [sha256Hex(stepRef(spec)).slice(0, 16)];
        this.cover(runId, stepRef(spec), "not_supported", error.message);
        this.event(runId, "step_not_supported", error.message, id, span);
        return null;
      }
      if (error instanceof ProviderNotApproved || error instanceof ProviderNotInstalled) {
        step.failures -= 1;
        this.event(runId, "step_failed", error.message, id, span);
        return "provider_unavailable";
      }
      if (error instanceof ProviderTimeout && (Date.now() >= deadline || error instanceof HandshakeDeadline)) {
        step.failures -= 1;
        this.event(runId, "step_stopped", WHY.deadline, id, span);
        return "deadline";
      }
      return failed(sanitizeField(error instanceof Error ? error.message : "unknown error", 512));
    } finally {
      clearInterval(watch);
      // Only records that are already stored; a reloaded plugin leaves them alone.
      if (trusted && store.getRun(runId)?.state === "running") this.owned(runId, () => recordCompletions(store, runId, findings));
    }
  }

  /** Writes what the host knows about a step into the coverage ledger. */
  private cover(runId: string, ref: string, status: CoverageStatus, reason: string): void {
    const { store } = this.options;
    this.owned(runId, () => {
      const seq = store.cursor(runId, ORCHESTRATOR_SOURCE) + 1;
      store.applyProviderRecord(runId, ORCHESTRATOR_SOURCE, seq, {
        kind: "coverage",
        coverage: {
          schema_version: SCHEMA_VERSION,
          run_id: runId,
          source: ORCHESTRATOR_SOURCE,
          coverage_ref: ref,
          status,
          llm_status: null,
          guarantee_level: "none",
          // The number keeps two equal entries apart: the newest one must count.
          reason: `${sanitizeField(reason, 1900)} (entry ${seq})`,
          ts: this.now().toISOString(),
          evidence_id: null,
        },
      });
    });
  }

  /** Only called inside the owning transaction, after leaving the running state. */
  private terminalEvent(runId: string, type: string, detail: string | null): void {
    try {
      this.options.store.appendEvent(runId, { type, source: ORCHESTRATOR_SOURCE, span_id: null, detail });
    } catch {
      this.options.onError?.(`run ${runId}: could not save ${type} to the journal`);
    }
  }

  private event(
    runId: string,
    type: string,
    detail: string | null,
    source = ORCHESTRATOR_SOURCE,
    span: string | null = null,
    key?: string,
  ): void {
    try {
      this.owned(runId, () => this.options.store.appendEvent(
        runId,
        { type, source, span_id: span, detail },
        key === undefined ? undefined : sha256Hex(`${type} ${key}`),
      ));
    } catch (error) {
      // A broken journal must never block cancellation or its final transition.
      if (!this.active.get(runId)?.controller.signal.aborted && type !== "run_crashed") throw error;
      this.options.onError?.(`run ${runId}: could not save ${type} to the journal`);
    }
  }

  /** Records arrive fast: changes are announced at most a few times a second. */
  private notify(now = false): void {
    const publish = this.options.onChange;
    if (publish === undefined) return;
    if (now) {
      publish();
      return;
    }
    this.timer ??= setTimeout(() => {
      this.timer = undefined;
      publish();
    }, NOTIFY_INTERVAL_MS);
  }
}
