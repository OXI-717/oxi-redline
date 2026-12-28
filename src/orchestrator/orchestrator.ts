// Runs a plan step by step on top of the store. The store holds what happened;
// the orchestrator decides what runs, when it stops and what was not covered.
import { randomBytes } from "node:crypto";
import { z } from "zod";
import {
  SCHEMA_VERSION,
  sanitizeField,
  sha256Hex,
  type CoverageStatus,
  type RunPhase,
} from "../contracts/index";
import {
  ProviderNotApproved,
  ProviderNotInstalled,
  ProviderPlatformError,
  ProviderTimeout,
  SPEND_METRIC,
  type DataFrame,
  type ProviderHost,
} from "../providers/index";
import { StoreError, type RedlineStore } from "../storage/index";
import { LoopMonitor } from "./loop";
import {
  ORCHESTRATOR_SOURCE,
  planDigest,
  requireAuthorizedNow,
  targetApprovalKey,
  type RunPlan,
} from "./plan";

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
};

const progressSchema = z.object({
  steps: z.array(
    z.object({
      provider: z.string(),
      state: z.enum(["pending", "finished", "given_up"]),
      failures: z.number().int().nonnegative(),
    }),
  ),
  stop_reason: z.enum(STOP_REASONS).nullable(),
});
export type Progress = z.infer<typeof progressSchema>;
export type Step = Progress["steps"][number];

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
    store.startPlannedRun(
      {
        run_id: runId,
        target_id: plan.target_manifest.target_id,
        code_revision: plan.code_revision,
        token_budget_usd: plan.token_budget_usd,
      },
      planDigest(plan),
      {
        steps: plan.steps.map((step) => ({ provider: step.provider, state: "pending", failures: 0 })),
        stop_reason: null,
      } satisfies Progress,
      {
        type: "run_started",
        source: ORCHESTRATOR_SOURCE,
        span_id: null,
        detail: `level ${plan.level}, ${plan.steps.length} steps`,
      },
    );
    return this.launch(runId, plan, null);
  }

  /** Continues a suspended or crashed run. Every check of a start applies again. */
  async resume(runId: string, token: string, plan: RunPlan): Promise<Started> {
    this.requireResumable(runId, plan);
    await this.gate(plan);
    // The gate yields: check again before the token is used.
    this.requireResumable(runId, plan);
    const { store } = this.options;
    try {
      store.resumeRun(runId, token);
    } catch (error) {
      if (error instanceof StoreError && error.code === "invalid_token") {
        throw new OrchestratorError("invalid_token", "The resume token does not match. It works only once.");
      }
      throw error;
    }
    store.saveProgress(runId, { ...readProgress(store, runId)!, stop_reason: null });
    this.event(runId, "run_resumed", null);
    return this.launch(runId, plan, token);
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
      const canRetry = (source: string | null) => progress.steps.some(
        (step) => step.provider === source && step.state === "pending" && step.failures < plan.limits.max_attempts,
      );
      if (missing.length === 0 || missing.some(({ source }) => !canRetry(source))) {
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

  private launch(runId: string, plan: RunPlan, token: string | null): Started {
    const active: Active = {
      plan,
      controller: new AbortController(),
      reason: undefined,
      live: null,
      done: undefined as never,
    };
    this.active.set(runId, active);
    // The plugin may have started to unload while the run was being prepared.
    if (this.disposed) this.halt(active, "plugin_unloaded");
    active.done = this.drive(active, runId, plan, token)
      .catch((error: unknown) => this.fail(runId, error))
      .finally(() => {
        this.active.delete(runId);
        this.notify(true);
      });
    this.notify(true);
    return { run_id: runId, done: active.done };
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
    this.event(runId, "run_crashed", message);
    return this.receipt(runId);
  }

  private receipt(runId: string): Receipt {
    const run = this.options.store.getRun(runId);
    if (run === null) throw new OrchestratorError("not_found", "The run does not exist");
    return { run_id: runId, state: run.state, stop_reason: readProgress(this.options.store, runId)?.stop_reason ?? null };
  }

  private async drive(active: Active, runId: string, plan: RunPlan, token: string | null): Promise<Receipt> {
    const { store } = this.options;
    const progress = readProgress(store, runId)!;
    const monitor = new LoopMonitor(plan.limits.max_repeats);
    const windowEnd = requireAuthorizedNow(plan, this.now());
    const deadline = Math.min(this.now().getTime() + plan.limits.max_duration_s * 1000, windowEnd);
    const save = () => store.saveProgress(runId, progress);

    let reason: StopReason | null = null;
    for (const step of progress.steps) {
      if (step.state !== "pending") continue;
      if (active.controller.signal.aborted) break;
      if (usedUp(store.spent(runId), plan.token_budget_usd)) reason = "budget_exhausted";
      else if (store.getPlan(runId)!.frames >= plan.limits.max_records) reason = "record_limit";
      else if (this.now().getTime() >= deadline) reason = "deadline";
      if (reason !== null) break;
      if (step.failures >= plan.limits.max_attempts) {
        step.state = "given_up";
        this.cover(runId, step.provider, "no_data", `gave up after ${step.failures} failed attempts`);
        this.event(runId, "step_given_up", null, step.provider);
        save();
        continue;
      }
      reason = await this.runStep(active, runId, plan, step, { monitor, deadline, token, save });
      active.live = null;
      save();
      if (reason !== null) break;
    }

    // On a reload the next instance loads first and takes over: it marks the run
    // as crashed. This one then only ends its providers.
    if (store.getRun(runId)?.state !== "running") return this.receipt(runId);

    const pending = () => progress.steps.filter((step) => step.state === "pending");
    // A stop that arrives after the last step has nothing left to stop.
    reason = pending().length === 0 ? null : (active.reason ?? reason);
    if (reason === null) {
      try {
        store.completeRun(runId);
        this.event(runId, "run_completed", null);
      } catch (error) {
        if (!(error instanceof StoreError) || error.code !== "missing_evidence") throw error;
        reason = "missing_evidence";
        for (const step of progress.steps) {
          if (step.state !== "finished" || !error.sources.includes(step.provider)) continue;
          step.failures += 1;
          step.state = step.failures >= plan.limits.max_attempts ? "given_up" : "pending";
          if (step.state === "given_up") this.cover(runId, step.provider, "no_data", WHY.missing_evidence);
        }
        this.event(runId, "step_failed", error.message);
      }
    }
    if (reason !== null) {
      for (const step of pending()) {
        this.cover(runId, step.provider, "no_data", `incomplete_coverage: ${WHY[reason]}`);
      }
      progress.stop_reason = reason;
      save();
      if (reason === "provider_failed") {
        store.crashRun(runId);
        this.event(runId, "run_crashed", WHY[reason]);
      } else {
        store.drainRun(runId);
        store.suspendRun(runId);
        this.event(runId, "run_suspended", WHY[reason]);
      }
    }
    return this.receipt(runId);
  }

  /** Runs one provider. Returns why the run must stop, or null to go on. */
  private async runStep(
    active: Active,
    runId: string,
    plan: RunPlan,
    step: Step,
    context: { monitor: LoopMonitor; deadline: number; token: string | null; save: () => void },
  ): Promise<StopReason | null> {
    const { store, providers } = this.options;
    const { monitor, deadline, token, save } = context;
    const id = step.provider;
    const parameters = plan.steps.find((entry) => entry.provider === id)!.parameters;
    let span: string | null = null;
    // Counted before the start, so that a crash of the host counts as well.
    step.failures += 1;
    save();
    const stop = (reason: StopReason): never => {
      this.halt(active, reason);
      throw new Error(WHY[reason]);
    };
    const observe = (print: string) => {
      if (monitor.observe(`${id} ${print}`)) stop("loop_detected");
    };
    // Costs have their own counter: the record limit must never lose one.
    let costs = 0;
    const failed = (message: string) => {
      this.cover(runId, id, "no_data", `the provider failed: ${message}`);
      this.event(runId, "step_failed", message, id, span);
      return "provider_failed" as const;
    };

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
          frameLimit: plan.limits.max_records,
          onOpen: (welcome) => {
            span = welcome.span_id;
            this.event(runId, "step_started", null, id, span);
            this.notify(true);
          },
          onApplied: (frame) => {
            observe(fingerprint(frame));
            this.notify();
          },
          onProgress: (frame) => {
            if (!store.countFrame(runId, plan.limits.max_records)) stop("record_limit");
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
      if (store.coverageEntriesOf(runId, id) === 0) {
        this.cover(runId, id, "no_data", "the provider reported no coverage");
      } else {
        // Supersedes the gap that an earlier attempt recorded.
        const earlier = store.coverageStatus(runId, ORCHESTRATOR_SOURCE, `module:${id}`);
        if (earlier !== null && earlier !== "pass") this.cover(runId, id, "pass", "the step finished later");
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
        this.cover(runId, id, "not_supported", error.message);
        this.event(runId, "step_not_supported", error.message, id, span);
        return null;
      }
      if (error instanceof ProviderNotApproved || error instanceof ProviderNotInstalled) {
        step.failures -= 1;
        this.event(runId, "step_failed", error.message, id, span);
        return "provider_unavailable";
      }
      if (error instanceof ProviderTimeout && Date.now() >= deadline) {
        step.failures -= 1;
        this.event(runId, "step_stopped", WHY.deadline, id, span);
        return "deadline";
      }
      return failed(sanitizeField(error instanceof Error ? error.message : "unknown error", 512));
    }
  }

  /** Writes what the host knows about a step into the coverage ledger. */
  private cover(runId: string, provider: string, status: CoverageStatus, reason: string): void {
    const { store } = this.options;
    const seq = store.cursor(runId, ORCHESTRATOR_SOURCE) + 1;
    store.applyProviderRecord(runId, ORCHESTRATOR_SOURCE, seq, {
      kind: "coverage",
      coverage: {
        schema_version: SCHEMA_VERSION,
        run_id: runId,
        source: ORCHESTRATOR_SOURCE,
        coverage_ref: `module:${provider}`,
        status,
        llm_status: null,
        guarantee_level: "none",
        // The number keeps two equal entries apart: the newest one must count.
        reason: `${sanitizeField(reason, 1900)} (entry ${seq})`,
        ts: this.now().toISOString(),
        evidence_id: null,
      },
    });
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
      this.options.store.appendEvent(
        runId,
        { type, source, span_id: span, detail },
        key === undefined ? undefined : sha256Hex(`${type} ${key}`),
      );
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
