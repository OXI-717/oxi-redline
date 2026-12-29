import { randomBytes } from "node:crypto";
import type { Component, ProviderDescriptor, Welcome } from "../contracts/index";
import type { PlanClaim, ProviderRecord, RedlineStore } from "../storage/index";
import {
  discoverProviders,
  mergeAnnouncements,
  type Announcement,
  type DiscoveredProvider,
  type Discovery,
} from "./descriptors";
import { ProviderSession, SPEND_METRIC, type DataFrame, type RunHandlers, type RunRequest, type RunResult } from "./session";

export class ProviderNotApproved extends Error {
  override readonly name = "ProviderNotApproved";
}

export class ProviderNotInstalled extends Error {
  override readonly name = "ProviderNotInstalled";
}

export interface ExecuteHandlers extends Omit<RunHandlers, "onRecord"> {
  claim?: PlanClaim;
  stepId?: string;
  coverageRef?(ref: string): string;
  /** After the handshake: the welcome carries the span of this session. */
  onOpen?(welcome: Welcome): void;
  /** Records and progress frames the run may hold. The store enforces it. */
  frameLimit?: number;
  /** After a record was stored, or skipped as already stored. */
  onApplied?(frame: DataFrame, applied: boolean): void;
}

export interface ProviderHostOptions {
  /** The `providers.d` directory. */
  directory: string;
  host: Component;
  /** Approval keys confirmed by a human. Read again before every start. */
  approvals: () => ReadonlySet<string> | Promise<ReadonlySet<string>>;
  /** Providers offered by other BB plugins. */
  announcements?: () => Promise<Announcement[]>;
}

function toRecord(frame: DataFrame): ProviderRecord {
  switch (frame.type) {
    case "on_evidence":
      return { kind: "evidence", evidence: frame.evidence };
    case "on_finding":
      return { kind: "finding", finding: frame.finding };
    case "on_coverage":
      return { kind: "coverage", coverage: frame.coverage };
  }
}

/** Discovers providers and runs the ones a human approved. */
export class ProviderHost {
  private readonly sessions = new Set<ProviderSession>();
  private readonly lifetime = new AbortController();

  constructor(private readonly options: ProviderHostOptions) {}

  async discover(): Promise<Discovery> {
    const approvals = await this.options.approvals();
    const found = await discoverProviders(this.options.directory, approvals);
    return mergeAnnouncements(found, (await this.options.announcements?.()) ?? [], approvals);
  }

  /** Handshake only: proves that an approved binary starts and is compatible. */
  async probe(providerId: string, signal?: AbortSignal): Promise<Welcome> {
    const { descriptor } = await this.requireApproved(providerId);
    const session = await this.open(descriptor, `run_${randomBytes(8).toString("hex")}`, signal);
    try {
      return session.welcome;
    } finally {
      await this.release(session);
    }
  }

  /**
   * Runs one provider and stores its records. The caller owns the state of the
   * run: a rejected promise means it must be suspended or marked as crashed.
   */
  async execute(
    store: RedlineStore,
    runId: string,
    providerId: string,
    request: Omit<RunRequest, "resume_from_seq">,
    handlers: ExecuteHandlers = {},
    signal?: AbortSignal,
  ): Promise<RunResult> {
    const { descriptor } = await this.requireApproved(providerId);
    if (handlers.claim) store.requireClaim(runId, handlers.claim);
    const session = await this.open(descriptor, runId, signal, Date.parse(request.deadline_utc));
    const { onOpen, onApplied, frameLimit, claim, stepId, coverageRef, ...forwarded } = handlers;
    try {
      onOpen?.(session.welcome);
      return await session.run(
        { ...request, resume_from_seq: store.cursor(runId, descriptor.id) },
        {
          ...forwarded,
          onMetric: (frame) => {
            if (frame.name === SPEND_METRIC.name) {
              const spend = () => store.applySpend(runId, frame.source, frame.seq, frame.value);
              const { applied } = claim ? store.withClaim(runId, claim, spend) : spend();
              if (!applied) return;
            }
            forwarded.onMetric?.(frame);
          },
          onRecord: (frame) => {
            let legacyRef: string | undefined;
            if (frame.type === "on_coverage" && coverageRef) {
              if (request.resume_token !== null) legacyRef = frame.coverage.coverage_ref;
              frame = { ...frame, coverage: { ...frame.coverage, coverage_ref: coverageRef(frame.coverage.coverage_ref) } };
            }
            const record = toRecord(frame);
            const { applied } = store.applyProviderRecord(runId, frame.source, frame.seq, record, {
              frameLimit, stepId, claim, legacyRef,
            });
            onApplied?.(frame, applied);
          },
        },
      );
    } finally {
      await this.release(session);
    }
  }

  /** Kills every running provider. Called when the plugin is disposed. */
  async dispose(): Promise<void> {
    this.lifetime.abort(new Error("the plugin was unloaded"));
    await Promise.allSettled([...this.sessions].map((session) => session.close()));
  }

  private async requireApproved(providerId: string): Promise<DiscoveredProvider> {
    const { providers } = await this.discover();
    const provider = providers.find((candidate) => candidate.descriptor.id === providerId);
    if (provider === undefined) throw new ProviderNotInstalled("The provider is not installed");
    if (!provider.approved) throw new ProviderNotApproved("A human must approve this provider first");
    return provider;
  }

  private async open(descriptor: ProviderDescriptor, runId: string, signal?: AbortSignal, deadline?: number): Promise<ProviderSession> {
    const combined = signal === undefined ? this.lifetime.signal : AbortSignal.any([signal, this.lifetime.signal]);
    const identity = { run_id: runId, span_id: randomBytes(8).toString("hex"), host: this.options.host };
    const session = await ProviderSession.open(descriptor, identity, combined, deadline);
    this.sessions.add(session);
    return session;
  }

  private async release(session: ProviderSession): Promise<void> {
    await session.close();
    this.sessions.delete(session);
  }
}
