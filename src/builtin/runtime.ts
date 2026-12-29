// The provider side of the stdio protocol: one handshake, one job, one commit.
// Host frames keep being read while the job runs, so a ping is answered during
// a long scan.
import type { ChildProcess } from "node:child_process";
import { subscribe, unsubscribe } from "node:diagnostics_channel";
import type { Readable, Writable } from "node:stream";
import {
  SCHEMA_VERSION,
  parseContract,
  parseJson,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRecord,
  type Finding,
  type Message,
  type RunStart,
} from "../contracts/index";
import { LineDecoder, ProtocolViolation, encodeLine } from "../providers/ndjson";

export interface Identity {
  id: string;
  version: string;
}

/** A module did not do its work. It is recorded as a gap, never as a pass. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  constructor(
    readonly status: "no_data" | "not_supported",
    message: string,
  ) {
    super(message);
  }
}

export interface Job {
  readonly providerId: string;
  readonly start: RunStart;
  readonly signal: AbortSignal;
  evidence(record: EvidenceRecord): Promise<void>;
  finding(finding: Finding): Promise<void>;
  /** Sent before the commit. One entry per reference: the worst status wins. */
  coverage(entry: CoverageEntry): void;
  gap(ref: string, status: CoverageStatus, reason: string): void;
  progress(phase: string, completed: number, total: number | null): Promise<void>;
  metric(name: string, value: number): Promise<void>;
}

const WORST: Record<CoverageStatus, number> = { pass: 0, not_supported: 1, no_data: 2, fail: 3 };

/**
 * The ledger keeps the latest entry per source and reference, and every job of
 * this provider has the same source. This suffix keeps a later module or step
 * from replacing a gap of another one. The same job, retried, gets the same
 * suffix and so replaces its own entries.
 */
function jobSuffix(parameters: RunStart["parameters"]): string {
  const word = (value: unknown) => (typeof value === "string" && /^[a-z][a-z0-9_]{0,31}$/.test(value) ? value : null);
  const kind = [word(parameters.module) ?? "unknown", word(parameters.tool)].filter((part) => part !== null).join("/");
  return ` [${kind} ${sha256Hex(JSON.stringify(Object.entries(parameters).sort())).slice(0, 8)}]`;
}

/** The host knows the plan step. Keep its full key outside the v1 parameter budget. */
export function stepCoverageRef(ref: string, key: string): string {
  const suffix = ` [step ${key}]`;
  return Array.from(ref).slice(0, 2048 - suffix.length).join("") + suffix;
}

/** Process groups the job started: they must not outlive a stopped provider. */
function trackChildren(): { kill(): void; dispose(): void } {
  const children = new Set<ChildProcess>();
  const onChild = (message: unknown) => void children.add((message as { process: ChildProcess }).process);
  subscribe("child_process", onChild);
  return {
    kill: () => {
      for (const { pid, exitCode, signalCode } of children) {
        if (pid === undefined || exitCode !== null || signalCode !== null) continue;
        try {
          process.kill(-pid, "SIGKILL");
        } catch {
          // Not a group leader, or already gone.
        }
      }
    },
    dispose: () => void unsubscribe("child_process", onChild),
  };
}

export async function serveJob(
  identity: Identity,
  capabilities: readonly string[],
  work: (job: Job) => Promise<void>,
  input: Readable = process.stdin,
  output: Writable = process.stdout,
): Promise<void> {
  const abort = new AbortController();
  const children = trackChildren();
  const onTerminate = () => {
    children.kill();
    process.exit(143);
  };
  process.once("SIGTERM", onTerminate);

  const decoder = new LineDecoder();
  const chunks = input[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
  const pending: string[] = [];
  const next = async (): Promise<Message | null> => {
    while (pending.length === 0) {
      const { value, done } = await chunks.next();
      if (done === true) return null;
      pending.push(...decoder.push(value));
    }
    return parseContract("provider-protocol", parseJson(pending.shift()!));
  };

  const write = (message: Message): Promise<void> =>
    new Promise((resolve, reject) => {
      parseContract("provider-protocol", message);
      output.write(encodeLine(message), (error) => (error == null ? resolve() : reject(error)));
    });

  try {
    const hello = await next();
    if (hello?.type !== "hello") throw new ProtocolViolation("the first message must be hello");
    const base = { schema_version: SCHEMA_VERSION as typeof SCHEMA_VERSION, run_id: hello.run_id, span_id: hello.span_id, source: identity.id };
    await write({
      ...base,
      type: "welcome",
      seq: 0,
      provider: { name: identity.id, version: identity.version },
      accepted_schema_version: SCHEMA_VERSION,
      capabilities: ["handshake", ...capabilities].map((name) => ({ name, state: "available" as const })),
      capability_bitmap: 1,
      max_line_bytes: 1_048_576,
    });

    const start = await next();
    if (start?.type !== "run_start") throw new ProtocolViolation("expected run_start");
    let seq = start.resume_from_seq;
    let done = false;
    const send = (body: Record<string, unknown>) => write({ ...base, seq: ++seq, ...body } as unknown as Message);

    const reading = (async () => {
      for (;;) {
        const message = await next();
        if (done) return;
        if (message === null) {
          // The host is gone: nothing may keep running for it.
          children.kill();
          process.exit(1);
        }
        if (message.type === "ping") await send({ type: "pong", ping_seq: message.seq });
      }
    })();
    reading.catch(() => {});

    const counts = { evidence: 0, findings: 0, coverage: 0 };
    const ledger = new Map<string, CoverageEntry>();
    const suffix = jobSuffix(start.parameters);
    const coverage = (entry: CoverageEntry) => {
      const own = {
        ...entry,
        source: identity.id,
        coverage_ref: `${entry.coverage_ref.slice(0, 2048 - suffix.length)}${suffix}`,
      };
      const known = ledger.get(own.coverage_ref);
      if (known === undefined || WORST[own.status] > WORST[known.status]) ledger.set(own.coverage_ref, own);
    };
    const job: Job = {
      providerId: identity.id,
      start,
      signal: abort.signal,
      evidence: async (record) => {
        counts.evidence += 1;
        await send({ type: "on_evidence", evidence: record });
      },
      finding: async (finding) => {
        counts.findings += 1;
        await send({ type: "on_finding", finding });
      },
      coverage,
      gap: (ref, status, reason) =>
        coverage(
          parseContract("coverage-ledger", {
            schema_version: SCHEMA_VERSION,
            run_id: start.run_id,
            source: identity.id,
            coverage_ref: ref,
            status,
            llm_status: null,
            guarantee_level: "none",
            reason: status === "pass" ? null : sanitizeField(reason, 1024),
            ts: new Date().toISOString(),
            evidence_id: null,
          }),
        ),
      progress: (phase, completed, total) => send({ type: "on_progress", phase, completed, total, message: null }),
      metric: (name, value) =>
        send({ type: "on_metric", name, unit: "count", value, window_ms: 1000, labels: {}, metrics_dropped: 0 }),
    };

    try {
      await work(job);
      for (const entry of ledger.values()) {
        counts.coverage += 1;
        await send({ type: "on_coverage", coverage: entry });
      }
      await send({ type: "commit", outcome: "completed", counts });
    } catch (error) {
      // The message of an unexpected error may carry a path or a value.
      const code = (error as NodeJS.ErrnoException | null)?.code;
      await send({
        type: "error",
        code: "module_failed",
        message: `the module failed unexpectedly${typeof code === "string" ? ` (${code})` : ""}`,
        fatal: true,
        retryable: false,
      });
    }
    done = true;
  } finally {
    abort.abort();
    children.kill();
    children.dispose();
    process.off("SIGTERM", onTerminate);
    input.destroy();
  }
}
