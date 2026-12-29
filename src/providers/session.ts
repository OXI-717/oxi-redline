import {
  MAX_LINE_BYTES,
  SCHEMA_VERSION,
  parseContract,
  parseJson,
  sanitizeBeforeHash,
  sanitizeField,
  validateContract,
  type Commit,
  type Component,
  type Level,
  type Message,
  type OnCoverage,
  type OnEvidence,
  type OnFinding,
  type OnMetric,
  type OnProgress,
  type ProviderDescriptor,
  type RunStart,
  type TargetManifest,
  type Welcome,
} from "../contracts/index";
import { LineDecoder, ProtocolViolation, encodeLine } from "./ndjson";
import { ProviderProcess } from "./process";

const HOST_SOURCE = "host";
/** Metrics are lossy by design: at most this many per name and second. */
const MAX_METRICS_PER_SECOND = 10;
/** Metric names tracked per session. Frames of further names are dropped and counted. */
export const MAX_METRIC_NAMES = 256;
/**
 * Cost of model calls since the previous frame of this name. The budget depends
 * on it, so it is never rate limited or dropped.
 */
export const SPEND_METRIC = { name: "spend_usd", unit: "usd" } as const;
/** Time a provider has to exit after its commit. */
const EXIT_AFTER_COMMIT_MS = 2_000;

export interface SessionIdentity {
  run_id: string;
  span_id: string;
  host: Component;
}

export interface RunRequest {
  target_manifest: TargetManifest;
  level: Level;
  resume_token: string | null;
  resume_from_seq: number;
  deadline_utc: string;
  parameters: RunStart["parameters"];
}

export type DataFrame = OnEvidence | OnFinding | OnCoverage;

export interface RunHandlers {
  /** Called in order. Reading pauses until it returns. */
  onRecord(frame: DataFrame): void | Promise<void>;
  onProgress?(frame: OnProgress): void;
  onMetric?(frame: OnMetric): void;
}

export interface RunResult {
  outcome: Commit["outcome"];
  counts: Commit["counts"];
  metrics_dropped: number;
}

/** The provider reported a failure of its own. */
export class ProviderFailure extends Error {
  override readonly name = "ProviderFailure";
  constructor(
    readonly code: string,
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
  }
}

export class ProviderTimeout extends Error {
  override readonly name = "ProviderTimeout";
}

/** The run budget, rather than a provider's own handshake limit, expired. */
export class HandshakeDeadline extends ProviderTimeout {}

/** One provider process from handshake to commit. Any violation kills it. */
export class ProviderSession {
  private readonly decoder = new LineDecoder();
  private readonly chunks: AsyncIterator<Uint8Array>;
  private lines: Iterator<string, void> | undefined;
  private hostSeq = 0;
  private abortReason: Error | undefined;
  private welcomeFrame: Welcome | undefined;
  private readonly onAbort = () => void this.abort("the run was cancelled");

  private constructor(
    private readonly provider: ProviderProcess,
    private readonly descriptor: ProviderDescriptor,
    private readonly identity: SessionIdentity,
    private readonly signal: AbortSignal | undefined,
  ) {
    this.chunks = provider.stdout[Symbol.asyncIterator]() as AsyncIterator<Uint8Array>;
  }

  /** Starts the verified binary and completes `hello`/`welcome`. */
  static async open(
    descriptor: ProviderDescriptor,
    identity: SessionIdentity,
    signal?: AbortSignal,
    deadline = Infinity,
  ): Promise<ProviderSession> {
    signal?.throwIfAborted();
    if (Date.now() >= deadline) throw new ProviderTimeout("run deadline exceeded");
    parseContract("provider-descriptor", descriptor);
    const env: Record<string, string> = {};
    for (const name of descriptor.exec.env_allowlist) {
      const value = process.env[name];
      if (value !== undefined && sanitizeBeforeHash(value) === value) env[name] = value;
    }
    const provider = await ProviderProcess.start({
      path: descriptor.exec.path,
      args: descriptor.exec.args,
      sha256: descriptor.exec.sha256,
      env,
      killGraceMs: descriptor.limits.kill_grace_ms,
    });
    const session = new ProviderSession(provider, descriptor, identity, signal);
    signal?.addEventListener("abort", session.onAbort, { once: true });
    // The signal may have fired while the process was starting.
    if (signal?.aborted === true) session.onAbort();
    await session.guard(() => session.handshake(deadline));
    return session;
  }

  get welcome(): Welcome {
    return this.welcomeFrame!;
  }

  get pid(): number {
    return this.provider.pid;
  }

  /** Bounded, sanitized diagnostics of the provider. */
  get stderr(): string {
    return this.provider.stderr;
  }

  /** Kills the whole process group. Resolves when the provider is gone. */
  async abort(reason: string): Promise<void> {
    this.abortReason ??= new Error(reason);
    this.signal?.removeEventListener("abort", this.onAbort);
    await this.provider.kill();
  }

  async close(): Promise<void> {
    await this.abort("the session was closed");
  }

  /** Runs one job until its commit and returns the balances the host verified. */
  async run(request: RunRequest, handlers: RunHandlers): Promise<RunResult> {
    const deadline = Date.parse(request.deadline_utc);
    const checkDeadline = () => {
      if (Date.now() >= deadline) throw new ProviderTimeout("run deadline exceeded");
    };
    const execute = async () => {
      checkDeadline();
      this.send({ ...this.envelope("run_start"), ...request });
      const counts = { evidence: 0, findings: 0, coverage: 0 };
      const metrics = new Map<string, { second: number; count: number }>();
      let dropped = 0;
      let expected = request.resume_from_seq + 1;
      for (;;) {
        checkDeadline();
        const frame = await this.receiveWithPing();
        checkDeadline();
        if (frame.seq !== expected) throw new ProtocolViolation(`expected seq ${expected}, received ${frame.seq}`);
        expected += 1;
        switch (frame.type) {
          case "on_evidence":
            counts.evidence += 1;
            await handlers.onRecord(frame);
            break;
          case "on_finding":
            counts.findings += 1;
            await handlers.onRecord(frame);
            break;
          case "on_coverage":
            counts.coverage += 1;
            await handlers.onRecord(frame);
            break;
          case "on_progress":
            handlers.onProgress?.({
              ...frame,
              message: frame.message === null ? null : sanitizeField(frame.message, 1024),
            });
            break;
          case "on_metric": {
            if (frame.name === SPEND_METRIC.name) {
              if (frame.unit !== SPEND_METRIC.unit || !(frame.value >= 0)) {
                throw new ProtocolViolation("a spend metric must be a non-negative amount in usd");
              }
              handlers.onMetric?.(frame);
              break;
            }
            const second = Math.floor(performance.now() / 1000);
            const slot = metrics.get(frame.name);
            if (slot === undefined && metrics.size >= MAX_METRIC_NAMES) {
              dropped += 1;
              break;
            }
            const count = slot?.second === second ? slot.count + 1 : 1;
            metrics.set(frame.name, { second, count });
            if (count <= MAX_METRICS_PER_SECOND) handlers.onMetric?.(frame);
            else dropped += 1;
            break;
          }
          case "ping":
            this.send({ ...this.envelope("pong"), ping_seq: frame.seq });
            break;
          case "pong":
            break;
          case "error":
            if (frame.fatal) throw this.failure(frame);
            break;
          case "commit":
            for (const key of ["evidence", "findings", "coverage"] as const) {
              if (frame.counts[key] !== counts[key]) {
                throw new ProtocolViolation(`commit claims ${frame.counts[key]} ${key}, received ${counts[key]}`);
              }
            }
            await this.expectExit();
            checkDeadline();
            return { outcome: frame.outcome, counts, metrics_dropped: dropped };
          default:
            throw new ProtocolViolation(`unexpected ${frame.type} during a run`);
        }
      }
    };

    return this.guard(async () => {
      let timer: NodeJS.Timeout | undefined;
      const timeout = new Promise<never>((_, reject) => {
        const arm = () => {
          const remaining = deadline - Date.now();
          if (remaining <= 0) return reject(new ProviderTimeout("run deadline exceeded"));
          // Longer delays overflow Node's signed 32-bit timer range.
          timer = setTimeout(arm, Math.min(remaining, 0x7fffffff));
        };
        if (Number.isFinite(deadline)) arm();
      });
      try {
        return await Promise.race([execute(), timeout]);
      } finally {
        clearTimeout(timer);
      }
    });
  }

  private async handshake(deadline: number): Promise<void> {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new ProviderTimeout("run deadline exceeded");
    this.send({
      ...this.envelope("hello"),
      host: this.identity.host,
      supported_schema_versions: [SCHEMA_VERSION],
      required_capabilities: this.descriptor.required_capabilities,
      max_line_bytes: MAX_LINE_BYTES,
    });
    const timeout = this.descriptor.limits.handshake_timeout_ms;
    const frame = await this.within(this.nextMessage(), Math.min(remaining, timeout),
      remaining <= timeout ? "deadline" : "handshake");
    if (frame.type === "error") throw this.failure(frame);
    if (frame.type !== "welcome") throw new ProtocolViolation("the first message must be welcome");
    if (frame.provider.version !== this.descriptor.version) {
      throw new ProtocolViolation("the provider version differs from its descriptor");
    }
    const available = new Set(
      frame.capabilities.filter((entry) => entry.state === "available").map((entry) => entry.name),
    );
    const missing = this.descriptor.required_capabilities.find((name) => !available.has(name));
    if (missing !== undefined) throw new ProtocolViolation(`capability ${missing} is not available`);
    this.welcomeFrame = frame;
  }

  private envelope<T extends Message["type"]>(type: T) {
    const seq = this.hostSeq;
    this.hostSeq += 1;
    const { run_id, span_id } = this.identity;
    return { schema_version: SCHEMA_VERSION, type, run_id, span_id, source: HOST_SOURCE, seq } as const;
  }

  private send(message: Message): void {
    const result = validateContract("provider-protocol", message);
    if (!result.ok) throw new ProtocolViolation(`refusing to send: ${result.problems.join("; ")}`);
    this.provider.stdin.write(encodeLine(message));
  }

  private failure(frame: Extract<Message, { type: "error" }>): ProviderFailure {
    return new ProviderFailure(frame.code, sanitizeField(frame.message, 1024), frame.retryable);
  }

  /** Pings once at half of the idle timeout, then gives up. */
  private async receiveWithPing(): Promise<Message> {
    const half = Math.ceil(this.descriptor.limits.idle_timeout_ms / 2);
    const next = this.nextMessage();
    try {
      return await this.within(next, half, "idle");
    } catch (error) {
      if (!(error instanceof ProviderTimeout)) throw error;
      this.send(this.envelope("ping"));
      return this.within(next, half, "idle");
    }
  }

  private async within<T>(work: Promise<T>, timeoutMs: number, phase: string): Promise<T> {
    // The loser of the race may reject later, when the process is killed.
    work.catch(() => {});
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        reject(phase === "deadline" ? new HandshakeDeadline("run deadline exceeded") : new ProviderTimeout(`${phase} timeout`));
      }, timeoutMs);
    });
    try {
      return await Promise.race([work, timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async nextLine(): Promise<string | null> {
    for (;;) {
      const line = this.lines?.next();
      if (line !== undefined && line.done !== true) return line.value;
      const chunk = await this.chunks.next();
      if (chunk.done === true) {
        this.decoder.end();
        return null;
      }
      this.lines = this.decoder.push(chunk.value);
    }
  }

  private async nextMessage(): Promise<Message> {
    const line = await this.nextLine();
    if (line === null) throw new ProtocolViolation("the provider ended before its commit");
    let document: unknown;
    try {
      document = parseJson(line);
    } catch {
      throw new ProtocolViolation("a line is not valid or not unambiguous JSON");
    }
    const result = validateContract("provider-protocol", document);
    if (!result.ok) throw new ProtocolViolation(`invalid message: ${result.problems.join("; ")}`);
    const message = result.value;
    if (message.run_id !== this.identity.run_id || message.span_id !== this.identity.span_id) {
      throw new ProtocolViolation("a message belongs to another run or span");
    }
    if (message.source !== this.descriptor.id) throw new ProtocolViolation("a message has a foreign source");
    return message;
  }

  /** Nothing may follow a commit, and the provider must exit cleanly. */
  private async expectExit(): Promise<void> {
    this.provider.stdin.end();
    const line = await this.within(this.nextLine(), EXIT_AFTER_COMMIT_MS, "exit");
    if (line !== null) throw new ProtocolViolation("a message follows the commit");
    const { code } = await this.within(this.provider.exited, EXIT_AFTER_COMMIT_MS, "exit");
    if (code !== 0) throw new ProtocolViolation(`the provider exited with code ${code} after its commit`);
  }

  /** Any failure ends the process group before the error is reported. */
  private async guard<T>(work: () => Promise<T>): Promise<T> {
    try {
      const result = await work();
      if (this.abortReason !== undefined) throw this.abortReason;
      return result;
    } catch (error) {
      const reason = this.abortReason ?? error;
      await this.abort(reason instanceof ProviderTimeout ? reason.message : "the session failed");
      throw reason;
    }
  }
}
