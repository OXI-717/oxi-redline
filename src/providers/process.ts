// Starts provider binaries: no shell, no PATH lookup, verified bytes only, and
// a whole process group that can always be killed.
import { spawn, type ChildProcessByStdio } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { chmod, mkdtemp, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join } from "node:path";
import type { Readable, Writable } from "node:stream";
import { sanitizeBeforeHash } from "../contracts/index";

const MAX_BINARY_BYTES = 512 * 1024 * 1024;
const MAX_STDERR_CHARACTERS = 16 * 1024;

export class ProviderStartError extends Error {
  override readonly name = "ProviderStartError";
}

/**
 * On Windows a provider and its children cannot be stopped as one group yet:
 * that needs a Job Object. An honest refusal is better than orphan processes.
 */
export class ProviderPlatformError extends ProviderStartError {
  readonly code = "not_supported";
}

export interface ProcessSpec {
  path: string;
  args: readonly string[];
  sha256: string;
  env: Readonly<Record<string, string>>;
  killGraceMs: number;
}

export interface ExitStatus {
  code: number | null;
  signal: NodeJS.Signals | null;
}

/**
 * Copies the binary into a private directory while hashing it and returns the
 * copy. Running the verified copy closes the gap between check and start.
 */
async function verifiedCopy(path: string, sha256: string, directory: string): Promise<string> {
  if (!isAbsolute(path)) throw new ProviderStartError("the provider path must be absolute");
  const source = await open(path, constants.O_RDONLY).catch(() => {
    throw new ProviderStartError("the provider binary cannot be opened");
  });
  try {
    const stats = await source.stat();
    if (!stats.isFile() || stats.size > MAX_BINARY_BYTES) {
      throw new ProviderStartError("the provider binary is not a regular file of acceptable size");
    }
    const copy = join(directory, basename(path));
    const target = await open(copy, "wx", 0o600);
    const hash = createHash("sha256");
    try {
      const buffer = Buffer.allocUnsafe(1024 * 1024);
      let total = 0;
      for (;;) {
        const { bytesRead } = await source.read(buffer, 0, buffer.length, null);
        if (bytesRead === 0) break;
        total += bytesRead;
        if (total > MAX_BINARY_BYTES) throw new ProviderStartError("the provider binary is too large");
        hash.update(buffer.subarray(0, bytesRead));
        await target.writeFile(buffer.subarray(0, bytesRead));
      }
    } finally {
      await target.close();
    }
    if (hash.digest("hex") !== sha256) throw new ProviderStartError("the provider binary does not match its SHA-256");
    await chmod(copy, 0o500);
    return copy;
  } finally {
    await source.close();
  }
}

export class ProviderProcess {
  readonly stdin: Writable;
  readonly stdout: Readable;
  readonly exited: Promise<ExitStatus>;
  private stderrText = "";
  private alive = true;
  private killing: Promise<ExitStatus> | undefined;

  private constructor(
    private readonly child: ChildProcessByStdio<Writable, Readable, Readable>,
    private readonly killGraceMs: number,
    directory: string,
  ) {
    this.stdin = child.stdin;
    this.stdout = child.stdout;
    // A provider that exits early must not crash the host with EPIPE.
    child.stdin.on("error", () => {});
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (text: string) => {
      const room = MAX_STDERR_CHARACTERS - this.stderrText.length;
      if (room > 0) this.stderrText += text.slice(0, room);
    });
    this.exited = new Promise((resolve) => {
      child.once("exit", (code, signal) => {
        this.alive = false;
        // Descendants may outlive the leader: they share its group.
        this.signalGroup("SIGKILL");
        const settle = () => resolve({ code, signal });
        rm(directory, { recursive: true, force: true }).then(settle, settle);
      });
    });
  }

  static async start(spec: ProcessSpec): Promise<ProviderProcess> {
    if (process.platform === "win32") {
      throw new ProviderPlatformError("not_supported: providers cannot run on Windows yet");
    }
    const directory = await mkdtemp(join(tmpdir(), "redline-provider-"));
    try {
      const executable = await verifiedCopy(spec.path, spec.sha256, directory);
      const child = spawn(executable, [...spec.args], {
        cwd: directory,
        env: { ...spec.env },
        shell: false,
        detached: true,
        stdio: ["pipe", "pipe", "pipe"],
      });
      await new Promise<void>((resolve, reject) => {
        child.once("spawn", resolve);
        child.once("error", (error: NodeJS.ErrnoException) => {
          reject(new ProviderStartError(`the provider did not start: ${error.code ?? "unknown error"}`));
        });
      });
      return new ProviderProcess(child, spec.killGraceMs, directory);
    } catch (error) {
      await rm(directory, { recursive: true, force: true });
      throw error;
    }
  }

  get pid(): number {
    return this.child.pid!;
  }

  /** Bounded and sanitized: provider output is untrusted. */
  get stderr(): string {
    return sanitizeBeforeHash(this.stderrText).slice(0, MAX_STDERR_CHARACTERS);
  }

  /** SIGTERM to the group, a grace period, then SIGKILL to the group. */
  kill(): Promise<ExitStatus> {
    this.killing ??= this.terminate();
    return this.killing;
  }

  private async terminate(): Promise<ExitStatus> {
    if (!this.alive) return this.exited;
    this.signalGroup("SIGTERM");
    const timer = setTimeout(() => this.signalGroup("SIGKILL"), this.killGraceMs);
    try {
      return await this.exited;
    } finally {
      clearTimeout(timer);
    }
  }

  private signalGroup(signal: NodeJS.Signals): void {
    try {
      process.kill(-this.pid, signal);
    } catch {
      // ESRCH: the group is already gone.
    }
  }
}
