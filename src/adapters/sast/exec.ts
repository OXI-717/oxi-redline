import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { chmod, mkdtemp, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join, sep } from "node:path";
import { ENV_NAMES, compareReleases, sanitizeBeforeHash } from "../../contracts/index";
import { SastExecutionError, type CommandRunner, type ExecRequest, type ExecResult } from "./types";

const pathSeparator = sep;

const MAX_BINARY_BYTES = 512 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const DEFAULT_KILL_GRACE_MS = 2_000;
const ALLOWED_ENV_SET = new Set<string>(ENV_NAMES);
const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * Copies the binary to a private directory while computing its SHA-256 digest.
 * Executing the verified copy closes the TOCTOU gap between hashing and spawn.
 */
export async function copyAndVerifyBinary(
  binaryPath: string,
  expectedSha256: string,
  stagingDir: string,
): Promise<string> {
  if (!isAbsolute(binaryPath)) {
    throw new SastExecutionError("invalid_path", "tool binaryPath must be an absolute path");
  }
  if (!SHA256_HEX.test(expectedSha256)) {
    throw new SastExecutionError("sha256_mismatch", "expectedSha256 must be a 64-character lowercase hex digest");
  }

  const source = await open(binaryPath, constants.O_RDONLY).catch(() => {
    throw new SastExecutionError("spawn_failed", "tool binary cannot be opened");
  });

  try {
    const stats = await source.stat();
    if (!stats.isFile() || stats.size === 0 || stats.size > MAX_BINARY_BYTES) {
      throw new SastExecutionError("invalid_path", "tool binary is not a regular file within size bounds");
    }

    const copyPath = join(stagingDir, basename(binaryPath));
    const target = await open(copyPath, "wx", 0o600);
    const hasher = createHash("sha256");

    try {
      const buffer = Buffer.allocUnsafe(1024 * 1024);
      let total = 0;
      for (;;) {
        const { bytesRead } = await source.read(buffer, 0, buffer.length, null);
        if (bytesRead === 0) break;
        total += bytesRead;
        if (total > MAX_BINARY_BYTES) {
          throw new SastExecutionError("invalid_path", "tool binary exceeded maximum permitted size");
        }
        const chunk = buffer.subarray(0, bytesRead);
        hasher.update(chunk);
        await target.writeFile(chunk);
      }
    } finally {
      await target.close();
    }

    const actualDigest = hasher.digest("hex");
    if (actualDigest !== expectedSha256) {
      throw new SastExecutionError("sha256_mismatch", "tool binary SHA-256 does not match pinned digest");
    }
    await chmod(copyPath, 0o500);
    return copyPath;
  } finally {
    await source.close();
  }
}

export function filterAllowedEnv(
  requested?: Readonly<Record<string, string>>,
  trustedPathDirs?: readonly string[],
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const name of ENV_NAMES) {
    const hostVal = process.env[name];
    if (hostVal !== undefined) clean[name] = hostVal;
  }
  if (requested) {
    for (const [key, value] of Object.entries(requested)) {
      if (ALLOWED_ENV_SET.has(key)) {
        clean[key] = value;
      }
    }
  }
  // PATH is not part of the frozen env allowlist: the closed child env has no
  // PATH at all. Tools that must exec another binary (gitleaks `git` mode)
  // pass an explicit, vetted directory list here instead of inheriting the
  // host PATH, which could resolve to attacker-controlled or unusual `git`.
  if (trustedPathDirs !== undefined && trustedPathDirs.length > 0) {
    const dirs = [...new Set(trustedPathDirs.filter((dir) => isAbsolute(dir)))];
    if (dirs.length > 0) {
      clean.PATH = dirs.join(pathSeparator);
    }
  }
  return clean;
}

export function verifyMinimumSemver(actualVersion: string, minimumVersion: string, toolName: string): void {
  const cleaned = actualVersion.trim().replace(/^v/i, "");
  if (!/^\d+\.\d+\.\d+/.test(cleaned)) {
    throw new SastExecutionError("version_mismatch", `${toolName} reported an unparseable version`);
  }
  if (compareReleases(cleaned, minimumVersion) < 0) {
    throw new SastExecutionError(
      "version_mismatch",
      `${toolName} version ${cleaned} is below pinned minimum ${minimumVersion}`,
    );
  }
}

function signalProcessGroup(pid: number | undefined, signal: NodeJS.Signals): void {
  if (pid === undefined) return;
  try {
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {
      // Already exited.
    }
  }
}

/**
 * Default safe process runner: strictly argv-array spawn (`shell: false`),
 * verified binary copy, allowlisted env, bounded output buffers, and hard
 * process-group timeout termination.
 */
export class SafeArgvRunner implements CommandRunner {
  async run(request: ExecRequest): Promise<ExecResult> {
    if (process.platform === "win32") {
      throw new SastExecutionError("not_supported", "isolated process-group SAST execution is not supported on Windows");
    }

    const maxBytes = request.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
    const killGraceMs = request.killGraceMs ?? DEFAULT_KILL_GRACE_MS;
    const stagingDir = await mkdtemp(join(tmpdir(), "redline-sast-bin-"));
    const started = Date.now();

    try {
      const verifiedPath = await copyAndVerifyBinary(request.binaryPath, request.expectedSha256, stagingDir);
      const child = spawn(verifiedPath, [...request.argv], {
        cwd: request.cwd,
        env: filterAllowedEnv(request.env, request.trustedPathDirs),
        shell: false,
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });

      return await new Promise<ExecResult>((resolve, reject) => {
        const stdoutChunks: Buffer[] = [];
        const stderrChunks: Buffer[] = [];
        let stdoutBytes = 0;
        let stderrBytes = 0;
        let timedOut = false;
        let settled = false;
        let graceTimer: NodeJS.Timeout | undefined;

        const timeoutTimer = setTimeout(() => {
          timedOut = true;
          signalProcessGroup(child.pid, "SIGTERM");
          graceTimer = setTimeout(() => {
            signalProcessGroup(child.pid, "SIGKILL");
          }, killGraceMs);
        }, request.timeoutMs);

        child.stdout.on("data", (chunk: Buffer) => {
          const remaining = maxBytes - stdoutBytes;
          if (remaining > 0) {
            stdoutChunks.push(chunk.subarray(0, remaining));
            stdoutBytes += Math.min(chunk.length, remaining);
          }
        });

        child.stderr.on("data", (chunk: Buffer) => {
          const remaining = maxBytes - stderrBytes;
          if (remaining > 0) {
            stderrChunks.push(chunk.subarray(0, remaining));
            stderrBytes += Math.min(chunk.length, remaining);
          }
        });

        child.once("error", (err: NodeJS.ErrnoException) => {
          clearTimeout(timeoutTimer);
          if (graceTimer) clearTimeout(graceTimer);
          if (!settled) {
            settled = true;
            reject(
              new SastExecutionError(
                "spawn_failed",
                `failed to start SAST binary: ${sanitizeBeforeHash(err.code ?? "unknown")}`,
              ),
            );
          }
        });

        child.once("close", (code, signal) => {
          clearTimeout(timeoutTimer);
          if (graceTimer) clearTimeout(graceTimer);
          signalProcessGroup(child.pid, "SIGKILL");
          if (!settled) {
            settled = true;
            resolve({
              exitCode: code,
              signal,
              stdout: Buffer.concat(stdoutChunks).toString("utf8"),
              stderr: Buffer.concat(stderrChunks).toString("utf8"),
              timedOut,
              durationMs: Date.now() - started,
            });
          }
        });
      });
    } finally {
      await rm(stagingDir, { recursive: true, force: true });
    }
  }
}
