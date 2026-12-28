// Runs a DAST scanner from an argument vector: no shell, a closed environment
// and a process group that is always stopped.
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { sanitizeBeforeHash } from "../../contracts/index";
import { requireProxyUrl } from "./proxy";
import {
  DastAdapterError,
  type DastCommand,
  type DastExecutionOptions,
  type DastExecutionResult,
} from "./types";

const MAX_PINNED_BYTES = 16 * 1024 * 1024;
const ALLOWED_ENV_KEYS = new Set([
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "http_proxy",
  "https_proxy",
  "ALL_PROXY",
  "all_proxy",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TZ",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
]);
const MAX_STDERR_CHARACTERS = 16 * 1024;
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
const KILL_GRACE_MS = 1_000;

/** Verifies a template or capture script before the tool is started. */
export function verifyPinnedFile(path: string, expectedSha256: string): void {
  if (!/^[0-9a-f]{64}$/.test(expectedSha256)) {
    throw new DastAdapterError("pin_mismatch", "the pinned SHA-256 is not a valid lowercase hex digest");
  }
  let descriptor: number;
  try {
    descriptor = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch {
    throw new DastAdapterError("pin_mismatch", "the pinned file cannot be opened");
  }
  try {
    const stats = fstatSync(descriptor);
    if (!stats.isFile() || stats.size > MAX_PINNED_BYTES) {
      throw new DastAdapterError("pin_mismatch", "the pinned file is not a regular file of acceptable size");
    }
    const hash = createHash("sha256");
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    let total = 0;
    for (;;) {
      const read = readSync(descriptor, buffer, 0, buffer.length, null);
      if (read === 0) break;
      total += read;
      if (total > MAX_PINNED_BYTES) {
        throw new DastAdapterError("pin_mismatch", "the pinned file is too large");
      }
      hash.update(buffer.subarray(0, read));
    }
    if (hash.digest("hex") !== expectedSha256) {
      throw new DastAdapterError("pin_mismatch", "the pinned file does not match its SHA-256");
    }
  } finally {
    closeSync(descriptor);
  }
}

export function validateArgv(argv: readonly string[]): void {
  if (argv.length === 0) throw new DastAdapterError("invalid_option", "the argument vector is empty");
  for (const argument of argv) {
    if (typeof argument !== "string") {
      throw new DastAdapterError("invalid_option", "every argument must be a string");
    }
    if (argument.includes("\0")) {
      throw new DastAdapterError("invalid_option", "an argument contains a NUL byte");
    }
  }
  if (!isAbsolute(argv[0]!)) {
    throw new DastAdapterError("invalid_option", "the executable must be an absolute path");
  }
}

function signalGroup(pid: number, signal: NodeJS.Signals): void {
  try {
    process.kill(-pid, signal);
  } catch {
    // ESRCH: the group is already gone.
  }
}

export async function runDastCommand(
  command: DastCommand,
  options: DastExecutionOptions = {},
): Promise<DastExecutionResult> {
  requireProxyUrl(command.proxyUrl);
  validateArgv(command.argv);
  for (const key of Object.keys(command.env)) {
    if (!ALLOWED_ENV_KEYS.has(key)) {
      throw new DastAdapterError("invalid_option", `environment variable ${key} is not allowed`);
    }
  }
  if (process.platform === "win32") {
    throw new DastAdapterError("not_supported", "network scanners run only on Linux and macOS");
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxOutputBytes = options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES;
  const [executable, ...args] = command.argv;
  // Some scanners fail or hang without HOME. A private empty one also keeps user configuration out.
  const home = await mkdtemp(join(tmpdir(), "redline-scanner-home-"));

  return await new Promise<DastExecutionResult>((resolve, reject) => {
    const child = spawn(executable!, args, {
      cwd: options.cwd,
      env: { ...command.env, HOME: home },
      shell: false,
      detached: true,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrText = "";
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let tooLarge = false;
    let killTimer: NodeJS.Timeout | undefined;
    let timeoutTimer: NodeJS.Timeout | undefined;

    const stop = () => {
      signalGroup(child.pid!, "SIGTERM");
      killTimer = setTimeout(() => signalGroup(child.pid!, "SIGKILL"), KILL_GRACE_MS);
      killTimer.unref();
    };
    const settle = (error: Error | null, result?: DastExecutionResult) => {
      if (settled) return;
      settled = true;
      if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      options.signal?.removeEventListener("abort", onAbort);
      if (error !== null) reject(error);
      else resolve(result!);
    };
    const onAbort = () => {
      aborted = true;
      stop();
    };

    timeoutTimer = setTimeout(() => {
      timedOut = true;
      stop();
    }, timeoutMs);
    timeoutTimer.unref();
    options.signal?.addEventListener("abort", onAbort, { once: true });
    if (options.signal?.aborted === true) onAbort();

    child.stdout.on("data", (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > maxOutputBytes) {
        tooLarge = true;
        stop();
        return;
      }
      stdout.push(chunk);
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (text: string) => {
      const room = MAX_STDERR_CHARACTERS - stderrText.length;
      if (room > 0) stderrText += text.slice(0, room);
    });
    child.once("error", (error: NodeJS.ErrnoException) => {
      settle(new DastAdapterError("process_failed", `the scanner did not start (${error.code ?? "unknown"})`));
    });
    child.once("close", (code, signal) => {
      signalGroup(child.pid!, "SIGKILL");
      if (timedOut) {
        settle(new DastAdapterError("timeout", "the scanner exceeded its timeout"));
      } else if (tooLarge) {
        settle(new DastAdapterError("output_too_large", "the scanner output exceeded the byte limit"));
      } else if (aborted) {
        settle(new DastAdapterError("process_failed", "the scanner run was aborted"));
      } else {
        settle(null, {
          exitCode: code,
          signal,
          stdout: Buffer.concat(stdout).toString("utf8"),
          stderr: sanitizeBeforeHash(stderrText).slice(0, MAX_STDERR_CHARACTERS),
        });
      }
    });
  }).finally(() => rm(home, { recursive: true, force: true }));
}
