import { realpath } from "node:fs/promises";
import { isAbsolute, resolve, sep } from "node:path";
import { GitHistoryError } from "./git-history";
import { SastExecutionError } from "./types";

/**
 * A failure as a coverage reason. Errors of this adapter are written without
 * paths; anything else (a raw filesystem error) is reduced to its code.
 */
export function describeFailure(error: unknown): string {
  if (error instanceof SastExecutionError || error instanceof GitHistoryError) return error.message;
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === "string" && /^[A-Z0-9_]+$/.test(code) ? `filesystem error ${code}` : "unexpected error";
}

/**
 * The real path of an operator-supplied rules or config file. It must be
 * absolute and lie outside the scanned target: the scanner runs inside a copy
 * of the repository, where a relative path would resolve to the repository's
 * own file. `targetDir` may be unresolvable only for a synthetic test target.
 */
export async function resolveOutsideTarget(path: string, targetDir: string, label: string): Promise<string> {
  if (!isAbsolute(path)) {
    throw new SastExecutionError("invalid_path", `${label} must be an absolute path`);
  }
  const real = await realpath(path).catch((error: unknown) => {
    throw new SastExecutionError("invalid_path", `${label} cannot be resolved: ${describeFailure(error)}`);
  });
  const target = await realpath(resolve(targetDir)).catch(() => resolve(targetDir));
  if (real === target || real.startsWith(target.endsWith(sep) ? target : `${target}${sep}`)) {
    throw new SastExecutionError(
      "invalid_path",
      `${label} is inside the scanned target; a repository must not control its own scanning rules`,
    );
  }
  return real;
}
