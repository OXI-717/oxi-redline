// Positive evidence that a scanner reached its target. A silent scanner and a
// proxy error page both look like a clean run, so neither may become a pass.

/** Identifies a target by host and port, whatever path was requested. */
export function targetKey(value: string): string | null {
  try {
    const url = new URL(value.includes("://") ? value : `https://${value}`);
    if (url.hostname === "") return null;
    const port = url.port !== "" ? url.port : url.protocol === "http:" ? "80" : "443";
    return `${url.hostname.toLowerCase()}:${port}`;
  } catch {
    return null;
  }
}

/** Whether the target itself answered, as opposed to a proxy or gateway refusing. */
export function answeredByTarget(status: number | null, body: string | null = null): boolean {
  if (status === null || status < 100) return false;
  if (status === 407 || status === 429 || status >= 500) return false;
  // The scope proxy refuses in plain text: "<status> <reason>".
  if ((status === 400 || status === 403 || status === 405) && body?.trimStart().startsWith(`${status} `) === true) {
    return false;
  }
  return true;
}

export interface TargetReach {
  /** Why a host may not be recorded as covered, or null when every target on it answered. */
  unconfirmed(host: string): string | null;
  /** Hosts of the in-scope targets. */
  hosts: readonly string[];
}

/** `answered` holds the keys of targets for which an answer was recorded. */
export function targetReach(targets: readonly string[], answered: ReadonlySet<string>): TargetReach {
  const keys = new Set(targets.map(targetKey).filter((key): key is string => key !== null));
  const hostOf = (key: string): string => key.slice(0, key.lastIndexOf(":"));
  return {
    hosts: [...new Set([...keys].map(hostOf))],
    unconfirmed(host: string): string | null {
      const own = [...keys].filter((key) => hostOf(key) === host);
      const missing = (own.length > 0 ? own : [...answered].some((key) => hostOf(key) === host) ? [] : [host]).filter(
        (key) => !answered.has(key),
      );
      return missing.length === 0 ? null : `no answer from the target was recorded for ${missing.join(", ")}`;
    },
  };
}

export function exitProblem(tool: string, exitCode: number | null | undefined): string | null {
  if (exitCode === 0) return null;
  if (exitCode === null || exitCode === undefined) return `the exit code of ${tool} is unknown`;
  return `${tool} exited with code ${exitCode}`;
}
