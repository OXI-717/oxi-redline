import type { Finding } from "../../contracts/index";
import { ProbeError, type HttpMethod, type ProbeCheck, type ProbeKind } from "./types";

/** Attack classes each check is able to judge. */
const ATTACK_CLASSES: Record<ProbeKind, readonly string[]> = {
  bola: ["bola", "idor"],
  "mass-assignment": ["mass-assignment"],
  "session-revocation": ["session-revocation"],
  "webhook-signature": ["webhook-signature"],
  "rate-limit-xff": ["rate-limit-xff", "rate-limit"],
};

function routeOf(check: ProbeCheck): { method: HttpMethod; path: string } {
  switch (check.kind) {
    case "bola":
      return { method: check.method ?? "GET", path: check.pathTemplate };
    case "mass-assignment":
      return { method: check.method ?? "PATCH", path: check.path };
    case "session-revocation":
      return { method: "GET", path: check.checkPath };
    case "webhook-signature":
      return { method: check.method ?? "POST", path: check.path };
    case "rate-limit-xff":
      return { method: check.method ?? "GET", path: check.path };
  }
}

/** Path without query, with `{id}` and `:id` parameters written alike. */
function comparablePath(path: string): string {
  return path.split("?", 1)[0]!.replace(/\{[^/{}]*\}|(?<=\/):[A-Za-z_]\w*/g, "{}");
}

/**
 * A verdict is only about the candidate it was run for: same run, same asset,
 * an attack class the check can judge and the same route. Anything else is
 * refused before a request is sent.
 */
export function bindCandidate(runId: string, finding: Finding, check: ProbeCheck): void {
  const refuse = (what: string): never => {
    throw new ProbeError("candidate_mismatch", `the candidate does not belong to this check: ${what} differs`);
  };
  if (finding.run_id !== runId) refuse("run_id");
  if (!ATTACK_CLASSES[check.kind].includes(finding.attack_class)) refuse("attack class");

  let target: URL;
  try {
    target = new URL(check.baseUrl);
  } catch {
    throw new ProbeError("invalid_config", "baseUrl is not a valid URL");
  }
  const assets = check.asset === undefined ? [target.hostname, target.host, target.origin] : [check.asset];
  if (!assets.some((asset) => asset.toLowerCase() === finding.asset.toLowerCase())) refuse("asset");

  const location = /^([A-Z]+) (\S+)$/.exec(finding.location);
  if (location === null) refuse("route");
  const route = routeOf(check);
  let path = location![2]!;
  if (/^https?:\/\//i.test(path)) {
    const url = URL.parse(path);
    if (url === null || url.origin !== target.origin) refuse("origin");
    path = decodeURI(url!.pathname);
  }
  if (location![1] !== route.method || comparablePath(path) !== comparablePath(route.path)) refuse("route");
}
