// What a module may send traffic to. The core authorized the manifest; the
// module holds every address, method and path of its own requests against it.
import { hostMatchesAllowed, parseHttpUrl, requireProxyUrl } from "../adapters/dast/index";
import { LEVELS, type TargetManifest } from "../contracts/index";
import { optionalString, type Parameters } from "./input";
import { Refusal, type Job } from "./runtime";

export function requireTraffic(job: Job): void {
  if (job.start.level === "L0") throw new Refusal("not_supported", "level L0 sends no traffic");
}

/** `AUTHORIZATION.md` permits active checks with test accounts from level L2 on. */
export function requireActiveLevel(job: Job): void {
  if (LEVELS.indexOf(job.start.level) < LEVELS.indexOf("L2")) {
    throw new Refusal("not_supported", `level ${job.start.level} permits no active check: level L2 or higher is needed`);
  }
}

/** Without a proxy there is no route to the target, so nothing starts. */
export function requireProxy(parameters: Parameters): string {
  const value = optionalString(parameters, "proxy_url");
  try {
    return requireProxyUrl(value);
  } catch {
    throw new Refusal("not_supported", "a valid proxy_url is required: no request is sent without a scope proxy");
  }
}

/** One spelling of a path for comparison: decoded, without parameters and doubled slashes. */
function comparable(path: string): string | null {
  if (/%2f|%5c|\\/i.test(path)) return null;
  try {
    const decoded = decodeURIComponent(path);
    // What still holds `%` after one decoding may be decoded again by a server: not canonical.
    if (decoded.includes("%")) return null;
    const cleaned = decoded.replace(/;[^/]*/g, "").replace(/\/{2,}/g, "/").toLowerCase();
    return cleaned.length > 1 ? cleaned.replace(/\/$/, "") : cleaned;
  } catch {
    return null;
  }
}

function excluded(manifest: TargetManifest, pathname: string): boolean {
  if (manifest.excluded_paths.length === 0) return false;
  const path = comparable(pathname);
  // A path that cannot be compared safely counts as excluded.
  if (path === null) return true;
  return manifest.excluded_paths.some((entry) => {
    const root = comparable(entry);
    return root === null || root === "/" || path === root || path.startsWith(`${root}/`);
  });
}

/** Refuses a URL outside the hosts, ports or paths of the manifest, or a method it does not allow. */
export function requireInScope(manifest: TargetManifest, raw: string, methods: readonly string[]): URL {
  const outside = (what: string) => new Refusal("not_supported", `${what} is outside the manifest scope`);
  let url: URL;
  try {
    url = parseHttpUrl(raw, "URL");
  } catch {
    throw new Refusal("no_data", "a target URL is not a plain http or https URL");
  }
  if (!hostMatchesAllowed(url.hostname, manifest.allowed_hosts)) throw outside("a target host");
  const port = Number(url.port || (url.protocol === "https:" ? 443 : 80));
  if (!manifest.allowed_ports.includes(port)) throw outside("a target port");
  if (methods.some((method) => !(manifest.allowed_methods as readonly string[]).includes(method))) {
    throw outside("a request method");
  }
  if (excluded(manifest, url.pathname)) throw outside("a target path");
  return url;
}
