import { DastAdapterError } from "./types";

/** `*.example.com` matches subdomains only, never the apex. Exact hosts are case-insensitive. */
export function hostMatchesAllowed(hostname: string, allowedHosts: readonly string[]): boolean {
  const host = hostname.toLowerCase();
  return allowedHosts.some((entry) => {
    const pattern = entry.trim().toLowerCase();
    if (pattern === "") return false;
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(2);
      return suffix !== "" && host.endsWith(`.${suffix}`) && host.length > suffix.length + 1;
    }
    return host === pattern;
  });
}

/** Parses an http(s) URL and refuses credentials, which must not travel in a URL. */
export function parseHttpUrl(raw: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new DastAdapterError("invalid_option", `${label} is not a valid URL`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new DastAdapterError("invalid_option", `${label} must use http or https`);
  }
  if (url.username !== "" || url.password !== "") {
    throw new DastAdapterError("invalid_option", `${label} must not contain credentials`);
  }
  if (url.hostname === "") throw new DastAdapterError("invalid_option", `${label} has no host`);
  return url;
}

export function assertUrlInScope(raw: string, allowedHosts: readonly string[], label: string): URL {
  if (allowedHosts.length === 0) {
    throw new DastAdapterError("invalid_option", "an explicit allowed-hosts list is required");
  }
  const url = parseHttpUrl(raw, label);
  if (!hostMatchesAllowed(url.hostname, allowedHosts)) {
    throw new DastAdapterError("invalid_option", `${label} is outside the allowed hosts`);
  }
  return url;
}
