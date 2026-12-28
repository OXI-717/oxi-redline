import { DastAdapterError } from "./types";

/**
 * A DAST scanner must never reach the target directly. An empty or non-HTTP
 * proxy URL is refused before any argument vector is built.
 */
export function requireProxyUrl(value: string | undefined | null): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new DastAdapterError("proxy_required", "a proxy URL is required; scanners run fail-closed without a proxy");
  }
  const text = value.trim();
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new DastAdapterError("invalid_proxy", "the proxy URL is not valid");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new DastAdapterError("invalid_proxy", "the proxy URL must use http or https");
  }
  if (url.hostname === "") throw new DastAdapterError("invalid_proxy", "the proxy URL has no host");
  if (url.pathname !== "/" && url.pathname !== "") {
    throw new DastAdapterError("invalid_proxy", "the proxy URL must not contain a path");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new DastAdapterError("invalid_proxy", "the proxy URL must not contain a query or fragment");
  }
  return text;
}

/** Both spellings are set because tools disagree on the case of proxy variables. */
export function proxyEnvironment(proxyUrl: string): Record<string, string> {
  return {
    HTTP_PROXY: proxyUrl,
    HTTPS_PROXY: proxyUrl,
    http_proxy: proxyUrl,
    https_proxy: proxyUrl,
  };
}
