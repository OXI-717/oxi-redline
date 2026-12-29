import http from "node:http";
import https from "node:https";
import { isIP, type Socket } from "node:net";
import tls from "node:tls";
import { HTTP_METHODS, sanitizeBeforeHash } from "../../contracts/index";
import { requireProxyUrl } from "../../adapters/dast/proxy";
import { hostMatchesAllowed } from "../../adapters/dast/scope";
import {
  ProbeError,
  type HttpExchange,
  type HttpMethod,
  type HttpResponseRecord,
} from "./types";

const METHODS = new Set<string>(HTTP_METHODS);
const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

export function validateBaseUrl(baseUrl: string, allowedHosts: readonly string[]): URL {
  if (allowedHosts.length === 0) {
    throw new ProbeError("invalid_config", "an explicit allowed-hosts list is required");
  }
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    throw new ProbeError("invalid_config", "baseUrl is not a valid URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ProbeError("invalid_config", "baseUrl must use http or https");
  }
  if (url.username !== "" || url.password !== "") {
    throw new ProbeError("invalid_config", "baseUrl must not contain credentials");
  }
  if (url.pathname !== "/" && url.pathname !== "") {
    throw new ProbeError("invalid_config", "baseUrl must be an origin without a path");
  }
  if (url.search !== "" || url.hash !== "") {
    throw new ProbeError("invalid_config", "baseUrl must not contain a query or fragment");
  }
  if (!hostMatchesAllowed(url.hostname, allowedHosts)) {
    throw new ProbeError("scope_violation", "baseUrl is outside the allowed hosts");
  }
  return url;
}

export function validatePath(path: string, label = "path"): string {
  if (typeof path !== "string" || path === "" || !path.startsWith("/")) {
    throw new ProbeError("invalid_config", `${label} must start with /`);
  }
  if (path.startsWith("//")) {
    throw new ProbeError("invalid_config", `${label} must not be protocol-relative`);
  }
  if (/[\r\n\0\t ]/.test(path)) {
    throw new ProbeError("invalid_config", `${label} contains control characters or spaces`);
  }
  if (path.includes("#")) {
    throw new ProbeError("invalid_config", `${label} must not contain a fragment`);
  }
  return path;
}

export function validateMethod(method: string, label = "method"): HttpMethod {
  if (!METHODS.has(method)) {
    throw new ProbeError("invalid_config", `${label} is not an allowed HTTP method`);
  }
  return method as HttpMethod;
}

export function normalizeHeaders(headers: Record<string, string> | undefined, label = "headers"): Record<string, string> {
  const result: Record<string, string> = {};
  if (headers === undefined) return result;
  for (const [name, value] of Object.entries(headers)) {
    if (!HEADER_NAME.test(name)) {
      throw new ProbeError("invalid_config", `${label} contains an invalid header name`);
    }
    if (typeof value !== "string" || /[\r\n\0]/.test(value)) {
      throw new ProbeError("invalid_config", `${label} contains a header value with control characters`);
    }
    result[name.toLowerCase()] = value;
  }
  return result;
}

/** Later records override earlier ones, matching HTTP header names case-insensitively. */
export function mergeHeaders(
  ...records: (Record<string, string> | undefined)[]
): Record<string, string> {
  const merged: Record<string, string> = {};
  for (const record of records) {
    if (record === undefined) continue;
    for (const [name, value] of Object.entries(record)) {
      merged[name.toLowerCase()] = value;
    }
  }
  return normalizeHeaders(merged);
}

export function buildTargetUrl(baseUrl: string, allowedHosts: readonly string[], path: string): URL {
  const origin = validateBaseUrl(baseUrl, allowedHosts);
  const cleanPath = validatePath(path);
  const url = new URL(cleanPath, origin);
  if (url.origin !== origin.origin) {
    throw new ProbeError("scope_violation", "the request URL escaped the configured origin");
  }
  return url;
}

/** Refusals the scope proxy answers itself. They say nothing about the target. */
const PROXY_RATE_LIMIT_BODY = /^429 (?:connection|request) rate limit exceeded\n$/;
const ONE_LINE = /^[^\r\n]+\n$/;

/**
 * Whether the scope proxy, not the target, wrote this answer. It refuses in two
 * shapes: `<status> <reason>` in plain text, and inside an intercepted tunnel a
 * bare `<reason>` line with its run header and no content type. A 429 is left to
 * the exact rate-limit text: targets send that status themselves.
 */
function refusedByProxy(status: number, body: string, headers: Record<string, string>): boolean {
  if (status === 407) return true;
  if (status < 400 || !ONE_LINE.test(body)) return false;
  const contentType = headers["content-type"];
  if (contentType === undefined) return headers["x-oxi-redline-run"] !== undefined;
  return status !== 429 && contentType === "text/plain; charset=utf-8" && body.startsWith(`${status} `);
}

/** The verifier never talks to a target directly: without a proxy it does not start. */
export function validateProxyUrl(value: string | undefined | null): URL {
  try {
    return new URL(requireProxyUrl(value));
  } catch (error) {
    throw new ProbeError("invalid_config", error instanceof Error ? error.message : "the proxy URL is not valid");
  }
}

const unbracket = (host: string): string => host.replace(/^\[|\]$/g, "");

function proxyAuthorization(proxy: URL): Record<string, string> {
  if (proxy.username === "" && proxy.password === "") return {};
  const credential = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
  return { "proxy-authorization": `Basic ${Buffer.from(credential).toString("base64")}` };
}

function sanitizeNetworkError(error: unknown): string {
  const { code } = error as NodeJS.ErrnoException;
  if (typeof code === "string" && /^[A-Z0-9_]+$/.test(code)) return code;
  const message = error instanceof Error ? error.message : "network error";
  return sanitizeBeforeHash(message).slice(0, 200);
}

export interface SendOptions {
  baseUrl: string;
  allowedHosts: readonly string[];
  /** Every request goes through this forward proxy; there is no direct route. */
  proxyUrl: string;
  method: HttpMethod;
  path: string;
  headers?: Record<string, string>;
  body?: string | null;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

/**
 * One HTTP request through the proxy, without redirect following, with a
 * bounded body and one deadline for the whole exchange. `http:` targets are
 * sent in absolute form, `https:` targets through a CONNECT tunnel. Network
 * failures become an exchange with `response: null`; they never throw a secret.
 */
export async function sendHttp(options: SendOptions): Promise<HttpExchange> {
  const url = buildTargetUrl(options.baseUrl, options.allowedHosts, options.path);
  const proxy = validateProxyUrl(options.proxyUrl);
  const method = validateMethod(options.method);
  const headers = mergeHeaders(options.headers);
  let body: string | null = null;
  if (options.body !== undefined && options.body !== null) {
    body = options.body;
    if (headers["content-type"] === undefined) headers["content-type"] = "application/json";
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) {
    throw new ProbeError("invalid_config", "timeoutMs is out of range");
  }
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const request: HttpExchange["request"] = {
    method,
    url: url.href,
    headers,
    body,
  };

  const proxyHost = unbracket(proxy.hostname);
  const secureProxy = proxy.protocol === "https:";
  const proxyTransport = secureProxy ? https : http;
  const proxyTarget = {
    host: proxyHost,
    port: Number(proxy.port || (secureProxy ? 443 : 80)),
    agent: false as const,
    // Without this Node would take the TLS name of the proxy from the Host header.
    ...(secureProxy ? { servername: isIP(proxyHost) === 0 ? proxyHost : "" } : {}),
  };
  const wireHeaders: Record<string, string> = {
    ...headers,
    host: url.host,
    ...(body === null ? {} : { "content-length": String(Buffer.byteLength(body)) }),
  };

  return await new Promise<HttpExchange>((resolve) => {
    let settled = false;
    let request_: http.ClientRequest | undefined;
    let tunnel: http.ClientRequest | undefined;
    let tunnelSocket: Socket | undefined;
    // One deadline for the whole exchange: a slow drip cannot extend it.
    const deadline = AbortSignal.timeout(timeoutMs);
    const onDeadline = () => finish(null, "timeout");
    const finish = (response: HttpResponseRecord | null, error: string | null) => {
      if (settled) return;
      settled = true;
      deadline.removeEventListener("abort", onDeadline);
      request_?.destroy();
      tunnel?.destroy();
      tunnelSocket?.destroy();
      resolve({ request, response, error });
    };
    deadline.addEventListener("abort", onDeadline);
    const fail = (error: Error) => finish(null, sanitizeNetworkError(error));

    const receive = (res: http.IncomingMessage) => {
      const chunks: Buffer[] = [];
      let bytes = 0;
      let truncated = false;
      const responseHeaders: Record<string, string> = {};
      for (const [name, value] of Object.entries(res.headers)) {
        if (value === undefined) continue;
        responseHeaders[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
      }
      const finishResponse = () => {
        const status = res.statusCode ?? 0;
        const text = Buffer.concat(chunks).toString("utf8");
        if (status === 429 && PROXY_RATE_LIMIT_BODY.test(text)) {
          finish(null, "proxy_rate_limited");
          return;
        }
        if (refusedByProxy(status, text, responseHeaders)) {
          finish(null, "proxy_refused");
          return;
        }
        finish({ status, headers: responseHeaders, body: text, truncated }, null);
      };
      res.on("data", (chunk: Buffer) => {
        if (truncated) return;
        if (bytes + chunk.length > maxResponseBytes) {
          const room = Math.max(0, maxResponseBytes - bytes);
          if (room > 0) chunks.push(chunk.subarray(0, room));
          bytes += room;
          truncated = true;
          finishResponse();
          return;
        }
        chunks.push(chunk);
        bytes += chunk.length;
      });
      res.on("end", finishResponse);
      res.on("error", (error: Error) => {
        if (truncated) finishResponse();
        else fail(error);
      });
    };

    const dispatch = (target: http.ClientRequest) => {
      request_ = target;
      target.on("error", fail);
      if (body !== null) target.write(body);
      target.end();
    };

    try {
      if (url.protocol === "http:") {
        dispatch(
          proxyTransport.request(
            { ...proxyTarget, method, path: url.href, headers: { ...wireHeaders, ...proxyAuthorization(proxy) } },
            receive,
          ),
        );
        return;
      }
      const hostname = unbracket(url.hostname);
      const authority = `${url.hostname}:${url.port || "443"}`;
      tunnel = proxyTransport.request({
        ...proxyTarget,
        method: "CONNECT",
        path: authority,
        headers: { host: authority, ...proxyAuthorization(proxy) },
      });
      tunnel.on("error", fail);
      tunnel.on("connect", (answer, socket) => {
        tunnelSocket = socket;
        if (answer.statusCode !== 200) {
          finish(null, `proxy_connect_refused_${answer.statusCode ?? 0}`);
          return;
        }
        const secure = tls.connect({
          socket,
          host: hostname,
          ALPNProtocols: ["http/1.1"],
          ...(isIP(hostname) === 0 ? { servername: hostname } : {}),
        });
        secure.on("error", fail);
        dispatch(
          http.request(
            { createConnection: () => secure, method, path: `${url.pathname}${url.search}`, headers: wireHeaders },
            receive,
          ),
        );
      });
      tunnel.end();
    } catch (error) {
      fail(error as Error);
    }
  });
}
