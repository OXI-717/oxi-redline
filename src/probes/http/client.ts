import http from "node:http";
import https from "node:https";
import { HTTP_METHODS, sanitizeBeforeHash } from "../../contracts/index";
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

function sanitizeNetworkError(error: unknown): string {
  const { code } = error as NodeJS.ErrnoException;
  if (typeof code === "string" && /^[A-Z0-9_]+$/.test(code)) return code;
  const message = error instanceof Error ? error.message : "network error";
  return sanitizeBeforeHash(message).slice(0, 200);
}

export interface SendOptions {
  baseUrl: string;
  allowedHosts: readonly string[];
  method: HttpMethod;
  path: string;
  headers?: Record<string, string>;
  body?: string | null;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

/**
 * One HTTP request without redirect following and with a bounded body. Network
 * failures become an exchange with `response: null`; they never throw a secret.
 */
export async function sendHttp(options: SendOptions): Promise<HttpExchange> {
  const url = buildTargetUrl(options.baseUrl, options.allowedHosts, options.path);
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

  return await new Promise<HttpExchange>((resolve) => {
    let settled = false;
    const finish = (response: HttpResponseRecord | null, error: string | null) => {
      if (settled) return;
      settled = true;
      resolve({ request, response, error });
    };
    const transport = url.protocol === "https:" ? https : http;
    const req = transport.request(
      url,
      {
        method,
        headers,
        agent: false,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        let truncated = false;
        const responseHeaders: Record<string, string> = {};
        for (const [name, value] of Object.entries(res.headers)) {
          if (value === undefined) continue;
          responseHeaders[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
        }
        const finishResponse = () => {
          finish(
            {
              status: res.statusCode ?? 0,
              headers: responseHeaders,
              body: Buffer.concat(chunks).toString("utf8"),
              truncated,
            },
            null,
          );
        };
        res.on("data", (chunk: Buffer) => {
          if (truncated) return;
          if (bytes + chunk.length > maxResponseBytes) {
            const room = Math.max(0, maxResponseBytes - bytes);
            if (room > 0) chunks.push(chunk.subarray(0, room));
            bytes += room;
            truncated = true;
            res.destroy();
            finishResponse();
            return;
          }
          chunks.push(chunk);
          bytes += chunk.length;
        });
        res.on("end", finishResponse);
        res.on("error", (error: Error) => {
          if (truncated) finishResponse();
          else finish(null, sanitizeNetworkError(error));
        });
      },
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error("timeout"));
    });
    req.on("error", (error: Error) => finish(null, sanitizeNetworkError(error)));
    if (body !== null) req.write(body);
    req.end();
  });
}
