import { isIP } from "node:net";
import {
  mergeHeaders,
  normalizeHeaders,
  sendHttp,
  validateBaseUrl,
  validateMethod,
  validatePath,
} from "../client";
import type { HttpExchange, ProbeOutcome, RateLimitSpoofSpec } from "../types";
import { ProbeError } from "../types";
import { isSuccess, jsonBody, statusList } from "./shared";

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const MAX_REQUESTS = 200;

/**
 * Rate limiting must hold when a client rotates `X-Forwarded-For`. If any
 * response in the burst is rate-limited, the control held; if every request is
 * accepted, spoofing bypassed the limit.
 */
export async function runRateLimitSpoofCheck(spec: RateLimitSpoofSpec): Promise<ProbeOutcome> {
  validateBaseUrl(spec.baseUrl, spec.allowedHosts);
  validatePath(spec.path, "path");
  const method = validateMethod(spec.method ?? "GET");
  if (!Number.isInteger(spec.maxRequests) || spec.maxRequests < 1 || spec.maxRequests > MAX_REQUESTS) {
    throw new ProbeError("invalid_config", `maxRequests must be an integer from 1 to ${MAX_REQUESTS}`);
  }
  const spoofHeader = (spec.spoofHeader ?? "x-forwarded-for").toLowerCase();
  if (!HEADER_NAME.test(spoofHeader)) {
    throw new ProbeError("invalid_config", "spoofHeader is not a valid header name");
  }
  if (spec.spoofAddresses.length === 0) {
    throw new ProbeError("invalid_config", "at least one spoof address is required");
  }
  for (const address of spec.spoofAddresses) {
    if (isIP(address) === 0) throw new ProbeError("invalid_config", "every spoof address must be an IP literal");
  }
  const rateLimitedStatuses = statusList(spec.rateLimitedStatuses, [429], "rateLimitedStatuses");
  const extraHeaders = normalizeHeaders(spec.headers);
  const sessionHeaders = normalizeHeaders(spec.session?.headers, "session headers");
  const body = jsonBody(spec.body, "body");
  const exchanges: HttpExchange[] = [];
  const statuses: number[] = [];

  for (let index = 0; index < spec.maxRequests; index += 1) {
    const address = spec.spoofAddresses[index % spec.spoofAddresses.length]!;
    const headers = mergeHeaders(extraHeaders, sessionHeaders, { [spoofHeader]: address });
    const exchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      method,
      path: spec.path,
      headers,
      body,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(exchange);
    if (exchange.error !== null || exchange.response === null) {
      return {
        kind: "rate-limit-xff",
        verdict: "blocked",
        reason: "network error during the rate-limit check",
        exchanges,
        details: { requests: index + 1, statuses, spoofedHeader: spoofHeader },
      };
    }
    statuses.push(exchange.response.status);
  }

  const limited = statuses.find((status) => rateLimitedStatuses.includes(status));
  const details = {
    requests: statuses.length,
    statuses,
    spoofedHeader: spoofHeader,
    distinctAddresses: new Set(spec.spoofAddresses).size,
    rateLimitedStatuses,
  };
  if (limited !== undefined) {
    return {
      kind: "rate-limit-xff",
      verdict: "refuted",
      reason: `the rate limit held under ${spoofHeader} spoofing (status ${limited})`,
      exchanges,
      details,
    };
  }
  if (statuses.every(isSuccess)) {
    return {
      kind: "rate-limit-xff",
      verdict: "reproduced",
      reason: `every request was accepted while ${spoofHeader} was spoofed`,
      exchanges,
      details,
    };
  }
  if (statuses.some((status) => status === 401 || status === 403)) {
    return {
      kind: "rate-limit-xff",
      verdict: "blocked",
      reason: "requests were not accepted because authentication or authorization failed",
      exchanges,
      details,
    };
  }
  return {
    kind: "rate-limit-xff",
    verdict: "blocked",
    reason: "unexpected response statuses during the rate-limit check",
    exchanges,
    details,
  };
}
