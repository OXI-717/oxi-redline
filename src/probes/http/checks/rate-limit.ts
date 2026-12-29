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
 * Rate limiting must hold when a client rotates `X-Forwarded-For`. The limit
 * is first reached without spoofing, which also shows how many requests one
 * client gets. No spoofed address is used more often than that, so a server
 * that counts per address cannot limit a spoofed request by its own count. If
 * every spoofed request is then limited, the control held; if all are accepted
 * while unspoofed requests are still limited, spoofing bypassed it. A mix
 * proves neither.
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
  const controlStatuses: number[] = [];
  const statuses: number[] = [];

  const send = async (address: string | null): Promise<number | null> => {
    const spoof = address === null ? {} : { [spoofHeader]: address };
    const exchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      proxyUrl: spec.proxyUrl,
      method,
      path: spec.path,
      headers: mergeHeaders(extraHeaders, sessionHeaders, spoof),
      body,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(exchange);
    return exchange.error === null && exchange.response !== null ? exchange.response.status : null;
  };
  const blocked = (reason: string): ProbeOutcome => ({
    kind: "rate-limit-xff",
    verdict: "blocked",
    reason,
    exchanges,
    details: { requests: exchanges.length, controlStatuses, statuses, spoofedHeader: spoofHeader, rateLimitedStatuses },
  });

  // Control: without spoofing the limit has to show itself, or there is nothing to bypass.
  let limitSeen = false;
  for (let index = 0; index < spec.maxRequests && !limitSeen; index += 1) {
    const status = await send(null);
    if (status === null) return blocked("network error during the rate-limit check");
    controlStatuses.push(status);
    limitSeen = rateLimitedStatuses.includes(status);
    if (!limitSeen && !isSuccess(status)) {
      return blocked(`the control request without spoofing returned status ${status}`);
    }
  }
  if (!limitSeen) {
    return blocked(`no rate limit was observed within ${spec.maxRequests} requests without spoofing`);
  }

  const threshold = controlStatuses.filter(isSuccess).length;
  if (threshold === 0) {
    return blocked("the first request without spoofing was already limited, so the threshold is unknown");
  }
  const addresses = [...new Set(spec.spoofAddresses)];
  const spoofedRequests = Math.min(spec.maxRequests, addresses.length * threshold);
  for (let index = 0; index < spoofedRequests; index += 1) {
    const status = await send(addresses[index % addresses.length]!);
    if (status === null) return blocked("network error during the rate-limit check");
    statuses.push(status);
  }

  const details = {
    requests: exchanges.length,
    controlStatuses,
    statuses,
    spoofedHeader: spoofHeader,
    distinctAddresses: addresses.length,
    threshold,
    rateLimitedStatuses,
  };
  if (statuses.every((status) => rateLimitedStatuses.includes(status))) {
    return {
      kind: "rate-limit-xff",
      verdict: "refuted",
      reason: `the rate limit held under ${spoofHeader} spoofing (status ${statuses[0]})`,
      exchanges,
      details,
    };
  }
  if (statuses.every(isSuccess)) {
    // A window that reset between the two phases would look like a bypass.
    const after = await send(null);
    if (after === null || !rateLimitedStatuses.includes(after)) {
      return blocked("the limit no longer applied to unspoofed requests after the spoofed ones");
    }
    return {
      control: { passed: true, detail: "the limit applied without spoofing before and after the spoofed requests" },
      kind: "rate-limit-xff",
      verdict: "reproduced",
      reason: `the limit applied without spoofing and every request passed while ${spoofHeader} was spoofed`,
      exchanges,
      details,
    };
  }
  if (statuses.some((status) => rateLimitedStatuses.includes(status))) {
    return {
      kind: "rate-limit-xff",
      verdict: "blocked",
      reason: "only some spoofed requests were limited, which shows neither a bypass nor a limit that holds",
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
