import { mergeHeaders, normalizeHeaders, sendHttp, validateBaseUrl, validatePath } from "../client";
import type { HttpExchange, ProbeOutcome, WebhookSignatureSpec } from "../types";
import { ProbeError } from "../types";
import { isSuccess, jsonBody, nonexistentPathControl, siblingPath, statusList } from "./shared";

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/**
 * An unsigned webhook event must be rejected with 401. Signature-like headers
 * are stripped from the request so the event is provably unsigned. A gateway
 * that rejects every path alike says nothing about the signature check.
 */
export async function runWebhookSignatureCheck(spec: WebhookSignatureSpec): Promise<ProbeOutcome> {
  validateBaseUrl(spec.baseUrl, spec.allowedHosts);
  validatePath(spec.path, "path");
  const method = spec.method ?? "POST";
  if (method !== "POST" && method !== "PUT") {
    throw new ProbeError("invalid_config", "webhook method must be POST or PUT");
  }
  const signatureHeader = (spec.signatureHeader ?? "x-signature").toLowerCase();
  if (!HEADER_NAME.test(signatureHeader)) {
    throw new ProbeError("invalid_config", "signatureHeader is not a valid header name");
  }
  const rejectStatuses = statusList(spec.expectRejectStatuses, [401], "expectRejectStatuses");
  const body = jsonBody(spec.payload, "payload");
  if (body === null) throw new ProbeError("invalid_config", "payload is required");
  const headers = normalizeHeaders(spec.headers);
  const unsignedHeaders = Object.fromEntries(
    Object.entries(headers).filter(
      ([name]) => name !== signatureHeader && !name.toLowerCase().includes("signature"),
    ),
  );
  const unsigned = {
    baseUrl: spec.baseUrl,
    allowedHosts: spec.allowedHosts,
    proxyUrl: spec.proxyUrl,
    method,
    path: spec.path,
    headers: mergeHeaders(unsignedHeaders),
    body,
    timeoutMs: spec.timeoutMs,
  };
  const exchange = await sendHttp(unsigned);
  const exchanges: HttpExchange[] = [exchange];
  if (exchange.error !== null || exchange.response === null) {
    return {
      kind: "webhook-signature",
      verdict: "blocked",
      reason: "network error while sending the unsigned webhook event",
      exchanges,
      details: {},
    };
  }
  const status = exchange.response.status;
  const details = { status, expectRejectStatuses: rejectStatuses, signedHeaderPresent: false };
  if (isSuccess(status)) {
    return {
      control: await nonexistentPathControl(unsigned, exchanges),
      kind: "webhook-signature",
      verdict: "reproduced",
      reason: `an unsigned webhook event was accepted with status ${status}`,
      exchanges,
      details,
    };
  }
  if (rejectStatuses.includes(status)) {
    const elsewhere = await sendHttp({ ...unsigned, path: siblingPath(spec.path) });
    exchanges.push(elsewhere);
    if (elsewhere.response === null || elsewhere.response.status === status) {
      return {
        kind: "webhook-signature",
        verdict: "blocked",
        reason:
          elsewhere.response === null
            ? "the request to a nonexistent path got no answer"
            : `a nonexistent path was rejected with status ${status} too, so the signature check was not reached`,
        exchanges,
        details,
      };
    }
    return {
      kind: "webhook-signature",
      verdict: "refuted",
      reason: `an unsigned webhook event was rejected with status ${status}`,
      exchanges,
      details,
    };
  }
  return {
    kind: "webhook-signature",
    verdict: "blocked",
    reason: `unexpected status ${status} for an unsigned webhook event`,
    exchanges,
    details,
  };
}
