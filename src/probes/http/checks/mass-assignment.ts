import { parseJson } from "../../../contracts/index";
import {
  mergeHeaders,
  normalizeHeaders,
  sendHttp,
  validateBaseUrl,
  validateMethod,
  validatePath,
} from "../client";
import type { HttpExchange, MassAssignmentSpec, ProbeCleanup, ProbeOutcome } from "../types";
import { ProbeError } from "../types";
import { isSuccess, jsonBody, requireNonEmptyHeaders, sameJson, validateFieldName } from "./shared";

function parseObject(exchange: HttpExchange): Record<string, unknown> | null {
  if (exchange.error !== null || exchange.response === null || !isSuccess(exchange.response.status)) return null;
  try {
    const parsed = parseJson(exchange.response.body);
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/**
 * Reversible mass-assignment check on the caller's own test account. The
 * original field value is restored and verified in a `finally` block even
 * when the mutation fails or the readback is unexpected.
 */
export async function runMassAssignmentCheck(spec: MassAssignmentSpec): Promise<ProbeOutcome> {
  validateBaseUrl(spec.baseUrl, spec.allowedHosts);
  validatePath(spec.path, "path");
  const readbackPath = validatePath(spec.readbackPath ?? spec.path, "readbackPath");
  const method = spec.method ?? "PATCH";
  if (method !== "PATCH" && method !== "PUT" && method !== "POST") {
    throw new ProbeError("invalid_config", "mass-assignment method must be PATCH, PUT or POST");
  }
  validateMethod(method);
  validateFieldName(spec.field);
  const sessionHeaders = normalizeHeaders(spec.session.headers, "session headers");
  requireNonEmptyHeaders(sessionHeaders, "session");
  const extraHeaders = normalizeHeaders(spec.headers);
  const writeHeaders = mergeHeaders(extraHeaders, sessionHeaders, { "content-type": "application/json" });
  const readHeaders = mergeHeaders(extraHeaders, sessionHeaders);
  const assignedBody = jsonBody({ [spec.field]: spec.assignedValue }, "assignedValue");
  if (assignedBody === null) throw new ProbeError("invalid_config", "assignedValue is required");
  if (sameJson(spec.baselineValue, spec.assignedValue)) {
    throw new ProbeError("invalid_config", "baselineValue and assignedValue must differ");
  }
  const exchanges: HttpExchange[] = [];

  const read = async (): Promise<HttpExchange> => {
    const exchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      method: "GET",
      path: readbackPath,
      headers: readHeaders,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(exchange);
    return exchange;
  };

  const baselineExchange = await read();
  if (baselineExchange.error !== null) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "network error during the baseline readback",
      exchanges,
      details: {},
    };
  }
  const baseline = parseObject(baselineExchange);
  if (baseline === null) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "baseline readback was not a successful JSON object",
      exchanges,
      details: { status: baselineExchange.response?.status ?? null },
    };
  }
  if (!Object.prototype.hasOwnProperty.call(baseline, spec.field)) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "the configured field is missing from the baseline resource",
      exchanges,
      details: {},
    };
  }
  const original = baseline[spec.field];
  if (!sameJson(original, spec.baselineValue)) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "baseline field value did not match the configured safe value",
      exchanges,
      details: {},
    };
  }
  if (sameJson(original, spec.assignedValue)) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "the field already has the assigned value",
      exchanges,
      details: {},
    };
  }

  let mutationExchange: HttpExchange | null = null;
  let afterExchange: HttpExchange | null = null;
  let confirmed = false;
  let cleanup: ProbeCleanup = { attempted: false, restored: false, detail: null };
  try {
    mutationExchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      method,
      path: spec.path,
      headers: writeHeaders,
      body: assignedBody,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(mutationExchange);
    if (
      mutationExchange.error === null &&
      mutationExchange.response !== null &&
      isSuccess(mutationExchange.response.status)
    ) {
      afterExchange = await read();
      const after = parseObject(afterExchange);
      confirmed = after !== null && sameJson(after[spec.field], spec.assignedValue);
    }
  } finally {
    const rollbackBody = jsonBody({ [spec.field]: original }, "baselineValue");
    let rollbackExchange: HttpExchange | null = null;
    try {
      rollbackExchange = await sendHttp({
        baseUrl: spec.baseUrl,
        allowedHosts: spec.allowedHosts,
        method,
        path: spec.path,
        headers: writeHeaders,
        body: rollbackBody,
        timeoutMs: spec.timeoutMs,
      });
      exchanges.push(rollbackExchange);
    } catch {
      rollbackExchange = null;
    }
    let restored = false;
    if (rollbackExchange === null || rollbackExchange.error !== null) {
      cleanup = { attempted: true, restored: false, detail: "rollback request failed" };
    } else {
      const verifyExchange = await read();
      const verified = parseObject(verifyExchange);
      restored = verified !== null && sameJson(verified[spec.field], original);
      cleanup = {
        attempted: true,
        restored,
        detail: restored ? null : "rollback could not be verified",
      };
    }
  }

  const mutationStatus = mutationExchange?.response?.status ?? null;
  const details = {
    mutationStatus,
    confirmed,
    cleanup,
  };
  if (mutationExchange === null || mutationExchange.error !== null) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "network error during the mass-assignment mutation",
      exchanges,
      details,
      cleanup,
    };
  }
  if (confirmed) {
    return {
      kind: "mass-assignment",
      verdict: "reproduced",
      reason: "the server stored the assigned value for the configured field",
      exchanges,
      details,
      cleanup,
    };
  }
  if (afterExchange !== null && afterExchange.error !== null) {
    return {
      kind: "mass-assignment",
      verdict: "blocked",
      reason: "network error during the readback after mutation",
      exchanges,
      details,
      cleanup,
    };
  }
  if (mutationStatus !== null && mutationStatus >= 400 && mutationStatus < 500) {
    return {
      kind: "mass-assignment",
      verdict: "refuted",
      reason: `the server rejected the mutation with status ${mutationStatus}`,
      exchanges,
      details,
      cleanup,
    };
  }
  if (mutationStatus !== null && isSuccess(mutationStatus)) {
    return {
      kind: "mass-assignment",
      verdict: "refuted",
      reason: "the server accepted the request but kept the original field value",
      exchanges,
      details,
      cleanup,
    };
  }
  return {
    kind: "mass-assignment",
    verdict: "blocked",
    reason: `unexpected mutation status ${mutationStatus ?? "none"}`,
    exchanges,
    details,
    cleanup,
  };
}
