import {
  mergeHeaders,
  normalizeHeaders,
  sendHttp,
  validateBaseUrl,
  validateMethod,
  validatePath,
} from "../client";
import { ProbeError, type HttpExchange, type ProbeCleanup, type ProbeOutcome, type SessionRevocationSpec } from "../types";
import { isSuccess, jsonBody, requireNonEmptyHeaders, sameJson, statusList, validateFieldName } from "./shared";
import { parseJson } from "../../../contracts/index";

/** Whether the account state shows the block, or null when it could not be read. */
function showsBlock(exchange: HttpExchange, field: string, blockedValue: unknown): boolean | null {
  const response = exchange.response;
  if (exchange.error !== null || response === null || response.truncated || !isSuccess(response.status)) return null;
  try {
    const state = parseJson(response.body);
    if (typeof state !== "object" || state === null || Array.isArray(state) || !Object.hasOwn(state, field)) return null;
    return sameJson((state as Record<string, unknown>)[field], blockedValue);
  } catch {
    return null;
  }
}

/**
 * A blocked test account must invalidate its existing session. The check first
 * proves that the endpoint refuses a request without a session, then sends the
 * block request and reuses the old session. A 2xx means it survived the block,
 * but only when the account state shows that the block took effect: a block
 * endpoint that answers 2xx may have done nothing.
 */
export async function runSessionRevocationCheck(spec: SessionRevocationSpec): Promise<ProbeOutcome> {
  validateBaseUrl(spec.baseUrl, spec.allowedHosts);
  validatePath(spec.checkPath, "checkPath");
  const sessionHeaders = normalizeHeaders(spec.session.headers, "session headers");
  requireNonEmptyHeaders(sessionHeaders, "session");
  const blockMethod = validateMethod(spec.block.method, "block.method");
  validatePath(spec.block.path, "block.path");
  const blockBody = jsonBody(spec.block.body, "block.body");
  const blockExtra = normalizeHeaders(spec.block.headers, "block.headers");
  const adminHeaders = spec.adminSession === undefined
    ? undefined
    : normalizeHeaders(spec.adminSession.headers, "adminSession headers");
  if (adminHeaders !== undefined) requireNonEmptyHeaders(adminHeaders, "adminSession");
  const restoreMethod = spec.restore === undefined ? null : validateMethod(spec.restore.method, "restore.method");
  const restorePath = spec.restore === undefined ? null : validatePath(spec.restore.path, "restore.path");
  const restoreBody = spec.restore === undefined ? null : jsonBody(spec.restore.body, "restore.body");
  const restoreExtra = normalizeHeaders(spec.restore?.headers, "restore.headers");
  const revokedStatuses = statusList(spec.expectRevokedStatuses, [401, 403], "expectRevokedStatuses");
  const confirm =
    spec.confirm === undefined
      ? null
      : {
          path: validatePath(spec.confirm.path, "confirm.path"),
          field: validateFieldName(spec.confirm.field),
          blockedValue: spec.confirm.blockedValue,
          headers: mergeHeaders(normalizeHeaders(spec.confirm.headers, "confirm.headers"), adminHeaders ?? sessionHeaders),
        };
  if (confirm !== null && jsonBody(confirm.blockedValue, "confirm.blockedValue") === null) {
    throw new ProbeError("invalid_config", "confirm.blockedValue is required");
  }
  const exchanges: HttpExchange[] = [];

  const send = async (
    method: HttpExchange["request"]["method"],
    path: string,
    headers: Record<string, string>,
    body: string | null,
  ): Promise<HttpExchange> => {
    const exchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      proxyUrl: spec.proxyUrl,
      method,
      path,
      headers,
      body,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(exchange);
    return exchange;
  };

  // Control: a path that answers without any session says nothing about revocation.
  const anonymous = await send("GET", spec.checkPath, {}, null);
  if (anonymous.response === null || !revokedStatuses.includes(anonymous.response.status)) {
    return {
      kind: "session-revocation",
      verdict: "blocked",
      reason: "the checked path did not reject a request without a session",
      exchanges,
      details: { anonymousStatus: anonymous.response?.status ?? null },
    };
  }

  const before = await send("GET", spec.checkPath, sessionHeaders, null);
  if (before.error !== null) {
    return {
      kind: "session-revocation",
      verdict: "blocked",
      reason: "network error during the baseline session request",
      exchanges,
      details: {},
    };
  }
  if (!isSuccess(before.response?.status ?? 0)) {
    return {
      kind: "session-revocation",
      verdict: "blocked",
      reason: "the baseline session request was not authenticated",
      exchanges,
      details: { beforeStatus: before.response?.status ?? null },
    };
  }

  const readState = async (): Promise<boolean | null> =>
    confirm === null ? null : showsBlock(await send("GET", confirm.path, confirm.headers, null), confirm.field, confirm.blockedValue);
  // Only a change from "not blocked" to "blocked" shows what the request did.
  const blockedBefore = await readState();

  const restoreIfConfigured = async (): Promise<ProbeCleanup | undefined> => {
    if (spec.restore === undefined || restoreMethod === null || restorePath === null) return undefined;
    const restoreHeaders = mergeHeaders(restoreExtra, adminHeaders ?? sessionHeaders);
    try {
      const restore = await send(restoreMethod, restorePath, restoreHeaders, restoreBody);
      const restored = restore.error === null && restore.response !== null && isSuccess(restore.response.status);
      return { attempted: true, restored, detail: restored ? null : "restore request did not succeed" };
    } catch {
      return { attempted: true, restored: false, detail: "restore request failed" };
    }
  };

  const blockHeaders = mergeHeaders(blockExtra, adminHeaders ?? sessionHeaders);
  const block = await send(blockMethod, spec.block.path, blockHeaders, blockBody);
  if (block.error !== null || block.response === null) {
    const cleanup = await restoreIfConfigured();
    return {
      kind: "session-revocation",
      verdict: "blocked",
      reason: "network error while blocking the test account",
      exchanges,
      details: { beforeStatus: before.response?.status ?? null },
      ...(cleanup === undefined ? {} : { cleanup }),
    };
  }
  if (!isSuccess(block.response.status)) {
    const cleanup = await restoreIfConfigured();
    return {
      kind: "session-revocation",
      verdict: "blocked",
      reason: `blocking the test account returned status ${block.response.status}`,
      exchanges,
      details: { beforeStatus: before.response?.status ?? null, blockStatus: block.response.status },
      ...(cleanup === undefined ? {} : { cleanup }),
    };
  }

  const after = await send("GET", spec.checkPath, sessionHeaders, null);
  let verdict: ProbeOutcome["verdict"];
  let reason: string;
  if (after.error !== null || after.response === null) {
    verdict = "blocked";
    reason = "network error after blocking the test account";
  } else if (isSuccess(after.response.status)) {
    const blockedAfter = await readState();
    if (blockedBefore === false && blockedAfter === true) {
      verdict = "reproduced";
      reason = "the session remained valid after the test account was blocked";
    } else {
      verdict = "blocked";
      reason = `the session still works, but the block was not confirmed: ${
        confirm === null ? "no confirmation is configured" : "the account state did not change from unblocked to blocked"
      }`;
    }
  } else if (revokedStatuses.includes(after.response.status)) {
    verdict = "refuted";
    reason = `the session was rejected with status ${after.response.status} after the block`;
  } else {
    verdict = "blocked";
    reason = `unexpected status ${after.response.status} after the block`;
  }

  const cleanup = await restoreIfConfigured();

  return {
    // The check does not get this far unless the request without a session was rejected.
    control: { passed: true, detail: `the request without a session was rejected with status ${anonymous.response.status}` },
    kind: "session-revocation",
    verdict,
    reason,
    exchanges,
    details: {
      beforeStatus: before.response?.status ?? null,
      blockStatus: block.response.status,
      afterStatus: after.response?.status ?? null,
      expectRevokedStatuses: revokedStatuses,
    },
    ...(cleanup === undefined ? {} : { cleanup }),
  };
}
