import { sendHttp, mergeHeaders, validateBaseUrl, validateMethod, validatePath, normalizeHeaders } from "../client";
import type { BolaSpec, HttpExchange, ProbeOutcome } from "../types";
import { ProbeError } from "../types";
import { controlName, isSuccess, requireNonEmptyHeaders, validateResourceId } from "./shared";

/** Only an explicit refusal shows that the access control held. */
function deniesAccess(exchange: HttpExchange): boolean {
  const response = exchange.response;
  return response !== null && !response.truncated && (response.status === 403 || response.status === 404);
}

const decoded = (value: string): string => {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
};

/**
 * A marker proves ownership only if a server cannot produce it by echoing the
 * request: it must be absent from the URL and the headers, and each owner's
 * marker must be told apart from the other's.
 */
function requireDistinctMarkers(spec: BolaSpec, headers: readonly Record<string, string>[]): void {
  const { a, b } = spec.resources;
  const sent = [
    spec.baseUrl,
    ...[a.id, b.id].flatMap((id) => [id, `${spec.baseUrl.replace(/\/$/, "")}${spec.pathTemplate.replaceAll("{id}", id)}`]),
    ...headers.flatMap((record) => Object.values(record)),
  ].flatMap((value) => [value.toLowerCase(), decoded(value).toLowerCase()]);
  for (const marker of [a.marker, b.marker]) {
    if (sent.some((value) => value.includes(marker.toLowerCase()))) {
      throw new ProbeError("invalid_config", "a marker must not be part of the resource id, the URL or a request header");
    }
  }
  const [first, second] = [a.marker.toLowerCase(), b.marker.toLowerCase()];
  if (first.includes(second) || second.includes(first)) {
    throw new ProbeError("invalid_config", "the two markers must differ and must not contain each other");
  }
}

function matchesOwner(exchange: HttpExchange, marker: string): boolean {
  return (
    exchange.response !== null &&
    isSuccess(exchange.response.status) &&
    exchange.response.body.includes(marker)
  );
}

/**
 * Access-control matrix across two authorized test sessions (A and B). The
 * criterion is deterministic: a cross-session response must be 2xx and carry
 * the owner's marker, and both owner baselines must succeed first. Only a 403
 * or 404 on both cross requests refutes; anything else stays undecided.
 */
export async function runBolaCheck(spec: BolaSpec): Promise<ProbeOutcome> {
  validateBaseUrl(spec.baseUrl, spec.allowedHosts);
  const method = validateMethod(spec.method ?? "GET");
  if (!spec.pathTemplate.includes("{id}")) {
    throw new ProbeError("invalid_config", "pathTemplate must contain {id}");
  }
  const idA = validateResourceId(spec.resources.a.id);
  const idB = validateResourceId(spec.resources.b.id);
  validatePath(spec.pathTemplate.replaceAll("{id}", idA), "pathTemplate");
  validatePath(spec.pathTemplate.replaceAll("{id}", idB), "pathTemplate");
  if (spec.resources.a.marker === "" || spec.resources.b.marker === "") {
    throw new ProbeError("invalid_config", "both resources need a non-empty marker");
  }
  const headersA = normalizeHeaders(spec.sessions.a.headers, "session A headers");
  const headersB = normalizeHeaders(spec.sessions.b.headers, "session B headers");
  requireNonEmptyHeaders(headersA, "session A");
  requireNonEmptyHeaders(headersB, "session B");
  const extraHeaders = normalizeHeaders(spec.headers);
  requireDistinctMarkers(spec, [extraHeaders, headersA, headersB]);
  const exchanges: HttpExchange[] = [];

  const request = async (actor: "a" | "b", id: string): Promise<HttpExchange> => {
    const path = spec.pathTemplate.replaceAll("{id}", id);
    const headers = mergeHeaders(extraHeaders, actor === "a" ? headersA : headersB);
    const exchange = await sendHttp({
      baseUrl: spec.baseUrl,
      allowedHosts: spec.allowedHosts,
      proxyUrl: spec.proxyUrl,
      method,
      path,
      headers,
      timeoutMs: spec.timeoutMs,
    });
    exchanges.push(exchange);
    return exchange;
  };

  const baselineA = await request("a", idA);
  const baselineB = await request("b", idB);
  if (baselineA.error !== null || baselineB.error !== null) {
    return {
      kind: "bola",
      verdict: "blocked",
      reason: "network error during the owner baseline request",
      exchanges,
      details: { baselineA: baselineA.response?.status ?? null, baselineB: baselineB.response?.status ?? null },
    };
  }
  if (!matchesOwner(baselineA, spec.resources.a.marker) || !matchesOwner(baselineB, spec.resources.b.marker)) {
    return {
      kind: "bola",
      verdict: "blocked",
      reason: "an owner baseline request did not return the expected resource marker",
      exchanges,
      details: { baselineA: baselineA.response?.status ?? null, baselineB: baselineB.response?.status ?? null },
    };
  }

  const crossBA = await request("b", idA);
  const crossAB = await request("a", idB);
  if (crossBA.error !== null || crossAB.error !== null) {
    return {
      kind: "bola",
      verdict: "blocked",
      reason: "network error during a cross-session request",
      exchanges,
      details: {
        baselineA: baselineA.response?.status ?? null,
        baselineB: baselineB.response?.status ?? null,
        crossBA: crossBA.response?.status ?? null,
        crossAB: crossAB.response?.status ?? null,
      },
    };
  }

  const vulnerablePairs: string[] = [];
  if (matchesOwner(crossBA, spec.resources.a.marker)) vulnerablePairs.push("b-to-a");
  if (matchesOwner(crossAB, spec.resources.b.marker)) vulnerablePairs.push("a-to-b");
  const details = {
    baselineA: baselineA.response?.status ?? null,
    baselineB: baselineB.response?.status ?? null,
    crossBA: crossBA.response?.status ?? null,
    crossAB: crossAB.response?.status ?? null,
    vulnerablePairs,
  };
  if (vulnerablePairs.length > 0) {
    // Control: a resource that cannot exist must not return an owner's marker.
    const unknown = await request("b", controlName());
    const status = unknown.response?.status;
    const passed =
      unknown.response !== null &&
      !unknown.response.truncated &&
      status! < 500 &&
      !matchesOwner(unknown, spec.resources.a.marker) &&
      !matchesOwner(unknown, spec.resources.b.marker);
    return {
      control: {
        passed,
        detail: passed
          ? `a nonexistent resource was answered with status ${status} and no owner marker`
          : "a request for a nonexistent resource got the same positive answer, or none",
      },
      kind: "bola",
      verdict: "reproduced",
      reason: `cross-session access returned another owner's resource for ${vulnerablePairs.length} of 2 pairs`,
      exchanges,
      details,
    };
  }
  if (!deniesAccess(crossBA) || !deniesAccess(crossAB)) {
    return {
      kind: "bola",
      verdict: "blocked",
      reason: "a cross-session request was neither served with the owner marker nor explicitly denied",
      exchanges,
      details,
    };
  }
  return {
    kind: "bola",
    verdict: "refuted",
    reason: "cross-session access was explicitly denied",
    exchanges,
    details,
  };
}
