import { sanitizeBeforeHash, type Finding } from "../contracts/index";
import type { GeneratedPytestFile } from "./types";

/**
 * Safely encodes an arbitrary string as a Python double-quoted string literal
 * after secret redaction, preventing code injection into generated pytest files.
 */
function pyStr(value: string): string {
  const safe = sanitizeBeforeHash(value).replace(/[\r\n]+/g, " ").slice(0, 240);
  return JSON.stringify(safe);
}

function pyIdentifier(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return (cleaned || "finding").slice(0, 48);
}

interface StructuralRoute {
  method: string;
  route: string;
}

// Only the leading `METHOD[|METHOD] /path` written by a route analyzer counts.
// A path picked out of a code snippet would invent an endpoint.
const STRUCTURAL_ROUTE =
  /^((?:GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|ANY)(?:\|(?:GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|ANY))*) (\/[^\s"']*)/;

function structuralRoute(finding: Finding): StructuralRoute | null {
  const match = STRUCTURAL_ROUTE.exec(finding.normalized_payload);
  if (match === null) return null;
  const methods = match[1]!.split("|").map((method) => (method === "ANY" ? "POST" : method));
  // Multi-method routes (e.g. "GET|DELETE") must be exercised with a
  // MUTATING verb — a GET request cannot demonstrate the missing guard.
  const mutating = methods.find((method) => method !== "GET" && method !== "HEAD" && method !== "OPTIONS");
  return { method: mutating ?? methods[0]!, route: match[2]! };
}

function renderSkip(finding: Finding, testFnName: string, todo: string, reason: string): string {
  const fid = pyStr(finding.finding_id);
  return [
    `@pytest.mark.security_regression`,
    `@pytest.mark.requires_human_review`,
    `def ${testFnName}(regression_client):`,
    `    """Negative regression test stub for ${pyStr(finding.title)} (${pyStr(finding.location)})."""`,
    `    # Finding ID: ${fid}`,
    `    # TODO(human-reviewer): ${todo}`,
    `    finding_under_test = ${fid}`,
    `    pytest.skip(`,
    `        f"Negative regression test for finding {finding_under_test} ${reason}"`,
    `    )`,
  ].join("\n");
}

const ROUTE_BOUND_CLASSES = [
  "auth-bypass",
  "unauthenticated",
  "ssrf",
  "mass-assignment",
  "cors-credentials-wildcard",
  "exposed-api-docs",
  "missing-rate-limit",
];

function renderTestBody(finding: Finding, testFnName: string): string {
  const attack = finding.attack_class.toLowerCase();
  const fid = pyStr(finding.finding_id);
  const loc = pyStr(finding.location);
  const title = pyStr(finding.title);
  const target = structuralRoute(finding);
  if (target === null && ROUTE_BOUND_CLASSES.some((name) => attack.includes(name))) {
    return renderSkip(finding, testFnName, "name the method and route before enabling in CI.", "has no known route");
  }
  const route = pyStr(target?.route ?? "");

  if (attack.includes("auth-bypass") || attack.includes("unauthenticated")) {
    const method = pyStr(target!.method);
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    method_under_test = ${method}`,
      `    route_under_test = ${route}`,
      `    response = regression_client.request(method_under_test, route_under_test, headers={"X-Redline-Test": "unauthenticated-check"})`,
      `    assert response.status_code in (401, 403), (`,
      `        f"Expected unauthenticated request to {route_under_test} to be rejected (401/403), got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("ssrf")) {
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    # Uses link-local metadata address constructed in parts; never hits real external services.`,
      `    route_under_test = ${route}`,
      `    ssrf_target = "http://" + "169.254.169.254" + "/latest/meta-data/"`,
      `    response = regression_client.post(`,
      `        route_under_test,`,
      `        json={"url": ssrf_target},`,
      `    )`,
      `    assert response.status_code in (400, 403, 422), (`,
      `        f"Expected SSRF link-local target to be rejected, got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("mass-assignment")) {
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    route_under_test = ${route}`,
      `    response = regression_client.patch(`,
      `        route_under_test,`,
      `        json={"displayName": "synthetic-user", "role": "admin", "isAdmin": True},`,
      `    )`,
      `    assert response.status_code in (400, 403, 422) or (`,
      `        response.headers.get("content-type", "").startswith("application/json")`,
      `        and response.json().get("role") != "admin"`,
      `        and response.json().get("isAdmin") is not True`,
      `    ), "Privileged role fields must not be assignable via request body"`,
    ].join("\n");
  }

  if (attack.includes("cors-credentials-wildcard")) {
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    response = regression_client.get(${route}, headers={"Origin": "https://untrusted.example.invalid"})`,
      `    acao = response.headers.get("Access-Control-Allow-Origin", "")`,
      `    acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()`,
      `    assert not (acac == "true" and acao in ("*", "https://untrusted.example.invalid")), (`,
      `        f"Unsafe CORS response headers: ACAO={acao!r}, ACAC={acac!r}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("exposed-api-docs")) {
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    route_under_test = ${route}`,
      `    response = regression_client.get(route_under_test)`,
      `    assert response.status_code in (401, 403, 404), (`,
      `        f"Public API documentation endpoint {route_under_test} must not be exposed, got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("missing-rate-limit")) {
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    route_under_test = ${route}`,
      `    statuses = [`,
      `        regression_client.post(route_under_test, json={"identifier": "synthetic@example.invalid"}).status_code`,
      `        for _ in range(15)`,
      `    ]`,
      `    assert 429 in statuses, (`,
      `        f"Expected rate limit (429) on {route_under_test}, observed statuses={statuses}"`,
      `    )`,
    ].join("\n");
  }

  return renderSkip(
    finding,
    testFnName,
    `tailor request payload and assertion for ${pyStr(finding.attack_class)} before enabling in CI.`,
    "requires human-authored assertions",
  );
}

export interface GeneratePytestOptions {
  /** Include non-reproduced candidate findings as well (default: false — reproduced defects only). */
  includeCandidates?: boolean;
  filename?: string;
}

/**
 * Generates a negative regression `pytest` suite for confirmed security defects.
 * Every generated file carries mandatory human-review and no-production-secrets guards.
 */
export function generateNegativePytestSuite(
  findings: readonly Finding[],
  options: GeneratePytestOptions = {},
): GeneratedPytestFile[] {
  const eligible = findings.filter((f) => {
    if (f.status === "reproduced") return true;
    if (options.includeCandidates && f.status === "candidate" && (f.severity === "high" || f.severity === "critical")) {
      return true;
    }
    return false;
  });

  if (eligible.length === 0) return [];

  const header = `"""
Auto-generated OXI Redline negative security regression tests.

MANDATORY GOVERNANCE NOTICE:
1. REQUIRES HUMAN REVIEW before merging or enabling in CI.
2. MUST RUN IN CI WITHOUT PRODUCTION SECRETS and ONLY against an isolated
   local-lab or staging target (never against production hosts).
3. Uses strictly synthetic test inputs (example.invalid / RFC 5737).
"""
import os
from urllib.parse import urlparse

import httpx
import pytest


ALLOWED_TEST_HOSTS = ("localhost", "127.0.0.1", "::1")
ALLOWED_TEST_HOST_SUFFIXES = (".localhost", ".example.invalid", ".test")


def _is_strict_loopback(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    if parts[0] != "127":
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _assert_non_production_target(base_url: str) -> None:
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    allowed = (
        host in ALLOWED_TEST_HOSTS
        or _is_strict_loopback(host)
        or any(host.endswith(suffix) for suffix in ALLOWED_TEST_HOST_SUFFIXES)
    )
    if not allowed:
        raise RuntimeError(
            "Refusing to run generated security regression tests against a non-lab host. "
            "Point REDLINE_TEST_BASE_URL to localhost, loopback, *.localhost, "
            "*.example.invalid, or *.test."
        )


@pytest.fixture(scope="module")
def regression_client():
    if os.environ.get("REDLINE_ALLOW_REGRESSION_TESTS") != "1":
        pytest.skip("Set REDLINE_ALLOW_REGRESSION_TESTS=1 in an isolated CI job without production secrets.")
    base_url = os.environ.get("REDLINE_TEST_BASE_URL", "http://localhost:8000")
    _assert_non_production_target(base_url)
    with httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False) as client:
        yield client
`;

  const usedNames = new Set<string>();
  const testBlocks: string[] = [];

  for (const finding of eligible) {
    const baseName = `test_regression_${pyIdentifier(finding.attack_class)}_${finding.finding_id.slice(0, 8)}`;
    let fnName = baseName;
    let suffix = 2;
    while (usedNames.has(fnName)) {
      fnName = `${baseName}_${suffix}`;
      suffix += 1;
    }
    usedNames.add(fnName);
    testBlocks.push(renderTestBody(finding, fnName));
  }

  return [
    {
      filename: options.filename ?? "tests/security/test_redline_regressions.py",
      findingIds: eligible.map((f) => f.finding_id),
      requiresHumanReview: true,
      prohibitsProductionSecrets: true,
      content: `${header}\n\n${testBlocks.join("\n\n\n")}\n`,
    },
  ];
}
