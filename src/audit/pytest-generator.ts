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

function extractRouteFromPayload(finding: Finding): string {
  const match = /(?:GET|POST|PUT|PATCH|DELETE|ANY)\s+(\/[^\s"']+)/i.exec(finding.normalized_payload);
  if (match) return match[1]!;
  const pathMatch = /(\/[A-Za-z0-9._/{}:-]+)/.exec(finding.normalized_payload);
  return pathMatch?.[1] ?? "/admin/protected";
}

function extractMethodFromPayload(finding: Finding): string {
  const match = /\b(GET|POST|PUT|PATCH|DELETE)\b/i.exec(finding.normalized_payload);
  return match ? match[1]!.toUpperCase() : "POST";
}

function renderTestBody(finding: Finding, testFnName: string): string {
  const attack = finding.attack_class.toLowerCase();
  const fid = pyStr(finding.finding_id);
  const loc = pyStr(finding.location);
  const title = pyStr(finding.title);

  if (attack.includes("auth-bypass") || attack.includes("unauthenticated")) {
    const method = pyStr(extractMethodFromPayload(finding));
    const route = pyStr(extractRouteFromPayload(finding));
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    response = regression_client.request(${method}, ${route}, headers={"X-Redline-Test": "unauthenticated-check"})`,
      `    assert response.status_code in (401, 403), (`,
      `        f"Expected unauthenticated request to {${route}} to be rejected (401/403), got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("ssrf")) {
    const route = pyStr(extractRouteFromPayload(finding));
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    # Uses link-local metadata address constructed in parts; never hits real external services.`,
      `    ssrf_target = "http://" + "169.254.169.254" + "/latest/meta-data/"`,
      `    response = regression_client.post(`,
      `        ${route},`,
      `        json={"url": ssrf_target},`,
      `    )`,
      `    assert response.status_code in (400, 403, 422), (`,
      `        f"Expected SSRF link-local target to be rejected, got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("mass-assignment")) {
    const route = pyStr(extractRouteFromPayload(finding));
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    response = regression_client.patch(`,
      `        ${route},`,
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
      `    response = regression_client.get("/", headers={"Origin": "https://untrusted.example.invalid"})`,
      `    acao = response.headers.get("Access-Control-Allow-Origin", "")`,
      `    acac = response.headers.get("Access-Control-Allow-Credentials", "").lower()`,
      `    assert not (acac == "true" and acao in ("*", "https://untrusted.example.invalid")), (`,
      `        f"Unsafe CORS response headers: ACAO={acao!r}, ACAC={acac!r}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("exposed-api-docs")) {
    const route = pyStr(extractRouteFromPayload(finding));
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    response = regression_client.get(${route})`,
      `    assert response.status_code in (401, 403, 404), (`,
      `        f"Public API documentation endpoint {${route}} must not be exposed, got {response.status_code}"`,
      `    )`,
    ].join("\n");
  }

  if (attack.includes("missing-rate-limit")) {
    const route = pyStr(extractRouteFromPayload(finding));
    return [
      `@pytest.mark.security_regression`,
      `@pytest.mark.requires_human_review`,
      `def ${testFnName}(regression_client):`,
      `    """Negative regression test for ${title} (${loc})."""`,
      `    # Finding ID: ${fid}`,
      `    statuses = [`,
      `        regression_client.post(${route}, json={"identifier": "synthetic@example.invalid"}).status_code`,
      `        for _ in range(15)`,
      `    ]`,
      `    assert 429 in statuses, f"Expected rate limit (429) on {${route}}, observed statuses={statuses}"`,
    ].join("\n");
  }

  return [
    `@pytest.mark.security_regression`,
    `@pytest.mark.requires_human_review`,
    `def ${testFnName}(regression_client):`,
    `    """Negative regression test stub for ${title} (${loc})."""`,
    `    # Finding ID: ${fid}`,
    `    # TODO(human-reviewer): tailor request payload and assertion for ${pyStr(finding.attack_class)} before enabling in CI.`,
    `    assert regression_client is not None`,
  ].join("\n");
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


ALLOWED_TEST_HOST_SUFFIXES = ("localhost", "127.0.0.1", ".example.invalid", ".test", ".local")


def _assert_non_production_target(base_url: str) -> None:
    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if not host or not (host in ("localhost", "127.0.0.1") or any(host.endswith(s) for s in ALLOWED_TEST_HOST_SUFFIXES)):
        raise RuntimeError(
            "Refusing to run generated security regression tests against a non-lab host. "
            "Point REDLINE_TEST_BASE_URL to localhost, 127.0.0.1, or *.example.invalid."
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
