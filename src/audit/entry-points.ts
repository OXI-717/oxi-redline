import {
  SCHEMA_VERSION,
  findingIdentity,
  nowUtc,
  parseContract,
  prepareEvidence,
  sanitizeArgv,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type GuaranteeLevel,
} from "../contracts/index";
import type { AuditSourceFile, EntryPointRecord, ThreatModelDocument } from "./types";

const AUTH_MIDDLEWARE_PATTERN =
  /\b(require_?auth|require_?admin|require_?role|require_?user|require_?session|authenticate\w*|auth_?middleware|verify_?(?:jwt|token|session|signature)|check_?auth|ensure_?auth|is_?authenticated|login_required|permission_required|jwt_required|auth_guard|protect|withAuth|authorize\w*)\b/i;

const DEFAULT_PUBLIC_PATHS = [/^\/healthz?$/i, /^\/readyz?$/i, /^\/livez?$/i, /^\/ping$/i, /^\/metrics$/i];
const SENSITIVE_ROUTE_PATTERN =
  /(^|\/)(admin|internal|billing|users?|roles?|settings|export|delete|transfer|payments?|keys?|tokens?|secrets?|webhooks?|audit|config)(\/|$)/i;
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function routeMatchesAllowlist(routePath: string, allowlist: readonly string[]): boolean {
  const norm = routePath.trim().toLowerCase();
  for (const allowed of allowlist) {
    const clean = allowed.trim().toLowerCase();
    if (clean === norm) return true;
    if (clean.endsWith("*") && norm.startsWith(clean.slice(0, -1))) return true;
  }
  return DEFAULT_PUBLIC_PATHS.some((re) => re.test(routePath));
}

/**
 * Collects the argument body of one route-registration call by walking forward
 * until the opening parenthesis balance closes (bounded). Auth-guard detection
 * then stays inside this registration: a guard belonging to the NEXT route on a
 * following line can never satisfy an unguarded route.
 */
function collectRegistrationBody(lines: readonly string[], startIdx: number, startCol: number): string {
  const MAX_LINES = 20;
  const MAX_CHARS = 2048;
  let body = "";
  let depth = 0;
  let started = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + MAX_LINES); i += 1) {
    const chunk = lines[i]!.slice(i === startIdx ? startCol : 0);
    for (const ch of chunk) {
      if (started) body += ch;
      if (ch === "(") {
        depth += 1;
        started = true;
      } else if (ch === ")") {
        depth -= 1;
      }
      if (started && depth <= 0) return body;
      if (body.length >= MAX_CHARS) return body;
    }
  }
  return started ? body : "";
}

function isProtectedByThreatModel(routePath: string, threatModel: ThreatModelDocument | null): boolean {
  if (!threatModel || threatModel.protectedPrefixes.length === 0) return false;
  const norm = routePath.trim().toLowerCase();
  return threatModel.protectedPrefixes.some((prefix) => norm.startsWith(prefix.trim().toLowerCase()));
}

function extractTsJsRoutes(file: AuditSourceFile, threatModel: ThreatModelDocument | null): EntryPointRecord[] {
  const entries: EntryPointRecord[] = [];
  const lines = file.content.split(/\r?\n/);
  // Matches: app.post("/admin/users", ...), router.delete('/api/items/:id', ...)
  const routePattern =
    /\b(?:app|router|server|api|fastify|hono)\.(get|post|put|patch|delete|all)\s*\(\s*["'`]([^"'`]+)["'`]\s*,([^\n;)]*)/gi;

  // Detect file-level router.use(requireAuth) guard before routes
  let routerGlobalAuth: string | null = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx]!;
    const useMatch = /\b(?:app|router|server|api)\.use\s*\(([^)]+)\)/.exec(line);
    if (useMatch) {
      const authHit = AUTH_MIDDLEWARE_PATTERN.exec(useMatch[1]!);
      if (authHit) routerGlobalAuth = authHit[1]!;
    }

    routePattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = routePattern.exec(line)) !== null) {
      const method = match[1]!.toUpperCase();
      const routePath = match[2]!;
      // Auth guards are detected only within this registration's own argument
      // body, including the part that continues on following lines.
      const registrationBody = collectRegistrationBody(lines, idx, match.index);
      const inlineAuth = AUTH_MIDDLEWARE_PATTERN.exec(registrationBody);
      const authGuardName = inlineAuth?.[1] ?? routerGlobalAuth;

      entries.push({
        file: file.path,
        line: idx + 1,
        framework: "express-like",
        method,
        routePath,
        hasAuthGuard: authGuardName !== null,
        authGuardName,
        isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
        rawSnippet: lines.slice(Math.max(0, idx - 1), Math.min(lines.length, idx + 3)).join("\n"),
      });
    }
  }
  return entries;
}

function extractPythonRoutes(file: AuditSourceFile, threatModel: ThreatModelDocument | null): EntryPointRecord[] {
  const entries: EntryPointRecord[] = [];
  const lines = file.content.split(/\r?\n/);
  const decoratorPattern = /@\w+\.(get|post|put|patch|delete|route)\s*\(\s*["']([^"']+)["'](.*)/i;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx]!;
    const match = decoratorPattern.exec(line);
    if (!match) continue;

    let method = match[1]!.toUpperCase();
    const routePath = match[2]!;
    const rest = match[3] ?? "";
    if (method === "ROUTE") {
      const methodsMatch = /methods\s*=\s*\[([^\]]+)\]/i.exec(rest);
      method = methodsMatch ? methodsMatch[1]!.replace(/["'\s]/g, "").toUpperCase() : "GET";
    }

    // Detect auth guards within THIS route registration only: the decorator
    // itself, any stacked decorators, and the `def` signature line. A wider
    // window would let a Depends(...) from a neighboring route (or from the
    // previous function body) satisfy an unguarded route.
    const windowLines: string[] = [line];
    for (let j = idx + 1; j < Math.min(lines.length, idx + 10); j += 1) {
      windowLines.push(lines[j]!);
      if (/^\s*(?:async\s+)?def\s/.test(lines[j]!)) break;
    }
    const surrounding = windowLines.join("\n");
    const dependsMatch = /Depends\s*\(\s*([A-Za-z0-9_.]+)\s*\)/.exec(surrounding);
    const authMatch = AUTH_MIDDLEWARE_PATTERN.exec(surrounding);
    const authGuardName = dependsMatch?.[1] ?? authMatch?.[1] ?? null;

    entries.push({
      file: file.path,
      line: idx + 1,
      framework: "fastapi-flask",
      method,
      routePath,
      hasAuthGuard: authGuardName !== null,
      authGuardName,
      isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
      rawSnippet: lines.slice(Math.max(0, idx - 1), Math.min(lines.length, idx + 5)).join("\n"),
    });
  }
  return entries;
}

function extractGoRoutes(file: AuditSourceFile, threatModel: ThreatModelDocument | null): EntryPointRecord[] {
  const entries: EntryPointRecord[] = [];
  const lines = file.content.split(/\r?\n/);
  const handlePattern = /\b(?:http|mux|r)\.Handle(?:Func)?\s*\(\s*"([^"]+)"\s*,([^)]+)\)/;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx]!;
    const match = handlePattern.exec(line);
    if (!match) continue;
    const rawPattern = match[1]!;
    const handlerExpr = match[2]!;
    const parts = rawPattern.trim().split(/\s+/);
    const method = parts.length >= 2 ? parts[0]!.toUpperCase() : "ANY";
    const routePath = parts.length >= 2 ? parts[1]! : rawPattern;
    const authMatch = AUTH_MIDDLEWARE_PATTERN.exec(handlerExpr);

    entries.push({
      file: file.path,
      line: idx + 1,
      framework: "go-http",
      method,
      routePath,
      hasAuthGuard: authMatch !== null,
      authGuardName: authMatch?.[1] ?? null,
      isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
      rawSnippet: lines.slice(Math.max(0, idx - 1), Math.min(lines.length, idx + 2)).join("\n"),
    });
  }
  return entries;
}

export interface EntryPointPassOptions {
  runId: string;
  asset: string;
  files: readonly AuditSourceFile[];
  threatModel: ThreatModelDocument | null;
  guaranteeLevel?: GuaranteeLevel;
  capturedAt?: string;
}

export interface EntryPointPassResult {
  entryPoints: EntryPointRecord[];
  findings: Finding[];
  evidence: EvidenceRecord[];
  coverage: CoverageEntry[];
}

/**
 * Phase 2 (Cloudflare audit skill element #1): dedicated entry-point pass that
 * enumerates every HTTP route and verifies authentication middleware / guards
 * to catch auth-bypass vulnerabilities systematically.
 */
export function runEntryPointPass(options: EntryPointPassOptions): EntryPointPassResult {
  const capturedAt = options.capturedAt ?? nowUtc();
  const guaranteeLevel = options.guaranteeLevel ?? "local-read-only";
  const entryPoints: EntryPointRecord[] = [];
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  const coverage: CoverageEntry[] = [];

  for (const file of options.files) {
    const lower = file.path.toLowerCase();
    if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) {
      entryPoints.push(...extractTsJsRoutes(file, options.threatModel));
    } else if (/\.py$/.test(lower)) {
      entryPoints.push(...extractPythonRoutes(file, options.threatModel));
    } else if (/\.go$/.test(lower)) {
      entryPoints.push(...extractGoRoutes(file, options.threatModel));
    }
  }

  for (const ep of entryPoints) {
    const needsAuth =
      !ep.isPublicByThreatModel &&
      (SENSITIVE_ROUTE_PATTERN.test(ep.routePath) ||
        MUTATING_METHODS.has(ep.method) ||
        isProtectedByThreatModel(ep.routePath, options.threatModel));

    const routeRef = `route:${ep.method} ${sanitizeBeforeHash(ep.routePath)}`;

    if (needsAuth && !ep.hasAuthGuard) {
      const slice = prepareEvidence(
        `Entry point: ${ep.method} ${ep.routePath}\nFile: ${ep.file}:${ep.line}\nSnippet:\n${ep.rawSnippet}`,
      );
      const evdId = `evd_${sha256Hex(`${options.runId}\nentry-point\n${ep.file}:${ep.line}\n${slice.redacted_sha256}`).slice(0, 24)}`;
      const evd = parseContract("evidence-record", {
        schema_version: SCHEMA_VERSION,
        evidence_id: evdId,
        run_id: options.runId,
        source_tool: "code-audit-entry-points",
        source_version: "0.1.0",
        environment_fingerprint: {
          tool_semver: "0.1.0",
          target_revision: options.threatModel?.sourceRef ?? null,
          template_sha256: null,
          captured_on: capturedAt.slice(0, 10),
        },
        command_argv_sanitized: sanitizeArgv(["code-audit-entry-points", "--file", ep.file]),
        slice_encoding: slice.slice_encoding,
        verbatim_slice: slice.verbatim_slice,
        slice_start: slice.slice_start,
        slice_end: slice.slice_end,
        full_artifact_ref: null,
        redacted_sha256: slice.redacted_sha256,
        raw_sha256: slice.raw_sha256,
        captured_at: capturedAt,
      });
      evidence.push(evd);

      const isCriticalPath = /(^|\/)(admin|internal|billing|roles?|keys?|secrets?)(\/|$)/i.test(ep.routePath);
      const identity = findingIdentity({
        attack_class: "audit/auth-bypass-missing-middleware",
        asset: options.asset,
        location: `${ep.file}:${ep.line}`,
        payload: `${ep.method} ${ep.routePath} registered without auth middleware`,
      });

      const finding = parseContract("finding", {
        schema_version: SCHEMA_VERSION,
        finding_id: identity.finding_id,
        dedup_key: identity.dedup_key,
        run_id: options.runId,
        attack_class: identity.attack_class,
        asset: identity.asset,
        location: identity.location,
        normalized_payload: identity.normalized_payload,
        title: sanitizeField(`Unauthenticated entry point ${ep.method} ${ep.routePath} lacks auth guard`, 256),
        severity: isCriticalPath ? "critical" : "high",
        status: "candidate",
        reproduced_by: null,
        refuted_by: null,
        evidence_ids: [evd.evidence_id],
        remediation:
          "Attach authentication and authorization middleware/dependencies to this route, or explicitly document and review it as a public endpoint in the base-branch threat model.",
        regression_test_ref: null,
        created_at: capturedAt,
        updated_at: capturedAt,
      });
      findings.push(finding);

      coverage.push(
        parseContract("coverage-ledger", {
          schema_version: SCHEMA_VERSION,
          run_id: options.runId,
          source: "code-audit-entry-points",
          coverage_ref: routeRef,
          status: "fail",
          llm_status: null,
          guarantee_level: guaranteeLevel,
          reason: `entry point ${ep.method} ${ep.routePath} lacks an authentication guard`,
          ts: capturedAt,
          evidence_id: evd.evidence_id,
        }),
      );
    } else {
      coverage.push(
        parseContract("coverage-ledger", {
          schema_version: SCHEMA_VERSION,
          run_id: options.runId,
          source: "code-audit-entry-points",
          coverage_ref: routeRef,
          status: "pass",
          llm_status: null,
          guarantee_level: guaranteeLevel,
          reason: null,
          ts: capturedAt,
          evidence_id: null,
        }),
      );
    }
  }

  return { entryPoints, findings, evidence, coverage };
}
