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

/**
 * Exact auth-guard identifier allowlist. A guard is recognized ONLY when a
 * whole identifier (or the callee / final property segment of a middleware
 * expression) equals one of these names — never when the name merely appears
 * as a substring of a longer identifier, a comment, a route path, or a string.
 * The base-branch threat model can extend this list via its
 * `authGuardNames` section.
 */
const AUTH_GUARD_NAMES = new Set([
  "requireAuth",
  "require_auth",
  "requireAdmin",
  "require_admin",
  "requireRole",
  "require_role",
  "requireUser",
  "require_user",
  "requireSession",
  "require_session",
  "requireLogin",
  "require_login",
  "requireScopes",
  "require_scopes",
  "requireApiKey",
  "require_api_key",
  "authenticate",
  "authenticateRequest",
  "authenticate_request",
  "authenticateUser",
  "authenticate_user",
  "authenticateOrReject",
  "authMiddleware",
  "auth_middleware",
  "authGuard",
  "auth_guard",
  "verifyJwt",
  "verify_jwt",
  "verifyToken",
  "verify_token",
  "verifySession",
  "verify_session",
  "verifySignature",
  "verify_signature",
  "verifyApiKey",
  "verify_api_key",
  "checkAuth",
  "check_auth",
  "ensureAuth",
  "ensure_auth",
  "ensureAuthenticated",
  "ensure_authenticated",
  "ensureLoggedIn",
  "ensure_logged_in",
  "isAuthenticated",
  "is_authenticated",
  "loginRequired",
  "login_required",
  "permissionRequired",
  "permission_required",
  "jwtRequired",
  "jwt_required",
  "withAuth",
  "authorize",
  "authorize_user",
  "get_current_user",
  "current_user",
  "protect",
  "authRequired",
  "auth_required",
  "authenticatedOnly",
  "authenticated_only",
]);

const DEFAULT_PUBLIC_PATHS = [/^\/healthz?$/i, /^\/readyz?$/i, /^\/livez?$/i, /^\/ping$/i, /^\/metrics$/i];
const SENSITIVE_ROUTE_PATTERN =
  /(^|\/)(admin|internal|billing|users?|roles?|settings|export|delete|transfer|payments?|keys?|tokens?|secrets?|webhooks?|audit|config|purge|reset|flush)(\/|$)/i;
const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
/** Verbs that accept every method: treated as mutating because they can change state. */
const WILDCARD_METHODS = new Set(["ALL", "ANY"]);

function authGuardSet(threatModel: ThreatModelDocument | null): Set<string> {
  const names = new Set(AUTH_GUARD_NAMES);
  for (const extra of threatModel?.authGuardNames ?? []) {
    const cleaned = extra.trim();
    if (cleaned.length > 0) names.add(cleaned);
  }
  return names;
}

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
 * Replaces comments and string-literal CONTENTS with spaces (quotes are
 * kept) while preserving every offset and newline, so a span found in the
 * scrubbed text maps 1:1 onto the original. Guard detection runs only on
 * scrubbed text: an auth name inside a comment, a route path, or a response
 * body can never satisfy a middleware check.
 */
export function scrubStringsAndComments(code: string): string {
  const out: string[] = [];
  const n = code.length;
  let i = 0;
  const blank = (ch: string): string => (ch === "\n" ? "\n" : " ");

  const blankLineComment = (): void => {
    while (i < n && code[i] !== "\n") {
      out.push(" ");
      i += 1;
    }
  };

  const blankString = (quote: string): void => {
    // keep opening quote as a recognizable blank literal boundary
    out.push(quote);
    i += 1;
    while (i < n) {
      const ch = code[i]!;
      if (ch === "\\" && i + 1 < n) {
        out.push(" ", " ");
        i += 2;
        continue;
      }
      if (ch === quote) {
        out.push(quote);
        i += 1;
        return;
      }
      // triple-quoted strings: consume the closing delimiter together
      if (
        (quote === '"' || quote === "'") &&
        ch === quote &&
        code[i + 1] === quote &&
        code[i + 2] === quote
      ) {
        out.push(quote, quote, quote);
        i += 3;
        return;
      }
      out.push(blank(ch));
      i += 1;
    }
  };

  while (i < n) {
    const ch = code[i]!;
    const next = i + 1 < n ? code[i + 1]! : "";
    if (ch === "/" && next === "/") {
      out.push(" ", " ");
      i += 2;
      blankLineComment();
      continue;
    }
    if (ch === "/" && next === "*") {
      out.push(" ", " ");
      i += 2;
      while (i < n && !(code[i] === "*" && code[i + 1] === "/")) {
        out.push(blank(code[i]!));
        i += 1;
      }
      if (i < n) {
        out.push(" ", " ");
        i += 2;
      }
      continue;
    }
    if (ch === "#") {
      blankLineComment();
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") {
      blankString(ch);
      continue;
    }
    out.push(ch);
    i += 1;
  }
  return out.join("");
}

/** Line number (1-based) of a character offset. */
function lineOfOffset(code: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < code.length; i += 1) {
    if (code[i] === "\n") line += 1;
  }
  return line;
}

/**
 * Collects the balanced-parenthesis argument region that starts at the `(`
 * located at `openOffset` in `text`. Returns [start, end) covering the inside
 * of the parentheses, or null when unbalanced within bounds.
 */
function collectArgRegion(text: string, openOffset: number, maxChars = 8192): { start: number; end: number } | null {
  let depth = 0;
  for (let i = openOffset; i < Math.min(text.length, openOffset + maxChars); i += 1) {
    const ch = text[i]!;
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) return { start: openOffset + 1, end: i };
    }
  }
  return null;
}

/** Splits a scrubbed argument region into top-level comma-separated chunks. */
function splitTopLevelArgs(text: string): string[] {
  const args: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of text) {
    if (ch === "(" || ch === "[" || ch === "{") depth += 1;
    else if (ch === ")" || ch === "]" || ch === "}") depth -= 1;
    if (ch === "," && depth === 0) {
      args.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim().length > 0 || args.length > 0) args.push(current);
  return args.map((a) => a.trim()).filter((a) => a.length > 0);
}

/**
 * True when a middleware argument expression is an auth guard: the whole
 * expression must be an identifier from the guard set, or a call/property
 * chain whose callee / final segment is one.
 */
function isAuthMiddlewareArg(arg: string, guards: ReadonlySet<string>): string | null {
  const cleaned = arg.trim();
  if (cleaned.length === 0) return null;
  // strip a call suffix: requireAuth(...) -> requireAuth
  const callMatch = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/.exec(cleaned);
  const base = callMatch ? callMatch[1]! : cleaned.replace(/\s+$/, "");
  if (!/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(base)) return null;
  const segments = base.split(".");
  const last = segments[segments.length - 1]!;
  if (guards.has(last)) return last;
  // a.b.requireAuth — final segment wins; a.requireAuth also matches above.
  return null;
}

/** Extracts the string literal at the start of an argument; returns its span. */
function stringLiteralSpan(arg: string, argOffset: number): { start: number; end: number } | null {
  const quote = arg[0];
  if (quote !== '"' && quote !== "'" && quote !== "`") return null;
  for (let i = 1; i < arg.length; i += 1) {
    if (arg[i] === "\\") {
      i += 1;
      continue;
    }
    if (arg[i] === quote) {
      // span in absolute coordinates, contents between the quotes
      return { start: argOffset + 1, end: argOffset + i };
    }
  }
  return null;
}

function isMutatingMethod(method: string): boolean {
  return MUTATING_METHODS.has(method) || WILDCARD_METHODS.has(method);
}

interface ReceiverGuard {
  prefix: string | null;
  name: string;
}

interface FileExtraction {
  entries: EntryPointRecord[];
  /** Route-registration-shaped constructs the extractor could not fully parse. */
  unparsedRouteConstructs: number;
}

/** Shared state for per-receiver, prefix-scoped `.use()` guards. */
class GuardRegistry {
  private readonly guards = new Map<string, ReceiverGuard[]>();

  add(receiver: string, guard: ReceiverGuard): void {
    const list = this.guards.get(receiver) ?? [];
    list.push(guard);
    this.guards.set(receiver, list);
  }

  guardFor(receiver: string, routePath: string): string | null {
    for (const guard of this.guards.get(receiver) ?? []) {
      if (guard.prefix === null || routePath.startsWith(guard.prefix)) return guard.name;
    }
    return null;
  }
}

function isProtectedByThreatModel(routePath: string, threatModel: ThreatModelDocument | null): boolean {
  if (!threatModel || threatModel.protectedPrefixes.length === 0) return false;
  const norm = routePath.trim().toLowerCase();
  return threatModel.protectedPrefixes.some((prefix) => norm.startsWith(prefix.trim().toLowerCase()));
}

const TS_ROUTE_VERBS = new Set(["get", "post", "put", "patch", "delete", "all", "head", "options"]);
const TS_ROUTE_RE = /\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(/g;
const TS_USE_RE = /\b([A-Za-z_$][\w$]*)\.use\s*\(/g;
function extractTsJsRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original);
  const registry = new GuardRegistry();
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;

  // Pass 1: `.use()` mounts — record ONLY genuine auth middlewares, scoped to
  // their receiver and (when present) their mount prefix. `app.use("/x", router)`
  // records nothing: mounting a router is not an auth guard.
  let useMatch: RegExpExecArray | null;
  TS_USE_RE.lastIndex = 0;
  while ((useMatch = TS_USE_RE.exec(scrubbed)) !== null) {
    const receiver = useMatch[1]!;
    const region = collectArgRegion(scrubbed, useMatch.index + useMatch[0].length - 1);
    if (region === null) {
      unparsed += 1;
      continue;
    }
    const args = splitTopLevelArgs(scrubbed.slice(region.start, region.end));
    if (args.length === 0) {
      continue;
    }
    const regionText = scrubbed.slice(region.start, region.end);
    const leading = regionText.length - regionText.trimStart().length;
    const firstArgOffset = region.start + leading;
    let prefix: string | null = null;
    const firstIsLiteral = stringLiteralSpan(args[0]!, firstArgOffset) !== null;
    if (firstIsLiteral) {
      const span = stringLiteralSpan(args[0]!, firstArgOffset)!;
      prefix = original.slice(span.start, span.end);
    }
    const middlewareArgs = firstIsLiteral ? args.slice(1) : args;
    for (const mw of middlewareArgs) {
      const guardName = isAuthMiddlewareArg(mw, guards);
      if (guardName !== null) {
        registry.add(receiver, { prefix, name: guardName });
      }
    }
  }

  // Pass 2: route registrations.
  TS_ROUTE_RE.lastIndex = 0;
  let routeMatch: RegExpExecArray | null;
  while ((routeMatch = TS_ROUTE_RE.exec(scrubbed)) !== null) {
    const receiver = routeMatch[1]!;
    const verb = routeMatch[2]!.toLowerCase();
    if (!TS_ROUTE_VERBS.has(verb)) continue;
    const openParenOffset = routeMatch.index + routeMatch[0].length - 1;
    const region = collectArgRegion(scrubbed, openParenOffset);
    if (region === null) {
      unparsed += 1;
      continue;
    }
    const regionText = scrubbed.slice(region.start, region.end);
    const args = splitTopLevelArgs(regionText);
    if (args.length === 0) {
      unparsed += 1;
      continue;
    }
    const leading = regionText.length - regionText.trimStart().length;
    const firstArgOffset = region.start + leading;
    const pathSpan = stringLiteralSpan(args[0]!, firstArgOffset);
    if (pathSpan === null) {
      // Non-literal first argument (dynamic path or an ordinary call like
      // Map.get(key)): indistinguishable, skip silently.
      continue;
    }
    const routePath = sanitizeBeforeHash(original.slice(pathSpan.start, pathSpan.end));
    if (routePath.length === 0 || !routePath.startsWith("/")) {
      // Literal that is not a route path: an ordinary call (Map.get("key")).
      continue;
    }
    const method = verb.toUpperCase();
    // middleware = every argument between the path and the final handler
    const middlewareArgs = args.length > 1 ? args.slice(1, -1) : [];
    let inlineGuard: string | null = null;
    for (const mw of middlewareArgs) {
      inlineGuard = isAuthMiddlewareArg(mw, guards);
      if (inlineGuard !== null) break;
    }
    // also accept a guard that IS the last arg for `.use`-less frameworks that
    // pass only a guarded handler identifier
    const handlerGuard = args.length > 1 ? isAuthMiddlewareArg(args[args.length - 1]!, guards) : null;
    const authGuardName = inlineGuard ?? handlerGuard ?? registry.guardFor(receiver, routePath);

    const line = lineOfOffset(original, routeMatch.index);
    entries.push({
      file: file.path,
      line,
      framework: "express-like",
      method,
      routePath,
      hasAuthGuard: authGuardName !== null,
      authGuardName,
      isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
      rawSnippet: sanitizeBeforeHash(
        original.slice(original.lastIndexOf("\n", routeMatch.index) + 1, original.indexOf("\n", routeMatch.index + 1) === -1 ? original.length : original.indexOf("\n", routeMatch.index + 1)),
      ),
    });
  }

  return { entries, unparsedRouteConstructs: unparsed };
}

const PY_ROUTE_VERBS = new Set(["get", "post", "put", "patch", "delete", "route", "api_route"]);
const PY_DECORATOR_RE = /^(\s*)@([A-Za-z_][\w.]*)\s*(\(?)/;
const PY_DEPENDS_RE = /Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)/g;
function extractPythonRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original);
  const lines = scrubbed.split(/\r?\n/);
  const originalLines = original.split(/\r?\n/);
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;

  let idx = 0;
  while (idx < lines.length) {
    const decMatch = PY_DECORATOR_RE.exec(lines[idx]!);
    if (decMatch === null) {
      idx += 1;
      continue;
    }
    // collect the stacked decorator block and the following def signature
    const decoratorLines: number[] = [idx];
    let j = idx + 1;
    while (j < lines.length && /^\s*@/.test(lines[j]!)) {
      decoratorLines.push(j);
      j += 1;
    }
    const defLineIdx = j < lines.length && /^\s*(?:async\s+)?def\s/.test(lines[j]!) ? j : -1;
    if (defLineIdx === -1) {
      idx = j;
      continue;
    }

    // find the route decorator among the stack
    let routeDecLine = -1;
    let verb = "";
    for (const lineIdx of decoratorLines) {
      const m = /^(\s*)@([A-Za-z_][\w.]*)\s*\((.*)\)\s*$/.exec(lines[lineIdx]!);
      if (m === null) continue;
      const expr = m[2]!;
      const segments = expr.split(".");
      const candidateVerb = (segments[segments.length - 1] ?? "").toLowerCase();
      if (PY_ROUTE_VERBS.has(candidateVerb)) {
        routeDecLine = lineIdx;
        verb = candidateVerb;
        break;
      }
    }

    if (routeDecLine !== -1) {
      const m = /^(\s*)@([A-Za-z_][\w.]*)\s*\((.*)\)\s*$/.exec(lines[routeDecLine]!)!;
      const argsText = m[3]!; // scrubbed: string contents blanked
      const args = splitTopLevelArgs(argsText);
      if (args.length === 0) {
        unparsed += 1;
      } else {
        // map the first literal argument back to the original line to get the path
        const leading = argsText.length - argsText.trimStart().length;
        const argOffsetInLine = m[0]!.indexOf("(") + 1 + leading;
        const originalLine = originalLines[routeDecLine]!;
        const span = stringLiteralSpan(args[0]!, argOffsetInLine);
        if (span === null) {
          unparsed += 1;
        } else {
          const routePath = sanitizeBeforeHash(originalLine.slice(span.start, span.end));
          if (!routePath.startsWith("/")) {
            // Not a route path: an ordinary call.
          } else {
            // methods: parse from the ORIGINAL text (literals intact)
            let methods: string[] = [];
            const originalArgs = originalLine.slice(originalLine.indexOf("(", originalLine.indexOf("@")) + 1);
            const methodsMatch = /methods\s*=\s*[\[(]([^\])]*)[\])]/.exec(originalArgs);
            if (methodsMatch) {
              methods = [...methodsMatch[1]!.matchAll(/["']([A-Za-z]+)["']/g)].map((x) => x[1]!.toUpperCase());
            }
            let method: string;
            if (verb === "route" || verb === "api_route") {
              method = methods.length > 0 ? [...new Set(methods)].join("|") : "GET";
            } else {
              method = verb.toUpperCase();
            }

            // auth guards: stacked decorators + Depends(...) in decorator args or def signature
            let authGuardName: string | null = null;
            for (const lineIdx of decoratorLines) {
              if (lineIdx === routeDecLine) continue;
              const bare = /^(\s*)@([A-Za-z_][\w.]*)\s*(?:\(\s*\))?\s*$/.exec(lines[lineIdx]!);
              if (bare !== null) {
                const expr = bare[2]!;
                const last = expr.split(".").pop() ?? "";
                if (guards.has(last)) authGuardName = last;
              }
            }
            if (authGuardName === null) {
              const searchRegion = [argsText, lines.slice(defLineIdx, defLineIdx + 3).join("\n")].join("\n");
              PY_DEPENDS_RE.lastIndex = 0;
              let depMatch: RegExpExecArray | null;
              while ((depMatch = PY_DEPENDS_RE.exec(searchRegion)) !== null) {
                const depName = (depMatch[1]!.split(".").pop() ?? "").trim();
                if (guards.has(depName)) {
                  authGuardName = depName;
                  break;
                }
              }
            }

            entries.push({
              file: file.path,
              line: routeDecLine + 1,
              framework: "fastapi-flask",
              method,
              routePath,
              hasAuthGuard: authGuardName !== null,
              authGuardName,
              isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
              rawSnippet: sanitizeBeforeHash(
                originalLines.slice(Math.max(0, routeDecLine - 1), Math.min(originalLines.length, defLineIdx + 2)).join("\n"),
              ),
            });
          }
        }
      }
    }

    idx = defLineIdx + 1;
  }

  return { entries, unparsedRouteConstructs: unparsed };
}

const GO_VERBS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "ANY", "Any", "Handle", "HandleFunc", "Use"]);
const GO_ROUTE_RE = /\b([A-Za-z_][\w]*)\.([A-Z][A-Za-z]*)\s*\(/g;
function extractGoRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original);
  const registry = new GuardRegistry();
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;

  let match: RegExpExecArray | null;
  GO_ROUTE_RE.lastIndex = 0;
  while ((match = GO_ROUTE_RE.exec(scrubbed)) !== null) {
    const receiver = match[1]!;
    const fn = match[2]!;
    if (!GO_VERBS.has(fn)) continue;
    const openParenOffset = match.index + match[0].length - 1;
    const region = collectArgRegion(scrubbed, openParenOffset);
    if (region === null) {
      unparsed += 1;
      continue;
    }
    const regionText = scrubbed.slice(region.start, region.end);
    const args = splitTopLevelArgs(regionText);
    if (args.length === 0) {
      unparsed += 1;
      continue;
    }
    const leading = regionText.length - regionText.trimStart().length;
    const firstArgOffset = region.start + leading;
    const span = stringLiteralSpan(args[0]!, firstArgOffset);

    if (fn === "Use") {
      // r.Use(authRequired()) — receiver-scoped global guard
      for (const mw of args) {
        const guardName = isAuthMiddlewareArg(mw, guards);
        if (guardName !== null) registry.add(receiver, { prefix: null, name: guardName });
      }
      continue;
    }

    if (span === null) {
      // Non-literal first argument: skip silently (indistinguishable from an
      // ordinary call).
      continue;
    }
    const originalAt = original;
    let routePath = sanitizeBeforeHash(originalAt.slice(span.start, span.end));
    let method: string;
    const upper = fn.toUpperCase();
    if (fn === "HandleFunc") {
      method = "ANY";
    } else if (fn === "Handle") {
      // gorilla style: "GET /path" in one literal
      const raw = routePath;
      const parts = raw.trim().split(/\s+/);
      if (parts.length >= 2 && /^(GET|POST|PUT|PATCH|DELETE|HEAD)$/i.test(parts[0]!)) {
        method = parts[0]!.toUpperCase();
        routePath = parts.slice(1).join(" ");
      } else {
        method = "ANY";
      }
    } else {
      method = upper === "ANY" ? "ANY" : upper;
    }
    if (routePath.length === 0) {
      continue;
    }

    const middlewareArgs = args.length > 1 ? args.slice(1, -1) : [];
    let inlineGuard: string | null = null;
    for (const mw of middlewareArgs) {
      inlineGuard = isAuthMiddlewareArg(mw, guards);
      if (inlineGuard !== null) break;
    }
    const handlerGuard = args.length > 1 ? isAuthMiddlewareArg(args[args.length - 1]!, guards) : null;
    const authGuardName = inlineGuard ?? handlerGuard ?? registry.guardFor(receiver, routePath);

    const line = lineOfOffset(original, match.index);
    entries.push({
      file: file.path,
      line,
      framework: "go-http",
      method,
      routePath,
      hasAuthGuard: authGuardName !== null,
      authGuardName,
      isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
      rawSnippet: sanitizeBeforeHash(
        original.slice(original.lastIndexOf("\n", match.index) + 1, original.indexOf("\n", match.index + 1) === -1 ? original.length : original.indexOf("\n", match.index + 1)),
      ),
    });
  }

  return { entries, unparsedRouteConstructs: unparsed };
}

/** File extensions the deterministic entry-point analyzer can process. */
const SUPPORTED_SOURCE_EXTENSIONS = /\.(ts|tsx|js|jsx|mjs|cjs|py|go)$/i;

export function isSupportedSourceFile(path: string): boolean {
  return SUPPORTED_SOURCE_EXTENSIONS.test(path);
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
  /**
   * Files that contain HTTP-route-registration-shaped constructs (per the
   * route-hint patterns) but from which no complete route could be parsed:
   * coverage is not_supported for them instead of pass.
   */
  unrecognizedFiles: string[];
  /** Files whose language the analyzer does not support at all. */
  unsupportedLanguageFiles: string[];
}

/**
 * Phase 2 (Cloudflare audit skill element #1): dedicated entry-point pass that
 * enumerates every HTTP route and verifies authentication middleware / guards
 * to catch auth-bypass vulnerabilities systematically.
 */
export function runEntryPointPass(options: EntryPointPassOptions): EntryPointPassResult {
  const capturedAt = options.capturedAt ?? nowUtc();
  const guaranteeLevel = options.guaranteeLevel ?? "local-read-only";
  const guards = authGuardSet(options.threatModel);
  const entryPoints: EntryPointRecord[] = [];
  const findings: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  const coverage: CoverageEntry[] = [];
  const unrecognizedFiles: string[] = [];
  const unsupportedLanguageFiles: string[] = [];

  const hintChecks: Record<string, (content: string) => boolean> = {
    // Hints run on the ORIGINAL text (string contents intact) and require a
    // path-like first argument, so ordinary calls like cache.get("key") never
    // mark a file as unrecognized route registration.
    ts: (s) => /\.\s*(?:get|post|put|patch|delete|all|route|handle|head|use)\s*\(\s*["'`]\//.test(s),
    py: (s) =>
      /@\s*(?:[A-Za-z_][\w.]*\.)?(?:get|post|put|patch|delete|route|api_route)\s*\(\s*["']\//.test(s) ||
      /\b(?:path|re_path|add_url_rule)\s*\(\s*(?:r\s*["']|["'])/.test(s),
    go: (s) => /\.\s*(?:Handle|HandleFunc|GET|POST|PUT|PATCH|DELETE|Any|Use)\s*\(\s*"/.test(s),
  };

  for (const file of options.files) {
    const lower = file.path.toLowerCase();
    if (!SUPPORTED_SOURCE_EXTENSIONS.test(lower)) {
      unsupportedLanguageFiles.push(file.path);
      continue;
    }
    let extraction: FileExtraction;
    if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) {
      extraction = extractTsJsRoutes(file, options.threatModel, guards);
    } else if (/\.py$/.test(lower)) {
      extraction = extractPythonRoutes(file, options.threatModel, guards);
    } else {
      extraction = extractGoRoutes(file, options.threatModel, guards);
    }
    entryPoints.push(...extraction.entries);

    const kind = /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(lower) ? "ts" : /\.py$/.test(lower) ? "py" : "go";
    const hasRouteHint = hintChecks[kind]!(file.content);
    if ((hasRouteHint || extraction.unparsedRouteConstructs > 0) && extraction.entries.length === 0) {
      // The file registers HTTP routes via constructs the analyzer cannot
      // fully evaluate: coverage must say so instead of claiming a pass.
      unrecognizedFiles.push(file.path);
    }
  }

  for (const ep of entryPoints) {
    const mutating = ep.method.split("|").some((m) => isMutatingMethod(m));

    const needsAuth =
      !ep.isPublicByThreatModel &&
      (SENSITIVE_ROUTE_PATTERN.test(ep.routePath) || mutating || isProtectedByThreatModel(ep.routePath, options.threatModel));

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
          reason: sanitizeField(
            `entry point ${ep.method} ${sanitizeBeforeHash(ep.routePath)} lacks an authentication guard`,
            512,
          ),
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

  return {
    entryPoints,
    findings,
    evidence,
    coverage,
    unrecognizedFiles,
    unsupportedLanguageFiles,
  };
}
