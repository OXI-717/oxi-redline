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

/** NestJS-style guard class names accepted by `@UseGuards(...)`. */
const NESTJS_GUARD_PATTERN = /^(?:.*(?:Auth|Jwt|Login|Session)Guard|AuthGuard)$/i;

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

export type ScrubLanguage = "ts" | "python" | "go";

/** Characters that may precede a regex literal (as opposed to division). */
const REGEX_PRECEDER_CHARS = new Set(["=", "(", ",", "[", ":", "!", "&", "|", "?", "{", "}", ";", "+", "-", "*", "%", "<", ">", "~", "^"]);
/** Keywords after which a `/` always starts a regex literal. */
const REGEX_PRECEDER_KEYWORDS = new Set([
  "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "case", "do", "else", "yield", "await", "throw",
]);

/**
 * Replaces comments and string-literal CONTENTS with spaces (quotes are
 * kept) while preserving every offset and newline, so a span found in the
 * scrubbed text maps 1:1 onto the original. Guard detection runs only on
 * scrubbed text: an auth name inside a comment, a route path, or a response
 * body can never satisfy a middleware check.
 *
 * Per language:
 * - `ts`: `//` and `/*…*​/` comments, single-line '…'/"…" strings (an
 *   unterminated quote is an apostrophe, not a string), multiline template
 *   literals, and REGEX LITERALS (so `/"/g` cannot open a string and `/\/*$/`
 *   cannot open a comment). `#` is a private-field character, not a comment.
 * - `python`: `#` comments, triple-quoted strings, single-line strings; `/`
 *   is always division (no `//` comments — `//` is floor division).
 * - `go`: `//` and `/*…*​/` comments, single-line strings, multiline raw
 *   strings; no regex literals, no `#` comments.
 */
export function scrubStringsAndComments(code: string, lang: ScrubLanguage): string {
  const out: string[] = [];
  const n = code.length;
  let i = 0;
  const blank = (ch: string): string => (ch === "\n" ? "\n" : " ");

  // last significant (non-space) emitted char and the identifier ending there
  let lastSignificant = "";
  let lastWord = "";
  const noteSignificant = (ch: string): void => {
    lastSignificant = ch;
    if (/[A-Za-z0-9_$]/.test(ch)) {
      lastWord += ch;
    } else {
      lastWord = "";
    }
  };

  const blankRestOfLine = (): void => {
    while (i < n && code[i] !== "\n") {
      out.push(" ");
      i += 1;
    }
  };

  const blankBlockComment = (): void => {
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
  };

  /** Single-line string; aborts at a newline (apostrophe, not a string). */
  const blankSingleLineString = (quote: string): void => {
    const startOutLen = out.length;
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
      if (ch === "\n") {
        // Unterminated: this quote was an apostrophe — emit it as a plain
        // character and let the following text be scanned normally.
        out.length = startOutLen;
        out.push(quote);
        noteSignificant(quote);
        return;
      }
      out.push(blank(ch));
      i += 1;
    }
  };

  /** Multiline string (template literal / raw string / python triple quote). */
  const blankMultilineString = (quote: string, triple: boolean): void => {
    const delim = triple ? quote.repeat(3) : quote;
    for (const ch of delim) {
      out.push(ch);
    }
    i += delim.length;
    while (i < n) {
      if (code.startsWith(delim, i)) {
        for (const ch of delim) {
          out.push(ch);
        }
        i += delim.length;
        return;
      }
      const ch = code[i]!;
      if (ch === "\\" && i + 1 < n && !triple) {
        out.push(" ", " ");
        i += 2;
        continue;
      }
      out.push(blank(ch));
      i += 1;
    }
  };

  /** Regex literal (ts only): blank the body, keep the delimiters. */
  const blankRegexLiteral = (): void => {
    out.push("/");
    i += 1;
    let inClass = false;
    while (i < n) {
      const ch = code[i]!;
      if (ch === "\\" && i + 1 < n) {
        out.push(" ", " ");
        i += 2;
        continue;
      }
      if (ch === "\n") {
        // Not a regex after all: emit what we have and continue scanning.
        return;
      }
      if (ch === "[" && !inClass) {
        inClass = true;
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === "]" && inClass) {
        inClass = false;
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === "/" && !inClass) {
        out.push(ch);
        i += 1;
        // flags
        while (i < n && /[a-z]/.test(code[i]!)) {
          out.push(code[i]!);
          i += 1;
        }
        return;
      }
      out.push(blank(ch));
      i += 1;
    }
  };

  const isRegexStart = (): boolean => {
    if (lastSignificant === "") return true;
    if (REGEX_PRECEDER_CHARS.has(lastSignificant)) return true;
    if (REGEX_PRECEDER_KEYWORDS.has(lastWord)) return true;
    return false;
  };

  while (i < n) {
    const ch = code[i]!;
    const next = i + 1 < n ? code[i + 1]! : "";

    if (lang !== "python" && ch === "/" && next === "/") {
      out.push(" ", " ");
      i += 2;
      blankRestOfLine();
      continue;
    }
    if (lang !== "python" && ch === "/" && next === "*") {
      blankBlockComment();
      continue;
    }
    if (lang === "python" && ch === "#") {
      blankRestOfLine();
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (lang === "python" && code.startsWith(ch.repeat(3), i)) {
        blankMultilineString(ch, true);
        lastSignificant = '"';
        lastWord = "";
      } else {
        blankSingleLineString(ch);
      }
      continue;
    }
    if (ch === "`") {
      blankMultilineString(ch, false);
      lastSignificant = "`";
      lastWord = "";
      continue;
    }
    if (lang === "ts" && ch === "/" && isRegexStart()) {
      blankRegexLiteral();
      lastSignificant = "/";
      lastWord = "";
      continue;
    }

    out.push(ch);
    noteSignificant(ch);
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
  const callMatch = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(/.exec(cleaned);
  const base = callMatch ? callMatch[1]! : cleaned.replace(/\s+$/, "");
  if (!/^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/.test(base)) return null;
  const segments = base.split(".");
  const last = segments[segments.length - 1]!;
  if (guards.has(last)) return last;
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
      return { start: argOffset + 1, end: argOffset + i };
    }
  }
  return null;
}

/**
 * Extracts the mount path(s) from a `.use()` first argument: a single string
 * literal, or an array of string literals. Returns null for dynamic
 * arguments (which never count as a global mount).
 */
function extractMountPaths(
  argScrubbed: string,
  argOffset: number,
  original: string,
): { prefixes: string[]; spanStart: number; spanEnd: number } | null {
  const trimmed = argScrubbed.trim();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1);
    const leading = inner.length - inner.trimStart().length;
    const prefixes: string[] = [];
    let cursor = argOffset + 1 + leading;
    for (const piece of splitTopLevelArgs(inner)) {
      const span = stringLiteralSpan(piece, cursor);
      if (span === null) return null; // dynamic element: unknown scope
      prefixes.push(original.slice(span.start, span.end));
      cursor += piece.length + 1;
    }
    return { prefixes, spanStart: argOffset, spanEnd: argOffset + trimmed.length };
  }
  const leading = argScrubbed.length - trimmed.length;
  const span = stringLiteralSpan(trimmed, argOffset + leading);
  if (span === null) return null;
  return { prefixes: [original.slice(span.start, span.end)], spanStart: span.start, spanEnd: span.end };
}

function isMutatingMethod(method: string): boolean {
  return MUTATING_METHODS.has(method) || WILDCARD_METHODS.has(method);
}

interface ReceiverGuard {
  prefixes: string[] | null;
  name: string;
  offset: number;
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

  /**
   * Express semantics: a `.use()` guard protects only routes registered AFTER
   * it on the same receiver, and only under its mount prefix (null = global).
   */
  guardFor(receiver: string, routePath: string, routeOffset: number): string | null {
    for (const guard of this.guards.get(receiver) ?? []) {
      if (guard.offset >= routeOffset) continue;
      if (guard.prefixes === null || guard.prefixes.some((p) => routePath.startsWith(p))) return guard.name;
    }
    return null;
  }
}

function isProtectedByThreatModel(routePath: string, threatModel: ThreatModelDocument | null): boolean {
  if (!threatModel || threatModel.protectedPrefixes.length === 0) return false;
  const norm = routePath.trim().toLowerCase();
  return threatModel.protectedPrefixes.some((prefix) => norm.startsWith(prefix.trim().toLowerCase()));
}

function makeEntry(
  file: AuditSourceFile,
  original: string,
  matchOffset: number,
  framework: EntryPointRecord["framework"],
  method: string,
  routePath: string,
  authGuardName: string | null,
  threatModel: ThreatModelDocument | null,
): EntryPointRecord {
  const lineStart = original.lastIndexOf("\n", matchOffset) + 1;
  let lineEnd = original.indexOf("\n", matchOffset + 1);
  if (lineEnd === -1) lineEnd = original.length;
  return {
    file: file.path,
    line: lineOfOffset(original, matchOffset),
    framework,
    method,
    routePath,
    hasAuthGuard: authGuardName !== null,
    authGuardName,
    isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
    rawSnippet: sanitizeBeforeHash(original.slice(lineStart, lineEnd)),
  };
}

const TS_ROUTE_VERBS = new Set(["get", "post", "put", "patch", "delete", "all", "head", "options"]);
const TS_ROUTE_RE = /\b([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(/g;
const TS_USE_RE = /\b([A-Za-z_$][\w$]*)\.use\s*\(/g;
const TS_CHAIN_VERB_RE = /^\s*\.\s*(get|post|put|patch|delete|all|head|options)\s*\(/;
/** NestJS route/controller/guard decorators. */
const TS_DECORATOR_RE = /@([A-Za-z_$][\w$]*)\s*(\()?/g;
const NESTJS_ROUTE_VERBS = new Set(["get", "post", "put", "patch", "delete", "all", "head", "options"]);
const TS_HINT_RE =
  /\.\s*(?:get|post|put|patch|delete|all|route|handle|head|use)\s*\(\s*["'`]\//;
const TS_DECORATOR_HINT_RE = /@\s*(?:Get|Post|Put|Patch|Delete|All|Head|Options|Controller|UseGuards)\s*\(/;

function extractTsJsRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original, "ts");
  const registry = new GuardRegistry();
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;
  let candidates = 0;

  // Pass 1: `.use()` mounts — record ONLY genuine auth middlewares, scoped to
  // their receiver, their mount prefix (literal or array of literals), and
  // their registration order. `app.use("/x", router)` records nothing: a
  // dynamic or unknown first argument never counts as a global mount.
  let useMatch: RegExpExecArray | null;
  TS_USE_RE.lastIndex = 0;
  while ((useMatch = TS_USE_RE.exec(scrubbed)) !== null) {
    const receiver = useMatch[1]!;
    const region = collectArgRegion(scrubbed, useMatch.index + useMatch[0].length - 1);
    if (region === null) {
      unparsed += 1;
      continue;
    }
    const regionText = scrubbed.slice(region.start, region.end);
    const args = splitTopLevelArgs(regionText);
    if (args.length === 0) {
      continue;
    }
    const leading = regionText.length - regionText.trimStart().length;
    const firstArgOffset = region.start + leading;

    if (args.length === 1) {
      // app.use(middleware): global guard on this receiver.
      const guardName = isAuthMiddlewareArg(args[0]!, guards);
      if (guardName !== null) {
        registry.add(receiver, { prefixes: null, name: guardName, offset: useMatch.index });
      }
      continue;
    }

    // app.use(path, middleware...): scoped guard — but only when the mount
    // path is statically knowable (literal or array of literals).
    const mount = extractMountPaths(args[0]!, firstArgOffset, original);
    if (mount === null) {
      // Unknown scope: fail-closed, no guard recorded.
      continue;
    }
    if (mount.prefixes.length === 0) {
      continue;
    }
    for (const mw of args.slice(1)) {
      const guardName = isAuthMiddlewareArg(mw, guards);
      if (guardName !== null) {
        registry.add(receiver, { prefixes: mount.prefixes, name: guardName, offset: useMatch.index });
      }
    }
  }

  // Pass 2: route registrations.
  TS_ROUTE_RE.lastIndex = 0;
  let routeMatch: RegExpExecArray | null;
  while ((routeMatch = TS_ROUTE_RE.exec(scrubbed)) !== null) {
    const receiver = routeMatch[1]!;
    const verb = routeMatch[2]!.toLowerCase();

    if (verb === "route") {
      // Express router.route(path).get(...)-style chains.
      const openParenOffset = routeMatch.index + routeMatch[0].length - 1;
      const region = collectArgRegion(scrubbed, openParenOffset);
      if (region === null) {
        unparsed += 1;
        continue;
      }
      const regionText = scrubbed.slice(region.start, region.end);
      const args = splitTopLevelArgs(regionText);
      if (args.length === 0) {
        continue;
      }
      const leading = regionText.length - regionText.trimStart().length;
      const pathSpan = stringLiteralSpan(args[0]!, region.start + leading);
      if (pathSpan === null) {
        continue; // dynamic path: indistinguishable from an ordinary call
      }
      const routePath = sanitizeBeforeHash(original.slice(pathSpan.start, pathSpan.end));
      if (!routePath.startsWith("/")) {
        continue;
      }
      candidates += 1;

      // Find the chained verb after the closing parenthesis.
      const after = scrubbed.slice(region.end + 1, region.end + 201);
      const chainMatch = TS_CHAIN_VERB_RE.exec(after);
      let method = "ANY";
      let middlewareArgs: string[] = [];
      if (chainMatch !== null) {
        method = chainMatch[1]!.toUpperCase();
        const chainOpen = region.end + chainMatch.index + chainMatch[0].length - 1;
        const chainRegion = collectArgRegion(scrubbed, chainOpen);
        if (chainRegion !== null) {
          const chainArgs = splitTopLevelArgs(scrubbed.slice(chainRegion.start, chainRegion.end));
          middlewareArgs = chainArgs.slice(0, -1);
        }
      }
      let inlineGuard: string | null = null;
      for (const mw of middlewareArgs) {
        inlineGuard = isAuthMiddlewareArg(mw, guards);
        if (inlineGuard !== null) break;
      }
      const authGuardName = inlineGuard ?? registry.guardFor(receiver, routePath, routeMatch.index);
      entries.push(makeEntry(file, original, routeMatch.index, "express-like", method, routePath, authGuardName, threatModel));
      continue;
    }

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
    candidates += 1;

    const method = verb.toUpperCase();
    // Auth guards: ONLY middleware arguments between the path and the final
    // handler. The handler's own name never counts (a handler named
    // `authorize` performs no route-level authorization by itself).
    const middlewareArgs = args.length > 1 ? args.slice(1, -1) : [];
    let inlineGuard: string | null = null;
    for (const mw of middlewareArgs) {
      inlineGuard = isAuthMiddlewareArg(mw, guards);
      if (inlineGuard !== null) break;
    }
    const authGuardName = inlineGuard ?? registry.guardFor(receiver, routePath, routeMatch.index);

    entries.push(makeEntry(file, original, routeMatch.index, "express-like", method, routePath, authGuardName, threatModel));
  }

  // Pass 3: NestJS-style decorators (@Controller/@Get/@UseGuards).
  extractNestJsRoutes(file, original, scrubbed, threatModel, guards, entries, (delta) => {
    unparsed += delta.unparsed;
    candidates += delta.candidates;
  });

  return { entries, unparsedRouteConstructs: unparsed };
}

interface ExtractionDelta {
  unparsed: number;
  candidates: number;
}

function extractNestJsRoutes(
  file: AuditSourceFile,
  original: string,
  scrubbed: string,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
  entries: EntryPointRecord[],
  count: (delta: ExtractionDelta) => void,
): void {
  // Collect decorator occurrences with their argument regions.
  const decorators: { name: string; lower: string; region: { start: number; end: number } | null; offset: number }[] = [];
  TS_DECORATOR_RE.lastIndex = 0;
  let decMatch: RegExpExecArray | null;
  while ((decMatch = TS_DECORATOR_RE.exec(scrubbed)) !== null) {
    const name = decMatch[1]!;
    const hasParen = decMatch[2] === "(";
    let region: { start: number; end: number } | null = null;
    if (hasParen) {
      region = collectArgRegion(scrubbed, decMatch.index + decMatch[0].length - 1, 2048);
    }
    decorators.push({ name, lower: name.toLowerCase(), region, offset: decMatch.index });
  }
  if (decorators.length === 0) return;

  // Latest @Controller literal prefix before each decorator.
  let controllerPrefix: string | null = null;
  let unparsed = 0;
  let candidates = 0;

  for (const dec of decorators) {
    if (dec.lower === "controller") {
      const regionText = dec.region ? scrubbed.slice(dec.region.start, dec.region.end) : "";
      const trimmed = regionText.trim();
      const leading = regionText.length - trimmed.length;
      const span = trimmed.length > 0 ? stringLiteralSpan(trimmed, dec.region!.start + leading) : null;
      controllerPrefix = span !== null ? original.slice(span.start, span.end).replace(/^\/+|\/+$/g, "") : "";
      continue;
    }
    if (!NESTJS_ROUTE_VERBS.has(dec.lower)) continue;

    candidates += 1;
    let routePath: string;
    const regionText = dec.region ? scrubbed.slice(dec.region.start, dec.region.end) : "";
    const trimmed = regionText.trim();
    const leading = regionText.length - trimmed.length;
    const span = trimmed.length > 0 ? stringLiteralSpan(trimmed, dec.region!.start + leading) : null;
    if (trimmed.length > 0 && span === null) {
      // Dynamic path argument: recognized route we cannot evaluate.
      unparsed += 1;
      continue;
    }
    const literal = span !== null ? sanitizeBeforeHash(original.slice(span.start, span.end)) : "";
    if (controllerPrefix !== null && controllerPrefix.length > 0) {
      routePath = literal.startsWith("/") ? literal : `/${controllerPrefix}${literal.length > 0 ? `/${literal}` : ""}`;
    } else {
      routePath = literal.startsWith("/") ? literal : literal.length > 0 ? `/${literal}` : "/";
    }
    if (routePath.length === 0) routePath = "/";

    // Auth: @UseGuards(...) anywhere in the adjacent decorator stack (the
    // decorators between the previous non-decorator code and the next one).
    let authGuardName: string | null = null;
    for (const other of decorators) {
      if (other === dec || other.lower !== "useguards" || other.region === null) continue;
      if (Math.abs(other.offset - dec.offset) > 400) continue;
      const guardArgs = splitTopLevelArgs(scrubbed.slice(other.region.start, other.region.end));
      for (const ga of guardArgs) {
        const cleaned = ga.trim();
        const callMatch = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(?:\(|$)/.exec(cleaned);
        const base = (callMatch ? callMatch[1]! : cleaned).split(".").pop() ?? "";
        if (guards.has(base) || NESTJS_GUARD_PATTERN.test(base)) {
          authGuardName = base;
          break;
        }
      }
      if (authGuardName !== null) break;
    }

    const method = dec.lower === "all" ? "ALL" : dec.name.toUpperCase();
    entries.push(makeEntry(file, original, dec.offset, "express-like", method, routePath, authGuardName, threatModel));
  }

  count({ unparsed, candidates });
}

const PY_ROUTE_VERBS = new Set(["get", "post", "put", "patch", "delete", "route", "api_route"]);
const PY_DECORATOR_LINE_RE = /^(\s*)@([A-Za-z_][\w.]*)\s*(\(?)(.*)$/;
const PY_DEPENDS_RE = /Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)/g;
const PY_HINT_RE =
  /@\s*(?:[A-Za-z_][\w.]*\.)?(?:get|post|put|patch|delete|route|api_route)\s*\(\s*["']\//;

/**
 * The def signature region: from the `def` line through the line where the
 * parameter parentheses close and the `:` terminates the signature. The
 * function BODY is never included, so a Depends() in a neighboring function
 * or decorator cannot satisfy this route's guard check.
 */
function pythonSignatureRegion(lines: readonly string[], defIdx: number): { endLine: number; text: string } {
  let depth = 0;
  let text = "";
  for (let i = defIdx; i < Math.min(lines.length, defIdx + 12); i += 1) {
    const line = lines[i]!;
    for (const ch of line) {
      if (ch === "(") depth += 1;
      else if (ch === ")") depth -= 1;
      if (depth <= 0 && ch === ":") {
        return { endLine: i, text };
      }
      text += ch;
    }
    text += "\n";
    if (i > defIdx && depth <= 0) {
      return { endLine: i, text };
    }
  }
  return { endLine: Math.min(lines.length, defIdx + 12) - 1, text };
}

function extractPythonRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original, "python");
  const lines = scrubbed.split(/\r?\n/);
  const originalLines = original.split(/\r?\n/);
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;
  let candidates = 0;

  let idx = 0;
  while (idx < lines.length) {
    const decMatch = PY_DECORATOR_LINE_RE.exec(lines[idx]!);
    if (decMatch === null) {
      idx += 1;
      continue;
    }

    // Collect the stacked decorator block; each decorator's arguments may
    // span multiple lines (black-formatted output), so extend the argument
    // text until its parentheses balance.
    const decoratorStack: {
      expr: string;
      argsRegion: { start: number; end: number } | null;
      lineIdx: number;
      bare: boolean;
    }[] = [];
    let cursor = idx;
    let consumed = idx;
    while (cursor < lines.length) {
      const m = PY_DECORATOR_LINE_RE.exec(lines[cursor]!);
      if (m === null) break;
      const expr = m[2]!;
      const hasParen = m[3] === "(";
      let argsRegion: { start: number; end: number } | null = null;
      if (hasParen) {
        // absolute offset of the "(" in the scrubbed text
        const lineStartOffset = lines.slice(0, cursor).reduce((acc, l) => acc + l.length + 1, 0);
        const openOffset = lineStartOffset + m[0]!.indexOf("(");
        const region = collectArgRegion(scrubbed, openOffset, 4096);
        if (region === null) {
          argsRegion = null;
        } else {
          argsRegion = region;
          consumed = Math.max(consumed, lineOfOffset(scrubbed, region.end) - 1);
        }
      }
      decoratorStack.push({ expr, argsRegion, lineIdx: cursor, bare: !hasParen });
      consumed = Math.max(consumed, cursor);
      const next = cursor + 1;
      if (next < lines.length && /^\s*@/.test(lines[next]!)) {
        cursor = next;
        continue;
      }
      break;
    }

    // The def line follows the decorator stack.
    let defLineIdx = -1;
    for (let probe = consumed + 1; probe < Math.min(lines.length, consumed + 3); probe += 1) {
      if (/^\s*(?:async\s+)?def\s/.test(lines[probe]!)) {
        defLineIdx = probe;
        break;
      }
    }

    // find the route decorator among the stack
    let routeDec: (typeof decoratorStack)[number] | null = null;
    let verb = "";
    for (const dec of decoratorStack) {
      const segments = dec.expr.split(".");
      const candidateVerb = (segments[segments.length - 1] ?? "").toLowerCase();
      if (PY_ROUTE_VERBS.has(candidateVerb) && dec.argsRegion !== null) {
        routeDec = dec;
        verb = candidateVerb;
        break;
      }
    }

    if (routeDec !== null && routeDec.argsRegion !== null) {
      candidates += 1;
      const argsText = scrubbed.slice(routeDec.argsRegion.start, routeDec.argsRegion.end);
      const args = splitTopLevelArgs(argsText);
      if (args.length === 0) {
        unparsed += 1;
      } else {
        const leading = argsText.length - argsText.trimStart().length;
        const argOffsetInScrubbed = routeDec.argsRegion.start + leading;
        const span = stringLiteralSpan(args[0]!, argOffsetInScrubbed);
        if (span === null) {
          unparsed += 1;
        } else {
          const routePath = sanitizeBeforeHash(original.slice(span.start, span.end));
          if (!routePath.startsWith("/")) {
            // Not a route path: an ordinary decorated call.
          } else {
            // methods: parse from the ORIGINAL region text (literals intact)
            let methods: string[] = [];
            const originalArgs = original.slice(routeDec.argsRegion.start, routeDec.argsRegion.end);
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

            // Auth guards: stacked decorators + Depends(...) in the route
            // decorator args or the def SIGNATURE (never the body).
            let authGuardName: string | null = null;
            for (const dec of decoratorStack) {
              if (dec === routeDec) continue;
              const lastSegment = (dec.expr.split(".").pop() ?? "").trim();
              if (guards.has(lastSegment)) authGuardName = lastSegment;
            }
            if (authGuardName === null && defLineIdx !== -1) {
              const signature = pythonSignatureRegion(lines, defLineIdx);
              const searchRegion = [argsText, signature.text].join("\n");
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
              line: routeDec.lineIdx + 1,
              framework: "fastapi-flask",
              method,
              routePath,
              hasAuthGuard: authGuardName !== null,
              authGuardName,
              isPublicByThreatModel: routeMatchesAllowlist(routePath, threatModel?.allowedPublicRoutes ?? []),
              rawSnippet: sanitizeBeforeHash(
                originalLines
                  .slice(Math.max(0, routeDec.lineIdx - 1), Math.min(originalLines.length, (defLineIdx === -1 ? routeDec.lineIdx : defLineIdx) + 2))
                  .join("\n"),
              ),
            });
          }
        }
      }
    }

    // Advance past the whole block (decorators + signature).
    if (defLineIdx !== -1) {
      idx = pythonSignatureRegion(lines, defLineIdx).endLine + 1;
    } else {
      idx = consumed + 1;
    }
  }

  return { entries, unparsedRouteConstructs: unparsed };
}

const GO_VERBS = new Set([
  "GET", "POST", "PUT", "PATCH", "DELETE", "ANY",
  "Get", "Post", "Put", "Patch", "Delete", "Any",
  "Handle", "HandleFunc", "Use",
]);
const GO_ROUTE_RE = /\b([A-Za-z_][\w]*)\.([A-Z][A-Za-z]*)\s*\(/g;
const GO_HINT_RE =
  /\.\s*(?:Handle|HandleFunc|Get|Post|Put|Patch|Delete|Any|Use|GET|POST|PUT|PATCH|DELETE)\s*\(\s*"/;

function extractGoRoutes(
  file: AuditSourceFile,
  threatModel: ThreatModelDocument | null,
  guards: ReadonlySet<string>,
): FileExtraction {
  const original = file.content;
  const scrubbed = scrubStringsAndComments(original, "go");
  const registry = new GuardRegistry();
  const entries: EntryPointRecord[] = [];
  let unparsed = 0;
  let candidates = 0;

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
      for (const mw of args) {
        const guardName = isAuthMiddlewareArg(mw, guards);
        if (guardName !== null) registry.add(receiver, { prefixes: null, name: guardName, offset: match.index });
      }
      continue;
    }

    if (span === null) {
      // Non-literal first argument: skip silently (indistinguishable from an
      // ordinary call).
      continue;
    }
    candidates += 1;
    let routePath = sanitizeBeforeHash(original.slice(span.start, span.end));
    let method: string;
    if (fn === "HandleFunc") {
      method = "ANY";
    } else if (fn === "Handle") {
      // gorilla style: "GET /path" in one literal
      const parts = routePath.trim().split(/\s+/);
      if (parts.length >= 2 && /^(GET|POST|PUT|PATCH|DELETE|HEAD)$/i.test(parts[0]!)) {
        method = parts[0]!.toUpperCase();
        routePath = parts.slice(1).join(" ");
      } else {
        method = "ANY";
      }
    } else {
      const upper = fn.toUpperCase();
      method = upper === "ANY" ? "ANY" : upper;
    }
    if (routePath.length === 0) {
      unparsed += 1;
      continue;
    }

    // Auth guards: ONLY middleware arguments between the path and the final
    // handler (the handler's own name never counts).
    const middlewareArgs = args.length > 1 ? args.slice(1, -1) : [];
    let inlineGuard: string | null = null;
    for (const mw of middlewareArgs) {
      inlineGuard = isAuthMiddlewareArg(mw, guards);
      if (inlineGuard !== null) break;
    }
    const authGuardName = inlineGuard ?? registry.guardFor(receiver, routePath, match.index);

    entries.push(makeEntry(file, original, match.index, "go-http", method, routePath, authGuardName, threatModel));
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
   * Files that contain HTTP-route-registration-shaped constructs that could
   * not be fully parsed (or route hints with zero parsed routes): coverage is
   * not_supported for them instead of pass.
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

  // Hints run on the ORIGINAL text (string contents intact) and require a
  // path-like first argument, so ordinary calls like cache.get("key") never
  // mark a file as unrecognized route registration.
  const hintChecks: Record<string, (content: string) => boolean> = {
    ts: (s) => TS_HINT_RE.test(s) || TS_DECORATOR_HINT_RE.test(s),
    py: (s) => PY_HINT_RE.test(s) || /\b(?:path|re_path|add_url_rule)\s*\(\s*(?:r\s*["']|["'])/.test(s),
    go: (s) => GO_HINT_RE.test(s),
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
    // Any route-shaped construct that we could not turn into a parsed entry
    // makes the file's coverage not_supported — even when other routes in
    // the same file were parsed.
    if (extraction.unparsedRouteConstructs > 0 || (hasRouteHint && extraction.entries.length === 0)) {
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
