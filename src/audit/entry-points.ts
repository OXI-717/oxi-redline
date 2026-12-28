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
/** Keywords that minified code glues to a string literal (`from'x'`). */
const QUOTE_PRECEDER_KEYWORDS = new Set([...REGEX_PRECEDER_KEYWORDS, "as", "default", "extends", "from", "import"]);

/**
 * Replaces comments and string-literal CONTENTS with spaces (quotes are
 * kept). Characters are only ever blanked IN PLACE, so the result has the
 * same length and the same newlines as the input, and a span found in the
 * scrubbed text maps 1:1 onto the original. Guard detection runs only on
 * scrubbed text: an auth name inside a comment, a route path, or a response
 * body can never satisfy a middleware check.
 *
 * A quote, backtick, regex or block comment that never closes is not one: the
 * opening character is kept as ordinary code and scanning resumes right after
 * it, so the routes that follow stay visible.
 *
 * Per language:
 * - `ts`: `//` and `/*…*​/` comments, single-line '…'/"…" strings, multiline
 *   template literals, and REGEX LITERALS (so `/"/g` cannot open a string and
 *   `/\/*$/` cannot open a comment). `#` is a private-field character, not a
 *   comment.
 * - `python`: `#` comments, triple-quoted strings, single-line strings; `/`
 *   is always division (no `//` comments — `//` is floor division).
 * - `go`: `//` and `/*…*​/` comments, single-line strings, multiline raw
 *   strings (no escapes); no regex literals, no `#` comments.
 */
export function scrubStringsAndComments(code: string, lang: ScrubLanguage): string {
  // One slot per UTF-16 code unit: offsets cannot move.
  const out = code.split("");
  const n = code.length;
  let i = 0;
  const blank = (from: number, to: number): void => {
    for (let k = from; k < Math.min(to, n); k += 1) {
      if (out[k] !== "\n") out[k] = " ";
    }
  };

  // Last significant (non-space, non-comment) character and the word ending there.
  let lastIndex = -1;
  let lastSignificant = "";
  let lastWord = "";
  let wordIsProperty = false;
  const noteSignificant = (at: number): void => {
    const ch = code[at]!;
    if (/[A-Za-z0-9_$]/.test(ch)) {
      if (lastIndex !== at - 1 || lastWord === "") {
        lastWord = "";
        wordIsProperty = lastSignificant === ".";
      }
      lastWord += ch;
    } else {
      lastWord = "";
    }
    lastSignificant = ch;
    lastIndex = at;
  };
  const noteLiteral = (at: number): void => {
    lastSignificant = code[at]!;
    lastIndex = at;
    lastWord = "";
  };

  /** Offset of the closing delimiter, or -1 when the literal never closes. */
  const findClose = (from: number, delim: string, escapes: boolean, multiline: boolean): number => {
    for (let k = from; k < n; k += 1) {
      const ch = code[k]!;
      if (escapes && ch === "\\") {
        k += code[k + 1] === "\r" && code[k + 2] === "\n" ? 2 : 1;
        continue;
      }
      if (!multiline && ch === "\n") return -1;
      if (code.startsWith(delim, k)) return k;
    }
    return -1;
  };

  /** Offset of the closing `/` of a regex literal starting at `start`, or -1. */
  const findRegexClose = (start: number): number => {
    let inClass = false;
    for (let k = start + 1; k < n; k += 1) {
      const ch = code[k]!;
      if (ch === "\n") return -1;
      if (ch === "\\") {
        if (code[k + 1] === "\n") return -1;
        k += 1;
      } else if (ch === "[") inClass = true;
      else if (ch === "]") inClass = false;
      else if (ch === "/" && !inClass) return k;
    }
    return -1;
  };

  const isRegexStart = (): boolean => {
    if (lastSignificant === "") return true;
    if (REGEX_PRECEDER_KEYWORDS.has(lastWord) && !wordIsProperty) return true;
    if (!REGEX_PRECEDER_CHARS.has(lastSignificant)) return false;
    // JSX: `</p>` and `{…} />` are markup, not regex literals.
    if (lastSignificant === "<" && lastIndex === i - 1) return false;
    if (lastSignificant === "}" && code[i + 1] === ">") return false;
    // `total! / 2` and `i++ / 2` are divisions.
    const before = code[lastIndex - 1] ?? "";
    if (lastSignificant === "!" && /[\w$)\]]/.test(before)) return false;
    if ((lastSignificant === "+" || lastSignificant === "-") && before === lastSignificant) return false;
    return true;
  };

  /** A letter-quote-letter in JSX text (`Don't`) is an apostrophe. */
  const isApostrophe = (): boolean =>
    lang === "ts" &&
    code[i] === "'" &&
    /[A-Za-z]/.test(code[i - 1] ?? "") &&
    /[A-Za-z]/.test(code[i + 1] ?? "") &&
    !QUOTE_PRECEDER_KEYWORDS.has(lastWord);

  while (i < n) {
    const ch = code[i]!;
    const next = i + 1 < n ? code[i + 1]! : "";
    // A slash after a backslash belongs to a regex the heuristic did not see.
    const commentSlash = lang !== "python" && ch === "/" && code[i - 1] !== "\\";

    if ((commentSlash && next === "/") || (lang === "python" && ch === "#")) {
      const end = code.indexOf("\n", i);
      blank(i, end === -1 ? n : end);
      i = end === -1 ? n : end;
      continue;
    }
    if (commentSlash && next === "*") {
      const close = code.indexOf("*/", i + 2);
      if (close !== -1) {
        blank(i, close + 2);
        i = close + 2;
        continue;
      }
    }
    if ((ch === '"' || ch === "'" || ch === "`") && !isApostrophe()) {
      const triple = lang === "python" && code.startsWith(ch.repeat(3), i);
      const delim = triple ? ch.repeat(3) : ch;
      const multiline = triple || ch === "`";
      const escapes = !(lang === "go" && ch === "`");
      const close = findClose(i + delim.length, delim, escapes, multiline);
      if (close !== -1) {
        blank(i + delim.length, close);
        i = close + delim.length;
        noteLiteral(i - 1);
        continue;
      }
      noteSignificant(i);
      i += delim.length;
      continue;
    }
    if (lang === "ts" && ch === "/" && isRegexStart()) {
      const close = findRegexClose(i);
      if (close !== -1) {
        blank(i + 1, close);
        i = close + 1;
        while (i < n && /[a-z]/.test(code[i]!)) i += 1;
        noteLiteral(close);
        continue;
      }
    }

    if (!/\s/.test(ch)) noteSignificant(i);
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
  /** Whether a route at this offset uses the same receiver as the `.use()` call. */
  appliesAt?: (routeOffset: number) => boolean;
}

interface FileExtraction {
  entries: EntryPointRecord[];
  /** Route-registration-shaped constructs the extractor could not fully parse. */
  unparsedRouteConstructs: number;
}

/** Express mounts match whole path segments: `/admin` never covers `/administrators`. */
function isUnderMount(routePath: string, mount: string): boolean {
  const base = mount.replace(/\/+$/, "");
  return routePath === base || routePath.startsWith(`${base}/`);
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
      if (guard.offset >= routeOffset || guard.appliesAt?.(routeOffset) === false) continue;
      if (guard.prefixes === null || guard.prefixes.some((p) => isUnderMount(routePath, p))) return guard.name;
    }
    return null;
  }
}

interface Block {
  start: number;
  end: number;
  parent: Block | null;
}

const PARAMETER_LIST_RES = [
  /\bfunction\b\s*\*?\s*[\w$]*\s*(?:<[^>()]*>)?\(([^()]*)\)\s*(?::[^{;=]+)?\{/g,
  /\(([^()]*)\)\s*(?::[^{;=()]+)?=>\s*\{/g,
  /(?<![.\w$])([A-Za-z_$][\w$]*)\s*=>\s*\{/g,
];

/**
 * Lexical scopes of a scrubbed TS/JS file, enough to tell two `router`
 * variables of different functions apart.
 */
function lexicalScopes(scrubbed: string) {
  const root: Block = { start: -1, end: scrubbed.length, parent: null };
  const blocks: Block[] = [root];
  let current = root;
  for (let i = 0; i < scrubbed.length; i += 1) {
    if (scrubbed[i] === "{") {
      current = { start: i, end: scrubbed.length, parent: current };
      blocks.push(current);
    } else if (scrubbed[i] === "}" && current.parent !== null) {
      current.end = i;
      current = current.parent;
    }
  }
  const blockAt = (offset: number): Block => {
    // Blocks are ordered by start, so the last one that contains the offset is the innermost.
    for (let i = blocks.length - 1; i > 0; i -= 1) {
      if (blocks[i]!.start < offset && offset <= blocks[i]!.end) return blocks[i]!;
    }
    return root;
  };
  const declaredIn = new Map<string, Set<Block>>();
  const declarations = (name: string): Set<Block> => {
    let found = declaredIn.get(name);
    if (found !== undefined) return found;
    found = new Set();
    declaredIn.set(name, found);
    const word = name.replaceAll("$", "\\$");
    const variable = new RegExp(`\\b(?:const|let|var)\\s+(?:[{\\[][^=;]*?)?(?<![.\\w$])${word}(?![\\w$])`, "g");
    for (const match of scrubbed.matchAll(variable)) found.add(blockAt(match.index));
    const parameter = new RegExp(`(?<![.\\w$])${word}(?![\\w$])`);
    for (const pattern of PARAMETER_LIST_RES) {
      for (const match of scrubbed.matchAll(pattern)) {
        if (parameter.test(match[1]!)) found.add(blockAt(match.index + match[0].length));
      }
    }
    return found;
  };
  const binding = (name: string, offset: number): Block => {
    const owners = declarations(name);
    for (let block: Block | null = blockAt(offset); block !== null; block = block.parent) {
      if (owners.has(block)) return block;
    }
    return root;
  };
  return {
    /** A `.use()` call covers a route on the same variable, unless it sits in a block the route is outside of. */
    covers(receiver: string, useOffset: number): (routeOffset: number) => boolean {
      const block = blockAt(useOffset);
      const variable = binding(receiver, useOffset);
      return (routeOffset) =>
        block.start < routeOffset && routeOffset <= block.end && binding(receiver, routeOffset) === variable;
    },
  };
}

/** `authenticate("anonymous")` lets anyone through, so it must not read as a guard. */
function maskAnonymousStrategies(original: string, scrubbed: string): string {
  const out = scrubbed.split("");
  for (const match of original.matchAll(/\bauthenticate(?=\s*\(\s*\[?[^()\]]*?["'`]anonymous["'`])/g)) {
    // Same length, so offsets stay valid.
    if (scrubbed.startsWith("authenticate", match.index)) {
      for (const [index, char] of [..."anonymousUse"].entries()) out[match.index + index] = char;
    }
  }
  return out.join("");
}

// Names that applications and routers usually have, for receivers the file does not create.
const CONVENTIONAL_SERVER_NAME = /^(?:app|router|routes|server|fastify|r)$|(?:Router|App|_router|_app)$/;
const INLINE_HANDLER_RE = /=>|\bfunction\b/;

function createdAsServer(scrubbed: string, receiver: string): boolean {
  const word = receiver.replaceAll("$", "\\$");
  return new RegExp(
    `(?<![.\\w$])${word}\\s*(?::[^=;]+)?=\\s*(?:await\\s+)?(?:new\\s+)?` +
      `(?:express(?:\\s*\\.\\s*Router)?|Router|fastify|Fastify|Hono|OpenAPIHono|Koa|KoaRouter|Elysia|createRouter|PromiseRouter|require\\s*\\([^()]*\\)(?:\\s*\\.\\s*Router)?)` +
      `\\s*(?:<[^>()]*>)?\\s*\\(`,
  ).test(scrubbed);
}

/**
 * `axios.post("/admin/users", body)` looks like a route. It is one only on a
 * receiver created as an app or router, with an inline handler or guard, or on
 * a conventional server name with a handler argument.
 */
function isServerRegistration(
  scrubbed: string,
  receiver: string,
  args: readonly string[],
  guards: ReadonlySet<string>,
): boolean {
  if (createdAsServer(scrubbed, receiver)) return true;
  const rest = args.slice(1);
  if (rest.some((arg) => INLINE_HANDLER_RE.test(arg) || isAuthMiddlewareArg(arg, guards) !== null)) return true;
  const last = rest[rest.length - 1];
  return last !== undefined && CONVENTIONAL_SERVER_NAME.test(receiver) && !/^[{\["'`\d]/.test(last);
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
const TS_ROUTE_RE = /\b([A-Za-z_$][\w$]*)\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g;
const TS_USE_RE = /\b([A-Za-z_$][\w$]*)\s*\.\s*use\s*\(/g;
/** Sticky: the next `.member(` of a `route()` chain. */
const TS_CHAIN_MEMBER_RE = /\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/y;
/** NestJS route/controller/guard decorators. */
const TS_DECORATOR_RE = /@([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(\()?/g;
const TS_CLASS_RE = /(?<![.\w$])class(?=\s+[A-Za-z_$]|\s*\{)/g;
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
  const scrubbed = maskAnonymousStrategies(original, scrubStringsAndComments(original, "ts"));
  const scopes = lexicalScopes(scrubbed);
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
        const appliesAt = scopes.covers(receiver, useMatch.index);
        registry.add(receiver, { prefixes: null, name: guardName, offset: useMatch.index, appliesAt });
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
        const appliesAt = scopes.covers(receiver, useMatch.index);
        registry.add(receiver, { prefixes: mount.prefixes, name: guardName, offset: useMatch.index, appliesAt });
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

      // Walk the whole chain: every verb is its own entry point.
      const mountOffset = routeMatch.index;
      let pos = region.end + 1;
      let chainGuard: string | null = null;
      let members = 0;
      for (;;) {
        TS_CHAIN_MEMBER_RE.lastIndex = pos;
        const member = TS_CHAIN_MEMBER_RE.exec(scrubbed);
        if (member === null) break;
        members += 1;
        const name = member[1]!;
        const chainOpen = TS_CHAIN_MEMBER_RE.lastIndex - 1;
        const chainRegion = collectArgRegion(scrubbed, chainOpen);
        if (chainRegion === null) {
          unparsed += 1;
          break;
        }
        const verbOffset = pos + member[0].lastIndexOf(name);
        pos = chainRegion.end + 1;
        if (!TS_ROUTE_VERBS.has(name)) {
          unparsed += 1;
          continue;
        }
        const chainArgs = splitTopLevelArgs(scrubbed.slice(chainRegion.start, chainRegion.end));
        const argGuards = chainArgs.map((arg) => isAuthMiddlewareArg(arg, guards));
        if (name === "all") {
          // `.all(guard)` runs for every verb declared after it.
          chainGuard ??= argGuards.find((g) => g !== null) ?? null;
          if (argGuards.every((g) => g !== null)) continue;
        }
        const inline = name === "all" ? argGuards : argGuards.slice(0, -1);
        const authGuardName =
          inline.find((g) => g !== null) ?? chainGuard ?? registry.guardFor(receiver, routePath, mountOffset);
        entries.push(makeEntry(file, original, verbOffset, "express-like", name.toUpperCase(), routePath, authGuardName, threatModel));
      }
      if (members === 0) {
        const authGuardName = registry.guardFor(receiver, routePath, mountOffset);
        entries.push(makeEntry(file, original, mountOffset, "express-like", "ANY", routePath, authGuardName, threatModel));
      }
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
    // `@app.post("/x")` above a method is a registration without a handler argument.
    const decorator = scrubbed[routeMatch.index - 1] === "@";
    if (!decorator && !isServerRegistration(scrubbed, receiver, args, guards)) {
      // Probably an HTTP client call: neither a route nor a checked file.
      unparsed += 1;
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

interface Decorator {
  name: string;
  lower: string;
  region: { start: number; end: number } | null;
  offset: number;
  end: number;
}

interface ClassBody {
  start: number;
  end: number;
  /** Decorators stacked on the class declaration itself. */
  decorators: Decorator[];
}

/** Every decorator, grouped into stacks that only whitespace (or comments) separate. */
function decoratorStacks(scrubbed: string): Decorator[][] {
  const stacks: Decorator[][] = [];
  let previousEnd = -1;
  TS_DECORATOR_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TS_DECORATOR_RE.exec(scrubbed)) !== null) {
    if (match.index < previousEnd) continue; // nested inside the previous arguments
    const name = match[1]!;
    const region = match[2] === "(" ? collectArgRegion(scrubbed, match.index + match[0].length - 1, 65_536) : null;
    const end = region !== null ? region.end + 1 : match.index + 1 + name.length;
    const decorator: Decorator = { name, lower: name.toLowerCase(), region, offset: match.index, end };
    const current = stacks[stacks.length - 1];
    if (current !== undefined && scrubbed.slice(previousEnd, match.index).trim() === "") current.push(decorator);
    else stacks.push([decorator]);
    previousEnd = end;
  }
  return stacks;
}

/** Body range of every class declaration, found by brace matching on scrubbed code. */
function classBodies(scrubbed: string, stacks: readonly Decorator[][]): ClassBody[] {
  const classes: ClassBody[] = [];
  TS_CLASS_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = TS_CLASS_RE.exec(scrubbed)) !== null) {
    // The body is the first `{` outside generics and call arguments.
    let nesting = 0;
    let open = -1;
    for (let k = match.index; k < scrubbed.length; k += 1) {
      const ch = scrubbed[k]!;
      if (ch === "<" || ch === "(" || ch === "[") nesting += 1;
      else if ((ch === ">" && scrubbed[k - 1] !== "=") || ch === ")" || ch === "]") nesting -= 1;
      else if (ch === "{" && nesting <= 0) {
        open = k;
        break;
      }
    }
    if (open === -1) continue;
    let depth = 0;
    let end = scrubbed.length;
    for (let k = open; k < scrubbed.length; k += 1) {
      if (scrubbed[k] === "{") depth += 1;
      else if (scrubbed[k] === "}" && --depth === 0) {
        end = k;
        break;
      }
    }
    const classOffset = match.index;
    const own = stacks.find((stack) => {
      const last = stack[stack.length - 1]!;
      return (
        last.end <= classOffset &&
        /^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?$/.test(scrubbed.slice(last.end, classOffset))
      );
    });
    classes.push({ start: open, end, decorators: own ?? [] });
  }
  return classes;
}

/**
 * The literal path(s) of a `@Controller(...)` argument: a string, an array of
 * strings, or `{ path: ... }`. Null when the prefix cannot be known statically.
 */
function controllerPrefixes(decorator: Decorator, original: string, scrubbed: string): string[] | null {
  if (decorator.region === null) return [""];
  let { start } = decorator.region;
  let text = scrubbed.slice(start, decorator.region.end);
  start += text.length - text.trimStart().length;
  text = text.trim();
  if (text.length === 0) return [""];
  if (text.startsWith("{")) {
    const key = /\bpath\s*:\s*/.exec(text);
    if (key === null) return /\.\.\./.test(text) ? null : [""];
    start += key.index + key[0].length;
    text = text.slice(key.index + key[0].length);
    const value = splitTopLevelArgs(text.replace(/\}\s*$/, ""))[0] ?? "";
    text = value;
  }
  if (text.startsWith("[") && text.endsWith("]")) {
    const mount = extractMountPaths(text, start, original);
    return mount === null || mount.prefixes.length === 0 ? null : mount.prefixes;
  }
  const literal = stringLiteralSpan(text, start);
  return literal === null ? null : [original.slice(literal.start, literal.end)];
}

function useGuardsName(stack: readonly Decorator[], scrubbed: string, guards: ReadonlySet<string>): string | null {
  for (const decorator of stack) {
    if (decorator.lower !== "useguards" || decorator.region === null) continue;
    for (const arg of splitTopLevelArgs(scrubbed.slice(decorator.region.start, decorator.region.end))) {
      const callMatch = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*(?:\(|$)/.exec(arg);
      const base = (callMatch ? callMatch[1]! : arg).split(".").pop() ?? "";
      if (guards.has(base) || NESTJS_GUARD_PATTERN.test(base)) return base;
    }
  }
  return null;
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
  const stacks = decoratorStacks(scrubbed);
  if (stacks.length === 0) return;
  const classes = classBodies(scrubbed, stacks);
  const prefixes = new Map<ClassBody, string[]>();
  let unparsed = 0;
  let candidates = 0;

  for (const cls of classes) {
    const controller = cls.decorators.find((d) => d.lower === "controller");
    const found = controller === undefined ? [""] : controllerPrefixes(controller, original, scrubbed);
    if (found === null) unparsed += 1;
    prefixes.set(cls, found ?? [""]);
  }

  for (const stack of stacks) {
    for (const dec of stack) {
      if (!NESTJS_ROUTE_VERBS.has(dec.lower)) continue;
      candidates += 1;
      const regionText = dec.region ? scrubbed.slice(dec.region.start, dec.region.end) : "";
      const trimmed = regionText.trim();
      const leading = regionText.length - regionText.trimStart().length;
      const span = trimmed.length > 0 ? stringLiteralSpan(trimmed, dec.region!.start + leading) : null;
      if (trimmed.length > 0 && span === null) {
        // Dynamic path argument: recognized route we cannot evaluate.
        unparsed += 1;
        continue;
      }
      const literal = span !== null ? original.slice(span.start, span.end) : "";

      // Only this method's own stack and its class's stack can guard it.
      const cls = classes.filter((c) => c.start < dec.offset && dec.offset < c.end).pop();
      const authGuardName =
        useGuardsName(stack, scrubbed, guards) ?? (cls ? useGuardsName(cls.decorators, scrubbed, guards) : null);
      const method = dec.lower === "all" ? "ALL" : dec.name.toUpperCase();

      for (const prefix of (cls && prefixes.get(cls)) ?? [""]) {
        // A leading slash on the method path does not drop the controller prefix.
        const joined = [prefix, literal].map((p) => p.replace(/^\/+|\/+$/g, "")).filter((p) => p.length > 0);
        const routePath = sanitizeBeforeHash(`/${joined.join("/")}`);
        entries.push(makeEntry(file, original, dec.offset, "express-like", method, routePath, authGuardName, threatModel));
      }
    }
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
  // Offsets come from the raw lines, so CRLF files do not drift.
  const rawLines = scrubbed.split("\n");
  const lineStarts: number[] = [0];
  for (const raw of rawLines) lineStarts.push(lineStarts[lineStarts.length - 1]! + raw.length + 1);
  const lines = rawLines.map((l) => l.replace(/\r$/, ""));
  const nextCodeLine = (from: number): number => {
    let k = from;
    while (k < lines.length && lines[k]!.trim() === "") k += 1;
    return k;
  };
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
      let endLine = cursor;
      if (hasParen) {
        // absolute offset of the "(" in the scrubbed text
        argsRegion = collectArgRegion(scrubbed, lineStarts[cursor]! + m[0]!.indexOf("("), 65_536);
        if (argsRegion !== null) {
          endLine = lineOfOffset(scrubbed, argsRegion.end) - 1;
        } else if (PY_ROUTE_VERBS.has((expr.split(".").pop() ?? "").toLowerCase())) {
          unparsed += 1;
        }
      }
      decoratorStack.push({ expr, argsRegion, lineIdx: cursor, bare: !hasParen });
      consumed = endLine;
      // The next decorator follows the closing parenthesis, not the opening line.
      const next = nextCodeLine(endLine + 1);
      if (next < lines.length && /^\s*@/.test(lines[next]!)) {
        cursor = next;
        continue;
      }
      break;
    }

    // The def line follows the decorator stack.
    const following = nextCodeLine(consumed + 1);
    const defLineIdx = /^\s*(?:async\s+)?def\s/.test(lines[following] ?? "") ? following : -1;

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
