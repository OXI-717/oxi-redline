import {
  buildCoverageEntry,
  buildFindingAndEvidence,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type FindingDraft,
} from "./types";
import { sanitizePreservingLines } from "./redact";

export interface NginxDirective {
  name: string;
  args: string[];
  line: number;
  children: NginxDirective[];
}

interface Token {
  kind: "word" | "lbrace" | "rbrace" | "semi";
  value: string;
  line: number;
}

const DOCS_PATH_PATTERN = /(^|\/)(openapi(\.json|\.ya?ml)?|swagger(-ui|\.json|\.ya?ml)?|docs|redoc|api-docs)(\/|$)/i;
const SENSITIVE_RATE_LIMIT_PATTERN =
  /(^|\/)(auth(\/|$)|otp(\/|$)|login(\/|$)|signin(\/|$)|token(\/|$)|oauth(\/|$)|reset[-_]?password(\/|$)|verify[-_]?otp(\/|$)|password[-_]?reset(\/|$)|2fa(\/|$)|mfa(\/|$))/i;
const PRIVATE_ALLOW_PATTERN =
  /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1|fc|fd|fe80:)/i;

/** The text of `\x`: nginx keeps the backslash in front of anything it does not unescape. */
function unescaped(next: string): string {
  if (next === '"' || next === "'" || next === "\\") return next;
  if (next === "t") return "\t";
  if (next === "r") return "\r";
  if (next === "n") return "\n";
  return `\\${next}`;
}

function tokenizeNginx(content: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;

  while (i < content.length) {
    const ch = content[i]!;
    if (ch === "\n") {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === "#") {
      while (i < content.length && content[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "{") {
      tokens.push({ kind: "lbrace", value: "{", line });
      i += 1;
      continue;
    }
    if (ch === "}") {
      tokens.push({ kind: "rbrace", value: "}", line });
      i += 1;
      continue;
    }
    if (ch === ";") {
      tokens.push({ kind: "semi", value: ";", line });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const startLine = line;
      let value = "";
      i += 1;
      while (i < content.length && content[i] !== quote) {
        if (content[i] === "\\" && i + 1 < content.length) {
          i += 1;
          if (content[i] === "\n") line += 1;
          value += unescaped(content[i]!);
        } else {
          if (content[i] === "\n") line += 1;
          value += content[i]!;
        }
        i += 1;
      }
      if (i < content.length && content[i] === quote) i += 1;
      tokens.push({ kind: "word", value, line: startLine });
      continue;
    }
    const startLine = line;
    let value = "";
    while (i < content.length) {
      const curr = content[i]!;
      if (curr === " " || curr === "\t" || curr === "\r" || curr === "\n" || curr === "{" || curr === "}" || curr === ";" || curr === "#") {
        break;
      }
      if (curr === "\\" && i + 1 < content.length) {
        i += 1;
        if (content[i] === "\n") line += 1;
        value += unescaped(content[i]!);
      } else {
        value += curr;
      }
      i += 1;
    }
    if (value.length > 0) {
      tokens.push({ kind: "word", value, line: startLine });
    }
  }
  return tokens;
}

export function parseNginxConfig(content: string): NginxDirective[] {
  const tokens = tokenizeNginx(content);
  let pos = 0;

  function parseBlock(stopAtRbrace: boolean): NginxDirective[] {
    const directives: NginxDirective[] = [];
    while (pos < tokens.length) {
      const tok = tokens[pos]!;
      if (tok.kind === "rbrace") {
        if (stopAtRbrace) {
          pos += 1;
          return directives;
        }
        pos += 1;
        continue;
      }
      if (tok.kind === "semi") {
        pos += 1;
        continue;
      }
      if (tok.kind !== "word") {
        pos += 1;
        continue;
      }
      const name = tok.value;
      const line = tok.line;
      pos += 1;
      const args: string[] = [];
      while (pos < tokens.length && tokens[pos]!.kind === "word") {
        args.push(tokens[pos]!.value);
        pos += 1;
      }
      if (pos < tokens.length && tokens[pos]!.kind === "lbrace") {
        pos += 1;
        const children = parseBlock(true);
        directives.push({ name, args, line, children });
      } else {
        if (pos < tokens.length && tokens[pos]!.kind === "semi") pos += 1;
        directives.push({ name, args, line, children: [] });
      }
    }
    return directives;
  }

  return parseBlock(false);
}

interface HeaderEntry {
  name: string;
  value: string;
  line: number;
}

function extractAddHeaders(directives: readonly NginxDirective[]): HeaderEntry[] {
  const headers: HeaderEntry[] = [];
  for (const dir of directives) {
    if (dir.name === "add_header" && dir.args.length >= 2) {
      headers.push({
        name: dir.args[0]!.toLowerCase(),
        value: dir.args[1]!,
        line: dir.line,
      });
    }
  }
  return headers;
}

/**
 * Nginx `add_header` inheritance: a nested block inherits parent `add_header`
 * directives if and only if it defines zero `add_header` directives of its own.
 */
function effectiveHeaders(parentHeaders: readonly HeaderEntry[], blockDirectives: readonly NginxDirective[]): HeaderEntry[] {
  const own = extractAddHeaders(blockDirectives);
  return own.length > 0 ? own : [...parentHeaders];
}

function hasLimitReq(directives: readonly NginxDirective[]): boolean {
  return directives.some((d) => d.name === "limit_req" && d.args.length >= 1);
}

const MAX_REGEX_PATHS = 64;
const MAX_REGEX_LENGTH = 256;
const STATIC_EXTENSIONS = new Set(
  "avif bmp css eot gif ico jpeg jpg js map mjs mp4 otf png svg ttf webm webp woff woff2".split(" "),
);
const STATIC_SUFFIX_RE = /\\\.(\([^()]*\)|[a-z0-9?]+)\$$/i;
const PASS_DIRECTIVE_RE = /_pass$/;

/**
 * Every string a small regular expression can match, or null when it uses more
 * than anchors, literals, escaped punctuation, `?` and alternation groups.
 */
function enumerateRegex(pattern: string): string[] | null {
  if (pattern.length > MAX_REGEX_LENGTH) return null;
  let pos = 0;

  const alternation = (depth: number): string[] | null => {
    const all: string[] = [];
    for (;;) {
      const branch = sequence(depth);
      if (branch === null) return null;
      all.push(...branch);
      if (all.length > MAX_REGEX_PATHS) return null;
      if (pattern[pos] !== "|") return all;
      pos += 1;
    }
  };

  const sequence = (depth: number): string[] | null => {
    let paths = [""];
    if (depth === 0 && pattern[pos] === "^") pos += 1;
    while (pos < pattern.length && pattern[pos] !== "|" && pattern[pos] !== ")") {
      const ch = pattern[pos]!;
      let atom: string[];
      if (ch === "$") {
        pos += 1;
        // Only a `$` that ends its branch is read.
        return pos === pattern.length || pattern[pos] === "|" || pattern[pos] === ")" ? paths : null;
      } else if (ch === "(") {
        pos += 1;
        if (pattern.startsWith("?:", pos)) pos += 2;
        const inner = alternation(depth + 1);
        if (inner === null || pattern[pos] !== ")") return null;
        pos += 1;
        atom = inner;
      } else if (ch === "\\") {
        const next = pattern[pos + 1];
        if (next === undefined || /[A-Za-z0-9]/.test(next)) return null;
        pos += 2;
        atom = [next];
      } else if (/[.*+?[\]{}^]/.test(ch)) {
        return null;
      } else {
        pos += 1;
        atom = [ch];
      }
      if (pattern[pos] === "?") {
        pos += 1;
        atom = ["", ...atom];
      }
      if (paths.length * atom.length > MAX_REGEX_PATHS) return null;
      paths = paths.flatMap((head) => atom.map((tail) => head + tail));
    }
    return paths;
  };

  const paths = alternation(0);
  return paths !== null && pos === pattern.length ? paths : null;
}

/** The branches of the top-level `|` of a regex, or null when its brackets do not balance. */
function topLevelBranches(pattern: string): string[] | null {
  const branches: string[] = [];
  let start = 0;
  let depth = 0;
  let inClass = false;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "\\") i += 1;
    else if (inClass) inClass = ch !== "]";
    else if (ch === "[") inClass = true;
    else if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth < 0) return null;
    } else if (ch === "|" && depth === 0) {
      branches.push(pattern.slice(start, i));
      start = i + 1;
    }
  }
  if (depth !== 0 || inClass) return null;
  branches.push(pattern.slice(start));
  return branches;
}

/** A regex whose every branch only matches files by a static extension. */
function matchesStaticFilesOnly(pattern: string): boolean {
  return (
    topLevelBranches(pattern)?.every((branch) => {
      const suffix = STATIC_SUFFIX_RE.exec(branch);
      const extensions = suffix === null ? null : enumerateRegex(suffix[1]!);
      return extensions !== null && extensions.every((extension) => STATIC_EXTENSIONS.has(extension.toLowerCase()));
    }) ?? false
  );
}

function forwardsRequests(directives: readonly NginxDirective[]): boolean {
  return directives.some((d) => PASS_DIRECTIVE_RE.test(d.name) || forwardsRequests(d.children));
}

interface LocationTarget {
  /** The path or regex as written. */
  path: string;
  /** Paths the exposure checks run on. */
  candidates: string[];
  /** A regex whose matches are unknown: it can fail a check but never pass it. */
  unread: boolean;
}

function locationTarget(dir: NginxDirective): LocationTarget {
  const first = dir.args[0] ?? "";
  // nginx also accepts the modifier without a space: `~^/path`.
  const joined = /^(~\*|~(?!\*))(.+)$/.exec(first);
  const modifier = joined ? joined[1]! : ["=", "~", "~*", "^~"].includes(first) && dir.args.length >= 2 ? first : null;
  const path = joined ? joined[2]! : modifier === null ? first : dir.args[1]!;
  if (modifier !== "~" && modifier !== "~*") return { path, candidates: [path], unread: false };

  const paths = enumerateRegex(path);
  if (paths !== null && paths.every((candidate) => candidate.startsWith("/"))) {
    return { path, candidates: paths, unread: false };
  }
  if (matchesStaticFilesOnly(path) && !forwardsRequests(dir.children)) return { path, candidates: [], unread: false };
  // The branches that can be listed are still checked next to the text as written.
  const listed = (topLevelBranches(path) ?? [])
    .flatMap((branch) => enumerateRegex(branch) ?? [])
    .filter((candidate) => candidate.startsWith("/"));
  return { path, candidates: [path.replace(/\\(.)/g, "$1"), ...listed], unread: true };
}

function isRestrictedLocation(blockDirectives: readonly NginxDirective[], parentDirectives: readonly NginxDirective[]): boolean {
  // Ordered outermost first: the last occurrence is the value nginx inherits.
  const all = [...parentDirectives, ...blockDirectives];
  const hasAuth = ["auth_basic", "auth_request"].some((name) => {
    const nearest = all.findLast((d) => d.name === name);
    return nearest !== undefined && nearest.args[0]?.toLowerCase() !== "off";
  });
  if (hasAuth) return true;

  const hasDenyReturn = blockDirectives.some(
    (d) => d.name === "return" && (d.args[0] === "403" || d.args[0] === "404" || d.args[0] === "444"),
  );
  if (hasDenyReturn) return true;

  const hasDenyAll = blockDirectives.some((d) => d.name === "deny" && d.args[0] === "all");
  const hasPublicAllow = blockDirectives.some((d) => d.name === "allow" && d.args[0] === "all");
  const allowsOnlyPrivate =
    blockDirectives.filter((d) => d.name === "allow").every((d) => PRIVATE_ALLOW_PATTERN.test(d.args[0] ?? ""));
  if (hasDenyAll && !hasPublicAllow && allowsOnlyPrivate) return true;

  return false;
}

function isRedirectOnlyServer(serverDirectives: readonly NginxDirective[]): boolean {
  const hasRedirectReturn = serverDirectives.some(
    (d) => d.name === "return" && (d.args[0] === "301" || d.args[0] === "302" || d.args[0] === "308"),
  );
  const hasLocations = serverDirectives.some((d) => d.name === "location");
  return hasRedirectReturn && !hasLocations;
}

function isTlsServer(serverDirectives: readonly NginxDirective[]): boolean {
  return serverDirectives.some(
    (d) =>
      (d.name === "listen" && d.args.some((arg) => arg === "ssl" || arg.includes("443"))) ||
      d.name === "ssl_certificate",
  );
}

function hasInclude(directives: readonly NginxDirective[]): boolean {
  return directives.some((d) => d.name === "include" || hasInclude(d.children));
}

function snippetLines(lines: readonly string[], lineNumber: number, radius = 2): string {
  const start = Math.max(0, lineNumber - 1 - radius);
  const end = Math.min(lines.length, lineNumber + radius);
  return lines
    .slice(start, end)
    .map((text, idx) => `${start + idx + 1}: ${text}`)
    .join("\n");
}

function checkCorsPair(
  headers: readonly HeaderEntry[],
  filePath: string,
  scopeLabel: string,
  lines: readonly string[],
  asset: string,
  drafts: FindingDraft[],
): void {
  const originHeaders = headers.filter((h) => h.name === "access-control-allow-origin");
  const credHeaders = headers.filter((h) => h.name === "access-control-allow-credentials");
  const allowsCreds = credHeaders.some((h) => h.value.trim().toLowerCase() === "true");
  if (!allowsCreds) return;

  for (const origin of originHeaders) {
    const val = origin.value.trim();
    if (val === "*" || val === "$http_origin") {
      drafts.push({
        attackClass: "config/cors-credentials-wildcard",
        asset,
        location: `${filePath}:${origin.line}`,
        payload: `${scopeLabel}: Access-Control-Allow-Origin=${val} + Access-Control-Allow-Credentials=true`,
        title: `Dangerous CORS configuration (${val} with credentials) in ${scopeLabel}`,
        severity: "high",
        remediation:
          "Replace wildcard or blindly reflected Access-Control-Allow-Origin with an explicit allowlist map before enabling Access-Control-Allow-Credentials: true.",
        rawEvidence: snippetLines(lines, origin.line, 3),
        sourceTool: "redline-config-nginx",
        commandArgv: ["redline-config-nginx", "--file", filePath],
      });
    }
  }
}

function checkSecurityHeaders(
  headers: readonly HeaderEntry[],
  tlsEnabled: boolean,
  filePath: string,
  scopeLabel: string,
  anchorLine: number,
  lines: readonly string[],
  asset: string,
  drafts: FindingDraft[],
): void {
  const hasNosniff = headers.some(
    (h) => h.name === "x-content-type-options" && h.value.trim().toLowerCase() === "nosniff",
  );
  if (!hasNosniff) {
    drafts.push({
      attackClass: "config/missing-security-header",
      asset,
      location: `${filePath}:${anchorLine}`,
      payload: `${scopeLabel}: missing X-Content-Type-Options: nosniff`,
      title: `Missing X-Content-Type-Options: nosniff header in ${scopeLabel}`,
      severity: "medium",
      remediation: "Add `add_header X-Content-Type-Options \"nosniff\" always;` and verify nested location blocks do not override parent add_header directives.",
      rawEvidence: snippetLines(lines, anchorLine, 3),
      sourceTool: "redline-config-nginx",
      commandArgv: ["redline-config-nginx", "--file", filePath],
    });
  }

  if (tlsEnabled) {
    const hsts = headers.find((h) => h.name === "strict-transport-security");
    const maxAgeMatch = hsts ? /max-age=(\d+)/i.exec(hsts.value) : null;
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (!hsts || maxAge < 15_552_000) {
      drafts.push({
        attackClass: "config/missing-hsts",
        asset,
        location: `${filePath}:${anchorLine}`,
        payload: `${scopeLabel}: missing or weak Strict-Transport-Security`,
        title: `Missing or weak HSTS header on TLS server in ${scopeLabel}`,
        severity: "medium",
        remediation:
          "Add `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;` on TLS server blocks.",
        rawEvidence: snippetLines(lines, anchorLine, 3),
        sourceTool: "redline-config-nginx",
        commandArgv: ["redline-config-nginx", "--file", filePath],
      });
    }
  }
}

const WEAK_TLS_PROTOCOLS = new Set(["sslv2", "sslv3", "tlsv1", "tlsv1.1"]);
const CLIENT_XFF_VALUES = new Set(["$http_x_forwarded_for", "${http_x_forwarded_for}"]);

/** Rules that hold for a directive wherever it stands, snippets included. */
function checkDirectives(
  directives: readonly NginxDirective[],
  filePath: string,
  lines: readonly string[],
  asset: string,
  drafts: FindingDraft[],
): void {
  const report = (
    dir: NginxDirective,
    rule: Pick<FindingDraft, "attackClass" | "payload" | "title" | "severity" | "remediation">,
  ): void => {
    drafts.push({
      ...rule,
      asset,
      location: `${filePath}:${dir.line}`,
      rawEvidence: snippetLines(lines, dir.line, 2),
      sourceTool: "redline-config-nginx",
      commandArgv: ["redline-config-nginx", "--file", filePath],
    });
  };

  for (const dir of directives) {
    if (dir.name === "autoindex" && dir.args[0]?.toLowerCase() === "on") {
      report(dir, {
        attackClass: "config/nginx-autoindex",
        payload: "autoindex on",
        title: "Directory listing is enabled (autoindex on)",
        severity: "medium",
        remediation: "Remove `autoindex on;` or set `autoindex off;` so that directory contents are not listed.",
      });
    }
    if (dir.name === "ssl_protocols") {
      const weak = dir.args.filter((arg) => WEAK_TLS_PROTOCOLS.has(arg.toLowerCase()));
      if (weak.length > 0) {
        report(dir, {
          attackClass: "config/nginx-weak-tls",
          payload: `ssl_protocols enables ${weak.join(" ")}`,
          title: `Obsolete TLS protocols are enabled (${weak.join(", ")})`,
          severity: "high",
          remediation: "Allow only `ssl_protocols TLSv1.2 TLSv1.3;`.",
        });
      }
    }
    if (
      dir.name === "proxy_set_header" &&
      dir.args[0]?.toLowerCase() === "x-forwarded-for" &&
      CLIENT_XFF_VALUES.has(dir.args[1]?.toLowerCase() ?? "")
    ) {
      report(dir, {
        attackClass: "config/nginx-untrusted-xff",
        payload: "X-Forwarded-For is taken from the client header",
        title: "Client-supplied X-Forwarded-For is passed to the upstream",
        severity: "medium",
        remediation:
          "Set X-Forwarded-For to `$remote_addr`, or to `$proxy_add_x_forwarded_for` when the upstream trusts only the last hop.",
      });
    }
    checkDirectives(dir.children, filePath, lines, asset, drafts);
  }
}

export function auditNginxConfig(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const lines = sanitizePreservingLines(content).split(/\r?\n/);
  const ast = parseNginxConfig(content);
  const drafts: FindingDraft[] = [];
  /** Lines of unrestricted regex locations whose matches could not be listed. */
  const unreadRegexLines: number[] = [];

  const httpBlocks = ast.filter((d) => d.name === "http");
  const topServers = ast.filter((d) => d.name === "server");
  const rootHeaders = extractAddHeaders(ast);
  const rootHasLimitReq = hasLimitReq(ast);
  checkDirectives(ast, normPath, lines, asset, drafts);

  const inspectServer = (
    server: NginxDirective,
    inheritedHeaders: readonly HeaderEntry[],
    inheritedLimitReq: boolean,
    parentDirectives: readonly NginxDirective[],
  ): void => {
    const serverName = server.args.length > 0 ? server.args.join(" ") : `server@${server.line}`;
    const serverHeaders = effectiveHeaders(inheritedHeaders, server.children);
    const serverLimitReq = inheritedLimitReq || hasLimitReq(server.children);
    const tlsEnabled = isTlsServer(server.children);

    if (isRedirectOnlyServer(server.children)) {
      return;
    }

    checkCorsPair(serverHeaders, normPath, serverName, lines, asset, drafts);
    checkSecurityHeaders(serverHeaders, tlsEnabled, normPath, serverName, server.line, lines, asset, drafts);

    const inspectLocations = (
      directives: readonly NginxDirective[],
      parentHdrs: readonly HeaderEntry[],
      parentHasLimit: boolean,
      ancestors: readonly NginxDirective[],
    ): void => {
      for (const dir of directives) {
        if (dir.name === "location") {
          const target = locationTarget(dir);
          const targetPath = target.path;
          const locLabel = `location ${targetPath || "(empty)"}`;
          const locHeaders = effectiveHeaders(parentHdrs, dir.children);
          const locHasLimit = parentHasLimit || hasLimitReq(dir.children);
          const locOwnAddHeaders = extractAddHeaders(dir.children);

          checkCorsPair(locHeaders, normPath, locLabel, lines, asset, drafts);

          // If a location adds its own headers, Nginx drops inherited server/http headers!
          if (locOwnAddHeaders.length > 0) {
            checkSecurityHeaders(locHeaders, tlsEnabled, normPath, locLabel, dir.line, lines, asset, drafts);
          }

          if (target.unread && !isRestrictedLocation(dir.children, ancestors)) unreadRegexLines.push(dir.line);

          // Check exposed OpenAPI / Swagger / docs endpoints
          if (target.candidates.some((p) => DOCS_PATH_PATTERN.test(p)) && !isRestrictedLocation(dir.children, ancestors)) {
            drafts.push({
              attackClass: "config/exposed-api-docs",
              asset,
              location: `${normPath}:${dir.line}`,
              payload: `${locLabel} exposed without access restriction`,
              title: `Publicly exposed API documentation route (${targetPath})`,
              severity: "high",
              remediation:
                "Disable /openapi.json and /docs in public ingress or restrict them with `allow <private-cidr>; deny all;` or strong authentication.",
              rawEvidence: snippetLines(lines, dir.line, 4),
              sourceTool: "redline-config-nginx",
              commandArgv: ["redline-config-nginx", "--file", normPath],
            });
          }

          // Check missing limit_req on sensitive auth / OTP routes
          if (
            target.candidates.some((p) => SENSITIVE_RATE_LIMIT_PATTERN.test(p)) &&
            !locHasLimit &&
            !isRestrictedLocation(dir.children, ancestors)
          ) {
            drafts.push({
              attackClass: "config/missing-rate-limit",
              asset,
              location: `${normPath}:${dir.line}`,
              payload: `${locLabel} lacks limit_req directive`,
              title: `Missing rate limiting (limit_req) on sensitive route ${targetPath}`,
              severity: "high",
              remediation:
                "Define a `limit_req_zone` in the http block and apply `limit_req zone=<auth_zone> burst=5 nodelay;` on authentication and OTP routes.",
              rawEvidence: snippetLines(lines, dir.line, 4),
              sourceTool: "redline-config-nginx",
              commandArgv: ["redline-config-nginx", "--file", normPath],
            });
          }

          inspectLocations(dir.children, locHeaders, locHasLimit, [...ancestors, ...dir.children]);
        } else if (dir.name === "if") {
          const ifHeaders = effectiveHeaders(parentHdrs, dir.children);
          checkCorsPair(ifHeaders, normPath, `if (${dir.args.join(" ")})`, lines, asset, drafts);
        }
      }
    };

    inspectLocations(server.children, serverHeaders, serverLimitReq, [...parentDirectives, ...server.children]);
  };

  for (const http of httpBlocks) {
    const httpHeaders = effectiveHeaders(rootHeaders, http.children);
    const httpLimitReq = rootHasLimitReq || hasLimitReq(http.children);
    for (const child of http.children) {
      if (child.name === "server") {
        inspectServer(child, httpHeaders, httpLimitReq, http.children);
      }
    }
  }

  for (const server of topServers) {
    inspectServer(server, rootHeaders, rootHasLimitReq, ast);
  }

  // Standalone location snippet files (e.g. conf.d/routes.conf without server wrapper)
  const topLocations = ast.filter((d) => d.name === "location");
  if (topLocations.length > 0 && httpBlocks.length === 0 && topServers.length === 0) {
    for (const dir of topLocations) {
      const target = locationTarget(dir);
      const targetPath = target.path;
      const locLabel = `location ${targetPath || "(empty)"}`;
      const locHeaders = effectiveHeaders(rootHeaders, dir.children);
      const locHasLimit = rootHasLimitReq || hasLimitReq(dir.children);
      checkCorsPair(locHeaders, normPath, locLabel, lines, asset, drafts);
      if (target.unread && !isRestrictedLocation(dir.children, ast)) unreadRegexLines.push(dir.line);
      if (target.candidates.some((p) => DOCS_PATH_PATTERN.test(p)) && !isRestrictedLocation(dir.children, ast)) {
        drafts.push({
          attackClass: "config/exposed-api-docs",
          asset,
          location: `${normPath}:${dir.line}`,
          payload: `${locLabel} exposed without access restriction`,
          title: `Publicly exposed API documentation route (${targetPath})`,
          severity: "high",
          remediation:
            "Disable /openapi.json and /docs in public ingress or restrict them to private networks/authentication.",
          rawEvidence: snippetLines(lines, dir.line, 4),
          sourceTool: "redline-config-nginx",
          commandArgv: ["redline-config-nginx", "--file", normPath],
        });
      }
      if (
        target.candidates.some((p) => SENSITIVE_RATE_LIMIT_PATTERN.test(p)) &&
        !locHasLimit &&
        !isRestrictedLocation(dir.children, ast)
      ) {
        drafts.push({
          attackClass: "config/missing-rate-limit",
          asset,
          location: `${normPath}:${dir.line}`,
          payload: `${locLabel} lacks limit_req directive`,
          title: `Missing rate limiting (limit_req) on sensitive route ${targetPath}`,
          severity: "high",
          remediation: "Apply `limit_req` to authentication and OTP endpoints.",
          rawEvidence: snippetLines(lines, dir.line, 4),
          sourceTool: "redline-config-nginx",
          commandArgv: ["redline-config-nginx", "--file", normPath],
        });
      }
    }
  }

  const built = drafts.map((draft) => buildFindingAndEvidence(options, draft));
  const findings = built.map((b) => b.finding);
  const evidence = built.map((b) => b.evidence);

  const unchecked = [
    // An included file is never read here, so its directives are unknown.
    ...(hasInclude(ast) ? ["nginx configuration uses include directives whose files were not read"] : []),
    ...(unreadRegexLines.length > 0
      ? [`the paths of the regex location at line ${unreadRegexLines.join(", ")} were not read`]
      : []),
  ];
  const status = findings.length > 0 ? "fail" : ast.length === 0 || unchecked.length > 0 ? "no_data" : "pass";
  const reason =
    status === "fail"
      ? `detected ${findings.length} nginx configuration issue(s)`
      : ast.length === 0
        ? "nginx configuration file contained no parseable directives"
        : unchecked.join("; ");

  const coverage = [
    buildCoverageEntry(
      options,
      `file:${normPath}`,
      status,
      status === "pass" ? null : reason,
      evidence[0]?.evidence_id ?? null,
      "redline-config-nginx",
    ),
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
