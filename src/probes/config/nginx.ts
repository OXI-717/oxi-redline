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
          value += content[i]!;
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
        value += content[i]!;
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

function locationTargetPath(dir: NginxDirective): string {
  if (dir.args.length === 0) return "";
  if (dir.args.length >= 2 && (dir.args[0] === "=" || dir.args[0] === "~" || dir.args[0] === "~*" || dir.args[0] === "^~")) {
    return dir.args[1]!;
  }
  return dir.args[0]!;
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

  const httpBlocks = ast.filter((d) => d.name === "http");
  const topServers = ast.filter((d) => d.name === "server");
  const rootHeaders = extractAddHeaders(ast);
  const rootHasLimitReq = hasLimitReq(ast);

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
          const targetPath = locationTargetPath(dir);
          const locLabel = `location ${targetPath || "(empty)"}`;
          const locHeaders = effectiveHeaders(parentHdrs, dir.children);
          const locHasLimit = parentHasLimit || hasLimitReq(dir.children);
          const locOwnAddHeaders = extractAddHeaders(dir.children);

          checkCorsPair(locHeaders, normPath, locLabel, lines, asset, drafts);

          // If a location adds its own headers, Nginx drops inherited server/http headers!
          if (locOwnAddHeaders.length > 0) {
            checkSecurityHeaders(locHeaders, tlsEnabled, normPath, locLabel, dir.line, lines, asset, drafts);
          }

          // Check exposed OpenAPI / Swagger / docs endpoints
          if (DOCS_PATH_PATTERN.test(targetPath) && !isRestrictedLocation(dir.children, ancestors)) {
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
            SENSITIVE_RATE_LIMIT_PATTERN.test(targetPath) &&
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
      const targetPath = locationTargetPath(dir);
      const locLabel = `location ${targetPath || "(empty)"}`;
      const locHeaders = effectiveHeaders(rootHeaders, dir.children);
      const locHasLimit = rootHasLimitReq || hasLimitReq(dir.children);
      checkCorsPair(locHeaders, normPath, locLabel, lines, asset, drafts);
      if (DOCS_PATH_PATTERN.test(targetPath) && !isRestrictedLocation(dir.children, ast)) {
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
      if (SENSITIVE_RATE_LIMIT_PATTERN.test(targetPath) && !locHasLimit && !isRestrictedLocation(dir.children, ast)) {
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

  // An included file is never read here, so its directives are unknown.
  const unread = hasInclude(ast);
  const status = findings.length > 0 ? "fail" : ast.length === 0 || unread ? "no_data" : "pass";
  const reason =
    status === "fail"
      ? `detected ${findings.length} nginx configuration issue(s)`
      : ast.length === 0
        ? "nginx configuration file contained no parseable directives"
        : "nginx configuration uses include directives whose files were not read";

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
