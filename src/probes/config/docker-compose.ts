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

export interface ComposePortBinding {
  raw: string;
  hostIp: string | null;
  hostPort: number | null;
  containerPort: number | null;
  /** Present when the container side of the binding is a port range (e.g. "5430-5440:5432"). */
  containerPortRange?: { start: number; end: number };
  line: number;
}

export interface ComposeService {
  name: string;
  line: number;
  image: string | null;
  privileged: boolean;
  /** The text of `privileged:` as written, after interpolation defaults. */
  privilegedValue: string | null;
  privilegedLine: number | null;
  networkMode: string | null;
  networkModeLine: number | null;
  ports: ComposePortBinding[];
  volumes: { raw: string; line: number }[];
  /** Long-syntax volume mounts (`- type: bind` with `source:`/`target:`). */
  longVolumes: { source: string | null; target: string | null; line: number }[];
  /** Capability names of `cap_add`, after interpolation defaults. */
  capAdd: { value: string; line: number }[];
  /** `environment` entries as written; an entry without a value is left out. */
  environment: { key: string; value: string; line: number }[];
}

export interface ComposeParseResult {
  services: ComposeService[];
  /**
   * YAML constructs the deterministic line-based parser cannot evaluate
   * (alias references, merge keys, unrecognized service lines). Coverage must report `no_data`
   * instead of claiming a full pass while these are present.
   */
  unsupportedConstructs: string[];
  /**
   * Exposure settings written with a variable: the deployment may set a value
   * other than the default the parser reads, so they can fail but never pass.
   */
  interpolatedSettings: string[];
  /** Lines (from 1, inclusive) holding a value that no excerpt may show. */
  redactions: { from: number; to: number; values: string[] }[];
}

const SENSITIVE_DB_PORTS = new Map<number, string>([
  [5432, "PostgreSQL"],
  [3306, "MySQL/MariaDB"],
  [27017, "MongoDB"],
  [6379, "Redis"],
  [9200, "Elasticsearch HTTP"],
  [9300, "Elasticsearch Transport"],
  [5672, "RabbitMQ AMQP"],
  [11211, "Memcached"],
  [1433, "MS SQL Server"],
  [5984, "CouchDB"],
  [2379, "etcd"],
  [9042, "Cassandra"],
]);

const DANGEROUS_CAPABILITIES = new Set([
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "SYS_MODULE",
  "DAC_OVERRIDE",
  "ALL",
]);

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);
const PORT_RANGE_RE = /^(\d+)-(\d+)$/;
const MAX_PORT = 65535;
/** Boolean spellings of YAML 1.1, which compose still reads. */
const YAML_TRUE = new Set(["true", "yes", "on", "y"]);
const YAML_FALSE = new Set(["false", "no", "off", "n"]);

function stripYamlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== "\\") inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble && (i === 0 || line[i - 1] === " " || line[i - 1] === "\t")) {
      return line.slice(0, i);
    }
  }
  return line;
}

const INTERPOLATION_DEFAULT = /\$\$|\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^${}]*)\}/g;
/** A `$VAR` or `${...}` left in a value: its content is unknown to a static check. */
const UNRESOLVED_VARIABLE = /\$[{A-Za-z_]/;

/** Replaces `${VAR:-default}` and `${VAR-default}` with the default, innermost first. */
function applyInterpolationDefaults(line: string): string {
  let text = line;
  for (let round = 0; round < 8; round += 1) {
    const next = text.replace(INTERPOLATION_DEFAULT, (match, fallback: string | undefined) => fallback ?? match);
    if (next === text) break;
    text = next;
  }
  return text;
}

/** Service keys whose value decides exposure or privileges. */
const EXPOSURE_KEYS = new Set([
  "ports",
  "volumes",
  "network_mode",
  "privileged",
  "cap_add",
  "security_opt",
  "devices",
  "pid",
  "ipc",
  "userns_mode",
]);

function hasUnresolvedVariable(value: string | null | undefined): boolean {
  return value !== null && value !== undefined && UNRESOLVED_VARIABLE.test(value.replaceAll("$$", ""));
}

function unquote(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2)
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

interface PortPart {
  port: number | null;
  range: { start: number; end: number } | null;
}

function parsePortPart(rawPart: string): PortPart {
  const part = rawPart.trim();
  const rangeMatch = PORT_RANGE_RE.exec(part);
  if (rangeMatch) {
    const start = Number(rangeMatch[1]);
    const end = Number(rangeMatch[2]);
    if (start >= 1 && end >= start && end <= MAX_PORT) return { port: start, range: { start, end } };
    return { port: null, range: null };
  }
  const single = /^\d+$/.test(part) ? Number(part) : null;
  return { port: single !== null && single <= MAX_PORT ? single : null, range: null };
}

function parsePortShortSyntax(rawValue: string, line: number): ComposePortBinding {
  const cleaned = unquote(rawValue).replace(/\/(tcp|udp|sctp)$/i, "");
  // IPv6 host_ip form: [::1]:5432:5432 or [::]:5432:5432
  const ipv6Match = /^(\[[^\]]+\]):(.+):(.+)$/.exec(cleaned);
  if (ipv6Match) {
    const host = parsePortPart(ipv6Match[2]!);
    const container = parsePortPart(ipv6Match[3]!);
    return {
      raw: rawValue,
      hostIp: ipv6Match[1]!,
      hostPort: host.port,
      containerPort: container.port,
      ...(container.range ? { containerPortRange: container.range } : {}),
      line,
    };
  }
  // Wildcard IPv6 :::5432:5432
  const wildcardV6 = /^:::(.+):(.+)$/.exec(cleaned);
  if (wildcardV6) {
    const host = parsePortPart(wildcardV6[1]!);
    const container = parsePortPart(wildcardV6[2]!);
    return {
      raw: rawValue,
      hostIp: "::",
      hostPort: host.port,
      containerPort: container.port,
      ...(container.range ? { containerPortRange: container.range } : {}),
      line,
    };
  }
  const parts = cleaned.split(":");
  if (parts.length === 3) {
    const host = parsePortPart(parts[1]!);
    const container = parsePortPart(parts[2]!);
    return {
      raw: rawValue,
      hostIp: parts[0]! || "0.0.0.0",
      hostPort: host.port,
      containerPort: container.port,
      ...(container.range ? { containerPortRange: container.range } : {}),
      line,
    };
  }
  if (parts.length === 2) {
    const host = parsePortPart(parts[0]!);
    const container = parsePortPart(parts[1]!);
    return {
      raw: rawValue,
      hostIp: null, // Docker defaults unspecified host_ip to 0.0.0.0 (and ::)
      hostPort: host.port,
      containerPort: container.port,
      ...(container.range ? { containerPortRange: container.range } : {}),
      line,
    };
  }
  const single = parsePortPart(cleaned);
  return {
    raw: rawValue,
    hostIp: null,
    hostPort: single.port,
    containerPort: single.port,
    ...(single.range ? { containerPortRange: single.range } : {}),
    line,
  };
}


interface LongPortAccumulator {
  hostIp: string | null;
  hostPort: number | null;
  containerPort: number | null;
  containerPortRange: { start: number; end: number } | null;
  line: number;
}

function applyLongPortField(port: LongPortAccumulator, key: string, rawVal: string): void {
  const val = unquote(rawVal);
  if (key === "host_ip") {
    port.hostIp = val;
  } else if (key === "published") {
    const parsed = parsePortPart(val);
    port.hostPort = parsed.port;
  } else if (key === "target") {
    const parsed = parsePortPart(val);
    port.containerPort = parsed.port;
    port.containerPortRange = parsed.range;
  }
}

/** Drops a leading YAML anchor: `&name value` means `value`. */
function stripAnchor(value: string): string {
  return value.trim().replace(/^&[^\s,[\]{}]+(?:\s+|$)/, "");
}

/**
 * Splits the body of a flow collection at its top-level commas, respecting
 * quotes and nesting. `end` is the offset of the bracket that closes the
 * enclosing collection, or -1 when `text` holds only its body.
 */
function scanFlow(text: string): { items: string[]; end: number; balanced: boolean } {
  const items: string[] = [];
  let depth = 0;
  let quote = "";
  let current = "";
  let end = -1;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (quote !== "") {
      if (ch === "\\" && quote === '"') {
        current += ch + (text[i + 1] ?? "");
        i += 1;
        continue;
      }
      if (ch === quote) quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "[" || ch === "{") {
      depth += 1;
    } else if (ch === "]" || ch === "}") {
      if (depth === 0) {
        end = i;
        break;
      }
      depth -= 1;
    } else if (ch === "," && depth === 0) {
      items.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  items.push(current.trim());
  return { items: items.filter((item) => item.length > 0), end, balanced: depth === 0 && quote === "" };
}

/**
 * Parses a flow mapping like `{target: 5432, published: 5432}`. Null when any
 * part of it is not a plain `key: value` pair (merge keys included).
 */
function parseFlowMapping(item: string): Map<string, string> | null {
  const trimmed = item.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return null;
  const scan = scanFlow(trimmed.slice(1, -1));
  if (!scan.balanced || scan.end !== -1) return null;
  const map = new Map<string, string>();
  for (const chunk of scan.items) {
    const kv = /^("[^"]*"|'[^']*'|[A-Za-z0-9_.-]+)\s*:\s*(.*)$/.exec(chunk);
    if (!kv) return null;
    map.set(unquote(kv[1]!), stripAnchor(kv[2]!));
  }
  return map;
}

const SECRET_KEY = /PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY/i;
/** Names a setting about a secret: where it is, or how long it lives. */
const SECRET_SETTING_KEY =
  /_(FILE|PATH|DIR|URL|URI|ENDPOINT|TTL|EXPIRY|EXPIRES_IN|LIFETIME|TIMEOUT|LENGTH|MIN|MAX|NAME|HEADER|ALGORITHM|POLICY|ENABLED|REQUIRED)$/i;
/** `$VAR`, `${VAR}` or `${VAR<op>word}` with no reference left inside the word. */
const REFERENCE = /\$\{[A-Za-z_][A-Za-z0-9_]*(?:(:?[-+?])([^${}]*))?\}|\$[A-Za-z_][A-Za-z0-9_]*/g;
/** A reference without braces: inside single quotes it may as well be meant literally. */
const BARE_NAME = /^\$[A-Za-z_][A-Za-z0-9_]*$/;
const BLOCK_SCALAR = /^[|>][0-9+-]*$/;

type SecretState = "literal" | "default" | "none";

function secretState(key: string, value: string): SecretState {
  if (!SECRET_KEY.test(key) || SECRET_SETTING_KEY.test(key)) return "none";
  if (/^(|~|null|true|false|yes|no|on|off)$/i.test(value) || value.startsWith("/run/secrets/")) return "none";
  // `$$` is a literal dollar. References are removed innermost first: what
  // remains is text that the file itself holds.
  let rest = value.replaceAll("$$", "\0");
  let fallback = false;
  for (let before = ""; before !== rest; ) {
    before = rest;
    rest = rest.replace(REFERENCE, (_match, operator: string | undefined, word: string | undefined) => {
      if (word && !operator!.endsWith("?")) fallback = true;
      return "";
    });
  }
  if (rest !== "") return "literal";
  return fallback ? "default" : "none";
}

/** A block scalar or an unclosed quote: the lines below belong to the value, `#` included. */
function opensRawValue(opener: string): boolean {
  const value = opener.replace(/^(?:[!&]\S*\s+)+/, "");
  if (BLOCK_SCALAR.test(value)) return true;
  if (value.startsWith('"')) return !/^"(?:[^"\\]|\\.)*"/.test(value);
  return value.startsWith("'") && !/^'(?:[^']|'')*'/.test(value);
}

interface ServiceBlock {
  service: ComposeService;
  key: "cap_add" | "environment";
  /** Index of the line with the key, and the indent of that line. */
  start: number;
  indent: number;
}

/**
 * Reads one `cap_add` or `environment` property: a block list, a block map or a
 * flow collection. What cannot be read is reported and hidden from excerpts.
 */
function readServiceBlock(block: ServiceBlock, lines: readonly string[], result: ComposeParseResult): void {
  const { service, key, start, indent } = block;
  // Only the lines of this block are read: a file may hold very many blocks.
  const code = (i: number): string => stripYamlComment(lines[i] ?? "");
  let end = start;
  // Deeper lines count as written: a `#` there may be part of a value.
  for (let i = start + 1; i < lines.length; i += 1) {
    const depth = lines[i]!.search(/\S/);
    if (depth === -1) continue;
    if (depth <= indent) {
      const text = code(i).trim();
      if (text === "") continue;
      if (depth !== indent || !/^[-\]}]/.test(text)) break;
    }
    end = i;
  }

  const unreadable = (what: string, line: number): void => {
    result.unsupportedConstructs.push(`${what} in ${key} at line ${line}`);
    if (key === "environment") result.redactions.push({ from: start + 1, to: end + 1, values: [] });
  };

  const add = (name: string, raw: string, from: number, to: number, quoted = false): void => {
    const value = stripAnchor(raw);
    if (value.startsWith("*")) {
      unreadable("alias reference", from);
      return;
    }
    const text = unquote(value);
    service.environment.push({ key: name, value: text, line: from });
    const state = secretState(name, text);
    const ambiguous =
      state === "none" && SECRET_KEY.test(name) && (quoted || value.startsWith("'")) && BARE_NAME.test(text);
    if (state === "none" && !ambiguous) return;
    result.redactions.push({ from, to, values: [text] });
    if (state === "default") {
      result.unsupportedConstructs.push(`the literal default of a secret variable at line ${from} was not judged`);
    } else if (ambiguous) {
      result.unsupportedConstructs.push(`a single-quoted secret that looks like a variable at line ${from} was not judged`);
    }
  };

  /** One item of a list: a capability, or `KEY=value`. */
  const item = (raw: string, from: number, to: number): void => {
    const entry = stripAnchor(raw);
    if (entry.startsWith("*")) unreadable("alias reference", from);
    else if (entry.startsWith("{")) unreadable("unreadable entry", from);
    else if (key === "cap_add") {
      service.capAdd.push({ value: unquote(applyInterpolationDefaults(entry)), line: from });
    } else {
      const text = unquote(entry);
      const at = text.indexOf("=");
      if (at !== -1) add(text.slice(0, at).trim(), text.slice(at + 1), from, to, entry.startsWith("'"));
    }
  };

  const flow = (text: string, line: number): void => {
    const scan = scanFlow(text.slice(1));
    if (scan.end === -1) {
      unreadable("unterminated collection", line);
    } else if (text.startsWith("[")) {
      for (const entry of scanFlow(text.slice(1, scan.end + 1)).items) item(entry, start + 1, end + 1);
    } else if (key === "environment") {
      const map = parseFlowMapping(text.slice(0, scan.end + 2));
      if (map === null) unreadable("unreadable mapping", line);
      else for (const [name, value] of map) add(name, value, start + 1, end + 1);
    } else {
      unreadable("unreadable value", line);
    }
  };

  const children: number[] = [];
  for (let i = start + 1; i <= end; i += 1) if (code(i).trim() !== "") children.push(i);
  const head = code(start);
  const inline = stripAnchor(head.slice(head.indexOf(":") + 1));
  const first = inline !== "" ? inline : stripAnchor(code(children[0] ?? -1).trim());

  if (/^[[{]/.test(first)) {
    const written = [inline, ...children.map((i) => code(i).trim())].join(" ").trim();
    flow(stripAnchor(written), start + 1);
    return;
  }
  if (inline !== "") {
    if (inline.startsWith("*")) unreadable("alias reference", start + 1);
    else if (!/^(~|null)$/i.test(inline)) unreadable("unreadable value", start + 1);
    return;
  }

  const childIndent = children.length > 0 ? code(children[0]!).search(/\S/) : -1;
  const depthOf = (i: number): number => lines[i]!.search(/\S/);
  for (let at = 0; at < children.length; ) {
    const i = children[at]!;
    const text = code(i).trim();
    const listed = text.startsWith("-");
    const pair = listed ? null : /^("[^"]*"|'[^']*'|<<|[^\s:'"*&[{][^:]*?)\s*:(?:\s+(.*))?$/.exec(text);
    const head = listed ? text.slice(1).trim() : stripAnchor(pair?.[2] ?? "");
    // The value may start on the line below its key or dash.
    const below = head === "" && at + 1 < children.length ? code(children[at + 1]!).trim() : "";
    const opener = head || below;
    const raw = opensRawValue(opener);
    const rest: number[] = [];
    if (raw) {
      // Deeper and blank lines are the value, whatever they look like.
      for (let line = i + 1; line <= end && (depthOf(line) === -1 || depthOf(line) > childIndent); line += 1) {
        rest.push(line);
      }
    }
    at += 1;
    // Deeper lines continue the entry: a folded value.
    while (at < children.length && (children[at]! <= (rest.at(-1) ?? i) || depthOf(children[at]!) > childIndent)) {
      if (!raw) rest.push(children[at]!);
      at += 1;
    }
    const last = (rest.findLast((line) => depthOf(line) !== -1) ?? i) + 1;
    const read = (line: number): string => (raw ? lines[line]! : code(line)).trim();

    if (listed) {
      let parts = [head, ...rest.map(read)];
      // A block scalar item: its indicator is not part of the text.
      if (BLOCK_SCALAR.test(head)) parts = parts.slice(1);
      item(parts.join(" ").trim(), i + 1, last);
      continue;
    }
    if (pair === null || key === "cap_add") {
      unreadable(text.startsWith("*") ? "alias reference" : "unrecognized content", i + 1);
      continue;
    }
    // The main pass already reports a merge key.
    if (pair[1] === "<<") continue;
    const parts = [head, ...rest.map(read)].filter((part) => part !== "");
    if (raw && BLOCK_SCALAR.test(opener.replace(/^(?:[!&]\S*\s+)+/, ""))) parts.shift();
    add(unquote(pair[1]!), parts.join(" "), i + 1, last);
  }
}

export function parseDockerCompose(content: string): ComposeParseResult {
  const lines = content.split(/\r?\n/);
  const services: ComposeService[] = [];
  const unsupportedConstructs: string[] = [];
  const interpolatedSettings: string[] = [];
  const result: ComposeParseResult = { services, unsupportedConstructs, interpolatedSettings, redactions: [] };
  const blocks: ServiceBlock[] = [];
  /** Key of the service property the current line belongs to. */
  let openProperty: string | null = null;

  let inServices = false;
  let servicesIndent = -1;
  let currentService: ComposeService | null = null;
  let serviceIndent = -1;
  /** Indent of the current service's own properties. */
  let propertyIndent = -1;
  let activeListKey: "ports" | "volumes" | null = null;
  let activeListIndent = -1;
  let currentLongPort: LongPortAccumulator | null = null;
  let currentLongVolume: { source: string | null; target: string | null; line: number } | null = null;
  // Multiline inline arrays: `ports: [\n  "5432:5432"\n]`
  let flowArray = { key: null as "ports" | "volumes" | null, buffer: "" };

  const flushLongPort = (): void => {
    if (currentService && currentLongPort) {
      currentService.ports.push({
        raw: `${currentLongPort.hostIp ?? "0.0.0.0"}:${currentLongPort.hostPort ?? "?"}:${currentLongPort.containerPort ?? "?"}`,
        hostIp: currentLongPort.hostIp,
        hostPort: currentLongPort.hostPort,
        containerPort: currentLongPort.containerPort,
        ...(currentLongPort.containerPortRange ? { containerPortRange: currentLongPort.containerPortRange } : {}),
        line: currentLongPort.line,
      });
      currentLongPort = null;
    }
  };

  const flushLongVolume = (): void => {
    if (currentService && currentLongVolume) {
      currentService.longVolumes.push(currentLongVolume);
      currentLongVolume = null;
    }
  };

  const setPrivileged = (service: ComposeService, value: string, lineNum: number): void => {
    const word = value.toLowerCase();
    service.privileged = YAML_TRUE.has(word);
    service.privilegedValue = value;
    service.privilegedLine = lineNum;
    if (!YAML_TRUE.has(word) && !YAML_FALSE.has(word)) {
      unsupportedConstructs.push(`unrecognized privileged value at line ${lineNum}`);
    }
  };

  const checkLongPortValue = (key: string, value: string, lineNum: number): void => {
    if (["host_ip", "published", "target"].includes(key) && hasUnresolvedVariable(value)) {
      unsupportedConstructs.push(`unresolved variable in ports entry at line ${lineNum}`);
    }
  };

  const pushLongPort = (flow: Map<string, string>, lineNum: number): void => {
    for (const [key, value] of flow) checkLongPortValue(key, value, lineNum);
    const accumulator: LongPortAccumulator = { hostIp: null, hostPort: null, containerPort: null, containerPortRange: null, line: lineNum };
    for (const [key, value] of flow) applyLongPortField(accumulator, key, value);
    currentLongPort = accumulator;
    flushLongPort();
  };

  /** Parses the items of a flow array body (`"a:1", {target: 2}`). */
  const parseFlowArrayItems = (inner: string, lineNum: number, key: "ports" | "volumes"): void => {
    if (!currentService) return;
    const scan = scanFlow(inner);
    if (!scan.balanced) unsupportedConstructs.push(`unreadable ${key} list at line ${lineNum}`);
    for (const raw of scan.items) {
      const entry = stripAnchor(raw);
      if (entry.startsWith("*")) {
        unsupportedConstructs.push(`${key} alias reference at line ${lineNum}`);
      } else if (entry.startsWith("{")) {
        const flow = parseFlowMapping(entry);
        if (flow === null) unsupportedConstructs.push(`unreadable ${key} entry at line ${lineNum}`);
        else if (key === "ports") pushLongPort(flow, lineNum);
        else currentService.longVolumes.push({ source: unquote(flow.get("source") ?? "") || null, target: unquote(flow.get("target") ?? "") || null, line: lineNum });
      } else {
        const item = unquote(entry);
        if (item.length === 0) continue;
        if (key === "ports") currentService.ports.push(parsePortShortSyntax(item, lineNum));
        else currentService.volumes.push({ raw: item, line: lineNum });
      }
    }
  };

  /** A whole service written as a flow mapping. */
  const applyFlowService = (service: ComposeService, text: string, lineNum: number): void => {
    const flow = parseFlowMapping(text);
    if (flow === null) {
      unsupportedConstructs.push(`unreadable flow mapping of service ${service.name} at line ${lineNum}`);
      return;
    }
    for (const [key, value] of flow) {
      if (key === "extends") unsupportedConstructs.push(`extends of service ${service.name} at line ${lineNum}`);
      if (!["image", "privileged", "network_mode", "ports", "volumes"].includes(key)) continue;
      const val = unquote(value);
      if (value.startsWith("*")) {
        unsupportedConstructs.push(`${key} alias reference at line ${lineNum}`);
      } else if (key === "image") {
        service.image = val;
      } else if (key === "privileged") {
        setPrivileged(service, val, lineNum);
      } else if (key === "network_mode") {
        service.networkMode = val;
        service.networkModeLine = lineNum;
      } else if (value.startsWith("[") && value.endsWith("]")) {
        parseFlowArrayItems(value.slice(1, -1), lineNum, key as "ports" | "volumes");
      } else {
        unsupportedConstructs.push(`unreadable ${key} value at line ${lineNum}`);
      }
    }
  };

  /** `text` is taken before defaults are substituted. */
  const noteVariable = (key: string | null, text: string, lineNum: number): void => {
    if (key !== null && EXPOSURE_KEYS.has(key) && hasUnresolvedVariable(text)) {
      interpolatedSettings.push(`the deployment value of a variable in ${key} at line ${lineNum} is unknown`);
    }
  };

  for (let idx = 0; idx < lines.length; idx += 1) {
    const literal = stripYamlComment(lines[idx]!);
    const stripped = applyInterpolationDefaults(literal);
    if (stripped.trim() === "") {
      // An empty default leaves nothing to parse, but the variable still counts.
      noteVariable(openProperty, literal, idx + 1);
      continue;
    }

    const indent = stripped.search(/\S/);
    const trimmed = stripped.trim();
    const lineNum = idx + 1;

    if (indent === 0 && /^["']?include["']?\s*:/.test(trimmed)) {
      unsupportedConstructs.push(`include of another compose file at line ${lineNum}`);
    }

    // Multiline inline array continuation.
    if (flowArray.key !== null) {
      noteVariable(flowArray.key, literal, lineNum);
      flowArray.buffer += flowArray.buffer.length > 0 ? ` ${trimmed}` : trimmed;
      const closeIdx = scanFlow(flowArray.buffer.slice(1)).end;
      if (closeIdx !== -1) {
        const inner = flowArray.buffer.slice(1, closeIdx + 1);
        parseFlowArrayItems(inner, lineNum, flowArray.key);
        flowArray = { key: null, buffer: "" };
      }
      continue;
    }

    if (!inServices) {
      if (indent === 0 && /^services\s*:/.test(trimmed)) {
        inServices = true;
        servicesIndent = indent;
      }
      continue;
    }

    // A YAML document marker ends the services map like any top-level key.
    if (indent <= servicesIndent && (!trimmed.startsWith("-") || trimmed.startsWith("---"))) {
      flushLongPort();
      flushLongVolume();
      inServices = false;
      currentService = null;
      openProperty = null;
      activeListKey = null;
      continue;
    }

    if (serviceIndent === -1 || indent <= serviceIndent) {
      // Every line at this level must be a service we can read: `db:`,
      // `db: &anchor`, `db: &anchor {flow mapping}`. Anything else (an alias,
      // a tag, a scalar, a multiline flow mapping) may publish ports unseen.
      flushLongPort();
      flushLongVolume();
      activeListKey = null;
      currentService = null;
      if (serviceIndent === -1) serviceIndent = indent;
      const svcMatch = indent === serviceIndent ? /^("[^"]*"|'[^']*'|[A-Za-z0-9._-]+)\s*:(?:\s+(.*))?$/.exec(trimmed) : null;
      const value = stripAnchor(svcMatch?.[2] ?? "");
      if (svcMatch === null || (value !== "" && !(value.startsWith("{") && value.endsWith("}")))) {
        const what = value.startsWith("*") ? `service alias reference ${value}` : "unrecognized service line";
        unsupportedConstructs.push(`${what} at line ${lineNum}`);
        continue;
      }
      currentService = {
        name: unquote(svcMatch[1]!),
        line: lineNum,
        image: null,
        privileged: false,
        privilegedValue: null,
        privilegedLine: null,
        networkMode: null,
        networkModeLine: null,
        ports: [],
        volumes: [],
        longVolumes: [],
        capAdd: [],
        environment: [],
      };
      services.push(currentService);
      propertyIndent = -1;
      openProperty = null;
      if (value !== "") {
        applyFlowService(currentService, value, lineNum);
        const written = literal.trim();
        const flow = parseFlowMapping(stripAnchor(written.slice(written.indexOf(":") + 1).trim()));
        for (const [key, text] of flow ?? []) {
          noteVariable(key, text, lineNum);
          if (key !== "cap_add" && key !== "environment") continue;
          // Read as a block of this one line, from the text before defaults.
          const alone: string[] = [];
          alone[idx] = `${key}: ${text}`;
          readServiceBlock({ service: currentService, key, start: idx, indent: 0 }, alone, result);
        }
        if (flow === null) result.redactions.push({ from: lineNum, to: lineNum, values: [] });
      }
      continue;
    }

    if (!currentService) continue;
    if (propertyIndent === -1) propertyIndent = indent;
    if (indent === propertyIndent && !trimmed.startsWith("-")) {
      openProperty = unquote(/^("[^"]*"|'[^']*'|[a-zA-Z0-9_-]+)\s*:/.exec(trimmed)?.[1] ?? "");
      if (openProperty === "cap_add" || openProperty === "environment") {
        blocks.push({ service: currentService, key: openProperty, start: idx, indent });
      }
    }
    noteVariable(openProperty, literal, lineNum);

    // Property directly under service
    if (indent > serviceIndent && activeListKey !== null && indent <= activeListIndent && !trimmed.startsWith("-")) {
      flushLongPort();
      flushLongVolume();
      activeListKey = null;
    }

    if (activeListKey === "ports" && indent >= activeListIndent) {
      if (trimmed.startsWith("-")) {
        flushLongPort();
        // Strip a leading YAML anchor on the list item: `- &p "5432:5432"`.
        const item = stripAnchor(trimmed.slice(1));
        if (item.startsWith("*")) {
          unsupportedConstructs.push(`ports alias reference at line ${lineNum}`);
          continue;
        }
        if (item.startsWith("{")) {
          const flow = parseFlowMapping(item);
          if (flow === null) unsupportedConstructs.push(`unreadable ports entry at line ${lineNum}`);
          else pushLongPort(flow, lineNum);
          continue;
        }
        const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(item);
        // ANY key starts a long-syntax port entry (name:, app_protocol:, …);
        // unknown keys are simply ignored by applyLongPortField.
        if (kvMatch) {
          currentLongPort = { hostIp: null, hostPort: null, containerPort: null, containerPortRange: null, line: lineNum };
          applyLongPortField(currentLongPort, kvMatch[1]!, kvMatch[2]!);
          checkLongPortValue(kvMatch[1]!, kvMatch[2]!, lineNum);
        } else if (item.length > 0) {
          currentService.ports.push(parsePortShortSyntax(item, lineNum));
        }
        continue;
      }
      if (currentLongPort) {
        const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(trimmed);
        if (kvMatch) {
          applyLongPortField(currentLongPort, kvMatch[1]!, kvMatch[2]!);
          checkLongPortValue(kvMatch[1]!, kvMatch[2]!, lineNum);
          continue;
        }
      }
    }

    if (activeListKey === "volumes" && indent >= activeListIndent && trimmed.startsWith("-")) {
      const item = stripAnchor(trimmed.slice(1));
      if (item.startsWith("*")) {
        unsupportedConstructs.push(`volumes alias reference at line ${lineNum}`);
        continue;
      }
      if (item.startsWith("{")) {
        parseFlowArrayItems(item, lineNum, "volumes");
        continue;
      }
      const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(item);
      // ANY key starts a long-syntax volume entry.
      if (kvMatch) {
        flushLongVolume();
        currentLongVolume = {
          source: kvMatch[1] === "source" ? unquote(kvMatch[2]!) : null,
          target: null,
          line: lineNum,
        };
      } else if (item.length > 0) {
        flushLongVolume();
        currentService.volumes.push({ raw: unquote(item), line: lineNum });
      }
      continue;
    }

    if (activeListKey === "volumes" && currentLongVolume && indent >= activeListIndent) {
      const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(trimmed);
      if (kvMatch) {
        if (kvMatch[1] === "source") currentLongVolume.source = unquote(kvMatch[2]!);
        else if (kvMatch[1] === "target") currentLongVolume.target = unquote(kvMatch[2]!);
        continue;
      }
    }

    // A service body or list written as an alias or flow collection on its own line.
    if ((indent === propertyIndent && /^[{*?]/.test(trimmed)) || (activeListKey !== null && /^[[*]/.test(trimmed))) {
      unsupportedConstructs.push(`unrecognized service content at line ${lineNum}`);
      continue;
    }

    const propMatch = /^("[^"]*"|'[^']*'|[a-zA-Z0-9_-]+|<<)\s*:\s*(.*)$/.exec(trimmed);
    if (propMatch) {
      const key = unquote(propMatch[1]!);
      if (key === "<<") {
        unsupportedConstructs.push(`YAML merge key at line ${lineNum}`);
        continue;
      }
      // A deeper key belongs to a nested map: it is neither a service property
      // nor the end of the ports or volumes list around it.
      if (indent > propertyIndent) continue;
      const val = unquote(stripAnchor(propMatch[2]!));
      if (key === "extends" && indent === propertyIndent) {
        unsupportedConstructs.push(`extends of service ${currentService.name} at line ${lineNum}`);
      }
      if (["image", "privileged", "network_mode"].includes(key) && val.startsWith("*")) {
        unsupportedConstructs.push(`${key} alias reference at line ${lineNum}`);
        continue;
      }
      // Folded and block values are not read, so they must not pass as unset.
      const written = stripAnchor(propMatch[2]!);
      if ((key === "privileged" || key === "network_mode") && indent === propertyIndent && (written === "" || /^[|>]/.test(written))) {
        unsupportedConstructs.push(`${key} value not on its own line at line ${lineNum}`);
      }
      if (key === "ports") {
        flushLongPort();
        flushLongVolume();
        activeListKey = "ports";
        activeListIndent = indent;
        if (val.startsWith("*")) {
          unsupportedConstructs.push(`ports alias reference at line ${lineNum}`);
          activeListKey = null;
          continue;
        }
        // Inline YAML array: ports: ["5432:5432"] — may continue on the
        // following lines (`ports: [\n  "5432:5432"\n]`).
        if (val.startsWith("[") && val.endsWith("]")) {
          parseFlowArrayItems(val.slice(1, -1), lineNum, "ports");
          activeListKey = null;
        } else if (val.startsWith("[") && !val.endsWith("]")) {
          flowArray = { key: "ports", buffer: val };
        } else if (val !== "" && indent === propertyIndent) {
          unsupportedConstructs.push(`unreadable ports value at line ${lineNum}`);
          activeListKey = null;
        }
      } else if (key === "volumes") {
        flushLongPort();
        flushLongVolume();
        activeListKey = "volumes";
        activeListIndent = indent;
        if (val.startsWith("*")) {
          unsupportedConstructs.push(`volumes alias reference at line ${lineNum}`);
          activeListKey = null;
          continue;
        }
        if (val.startsWith("[") && val.endsWith("]")) {
          parseFlowArrayItems(val.slice(1, -1), lineNum, "volumes");
          activeListKey = null;
        } else if (val.startsWith("[") && !val.endsWith("]")) {
          flowArray = { key: "volumes", buffer: val };
        } else if (val !== "" && indent === propertyIndent) {
          unsupportedConstructs.push(`unreadable volumes value at line ${lineNum}`);
          activeListKey = null;
        }
      } else if (key === "image") {
        currentService.image = val;
      } else if (key === "privileged") {
        setPrivileged(currentService, val, lineNum);
      } else if (key === "network_mode") {
        currentService.networkMode = val;
        currentService.networkModeLine = lineNum;
      } else {
        activeListKey = null;
      }
    }
  }

  flushLongPort();
  flushLongVolume();
  for (const block of blocks) readServiceBlock(block, lines, result);
  if (flowArray.key !== null) unsupportedConstructs.push(`unterminated ${flowArray.key} list`);

  // Settings that decide exposure must be fully known.
  for (const service of services) {
    for (const port of service.ports) {
      const readable = port.containerPortRange !== undefined || (port.containerPort !== null && port.containerPort > 0);
      if (!readable && !hasUnresolvedVariable(port.raw)) unsupportedConstructs.push(`unreadable port at line ${port.line}`);
    }
    const settings = [
      ...service.ports.map((port) => [port.raw, port.line] as const),
      ...service.volumes.map((volume) => [volume.raw, volume.line] as const),
      ...service.longVolumes.flatMap((volume) => [[volume.source, volume.line], [volume.target, volume.line]] as const),
      [service.networkMode, service.networkModeLine] as const,
    ];
    for (const [value, line] of settings) {
      if (hasUnresolvedVariable(value)) unsupportedConstructs.push(`unresolved variable at line ${line}`);
    }
    if (service.privilegedValue !== null && hasUnresolvedVariable(service.privilegedValue)) {
      unsupportedConstructs.push(`unresolved variable at line ${service.privilegedLine}`);
    }
  }
  return result;
}

const REDACTED = "[REDACTED:secret]";
/** A shorter value is hidden only where it is written, not wherever it recurs. */
const MIN_REPEATED_VALUE = 4;

/** Hides secret values in the text that excerpts are cut from. Lines keep their place. */
function redactValues(lines: readonly string[], redactions: ComposeParseResult["redactions"]): string[] {
  const clean = [...lines];
  for (const { from, to } of redactions) {
    for (let i = from - 1; i < to && i < clean.length; i += 1) {
      // Only the first line names a key; a later one may be nothing but the value.
      const key = i === from - 1 ? /^\s*(?:-\s*)?["']?[A-Za-z0-9_.-]+["']?\s*[:=]/.exec(clean[i]!)?.[0] : undefined;
      clean[i] = `${key ?? /^\s*/.exec(clean[i]!)![0]} ${REDACTED}`;
    }
  }
  const values = redactions.flatMap((entry) => entry.values).filter((value) => value.length >= MIN_REPEATED_VALUE);
  // Longest first, so that a value inside another one leaves no remainder.
  values.sort((a, b) => b.length - a.length);
  return clean.map((line) => values.reduce((text, value) => text.replaceAll(value, REDACTED), line));
}

function isWildcardOrPublicHostIp(hostIp: string | null): boolean {
  if (hostIp === null || hostIp === "" || hostIp === "0.0.0.0" || hostIp === "::" || hostIp === "[::]" || hostIp === "*") {
    return true;
  }
  return !LOOPBACK_HOSTS.has(hostIp.toLowerCase());
}

function isPrivateNonLoopbackIp(hostIp: string | null): boolean {
  if (!hostIp) return false;
  return /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(hostIp);
}

/** Sensitive ports a binding covers. A range is intersected, never expanded. */
function sensitiveContainerPorts(binding: ComposePortBinding): number[] {
  const range = binding.containerPortRange;
  if (range) {
    return [...SENSITIVE_DB_PORTS.keys()].filter((port) => port >= range.start && port <= range.end).sort((a, b) => a - b);
  }
  const port = binding.containerPort ?? binding.hostPort;
  return port !== null && SENSITIVE_DB_PORTS.has(port) ? [port] : [];
}

function snippet(lines: readonly string[], lineNumber: number): string {
  const start = Math.max(0, lineNumber - 3);
  const end = Math.min(lines.length, lineNumber + 2);
  return lines
    .slice(start, end)
    .map((line, i) => `${start + i + 1}: ${line}`)
    .join("\n");
}

export function auditDockerCompose(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const { services, unsupportedConstructs, interpolatedSettings, redactions } = parseDockerCompose(content);
  const lines = redactValues(sanitizePreservingLines(content).split(/\r?\n/), redactions);
  const drafts: FindingDraft[] = [];
  /** Findings that a variable could turn into something else. */
  let unconfirmed = 0;

  for (const service of services) {
    for (const binding of service.ports) {
      const sensitiveHits = sensitiveContainerPorts(binding).map((port) => ({ port, name: SENSITIVE_DB_PORTS.get(port)! }));
      if (sensitiveHits.length > 0 && isWildcardOrPublicHostIp(binding.hostIp) && !isPrivateNonLoopbackIp(binding.hostIp)) {
        const hit = sensitiveHits[0]!;
        // A variable that may hold the host IP or the container port leaves the binding open.
        const portKnown = binding.containerPort !== null || binding.containerPortRange !== undefined;
        const hostKnown =
          !hasUnresolvedVariable(binding.raw) || (binding.hostIp !== null && !hasUnresolvedVariable(binding.hostIp));
        if (!portKnown || !hostKnown) unconfirmed += 1;
        const effectiveHost = binding.hostIp ?? "0.0.0.0";
        const rangeNote = binding.containerPortRange
          ? ` range ${binding.containerPortRange.start}-${binding.containerPortRange.end}`
          : "";
        drafts.push({
          attackClass: "config/docker-port-ufw-bypass",
          asset,
          location: `${normPath}:${binding.line}`,
          payload: `service=${service.name} binding=${effectiveHost}:${binding.hostPort ?? hit.port}->${hit.port}${rangeNote} (${hit.name})`,
          title: `Database port ${hit.port} (${hit.name}) published on ${effectiveHost} in service ${service.name} (bypasses ufw)`,
          severity: "critical",
          remediation: `Bind ${service.name} port ${hit.port} strictly to loopback (e.g., "127.0.0.1:${binding.hostPort ?? hit.port}:${hit.port}") or remove host port publication and use an internal Docker network, and enforce DOCKER-USER firewall rules.`,
          rawEvidence: snippet(lines, binding.line),
          sourceTool: "redline-config-compose",
          commandArgv: ["redline-config-compose", "--file", normPath],
        });
      }
    }

    if (service.privileged && service.privilegedLine !== null) {
      drafts.push({
        attackClass: "config/docker-privileged-container",
        asset,
        location: `${normPath}:${service.privilegedLine}`,
        payload: `service=${service.name} privileged=true`,
        title: `Privileged container enabled for service ${service.name}`,
        severity: "high",
        remediation: "Remove `privileged: true` and grant only the minimum required Linux capabilities via `cap_add` after `cap_drop: [ALL]`.",
        rawEvidence: snippet(lines, service.privilegedLine),
        sourceTool: "redline-config-compose",
        commandArgv: ["redline-config-compose", "--file", normPath],
      });
    }

    // Host networking publishes every container-listening port directly on
    // the host's interfaces, bypassing any port-mapping isolation and ufw.
    if (service.networkMode !== null && service.networkMode.toLowerCase() === "host" && service.networkModeLine !== null) {
      drafts.push({
        attackClass: "config/docker-network-mode-host",
        asset,
        location: `${normPath}:${service.networkModeLine}`,
        payload: `service=${service.name} network_mode=host image=${service.image ?? "unknown"}`,
        title: `Service ${service.name} uses host networking (ports bypass ufw and port isolation)`,
        severity: "high",
        remediation: `Remove \`network_mode: host\` from service ${service.name}; publish only the required ports bound to loopback and enforce DOCKER-USER firewall rules.`,
        rawEvidence: snippet(lines, service.networkModeLine),
        sourceTool: "redline-config-compose",
        commandArgv: ["redline-config-compose", "--file", normPath],
      });
    }

    for (const { value, line } of service.capAdd) {
      const name = value.toUpperCase().replace(/^CAP_/, "");
      if (!DANGEROUS_CAPABILITIES.has(name)) continue;
      drafts.push({
        attackClass: "config/compose-dangerous-cap",
        asset,
        location: `${normPath}:${line}`,
        payload: `service=${service.name} cap_add=${name}`,
        title: `Dangerous Linux capability ${name} added to service ${service.name}`,
        severity: "high",
        remediation: "Drop all capabilities with `cap_drop: [ALL]` and add back only the narrow ones the service needs.",
        rawEvidence: snippet(lines, line),
        sourceTool: "redline-config-compose",
        commandArgv: ["redline-config-compose", "--file", normPath],
      });
    }

    for (const { key, value, line } of service.environment) {
      if (secretState(key, value) !== "literal") continue;
      drafts.push({
        attackClass: "config/compose-hardcoded-secret",
        asset,
        location: `${normPath}:${line}`,
        payload: `service=${service.name} environment=${key}`,
        title: `Hardcoded secret ${key} in the environment of service ${service.name}`,
        severity: "high",
        remediation:
          "Remove the value from the compose file and rotate it. Pass it as a Docker secret or set it from a variable outside the repository.",
        rawEvidence: snippet(lines, line),
        sourceTool: "redline-config-compose",
        commandArgv: ["redline-config-compose", "--file", normPath],
      });
    }

    for (const vol of service.volumes) {
      if (vol.raw.includes("/var/run/docker.sock") || vol.raw.includes("/run/docker.sock")) {
        drafts.push({
          attackClass: "config/docker-socket-mount",
          asset,
          location: `${normPath}:${vol.line}`,
          payload: `service=${service.name} volume=${vol.raw}`,
          title: `Host Docker socket mounted into service ${service.name}`,
          severity: "critical",
          remediation: "Remove the host docker.sock mount; access to docker.sock grants root-equivalent control over the host.",
          rawEvidence: snippet(lines, vol.line),
          sourceTool: "redline-config-compose",
          commandArgv: ["redline-config-compose", "--file", normPath],
        });
      }
    }

    for (const vol of service.longVolumes) {
      const dockerSock =
        (vol.source ?? "").includes("/var/run/docker.sock") ||
        (vol.source ?? "").includes("/run/docker.sock") ||
        (vol.target ?? "").includes("/var/run/docker.sock") ||
        (vol.target ?? "").includes("/run/docker.sock");
      if (dockerSock) {
        drafts.push({
          attackClass: "config/docker-socket-mount",
          asset,
          location: `${normPath}:${vol.line}`,
          payload: `service=${service.name} long-syntax volume source=${vol.source ?? "?"} target=${vol.target ?? "?"}`,
          title: `Host Docker socket mounted into service ${service.name}`,
          severity: "critical",
          remediation: "Remove the host docker.sock mount; access to docker.sock grants root-equivalent control over the host.",
          rawEvidence: snippet(lines, vol.line),
          sourceTool: "redline-config-compose",
          commandArgv: ["redline-config-compose", "--file", normPath],
        });
      }
    }
  }

  const built = drafts.map((draft) => buildFindingAndEvidence(options, draft));
  const findings = built.map((b) => b.finding);
  const evidence = built.map((b) => b.evidence);

  // fail > no_data > pass: an unknown setting never hides a confirmed finding.
  const unchecked = [...unsupportedConstructs, ...interpolatedSettings];
  const confirmed = drafts.length - unconfirmed;
  const coverageStatus =
    services.length === 0 ? "no_data" : confirmed > 0 ? "fail" : unchecked.length > 0 ? "no_data" : findings.length > 0 ? "fail" : "pass";
  const detected = `detected ${findings.length} docker-compose exposure issue(s)`;
  const coverageReason =
    services.length === 0
      ? "docker-compose file contained no parseable services"
      : coverageStatus === "fail"
        ? unchecked.length > 0
          ? `${detected}; not fully checked: ${unchecked.join("; ")}`
          : detected
        : unsupportedConstructs.length > 0
          ? `compose file uses constructs the deterministic parser cannot evaluate: ${unchecked.join("; ")}`
          : unchecked.length > 0
            ? unchecked.join("; ")
            : null;

  const coverage = [
    buildCoverageEntry(
      options,
      `file:${normPath}`,
      coverageStatus,
      coverageReason,
      evidence[0]?.evidence_id ?? null,
      "redline-config-compose",
    ),
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
