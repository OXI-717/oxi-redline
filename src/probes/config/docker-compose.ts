import {
  buildCoverageEntry,
  buildFindingAndEvidence,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type FindingDraft,
} from "./types";

export interface ComposePortBinding {
  raw: string;
  hostIp: string | null;
  hostPort: number | null;
  containerPort: number | null;
  line: number;
}

export interface ComposeService {
  name: string;
  line: number;
  image: string | null;
  privileged: boolean;
  privilegedLine: number | null;
  networkMode: string | null;
  networkModeLine: number | null;
  ports: ComposePortBinding[];
  volumes: { raw: string; line: number }[];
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

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "[::1]", "localhost"]);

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

function parsePortShortSyntax(rawValue: string, line: number): ComposePortBinding {
  const cleaned = unquote(rawValue).replace(/\/(tcp|udp|sctp)$/i, "");
  // IPv6 host_ip form: [::1]:5432:5432 or [::]:5432:5432
  const ipv6Match = /^(\[[^\]]+\]):(\d+):(\d+)$/.exec(cleaned);
  if (ipv6Match) {
    return {
      raw: rawValue,
      hostIp: ipv6Match[1]!,
      hostPort: Number(ipv6Match[2]),
      containerPort: Number(ipv6Match[3]),
      line,
    };
  }
  // Wildcard IPv6 :::5432:5432
  const wildcardV6 = /^:::(\d+):(\d+)$/.exec(cleaned);
  if (wildcardV6) {
    return {
      raw: rawValue,
      hostIp: "::",
      hostPort: Number(wildcardV6[1]),
      containerPort: Number(wildcardV6[2]),
      line,
    };
  }
  const parts = cleaned.split(":");
  if (parts.length === 3) {
    const hostPort = Number(parts[1]!.split("-")[0]);
    const containerPort = Number(parts[2]!.split("-")[0]);
    return {
      raw: rawValue,
      hostIp: parts[0]! || "0.0.0.0",
      hostPort: Number.isFinite(hostPort) ? hostPort : null,
      containerPort: Number.isFinite(containerPort) ? containerPort : null,
      line,
    };
  }
  if (parts.length === 2) {
    const hostPort = Number(parts[0]!.split("-")[0]);
    const containerPort = Number(parts[1]!.split("-")[0]);
    return {
      raw: rawValue,
      hostIp: null, // Docker defaults unspecified host_ip to 0.0.0.0 (and ::)
      hostPort: Number.isFinite(hostPort) ? hostPort : null,
      containerPort: Number.isFinite(containerPort) ? containerPort : null,
      line,
    };
  }
  const singlePort = Number(cleaned.split("-")[0]);
  return {
    raw: rawValue,
    hostIp: null,
    hostPort: Number.isFinite(singlePort) ? singlePort : null,
    containerPort: Number.isFinite(singlePort) ? singlePort : null,
    line,
  };
}

export function parseDockerCompose(content: string): ComposeService[] {
  const lines = content.split(/\r?\n/);
  const services: ComposeService[] = [];

  let inServices = false;
  let servicesIndent = -1;
  let currentService: ComposeService | null = null;
  let serviceIndent = -1;
  let activeListKey: "ports" | "volumes" | null = null;
  let activeListIndent = -1;
  let currentLongPort: { hostIp: string | null; hostPort: number | null; containerPort: number | null; line: number } | null =
    null;

  const flushLongPort = () => {
    if (currentService && currentLongPort) {
      currentService.ports.push({
        raw: `${currentLongPort.hostIp ?? "0.0.0.0"}:${currentLongPort.hostPort ?? "?"}:${currentLongPort.containerPort ?? "?"}`,
        hostIp: currentLongPort.hostIp,
        hostPort: currentLongPort.hostPort,
        containerPort: currentLongPort.containerPort,
        line: currentLongPort.line,
      });
      currentLongPort = null;
    }
  };

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx]!;
    const stripped = stripYamlComment(rawLine);
    if (stripped.trim() === "") continue;

    const indent = stripped.search(/\S/);
    const trimmed = stripped.trim();
    const lineNum = idx + 1;

    if (!inServices) {
      if (indent === 0 && /^services\s*:/.test(trimmed)) {
        inServices = true;
        servicesIndent = indent;
      }
      continue;
    }

    if (indent <= servicesIndent && !trimmed.startsWith("-")) {
      flushLongPort();
      inServices = false;
      currentService = null;
      activeListKey = null;
      continue;
    }

    if (serviceIndent === -1 || indent === serviceIndent) {
      const svcMatch = /^([A-Za-z0-9._-]+)\s*:\s*$/.exec(trimmed);
      if (svcMatch && indent > servicesIndent) {
        flushLongPort();
        serviceIndent = indent;
        activeListKey = null;
        currentService = {
          name: svcMatch[1]!,
          line: lineNum,
          image: null,
          privileged: false,
          privilegedLine: null,
          networkMode: null,
          networkModeLine: null,
          ports: [],
          volumes: [],
        };
        services.push(currentService);
        continue;
      }
    }

    if (!currentService) continue;

    // Property directly under service
    if (indent > serviceIndent && activeListKey !== null && indent <= activeListIndent && !trimmed.startsWith("-")) {
      flushLongPort();
      activeListKey = null;
    }

    if (activeListKey === "ports" && indent >= activeListIndent) {
      if (trimmed.startsWith("-")) {
        flushLongPort();
        const item = trimmed.slice(1).trim();
        const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(item);
        if (kvMatch && ["target", "published", "host_ip", "protocol", "mode"].includes(kvMatch[1]!)) {
          currentLongPort = { hostIp: null, hostPort: null, containerPort: null, line: lineNum };
          applyLongPortField(currentLongPort, kvMatch[1]!, kvMatch[2]!);
        } else if (item.length > 0) {
          currentService.ports.push(parsePortShortSyntax(item, lineNum));
        }
        continue;
      }
      if (currentLongPort) {
        const kvMatch = /^([a-z_]+)\s*:\s*(.+)$/.exec(trimmed);
        if (kvMatch) {
          applyLongPortField(currentLongPort, kvMatch[1]!, kvMatch[2]!);
          continue;
        }
      }
    }

    if (activeListKey === "volumes" && indent >= activeListIndent && trimmed.startsWith("-")) {
      const item = unquote(trimmed.slice(1).trim());
      if (item.length > 0) {
        currentService.volumes.push({ raw: item, line: lineNum });
      }
      continue;
    }

    const propMatch = /^([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
    if (propMatch) {
      const key = propMatch[1]!;
      const val = unquote(propMatch[2]!);
      if (key === "ports") {
        flushLongPort();
        activeListKey = "ports";
        activeListIndent = indent;
        // Inline YAML array: ports: ["5432:5432"]
        if (val.startsWith("[") && val.endsWith("]")) {
          const inner = val.slice(1, -1).split(",").map((s) => s.trim()).filter(Boolean);
          for (const entry of inner) {
            currentService.ports.push(parsePortShortSyntax(entry, lineNum));
          }
          activeListKey = null;
        }
      } else if (key === "volumes") {
        flushLongPort();
        activeListKey = "volumes";
        activeListIndent = indent;
      } else if (key === "image") {
        currentService.image = val;
      } else if (key === "privileged") {
        currentService.privileged = val.toLowerCase() === "true";
        currentService.privilegedLine = lineNum;
      } else if (key === "network_mode") {
        currentService.networkMode = val;
        currentService.networkModeLine = lineNum;
      } else {
        activeListKey = null;
      }
    }
  }

  flushLongPort();
  return services;
}

function applyLongPortField(
  port: { hostIp: string | null; hostPort: number | null; containerPort: number | null },
  key: string,
  rawVal: string,
): void {
  const val = unquote(rawVal);
  if (key === "host_ip") {
    port.hostIp = val;
  } else if (key === "published") {
    const parsed = Number(val.split("-")[0]);
    if (Number.isFinite(parsed)) port.hostPort = parsed;
  } else if (key === "target") {
    const parsed = Number(val.split("-")[0]);
    if (Number.isFinite(parsed)) port.containerPort = parsed;
  }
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
  const lines = content.split(/\r?\n/);
  const services = parseDockerCompose(content);
  const drafts: FindingDraft[] = [];

  for (const service of services) {
    for (const binding of service.ports) {
      const port = binding.containerPort ?? binding.hostPort;
      if (port === null) continue;
      const dbName = SENSITIVE_DB_PORTS.get(port);
      if (dbName && isWildcardOrPublicHostIp(binding.hostIp) && !isPrivateNonLoopbackIp(binding.hostIp)) {
        const effectiveHost = binding.hostIp ?? "0.0.0.0";
        drafts.push({
          attackClass: "config/docker-port-ufw-bypass",
          asset,
          location: `${normPath}:${binding.line}`,
          payload: `service=${service.name} binding=${effectiveHost}:${binding.hostPort ?? port}->${port} (${dbName})`,
          title: `Database port ${port} (${dbName}) published on ${effectiveHost} in service ${service.name} (bypasses ufw)`,
          severity: "critical",
          remediation: `Bind ${service.name} port ${port} strictly to loopback (e.g., "127.0.0.1:${binding.hostPort ?? port}:${port}") or remove host port publication and use an internal Docker network, and enforce DOCKER-USER firewall rules.`,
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
  }

  const built = drafts.map((draft) => buildFindingAndEvidence(options, draft));
  const findings = built.map((b) => b.finding);
  const evidence = built.map((b) => b.evidence);

  const coverage = [
    buildCoverageEntry(
      options,
      `file:${normPath}`,
      services.length === 0 ? "no_data" : findings.length > 0 ? "fail" : "pass",
      services.length === 0
        ? "docker-compose file contained no parseable services"
        : findings.length > 0
          ? `detected ${findings.length} docker-compose exposure issue(s)`
          : null,
      evidence[0]?.evidence_id ?? null,
      "redline-config-compose",
    ),
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
