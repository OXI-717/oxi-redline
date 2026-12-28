import {
  buildCoverageEntry,
  buildFindingAndEvidence,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type FindingDraft,
} from "./types";

export interface DockerUserRule {
  line: number;
  raw: string;
  action: "RETURN" | "DROP" | "REJECT" | "ACCEPT" | "OTHER";
  isUnconditional: boolean;
  isEstablished: boolean;
  isPrivateSourceOrInternal: boolean;
  /**
   * True only for a WIDE DROP/REJECT of external ingress: every condition on the
   * rule is on an explicit allowlist (an external inbound interface, plus
   * counters, logging and comments). Any other match — address, port, protocol,
   * state, set, mark, rate limit, or one this parser does not know — may leave
   * the rest of unsolicited external ingress open.
   */
  isBroadIngressBlock: boolean;
}

const UNSUPPORTED_RUNTIME_PATTERN = /\b(rootless|podman|containerd|k8s-cni|no\s+DOCKER-USER\s+chain\s+\(rootless\))/i;
const INTERNAL_INTERFACE = /^(?:docker|br[-+]|lo$|tailscale|wg\d|veth|virbr|cni)/i;

interface IptablesRule {
  target: string;
  /** No match conditions at all (comments do not count). */
  unconditional: boolean;
  /** Every condition is one that still covers all external ingress. */
  wide: boolean;
}

function parseIptablesRule(body: string): IptablesRule {
  const tokens = body.match(/"(?:\\.|[^"\\])*"|'[^']*'|\S+/g) ?? [];
  let target = "OTHER";
  let unconditional = true;
  let wide = true;
  for (let k = 0; k < tokens.length; k += 1) {
    const token = tokens[k]!;
    const value = tokens[k + 1] ?? "";
    if (token === "-j" || token === "--jump") {
      target = value.toUpperCase();
      k += 1;
    } else if (token === "--comment" || token === "--reject-with") {
      k += 1;
    } else if ((token === "-m" || token === "--match") && value === "comment") {
      k += 1;
    } else if (token === "-i" || token === "--in-interface") {
      unconditional = false;
      if (value === "" || INTERNAL_INTERFACE.test(value)) wide = false;
      k += 1;
    } else {
      unconditional = false;
      wide = false;
    }
  }
  return { target, unconditional, wide };
}

/** nftables statements that neither narrow a verdict nor decide it. */
const NFT_NEUTRAL_STATEMENTS = [
  /^counter(?:\s+packets\s+\d+\s+bytes\s+\d+)?(?=\s|$)/,
  /^log(?:\s+(?:prefix\s+"[^"]*"|level\s+\w+|group\s+\d+|flags\s+\w+))*(?=\s|$)/,
  /^comment\s+"[^"]*"/,
];
const NFT_VERDICT = /^(?:drop|return|accept|reject(?:\s+with\s+(?:tcp\s+reset|icmp(?:v6|x)?\s+(?:type\s+)?[\w-]+))?)(?=\s|$)/;
const NFT_INPUT_INTERFACE = /^iif(?:name)?\s+(!=\s*)?(\{[^}]*\}|"[^"]*"|[^\s{}"!=]+)/;
const NFT_DROP_POLICY = /^(?:type\s+filter\s+hook\s+\w+\s+priority\s+[^;]+;\s*)?policy\s+drop$/;

/** The first verdict word outside quoted strings. */
function nftAction(text: string): DockerUserRule["action"] {
  const word = /\b(drop|reject|return|accept)\b/i.exec(text.replace(/"[^"]*"/g, '""'));
  return word ? (word[1]!.toUpperCase() as DockerUserRule["action"]) : "OTHER";
}

function parseNftRule(line: string): { action: DockerUserRule["action"]; unconditional: boolean; wide: boolean } {
  let rest = line.replace(/\s#[^"]*$/, "").replace(/\s*;\s*$/, "").trim();
  if (NFT_DROP_POLICY.test(rest)) return { action: "DROP", unconditional: true, wide: true };
  let action: DockerUserRule["action"] = "OTHER";
  let unconditional = true;
  let wide = true;
  while (rest.length > 0) {
    const neutral = NFT_NEUTRAL_STATEMENTS.map((re) => re.exec(rest)).find((m) => m !== null);
    const verdict = neutral ? null : NFT_VERDICT.exec(rest);
    if (verdict && action === "OTHER") action = nftAction(verdict[0]);
    const consumed = neutral ?? verdict;
    if (consumed) {
      rest = rest.slice(consumed[0].length).trim();
      continue;
    }
    const iface = NFT_INPUT_INTERFACE.exec(rest);
    if (iface === null) return { action: nftAction(line), unconditional: false, wide: false };
    unconditional = false;
    // `!= x` matches every OTHER interface: wide only when x is internal.
    const negated = iface[1] !== undefined;
    const names = iface[2]!.replace(/[{}"]/g, " ").split(/[\s,]+/).filter((name) => name.length > 0);
    if (names.length === 0 || names.some((name) => INTERNAL_INTERFACE.test(name) !== negated)) wide = false;
    rest = rest.slice(iface[0].length).trim();
  }
  return { action, unconditional, wide };
}

export function parseDockerUserRules(content: string): {
  chainPresent: boolean;
  unsupportedReason: string | null;
  rules: DockerUserRule[];
} {
  if (UNSUPPORTED_RUNTIME_PATTERN.test(content)) {
    return {
      chainPresent: false,
      unsupportedReason: "container runtime does not use host iptables DOCKER-USER chain (rootless/Podman/containerd)",
      rules: [],
    };
  }

  const lines = content.split(/\r?\n/);
  let chainPresent = false;
  let insideNftDockerUser = false;
  const rules: DockerUserRule[] = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const trimmed = lines[idx]!.trim();
    const line = idx + 1;
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    // iptables-save / iptables -S format
    if (/^-N\s+DOCKER-USER\b/.test(trimmed) || /^:DOCKER-USER\b/.test(trimmed)) {
      chainPresent = true;
      continue;
    }

    if (/^-A\s+DOCKER-USER\b/.test(trimmed)) {
      chainPresent = true;
      const body = trimmed.replace(/^-A\s+DOCKER-USER\s*/, "");
      const rule = parseIptablesRule(body);
      const target = rule.target;
      const action: DockerUserRule["action"] =
        target === "RETURN" || target === "DROP" || target === "REJECT" || target === "ACCEPT" ? target : "OTHER";
      const isUnconditional = rule.unconditional;
      const isEstablished = /ESTABLISHED|RELATED/i.test(body);
      const isPrivateSourceOrInternal =
        /-s\s+(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|100\.64\.)/.test(body) ||
        /-i\s+(docker0|br-[a-z0-9]+|lo|tailscale0|wg\d+)/i.test(body);
      const isBroadIngressBlock = (action === "DROP" || action === "REJECT") && rule.wide;

      rules.push({ line, raw: trimmed, action, isUnconditional, isEstablished, isPrivateSourceOrInternal, isBroadIngressBlock });
      continue;
    }

    // nftables chain DOCKER-USER { ... }
    if (/^chain\s+DOCKER-USER\b/i.test(trimmed)) {
      chainPresent = true;
      insideNftDockerUser = true;
      continue;
    }

    if (insideNftDockerUser) {
      if (trimmed === "}") {
        insideNftDockerUser = false;
        continue;
      }
      const rule = parseNftRule(trimmed);
      const action = rule.action;
      const isUnconditional = rule.unconditional && action !== "OTHER";
      const isEstablished = /ct\s+state\s+.*(established|related)/i.test(trimmed);
      const isPrivateSourceOrInternal =
        /(ip\s+saddr\s+\{?\s*(10\.|172\.16\.|192\.168\.|127\.))|(iifname\s+"?(docker0|br-|lo|wg))/.test(trimmed);
      const isBroadIngressBlock = (action === "DROP" || action === "REJECT") && rule.wide;

      rules.push({ line, raw: trimmed, action, isUnconditional, isEstablished, isPrivateSourceOrInternal, isBroadIngressBlock });
    }
  }

  return { chainPresent, unsupportedReason: null, rules };
}

export function auditDockerUserRules(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const parsed = parseDockerUserRules(content);

  if (parsed.unsupportedReason !== null) {
    return {
      findings: [],
      evidence: [],
      coverage: [
        buildCoverageEntry(
          options,
          `file:${normPath}`,
          "not_supported",
          parsed.unsupportedReason,
          null,
          "redline-config-docker-user",
        ),
      ],
    };
  }

  if (!parsed.chainPresent) {
    const { finding, evidence } = buildFindingAndEvidence(options, {
      attackClass: "config/docker-user-missing",
      asset,
      location: `${normPath}:1`,
      payload: "DOCKER-USER chain absent from firewall ruleset",
      title: "Missing DOCKER-USER firewall chain (published Docker ports bypass ufw)",
      severity: "high",
      remediation:
        "Configure persistent iptables/nftables DOCKER-USER rules that permit established connections and trusted networks, and DROP unsolicited external ingress to published container ports.",
      rawEvidence: content.slice(0, 4096) || "(empty ruleset)",
      sourceTool: "redline-config-docker-user",
      commandArgv: ["redline-config-docker-user", "--file", normPath],
    });
    return {
      findings: [finding],
      evidence: [evidence],
      coverage: [
        buildCoverageEntry(
          options,
          `file:${normPath}`,
          "fail",
          "DOCKER-USER chain is missing from firewall snapshot",
          evidence.evidence_id,
          "redline-config-docker-user",
        ),
      ],
    };
  }

  const drafts: FindingDraft[] = [];

  // Find the first unconditional RETURN and evaluate the rules before it.
  const firstUnconditionalReturnIdx = parsed.rules.findIndex((r) => r.action === "RETURN" && r.isUnconditional);
  const effectiveRules =
    firstUnconditionalReturnIdx === -1 ? parsed.rules : parsed.rules.slice(0, firstUnconditionalReturnIdx);

  // Only a WIDE DROP/REJECT (no source/port scoping, external or any
  // interface) counts as blocking unsolicited external ingress. A rule that
  // drops a single IP or a single port leaves every other external source
  // able to reach the published container ports.
  const hasIngressBlockBeforeReturn = effectiveRules.some((r) => r.isBroadIngressBlock);

  if (!hasIngressBlockBeforeReturn) {
    const anchorLine =
      firstUnconditionalReturnIdx !== -1
        ? parsed.rules[firstUnconditionalReturnIdx]!.line
        : parsed.rules[0]?.line ?? 1;
    drafts.push({
      attackClass: "config/docker-user-open-return",
      asset,
      location: `${normPath}:${anchorLine}`,
      payload: "DOCKER-USER returns all traffic without DROP/REJECT rule for untrusted ingress",
      title: "DOCKER-USER chain allows all external ingress to published Docker ports (ufw bypass)",
      severity: "high",
      remediation:
        "Insert explicit DROP or REJECT rules for untrusted external interfaces (e.g., `-A DOCKER-USER -i eth0 -j DROP`) before the trailing `-A DOCKER-USER -j RETURN`, after allowing ESTABLISHED,RELATED and trusted source CIDRs.",
      rawEvidence: content.slice(0, 4096),
      sourceTool: "redline-config-docker-user",
      commandArgv: ["redline-config-docker-user", "--file", normPath],
    });
  }

  const built = drafts.map((draft) => buildFindingAndEvidence(options, draft));
  const findings = built.map((b) => b.finding);
  const evidence = built.map((b) => b.evidence);

  const coverage = [
    buildCoverageEntry(
      options,
      `file:${normPath}`,
      findings.length > 0 ? "fail" : "pass",
      findings.length > 0 ? "DOCKER-USER chain does not block unsolicited external ingress" : null,
      evidence[0]?.evidence_id ?? null,
      "redline-config-docker-user",
    ),
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
