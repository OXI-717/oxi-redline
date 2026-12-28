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
   * True only for a WIDE DROP/REJECT of external ingress: not scoped to a
   * specific source or destination address, protocol, port, or connection
   * state, and not on an internal interface. Dropping one attacker IP, one
   * port, one protocol, or only INVALID-state packets leaves the rest of
   * unsolicited external ingress to published container ports open.
   */
  isBroadIngressBlock: boolean;
}

const UNSUPPORTED_RUNTIME_PATTERN = /\b(rootless|podman|containerd|k8s-cni|no\s+DOCKER-USER\s+chain\s+\(rootless\))/i;
const IPTABLES_PORT_RESTRICTION = /(?:^|\s)(?:--dports?|--sports?)\b/i;
const IPTABLES_SOURCE_RESTRICTION = /(?:^|\s)(?:-s|--source|--src)\b/i;
const IPTABLES_DESTINATION_RESTRICTION = /(?:^|\s)(?:-d|--destination|--dst)\b/i;
const IPTABLES_PROTOCOL_RESTRICTION = /(?:^|\s)(?:-p|--protocol)\b/i;
const IPTABLES_STATE_RESTRICTION = /(?:^|\s)--ctstate\b|(?:^|\s)-m\s+conntrack\b/i;
const NFT_PORT_RESTRICTION = /\b(?:tcp|udp|th|sctp)\s+(?:dport|sport)\b/i;
const NFT_SOURCE_RESTRICTION = /\b(?:ip|ip6)\s+saddr\b/i;
const NFT_DESTINATION_RESTRICTION = /\b(?:ip|ip6)\s+daddr\b/i;
const NFT_PROTOCOL_RESTRICTION = /\bmeta\s+l4proto\b/i;
const NFT_STATE_RESTRICTION = /\bct\s+state\b/i;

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
      const targetMatch = /-j\s+([A-Za-z0-9_-]+)/.exec(body);
      const target = (targetMatch?.[1] ?? "OTHER").toUpperCase();
      const action: DockerUserRule["action"] =
        target === "RETURN" || target === "DROP" || target === "REJECT" || target === "ACCEPT" ? target : "OTHER";
      const withoutTarget = body.replace(/-j\s+[A-Za-z0-9_-]+/, "").trim();
      const isUnconditional = withoutTarget === "" || /^--comment\b/.test(withoutTarget);
      const isEstablished = /ESTABLISHED|RELATED/i.test(body);
      const isPrivateSourceOrInternal =
        /-s\s+(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|100\.64\.)/.test(body) ||
        /-i\s+(docker0|br-[a-z0-9]+|lo|tailscale0|wg\d+)/i.test(body);
      const isBroadIngressBlock =
        (action === "DROP" || action === "REJECT") &&
        !isPrivateSourceOrInternal &&
        !IPTABLES_PORT_RESTRICTION.test(body) &&
        !IPTABLES_SOURCE_RESTRICTION.test(body) &&
        !IPTABLES_DESTINATION_RESTRICTION.test(body) &&
        !IPTABLES_PROTOCOL_RESTRICTION.test(body) &&
        !IPTABLES_STATE_RESTRICTION.test(body);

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
      const lower = trimmed.toLowerCase();
      let action: DockerUserRule["action"] = "OTHER";
      if (/\bdrop\b/.test(lower)) action = "DROP";
      else if (/\breject\b/.test(lower)) action = "REJECT";
      else if (/\breturn\b/.test(lower)) action = "RETURN";
      else if (/\baccept\b/.test(lower)) action = "ACCEPT";

      const isUnconditional = /^(drop|reject|return|accept)\s*;?$/.test(lower);
      const isEstablished = /ct\s+state\s+.*(established|related)/i.test(trimmed);
      const isPrivateSourceOrInternal =
        /(ip\s+saddr\s+\{?\s*(10\.|172\.16\.|192\.168\.|127\.))|(iifname\s+"?(docker0|br-|lo|wg))/.test(trimmed);
      const isBroadIngressBlock =
        (action === "DROP" || action === "REJECT") &&
        !isPrivateSourceOrInternal &&
        !NFT_PORT_RESTRICTION.test(trimmed) &&
        !NFT_SOURCE_RESTRICTION.test(trimmed) &&
        !NFT_DESTINATION_RESTRICTION.test(trimmed) &&
        !NFT_PROTOCOL_RESTRICTION.test(trimmed) &&
        !NFT_STATE_RESTRICTION.test(trimmed);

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
