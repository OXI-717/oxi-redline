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
  /**
   * What the rule does to unsolicited external ingress, in chain order:
   * `drop` denies it, `stop` lets it leave the chain, `jump` sends it to a
   * chain that is not evaluated, `unknown` cannot be decided, `next` goes on.
   */
  flow: "drop" | "stop" | "jump" | "unknown" | "next";
}

/** Runtime names, looked for outside comments and quoted strings only. */
const UNSUPPORTED_RUNTIME_PATTERN = /\b(rootless|podman|containerd|k8s-cni)\b/i;
const INTERNAL_INTERFACE = /^(?:docker|br[-+]|lo$|tailscale|wg\d|veth|virbr|cni)/i;
/** Targets that always continue with the next rule, as in `outpost-agent`. */
const CONTINUING_TARGETS = new Set([
  "LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TRACE", "AUDIT", "TCPMSS", "TOS", "DSCP", "CLASSIFY",
]);
const MATCH_ALL_ADDRESS = /^(?:0\.0\.0\.0\/0|::\/0)$/;

/** Removes a `#` comment that is not inside a quoted string. */
function stripComment(line: string): string {
  let quote = "";
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (quote !== "") {
      if (ch === "\\") i += 1;
      else if (ch === quote) quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]!))) {
      return line.slice(0, i);
    }
  }
  return line;
}

interface Match {
  /** A condition other than the inbound interface leaves some traffic unmatched. */
  narrowed: boolean;
  negated: boolean;
  /** `! -i <internal>`: matches all external ingress. */
  negatedInternalOnly: boolean;
  /** The inbound interface is one external traffic never arrives on. */
  internalOnly: boolean;
}

/** How a non-deny verdict affects unsolicited external ingress. */
function passingFlow(match: Match, effect: "stop" | "jump"): DockerUserRule["flow"] {
  if (match.negated) return match.negatedInternalOnly && !match.narrowed ? effect : "unknown";
  return match.narrowed || match.internalOnly ? "next" : effect;
}

interface IptablesRule {
  target: string;
  goto: boolean;
  /** No match conditions at all (comments do not count). */
  unconditional: boolean;
  /** Every condition is one that still covers all external ingress. */
  wide: boolean;
  match: Match;
}

function parseIptablesRule(body: string): IptablesRule {
  const tokens = body.match(/"(?:\\.|[^"\\])*"|'[^']*'|\S+/g) ?? [];
  let target = "";
  let goto = false;
  let unconditional = true;
  let wide = true;
  let narrowed = false;
  let internalOnly = false;
  const negations: boolean[] = [];
  let negate = false;
  for (let k = 0; k < tokens.length; k += 1) {
    const token = tokens[k]!;
    const value = tokens[k + 1] ?? "";
    if (token === "!") {
      negate = true;
      unconditional = false;
      wide = false;
      continue;
    }
    if (token === "-j" || token === "--jump" || token === "-g" || token === "--goto") {
      target = value;
      goto = token === "-g" || token === "--goto";
      k += 1;
    } else if (token === "--comment" || token === "--reject-with" || token === "--log-prefix" || token === "--log-level") {
      k += 1;
    } else if (token === "-m" || token === "--match") {
      // A match module other than `comment` may narrow even without options (`-m limit`).
      if (value !== "comment") {
        unconditional = false;
        wide = false;
        narrowed = true;
      }
      k += 1;
    } else if (token === "-i" || token === "--in-interface") {
      unconditional = false;
      const internal = value === "" || INTERNAL_INTERFACE.test(value);
      if (internal) wide = false;
      if (negate) negations.push(internal);
      else internalOnly = internal;
      k += 1;
    } else {
      const matchesAll =
        !negate &&
        (((token === "-s" || token === "--source" || token === "-d" || token === "--destination") &&
          MATCH_ALL_ADDRESS.test(value)) ||
          ((token === "-p" || token === "--protocol") && value === "all"));
      if (!matchesAll) {
        unconditional = false;
        wide = false;
        narrowed = true;
        if (negate) negations.push(false);
      }
      if (value !== "!" && !value.startsWith("-")) k += 1;
    }
    negate = false;
  }
  const negated = negations.length > 0;
  const negatedInternalOnly = negated && negations.every((internal) => internal);
  // A negated interface is not a narrowing match of its own kind.
  if (negatedInternalOnly && negations.length > 0) narrowed = false;
  return { target, goto, unconditional, wide, match: { narrowed, negated, negatedInternalOnly, internalOnly } };
}

function iptablesFlow(rule: IptablesRule): DockerUserRule["flow"] {
  if (rule.target === "") return "next";
  if (rule.goto || rule.target === "ACCEPT" || rule.target === "RETURN") return passingFlow(rule.match, "stop");
  if (rule.target === "DROP" || rule.target === "REJECT") return rule.wide ? "drop" : "next";
  return CONTINUING_TARGETS.has(rule.target) ? "next" : passingFlow(rule.match, "jump");
}

/** nftables statements that neither narrow a verdict nor decide it. */
const NFT_NEUTRAL_STATEMENTS = [
  /^counter(?:\s+packets\s+\d+\s+bytes\s+\d+)?(?=\s|$)/,
  /^log(?:\s+(?:prefix\s+"[^"]*"|level\s+\w+|group\s+\d+|flags\s+\w+))*(?=\s|$)/,
  /^comment\s+"[^"]*"/,
  /^ip6?\s+[sd]addr\s+(?:0\.0\.0\.0\/0|::\/0)(?=\s|$)/,
];
const NFT_VERDICT = /^(?:drop|return|accept|reject(?:\s+with\s+(?:tcp\s+reset|icmp(?:v6|x)?\s+(?:type\s+)?[\w-]+))?|(?:jump|goto)\s+[\w-]+)(?=\s|$)/;
const NFT_INPUT_INTERFACE = /^iif(?:name)?\s+(!=\s*)?(\{[^}]*\}|"[^"]*"|[^\s{}"!=]+)/;
const NFT_DROP_POLICY = /^(?:type\s+filter\s+hook\s+\w+\s+priority\s+[^;]+;\s*)?policy\s+drop$/;

/** The first verdict word outside quoted strings. */
function nftAction(text: string): DockerUserRule["action"] {
  const word = /\b(drop|reject|return|accept)\b/i.exec(text.replace(/"[^"]*"/g, '""'));
  return word ? (word[1]!.toUpperCase() as DockerUserRule["action"]) : "OTHER";
}

interface NftRule {
  action: DockerUserRule["action"];
  unconditional: boolean;
  wide: boolean;
  flow: DockerUserRule["flow"];
}

function parseNftRule(line: string): NftRule {
  let rest = line.replace(/\s*;\s*$/, "").trim();
  if (NFT_DROP_POLICY.test(rest)) return { action: "DROP", unconditional: true, wide: true, flow: "drop" };
  const bare = rest.replace(/"[^"]*"/g, '""');
  let action: DockerUserRule["action"] = "OTHER";
  let verdictWord = "";
  let unconditional = true;
  let wide = true;
  const match: Match = { narrowed: false, negated: false, negatedInternalOnly: false, internalOnly: false };
  while (rest.length > 0) {
    const neutral = NFT_NEUTRAL_STATEMENTS.map((re) => re.exec(rest)).find((m) => m !== null);
    const verdict = neutral ? null : NFT_VERDICT.exec(rest);
    if (verdict && verdictWord === "") {
      verdictWord = verdict[0].split(/\s+/)[0]!;
      action = nftAction(verdict[0]);
    }
    const consumed = neutral ?? verdict;
    if (consumed) {
      rest = rest.slice(consumed[0].length).trim();
      continue;
    }
    const iface = NFT_INPUT_INTERFACE.exec(rest);
    if (iface === null) {
      // Some other match: it narrows the rule. A verdict map or a negation can
      // still cover external ingress, so those are not decided here.
      const passing = /\b(?:accept|return|jump|goto)\b/.test(bare);
      const flow = /\bvmap\b/.test(bare) || (passing && bare.includes("!=")) ? "unknown" : "next";
      return { action: nftAction(line), unconditional: false, wide: false, flow };
    }
    unconditional = false;
    // `!= x` matches every OTHER interface: wide only when x is internal.
    const negated = iface[1] !== undefined;
    const names = iface[2]!.replace(/[{}"]/g, " ").split(/[\s,]+/).filter((name) => name.length > 0);
    if (names.length === 0 || names.some((name) => INTERNAL_INTERFACE.test(name) !== negated)) wide = false;
    const allInternal = names.length > 0 && names.every((name) => INTERNAL_INTERFACE.test(name));
    if (negated) {
      match.negated = true;
      match.negatedInternalOnly = allInternal;
    } else {
      match.internalOnly = allInternal;
    }
    rest = rest.slice(iface[0].length).trim();
  }
  let flow: DockerUserRule["flow"] = "next";
  if (verdictWord === "drop" || verdictWord === "reject") flow = wide ? "drop" : "next";
  else if (verdictWord === "jump") flow = passingFlow(match, "jump");
  else if (verdictWord !== "") flow = passingFlow(match, "stop");
  return { action, unconditional, wide, flow };
}

/** An `iptables` command or saved rule that names `DOCKER-USER`. */
const IPTABLES_COMMAND =
  /^(?:\[\d+:\d+\]\s*)?(?:sudo\s+)?(?:(ip6?tables)(?:-nft|-legacy)?\s+(?:-w\s+(?:\d+\s+)?)?(?:-t\s+filter\s+)?)?(-[A-Za-z]|--[a-z-]+)\s+DOCKER-USER\b\s*(.*)$/;

export function parseDockerUserRules(content: string): {
  chainPresent: boolean;
  unsupportedReason: string | null;
  /** IPv4 rules in the order the chain evaluates them. */
  rules: DockerUserRule[];
  /** Statements that change the chain in a way this parser cannot replay. */
  unevaluated: string[];
} {
  const lines = content.split(/\r?\n/).map((line) => stripComment(line).trim());
  const statements = lines.join("\n").replace(/"(?:\\.|[^"\\\n])*"|'[^'\n]*'/g, '""');
  if (UNSUPPORTED_RUNTIME_PATTERN.test(statements)) {
    return {
      chainPresent: false,
      unsupportedReason: "container runtime does not use host iptables DOCKER-USER chain (rootless/Podman/containerd)",
      rules: [],
      unevaluated: [],
    };
  }

  let chainPresent = false;
  let insideNftDockerUser = false;
  let nftFamily = "ip";
  let policyDrop: DockerUserRule | null = null;
  const rules: DockerUserRule[] = [];
  const unevaluated: string[] = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const trimmed = lines[idx]!;
    const line = idx + 1;
    if (trimmed === "") continue;

    // iptables-save, `iptables -S` or a script of iptables commands
    if (/^:DOCKER-USER\b/.test(trimmed)) {
      chainPresent = true;
      continue;
    }
    if (/^(?:sudo\s+)?iptables(?:-nft|-legacy)?\s+(?:-F|-X|--flush|--delete-chain)$/.test(trimmed)) {
      unevaluated.push(`chain flush at line ${line}`);
      continue;
    }
    const command = IPTABLES_COMMAND.exec(trimmed);
    if (command) {
      // IPv6 chains are reported separately and never satisfy the IPv4 check.
      if (command[1] === "ip6tables") continue;
      const operation = command[2]!;
      let body = command[3]!;
      if (operation === "-N" || operation === "--new-chain") {
        chainPresent = true;
        continue;
      }
      if (["-S", "-L", "-C", "-Z", "--list", "--list-rules", "--check", "--zero"].includes(operation)) continue;
      const insert = operation === "-I" || operation === "--insert";
      if (!insert && operation !== "-A" && operation !== "--append") {
        unevaluated.push(`unsupported chain operation at line ${line}`);
        continue;
      }
      chainPresent = true;
      let position: number | null = null;
      if (insert) {
        const numbered = /^(\d+)(?:\s+|$)/.exec(body);
        position = numbered ? Number(numbered[1]) : 1;
        if (numbered) body = body.slice(numbered[0].length);
      }
      const parsed = parseIptablesRule(body);
      const target = parsed.target;
      const rule: DockerUserRule = {
        line,
        raw: trimmed,
        action: target === "RETURN" || target === "DROP" || target === "REJECT" || target === "ACCEPT" ? target : "OTHER",
        isUnconditional: parsed.unconditional,
        isEstablished: /ESTABLISHED|RELATED/i.test(body),
        isPrivateSourceOrInternal:
          /-s\s+(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|100\.64\.)/.test(body) ||
          /-i\s+(docker0|br-[a-z0-9]+|lo|tailscale0|wg\d+)/i.test(body),
        isBroadIngressBlock: (target === "DROP" || target === "REJECT") && parsed.wide,
        flow: iptablesFlow(parsed),
      };
      if (position === null) rules.push(rule);
      else if (position >= 1 && position <= rules.length + 1) rules.splice(position - 1, 0, rule);
      else unevaluated.push(`insert position outside the chain at line ${line}`);
      continue;
    }

    // nftables `table <family> <name> { chain DOCKER-USER { ... } }`
    const table = /^table\s+(ip6|ip|inet|arp|bridge|netdev)\b/.exec(trimmed);
    if (table) {
      nftFamily = table[1]!;
      continue;
    }
    if (/^chain\s+DOCKER-USER\b/i.test(trimmed)) {
      insideNftDockerUser = true;
      if (nftFamily === "ip" || nftFamily === "inet") chainPresent = true;
      continue;
    }

    if (insideNftDockerUser) {
      if (trimmed === "}") {
        insideNftDockerUser = false;
        continue;
      }
      if (nftFamily !== "ip" && nftFamily !== "inet") continue;
      const parsed = parseNftRule(trimmed);
      const action = parsed.action;
      const rule: DockerUserRule = {
        line,
        raw: trimmed,
        action,
        isUnconditional: parsed.unconditional && action !== "OTHER",
        isEstablished: /ct\s+state\s+.*(established|related)/i.test(trimmed),
        isPrivateSourceOrInternal:
          /(ip\s+saddr\s+\{?\s*(10\.|172\.16\.|192\.168\.|127\.))|(iifname\s+"?(docker0|br-|lo|wg))/.test(trimmed),
        isBroadIngressBlock: (action === "DROP" || action === "REJECT") && parsed.wide,
        flow: parsed.flow,
      };
      // A chain policy decides only what no rule decided.
      if (NFT_DROP_POLICY.test(trimmed.replace(/\s*;\s*$/, ""))) policyDrop = rule;
      else rules.push(rule);
    }
  }

  if (policyDrop !== null) rules.push(policyDrop);
  return { chainPresent, unsupportedReason: null, rules, unevaluated };
}

export function auditDockerUserRules(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const parsed = parseDockerUserRules(content);
  const evidenceText = sanitizePreservingLines(content).slice(0, 4096);
  const coverageEntry = (ref: string, status: "pass" | "fail" | "no_data", reason: string | null, evidenceId: string | null) =>
    buildCoverageEntry(options, ref, status, reason, evidenceId, "redline-config-docker-user");
  const ipv6 = coverageEntry(
    `file:${normPath}#ipv6`,
    "no_data",
    "IPv6 (ip6tables) DOCKER-USER rules are not evaluated by this check",
    null,
  );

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
      rawEvidence: evidenceText || "(empty ruleset)",
      sourceTool: "redline-config-docker-user",
      commandArgv: ["redline-config-docker-user", "--file", normPath],
    });
    return {
      findings: [finding],
      evidence: [evidence],
      coverage: [
        coverageEntry(`file:${normPath}`, "fail", "DOCKER-USER chain is missing from firewall snapshot", evidence.evidence_id),
        ipv6,
      ],
    };
  }

  const drafts: FindingDraft[] = [];

  // Rules apply in chain order: the first one that denies external ingress or
  // lets it leave the chain decides. Only a WIDE DROP/REJECT counts as a deny:
  // dropping a single address or port leaves every other source able to reach
  // the published container ports.
  let dropped = false;
  let examined = true;
  let shadow: DockerUserRule | undefined;
  for (const rule of parsed.rules) {
    if (rule.flow === "drop") dropped = true;
    else if (rule.flow === "stop") shadow = rule;
    else if (rule.flow === "jump" || rule.flow === "unknown") examined = false;
    if (dropped || shadow !== undefined) break;
  }

  if (!dropped) {
    const anchorLine = shadow?.line ?? parsed.rules[0]?.line ?? 1;
    drafts.push({
      attackClass: "config/docker-user-open-return",
      asset,
      location: `${normPath}:${anchorLine}`,
      payload: "DOCKER-USER returns all traffic without DROP/REJECT rule for untrusted ingress",
      title: "DOCKER-USER chain allows all external ingress to published Docker ports (ufw bypass)",
      severity: "high",
      remediation:
        "Insert explicit DROP or REJECT rules for untrusted external interfaces (e.g., `-A DOCKER-USER -i eth0 -j DROP`) before the trailing `-A DOCKER-USER -j RETURN`, after allowing ESTABLISHED,RELATED and trusted source CIDRs.",
      rawEvidence: evidenceText,
      sourceTool: "redline-config-docker-user",
      commandArgv: ["redline-config-docker-user", "--file", normPath],
    });
  }

  const built = drafts.map((draft) => buildFindingAndEvidence(options, draft));
  const findings = built.map((b) => b.finding);
  const evidence = built.map((b) => b.evidence);

  const undecided = dropped && (!examined || parsed.unevaluated.length > 0);
  const coverage = [
    findings.length > 0
      ? coverageEntry(`file:${normPath}`, "fail", "DOCKER-USER chain does not block unsolicited external ingress", evidence[0]!.evidence_id)
      : undecided
        ? coverageEntry(
            `file:${normPath}`,
            "no_data",
            ["DOCKER-USER chain could not be fully evaluated (jump to another chain or unsupported statement)", ...parsed.unevaluated].join("; "),
            null,
          )
        : coverageEntry(`file:${normPath}`, "pass", null, null),
    ipv6,
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
