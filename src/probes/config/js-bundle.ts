import type { Severity } from "../../contracts/index";
import { sanitizePreservingLines } from "./redact";
import { detectSecrets, type SecretHit, type SecretKind } from "./secret-detector";
import {
  buildCoverageEntry,
  buildFindingAndEvidence,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type FindingDraft,
} from "./types";

/** Severity of each kind of leak. Contact data in UI copy is not a credential. */
const SECRET_SEVERITY: Record<SecretKind, Severity> = {
  "private-key": "critical",
  token: "critical",
  "url-credentials": "critical",
  jwt: "high",
  header: "high",
  secret: "high",
};

function lineSnippet(lines: readonly string[], lineNumber: number): string {
  const start = Math.max(0, lineNumber - 2);
  const end = Math.min(lines.length, lineNumber + 1);
  return lines
    .slice(start, end)
    .map((line, i) => `${start + i + 1}: ${line.slice(0, 300)}`)
    .join("\n");
}

/** One-based line of every hit, found with a single pass over the file. */
function lineNumbers(content: string, hits: readonly SecretHit[]): Map<SecretHit, number> {
  const numbers = new Map<SecretHit, number>();
  let line = 1;
  let next = content.indexOf("\n");
  for (const hit of [...hits].sort((a, b) => a.index - b.index)) {
    while (next !== -1 && next < hit.index) {
      line += 1;
      next = content.indexOf("\n", next + 1);
    }
    numbers.set(hit, line);
  }
  return numbers;
}

/**
 * Audits a static JS bundle for embedded secrets. `detectSecrets` decides what
 * is a leak; the whole file is sanitized before any excerpt is cut from it.
 */
export function auditJsBundle(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const hits = detectSecrets(content);
  // The sanitizer stops a value at `&` and similar, so detected literals go first.
  const withoutLiterals = hits.reduce(
    (text, hit) => (hit.literal === null ? text : text.replaceAll(hit.literal, "[REDACTED:secret]")),
    content,
  );
  const lines = sanitizePreservingLines(withoutLiterals).split(/\r?\n/);
  const numbers = lineNumbers(content, hits);
  const drafts: FindingDraft[] = [];
  const seen = new Set<string>();

  for (const hit of hits) {
    const lineNumber = numbers.get(hit)!;
    const kind = hit.kind;
    if (seen.has(`${lineNumber}:${kind}`)) continue;
    seen.add(`${lineNumber}:${kind}`);
    drafts.push({
      attackClass: `config/js-bundle-secret-${kind}`,
      asset,
      location: `${normPath}:${lineNumber}`,
      payload: `marker=[REDACTED:${kind}] excerpt=${(lines[lineNumber - 1] ?? "").trim().slice(0, 160)}`,
      title: `Embedded secret (${kind}) detected in static JS bundle ${normPath}`,
      severity: SECRET_SEVERITY[kind],
      remediation:
        "Remove credentials, API keys, private keys, and tokens from client-side JavaScript bundles; rotate exposed credentials and keep secrets strictly server-side.",
      rawEvidence: lineSnippet(lines, lineNumber),
      sourceTool: "redline-config-js-bundle",
      commandArgv: ["redline-config-js-bundle", "--file", normPath],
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
      findings.length > 0 ? `detected ${findings.length} secret leak(s) in static JS bundle` : null,
      evidence[0]?.evidence_id ?? null,
      "redline-config-js-bundle",
    ),
  ];

  return deduplicateResult({ findings, evidence, coverage });
}
