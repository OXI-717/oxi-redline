import { sanitizeBeforeHash, type Severity } from "../../contracts/index";
import {
  buildCoverageEntry,
  buildFindingAndEvidence,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type FindingDraft,
} from "./types";

const REDACTION_MARKER_PATTERN = /\[REDACTED:([a-z0-9-]+)\]/g;

/**
 * Only secret-bearing redaction markers trigger JS bundle leak findings.
 * Benign contact emails or phone numbers in UI copy are not treated as leaked credentials.
 */
const SECRET_MARKER_SEVERITY: Record<string, Severity> = {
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
  // Always sanitize before returning any excerpt.
  return lines
    .slice(start, end)
    .map((line, i) => `${start + i + 1}: ${sanitizeBeforeHash(line).slice(0, 300)}`)
    .join("\n");
}

/**
 * Audits a static JS bundle for embedded secrets by delegating exclusively to the
 * canonical sanitizer rules in `src/contracts/sanitize.ts`. Every finding and
 * evidence slice is sanitized before creation, hashing, or storage.
 */
export function auditJsBundle(
  filePath: string,
  content: string,
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const normPath = normalizeAssetPath(filePath);
  const asset = options.asset ?? normPath;
  const lines = content.split(/\r?\n/);
  const drafts: FindingDraft[] = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx]!;
    const sanitizedLine = sanitizeBeforeHash(rawLine);
    if (sanitizedLine === rawLine) continue;

    // Identify only markers newly introduced by sanitizing this line.
    const existingMarkers = new Set(Array.from(rawLine.matchAll(REDACTION_MARKER_PATTERN), (m) => m[0]));
    const newMarkerKinds = new Set<string>();
    for (const match of sanitizedLine.matchAll(REDACTION_MARKER_PATTERN)) {
      if (!existingMarkers.has(match[0])) {
        const kind = match[1]!;
        if (kind in SECRET_MARKER_SEVERITY) {
          newMarkerKinds.add(kind);
        }
      }
    }

    for (const kind of newMarkerKinds) {
      const severity = SECRET_MARKER_SEVERITY[kind]!;
      const lineNumber = idx + 1;
      drafts.push({
        attackClass: `config/js-bundle-secret-${kind}`,
        asset,
        location: `${normPath}:${lineNumber}`,
        payload: `marker=[REDACTED:${kind}] excerpt=${sanitizedLine.trim().slice(0, 160)}`,
        title: `Embedded secret (${kind}) detected in static JS bundle ${normPath}`,
        severity,
        remediation:
          "Remove credentials, API keys, private keys, and tokens from client-side JavaScript bundles; rotate exposed credentials and keep secrets strictly server-side.",
        rawEvidence: lineSnippet(lines, lineNumber),
        sourceTool: "redline-config-js-bundle",
        commandArgv: ["redline-config-js-bundle", "--file", normPath],
      });
    }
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
