import { nowUtc, parseJson, parseUtc, sanitizeField, type Finding } from "../contracts/index";
import type { AuditBaseline, BaselineDiff, BaselineEntry } from "./types";

/**
 * Parses an incremental audit baseline strictly through `parseJson` (never bare `JSON.parse`).
 */
export function parseAuditBaseline(rawJson: string): AuditBaseline {
  const doc = parseJson(rawJson);
  if (typeof doc !== "object" || doc === null) {
    throw new Error("audit baseline must be a JSON object");
  }
  const obj = doc as Record<string, unknown>;
  if (obj.schema_version !== "1.0.0") {
    throw new Error("unsupported audit baseline schema_version");
  }
  if (!Array.isArray(obj.entries)) {
    throw new Error("audit baseline entries must be an array");
  }

  const entries: BaselineEntry[] = [];
  for (const item of obj.entries as unknown[]) {
    if (typeof item !== "object" || item === null) continue;
    const rec = item as Record<string, unknown>;
    if (typeof rec.dedup_key !== "string" || typeof rec.finding_id !== "string") {
      throw new Error("baseline entry must contain dedup_key and finding_id");
    }
    entries.push({
      dedup_key: rec.dedup_key,
      finding_id: rec.finding_id,
      attack_class: typeof rec.attack_class === "string" ? rec.attack_class : "unknown",
      location: typeof rec.location === "string" ? rec.location : "unknown:1",
      added_at: typeof rec.added_at === "string" ? rec.added_at : nowUtc(),
      expires_at: typeof rec.expires_at === "string" ? rec.expires_at : null,
      reason: sanitizeField(typeof rec.reason === "string" ? rec.reason : "baselined finding", 512),
    });
  }

  return {
    schema_version: "1.0.0",
    generated_at: typeof obj.generated_at === "string" ? obj.generated_at : nowUtc(),
    entries,
  };
}

export function createAuditBaseline(
  findings: readonly Finding[],
  reason = "accepted baseline snapshot",
  expiresAt: string | null = null,
  generatedAt = nowUtc(),
): AuditBaseline {
  return {
    schema_version: "1.0.0",
    generated_at: generatedAt,
    entries: findings.map((f) => ({
      dedup_key: f.dedup_key,
      finding_id: f.finding_id,
      attack_class: f.attack_class,
      location: f.location,
      added_at: generatedAt,
      expires_at: expiresAt,
      reason: sanitizeField(reason, 512),
    })),
  };
}

/**
 * Compares current findings against an incremental baseline.
 * Expired waivers (`expires_at <= now`) automatically resurface as active findings
 * so temporary exceptions can never silently stay suppressed forever.
 */
export function diffAgainstBaseline(
  findings: readonly Finding[],
  baseline: AuditBaseline | null | undefined,
  nowIso = nowUtc(),
): BaselineDiff {
  if (!baseline || baseline.entries.length === 0) {
    return {
      newFindings: [...findings],
      baselinedFindings: [],
      expiredWaiverFindings: [],
      resolvedDedupKeys: [],
    };
  }

  const nowNs = parseUtc(nowIso) ?? 0n;
  const byDedup = new Map<string, BaselineEntry>();
  for (const entry of baseline.entries) {
    byDedup.set(entry.dedup_key, entry);
  }

  const seenDedupKeys = new Set<string>();
  const newFindings: Finding[] = [];
  const baselinedFindings: Finding[] = [];
  const expiredWaiverFindings: Finding[] = [];

  for (const finding of findings) {
    seenDedupKeys.add(finding.dedup_key);
    const match = byDedup.get(finding.dedup_key);
    if (!match) {
      newFindings.push(finding);
      continue;
    }

    if (match.expires_at !== null) {
      const expNs = parseUtc(match.expires_at);
      if (expNs === null || expNs <= nowNs) {
        expiredWaiverFindings.push(finding);
        continue;
      }
    }
    baselinedFindings.push(finding);
  }

  const resolvedDedupKeys = baseline.entries
    .filter((entry) => !seenDedupKeys.has(entry.dedup_key))
    .map((entry) => entry.dedup_key);

  return {
    newFindings,
    baselinedFindings,
    expiredWaiverFindings,
    resolvedDedupKeys,
  };
}
