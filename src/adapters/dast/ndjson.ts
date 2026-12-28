import { parseJson } from "../../contracts/index";
import { DastAdapterError } from "./types";

/** Parses NDJSON line by line through `parseJson`; a malformed line is an error, never skipped. */
export function parseNdjsonLines(raw: string, tool: string): Record<string, unknown>[] {
  const records: Record<string, unknown>[] = [];
  const lines = raw.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index]!.trim();
    if (line === "") continue;
    let value: unknown;
    try {
      value = parseJson(line);
    } catch {
      throw new DastAdapterError("parse_failed", `${tool} output line ${index + 1} is not valid JSON`);
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new DastAdapterError("parse_failed", `${tool} output line ${index + 1} is not a JSON object`);
    }
    records.push(value as Record<string, unknown>);
  }
  return records;
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function asString(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

export function asFiniteNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function asStringArray(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

/** Extracts a hostname from a URL, a `host:port` string or a bare host. */
export function extractHostname(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === "") return null;
  try {
    const url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
    return url.hostname === "" ? null : url.hostname.toLowerCase();
  } catch {
    return null;
  }
}
