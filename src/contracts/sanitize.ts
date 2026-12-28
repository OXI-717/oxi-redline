// Redaction of secrets and personal data. Must run before anything is stored,
// hashed or sent to a model. The rules are shared with redline-core.
import { createHash } from "node:crypto";
import rules from "../../schemas/v1/sanitizer-rules.json";
import { MAX_SLICE_BYTES } from "./types";

const COMPILED = rules.rules.map(
  (rule) => [new RegExp(rule.pattern, rule.ignore_case ? "gi" : "g"), rule.replacement] as const,
);
const ARGV_SECRET_FLAG = new RegExp(rules.argv_secret_flag, "i");
const ARGV_USERINFO_FLAGS = new Set(rules.argv_userinfo_flags);
const MARKER_START = "[REDACTED:";
const MARKER_MAX = 64;
const MAX_ROUNDS = 8;

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Applies every rule in order. */
export function sanitizeBeforeHash(input: string): string {
  return COMPILED.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), input);
}

/** Start of a marker that the end of `text` cuts off, or -1. */
function cutMarker(text: string): number {
  const open = text.lastIndexOf("[");
  if (open === -1) return -1;
  const candidate = text.slice(open);
  return !candidate.includes("]") && MARKER_START.startsWith(candidate.slice(0, MARKER_START.length)) ? open : -1;
}

/**
 * Sanitizes text for a bounded contract field. A marker can be longer than the
 * secret it replaces, so the limit is applied last. The cut can expose new
 * matches, so both steps repeat until the rules change nothing.
 */
export function sanitizeField(input: string, maxCharacters: number): string {
  let text = input;
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    const clean = sanitizeBeforeHash(text);
    const characters = Array.from(clean);
    if (characters.length <= maxCharacters) {
      if (clean === text) break;
      text = clean;
      continue;
    }
    const kept = characters.slice(0, maxCharacters).join("");
    const open = cutMarker(kept);
    text = open === -1 ? kept : kept.slice(0, open);
  }
  return text;
}

const takesSecret = (flag: string) => ARGV_SECRET_FLAG.test(flag) || ARGV_USERINFO_FLAGS.has(flag);

/**
 * Also handles sensitive flags, which a per-argument pass cannot judge: the
 * whole value goes, both in `--flag value` and in `--flag=value`.
 */
export function sanitizeArgv(argv: readonly string[]): string[] {
  let redactNext = false;
  return argv.map((argument) => {
    if (redactNext) {
      redactNext = false;
      return rules.argv_replacement;
    }
    const equals = argument.indexOf("=");
    const flag = argument.slice(0, equals);
    if (equals !== -1 && equals < argument.length - 1 && takesSecret(flag)) {
      return `${sanitizeBeforeHash(flag)}=${rules.argv_replacement}`;
    }
    redactNext = takesSecret(argument);
    return sanitizeBeforeHash(argument);
  });
}

export interface EvidenceSlice {
  slice_encoding: "utf-8" | "base64";
  verbatim_slice: string;
  slice_start: number;
  slice_end: number;
  redacted_sha256: string;
  raw_sha256: string;
  truncated: boolean;
}

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Latin-1 maps bytes to code units one to one, so the rules see raw bytes. */
export function sanitizeBytes(bytes: Uint8Array): Buffer {
  return Buffer.from(sanitizeBeforeHash(Buffer.from(bytes).toString("latin1")), "latin1");
}

function cut(bytes: Buffer, limit: number, isText: boolean): Buffer {
  if (bytes.length <= limit) return bytes;
  let end = limit;
  if (isText) while (end > 0 && (bytes[end]! & 0b1100_0000) === 0b1000_0000) end -= 1;
  const window = Math.max(0, end - MARKER_MAX);
  const open = cutMarker(bytes.subarray(window, end).toString("latin1"));
  return bytes.subarray(0, open === -1 ? end : window + open);
}

/**
 * Sanitizes the whole artifact first and only then cuts a bounded slice, so a
 * secret cannot survive by straddling the cut.
 */
export function prepareEvidence(raw: string | Uint8Array): EvidenceSlice {
  const input = typeof raw === "string" ? Buffer.from(raw, "utf8") : raw;
  const sanitized = sanitizeBytes(input);
  const isText = decodeUtf8(sanitized) !== null;
  const limit = isText ? MAX_SLICE_BYTES : (MAX_SLICE_BYTES / 4) * 3;
  let slice = cut(sanitized, limit, isText);
  for (let round = 0; round < MAX_ROUNDS; round += 1) {
    const again = sanitizeBytes(slice);
    if (again.equals(slice)) break;
    slice = cut(again, limit, isText);
  }
  const text = isText ? decodeUtf8(slice) : null;
  return {
    slice_encoding: text === null ? "base64" : "utf-8",
    verbatim_slice: text ?? slice.toString("base64"),
    slice_start: 0,
    slice_end: slice.length,
    redacted_sha256: sha256Hex(slice),
    raw_sha256: sha256Hex(input),
    truncated: slice.length < sanitized.length,
  };
}
