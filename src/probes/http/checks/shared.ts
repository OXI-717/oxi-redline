import { canonicalJson } from "../../../contracts/index";
import { ProbeError } from "../types";

export function isSuccess(status: number): boolean {
  return status >= 200 && status < 300;
}

export function sameJson(left: unknown, right: unknown): boolean {
  try {
    return canonicalJson(left) === canonicalJson(right);
  } catch {
    return false;
  }
}

export function jsonBody(value: unknown, label = "body"): string | null {
  if (value === undefined) return null;
  let text: string;
  try {
    text = JSON.stringify(value);
  } catch {
    throw new ProbeError("invalid_config", `${label} is not JSON-serializable`);
  }
  if (text === undefined) throw new ProbeError("invalid_config", `${label} is not JSON-serializable`);
  return text;
}

export function statusList(
  values: readonly number[] | undefined,
  fallback: readonly number[],
  label: string,
): number[] {
  const chosen = values === undefined ? [...fallback] : [...values];
  if (chosen.length === 0) throw new ProbeError("invalid_config", `${label} must not be empty`);
  for (const status of chosen) {
    if (!Number.isInteger(status) || status < 100 || status > 599) {
      throw new ProbeError("invalid_config", `${label} contains an invalid HTTP status`);
    }
  }
  return [...new Set(chosen)];
}

export function requireNonEmptyHeaders(headers: Record<string, string>, label: string): void {
  if (Object.keys(headers).length === 0) {
    throw new ProbeError("invalid_config", `${label} needs at least one header`);
  }
}

export function validateResourceId(id: string): string {
  if (typeof id !== "string" || !/^[A-Za-z0-9._~-]{1,128}$/.test(id)) {
    throw new ProbeError("invalid_config", "a resource id must be a safe path segment");
  }
  return id;
}

export function validateFieldName(field: string): string {
  if (typeof field !== "string" || !/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(field)) {
    throw new ProbeError("invalid_config", "the field name is not valid");
  }
  return field;
}
