import { randomBytes } from "node:crypto";
import { canonicalJson } from "../../../contracts/index";
import { sendHttp, type SendOptions } from "../client";
import { ProbeError, type ControlResult, type HttpExchange } from "../types";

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

/** A name no resource can have: the target cannot have prepared an answer. */
export const controlName = () => `redline-control-${randomBytes(8).toString("hex")}`;

/** A sibling of the checked path, so that the same router answers it. */
export const siblingPath = (path: string) => `${path.split("?")[0]!.replace(/[^/]*$/, "")}${controlName()}`;

/** An answer that refuses or redirects. Anything else, errors included, decides nothing. */
const declines = (status: number) => status >= 300 && status < 500;

/** The request of the check, sent where nothing exists. */
export async function nonexistentPathControl(
  options: SendOptions,
  exchanges: HttpExchange[],
): Promise<ControlResult> {
  const exchange = await sendHttp({ ...options, path: siblingPath(options.path) });
  exchanges.push(exchange);
  const status = exchange.response?.status;
  if (status !== undefined && declines(status)) {
    return { passed: true, detail: `a nonexistent path was answered with status ${status}` };
  }
  return {
    passed: false,
    detail:
      status === undefined
        ? "the request to a nonexistent path got no answer"
        : `a nonexistent path was answered with status ${status}, so the target may answer everything alike`,
  };
}
