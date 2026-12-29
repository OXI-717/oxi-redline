import type { HTTP_METHODS } from "../../contracts/index";

export type HttpMethod = (typeof HTTP_METHODS)[number];

export class ProbeError extends Error {
  override readonly name = "ProbeError";
  constructor(
    readonly code:
      | "invalid_config"
      | "scope_violation"
      | "candidate_mismatch"
      | "network"
      | "response_too_large"
      | "timeout",
    message: string,
  ) {
    super(message);
  }
}

export interface SessionCredential {
  headers: Record<string, string>;
}

export interface ProbeBase {
  baseUrl: string;
  allowedHosts: readonly string[];
  /** Forward proxy for every request. A check without it is refused. */
  proxyUrl: string;
  /** Asset this check covers, as findings name it. Defaults to the target host. */
  asset?: string;
  /** Deadline of each request, from the first byte sent to the last received. */
  timeoutMs?: number;
}

export interface BolaResource {
  id: string;
  marker: string;
}

export interface BolaSpec extends ProbeBase {
  kind: "bola";
  method?: HttpMethod;
  pathTemplate: string;
  resources: { a: BolaResource; b: BolaResource };
  sessions: { a: SessionCredential; b: SessionCredential };
  headers?: Record<string, string>;
}

export interface MassAssignmentSpec extends ProbeBase {
  kind: "mass-assignment";
  path: string;
  readbackPath?: string;
  /** `PUT` sends the whole baseline resource back; `POST` could create objects. */
  method?: "PATCH" | "PUT";
  session: SessionCredential;
  field: string;
  baselineValue: unknown;
  assignedValue: unknown;
  headers?: Record<string, string>;
}

export interface SessionRevocationSpec extends ProbeBase {
  kind: "session-revocation";
  checkPath: string;
  session: SessionCredential;
  block: { method: HttpMethod; path: string; body?: unknown; headers?: Record<string, string> };
  adminSession?: SessionCredential;
  restore?: { method: HttpMethod; path: string; body?: unknown; headers?: Record<string, string> };
  /**
   * How to read, with GET, whether the account is blocked: a JSON object whose
   * `field` equals `blockedValue` after the block and differs before it. Read
   * with the admin session when there is one. Without this contract a session
   * that survives stays unproven.
   */
  confirm?: { path: string; field: string; blockedValue: unknown; headers?: Record<string, string> };
  expectRevokedStatuses?: readonly number[];
}

export interface WebhookSignatureSpec extends ProbeBase {
  kind: "webhook-signature";
  path: string;
  method?: "POST" | "PUT";
  payload: unknown;
  headers?: Record<string, string>;
  signatureHeader?: string;
  expectRejectStatuses?: readonly number[];
}

export interface RateLimitSpoofSpec extends ProbeBase {
  kind: "rate-limit-xff";
  path: string;
  method?: HttpMethod;
  headers?: Record<string, string>;
  body?: unknown;
  session?: SessionCredential;
  maxRequests: number;
  spoofHeader?: string;
  spoofAddresses: readonly string[];
  rateLimitedStatuses?: readonly number[];
}

export type ProbeCheck =
  | BolaSpec
  | MassAssignmentSpec
  | SessionRevocationSpec
  | WebhookSignatureSpec
  | RateLimitSpoofSpec;

export type ProbeKind = ProbeCheck["kind"];

export interface HttpRequestRecord {
  method: HttpMethod;
  url: string;
  headers: Record<string, string>;
  body: string | null;
}

export interface HttpResponseRecord {
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
}

export interface HttpExchange {
  request: HttpRequestRecord;
  response: HttpResponseRecord | null;
  error: string | null;
}

export type ProbeVerdict = "reproduced" | "refuted" | "blocked";

export interface ProbeCleanup {
  attempted: boolean;
  restored: boolean;
  detail: string | null;
}

/**
 * The same check made to fail on purpose: a request that lacks the condition of
 * the defect, or cannot succeed, must not get the positive answer.
 */
export interface ControlResult {
  passed: boolean;
  detail: string;
}

export interface ProbeOutcome {
  kind: ProbeKind;
  verdict: ProbeVerdict;
  reason: string;
  exchanges: HttpExchange[];
  details: Record<string, unknown>;
  cleanup?: ProbeCleanup;
  /** Without a passed control no verdict is `reproduced`. */
  control?: ControlResult;
}
