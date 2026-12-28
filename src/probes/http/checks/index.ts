import { routeRef } from "../../../adapters/dast/records";
import type { ProbeCheck, ProbeOutcome } from "../types";
import { runBolaCheck } from "./bola";
import { runMassAssignmentCheck } from "./mass-assignment";
import { runRateLimitSpoofCheck } from "./rate-limit";
import { runSessionRevocationCheck } from "./session-revocation";
import { runWebhookSignatureCheck } from "./webhook-signature";

export * from "./bola";
export * from "./mass-assignment";
export * from "./rate-limit";
export * from "./session-revocation";
export * from "./webhook-signature";

export async function runProbeCheck(check: ProbeCheck): Promise<ProbeOutcome> {
  switch (check.kind) {
    case "bola":
      return await runBolaCheck(check);
    case "mass-assignment":
      return await runMassAssignmentCheck(check);
    case "session-revocation":
      return await runSessionRevocationCheck(check);
    case "webhook-signature":
      return await runWebhookSignatureCheck(check);
    case "rate-limit-xff":
      return await runRateLimitSpoofCheck(check);
    default: {
      const never: never = check;
      throw new Error(`unknown probe check: ${String(never)}`);
    }
  }
}

export function coverageRefForCheck(check: ProbeCheck): string {
  switch (check.kind) {
    case "bola":
      return routeRef(check.method ?? "GET", check.pathTemplate);
    case "mass-assignment":
      return routeRef(check.method ?? "PATCH", check.path);
    case "session-revocation":
      return routeRef("GET", check.checkPath);
    case "webhook-signature":
      return routeRef(check.method ?? "POST", check.path);
    case "rate-limit-xff":
      return routeRef(check.method ?? "GET", check.path);
  }
}
