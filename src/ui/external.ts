// The plan for a provider this project does not ship. It only saves writing the
// JSON by hand: the core checks it like any other plan.
import type { ProviderView } from "../api";
import { parseJson } from "../contracts/json";
import type { Level, TargetManifest } from "../contracts/types";
import { LAUNCH_MODULES } from "../launch";

const BUILT_IN = new Set<string>(Object.values(LAUNCH_MODULES).map((entry) => entry.provider));
const LABEL = "Parameters";

export const externalProviders = (providers: readonly ProviderView[]) =>
  providers.filter((provider) => provider.approved && !BUILT_IN.has(provider.id));

function parametersOf(text: string): Record<string, unknown> {
  if (text.trim() === "") return {};
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    throw new Error(`${LABEL}: enter valid JSON without repeated keys`);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${LABEL}: enter a JSON object`);
  }
  if (!Object.values(value).every((entry) => ["string", "number", "boolean"].includes(typeof entry))) {
    throw new Error(`${LABEL}: every value must be text, a number or true/false`);
  }
  if (Object.hasOwn(value, "action")) throw new Error(`${LABEL}: "action" is set by the Action field`);
  return value as Record<string, unknown>;
}

export interface ExternalRequest {
  manifest: TargetManifest;
  provider: string;
  action: string;
  parameters: string;
  level: Level;
  revision: string;
  budget: number | null;
}

export function externalPlan(request: ExternalRequest): string {
  return JSON.stringify({
    plan_version: 1,
    target_manifest: request.manifest,
    level: request.level,
    // All zeros: the caller did not state which revision is scanned.
    code_revision: request.revision || "0000000",
    token_budget_usd: request.budget ?? 0,
    steps: [
      { provider: request.provider, parameters: { ...parametersOf(request.parameters), action: request.action } },
    ],
  });
}
