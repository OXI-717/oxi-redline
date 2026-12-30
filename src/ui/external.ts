// The plan for a provider this project does not ship. It only saves writing the
// JSON by hand: the core checks it like any other plan.
import type { ProviderView } from "../api";
import { parseJson } from "../contracts/json";
import type { Level, TargetManifest } from "../contracts/types";
import { LAUNCH_MODULES } from "../launch";
import { translator, type Translate } from "./i18n";

const BUILT_IN = new Set<string>(Object.values(LAUNCH_MODULES).map((entry) => entry.provider));

export const externalProviders = (providers: readonly ProviderView[]) =>
  providers.filter((provider) => provider.approved && !BUILT_IN.has(provider.id));

function parametersOf(text: string, t: Translate): Record<string, unknown> {
  if (text.trim() === "") return {};
  const label = t("start.parametersName");
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    throw new Error(t("start.invalidJson", { label }));
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(t("start.notObject", { label }));
  }
  if (!Object.values(value).every((entry) => ["string", "number", "boolean"].includes(typeof entry))) {
    throw new Error(t("start.badValue", { label }));
  }
  if (Object.hasOwn(value, "action")) throw new Error(t("start.actionReserved", { label }));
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

export function externalPlan(request: ExternalRequest, t: Translate = translator("en")): string {
  return JSON.stringify({
    plan_version: 1,
    target_manifest: request.manifest,
    level: request.level,
    // All zeros: the caller did not state which revision is scanned.
    code_revision: request.revision || "0000000",
    token_budget_usd: request.budget ?? 0,
    steps: [
      { provider: request.provider, parameters: { ...parametersOf(request.parameters, t), action: request.action } },
    ],
  });
}
