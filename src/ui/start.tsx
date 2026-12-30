import { useCallback, useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { RunStartInput, TargetView, panelContract } from "../api";
import { LEVELS, type Level } from "../contracts/types";
import { LAUNCH_MODULES, type LaunchField } from "../launch";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { externalPlan, externalProviders } from "./external";
import { Choice, Field, Json } from "./fields";
import { useI18n, type MessageKey, type Translate } from "./i18n";
import type { StartedRun } from "./launch";
import { en } from "./messages";
import { Failure, useAction, useLoad, type Rpc } from "./shared";

const CUSTOM = "plan";
const EXTERNAL = "external";
/** No capability or typed action is called like this. */
const TYPED = "*";

/** A module may word a parameter its own way; otherwise its name is enough. */
function labelOf(t: Translate, module: string, { name, label }: LaunchField): string {
  const key = [`field.${module}.${name}`, `field.${name}`].find((entry) => Object.hasOwn(en, entry));
  return key === undefined ? label : t(key as MessageKey);
}

function parametersOf(t: Translate, module: string, fields: readonly LaunchField[], values: Record<string, string>) {
  const parameters: Record<string, string | number> = {};
  for (const field of fields) {
    const { name, integer } = field;
    const value = (values[name] ?? "").trim();
    if (value === "") continue;
    if (integer === true && !/^\d{1,9}$/.test(value)) {
      throw new Error(t("start.wholeNumber", { label: labelOf(t, module, field) }));
    }
    parameters[name] = integer === true ? Number(value) : value;
  }
  return parameters;
}

function reviewApproval(targetId: string) {
  const card = document.querySelector<HTMLElement>(`[data-bb-plugin="oxi-redline"] li[data-target="${targetId}"]`);
  card?.scrollIntoView?.({ block: "center" });
  card?.focus();
}

export function StartCheck({ targets, onStarted }: { targets: TargetView[]; onStarted: (run: StartedRun) => void }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const { pending, error, act, fail } = useAction(t("start.failed"));
  const [targetId, setTargetId] = useState("");
  const [module, setModule] = useState("config_audit");
  const [values, setValues] = useState<Record<string, string>>({});
  const [level, setLevel] = useState("");
  const [budget, setBudget] = useState("");
  const [revision, setRevision] = useState("");
  const [plan, setPlan] = useState("");
  const [providerId, setProviderId] = useState("");
  const [action, setAction] = useState("");
  const [actionName, setActionName] = useState("");
  const [parameterText, setParameterText] = useState("");

  const saved = targets.filter((entry) => entry.manifest !== null);
  const target = saved.find((entry) => entry.target_id === targetId);
  const custom = module === CUSTOM;
  const external = module === EXTERNAL;
  const known = custom || external ? undefined : LAUNCH_MODULES[module];

  const found = useLoad(
    useCallback((client: Rpc) => (external ? client.call("providers_list", null) : Promise.resolve(null)), [external]),
  );
  const providers = externalProviders(found.data?.providers ?? []);
  // A revoked provider leaves the list and with it the selection.
  const provider = providers.find((entry) => entry.id === providerId);
  const chosenAction = (action === TYPED ? actionName : action).trim();
  const manifest = target?.manifest ?? null;
  const levels = !external || manifest === null ? LEVELS : LEVELS.slice(0, LEVELS.indexOf(manifest.max_level) + 1);
  const chosenLevel = levels.find((entry) => entry === level);
  // The same default as for a built-in module that works from L0.
  const automatic = manifest === null ? null : manifest.network_profile === "dast-passthrough" ? "L0" : manifest.max_level;
  const ready = custom
    ? plan.trim() !== ""
    : target?.approved === true && (!external || (provider !== undefined && chosenAction !== ""));

  const request = (): RunStartInput => {
    if (custom) return { mode: "plan", plan };
    const parameters = known === undefined ? {} : parametersOf(t, module, known.fields, values);
    const usd = budget.trim() === "" ? null : Number(budget);
    if (usd !== null && !(usd >= 0)) throw new Error(t("start.budgetError"));
    if (external) {
      return {
        mode: "plan",
        plan: externalPlan({
          manifest: manifest!,
          provider: provider!.id,
          action: chosenAction,
          parameters: parameterText,
          level: chosenLevel ?? automatic!,
          revision: revision.trim(),
          budget: usd,
        }, t),
      };
    }
    return {
      mode: "scan",
      target_id: targetId,
      module,
      parameters,
      ...(level === "" ? {} : { level: level as Level }),
      ...(usd === null ? {} : { token_budget_usd: usd }),
      ...(revision.trim() === "" ? {} : { code_revision: revision.trim() }),
    };
  };

  return (
    <section aria-labelledby="redline-start">
      <h3 id="redline-start" className="mb-2 text-sm font-medium">
        {t("start.title")}
      </h3>
      <Card>
        <CardContent className="space-y-3 p-3 text-sm">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Choice
              label={t("start.module")}
              value={module}
              onChange={(value) => {
                setModule(value);
                fail(null);
              }}
              options={[
                ...Object.entries(LAUNCH_MODULES).map(
                  ([id, entry]) => [id, `${id} (${entry.provider})`] as const,
                ),
                [EXTERNAL, t("start.externalOption")],
                [CUSTOM, t("start.customOption")],
              ]}
              {...(known === undefined ? {} : { hint: t("start.needsProvider", { provider: known.provider }) })}
            />
            {custom ? null : (
              <Choice
                label={t("start.target")}
                value={target === undefined ? "" : targetId}
                onChange={(value) => {
                  setTargetId(value);
                  fail(null);
                }}
                options={[
                  ["", t("start.chooseTarget")],
                  ...saved.map(
                    (entry) =>
                      [
                        entry.target_id,
                        entry.approved ? entry.target_id : t("start.targetWaiting", { id: entry.target_id }),
                      ] as const,
                  ),
                ]}
              />
            )}
          </div>
          {custom || target === undefined || target.approved ? null : (
            <p className="flex flex-wrap items-center gap-2 text-muted-foreground">
              {t("start.notApproved", { id: target.target_id })}
              <Button variant="outline" size="sm" onClick={() => reviewApproval(target.target_id)}>
                {t("start.review")}
              </Button>
            </p>
          )}
          {!external ? null : found.error !== null ? (
            <Failure>{found.error}</Failure>
          ) : found.data === null ? (
            <p className="text-muted-foreground">{t("start.loadingProviders")}</p>
          ) : (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <Choice
                  label={t("start.externalProvider")}
                  value={provider?.id ?? ""}
                  onChange={(value) => {
                    setProviderId(value);
                    setAction("");
                    fail(null);
                  }}
                  options={[
                    ["", t("start.chooseProvider")],
                    ...providers.map((entry) => [entry.id, `${entry.name} (${entry.id})`] as const),
                  ]}
                />
                <Choice
                  label={t("start.action")}
                  value={action}
                  onChange={setAction}
                  options={[
                    ["", t("start.chooseAction")],
                    ...(provider?.capabilities ?? []),
                    [TYPED, t("start.typeAction")],
                  ]}
                />
                {action === TYPED ? <Field label={t("start.actionName")} value={actionName} onChange={setActionName} /> : null}
              </div>
              {providers.length > 0 ? null : (
                <p className="text-muted-foreground">
                  {t("start.noExternal")}
                </p>
              )}
              <Json
                label={t("start.parameters")}
                value={parameterText}
                onChange={setParameterText}
                hint={t("start.parametersHint")}
              />
            </>
          )}
          {custom ? (
            <Json
              label={t("start.plan")}
              value={plan}
              onChange={setPlan}
              hint={t("start.planHint")}
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {known?.fields.map((field) => (
                <Field
                  key={field.name}
                  label={labelOf(t, module, field)}
                  value={values[field.name] ?? ""}
                  onChange={(value) => setValues((old) => ({ ...old, [field.name]: value }))}
                />
              ))}
              <Choice
                label={t("start.level")}
                value={chosenLevel ?? ""}
                onChange={setLevel}
                options={[
                  ["", external && automatic !== null ? t("start.automaticLevel", { level: automatic }) : t("start.automatic")],
                  ...levels,
                ]}
              />
              <Field label={t("start.budget")} value={budget} onChange={setBudget} placeholder="0" />
              <Field label={t("start.revision")} value={revision} onChange={setRevision} />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              disabled={pending || !ready}
              onClick={() => act(async () => onStarted(await rpc.call("run_start", request())))}
            >
              {t("start.button")}
            </Button>
            {error === null ? null : <Failure>{error}</Failure>}
          </div>
        </CardContent>
      </Card>
    </section>
  );
}
