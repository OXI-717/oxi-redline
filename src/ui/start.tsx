import { useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { RunStartInput, TargetView, panelContract } from "../api";
import { LEVELS, type Level } from "../contracts/types";
import { LAUNCH_MODULES, type LaunchField } from "../launch";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Choice, Field, Json } from "./fields";
import type { StartedRun } from "./launch";
import { Failure, useAction } from "./shared";

const CUSTOM = "plan";

function parametersOf(fields: readonly LaunchField[], values: Record<string, string>) {
  const parameters: Record<string, string | number> = {};
  for (const { name, label, integer } of fields) {
    const value = (values[name] ?? "").trim();
    if (value === "") continue;
    if (integer === true && !/^\d{1,9}$/.test(value)) throw new Error(`${label}: enter a whole number`);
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
  const { pending, error, act, fail } = useAction("The check could not be started");
  const [targetId, setTargetId] = useState("");
  const [module, setModule] = useState("config_audit");
  const [values, setValues] = useState<Record<string, string>>({});
  const [level, setLevel] = useState("");
  const [budget, setBudget] = useState("");
  const [revision, setRevision] = useState("");
  const [plan, setPlan] = useState("");

  const saved = targets.filter((entry) => entry.manifest !== null);
  const target = saved.find((entry) => entry.target_id === targetId);
  const custom = module === CUSTOM;
  const known = custom ? undefined : LAUNCH_MODULES[module];
  const ready = custom ? plan.trim() !== "" : target?.approved === true;

  const request = (): RunStartInput => {
    if (known === undefined) return { mode: "plan", plan };
    const parameters = parametersOf(known.fields, values);
    const usd = budget.trim() === "" ? null : Number(budget);
    if (usd !== null && !(usd >= 0)) throw new Error("Token budget: enter a number of US dollars");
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
        Start check
      </h3>
      <Card>
        <CardContent className="space-y-3 p-3 text-sm">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Choice
              label="Module"
              value={module}
              onChange={(value) => {
                setModule(value);
                fail(null);
              }}
              options={[
                ...Object.entries(LAUNCH_MODULES).map(
                  ([id, entry]) => [id, `${id} (${entry.provider})`] as const,
                ),
                [CUSTOM, "Custom RunPlan JSON"],
              ]}
              {...(known === undefined ? {} : { hint: `Needs the provider ${known.provider} approved under Providers.` })}
            />
            {custom ? null : (
              <Choice
                label="Target"
                value={target === undefined ? "" : targetId}
                onChange={(value) => {
                  setTargetId(value);
                  fail(null);
                }}
                options={[
                  ["", "Choose a target"],
                  ...saved.map(
                    (entry) =>
                      [
                        entry.target_id,
                        entry.approved ? entry.target_id : `${entry.target_id} (waiting for approval)`,
                      ] as const,
                  ),
                ]}
              />
            )}
          </div>
          {custom || target === undefined || target.approved ? null : (
            <p className="flex flex-wrap items-center gap-2 text-muted-foreground">
              {target.target_id} is not approved yet, so nothing can be started against it.
              <Button variant="outline" size="sm" onClick={() => reviewApproval(target.target_id)}>
                Review approval
              </Button>
            </p>
          )}
          {known === undefined ? (
            <Json
              label="RunPlan JSON"
              value={plan}
              onChange={setPlan}
              hint="A complete plan of version 1. Its target manifest and providers must be approved."
            />
          ) : (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {known.fields.map((field) => (
                <Field
                  key={field.name}
                  label={field.label}
                  value={values[field.name] ?? ""}
                  onChange={(value) => setValues((old) => ({ ...old, [field.name]: value }))}
                />
              ))}
              <Choice
                label="Level"
                value={level}
                onChange={setLevel}
                options={[["", "Automatic"], ...LEVELS]}
              />
              <Field label="Token budget (USD)" value={budget} onChange={setBudget} placeholder="0" />
              <Field label="Code revision (hex, optional)" value={revision} onChange={setRevision} />
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              disabled={pending || !ready}
              onClick={() => act(async () => onStarted(await rpc.call("run_start", request())))}
            >
              Start check
            </Button>
            {error === null ? null : <Failure>{error}</Failure>}
          </div>
        </CardContent>
      </Card>
    </section>
  );
}
