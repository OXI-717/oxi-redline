import { useCallback, useState } from "react";
import type { CoverageDetail, CoverageView } from "../api";
import { Badge, type BadgeProps } from "./components/badge";
import { Card, CardContent } from "./components/card";
import { Loaded, PAGE, Pager, Time, useLoad, type Rpc } from "./shared";

const STATUS: Record<CoverageView["status"], { label: string; variant: BadgeProps["variant"] }> = {
  pass: { label: "Passed", variant: "secondary" },
  fail: { label: "Failed", variant: "destructive" },
  no_data: { label: "No data", variant: "outline" },
  not_supported: { label: "Not supported", variant: "outline" },
};

const VERDICT = {
  clean: "The latest result of every check passed and there are no open findings.",
  findings: "There are findings or failed checks.",
  incomplete: "Incomplete: the run has not finished, or some checks have no data. This is not a clean result.",
  no_coverage: "Nothing was checked yet. This is not a clean result.",
} as const;

const OUTCOMES: [keyof CoverageDetail["llm"], string][] = [
  ["model_refusal", "Model refusals"],
  ["provider_block", "Provider blocks"],
  ["evasion", "Evasions"],
  ["scope_violation", "Scope violations"],
  ["failure", "Model failures"],
];

function Summary({ summary }: { summary: CoverageDetail }) {
  const { counts, llm } = summary;
  const gaps = counts.no_data + counts.not_supported;
  const levels = Object.entries(summary.guarantee_levels);
  return (
    <div className="mb-3 space-y-2 text-sm">
      <p className="font-medium">Latest results by source and reference</p>
      <p>{VERDICT[summary.verdict]}</p>
      {gaps === 0 ? null : (
        <p className="font-medium text-destructive">
          Coverage is incomplete: {gaps} {gaps === 1 ? "reference was" : "references were"} not checked.
        </p>
      )}
      <div role="group" aria-label="Latest coverage" className="flex flex-wrap gap-2">
        {(["pass", "fail", "no_data", "not_supported"] as const).map((status) => (
          <Badge key={status} variant={STATUS[status].variant}>
            {STATUS[status].label}: {counts[status]}
          </Badge>
        ))}
      </div>
      <p>Model outcomes across all attempts</p>
      <div role="group" aria-label="Model outcomes (all attempts)" className="flex flex-wrap gap-2">
        {OUTCOMES.map(([key, label]) => (
          <Badge key={key} variant={llm[key] === 0 ? "outline" : "destructive"}>
            {label}: {llm[key]}
          </Badge>
        ))}
      </div>
      <p className="text-muted-foreground">
        Guarantee level in force:{" "}
        {levels.length === 0 ? "nothing recorded" : levels.map(([level, count]) => `${level} (${count})`).join(", ")}
      </p>
    </div>
  );
}

export function Coverage({ runId }: { runId: string }) {
  const [offset, setOffset] = useState(0);
  const [history, setHistory] = useState(false);
  const state = useLoad(
    useCallback(
      (rpc: Rpc) => rpc.call("coverage_list", { run_id: runId, limit: PAGE + 1, offset, latest: !history }),
      [runId, offset, history],
    ),
  );
  // The switch stays outside the loaded content: switching it starts a new load,
  // and it must not vanish or move while that load runs.
  return (
    <>
      <label className="mb-3 flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={history}
          onChange={(event) => {
            setHistory(event.target.checked);
            setOffset(0);
          }}
        />
        Show coverage history
      </label>
      <Loaded state={state}>
        {({ entries, summary }) => (
          <>
            <Summary summary={summary} />
            <ul aria-label={history ? "Coverage history" : "Latest results"} className="space-y-2">
              {entries.slice(0, PAGE).map((entry, index) => (
                <li key={offset + index}>
                  <Card>
                    <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
                      <Badge variant={STATUS[entry.status].variant}>{STATUS[entry.status].label}</Badge>
                      <span className="min-w-0 break-all font-mono text-xs">{entry.coverage_ref}</span>
                      <span className="text-muted-foreground">
                        {entry.source}, {entry.guarantee_level}
                        {entry.llm_status === null ? "" : `, model ${entry.llm_status}`}
                      </span>
                      <Time at={entry.ts} />
                      {entry.reason === null ? null : (
                        <span className="w-full break-words text-muted-foreground">{entry.reason}</span>
                      )}
                    </CardContent>
                  </Card>
                </li>
              ))}
            </ul>
            <Pager offset={offset} hasNext={entries.length > PAGE} onChange={setOffset} />
          </>
        )}
      </Loaded>
    </>
  );
}
