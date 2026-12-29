import { useCallback, useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { RunDetailView, RunView, panelContract } from "../api";
import type { RunOutcome } from "../orchestrator/outcome";
import { Badge, type BadgeProps } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Failure, Loaded, Note, PAGE, Pager, Time, message, useLoad, type Rpc } from "./shared";

const OUTCOME: Record<RunOutcome, { label: string; variant: BadgeProps["variant"] }> = {
  clean: { label: "Clean", variant: "secondary" },
  findings: { label: "Findings", variant: "destructive" },
  incomplete: { label: "Incomplete", variant: "outline" },
  no_coverage: { label: "No coverage", variant: "outline" },
  aborted: { label: "Aborted", variant: "destructive" },
};

/** The outcome says what the run found; the state only says whether it ran. */
function Outcome({ outcome }: { outcome: RunView["outcome"] }) {
  if (outcome === null || outcome === undefined) return null;
  return <Badge variant={OUTCOME[outcome].variant}>{OUTCOME[outcome].label}</Badge>;
}

const isActive = (state: RunView["state"]) => state === "running" || state === "draining";

function Details({ runId, onOpen }: { runId: string; onOpen: (tab: "findings" | "coverage") => void }) {
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("run_get", { run_id: runId }), [runId]));
  return <Loaded state={state}>{(detail) => <Detail detail={detail} onOpen={onOpen} />}</Loaded>;
}

function Detail({ detail, onOpen }: { detail: RunDetailView; onOpen: (tab: "findings" | "coverage") => void }) {
  const { run, assessment, coverage, live } = detail;
  return (
    <div className="space-y-3 text-sm">
      <p className="font-medium">{assessment.statement}</p>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1">
        <dt className="text-muted-foreground">Run</dt>
        <dd className="break-all font-mono text-xs">{run.run_id}</dd>
        <dt className="text-muted-foreground">State</dt>
        <dd>
          {run.state}
          {detail.stop_reason === null ? "" : ` (${detail.stop_reason.replaceAll("_", " ")})`}
        </dd>
        {run.outcome === null || run.outcome === undefined ? null : (
          <>
            <dt className="text-muted-foreground">Outcome</dt>
            <dd>{OUTCOME[run.outcome].label}</dd>
          </>
        )}
        <dt className="text-muted-foreground">Updated</dt>
        <dd>
          <Time at={run.updated_at} />
        </dd>
        <dt className="text-muted-foreground">Spent</dt>
        <dd>
          {detail.spent_usd.toFixed(4)} of {run.token_budget_usd} USD
        </dd>
        <dt className="text-muted-foreground">Open findings</dt>
        <dd>{assessment.open_findings ?? "none recorded, not confirmed"}</dd>
        <dt className="text-muted-foreground">Coverage</dt>
        <dd>
          {coverage.pass} passed, {coverage.fail} failed, {coverage.no_data} no data, {coverage.not_supported} not
          supported
        </dd>
      </dl>
      {detail.steps.length === 0 ? null : (
        <ul>
          {detail.steps.map((step) => (
            <li key={step.id ?? step.provider}>
              <span className="font-mono text-xs">{step.provider}{step.id ? ` (${step.id})` : ""}</span>: {step.state.replace("_", " ")}
              {step.failures === 0 ? "" : `, ${step.failures} failed attempts`}
            </li>
          ))}
        </ul>
      )}
      {live === null ? null : (
        <p>
          {live.provider}: {live.phase} {live.completed}
          {live.total === null ? "" : ` of ${live.total}`}
        </p>
      )}
      <div className="flex gap-2">
        <Button variant="outline" size="sm" onClick={() => onOpen("findings")}>
          Open findings
        </Button>
        <Button variant="outline" size="sm" onClick={() => onOpen("coverage")}>
          Open coverage
        </Button>
      </div>
      {detail.events.length === 0 ? null : (
        <details>
          <summary className="cursor-pointer text-muted-foreground">
            Events ({detail.events.length}
            {detail.events_dropped === 0 ? "" : `, ${detail.events_dropped} older ones dropped`})
          </summary>
          <ol className="mt-1 space-y-1 text-xs">
            {detail.events.map((event, index) => (
              <li key={index} className="break-words">
                <Time at={event.ts} /> <span className="font-medium">{event.type.replaceAll("_", " ")}</span>{" "}
                {event.source}
                {event.detail === null ? "" : `: ${event.detail}`}
              </li>
            ))}
          </ol>
        </details>
      )}
    </div>
  );
}

/** Ends the providers of one active run at once: no confirmation step. */
function Stop({ runId }: { runId: string }) {
  const rpc = useRpc<typeof panelContract>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <>
      <Button
        variant="destructive"
        size="sm"
        disabled={pending}
        aria-label={`Stop run ${runId}`}
        onClick={() => {
          setPending(true);
          setError(null);
          rpc.call("run_stop", { run_id: runId }).then(
            () => setPending(false),
            (cause: unknown) => {
              setPending(false);
              setError(message(cause, "The run could not be stopped"));
            },
          );
        }}
      >
        {pending ? "Stopping…" : "Stop"}
      </Button>
      {error === null ? null : <Failure>{error}</Failure>}
    </>
  );
}

export function Runs({
  selected,
  onSelect,
  onOpen,
}: {
  selected: string | null;
  onSelect: (run: RunView) => void;
  onOpen: (tab: "findings" | "coverage") => void;
}) {
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(selected);
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("runs_list", { limit: PAGE + 1, offset }), [offset]));
  return (
    <Loaded state={state}>
      {({ runs }) => (
        <>
          {runs.length === 0 ? (
            <Note>No runs yet.</Note>
          ) : (
            <ul className="space-y-2">
              {runs.slice(0, PAGE).map((run) => {
                const open = run.run_id === expanded;
                return (
                  <li key={run.run_id} data-run={run.run_id}>
                    <Card>
                      <CardContent className="space-y-3 p-3 text-sm">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                          <span className="font-medium">{run.target_id}</span>
                          <Badge variant={run.state === "crashed" ? "destructive" : "secondary"}>{run.state}</Badge>
                          <Outcome outcome={run.outcome} />
                          <Time at={run.created_at} />
                          <span className="ml-auto flex items-center gap-2">
                            {isActive(run.state) ? <Stop runId={run.run_id} /> : null}
                            <Button
                              variant="outline"
                              size="sm"
                              aria-expanded={open}
                              aria-label={`${open ? "Hide" : "Show"} run ${run.run_id}`}
                              onClick={() => {
                                setExpanded(open ? null : run.run_id);
                                onSelect(run);
                              }}
                            >
                              {open ? "Hide" : "Show"}
                            </Button>
                          </span>
                        </div>
                        {open ? <Details key={run.run_id} runId={run.run_id} onOpen={onOpen} /> : null}
                      </CardContent>
                    </Card>
                  </li>
                );
              })}
            </ul>
          )}
          <Pager offset={offset} hasNext={runs.length > PAGE} onChange={setOffset} />
        </>
      )}
    </Loaded>
  );
}
