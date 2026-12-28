import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useRealtime, useRpc } from "@get-bb/plugin-sdk/app";
import type { CoverageView, FindingView, RunView, panelContract } from "../api";
import { CHANGED } from "../changed";
import { Badge, type BadgeProps } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./components/tabs";

const localTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const PAGE = 50;
type Rpc = ReturnType<typeof useRpc<typeof panelContract>>;
type Load<T> = { data: T | null; error: string | null };

/** Loads data, and again after every change signal. Stale answers are dropped. */
function useLoad<T>(load: (rpc: Rpc) => Promise<T>): Load<T> {
  const rpc = useRpc<typeof panelContract>();
  const [state, setState] = useState<Load<T>>({ data: null, error: null });
  const [version, setVersion] = useState(0);
  useRealtime(
    CHANGED,
    useCallback(() => setVersion((current) => current + 1), []),
  );
  useEffect(() => {
    let current = true;
    load(rpc).then(
      (data) => current && setState({ data, error: null }),
      (cause: unknown) =>
        current && setState({ data: null, error: cause instanceof Error ? cause.message : "Loading failed" }),
    );
    return () => {
      current = false;
    };
  }, [rpc, load, version]);
  return state;
}

function Note({ children }: { children: ReactNode }) {
  return (
    <p
      role="status"
      className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-sm text-muted-foreground"
    >
      {children}
    </p>
  );
}

function Loaded<T>({ state, children }: { state: Load<T>; children: (data: T) => ReactNode }) {
  if (state.error !== null) {
    return (
      <p role="alert" className="text-sm text-destructive">
        {state.error}
      </p>
    );
  }
  return state.data === null ? <Note>Loading…</Note> : children(state.data);
}

function Pager({ offset, shown, onChange }: { offset: number; shown: number; onChange: (offset: number) => void }) {
  if (offset === 0 && shown < PAGE) return null;
  return (
    <div className="mt-3 flex justify-end gap-2">
      <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => onChange(offset - PAGE)}>
        Previous
      </Button>
      <Button variant="outline" size="sm" disabled={shown < PAGE} onClick={() => onChange(offset + PAGE)}>
        Next
      </Button>
    </div>
  );
}

function Row({ children }: { children: ReactNode }) {
  return (
    <li>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">{children}</CardContent>
      </Card>
    </li>
  );
}

const SEVERITY: Record<FindingView["severity"], BadgeProps["variant"]> = {
  critical: "destructive",
  high: "destructive",
  medium: "default",
  low: "secondary",
  info: "outline",
};

const COVERAGE: Record<CoverageView["status"], { label: string; variant: BadgeProps["variant"] }> = {
  pass: { label: "Passed", variant: "secondary" },
  fail: { label: "Failed", variant: "destructive" },
  no_data: { label: "No data", variant: "outline" },
  not_supported: { label: "Not supported", variant: "outline" },
};

const VERDICT = {
  clean: "Every recorded check passed and there are no open findings.",
  findings: "There are findings or failed checks.",
  incomplete: "Incomplete: the run has not finished, or some checks have no data. This is not a clean result.",
  no_coverage: "Nothing was checked yet. This is not a clean result.",
} as const;

function Runs({ selected, onSelect }: { selected: string | null; onSelect: (run: RunView) => void }) {
  const [offset, setOffset] = useState(0);
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("runs_list", { limit: PAGE, offset }), [offset]));
  return (
    <Loaded state={state}>
      {({ runs }) => (
        <>
          {runs.length === 0 ? (
            <Note>No runs yet.</Note>
          ) : (
            <ul className="space-y-2">
              {runs.map((run) => (
                <Row key={run.run_id}>
                  <span className="font-medium">{run.target_id}</span>
                  <Badge variant={run.state === "crashed" ? "destructive" : "secondary"}>{run.state}</Badge>
                  <time className="text-muted-foreground" dateTime={run.created_at}>
                    {localTime.format(new Date(run.created_at))}
                  </time>
                  <Button
                    className="ml-auto"
                    variant="outline"
                    size="sm"
                    aria-pressed={run.run_id === selected}
                    aria-label={`Show run ${run.run_id}`}
                    onClick={() => onSelect(run)}
                  >
                    {run.run_id === selected ? "Selected" : "Show"}
                  </Button>
                </Row>
              ))}
            </ul>
          )}
          <Pager offset={offset} shown={runs.length} onChange={setOffset} />
        </>
      )}
    </Loaded>
  );
}

function Findings({ runId }: { runId: string }) {
  const [offset, setOffset] = useState(0);
  const [includeHidden, setIncludeHidden] = useState(false);
  const state = useLoad(
    useCallback(
      (rpc: Rpc) => rpc.call("findings_list", { run_id: runId, include_hidden: includeHidden, limit: PAGE, offset }),
      [runId, includeHidden, offset],
    ),
  );
  return (
    <Loaded state={state}>
      {({ findings, hidden }) => (
        <>
          {hidden === 0 ? null : (
            <p className="mb-3 flex items-center gap-2 text-sm text-muted-foreground">
              {hidden} refuted by a person or a deterministic check
              <Button
                variant="ghost"
                size="sm"
                aria-pressed={includeHidden}
                onClick={() => {
                  setIncludeHidden(!includeHidden);
                  setOffset(0);
                }}
              >
                {includeHidden ? "Hide" : "Show"}
              </Button>
            </p>
          )}
          {findings.length === 0 ? (
            <Note>No findings here. See Coverage for what was actually checked.</Note>
          ) : (
            <ul className="space-y-2">
              {findings.map((finding) => (
                <Row key={finding.finding_id}>
                  <Badge variant={SEVERITY[finding.severity]}>{finding.severity}</Badge>
                  <span className="min-w-0 break-words font-medium">{finding.title}</span>
                  <Badge variant="outline">
                    {finding.refuted_by === "llm" ? "disputed by a model" : finding.status.replace("_", " ")}
                  </Badge>
                  <span className="w-full break-all font-mono text-xs text-muted-foreground">
                    {finding.asset} {finding.location}
                  </span>
                </Row>
              ))}
            </ul>
          )}
          <Pager offset={offset} shown={findings.length} onChange={setOffset} />
        </>
      )}
    </Loaded>
  );
}

function Coverage({ runId }: { runId: string }) {
  const [offset, setOffset] = useState(0);
  const state = useLoad(
    useCallback((rpc: Rpc) => rpc.call("coverage_list", { run_id: runId, limit: PAGE, offset }), [runId, offset]),
  );
  return (
    <Loaded state={state}>
      {({ entries, summary }) => (
        <>
          <p className="mb-3 text-sm">{VERDICT[summary.verdict]}</p>
          <p className="mb-3 flex flex-wrap gap-2">
            {(["pass", "fail", "no_data", "not_supported"] as const).map((status) => (
              <Badge key={status} variant={COVERAGE[status].variant}>
                {COVERAGE[status].label}: {summary.counts[status]}
              </Badge>
            ))}
          </p>
          <ul className="space-y-2">
            {entries.map((entry, index) => (
              <Row key={`${offset + index}`}>
                <Badge variant={COVERAGE[entry.status].variant}>{COVERAGE[entry.status].label}</Badge>
                <span className="min-w-0 break-all font-mono text-xs">{entry.coverage_ref}</span>
                <span className="text-muted-foreground">
                  {entry.source}, {entry.guarantee_level}
                </span>
                {entry.reason === null ? null : (
                  <span className="w-full break-words text-muted-foreground">{entry.reason}</span>
                )}
              </Row>
            ))}
          </ul>
          <Pager offset={offset} shown={entries.length} onChange={setOffset} />
        </>
      )}
    </Loaded>
  );
}

export function RedlinePanel() {
  const [tab, setTab] = useState("runs");
  const [run, setRun] = useState<RunView | null>(null);
  const pick = <Note>Select a run first.</Note>;
  return (
    <div data-bb-plugin="oxi-redline" className="h-full min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto box-border w-full max-w-3xl px-4 pb-4 pt-3 md:px-5 md:pt-4">
        <Tabs value={tab} onValueChange={setTab}>
          <div className="flex flex-wrap items-center gap-3">
            <TabsList>
              <TabsTrigger value="runs">Runs</TabsTrigger>
              <TabsTrigger value="findings">Findings</TabsTrigger>
              <TabsTrigger value="coverage">Coverage</TabsTrigger>
            </TabsList>
            {run === null ? null : (
              <span className="min-w-0 truncate text-sm text-muted-foreground">
                {run.target_id} <span className="font-mono text-xs">{run.run_id}</span>
              </span>
            )}
          </div>
          <TabsContent value="runs">
            <Runs
              selected={run?.run_id ?? null}
              onSelect={(next) => {
                setRun(next);
                setTab("findings");
              }}
            />
          </TabsContent>
          <TabsContent value="findings">
            {run === null ? pick : <Findings key={run.run_id} runId={run.run_id} />}
          </TabsContent>
          <TabsContent value="coverage">
            {run === null ? pick : <Coverage key={run.run_id} runId={run.run_id} />}
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}
