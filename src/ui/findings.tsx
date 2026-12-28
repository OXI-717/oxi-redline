import { useCallback, useState } from "react";
import type { FindingView } from "../api";
import { FINDING_STATUSES, SEVERITIES, type FindingStatus, type Severity } from "../contracts/types";
import { Badge, type BadgeProps } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Loaded, Note, PAGE, Pager, useLoad, type Rpc } from "./shared";

const SEVERITY: Record<FindingView["severity"], BadgeProps["variant"]> = {
  critical: "destructive",
  high: "destructive",
  medium: "default",
  low: "secondary",
  info: "outline",
};

const DISPUTE: Record<NonNullable<FindingView["refuted_by"]>, string> = {
  llm: "disputed by a model",
  human: "closed by a person",
  deterministic_check: "closed by a check",
};

function Evidence({ runId, evidenceId }: { runId: string; evidenceId: string }) {
  const state = useLoad(
    useCallback((rpc: Rpc) => rpc.call("evidence_get", { run_id: runId, evidence_id: evidenceId }), [runId, evidenceId]),
  );
  return (
    <Loaded state={state}>
      {({ evidence }) =>
        evidence === null ? (
          <Note>This evidence is not stored.</Note>
        ) : (
          <figure className="w-full min-w-0">
            <figcaption className="break-all text-xs text-muted-foreground">
              {evidence.evidence_id} from {evidence.source_tool} {evidence.source_version}, sanitized
              {evidence.slice_encoding === "base64" ? ", binary shown as base64" : ""}
            </figcaption>
            <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded-md bg-muted p-2 font-mono text-xs">
              {evidence.verbatim_slice}
            </pre>
          </figure>
        )
      }
    </Loaded>
  );
}

function Finding({ runId, finding }: { runId: string; finding: FindingView }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <li>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
          <Badge variant={SEVERITY[finding.severity]}>{finding.severity}</Badge>
          <span className="min-w-0 break-words font-medium">{finding.title}</span>
          <Badge variant="outline">{finding.status.replace("_", " ")}</Badge>
          {finding.refuted_by === null ? null : <Badge variant="secondary">{DISPUTE[finding.refuted_by]}</Badge>}
          <span className="w-full break-all font-mono text-xs text-muted-foreground">
            {finding.asset} {finding.location}
          </span>
          {finding.evidence_ids.map((id) => (
            <Button
              key={id}
              variant="ghost"
              size="sm"
              className="max-w-full font-mono"
              aria-expanded={open === id}
              onClick={() => setOpen(open === id ? null : id)}
            >
              <span className="min-w-0 truncate" title={id}>
                {id}
              </span>
            </Button>
          ))}
          {open === null ? null : <Evidence key={open} runId={runId} evidenceId={open} />}
        </CardContent>
      </Card>
    </li>
  );
}

function Filter<Value extends string>({
  label,
  values,
  value,
  onChange,
}: {
  label: string;
  values: readonly Value[];
  value: Value | "";
  onChange: (value: Value | "") => void;
}) {
  return (
    <label className="flex items-center gap-2 text-muted-foreground">
      {label}
      <select
        className="h-8 rounded-md border border-input bg-background px-2 text-foreground"
        value={value}
        onChange={(event) => onChange(event.target.value as Value | "")}
      >
        <option value="">all</option>
        {values.map((option) => (
          <option key={option} value={option}>
            {option.replace("_", " ")}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Findings({ runId }: { runId: string }) {
  const [offset, setOffset] = useState(0);
  const [severity, setSeverity] = useState<Severity | "">("");
  const [status, setStatus] = useState<FindingStatus | "">("");
  const state = useLoad(
    useCallback(
      (rpc: Rpc) =>
        rpc.call("findings_list", {
          run_id: runId,
          ...(severity === "" ? {} : { severity }),
          ...(status === "" ? {} : { status }),
          limit: PAGE + 1,
          offset,
        }),
      [runId, severity, status, offset],
    ),
  );
  const filtered = severity !== "" || status !== "";
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-4 text-sm">
        <Filter
          label="Severity"
          values={[...SEVERITIES].reverse()}
          value={severity}
          onChange={(value) => {
            setSeverity(value);
            setOffset(0);
          }}
        />
        <Filter
          label="Evidence status"
          values={FINDING_STATUSES}
          value={status}
          onChange={(value) => {
            setStatus(value);
            setOffset(0);
          }}
        />
      </div>
      <Loaded state={state}>
        {({ findings, closed }) => (
          <>
            {closed === 0 ? null : (
              <p className="mb-3 text-sm text-muted-foreground">
                Closed by a person or a deterministic check: {closed}. They stay in the list.
              </p>
            )}
            {findings.length === 0 ? (
              <Note>
                {filtered ? "No findings match these filters." : "No findings here."} See Coverage for what was actually
                checked.
              </Note>
            ) : (
              <ul className="space-y-2">
                {findings.slice(0, PAGE).map((finding) => (
                  <Finding key={finding.finding_id} runId={runId} finding={finding} />
                ))}
              </ul>
            )}
            <Pager offset={offset} hasNext={findings.length > PAGE} onChange={setOffset} />
          </>
        )}
      </Loaded>
    </>
  );
}
