import { useCallback, useState } from "react";
import type { FindingView } from "../api";
import { FINDING_STATUSES, SEVERITIES, type FindingStatus, type Severity } from "../contracts/types";
import { Badge, type BadgeProps } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { known, useI18n } from "./i18n";
import { Loaded, Note, PAGE, Pager, useLoad, type Rpc } from "./shared";

const SEVERITY: Record<FindingView["severity"], BadgeProps["variant"]> = {
  critical: "destructive",
  high: "destructive",
  medium: "default",
  low: "secondary",
  info: "outline",
};

function Evidence({ runId, evidenceId }: { runId: string; evidenceId: string }) {
  const { t } = useI18n();
  const state = useLoad(
    useCallback((rpc: Rpc) => rpc.call("evidence_get", { run_id: runId, evidence_id: evidenceId }), [runId, evidenceId]),
  );
  return (
    <Loaded state={state}>
      {({ evidence }) =>
        evidence === null ? (
          <Note>{t("evidence.missing")}</Note>
        ) : (
          <figure className="w-full min-w-0">
            <figcaption className="break-all text-xs text-muted-foreground">
              {t("evidence.caption", {
                id: evidence.evidence_id,
                tool: evidence.source_tool,
                version: evidence.source_version,
              })}
              {evidence.slice_encoding === "base64" ? t("evidence.binary") : ""}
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
  const { t } = useI18n();
  return (
    <li>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
          <Badge variant={SEVERITY[finding.severity]}>{t(`severity.${finding.severity}`)}</Badge>
          <span className="min-w-0 break-words font-medium">{finding.title}</span>
          <Badge variant="outline">{t(`finding.${finding.status}`)}</Badge>
          {finding.refuted_by === null ? null : <Badge variant="secondary">{t(`dispute.${finding.refuted_by}`)}</Badge>}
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
  prefix,
  values,
  value,
  onChange,
}: {
  label: string;
  prefix: string;
  values: readonly Value[];
  value: Value | "";
  onChange: (value: Value | "") => void;
}) {
  const { t } = useI18n();
  return (
    <label className="flex items-center gap-2 text-muted-foreground">
      {label}
      <select
        className="h-8 rounded-md border border-input bg-background px-2 text-foreground"
        value={value}
        onChange={(event) => onChange(event.target.value as Value | "")}
      >
        <option value="">{t("findings.all")}</option>
        {values.map((option) => (
          <option key={option} value={option}>
            {known(t, prefix, option)}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Findings({ runId }: { runId: string }) {
  const { t } = useI18n();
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
          label={t("findings.severity")}
          prefix="severity"
          values={[...SEVERITIES].reverse()}
          value={severity}
          onChange={(value) => {
            setSeverity(value);
            setOffset(0);
          }}
        />
        <Filter
          label={t("findings.status")}
          prefix="finding"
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
                {t("findings.closed", { count: closed })}
              </p>
            )}
            {findings.length === 0 ? (
              <Note>
                {t(filtered ? "findings.noneFiltered" : "findings.none")} {t("findings.seeCoverage")}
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
