import { useCallback, useState } from "react";
import type { CoverageDetail, CoverageView } from "../api";
import { Badge, type BadgeProps } from "./components/badge";
import { Card, CardContent } from "./components/card";
import { useI18n } from "./i18n";
import { Loaded, PAGE, Pager, Time, useLoad, type Rpc } from "./shared";

const STATUS: Record<CoverageView["status"], BadgeProps["variant"]> = {
  pass: "secondary",
  fail: "destructive",
  no_data: "outline",
  not_supported: "outline",
};

const OUTCOMES: (keyof CoverageDetail["llm"])[] = [
  "model_refusal",
  "provider_block",
  "evasion",
  "scope_violation",
  "failure",
];

function Summary({ summary }: { summary: CoverageDetail }) {
  const { counts, llm } = summary;
  const { t } = useI18n();
  const gaps = counts.no_data + counts.not_supported;
  const levels = Object.entries(summary.guarantee_levels);
  return (
    <div className="mb-3 space-y-2 text-sm">
      <p className="font-medium">{t("coverage.latestHeader")}</p>
      <p>{t(`verdict.${summary.verdict}`)}</p>
      {gaps === 0 ? null : (
        <p className="font-medium text-destructive">
          {t("coverage.gaps", { count: gaps })}
        </p>
      )}
      <div role="group" aria-label={t("coverage.latestGroup")} className="flex flex-wrap gap-2">
        {(["pass", "fail", "no_data", "not_supported"] as const).map((status) => (
          <Badge key={status} variant={STATUS[status]}>
            {t(`coverage.${status}`)}: {counts[status]}
          </Badge>
        ))}
      </div>
      <p>{t("coverage.outcomesHeader")}</p>
      <div role="group" aria-label={t("coverage.outcomesGroup")} className="flex flex-wrap gap-2">
        {OUTCOMES.map((key) => (
          <Badge key={key} variant={llm[key] === 0 ? "outline" : "destructive"}>
            {t(`llm.${key}`)}: {llm[key]}
          </Badge>
        ))}
      </div>
      <p className="text-muted-foreground">
        {t("coverage.guarantee")}{" "}
        {levels.length === 0
          ? t("coverage.nothingRecorded")
          : levels.map(([level, count]) => `${level} (${count})`).join(", ")}
      </p>
    </div>
  );
}

export function Coverage({ runId }: { runId: string }) {
  const { t } = useI18n();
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
        {t("coverage.showHistory")}
      </label>
      <Loaded state={state}>
        {({ entries, summary }) => (
          <>
            <Summary summary={summary} />
            <ul aria-label={t(history ? "coverage.history" : "coverage.latest")} className="space-y-2">
              {entries.slice(0, PAGE).map((entry, index) => (
                <li key={offset + index}>
                  <Card>
                    <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
                      <Badge variant={STATUS[entry.status]}>{t(`coverage.${entry.status}`)}</Badge>
                      <span className="min-w-0 break-all font-mono text-xs">{entry.coverage_ref}</span>
                      <span className="text-muted-foreground">
                        {entry.source}, {entry.guarantee_level}
                        {entry.llm_status === null ? "" : t("coverage.model", { status: entry.llm_status })}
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
