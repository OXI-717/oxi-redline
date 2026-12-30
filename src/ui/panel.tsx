import { useState } from "react";
import type { RunView } from "../api";
import { Button } from "./components/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./components/tabs";
import { Coverage } from "./coverage";
import { Findings } from "./findings";
import { I18nProvider, useI18n } from "./i18n";
import { Launch } from "./launch";
import { Providers } from "./providers";
import { Runs } from "./runs";
import { Sandbox } from "./sandbox";
import { Note } from "./shared";

const TABS = ["runs", "launch", "findings", "coverage", "providers", "sandbox"] as const;

function LanguageToggle() {
  const { locale, setLocale, t } = useI18n();
  return (
    <div role="group" aria-label={t("panel.language")} className="ml-auto flex shrink-0 gap-1">
      {(["en", "ru"] as const).map((entry) => (
        <Button
          key={entry}
          variant="ghost"
          size="sm"
          className="h-7 px-2 text-xs"
          aria-pressed={locale === entry}
          onClick={() => setLocale(entry)}
        >
          {entry.toUpperCase()}
        </Button>
      ))}
    </div>
  );
}

function Panel() {
  const { locale, t } = useI18n();
  const [tab, setTab] = useState("runs");
  const [run, setRun] = useState<Pick<RunView, "run_id" | "target_id"> | null>(null);
  // Mounted from the first visit on, so that a half filled form survives the other tabs.
  const [visited, setVisited] = useState<ReadonlySet<string>>(new Set());
  const open = (next: string) => {
    setTab(next);
    setVisited((old) => new Set(old).add(next));
  };
  const kept = (name: string) => ({
    value: name,
    hidden: tab !== name,
    ...(visited.has(name) ? { forceMount: true as const } : {}),
  });
  const pick = <Note>{t("panel.selectRun")}</Note>;
  return (
    <div data-bb-plugin="oxi-redline" lang={locale} className="h-full min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto box-border w-full max-w-3xl px-4 pb-4 pt-3 md:px-5 md:pt-4">
        <Tabs value={tab} onValueChange={open}>
          <div className="flex flex-wrap items-center gap-3">
            {/* The tabs do not fit one line of a phone: they wrap. */}
            <TabsList className="h-auto max-w-full flex-wrap justify-start">
              {TABS.map((name) => (
                <TabsTrigger key={name} value={name}>
                  {t(`tab.${name}`)}
                </TabsTrigger>
              ))}
            </TabsList>
            {run === null ? null : (
              <span className="min-w-0 truncate text-sm text-muted-foreground">
                {run.target_id} <span className="font-mono text-xs">{run.run_id}</span>
              </span>
            )}
            <LanguageToggle />
          </div>
          <TabsContent value="runs">
            <Runs selected={run?.run_id ?? null} onSelect={setRun} onOpen={open} />
          </TabsContent>
          <TabsContent {...kept("launch")}>
            <Launch
              onStarted={(started) => {
                setRun(started);
                setTab("runs");
              }}
            />
          </TabsContent>
          <TabsContent value="findings">
            {run === null ? pick : <Findings key={run.run_id} runId={run.run_id} />}
          </TabsContent>
          <TabsContent value="coverage">
            {run === null ? pick : <Coverage key={run.run_id} runId={run.run_id} />}
          </TabsContent>
          <TabsContent value="providers">
            <Providers />
          </TabsContent>
          <TabsContent {...kept("sandbox")}>
            <Sandbox active={tab === "sandbox"} />
          </TabsContent>
        </Tabs>
      </div>
    </div>
  );
}

export function RedlinePanel() {
  return (
    <I18nProvider>
      <Panel />
    </I18nProvider>
  );
}
