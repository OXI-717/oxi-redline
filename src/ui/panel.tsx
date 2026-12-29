import { useState } from "react";
import type { RunView } from "../api";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "./components/tabs";
import { Coverage } from "./coverage";
import { Findings } from "./findings";
import { Launch } from "./launch";
import { Providers } from "./providers";
import { Runs } from "./runs";
import { Note } from "./shared";

export function RedlinePanel() {
  const [tab, setTab] = useState("runs");
  const [run, setRun] = useState<Pick<RunView, "run_id" | "target_id"> | null>(null);
  // Mounted from the first visit on, so that a half filled form survives the other tabs.
  const [launched, setLaunched] = useState(false);
  const pick = <Note>Select a run first.</Note>;
  return (
    <div data-bb-plugin="oxi-redline" className="h-full min-h-0 flex-1 overflow-y-auto">
      <div className="mx-auto box-border w-full max-w-3xl px-4 pb-4 pt-3 md:px-5 md:pt-4">
        <Tabs
          value={tab}
          onValueChange={(next) => {
            setTab(next);
            if (next === "launch") setLaunched(true);
          }}
        >
          <div className="flex flex-wrap items-center gap-3">
            {/* Five tabs do not fit one line of a phone: they wrap. */}
            <TabsList className="h-auto max-w-full flex-wrap justify-start">
              <TabsTrigger value="runs">Runs</TabsTrigger>
              <TabsTrigger value="launch">Launch</TabsTrigger>
              <TabsTrigger value="findings">Findings</TabsTrigger>
              <TabsTrigger value="coverage">Coverage</TabsTrigger>
              <TabsTrigger value="providers">Providers</TabsTrigger>
            </TabsList>
            {run === null ? null : (
              <span className="min-w-0 truncate text-sm text-muted-foreground">
                {run.target_id} <span className="font-mono text-xs">{run.run_id}</span>
              </span>
            )}
          </div>
          <TabsContent value="runs">
            <Runs selected={run?.run_id ?? null} onSelect={setRun} onOpen={setTab} />
          </TabsContent>
          <TabsContent value="launch" {...(launched ? { forceMount: true } : {})} hidden={tab !== "launch"}>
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
        </Tabs>
      </div>
    </div>
  );
}
