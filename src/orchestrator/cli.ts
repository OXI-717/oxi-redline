// `bb redline` commands. They hold no logic of their own: the store, the
// provider host and the orchestrator decide.
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { isAbsolute } from "node:path";
import {
  PLUGIN_CLI_OUTPUT_MAX_BYTES,
  PluginCliError,
  cliCommand,
  type PluginCliCommand,
  type PluginCliContext,
  type PluginCliResult,
} from "@get-bb/plugin-sdk";
import { toProviderViews } from "../api";
import type { RunState } from "../contracts/index";
import type { Discovery } from "../providers/index";
import type { RedlineStore } from "../storage/index";
import { OrchestratorError, readProgress, type Orchestrator, type Started } from "./orchestrator";
import { runOutcome, type RunOutcome } from "./outcome";
import { MAX_PLAN_BYTES, PlanError, parsePlan, type RunPlan } from "./plan";
import { REPORT_FORMATS, assess, collectReport, reportChunks, writeReport } from "./report";

export interface Services {
  store: RedlineStore;
  orchestrator: Orchestrator;
  discover: () => Promise<Discovery>;
}

export async function readPlanFile(path: string): Promise<RunPlan> {
  if (!isAbsolute(path)) throw new PlanError("The plan path must be absolute on the plugin host");
  const unreadable = () => new PlanError("The plan file cannot be read as a regular file of at most 1 MiB");
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0)).catch(() => {
    throw unreadable();
  });
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size > MAX_PLAN_BYTES) throw unreadable();
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(await file.readFile());
    } catch {
      throw unreadable();
    }
    return parsePlan(text);
  } finally {
    await file.close();
  }
}

/** Turns refusals into CLI errors. Their messages carry no input values. */
export async function refusals<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    if (error instanceof PlanError) throw new PluginCliError(error.message, { code: "invalid_plan" });
    if (error instanceof OrchestratorError) throw new PluginCliError(error.message, { code: error.code });
    throw error;
  }
}

/** What a run found, from its ledger and the reason it stopped. */
export function outcomeOf(store: RedlineStore, run: RunState): RunOutcome | null {
  const reason = readProgress(store, run.run_id)?.stop_reason ?? null;
  return runOutcome(run.state, reason, store.coverageSummary(run.run_id).verdict);
}

/** The state of one run, without its resume token. */
export function runDetail(store: RedlineStore, orchestrator: Orchestrator, runId: string, events: number) {
  const run = store.getRun(runId);
  if (run === null) return null;
  const { resume_token: _token, ...view } = run;
  const progress = readProgress(store, runId);
  return {
    run: { ...view, outcome: outcomeOf(store, run) },
    active: orchestrator.isActive(runId),
    spent_usd: store.spent(runId),
    stop_reason: progress?.stop_reason ?? null,
    steps: progress?.steps ?? [],
    live: orchestrator.live(runId),
    events: store.listEvents(runId, events),
    events_dropped: store.getPlan(runId)?.events_dropped ?? 0,
    assessment: assess(store, runId),
    coverage: store.coverageSummary(runId).counts,
  };
}

const json = { type: "boolean", description: "Emit machine-readable JSON" } as const;
const plan = {
  type: "string",
  required: true,
  description: "Absolute path of the plan JSON on the plugin host",
} as const;
const wait = {
  type: "boolean",
  description: "Wait for the run to end; disconnecting the command stops the run",
} as const;
const runId = [{ name: "run_id", required: true, description: "Run id" }] as const;

async function follow(
  { store, orchestrator }: Services,
  started: Started,
  options: { json: boolean; wait: boolean },
  ctx: PluginCliContext,
): Promise<PluginCliResult> {
  const id = started.run_id;
  if (!options.wait) {
    return {
      exitCode: 0,
      stdout: options.json
        ? JSON.stringify({ ok: true, run_id: id, state: "running" })
        : `Started ${id}. Follow it with \`bb redline status --run ${id}\`.`,
    };
  }
  // Like a foreground command: when its caller goes away, the run stops.
  const signal = ctx.signal;
  const receipt = await new Promise<Awaited<Started["done"]>>((resolve, reject) => {
    const stop = () => {
      // Adopt the stop result immediately, even if done settles before stop returns.
      resolve(orchestrator.stop(id).catch(() => {
        throw new PluginCliError("Could not confirm the run stopped", { code: "stop_failed" });
      }));
    };
    signal?.addEventListener("abort", stop, { once: true });
    if (signal?.aborted) stop();
    started.done.then(resolve, reject).finally(() => signal?.removeEventListener("abort", stop));
  });
  const assessment = assess(store, id);
  const ok = receipt.state === "completed";
  return {
    exitCode: ok ? 0 : 2,
    stdout: options.json
      ? JSON.stringify({ ok, ...receipt, assessment })
      : [
          `${id} is ${receipt.state}${receipt.stop_reason === null ? "" : ` (${receipt.stop_reason})`}`,
          `Outcome: ${receipt.outcome ?? "not stopped yet"}`,
          assessment.statement,
        ].join("\n"),
  };
}

export function runCommands(services: Services): Record<string, PluginCliCommand> {
  const { store, orchestrator, discover } = services;
  return {
    run: cliCommand({
      summary: "Start a run from an approved plan",
      options: { json, plan, wait },
      run: ({ options }, ctx) =>
        refusals(async () => follow(services, await orchestrator.start(await readPlanFile(options.plan)), options, ctx)),
    }),
    resume: cliCommand({
      summary: "Continue a suspended or crashed run",
      options: {
        json,
        plan,
        wait,
        token: {
          type: "string",
          required: true,
          description: "Resume token from `bb redline status --run <run_id>`; works once",
        },
      },
      positionals: runId,
      run: ({ options, positionals }, ctx) =>
        refusals(async () => {
          const next = await readPlanFile(options.plan);
          return follow(services, await orchestrator.resume(positionals.run_id, options.token, next), options, ctx);
        }),
    }),
    stop: cliCommand({
      summary: "Kill the providers of an active run and suspend it",
      options: { json },
      positionals: runId,
      run: ({ options, positionals }) =>
        refusals(async () => {
          const receipt = await orchestrator.stop(positionals.run_id);
          return {
            exitCode: 0,
            stdout: options.json
              ? JSON.stringify({ ok: true, ...receipt })
              : `${receipt.run_id} is ${receipt.state} (${receipt.stop_reason ?? "finished"})`,
          };
        }),
    }),
    report: cliCommand({
      summary: "Export one run as SARIF 2.1.0, JSONL or Markdown",
      options: {
        format: { type: "enum", values: REPORT_FORMATS, default: "markdown", description: "Report format" },
        output: { type: "string", description: "Absolute path of a new file on the plugin host" },
      },
      positionals: runId,
      run: async ({ options, positionals }) => {
        const chunks = reportChunks(store, positionals.run_id, options.format);
        if (chunks === null) throw new PluginCliError("The run does not exist", { code: "not_found" });
        if (options.output === undefined) {
          const { text, truncated } = collectReport(chunks, PLUGIN_CLI_OUTPUT_MAX_BYTES);
          if (truncated) {
            throw new PluginCliError("The report is too large for stdout", {
              code: "report_too_large",
              hint: "Use --output to write it to a file.",
            });
          }
          return { exitCode: 0, stdout: text };
        }
        if (!isAbsolute(options.output)) {
          throw new PluginCliError("The output path must be absolute", { code: "invalid_output" });
        }
        try {
          writeReport(options.output, chunks);
        } catch (error) {
          // Only a failure of the file system is the caller's to fix.
          if (typeof (error as NodeJS.ErrnoException).syscall !== "string") throw error;
          throw new PluginCliError("The report file cannot be created; it must not exist yet", {
            code: "invalid_output",
          });
        }
        return { exitCode: 0, stdout: `Wrote the ${options.format} report of ${positionals.run_id}` };
      },
    }),
    providers: cliCommand({
      summary: "List providers, their approval keys and what was ignored",
      options: { json },
      run: async ({ options }) => {
        const found = await discover();
        const views = toProviderViews(found);
        const { problems, truncated_count } = found;
        if (options.json) {
          return { exitCode: 0, stdout: JSON.stringify({ ok: true, providers: views, problems, truncated_count }) };
        }
        const lines = [
          views.length === 0 ? "Providers: none installed" : "Providers:",
          ...views.flatMap((view) => [
            `  ${view.id} ${view.version} from ${view.origin}: ${view.approved ? "approved" : "needs approval"}`,
            `    key ${view.approval}`,
            `    requires ${view.capabilities.join(", ") || "nothing"}`,
          ]),
          ...problems.map((problem) => `  ignored ${problem.entry}: ${problem.reason}`),
          ...(truncated_count === 0 ? [] : [`  and ${truncated_count} more ignored entries`]),
        ];
        return { exitCode: 0, stdout: lines.join("\n") };
      },
    }),
  };
}
