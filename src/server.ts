import { join } from "node:path";
import {
  PluginCliError,
  cliCommand,
  defineCli,
  experimental_PluginRpcRefusal as RpcRefusal,
  type BbPluginApi,
} from "@get-bb/plugin-sdk";
import { z } from "zod";
import { version } from "../package.json";
import {
  extensionContract,
  panelContract,
  toCoverageDetail,
  toCoverageView,
  toEvidenceView,
  toFindingView,
  toProviderViews,
  toRunView,
  type FindingView,
} from "./api";
import { findPluginRoot, isBuiltinProvider, registerBuiltinProviders, RegisterError } from "./builtin/register";
import { CHANGED } from "./changed";
import { outcomeOf, runCommands, runDetail, type Services } from "./orchestrator/cli";
import { neutralizeModelTokens } from "./orchestrator/neutralize";
import { Orchestrator, OrchestratorError } from "./orchestrator/orchestrator";
import { parseTargetApprovals } from "./orchestrator/plan";
import { verifyOfficialArtifact } from "./orchestrator/release";
import { MAX_TOOL_BYTES, UNTRUSTED, registerRunTools } from "./orchestrator/tools";
import {
  BUILT_IN_CAPABILITIES,
  RUN_PHASES,
  SCHEMA_VERSION,
  SEVERITIES,
  validateContract,
  verifyContracts,
} from "./contracts/index";
import { ProviderHost, approvalKey, parseApprovals, type Announcement } from "./providers/index";
import { RedlineStore } from "./storage/index";

/** The launcher of the built-in provider imports the built bundle and calls this. */
export { runSecurityProvider } from "./builtin/security-provider";

const ANNOUNCED = "announced/";
const MAX_TOOL_FINDINGS = 50;

/** Drops findings from the end until the answer fits the byte limit. */
function boundedAnswer(head: Record<string, unknown>, findings: FindingView[], more: boolean): string {
  for (let kept = findings.length; ; kept -= 1) {
    const text = neutralizeModelTokens(JSON.stringify({
      notice: UNTRUSTED,
      ...head,
      truncated: more || kept < findings.length,
      findings: findings.slice(0, kept),
    }));
    if (kept === 0 || Buffer.byteLength(text) <= MAX_TOOL_BYTES) return text;
  }
}

/** Every line of an approval setting must be a key, or the whole value is refused. */
const approvalList = (parse: (text: string) => Set<string>, shape: string) =>
  z
    .string()
    .max(16_384)
    .refine(
      (text) => parse(text).size === new Set(text.split(/\s+/).filter(Boolean)).size,
      `Every line must be an approval key: ${shape}`,
    );

export default async function plugin(bb: BbPluginApi): Promise<void> {
  const settings = bb.settings.define({
    approvedProviders: {
      type: "string",
      label: "Approved providers",
      description:
        "One approval key per line, as printed by `bb redline providers`. A provider starts only when its exact descriptor and binary hash are listed here.",
      experimental_multiline: true,
      experimental_schema: approvalList(parseApprovals, "<provider id>@<sha256>"),
      default: "",
    },
    approvedTargets: {
      type: "string",
      label: "Approved targets",
      description:
        "One target key per line, as printed by `bb redline run` when it refuses a new manifest. Add a key only for a system you may test.",
      experimental_multiline: true,
      experimental_schema: approvalList(parseTargetApprovals, "<target id>@<sha256>"),
      default: "",
    },
  });
  const approvals = async () => parseApprovals((await settings.get()).approvedProviders);

  const store = RedlineStore.open(bb.storage.database(), (db, statements) => bb.storage.migrate(db, statements));
  const interrupted = store.recoverInterruptedRuns();
  for (const runId of interrupted) {
    store.appendEvent(runId, { type: "run_interrupted", source: "orchestrator", span_id: null, detail: null });
  }
  if (interrupted.length > 0) bb.log.warn(`${interrupted.length} interrupted runs marked as crashed`);

  const announcements = async (): Promise<Announcement[]> => {
    const keys = (await bb.storage.kv.list(ANNOUNCED)).sort();
    return Promise.all(
      keys.map(async (key) => ({
        plugin_id: key.slice(ANNOUNCED.length),
        descriptors: (await bb.storage.kv.get<unknown[]>(key)) ?? [],
      })),
    );
  };
  const providersDirectory = join(bb.storage.experimental_directory(), "providers.d");
  const pluginRoot = await findPluginRoot(import.meta.url);
  const installation = pluginRoot === null ? null : { providersDirectory, pluginRoot, version };
  const providers = new ProviderHost({
    directory: providersDirectory,
    host: { name: "bb-plugin-oxi-redline", version },
    approvals,
    announcements,
  });
  const orchestrator = new Orchestrator({
    store,
    providers,
    targetApprovals: async () => parseTargetApprovals((await settings.get()).approvedTargets),
    // Only the provider this installation itself would write runs the
    // deterministic re-executor of the core.
    trustsReexecution: async (descriptor) =>
      installation !== null && (await isBuiltinProvider(installation, descriptor)),
    onChange: () => bb.realtime.publish(CHANGED, null),
    onError: (message) => bb.log.error(message),
  });
  // Hooks run last first: the runs are stored before their providers are killed.
  bb.onDispose(() => providers.dispose());
  bb.onDispose(() => orchestrator.dispose());
  settings.onChange(() => {
    bb.realtime.publish(CHANGED, null);
    orchestrator.revalidate().catch(() => bb.log.error("approvals could not be checked again"));
  });
  const services: Services = {
    store,
    orchestrator,
    discover: () => providers.discover(),
    register: async (options) => {
      if (installation === null) throw new RegisterError("The installed plugin directory was not found");
      const result = await registerBuiltinProviders(installation, options);
      bb.realtime.publish(CHANGED, null);
      return result;
    },
  };

  const status = async () => {
    const found = await providers.discover();
    return {
      version,
      schema_version: SCHEMA_VERSION,
      runs: store.countRuns(),
      providers: found,
    };
  };
  const requireRun = (runId: string) => {
    if (store.getRun(runId) === null) throw new RpcRefusal({ code: "not_found", message: "The run does not exist" });
  };
  // Approving starts programs with the user's permissions: only the app of the
  // user may do it, never another plugin.
  const requireUser = (caller: { kind: string }) => {
    if (caller.kind !== "client") {
      throw new RpcRefusal({ code: "forbidden", message: "Only the user can change approvals" });
    }
  };
  let approvalWrites: Promise<unknown> = Promise.resolve();
  const changeApprovals = (change: (keys: Set<string>) => void) => {
    const write = approvalWrites.then(async () => {
      const keys = await approvals();
      change(keys);
      await settings.experimental_set({ approvedProviders: [...keys].join("\n") });
    });
    approvalWrites = write.catch(() => {});
    return write;
  };

  bb.rpc.register(panelContract, {
    status: async () => {
      const { providers: found, ...rest } = await status();
      const approved = found.providers.filter((provider) => provider.approved).length;
      return {
        ...rest,
        providers: {
          approved,
          pending: found.providers.length - approved,
          problems: found.problems.length + found.truncated_count,
        },
      };
    },
    runs_list: (page) => ({ runs: store.listRuns(page).map((run) => toRunView(run, outcomeOf(store, run))) }),
    run_get: ({ run_id }) => {
      const detail = runDetail(store, orchestrator, run_id, 50);
      if (detail === null) throw new RpcRefusal({ code: "not_found", message: "The run does not exist" });
      // runDetail already left the token out; the view names its fields.
      return { ...detail, run: toRunView(store.getRun(run_id)!, detail.run.outcome) };
    },
    run_stop: async ({ run_id }) => {
      try {
        const receipt = await orchestrator.stop(run_id);
        return { run_id, state: receipt.state };
      } catch (error) {
        if (error instanceof OrchestratorError) {
          const code = error.code === "not_found" ? "not_found" : "conflict";
          throw new RpcRefusal({ code, message: error.message });
        }
        throw error;
      }
    },
    findings_list: ({ run_id, ...filter }) => {
      requireRun(run_id);
      // Refuted findings are listed like any other and counted apart.
      const { items, hidden: closed } = store.listFindings(run_id, { ...filter, includeHidden: true });
      return { findings: items.map(toFindingView), closed };
    },
    evidence_get: ({ run_id, evidence_id }) => {
      requireRun(run_id);
      const record = store.getEvidence(run_id, evidence_id);
      return { evidence: record === null ? null : toEvidenceView(record) };
    },
    coverage_list: ({ run_id, latest = true, ...page }) => {
      requireRun(run_id);
      return {
        entries: store.listCoverage(run_id, { ...page, latest }).map(toCoverageView),
        summary: toCoverageDetail(store.coverageSummary(run_id), store.coverageBreakdown(run_id)),
      };
    },
    providers_list: async () => {
      const found = await providers.discover();
      return {
        providers: toProviderViews(found),
        problems: found.problems,
        truncated_count: found.truncated_count,
      };
    },
    providers_approve: async ({ approval }, { experimental_caller: caller }) => {
      requireUser(caller);
      const found = await providers.discover();
      if (!found.providers.some((provider) => provider.approval === approval)) {
        throw new RpcRefusal({ code: "not_found", message: "No installed provider has this key; reload the list" });
      }
      await changeApprovals((keys) => keys.add(approval));
      return { approved: true };
    },
    providers_revoke: async ({ approval }, { experimental_caller: caller }) => {
      requireUser(caller);
      await changeApprovals((keys) => keys.delete(approval));
      await orchestrator.revalidate();
      return { approved: false };
    },
  });

  bb.rpc.register(
    extensionContract,
    {
      providers_discover: async () => {
        const found = await providers.discover();
        return {
          schema_version: SCHEMA_VERSION,
          capabilities: [...BUILT_IN_CAPABILITIES],
          providers: toProviderViews(found),
          problems: found.problems,
          truncated_count: found.truncated_count,
        };
      },
      providers_announce: async ({ descriptors }, { experimental_caller: caller }) => {
        if (caller.kind !== "plugin") {
          throw new RpcRefusal({ code: "forbidden", message: "Only a BB plugin can announce providers" });
        }
        const valid = descriptors.map((descriptor) => {
          const result = validateContract("provider-descriptor", descriptor);
          if (!result.ok) throw new RpcRefusal({ code: "invalid", message: result.problems.join("; ") });
          return result.value;
        });
        // The list replaces the previous one of this plugin; empty withdraws it.
        const key = ANNOUNCED + caller.pluginId;
        if (valid.length === 0) await bb.storage.kv.delete(key);
        else await bb.storage.kv.set(key, valid);
        bb.realtime.publish(CHANGED, null);
        await orchestrator.revalidate();
        const approved = await approvals();
        return {
          providers: valid.map((descriptor) => {
            const approval = approvalKey(descriptor);
            return { id: descriptor.id, approval, approved: approved.has(approval) };
          }),
        };
      },
    },
    {
      experimental_discoverable: true,
      experimental_description:
        "Discover OXI Redline providers and announce your own. An announced provider starts only after a human approves it.",
    },
  );

  const json = { type: "boolean", description: "Emit machine-readable JSON" } as const;
  bb.cli.register(
    defineCli({
      name: "redline",
      summary: "Check security, load and resilience of systems you own",
      commands: {
        status: cliCommand({
          summary: "Show runs, providers and approval keys, or one run",
          options: {
            json,
            run: { type: "string", description: "Show one run, with the resume token of a stopped one" },
          },
          run: async ({ options }) => {
            if (options.run !== undefined) return runStatus(options.run, options.json);
            const { providers: found, ...rest } = await status();
            const views = toProviderViews(found);
            const recent = store.listRuns({ limit: 10 }).map((run) => ({
              run_id: run.run_id,
              target_id: run.target_id,
              state: run.state,
              outcome: outcomeOf(store, run),
            }));
            if (options.json) {
              const { problems, truncated_count } = found;
              return {
                exitCode: 0,
                stdout: JSON.stringify({ ok: true, ...rest, recent, providers: views, problems, truncated_count }),
              };
            }
            const lines = [
              `OXI Redline ${version}, contracts ${SCHEMA_VERSION}`,
              `Runs: ${RUN_PHASES.map((phase) => `${rest.runs[phase]} ${phase}`).join(", ")}`,
              ...recent.map(
                (run) =>
                  `  ${run.run_id} ${run.target_id}: ${run.state}${run.outcome === null ? "" : `, ${run.outcome}`}`,
              ),
              views.length === 0 ? "Providers: none installed" : "Providers:",
              ...views.map(
                (view) =>
                  `  ${view.id} ${view.version} from ${view.origin}: ${view.approved ? "approved" : `needs approval, key ${view.approval}`}`,
              ),
              ...found.problems.map((problem) => `  ignored ${problem.entry}: ${problem.reason}`),
              ...(found.truncated_count === 0 ? [] : [`  and ${found.truncated_count} more ignored entries`]),
            ];
            return { exitCode: 0, stdout: lines.join("\n") };
          },
        }),
        ...runCommands(services),
        "verify-release": cliCommand({
          summary: "Check an official release file without running or approving it",
          options: {
            json,
            file: { type: "string", required: true, description: "Absolute artifact path on the plugin host" },
            minimum: { type: "string", description: "Additional minimum release X.Y.Z" },
          },
          run: async ({ options }) => {
            try {
              const receipt = await verifyOfficialArtifact(options.file, options.minimum);
              return {
                exitCode: 0,
                stdout: options.json ? JSON.stringify({ ok: true, ...receipt }) :
                  `Verified ${receipt.file} from ${receipt.release} (SHA-256 ${receipt.sha256})`,
              };
            } catch {
              throw new PluginCliError("Official release verification failed", {
                code: "release_unverified",
                hint: "Check Cosign, the signed manifest, the version floor and the artifact.",
              });
            }
          },
        }),
        "verify-contracts": cliCommand({
          summary: "Check this build against the golden vectors of schemas/v1",
          options: { json },
          run: ({ options }) => {
            const report = verifyContracts();
            if (!report.ok) {
              throw new PluginCliError(`contracts do not match: ${report.problems.slice(0, 10).join(" | ")}`, {
                code: "contract_mismatch",
                hint: "Reinstall the plugin. If it persists, report it.",
              });
            }
            const { fixtures, ndjson_vectors, sanitizer_vectors, finding_id_vectors } = report.checked;
            return {
              exitCode: 0,
              stdout: options.json
                ? JSON.stringify(report)
                : `Contracts ${report.schema_version} match: ${fixtures} fixtures, ${ndjson_vectors} NDJSON vectors, ${sanitizer_vectors} sanitizer vectors, ${finding_id_vectors} finding id vectors`,
            };
          },
        }),
      },
    }),
  );

  /** One run for the owner of the machine: only here the resume token shows. */
  function runStatus(runId: string, asJson: boolean) {
    const detail = runDetail(store, orchestrator, runId, 20);
    if (detail === null) throw new PluginCliError("The run does not exist", { code: "not_found" });
    const { run, assessment, coverage } = detail;
    const stopped = run.state === "suspended" || run.state === "crashed";
    const token = stopped ? store.getRun(runId)!.resume_token : null;
    if (asJson) return { exitCode: 0, stdout: JSON.stringify({ ok: true, ...detail, resume_token: token }) };
    const lines = [
      `${run.run_id} ${run.target_id}: ${run.state}${detail.stop_reason === null ? "" : ` (${detail.stop_reason})`}`,
      `Outcome: ${run.outcome ?? "not stopped yet"}`,
      assessment.statement,
      `Coverage: ${coverage.pass} passed, ${coverage.fail} failed, ${coverage.no_data} no data, ${coverage.not_supported} not supported`,
      `Spent: ${detail.spent_usd.toFixed(4)} of ${run.token_budget_usd} USD`,
      ...detail.steps.map((step) => `  step ${step.provider}${step.id ? ` (${step.id})` : ""}: ${step.state}, ${step.failures} failures`),
      ...detail.events.map(
        (event) => `  ${event.ts} ${event.type} ${event.source}${event.detail === null ? "" : `: ${event.detail}`}`,
      ),
      ...(token === null ? [] : [`Resume token (works once): ${token}`]),
    ];
    return { exitCode: 0, stdout: lines.join("\n") };
  }

  registerRunTools(bb, services);

  bb.agents.registerTool({
    name: "redline_findings",
    description:
      "Read findings and the coverage verdict of an OXI Redline run. Without run_id it reads the newest run. Read-only.",
    parameters: z
      .object({
        run_id: z.string().max(80).optional(),
        min_severity: z.enum(SEVERITIES).default("info"),
        limit: z.number().int().min(1).max(MAX_TOOL_FINDINGS).default(20),
      })
      .strict(),
    execute: async ({ run_id, min_severity, limit }) => {
      const run = run_id === undefined ? store.listRuns({ limit: 1 })[0] : store.getRun(run_id);
      if (run === undefined || run === null) {
        const text = run_id === undefined ? "There are no runs yet." : "The run does not exist.";
        return { content: [{ type: "text", text }], isError: run_id !== undefined };
      }
      // Findings come ordered by severity, so one extra item tells if more match.
      const { items, hidden: closed } = store.listFindings(run.run_id, { limit: limit + 1, includeHidden: true });
      const minimum = SEVERITIES.indexOf(min_severity);
      const matching = items.filter((finding) => SEVERITIES.indexOf(finding.severity) >= minimum);
      const answer = boundedAnswer(
        {
          run_id: run.run_id,
          target_id: run.target_id,
          state: run.state,
          outcome: outcomeOf(store, run),
          coverage: store.coverageSummary(run.run_id),
          closed_findings: closed,
        },
        matching.slice(0, limit).map(toFindingView),
        matching.length > limit,
      );
      return answer;
    },
  });
}
