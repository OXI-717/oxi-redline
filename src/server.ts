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
  type RunStartInput,
  type TargetView,
} from "./api";
import { findPluginRoot, isBuiltinProvider, registerBuiltinProviders, RegisterError } from "./builtin/register";
import { CHANGED } from "./changed";
import { modulePlan, outcomeOf, readLocalFile, runCommands, runDetail, type Services } from "./orchestrator/cli";
import { neutralizeModelTokens } from "./orchestrator/neutralize";
import { Orchestrator, OrchestratorError } from "./orchestrator/orchestrator";
import { PlanError, parsePlan, parseTargetApprovals, type RunPlan } from "./orchestrator/plan";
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
import { SANDBOX_REFUSALS } from "./sandbox-api";
import { parseSandboxProviders, sandboxService } from "./sandbox";
import { RedlineStore } from "./storage/index";
import { TargetError, parseManifest, targetStore, type SavedTarget } from "./targets";

/** The launcher of the built-in provider imports the built bundle and calls this. */
export { runSecurityProvider } from "./builtin/security-provider";

const ANNOUNCED = "announced/";
const MAX_TOOL_FINDINGS = 50;
const MAX_APPROVAL_TEXT = 16_384;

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
    .max(MAX_APPROVAL_TEXT)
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
    sandboxProviders: {
      type: "string",
      label: "Sandbox providers",
      description:
        "Only without a sandbox plugin: the BB provider ids that run isolated, one per line. The Sandbox tab starts threads on these and on no other.",
      experimental_multiline: true,
      experimental_schema: z
        .string()
        .max(MAX_APPROVAL_TEXT)
        .refine(
          (text) => parseSandboxProviders(text).length === new Set(text.split("\n").map((l) => l.trim()).filter(Boolean)).size,
          "Every line must be one provider id without spaces",
        ),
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
  const requireUser = (caller: { kind: string }, message = "Only the user can change approvals") => {
    if (caller.kind !== "client") throw new RpcRefusal({ code: "forbidden", message });
  };
  // Every write of approvals and targets waits for the one before it.
  let writes: Promise<unknown> = Promise.resolve();
  const serialized = <T>(work: () => Promise<T>): Promise<T> => {
    const next = writes.then(work);
    writes = next.catch(() => {});
    return next;
  };
  const changeApprovals = (
    setting: "approvedProviders" | "approvedTargets",
    change: (keys: Set<string>) => void,
  ) =>
    serialized(async () => {
      const parse = setting === "approvedProviders" ? parseApprovals : parseTargetApprovals;
      const keys = parse((await settings.get())[setting]);
      change(keys);
      const text = [...keys].join("\n");
      if (text.length > MAX_APPROVAL_TEXT) {
        throw new RpcRefusal({ code: "conflict", message: "The approval list is full; revoke an old key first" });
      }
      await settings.experimental_set(
        setting === "approvedProviders" ? { approvedProviders: text } : { approvedTargets: text },
      );
    });

  const sandbox = sandboxService({ bb, providers: async () => (await settings.get()).sandboxProviders });
  const targets = targetStore(bb.storage.kv);
  const approvedTargets = async () => parseTargetApprovals((await settings.get()).approvedTargets);
  const targetView = (saved: SavedTarget, approved: Set<string>): TargetView => {
    const approval = targets.key(saved);
    return {
      target_id: saved.manifest.target_id,
      approval,
      approved: approved.has(approval),
      manifest: saved.manifest,
      updated_at: saved.updated_at,
    };
  };
  const listTargets = async (): Promise<TargetView[]> => {
    const approved = await approvedTargets();
    const saved = (await targets.list()).map((entry) => targetView(entry, approved));
    const known = new Set(saved.map((view) => view.approval));
    // A key without a saved manifest is listed too, so that it can be revoked.
    const others = [...approved]
      .filter((key) => !known.has(key))
      .sort()
      .map((key) => ({
        target_id: key.slice(0, key.indexOf("@")),
        approval: key,
        approved: true,
        manifest: null,
        updated_at: null,
      }));
    return [...saved, ...others];
  };

  /** The plan a launch request of the panel stands for. */
  const launchPlan = async (request: RunStartInput): Promise<RunPlan> => {
    if (request.mode === "plan") return parsePlan(request.plan);
    const saved = await targets.get(request.target_id);
    if (saved === null) throw new RpcRefusal({ code: "not_found", message: "No target with this id is saved" });
    return modulePlan(saved.manifest, {
      module: request.module,
      parameters: request.parameters ?? {},
      level: request.level,
      revision: request.code_revision,
      budget: request.token_budget_usd,
    });
  };
  /** Turns refusals of the core into refusals of the RPC. */
  const refusing = async <T>(work: () => Promise<T>): Promise<T> => {
    try {
      return await work();
    } catch (error) {
      if (error instanceof PlanError || error instanceof TargetError) {
        throw new RpcRefusal({ code: "invalid", message: error.message });
      }
      if (error instanceof OrchestratorError) {
        const code = error.code === "not_found" ? "not_found" : "conflict";
        throw new RpcRefusal({ code, message: error.message });
      }
      throw error;
    }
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
    run_stop: ({ run_id }) =>
      refusing(async () => {
        const receipt = await orchestrator.stop(run_id);
        return { run_id, state: receipt.state };
      }),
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
      await changeApprovals("approvedProviders", (keys) => keys.add(approval));
      return { approved: true };
    },
    providers_revoke: async ({ approval }, { experimental_caller: caller }) => {
      requireUser(caller);
      await changeApprovals("approvedProviders", (keys) => keys.delete(approval));
      await orchestrator.revalidate();
      return { approved: false };
    },
    targets_list: async () => ({ targets: await listTargets() }),
    targets_save: ({ manifest }, { experimental_caller: caller }) => {
      requireUser(caller);
      return refusing(async () => {
        const parsed = parseManifest(manifest);
        const saved = await serialized(() => targets.save(parsed));
        bb.realtime.publish(CHANGED, null);
        return targetView(saved, await approvedTargets());
      });
    },
    targets_delete: async ({ target_id }, { experimental_caller: caller }) => {
      requireUser(caller);
      const deleted = await serialized(() => targets.delete(target_id));
      bb.realtime.publish(CHANGED, null);
      return { deleted };
    },
    targets_approve: async ({ approval }, { experimental_caller: caller }) => {
      requireUser(caller);
      if (!(await targets.list()).some((saved) => targets.key(saved) === approval)) {
        throw new RpcRefusal({ code: "not_found", message: "No saved target has this key; reload the list" });
      }
      await changeApprovals("approvedTargets", (keys) => keys.add(approval));
      bb.realtime.publish(CHANGED, null);
      return { approved: true };
    },
    targets_revoke: async ({ approval }, { experimental_caller: caller }) => {
      requireUser(caller);
      await changeApprovals("approvedTargets", (keys) => keys.delete(approval));
      await orchestrator.revalidate();
      bb.realtime.publish(CHANGED, null);
      return { approved: false };
    },
    run_start: (request, { experimental_caller: caller }) => {
      requireUser(caller);
      return refusing(async () => {
        const plan = await launchPlan(request);
        const { run_id } = await orchestrator.start(plan);
        return { run_id, target_id: plan.target_manifest.target_id, state: "running" as const };
      });
    },
    sandbox_state: () => sandbox.state(),
    sandbox_launch: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.launch(input);
    },
    sandbox_cleanup: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.cleanup(input);
    },
    sandbox_report: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.reportSession(input.session_id);
    },
    sandbox_proxies_import: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.proxies("proxiesImport", input);
    },
    sandbox_proxies_check: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.proxies("proxiesCheck", input);
    },
    sandbox_proxies_remove: (input, { experimental_caller: caller }) => {
      requireUser(caller, SANDBOX_REFUSALS.userOnly);
      return sandbox.proxies("proxiesRemove", input);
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
      sandbox_host_announce: async ({ host }, { experimental_caller: caller }) => {
        if (caller.kind !== "plugin") {
          throw new RpcRefusal({ code: "forbidden", message: SANDBOX_REFUSALS.pluginOnly });
        }
        return sandbox.announce(caller.pluginId, host);
      },
    },
    {
      experimental_discoverable: true,
      experimental_description:
        "Discover OXI Redline providers and announce your own or a sandbox host. An announced provider starts only after a human approves it.",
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
        "target-save": cliCommand({
          summary: "Save a target manifest as a draft; approves nothing",
          options: {
            json,
            file: { type: "string", required: true, description: "Absolute manifest path on the plugin host" },
          },
          run: async ({ options }) => {
            let saved: SavedTarget;
            try {
              const manifest = parseManifest(await readLocalFile(options.file, "manifest"));
              saved = await serialized(() => targets.save(manifest));
            } catch (error) {
              if (error instanceof PlanError || error instanceof TargetError) {
                throw new PluginCliError(error.message, { code: "invalid_manifest" });
              }
              throw error;
            }
            bb.realtime.publish(CHANGED, null);
            const { target_id, approval, approved } = targetView(saved, await approvedTargets());
            const next = approved
              ? "This exact manifest was approved earlier by a person."
              : "Not approved. A human must approve it in the OXI Redline panel before anything can start.";
            return {
              exitCode: 0,
              stdout: options.json
                ? JSON.stringify({ ok: true, target_id, approval, approved })
                : `Saved target ${target_id}\nApproval key: ${approval}\n${next}`,
            };
          },
        }),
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
