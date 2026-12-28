// RPC contracts and the views they return. A view never contains a resume
// token, a raw evidence hash or a file system path.
import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";
import {
  COVERAGE_STATUSES,
  FINDING_STATUSES,
  GUARANTEE_LEVELS,
  LLM_STATUSES,
  REFUTER_KINDS,
  RUN_PHASES,
  SEVERITIES,
  type CoverageEntry,
  type Finding,
  type RunState,
} from "./contracts/index";
import type { Discovery } from "./providers/index";

const count = z.number().int().nonnegative();
const balances = z.object({ pass: count, fail: count, no_data: count, not_supported: count });
const paging = { limit: z.number().int().min(1).max(200).default(50), offset: count.default(0) };
const runId = z.string().max(80);

export const runView = z.object({
  run_id: z.string(),
  target_id: z.string(),
  state: z.enum(RUN_PHASES),
  last_seq: count,
  token_budget_usd: z.number(),
  final_balances: z.object({ findings: count, evidence: count, coverage: balances, spent_usd: z.number() }).nullable(),
  created_at: z.string(),
  updated_at: z.string(),
});
export type RunView = z.infer<typeof runView>;

export const findingView = z.object({
  finding_id: z.string(),
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  refuted_by: z.enum(REFUTER_KINDS).nullable(),
  attack_class: z.string(),
  asset: z.string(),
  location: z.string(),
  title: z.string(),
  evidence_ids: z.array(z.string()),
  updated_at: z.string(),
});
export type FindingView = z.infer<typeof findingView>;

export const coverageView = z.object({
  source: z.string(),
  coverage_ref: z.string(),
  status: z.enum(COVERAGE_STATUSES),
  llm_status: z.enum(LLM_STATUSES).nullable(),
  guarantee_level: z.enum(GUARANTEE_LEVELS),
  reason: z.string().nullable(),
  ts: z.string(),
});
export type CoverageView = z.infer<typeof coverageView>;

const summary = z.object({
  counts: balances,
  verdict: z.enum(["clean", "findings", "incomplete", "no_coverage"]),
});

export const providerView = z.object({
  id: z.string(),
  name: z.string(),
  version: z.string(),
  origin: z.string(),
  approved: z.boolean(),
  approval: z.string(),
});

const discovery = z.object({
  schema_version: z.string(),
  capabilities: z.array(z.string()),
  providers: z.array(providerView),
  problems: z.array(z.object({ entry: z.string(), reason: z.string() })),
});

export const panelContract = defineRpcContract({
  status: {
    input: z.null(),
    output: z.object({
      version: z.string(),
      schema_version: z.string(),
      runs: z.record(z.enum(RUN_PHASES), count),
      providers: z.object({ approved: count, pending: count, problems: count }),
    }),
  },
  runs_list: {
    input: z.object(paging).strict(),
    output: z.object({ runs: z.array(runView) }),
  },
  findings_list: {
    input: z.object({ run_id: runId, include_hidden: z.boolean().default(false), ...paging }).strict(),
    output: z.object({ findings: z.array(findingView), hidden: count }),
  },
  coverage_list: {
    input: z.object({ run_id: runId, ...paging }).strict(),
    output: z.object({ entries: z.array(coverageView), summary }),
  },
});

/** Discoverable by other BB plugins. */
export const extensionContract = defineRpcContract({
  providers_discover: { input: z.null(), output: discovery },
  // Descriptors are validated against schemas/v1 in the handler.
  providers_announce: {
    input: z.object({ descriptors: z.array(z.record(z.string(), z.json())).max(16) }).strict(),
    output: z.object({ providers: z.array(z.object({ id: z.string(), approval: z.string(), approved: z.boolean() })) }),
  },
});

export function toRunView(run: RunState): RunView {
  const { schema_version: _schema, resume_token: _token, code_revision: _revision, ...view } = run;
  return view;
}

export function toFindingView(finding: Finding): FindingView {
  return {
    finding_id: finding.finding_id,
    severity: finding.severity,
    status: finding.status,
    refuted_by: finding.refuted_by?.kind ?? null,
    attack_class: finding.attack_class,
    asset: finding.asset,
    location: finding.location,
    title: finding.title,
    evidence_ids: finding.evidence_ids,
    updated_at: finding.updated_at,
  };
}

export function toCoverageView(entry: CoverageEntry): CoverageView {
  const { schema_version: _schema, run_id: _run, evidence_id: _evidence, ...view } = entry;
  return view;
}

export function toProviderViews(found: Discovery): z.infer<typeof providerView>[] {
  return found.providers.map(({ descriptor: { id, name, version }, ...rest }) => ({
    id,
    name,
    version,
    origin: rest.origin,
    approved: rest.approved,
    approval: rest.approval,
  }));
}
