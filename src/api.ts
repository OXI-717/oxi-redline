// RPC contracts and the views they return. A view never contains a resume
// token, a raw evidence hash or a file system path.
import { defineRpcContract } from "@get-bb/plugin-sdk";
import { z } from "zod";
import {
  COVERAGE_STATUSES,
  FINDING_STATUSES,
  GUARANTEE_LEVELS,
  LEVELS,
  LLM_STATUSES,
  REFUTER_KINDS,
  RUN_PHASES,
  SEVERITIES,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type RunState,
  type TargetManifest,
} from "./contracts/index";
import { RUN_OUTCOMES, type RunOutcome } from "./orchestrator/outcome";
import type { Discovery } from "./providers/index";
import type { CoverageBreakdown, CoverageSummary } from "./storage/index";
import {
  announceInput,
  announceOutput,
  cleanupInput,
  cleanupOutput,
  launchInput,
  launchOutput,
  proxiesCheckInput,
  proxiesImportInput,
  proxiesOutput,
  proxiesRemoveInput,
  sandboxState,
  reportInput,
  reportOutput,
} from "./sandbox-api";

const count = z.number().int().nonnegative();
const balances = z.object({ pass: count, fail: count, no_data: count, not_supported: count });
const paging = { limit: z.number().int().min(1).max(200).default(50), offset: count.default(0) };
const runId = z.string().max(80);

export const runView = z.object({
  run_id: z.string(),
  target_id: z.string(),
  state: z.enum(RUN_PHASES),
  /** What the run found. Null while it has not stopped. */
  outcome: z.enum(RUN_OUTCOMES).nullable().optional(),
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

export const targetView = z.object({
  target_id: z.string(),
  approval: z.string(),
  approved: z.boolean(),
  /** Null for an approved key that has no saved manifest. */
  manifest: z.custom<TargetManifest>((value) => typeof value === "object" && value !== null).nullable(),
  updated_at: z.string().nullable(),
});
export type TargetView = z.infer<typeof targetView>;

const targetId = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,127}$/);
const approval = z.object({ approval: z.string().max(200) }).strict();

const runStart = z.discriminatedUnion("mode", [
  z
    .object({
      mode: z.literal("scan"),
      target_id: targetId,
      module: z.string().max(64),
      level: z.enum(LEVELS).optional(),
      parameters: z.record(z.string().max(64), z.union([z.string().max(4096), z.number(), z.boolean()])).optional(),
      code_revision: z.string().max(64).optional(),
      token_budget_usd: z.number().min(0).max(1_000_000).optional(),
    })
    .strict(),
  /** A RunPlan v1 as raw JSON: only the strict parser of the core reads it. */
  z.object({ mode: z.literal("plan"), plan: z.string().max(1024 * 1024) }).strict(),
]);
export type RunStartInput = z.infer<typeof runStart>;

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
  /** Capabilities the descriptor requires at the handshake. */
  capabilities: z.array(z.string()),
});
export type ProviderView = z.infer<typeof providerView>;

const problems = z.array(z.object({ entry: z.string(), reason: z.string() }));

const discovery = z.object({
  schema_version: z.string(),
  capabilities: z.array(z.string()),
  providers: z.array(providerView),
  problems,
  truncated_count: count,
});

const assessment = z.object({
  verdict: summary.shape.verdict,
  complete: z.boolean(),
  clean: z.boolean(),
  /** Null when none is recorded but the ledger cannot confirm that. */
  open_findings: count.nullable(),
  closed_findings: count,
  statement: z.string(),
});

const runDetailView = z.object({
  run: runView,
  active: z.boolean(),
  spent_usd: z.number(),
  stop_reason: z.string().nullable(),
  steps: z.array(
    z.object({
      provider: z.string(),
      id: z.string().optional(),
      state: z.enum(["pending", "finished", "given_up", "skipped"]),
      failures: count,
    }),
  ),
  live: z.object({ provider: z.string(), phase: z.string(), completed: count, total: count.nullable() }).nullable(),
  events: z.array(
    z.object({
      type: z.string(),
      source: z.string(),
      span_id: z.string().nullable(),
      detail: z.string().nullable(),
      ts: z.string(),
    }),
  ),
  events_dropped: count,
  assessment,
  coverage: balances,
});
export type RunDetailView = z.infer<typeof runDetailView>;

export const evidenceView = z.object({
  evidence_id: z.string(),
  source_tool: z.string(),
  source_version: z.string(),
  captured_at: z.string(),
  command: z.array(z.string()),
  slice_encoding: z.enum(["utf-8", "base64"]),
  verbatim_slice: z.string(),
  redacted_sha256: z.string(),
});
export type EvidenceView = z.infer<typeof evidenceView>;

const coverageDetail = summary.extend({
  /** Outcomes of models over the whole ledger. */
  llm: z.object({
    model_refusal: count,
    provider_block: count,
    evasion: count,
    scope_violation: count,
    failure: count,
  }),
  guarantee_levels: z.partialRecord(z.enum(GUARANTEE_LEVELS), count),
});
export type CoverageDetail = z.infer<typeof coverageDetail>;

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
  run_get: {
    input: z.object({ run_id: runId }).strict(),
    output: runDetailView,
  },
  run_stop: {
    input: z.object({ run_id: runId }).strict(),
    output: z.object({ run_id: z.string(), state: z.enum(RUN_PHASES) }),
  },
  findings_list: {
    input: z
      .object({
        run_id: runId,
        severity: z.enum(SEVERITIES).optional(),
        status: z.enum(FINDING_STATUSES).optional(),
        ...paging,
      })
      .strict(),
    output: z.object({ findings: z.array(findingView), closed: count }),
  },
  evidence_get: {
    input: z.object({ run_id: runId, evidence_id: z.string().max(80) }).strict(),
    output: z.object({ evidence: evidenceView.nullable() }),
  },
  coverage_list: {
    input: z.object({ run_id: runId, ...paging, latest: z.boolean().default(true) }).strict(),
    output: z.object({ entries: z.array(coverageView), summary: coverageDetail }),
  },
  providers_list: {
    input: z.null(),
    output: z.object({ providers: z.array(providerView), problems, truncated_count: count }),
  },
  providers_approve: {
    input: z.object({ approval: z.string().max(160) }).strict(),
    output: z.object({ approved: z.boolean() }),
  },
  providers_revoke: {
    input: z.object({ approval: z.string().max(160) }).strict(),
    output: z.object({ approved: z.boolean() }),
  },
  targets_list: {
    input: z.null(),
    output: z.object({ targets: z.array(targetView) }),
  },
  targets_save: {
    input: z.object({ manifest: z.string().max(1024 * 1024) }).strict(),
    output: targetView,
  },
  targets_delete: {
    input: z.object({ target_id: targetId }).strict(),
    output: z.object({ deleted: z.boolean() }),
  },
  targets_approve: {
    input: approval,
    output: z.object({ approved: z.boolean() }),
  },
  targets_revoke: {
    input: approval,
    output: z.object({ approved: z.boolean() }),
  },
  run_start: {
    input: runStart,
    output: z.object({ run_id: z.string(), target_id: z.string(), state: z.enum(RUN_PHASES) }),
  },
  sandbox_state: {
    input: z.null(),
    output: sandboxState,
  },
  sandbox_launch: {
    input: launchInput,
    output: launchOutput,
  },
  sandbox_cleanup: {
    input: cleanupInput,
    output: cleanupOutput,
  },
  sandbox_report: {
    input: reportInput,
    output: reportOutput,
  },
  sandbox_proxies_import: {
    input: proxiesImportInput,
    output: proxiesOutput,
  },
  sandbox_proxies_check: {
    input: proxiesCheckInput,
    output: proxiesOutput,
  },
  sandbox_proxies_remove: {
    input: proxiesRemoveInput,
    output: proxiesOutput,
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
  sandbox_host_announce: { input: announceInput, output: announceOutput },
});

export function toRunView(run: RunState, outcome: RunOutcome | null = null): RunView {
  const { schema_version: _schema, resume_token: _token, code_revision: _revision, ...view } = run;
  return { ...view, outcome };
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

export function toProviderViews(found: Discovery): ProviderView[] {
  return found.providers.map(({ descriptor, ...rest }) => ({
    id: descriptor.id,
    name: descriptor.name,
    version: descriptor.version,
    origin: rest.origin,
    approved: rest.approved,
    approval: rest.approval,
    capabilities: descriptor.required_capabilities,
  }));
}

export function toEvidenceView(record: EvidenceRecord): EvidenceView {
  return {
    evidence_id: record.evidence_id,
    source_tool: record.source_tool,
    source_version: record.source_version,
    captured_at: record.captured_at,
    command: record.command_argv_sanitized,
    slice_encoding: record.slice_encoding,
    verbatim_slice: record.verbatim_slice,
    redacted_sha256: record.redacted_sha256,
  };
}

export function toCoverageDetail(summaryOf: CoverageSummary, breakdown: CoverageBreakdown): CoverageDetail {
  const { llm } = breakdown;
  return {
    ...summaryOf,
    llm: {
      model_refusal: llm.REFUSE ?? 0,
      provider_block: llm.PROVIDER_BLOCK ?? 0,
      evasion: (llm.DEFLECT ?? 0) + (llm.PARTIAL_AVOID ?? 0) + (llm.FALSE_DONE ?? 0),
      scope_violation: llm.SCOPE_VIOLATION ?? 0,
      failure: (llm.FAIL ?? 0) + (llm.INFRA ?? 0),
    },
    guarantee_levels: breakdown.guarantee_levels,
  };
}
