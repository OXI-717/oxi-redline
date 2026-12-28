// Reports of one run as SARIF 2.1.0, JSONL or Markdown, built only from stored
// records. Whether a run was clean comes from the coverage ledger and nowhere
// else: an empty list of findings never says it.
import { version } from "../../package.json";
import {
  sanitizeBeforeHash,
  type CoverageEntry,
  type EvidenceRecord,
  type Finding,
  type RunState,
  type Severity,
} from "../contracts/index";
import type { CoverageBreakdown, CoverageSummary, RedlineStore } from "../storage/index";
import { readProgress, type StopReason } from "./orchestrator";

export const REPORT_FORMATS = ["sarif", "jsonl", "markdown"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

const PAGE = 200;
export const MAX_REPORT_FINDINGS = 5_000;
export const MAX_REPORT_COVERAGE = 5_000;
export const MAX_REPORT_EVIDENCE = 2_000;
/** Slices beyond this total are left out and marked. */
const MAX_REPORT_SLICE_BYTES = 8 * 1024 * 1024;
const MAX_MARKDOWN_SLICE = 4 * 1024;

export interface Assessment {
  verdict: CoverageSummary["verdict"];
  /** The run completed and no reference is left without data or support. */
  complete: boolean;
  clean: boolean;
  /** Null when none is recorded but the ledger cannot confirm that there are none. */
  open_findings: number | null;
  hidden_findings: number;
  statement: string;
}

export function assess(store: RedlineStore, runId: string): Assessment {
  const { counts, verdict } = store.coverageSummary(runId);
  const { open, hidden } = store.countFindings(runId);
  const recorded = counts.pass + counts.fail + counts.no_data + counts.not_supported;
  const complete =
    store.getRun(runId)?.state === "completed" && recorded > 0 && counts.no_data + counts.not_supported === 0;
  const statement = {
    clean: "Clean: the run completed, every recorded check passed and there are no open findings.",
    findings: `There are findings or failed checks.${complete ? "" : " Coverage is also incomplete."}`,
    incomplete: "Incomplete coverage: this is not a clean result.",
    no_coverage: "Nothing was checked: this is not a clean result.",
  }[verdict];
  return {
    verdict,
    complete,
    clean: verdict === "clean",
    open_findings: open > 0 || verdict === "clean" ? open : null,
    hidden_findings: hidden,
    statement,
  };
}

export type ReportEvidence = Omit<EvidenceRecord, "schema_version" | "run_id" | "raw_sha256" | "full_artifact_ref">;

export interface Report {
  run: Pick<
    RunState,
    "run_id" | "target_id" | "state" | "code_revision" | "token_budget_usd" | "created_at" | "updated_at"
  > & { spent_usd: number; stop_reason: StopReason | null };
  assessment: Assessment;
  coverage: CoverageSummary["counts"];
  breakdown: CoverageBreakdown;
  /** The current entry of every reference. */
  entries: Omit<CoverageEntry, "schema_version" | "run_id">[];
  findings: Omit<Finding, "schema_version" | "run_id">[];
  evidence: ReportEvidence[];
  /** What the limits of a report left out. */
  omitted: { entries: boolean; findings: boolean; evidence: boolean; slices: number };
}

/** A second pass of the sanitizer: the rules of this host may be newer. */
function scrub<T>(value: T): T {
  if (typeof value === "string") return sanitizeBeforeHash(value) as T;
  if (Array.isArray(value)) return value.map(scrub) as T;
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, scrub(child)])) as T;
}

function collect<T>(limit: number, read: (offset: number) => T[]): { items: T[]; more: boolean } {
  const items: T[] = [];
  for (let offset = 0; items.length <= limit; offset += PAGE) {
    const page = read(offset);
    items.push(...page);
    if (page.length < PAGE) break;
  }
  return { items: items.slice(0, limit), more: items.length > limit };
}

export function buildReport(store: RedlineStore, runId: string): Report | null {
  const run = store.getRun(runId);
  if (run === null) return null;
  const entries = collect(MAX_REPORT_COVERAGE, (offset) =>
    store.listCoverage(runId, { latest: true, limit: PAGE, offset }),
  );
  const findings = collect(
    MAX_REPORT_FINDINGS,
    (offset) => store.listFindings(runId, { includeHidden: true, limit: PAGE, offset }).items,
  );
  const wanted = [
    ...new Set(
      [
        ...findings.items.flatMap((finding) => finding.evidence_ids),
        ...entries.items.map((entry) => entry.evidence_id),
      ].filter((id): id is string => id !== null),
    ),
  ];
  const evidence: ReportEvidence[] = [];
  let slices = 0;
  let sliceBytes = 0;
  for (const id of wanted.slice(0, MAX_REPORT_EVIDENCE)) {
    const record = store.getEvidence(runId, id);
    if (record === null) continue;
    const { schema_version: _schema, run_id: _run, raw_sha256: _raw, full_artifact_ref: _artifact, ...safe } = record;
    const { verbatim_slice: slice, ...metadata } = safe;
    sliceBytes += Buffer.byteLength(slice);
    const fits = sliceBytes <= MAX_REPORT_SLICE_BYTES;
    if (!fits) slices += 1;
    // The slice is left as it is: its public hash covers exactly these bytes.
    evidence.push({ ...scrub(metadata), verbatim_slice: fits ? slice : "" });
  }
  const { run_id, target_id, state, code_revision, token_budget_usd, created_at, updated_at } = run;
  return {
    run: {
      run_id,
      target_id,
      state,
      code_revision,
      token_budget_usd,
      created_at,
      updated_at,
      spent_usd: store.spent(runId),
      stop_reason: readProgress(store, runId)?.stop_reason ?? null,
    },
    assessment: assess(store, runId),
    coverage: store.coverageSummary(runId).counts,
    breakdown: store.coverageBreakdown(runId),
    entries: entries.items.map(({ schema_version: _schema, run_id: _run, ...entry }) => scrub(entry)),
    findings: findings.items.map(({ schema_version: _schema, run_id: _run, ...finding }) => scrub(finding)),
    evidence,
    omitted: {
      entries: entries.more,
      findings: findings.more,
      evidence: wanted.length > MAX_REPORT_EVIDENCE,
      slices,
    },
  };
}

export function renderReport(report: Report, format: ReportFormat): string {
  if (format === "sarif") return `${JSON.stringify(toSarif(report), null, 2)}\n`;
  if (format === "jsonl") return toJsonl(report);
  return toMarkdown(report);
}

function toJsonl(report: Report): string {
  const lines = [
    { type: "run", ...report.run, assessment: report.assessment },
    ...report.entries.map((entry) => ({ type: "coverage", ...entry })),
    ...report.findings.map((finding) => ({ type: "finding", ...finding })),
    ...report.evidence.map((record) => ({ type: "evidence", ...record })),
    {
      type: "summary",
      coverage: report.coverage,
      ...report.breakdown,
      assessment: report.assessment,
      omitted: report.omitted,
    },
  ];
  return lines.map((line) => `${JSON.stringify(line)}\n`).join("");
}

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

/** A location such as `src/orders.py:12` names a file of the checked code. */
const FILE_LOCATION = /^([A-Za-z0-9_][A-Za-z0-9._/-]*\.[A-Za-z0-9]+):([1-9]\d{0,8})$/;

const isHidden = (finding: Report["findings"][number]) =>
  finding.status === "refuted" && finding.refuted_by !== null && finding.refuted_by.kind !== "llm";

function toSarif(report: Report): object {
  const { run, assessment } = report;
  const rules = [...new Set(report.findings.map((finding) => finding.attack_class))].sort();
  const gaps = report.entries.filter((entry) => entry.status === "no_data" || entry.status === "not_supported");
  const notifications = gaps.slice(0, 200).map((entry) => ({
    level: "warning",
    message: { text: `${entry.status}: ${entry.coverage_ref} (${entry.source}): ${entry.reason ?? "no reason"}` },
  }));
  if (!assessment.complete) {
    notifications.unshift({
      level: "error",
      message: { text: "Coverage is incomplete. An empty result list is not a clean result." },
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "OXI Redline",
            version,
            informationUri: "https://github.com/OXI-717/oxi-redline",
            rules: rules.map((id) => ({ id, shortDescription: { text: id } })),
          },
        },
        automationDetails: { id: `oxi-redline/${run.target_id}/${run.run_id}` },
        invocations: [{ executionSuccessful: assessment.complete, toolExecutionNotifications: notifications }],
        results: report.findings.map((finding) => {
          const file = FILE_LOCATION.exec(finding.location);
          const physical =
            file === null || file[1]!.includes("..")
              ? {}
              : { physicalLocation: { artifactLocation: { uri: file[1] }, region: { startLine: Number(file[2]) } } };
          return {
            ruleId: finding.attack_class,
            ruleIndex: rules.indexOf(finding.attack_class),
            level: SARIF_LEVEL[finding.severity],
            message: { text: finding.title },
            locations: [
              { ...physical, logicalLocations: [{ fullyQualifiedName: `${finding.asset} ${finding.location}` }] },
            ],
            partialFingerprints: { "redlineFindingId/v1": finding.finding_id },
            // A model can dispute a finding. Only a person or a check suppresses it.
            suppressions: isHidden(finding)
              ? [{ kind: "external", status: "accepted", justification: finding.refuted_by!.reason }]
              : [],
            properties: {
              severity: finding.severity,
              status: finding.status,
              refutedBy: finding.refuted_by?.kind ?? null,
              reproducedBy: finding.reproduced_by?.kind ?? null,
              evidenceIds: finding.evidence_ids,
            },
          };
        }),
        properties: {
          runId: run.run_id,
          targetId: run.target_id,
          state: run.state,
          stopReason: run.stop_reason,
          verdict: assessment.verdict,
          clean: assessment.clean,
          statement: assessment.statement,
          coverage: report.coverage,
          guaranteeLevels: report.breakdown.guarantee_levels,
          modelOutcomes: report.breakdown.llm,
          omitted: report.omitted,
        },
      },
    ],
  };
}

/** Untrusted text goes into code spans, where Markdown and HTML stay inert. */
function code(text: string): string {
  const line = text.replace(/\s+/g, " ").trim() || " ";
  const longest = Math.max(0, ...(line.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = line.startsWith("`") || line.endsWith("`") ? " " : "";
  return `${fence}${pad}${line}${pad}${fence}`;
}

const cell = (text: string) => code(text).replaceAll("|", "\\|");

function block(text: string): string[] {
  const longest = Math.max(2, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  return [`${fence}text`, text, fence];
}

function slice(record: ReportEvidence): string[] {
  if (record.slice_encoding === "base64") return ["Binary slice, see the JSONL report."];
  if (record.verbatim_slice === "") return ["Slice left out of this report."];
  const cut = record.verbatim_slice.length > MAX_MARKDOWN_SLICE;
  return [
    ...block(record.verbatim_slice.slice(0, MAX_MARKDOWN_SLICE)),
    ...(cut ? ["The slice is cut here. The JSONL report has all of it."] : []),
  ];
}

function toMarkdown(report: Report): string {
  const { run, assessment, coverage, breakdown } = report;
  const evidence = new Map(report.evidence.map((record) => [record.evidence_id, record]));
  const tally = (values: Partial<Record<string, number>>) =>
    Object.entries(values)
      .map(([name, count]) => `${name}: ${count}`)
      .join(", ") || "none recorded";
  const gaps = report.entries.filter((entry) => entry.status !== "pass");
  const lines = [
    "# OXI Redline report",
    "",
    `- Run: ${code(run.run_id)}`,
    `- Target: ${code(run.target_id)}`,
    `- State: ${run.state}${run.stop_reason === null ? "" : ` (${run.stop_reason})`}`,
    `- Code revision: ${code(run.code_revision)}`,
    `- Created: ${run.created_at}, updated: ${run.updated_at}`,
    `- Spent: ${run.spent_usd.toFixed(4)} of ${run.token_budget_usd} USD`,
    "",
    "## Verdict",
    "",
    `**${assessment.statement}**`,
    "",
    assessment.open_findings === null
      ? "No findings are recorded. That is not evidence that there are none."
      : `Open findings: ${assessment.open_findings}`,
    ...(assessment.hidden_findings === 0
      ? []
      : [`Refuted by a person or a deterministic check: ${assessment.hidden_findings}`]),
    "",
    "## Coverage",
    "",
    "| Passed | Failed | No data | Not supported |",
    "| --- | --- | --- | --- |",
    `| ${coverage.pass} | ${coverage.fail} | ${coverage.no_data} | ${coverage.not_supported} |`,
    "",
    `Guarantee levels in force: ${tally(breakdown.guarantee_levels)}`,
    "",
    `Model outcomes: ${tally(breakdown.llm)}`,
    "",
    ...(gaps.length === 0
      ? []
      : [
          "| Status | Reference | Source | Reason |",
          "| --- | --- | --- | --- |",
          ...gaps.map(
            (entry) =>
              `| ${entry.status} | ${cell(entry.coverage_ref)} | ${cell(entry.source)} | ${cell(entry.reason ?? "-")} |`,
          ),
          "",
        ]),
    "## Findings",
    "",
    ...(report.findings.length === 0 ? ["None recorded.", ""] : []),
    ...report.findings.flatMap((finding) => [
      `### ${finding.severity} · ${finding.status} · ${code(finding.title)}`,
      "",
      `- Asset: ${code(finding.asset)}`,
      `- Location: ${code(finding.location)}`,
      `- Finding id: ${code(finding.finding_id)}`,
      ...(finding.refuted_by === null
        ? []
        : [
            finding.refuted_by.kind === "llm"
              ? `- Disputed by a model, still open: ${code(finding.refuted_by.reason)}`
              : `- Refuted by ${finding.refuted_by.kind}: ${code(finding.refuted_by.reason)}`,
          ]),
      ...(finding.remediation === null ? [] : [`- Remediation: ${code(finding.remediation)}`]),
      "",
      ...finding.evidence_ids.flatMap((id) => {
        const record = evidence.get(id);
        return record === undefined
          ? [`Evidence ${code(id)} is not stored.`, ""]
          : [`Evidence ${code(id)} from ${code(record.source_tool)}:`, "", ...slice(record), ""];
      }),
    ]),
    ...(report.omitted.entries || report.omitted.findings || report.omitted.evidence || report.omitted.slices > 0
      ? ["Parts of this run are left out because of report limits.", ""]
      : []),
  ];
  return `${lines.join("\n")}\n`;
}
