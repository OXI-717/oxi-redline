// Reports of one run as SARIF 2.1.0, JSONL or Markdown, built only from stored
// records. Whether a run was clean comes from the coverage ledger and nowhere
// else: an empty list of findings never says it. A report is produced in chunks
// and reads the store as it goes, so a reader with a byte budget stops early.
// No finding is left out or suppressed because someone refuted it.
import { closeSync, openSync, rmSync, writeFileSync } from "node:fs";
import { version } from "../../package.json";
import {
  sanitizeBeforeHash,
  type EvidenceRecord,
  type RunState,
  type Severity,
} from "../contracts/index";
import type { CoverageSummary, RedlineStore } from "../storage/index";
import { readProgress } from "./orchestrator";
import { runOutcome } from "./outcome";

export const REPORT_FORMATS = ["sarif", "jsonl", "markdown"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

const PAGE = 200;
export const REPORT_LIMITS = {
  findings: 5_000,
  coverage: 5_000,
  /** Distinct evidence records, each printed once. */
  evidence: 2_000,
  /** Slices beyond this total are left out and marked. */
  sliceBytes: 8 * 1024 * 1024,
};
export type ReportLimits = typeof REPORT_LIMITS;
const MAX_MARKDOWN_SLICE = 4 * 1024;
const MAX_SARIF_GAPS = 200;
const WRITE_BUFFER = 64 * 1024;

export interface Assessment {
  verdict: CoverageSummary["verdict"];
  /** The run completed and no reference is left without data or support. */
  complete: boolean;
  clean: boolean;
  /** Null when none is recorded but the ledger cannot confirm that there are none. */
  open_findings: number | null;
  /** Refuted by a person or a deterministic check. Listed, but not open. */
  closed_findings: number;
  statement: string;
}

export function assess(store: RedlineStore, runId: string): Assessment {
  const { counts, verdict } = store.coverageSummary(runId);
  const { open, hidden: closed } = store.countFindings(runId);
  const recorded = counts.pass + counts.fail + counts.no_data + counts.not_supported;
  const complete =
    store.getRun(runId)?.state === "completed" && recorded > 0 && counts.no_data + counts.not_supported === 0;
  const statement = {
    clean: "Clean: the run completed, the latest result of every check passed and there are no open findings.",
    findings: `There are findings or failed checks.${complete ? "" : " Coverage is also incomplete."}`,
    incomplete: "Incomplete coverage: this is not a clean result.",
    no_coverage: "Nothing was checked: this is not a clean result.",
  }[verdict];
  return {
    verdict,
    complete,
    clean: verdict === "clean",
    open_findings: open > 0 || verdict === "clean" ? open : null,
    closed_findings: closed,
    statement,
  };
}

export type ReportEvidence = Omit<EvidenceRecord, "schema_version" | "run_id" | "raw_sha256" | "full_artifact_ref">;

/** A second pass of the sanitizer: the rules of this host may be newer. */
function scrub<T>(value: T): T {
  if (typeof value === "string") return sanitizeBeforeHash(value) as T;
  if (Array.isArray(value)) return value.map(scrub) as T;
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, scrub(child)])) as T;
}

/** Reads page by page, only as far as the reader goes. */
function* paged<T>(limit: number, read: (offset: number) => T[]): Generator<T> {
  for (let offset = 0; offset < limit; offset += PAGE) {
    const page = read(offset);
    yield* page.slice(0, limit - offset);
    if (page.length < PAGE) return;
  }
}

/** What one report reads from the store. */
function source(store: RedlineStore, run: RunState, limits: ReportLimits) {
  const runId = run.run_id;
  const coverage = store.coverageSummary(runId).counts;
  const assessment = assess(store, runId);
  const { open, hidden } = store.countFindings(runId);
  const wanted = new Set<string>();
  /** What the limits of this report left out. Complete once all was read. */
  const omitted = {
    entries: coverage.pass + coverage.fail + coverage.no_data + coverage.not_supported > limits.coverage,
    findings: open + hidden > limits.findings,
    evidence: false,
    slices: 0,
  };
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
      outcome: runOutcome(state, readProgress(store, runId)?.stop_reason ?? null, assessment.verdict),
    },
    assessment,
    coverage,
    breakdown: store.coverageBreakdown(runId),
    findingCount: open + hidden,
    omitted,
    /** The current entry of every reference. */
    *entries() {
      const all = paged(limits.coverage, (offset) =>
        store.listCoverage(runId, { latest: true, limit: PAGE, offset }),
      );
      for (const { schema_version: _schema, run_id: _run, ...entry } of all) yield scrub(entry);
    },
    *findings() {
      const all = paged(
        limits.findings,
        (offset) => store.listFindings(runId, { includeHidden: true, limit: PAGE, offset }).items,
      );
      for (const { schema_version: _schema, run_id: _run, ...finding } of all) yield scrub(finding);
    },
    /** Marks evidence for the report. False when the limit leaves it out. */
    want(id: string): boolean {
      if (wanted.has(id)) return true;
      if (wanted.size < limits.evidence) {
        wanted.add(id);
        return true;
      }
      omitted.evidence = true;
      return false;
    },
    /** Every wanted record once. A null record was never stored. */
    *evidence(): Generator<{ id: string; record: ReportEvidence | null }> {
      let sliceBytes = 0;
      for (const id of wanted) {
        const stored = store.getEvidence(runId, id);
        if (stored === null) {
          yield { id, record: null };
          continue;
        }
        const { schema_version: _schema, run_id: _run, raw_sha256: _raw, full_artifact_ref: _ref, ...safe } = stored;
        const { verbatim_slice: slice, ...metadata } = safe;
        sliceBytes += Buffer.byteLength(slice);
        const fits = sliceBytes <= limits.sliceBytes;
        if (!fits) omitted.slices += 1;
        // The slice is left as it is: its public hash covers exactly these bytes.
        yield { id, record: { ...scrub(metadata), verbatim_slice: fits ? slice : "" } };
      }
    },
  };
}

type Source = ReturnType<typeof source>;

/** The report of one run in chunks, or null when there is no such run. */
export function reportChunks(
  store: RedlineStore,
  runId: string,
  format: ReportFormat,
  limits: ReportLimits = REPORT_LIMITS,
): Iterable<string> | null {
  const run = store.getRun(runId);
  if (run === null) return null;
  const from = source(store, run, limits);
  if (format === "sarif") return toSarif(from);
  if (format === "jsonl") return toJsonl(from);
  return toMarkdown(from);
}

/** Joins chunks up to `maxBytes` and reads nothing after that. */
export function collectReport(chunks: Iterable<string>, maxBytes: number): { text: string; truncated: boolean } {
  const parts: string[] = [];
  let free = maxBytes;
  for (const chunk of chunks) {
    const size = Buffer.byteLength(chunk);
    if (size > free) {
      const bytes = Buffer.from(chunk);
      let end = Math.max(free, 0);
      // Cut at a character boundary.
      while (end > 0 && (bytes[end]! & 0b1100_0000) === 0b1000_0000) end -= 1;
      parts.push(bytes.subarray(0, end).toString("utf8"));
      return { text: parts.join(""), truncated: true };
    }
    parts.push(chunk);
    free -= size;
  }
  return { text: parts.join(""), truncated: false };
}

/**
 * Writes a new file with little memory. It is synchronous on purpose: no record
 * can arrive halfway and shift the pages of the report.
 */
export function writeReport(path: string, chunks: Iterable<string>): void {
  const file = openSync(path, "wx", 0o600);
  let complete = false;
  try {
    let pending = "";
    for (const chunk of chunks) {
      pending += chunk;
      if (pending.length < WRITE_BUFFER) continue;
      writeFileSync(file, pending);
      pending = "";
    }
    writeFileSync(file, pending);
    complete = true;
  } finally {
    closeSync(file);
    if (!complete) rmSync(path, { force: true });
  }
}

const line = (value: object) => `${JSON.stringify(value)}\n`;

function* toJsonl(from: Source): Generator<string> {
  yield line({ type: "run", ...from.run, assessment: from.assessment });
  for (const entry of from.entries()) {
    if (entry.evidence_id !== null) from.want(entry.evidence_id);
    yield line({ type: "coverage", ...entry });
  }
  for (const finding of from.findings()) {
    for (const id of finding.evidence_ids) from.want(id);
    yield line({ type: "finding", ...finding });
  }
  for (const { record } of from.evidence()) if (record !== null) yield line({ type: "evidence", ...record });
  yield line({
    type: "summary",
    coverage: from.coverage,
    ...from.breakdown,
    assessment: from.assessment,
    omitted: from.omitted,
  });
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

function* toSarif(from: Source): Generator<string> {
  const { run, assessment } = from;
  const notifications: { level: string; message: { text: string } }[] = [];
  if (!assessment.complete) {
    notifications.push({
      level: "error",
      message: { text: "Coverage is incomplete. An empty result list is not a clean result." },
    });
  }
  let reportedGaps = 0;
  for (const entry of from.entries()) {
    if (entry.status !== "no_data" && entry.status !== "not_supported") continue;
    const text = `${entry.status}: ${entry.coverage_ref} (${entry.source}): ${entry.reason ?? "no reason"}`;
    notifications.push({ level: "warning", message: { text } });
    reportedGaps += 1;
    if (reportedGaps === MAX_SARIF_GAPS) break;
  }
  const head = {
    automationDetails: { id: `oxi-redline/${run.target_id}/${run.run_id}` },
    invocations: [{ executionSuccessful: assessment.complete, toolExecutionNotifications: notifications }],
    properties: {
      runId: run.run_id,
      targetId: run.target_id,
      state: run.state,
      stopReason: run.stop_reason,
      outcome: run.outcome,
      verdict: assessment.verdict,
      clean: assessment.clean,
      statement: assessment.statement,
      coverage: from.coverage,
      guaranteeLevels: from.breakdown.guarantee_levels,
      modelOutcomes: from.breakdown.llm,
      omitted: {
        entries: from.omitted.entries,
        findings: from.omitted.findings,
        gapNotifications: from.coverage.no_data + from.coverage.not_supported - reportedGaps,
      },
    },
  };
  const schema = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
  // The verdict comes before the results, so that a cut report keeps it.
  yield `{"$schema":${JSON.stringify(schema)},"version":"2.1.0","runs":[${JSON.stringify(head).slice(0, -1)},"results":[`;
  /** Rule ids in the order of their first result. */
  const rules = new Map<string, number>();
  let separator = "";
  for (const finding of from.findings()) {
    const ruleIndex = rules.get(finding.attack_class) ?? rules.size;
    rules.set(finding.attack_class, ruleIndex);
    const file = FILE_LOCATION.exec(finding.location);
    const physical =
      file === null || file[1]!.includes("..")
        ? {}
        : { physicalLocation: { artifactLocation: { uri: file[1] }, region: { startLine: Number(file[2]) } } };
    yield separator +
      JSON.stringify({
        ruleId: finding.attack_class,
        ruleIndex,
        level: SARIF_LEVEL[finding.severity],
        message: { text: finding.title },
        locations: [
          { ...physical, logicalLocations: [{ fullyQualifiedName: `${finding.asset} ${finding.location}` }] },
        ],
        partialFingerprints: { "redlineFindingId/v1": finding.finding_id },
        // Never suppressed: a viewer would hide the result. Who refuted it, and why, is a property.
        suppressions: [],
        properties: {
          severity: finding.severity,
          status: finding.status,
          refutedBy: finding.refuted_by?.kind ?? null,
          refutedActor: finding.refuted_by?.actor ?? null,
          refutedReason: finding.refuted_by?.reason ?? null,
          reproducedBy: finding.reproduced_by?.kind ?? null,
          evidenceIds: finding.evidence_ids,
        },
      });
    separator = ",";
  }
  const driver = {
    name: "OXI Redline",
    version,
    informationUri: "https://github.com/OXI-717/oxi-redline",
    rules: [...rules.keys()].map((id) => ({ id, shortDescription: { text: id } })),
  };
  yield `],"tool":${JSON.stringify({ driver })}}]}\n`;
}

/** Untrusted text goes into code spans, where Markdown and HTML stay inert. */
function code(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim() || " ";
  const longest = Math.max(0, ...(flat.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = flat.startsWith("`") || flat.endsWith("`") ? " " : "";
  return `${fence}${pad}${flat}${pad}${fence}`;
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

const text = (...lines: string[]) => `${lines.join("\n")}\n`;

function* toMarkdown(from: Source): Generator<string> {
  const { run, assessment, coverage, breakdown, omitted } = from;
  const tally = (values: Partial<Record<string, number>>) =>
    Object.entries(values)
      .map(([name, count]) => `${name}: ${count}`)
      .join(", ") || "none recorded";
  yield text(
    "# OXI Redline report",
    "",
    `- Run: ${code(run.run_id)}`,
    `- Target: ${code(run.target_id)}`,
    `- State: ${run.state}${run.stop_reason === null ? "" : ` (${run.stop_reason})`}`,
    `- Outcome: ${run.outcome ?? "not stopped yet"}`,
    `- Code revision: ${code(run.code_revision)}`,
    `- Created: ${run.created_at}, updated: ${run.updated_at}`,
    `- Spent: ${run.spent_usd.toFixed(4)} of ${run.token_budget_usd} USD`,
    "",
    "## Verdict",
    "",
    `**${assessment.statement}**`,
    "",
    assessment.open_findings === null
      ? "No open findings are recorded. That is not evidence that there are none."
      : `Open findings: ${assessment.open_findings}`,
    ...(assessment.closed_findings === 0
      ? []
      : [`Closed by a person or a deterministic check, listed below: ${assessment.closed_findings}`]),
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
  );
  let gaps = 0;
  for (const entry of from.entries()) {
    if (entry.status === "pass") continue;
    if (gaps === 0) yield text("| Status | Reference | Source | Reason |", "| --- | --- | --- | --- |");
    gaps += 1;
    yield text(
      `| ${entry.status} | ${cell(entry.coverage_ref)} | ${cell(entry.source)} | ${cell(entry.reason ?? "-")} |`,
    );
  }
  yield text(...(gaps === 0 ? [] : [""]), "## Findings", "");
  if (from.findingCount === 0) yield text("None recorded.", "");
  for (const finding of from.findings()) {
    const refuted = finding.refuted_by;
    yield text(
      `### ${finding.severity} · ${finding.status} · ${code(finding.title)}`,
      "",
      `- Asset: ${code(finding.asset)}`,
      `- Location: ${code(finding.location)}`,
      `- Finding id: ${code(finding.finding_id)}`,
      ...(refuted === null
        ? []
        : [
            refuted.kind === "llm"
              ? `- Disputed by a model, still open: ${code(refuted.reason)}`
              : `- Refuted by ${refuted.kind} (${code(refuted.actor)}): ${code(refuted.reason)}`,
          ]),
      ...(finding.remediation === null ? [] : [`- Remediation: ${code(finding.remediation)}`]),
      ...(finding.evidence_ids.length === 0
        ? []
        : [
            `- Evidence: ${finding.evidence_ids
              .map((id) => `${code(id)}${from.want(id) ? "" : " (left out by report limits)"}`)
              .join(", ")}`,
          ]),
      "",
    );
  }
  let heading = text("## Evidence", "");
  for (const { id, record } of from.evidence()) {
    yield heading +
      text(
        ...(record === null
          ? [`### ${code(id)}`, "", "This evidence is not stored."]
          : [`### ${code(id)} from ${code(record.source_tool)}`, "", ...slice(record)]),
        "",
      );
    heading = "";
  }
  if (omitted.entries || omitted.findings || omitted.evidence || omitted.slices > 0) {
    yield text("Parts of this run are left out because of report limits.", "");
  }
}
