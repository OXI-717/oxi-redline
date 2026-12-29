// The verdict of the built-in deterministic re-executor. It runs as its own
// process and so cannot write `reproduced`: no provider can. The core records
// it here, and only for the provider whose bytes are the ones this build makes.
import { readCompletion, type Completion } from "../probes/http/completion";
import { PROBE_ENGINE_VERSION } from "../probes/http/evidence";
import type { RedlineStore } from "../storage/index";

/** The newest completion among the evidence of one finding. */
function latest(store: RedlineStore, runId: string, findingId: string, evidenceIds: readonly string[]) {
  let found: { completion: Completion; evidenceId: string } | null = null;
  for (const evidenceId of evidenceIds) {
    const record = store.getEvidence(runId, evidenceId);
    if (record === null || record.source_tool !== "probe-engine" || record.slice_encoding !== "utf-8") continue;
    const completion = readCompletion(record.verbatim_slice, runId, findingId);
    if (completion !== null) found = { completion, evidenceId };
  }
  return found;
}

/** Records what the re-executor completed. A decision of a human stands. */
export function recordCompletions(store: RedlineStore, runId: string, findingIds: Iterable<string>): void {
  for (const findingId of findingIds) {
    const finding = store.getFinding(runId, findingId);
    if (finding === null || finding.refuted_by?.kind === "human") continue;
    const found = latest(store, runId, findingId, finding.evidence_ids);
    if (found === null || finding.status === "reproduced") continue;
    if (found.completion.verdict === "reproduced") {
      store.recordReproduction(runId, findingId, { version: PROBE_ENGINE_VERSION, evidence_id: found.evidenceId });
    } else {
      store.recordRefutation(runId, findingId, {
        kind: "deterministic_check",
        actor: "probe-engine",
        reason: `the ${found.completion.check} check ran to its end and did not reproduce the finding`,
      });
    }
  }
}
