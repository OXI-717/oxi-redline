// `state` says where a run is in its life. `outcome` says what it is worth: a
// run that ended without an error is not thereby clean.
import type { RunPhase } from "../contracts/index";
import type { CoverageSummary } from "../storage/index";
import type { StopReason } from "./orchestrator";

export const RUN_OUTCOMES = ["clean", "findings", "incomplete", "no_coverage", "aborted"] as const;
export type RunOutcome = (typeof RUN_OUTCOMES)[number];

/** Stops that someone or a limit ordered, as opposed to a check that failed. */
const ABORTING: ReadonlySet<StopReason> = new Set<StopReason>([
  "stop_requested",
  "approval_revoked",
  "plan_mismatch",
  "plugin_unloaded",
  "budget_exhausted",
  "loop_detected",
  "record_limit",
  "spend_frame_limit",
  "deadline",
]);

/** Null while the run has not stopped. Only a completed run can be `clean`. */
export function runOutcome(
  state: RunPhase,
  stopReason: StopReason | null,
  verdict: CoverageSummary["verdict"],
): RunOutcome | null {
  if (state === "completed") return verdict;
  if (state !== "suspended" && state !== "crashed") return null;
  if (stopReason !== null && ABORTING.has(stopReason)) return "aborted";
  return verdict === "clean" ? "incomplete" : verdict;
}
