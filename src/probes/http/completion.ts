// The completion marker: the last thing the deterministic verifier writes, and
// the only way its verdict leaves the process that reached it. A target cannot
// forge one: it stands in the header block of an evidence slice, before any
// byte the target sent.
import { canonicalJson, sha256Hex } from "../../contracts/index";
import type { ProbeKind } from "./types";

const PREFIX = "REDLINE-COMPLETION v1";
const LINE =
  /^! REDLINE-COMPLETION v1 verdict=(reproduced|refuted) check=([a-z-]{1,32}) finding=([0-9A-Za-z_-]{1,128}) transcript=([0-9a-f]{64}) marker=([0-9a-f]{64})$/;

export interface Completion {
  runId: string;
  findingId: string;
  verdict: "reproduced" | "refuted";
  check: ProbeKind | string;
  /** SHA-256 of the sanitized transcript of every exchange of the check. */
  transcript: string;
}

export const completionMarker = ({ runId, findingId, verdict, check, transcript }: Completion): string =>
  sha256Hex(canonicalJson({ check, finding_id: findingId, run_id: runId, transcript, verdict }));

export function completionLine(completion: Completion): string {
  const { verdict, check, findingId, transcript } = completion;
  return `${PREFIX} verdict=${verdict} check=${check} finding=${findingId} transcript=${transcript} marker=${completionMarker(completion)}`;
}

/**
 * The completion of an evidence slice for one finding of one run, or null. Only
 * the leading `! ` lines count.
 */
export function readCompletion(slice: string, runId: string, findingId: string): Completion | null {
  for (const line of slice.split("\n")) {
    if (!line.startsWith("! ")) return null;
    const match = LINE.exec(line);
    if (match === null) continue;
    const completion: Completion = {
      runId,
      findingId,
      verdict: match[1] as Completion["verdict"],
      check: match[2]!,
      transcript: match[4]!,
    };
    return match[3] === findingId && match[5] === completionMarker(completion) ? completion : null;
  }
  return null;
}
