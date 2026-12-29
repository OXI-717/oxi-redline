// Synthetic audit results for tests.
import type { AuditGateSummary } from "./types";

export const evaluateEmptyGate = (): AuditGateSummary => ({
  outcome: "incomplete_coverage",
  reasons: [],
  blockingFindingIds: [],
  llmDisputedBlockingIds: [],
  coverageTotals: { pass: 0, fail: 0, no_data: 0, not_supported: 0 },
  reviewFailedSources: [],
});
