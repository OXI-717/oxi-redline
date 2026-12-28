import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FIXTURES } from "../contracts/fixtures.generated";
import type { TargetManifest } from "../contracts/index";
import { MAX_PROBLEM_BYTES, MAX_PROBLEMS, discoverProviders, mergeAnnouncements } from "./descriptors";
import { MAX_METRIC_NAMES, ProviderSession } from "./session";
import { scriptedProvider } from "./testing";

let directory: string;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-limits-"));
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

describe("problem list", () => {
  it("is capped by count and bytes and counts what it skips", async () => {
    for (let index = 0; index < 50; index += 1) mkdirSync(join(directory, `broken-${index}`));
    const found = await discoverProviders(directory, new Set());
    expect(found.problems).toHaveLength(MAX_PROBLEMS);
    expect(found.truncated_count).toBe(50 - MAX_PROBLEMS);

    const invalid = Array.from({ length: 16 }, () => ({ surprise: "x".repeat(2000) }));
    const announcements = Array.from({ length: 20 }, (_, index) => ({ plugin_id: `plugin-${index}`, descriptors: invalid }));
    const merged = mergeAnnouncements({ providers: [], problems: [], truncated_count: 0 }, announcements, new Set());
    const bytes = merged.problems.reduce((sum, item) => sum + Buffer.byteLength(item.entry + item.reason), 0);
    expect(bytes).toBeLessThanOrEqual(MAX_PROBLEM_BYTES);
    expect(merged.problems.length + merged.truncated_count).toBe(320);
  });
});

describe("metric names", () => {
  const session = async (behavior: string) => {
    const identity = { run_id: "run_00000000demo", span_id: "00f067aa0ba902b7", host: { name: "test-host", version: "0.1.0" } };
    const opened = await ProviderSession.open(scriptedProvider(directory, "metrics", behavior), identity);
    const seen: string[] = [];
    try {
      const result = await opened.run(
        {
          target_manifest: structuredClone(
            FIXTURES.find(([key]) => key === "target-manifest.valid.external-l1")![1],
          ) as TargetManifest,
          level: "L1",
          resume_token: null,
          resume_from_seq: 0,
          deadline_utc: new Date(Date.now() + 60_000).toISOString(),
          parameters: {},
        },
        { onRecord: () => {}, onMetric: (frame) => void seen.push(frame.name) },
      );
      return { seen, result };
    } finally {
      await opened.close();
    }
  };
  const metric = (name: string, unit = "count", value = "1") =>
    `await send("on_metric", { name: ${name}, unit: "${unit}", value: ${value}, window_ms: 1000, labels: {}, metrics_dropped: 0 });`;
  const done = `await send("commit", { outcome: "completed", counts: { evidence: 0, findings: 0, coverage: 0 } });`;

  it("tracks a bounded number of names and counts dropped frames", async () => {
    const { seen, result } = await session(
      `for (let i = 0; i < 300; i += 1) { ${metric('"m" + i')} }
       for (let i = 0; i < 40; i += 1) { ${metric('"spend_usd"', "usd", "0.001")} }
       ${done}`,
    );
    expect(seen.filter((name) => name !== "spend_usd")).toHaveLength(MAX_METRIC_NAMES);
    expect(result.metrics_dropped).toBe(300 - MAX_METRIC_NAMES);
    // Costs are never rate limited or dropped.
    expect(seen.filter((name) => name === "spend_usd")).toHaveLength(40);
  });

  it("refuses a cost it cannot count", async () => {
    await expect(session(`${metric('"spend_usd"', "eur")}\n${done}`)).rejects.toThrow(/spend metric/);
    await expect(session(`${metric('"spend_usd"', "usd", "-1")}\n${done}`)).rejects.toThrow(/spend metric/);
  });
});
