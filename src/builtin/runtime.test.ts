import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { serveJob, type Job } from "./runtime";
import { labManifest } from "./testing";

const RUN = "run_00000000demo";
const base = { schema_version: "1.0.0", run_id: RUN, span_id: "0123456789abcdef", source: "host" };

/** Drives one session by hand and collects the frames of the provider. */
async function session(work: (job: Job, send: (frame: object) => void) => Promise<void>) {
  const input = new PassThrough();
  const output = new PassThrough();
  const frames: any[] = [];
  output.on("data", (chunk: Buffer) => {
    for (const line of chunk.toString("utf8").split("\n").filter(Boolean)) frames.push(JSON.parse(line));
  });
  const send = (frame: object) => void input.write(`${JSON.stringify({ ...base, ...frame })}\n`);
  send({
    type: "hello",
    seq: 0,
    host: { name: "test-host", version: "0.1.0" },
    supported_schema_versions: ["1.0.0"],
    required_capabilities: ["handshake"],
    max_line_bytes: 1_048_576,
  });
  send({
    type: "run_start",
    seq: 1,
    target_manifest: labManifest(80),
    level: "L0",
    resume_token: null,
    resume_from_seq: 7,
    deadline_utc: "2030-01-01T00:00:00Z",
    parameters: {},
  });
  await serveJob({ id: "demo-provider", version: "0.1.0" }, [], (job) => work(job, send), input, output);
  return frames;
}

describe("provider runtime", () => {
  it("answers a ping during the job and numbers every frame after the resumed one", async () => {
    const frames = await session(async (job, send) => {
      await job.progress("work", 0, null);
      send({ type: "ping", seq: 2 });
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(frames.map((frame) => [frame.type, frame.seq])).toEqual([
      ["welcome", 0],
      ["on_progress", 8],
      ["pong", 9],
      ["commit", 10],
    ]);
    expect(frames[2]).toMatchObject({ ping_seq: 2 });
  });

  it("keeps the worst status of one coverage reference", async () => {
    const frames = await session(async (job) => {
      job.gap("module:a", "fail", "first");
      job.gap("module:a", "pass", "");
      job.gap("module:b", "pass", "");
      job.gap("module:b", "no_data", "second");
    });
    const coverage = frames.filter((frame) => frame.type === "on_coverage").map((frame) => frame.coverage);
    expect(coverage).toMatchObject([
      { source: "demo-provider", coverage_ref: expect.stringMatching(/^module:a \[unknown [0-9a-f]{8}\]$/), status: "fail" },
      { source: "demo-provider", coverage_ref: expect.stringMatching(/^module:b \[unknown [0-9a-f]{8}\]$/), status: "no_data" },
    ]);
    expect(frames.at(-1)).toMatchObject({ type: "commit", counts: { evidence: 0, findings: 0, coverage: 2 } });
  });

  it("ends a failed job with a fatal error that repeats nothing of it", async () => {
    const frames = await session(async () => {
      throw new Error("/srv/private/path leaked");
    });
    expect(frames.at(-1)).toMatchObject({ type: "error", fatal: true });
    expect(JSON.stringify(frames)).not.toContain("/srv/private");
  });
});
