import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import type Database from "better-sqlite3";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FIXTURES } from "../contracts/fixtures.generated";
import { MAX_LINE_BYTES, type ProviderDescriptor, type TargetManifest } from "../contracts/index";
import { RedlineStore } from "../storage/index";
import { migrateTestDatabase, openTestDatabase } from "../storage/testing";
import { approvalKey, discoverProviders, mergeAnnouncements, parseApprovals, parseDescriptor } from "./descriptors";
import { ProviderHost } from "./host";
import { LineDecoder } from "./ndjson";
import { ProviderSession, ProviderTimeout, type RunRequest } from "./session";
import { scriptedProvider, toToml } from "./testing";

const RUN = "run_00000000demo";
const IDENTITY = { run_id: RUN, span_id: "00f067aa0ba902b7", host: { name: "test-host", version: "0.1.0" } };
const fixture = <T>(name: string) => structuredClone(FIXTURES.find(([key]) => key === name)![1]) as T;
const REQUEST: RunRequest = {
  target_manifest: fixture<TargetManifest>("target-manifest.valid.external-l1"),
  level: "L1",
  resume_token: null,
  resume_from_seq: 0,
  deadline_utc: new Date(Date.now() + 120_000).toISOString(),
  parameters: { samples: 3 },
};
const EVIDENCE = JSON.stringify(fixture("evidence-record.valid.http-exchange"));
const FINDING = JSON.stringify(fixture("finding.valid.candidate"));
const COMMIT = (evidence: number, findings: number, coverage: number) =>
  `await send("commit", { outcome: "completed", counts: { evidence: ${evidence}, findings: ${findings}, coverage: ${coverage} } });`;

let directory: string;

beforeEach(() => {
  directory = mkdtempSync(join(tmpdir(), "redline-host-"));
});

afterEach(() => {
  rmSync(directory, { recursive: true, force: true });
});

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    // A zombie still answers signal 0 until it is reaped.
    return !/^State:\s+Z/m.test(readFileSync(`/proc/${pid}/status`, "utf8"));
  } catch {
    return false;
  }
}

async function runScript(behavior: string, limits?: Partial<ProviderDescriptor["limits"]>) {
  const session = await ProviderSession.open(scriptedProvider(directory, "scripted", behavior, limits), IDENTITY);
  const records: string[] = [];
  let metrics = 0;
  try {
    const result = await session.run(REQUEST, {
      onRecord: (frame) => void records.push(frame.type),
      onMetric: () => void (metrics += 1),
    });
    return { result, records, metrics };
  } finally {
    await session.close();
  }
}

describe("line decoder", () => {
  const decode = (...chunks: (string | Uint8Array)[]) => {
    const decoder = new LineDecoder();
    const lines = chunks.flatMap((chunk) => [...decoder.push(Buffer.from(chunk as string))]);
    decoder.end();
    return lines;
  };

  it("joins split chunks and characters", () => {
    const bytes = Buffer.from('{"a":"я"}\n{}\n');
    expect(decode(...Array.from(bytes, (byte) => Uint8Array.of(byte)))).toEqual(['{"a":"я"}', "{}"]);
  });

  it("enforces the exact 1 MiB limit", () => {
    expect(decode(`${"x".repeat(MAX_LINE_BYTES - 1)}\n`)).toHaveLength(1);
    expect(() => decode(`${"x".repeat(MAX_LINE_BYTES)}\n`)).toThrow(/exceeds/);
    expect(() => decode("x".repeat(MAX_LINE_BYTES), "x")).toThrow(/exceeds/);
  });

  it("rejects truncated, blank and malformed lines", () => {
    expect(() => decode("{}")).toThrow(/ended inside/);
    expect(() => decode("\n")).toThrow(/blank/);
    expect(() => decode("{}\r\n")).toThrow(/malformed/);
    expect(() => decode(Uint8Array.of(0xff, 0x0a))).toThrow(/UTF-8/);
  });
});

describe("discovery", () => {
  const install = (descriptor: ProviderDescriptor, name = descriptor.id) => {
    mkdirSync(join(directory, "providers.d", name), { recursive: true });
    writeFileSync(join(directory, "providers.d", name, "plugin.toml"), toToml(descriptor));
  };
  const discover = (approvals = new Set<string>()) => discoverProviders(join(directory, "providers.d"), approvals);

  it("round-trips a descriptor and needs approval of its exact content", async () => {
    const descriptor = fixture<ProviderDescriptor>("provider-descriptor.valid.example");
    expect(parseDescriptor(toToml(descriptor))).toEqual(descriptor);
    install(descriptor);
    expect((await discover()).providers).toMatchObject([{ approved: false }]);
    const approvals = parseApprovals(`${approvalKey(descriptor)}\nnot an approval`);
    expect((await discover(approvals)).providers).toMatchObject([{ approved: true }]);
    install({ ...descriptor, exec: { ...descriptor.exec, args: ["run", "--other"] } });
    expect((await discover(approvals)).providers, "a change revokes the approval").toMatchObject([{ approved: false }]);
  });

  it("reports what it ignores", async () => {
    expect(await discover()).toEqual({ providers: [], problems: [], truncated_count: 0 });
    const descriptor = fixture<ProviderDescriptor>("provider-descriptor.valid.example");
    install(descriptor, "other-name");
    mkdirSync(join(directory, "providers.d", "empty"));
    mkdirSync(join(directory, "providers.d", "linked"));
    symlinkSync(join(directory, "providers.d", "other-name", "plugin.toml"), join(directory, "providers.d", "linked", "plugin.toml"));
    mkdirSync(join(directory, "providers.d", "broken"));
    writeFileSync(join(directory, "providers.d", "broken", "plugin.toml"), "id = ");
    const { providers, problems } = await discover();
    expect(providers).toEqual([]);
    expect(problems.map((problem) => problem.entry)).toEqual(["broken", "empty", "linked", "other-name"]);
    expect(JSON.stringify(problems)).not.toContain(directory);
  });
});

describe("secrets in a descriptor", () => {
  const base = fixture<ProviderDescriptor>("provider-descriptor.valid.example");
  const withArgs = (...args: string[]) => ({ ...base, exec: { ...base.exec, args } });
  const withEnv = (name: string) =>
    ({ ...base, exec: { ...base.exec, env_allowlist: [name] } }) as unknown as ProviderDescriptor;

  it.each([
    ["a flag and its value", withArgs("run", "--api-key", "MARKER")],
    ["a joined flag", withArgs("run", "--password=MARKER")],
    ["user information", withArgs("-u", "demo:MARKER")],
    ["joined user information", withArgs("--user=MARKER")],
    ["joined short user information", withArgs("-u=MARKER")],
    ["credentials in a URL", withArgs("https://demo:MARKER@example.com/")],
    ["a header", withArgs("-H", "Authorization: Bearer MARKER")],
    ["a name", { ...base, name: "Probe token=MARKER" }],
    ["a path", { ...base, exec: { ...base.exec, path: "/opt/MARKER@example.com/probe" } }],
    ["an environment variable", withEnv("VENDOR_API_KEY")],
    ["a loader variable", withEnv("LD_PRELOAD")],
  ])("refuses %s in every way in", async (_name, descriptor) => {
    const refusal = (() => {
      try {
        parseDescriptor(toToml(descriptor));
      } catch (error) {
        return String(error);
      }
      return "accepted";
    })();
    expect(refusal).toMatch(/recognizable secret|allowed values/);
    expect(refusal).not.toContain("MARKER");

    const found = { providers: [], problems: [], truncated_count: 0 };
    const merged = mergeAnnouncements(found, [{ plugin_id: "other-plugin", descriptors: [descriptor] }], new Set());
    expect(merged.providers).toEqual([]);
    expect(merged.problems).toMatchObject([{ entry: "other-plugin" }]);
    expect(JSON.stringify(merged)).not.toContain("MARKER");

    await expect(ProviderSession.open(descriptor, IDENTITY)).rejects.toThrow(/provider-descriptor/);
  });

  it("accepts build metadata that looks like a phone number", () => {
    const descriptor = { ...base, version: "1.2.0+20260115103000" };
    expect(parseDescriptor(toToml(descriptor))).toEqual(descriptor);
  });
});

describe("on Windows", () => {
  it("refuses to start a provider", async () => {
    const descriptor = scriptedProvider(directory, "scripted", `exit(0);`);
    const platform = vi.spyOn(process, "platform", "get").mockReturnValue("win32");
    try {
      await expect(ProviderSession.open(descriptor, IDENTITY)).rejects.toMatchObject({ code: "not_supported" });
    } finally {
      platform.mockRestore();
    }
  });
});

describe("session", () => {
  it("runs from hello to commit in order", async () => {
    const { result, records } = await runScript(`
      await send("on_progress", { phase: "probe", completed: 1, total: 2, message: null });
      await send("on_evidence", { evidence: ${EVIDENCE} });
      await send("ping", {});
      const pong = await read();
      if (pong.type !== "pong" || pong.ping_seq !== 3) exit(9);
      await send("on_finding", { finding: ${FINDING} });
      ${COMMIT(1, 1, 0)}
      exit(0);`);
    expect(result).toEqual({ outcome: "completed", counts: { evidence: 1, findings: 1, coverage: 0 }, metrics_dropped: 0 });
    expect(records).toEqual(["on_evidence", "on_finding"]);
  });

  it("drops excess metrics instead of blocking", async () => {
    const { result, metrics } = await runScript(`
      for (let i = 0; i < 100; i += 1) await send("on_metric", { name: "rps", unit: "rps", value: i, window_ms: 100, labels: {}, metrics_dropped: 0 });
      ${COMMIT(0, 0, 0)}
      exit(0);`);
    expect(metrics + result.metrics_dropped).toBe(100);
    expect(result.metrics_dropped).toBeGreaterThan(0);
  });

  it.each([
    ["a missing commit", `exit(0);`, /before its commit/],
    ["a rounded seq", `await raw(JSON.stringify({ ...base, type: "ping", seq: 1 }).replace('"seq":1', '"seq":1.00000000000000000001') + "\\n"); await sleep(5000);`, /not unambiguous/],
    ["wrong commit counts", `${COMMIT(1, 0, 0)} exit(0);`, /commit claims 1 evidence/],
    ["a skipped seq", `seq += 1; ${COMMIT(0, 0, 0)}`, /expected seq 1, received 2/],
    ["a message after the commit", `${COMMIT(0, 0, 0)} await send("ping", {}); exit(0);`, /follows the commit/],
    ["a failing exit after the commit", `${COMMIT(0, 0, 0)} exit(7);`, /exited with code 7/],
    ["an oversized line", `await raw("x".repeat(1048577)); await sleep(5000);`, /exceeds/],
    ["a truncated line", `await raw('{"type":'); exit(0);`, /inside a line/],
    ["an invalid message", `await send("shutdown", {}); await sleep(5000);`, /invalid message/],
    ["another run", `base.run_id = "run_11111111demo"; await send("ping", {}); await sleep(5000);`, /another run/],
    ["another span", `base.span_id = "ffffffffffffffff"; await send("ping", {}); await sleep(5000);`, /another run or span/],
    ["a foreign source", `base.source = "host"; await send("ping", {}); await sleep(5000);`, /foreign source/],
    ["a second welcome", `await raw(JSON.stringify({ ...base, type: "hello" }) + "\\n"); await sleep(5000);`, /invalid message/],
    ["its own fatal error", `await send("error", { code: "target-unreachable", message: "password=MARKER refused", fatal: true, retryable: false }); await sleep(5000);`, /password=\[REDACTED:secret\] refused/],
  ])("fails closed on %s", async (_name, behavior, expected) => {
    await expect(runScript(behavior)).rejects.toThrow(expected);
  });

  it("pings an idle provider once and then gives up", async () => {
    const answering = `const ping = await read(); if (ping.type !== "ping") exit(9);
      await send("pong", { ping_seq: ping.seq }); ${COMMIT(0, 0, 0)} exit(0);`;
    await expect(runScript(answering, { idle_timeout_ms: 1_000 })).resolves.toMatchObject({ result: { outcome: "completed" } });
    await expect(runScript(`await sleep(60000);`, { idle_timeout_ms: 1_000 })).rejects.toThrow(/idle timeout/);
  });

  it("refuses a binary that does not match its hash", async () => {
    const descriptor = scriptedProvider(directory, "scripted", `exit(0);`);
    appendFileSync(descriptor.exec.path, "\n// changed");
    await expect(ProviderSession.open(descriptor, IDENTITY)).rejects.toThrow(/does not match its SHA-256/);
  });

  it("passes arguments literally and only allowlisted variables", async () => {
    const proof = join(directory, "argv.json");
    const descriptor = scriptedProvider(
      directory,
      "scripted",
      `require("node:fs").writeFileSync(process.argv[3], JSON.stringify([process.argv[2], Object.keys(process.env), process.cwd()]));
       ${COMMIT(0, 0, 0)} exit(0);`,
    );
    const literal = `$(touch ${join(directory, "pwned")}); echo * | cat`;
    descriptor.exec.args = [literal, proof];
    descriptor.exec.env_allowlist = ["TZ", "LC_CTYPE"];
    vi.stubEnv("TZ", "UTC");
    vi.stubEnv("LC_CTYPE", "token=MARKER");
    vi.stubEnv("REDLINE_TEST_SECRET", "MARKER");
    try {
      const session = await ProviderSession.open(descriptor, IDENTITY);
      await session.run(REQUEST, { onRecord: () => {} });
      await session.close();
    } finally {
      vi.unstubAllEnvs();
    }
    const [argument, names, cwd] = JSON.parse(readFileSync(proof, "utf8")) as [string, string[], string];
    expect(argument).toBe(literal);
    expect(names, "a value with a secret is not passed either").toEqual(["TZ"]);
    expect(existsSync(join(directory, "pwned"))).toBe(false);
    expect(existsSync(cwd), "the private directory is removed").toBe(false);
  });
});

describe.runIf(process.platform === "linux")("process group", () => {
  /** A provider and a child that both ignore SIGTERM. */
  const stubborn = (pidFile: string) => `
    process.on("SIGTERM", () => {});
    const child = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{});console.log('ready');setInterval(()=>{},1000)"], { stdio: ["ignore", "pipe", "ignore"] });
    await new Promise((resolve) => child.stdout.once("data", resolve));
    require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
    await sleep(60000);`;

  it.each([true, false])("clears the pending deadline timer (commit=%s)", async (commit) => {
    const behavior = commit ? COMMIT(0, 0, 0) : "exit(0);";
    const session = await ProviderSession.open(scriptedProvider(directory, "scripted", behavior), IDENTITY);
    const clear = vi.spyOn(globalThis, "clearTimeout");
    const schedule = vi.spyOn(globalThis, "setTimeout");
    try {
      const run = session.run(REQUEST, { onRecord: () => {} });
      const timer = schedule.mock.results[0]!.value;
      if (commit) await expect(run).resolves.toMatchObject({ outcome: "completed" });
      else await expect(run).rejects.toThrow(/before its commit/);
      expect(clear).toHaveBeenCalledWith(timer);
    } finally {
      schedule.mockRestore();
      clear.mockRestore();
      await session.close();
    }
  });

  it("enforces the overall deadline despite continuous progress", async () => {
    const behavior = `
      for (let completed = 1; completed <= 3; completed++) {
        await send("on_progress", { phase: "probe", completed, total: 3, message: null });
      }
      ${COMMIT(0, 0, 0)}`;
    const descriptor = scriptedProvider(directory, "scripted", behavior, { idle_timeout_ms: 90_000 });
    const session = await ProviderSession.open(descriptor, IDENTITY);
    // Advance the clock only when the ready provider reports progress.
    const start = Date.now();
    const clock = vi.spyOn(Date, "now").mockReturnValue(start);
    const onProgress = vi.fn(({ completed }) => { clock.mockReturnValue(start + completed * 15_000); });
    try {
      const deadline_utc = new Date(start + 30_000).toISOString();
      const run = session.run({ ...REQUEST, deadline_utc }, { onRecord: () => {}, onProgress });
      await expect(run).rejects.toThrow(new ProviderTimeout("run deadline exceeded"));
      expect(onProgress).toHaveBeenCalledTimes(2);
    } finally {
      clock.mockRestore();
      await session.close();
    }
  });

  it("aborts an expired request before sending run_start", async () => {
    const started = join(directory, "started");
    const behavior = `require("node:fs").writeFileSync(${JSON.stringify(started)}, "");`;
    const session = await ProviderSession.open(scriptedProvider(directory, "scripted", behavior), IDENTITY);
    const deadline_utc = new Date(Date.now() - 1000).toISOString();
    await expect(session.run({ ...REQUEST, deadline_utc }, { onRecord: () => {} }))
      .rejects.toThrow(new ProviderTimeout("run deadline exceeded"));
    expect(existsSync(started)).toBe(false);
    expect(isAlive(session.pid)).toBe(false);
  });

  it("escalates to SIGKILL for the provider and its children", async () => {
    const pidFile = join(directory, "child.pid");
    const descriptor = scriptedProvider(directory, "scripted", stubborn(pidFile), { kill_grace_ms: 200 });
    const controller = new AbortController();
    const session = await ProviderSession.open(descriptor, IDENTITY, controller.signal);
    const run = session.run(REQUEST, { onRecord: () => {} });
    const outcome = run.catch((error: unknown) => error);
    try {
      // The marker is written only after the child has installed its signal handler.
      await vi.waitFor(() => expect(readFileSync(pidFile, "utf8")).toMatch(/^\d+$/), { timeout: 8_000 });
      const child = Number(readFileSync(pidFile, "utf8"));
      expect([isAlive(session.pid), isAlive(child)]).toEqual([true, true]);
      controller.abort();
      expect(await outcome).toEqual(expect.objectContaining({ message: expect.stringMatching(/cancelled/) }));
      await vi.waitFor(() => expect([isAlive(session.pid), isAlive(child)]).toEqual([false, false]), { timeout: 2_000 });
    } finally {
      await session.close();
    }
  });
});

describe("host", () => {
  let db: Database.Database;
  let store: RedlineStore;

  beforeEach(() => {
    db = openTestDatabase(join(directory, "data.db"));
    store = RedlineStore.open(db, migrateTestDatabase);
    store.createRun({ run_id: RUN, target_id: "demo-shop", code_revision: "0123456", token_budget_usd: 0 });
  });

  afterEach(() => db.close());

  function host(descriptor: ProviderDescriptor, approved = true): ProviderHost {
    const root = join(directory, "providers.d");
    mkdirSync(join(root, descriptor.id), { recursive: true });
    writeFileSync(join(root, descriptor.id, "plugin.toml"), toToml(descriptor));
    return new ProviderHost({
      directory: root,
      host: IDENTITY.host,
      approvals: () => new Set(approved ? [approvalKey(descriptor)] : []),
    });
  }

  const { resume_from_seq: _unused, ...request } = REQUEST;

  it("never starts an unapproved provider", async () => {
    const started = join(directory, "started");
    const descriptor = scriptedProvider(directory, "scripted", `require("node:fs").writeFileSync(${JSON.stringify(started)}, "");`);
    await expect(host(descriptor, false).probe("scripted")).rejects.toThrow(/approve/);
    expect(existsSync(started)).toBe(false);
  });

  it("lists announced providers without starting or trusting them", async () => {
    const installed = scriptedProvider(directory, "scripted", `exit(0);`);
    const announced = scriptedProvider(directory, "announced", `exit(0);`);
    host(installed);
    const providers = new ProviderHost({
      directory: join(directory, "providers.d"),
      host: IDENTITY.host,
      approvals: () => new Set([approvalKey(installed)]),
      announcements: async () => [{ plugin_id: "other-plugin", descriptors: [announced, installed] }],
    });
    const found = await providers.discover();
    expect(found.providers.map((entry) => [entry.descriptor.id, entry.origin, entry.approved])).toEqual([
      ["scripted", "providers.d", true],
      ["announced", "other-plugin", false],
    ]);
    expect(found.problems).toEqual([{ entry: "scripted", reason: expect.stringContaining("already taken") }]);
    await expect(providers.probe("announced")).rejects.toThrow(/approve/);
  });

  it("resumes a crashed provider without duplicates", async () => {
    // The first process dies after one record; the second continues from it.
    const descriptor = scriptedProvider(
      directory,
      "scripted",
      `if (start.resume_from_seq === 0) { await send("on_evidence", { evidence: ${EVIDENCE} }); exit(1); }
       await send("on_finding", { finding: ${FINDING} }); ${COMMIT(0, 1, 0)} exit(0);`,
    );
    const providers = host(descriptor);
    const token = store.startRun(RUN).resume_token!;
    await expect(providers.execute(store, RUN, "scripted", request)).rejects.toThrow(/before its commit/);
    store.crashRun(RUN);
    expect(store.cursor(RUN, "scripted")).toBe(1);

    store.resumeRun(RUN, token);
    await providers.execute(store, RUN, "scripted", { ...request, resume_token: token });
    expect(store.completeRun(RUN).final_balances).toMatchObject({ evidence: 1, findings: 1 });
    expect(store.getRun(RUN)!.last_seq).toBe(2);
  });

  it("stops a provider that claims a proof", async () => {
    const forged = JSON.stringify(fixture("finding.valid.reproduced"));
    const descriptor = scriptedProvider(directory, "scripted", `await send("on_finding", { finding: ${forged} }); await sleep(60000);`);
    store.startRun(RUN);
    await expect(host(descriptor).execute(store, RUN, "scripted", request)).rejects.toThrow(/re-executor/);
    expect(store.listFindings(RUN).items).toEqual([]);
  });

  it("kills running providers on dispose", async () => {
    const descriptor = scriptedProvider(directory, "scripted", `await sleep(60000);`);
    const providers = host(descriptor);
    store.startRun(RUN);
    const run = providers.execute(store, RUN, "scripted", request);
    run.catch(() => {});
    await sleep(300);
    await providers.dispose();
    await expect(run).rejects.toThrow();
    await expect(providers.probe("scripted")).rejects.toThrow(/unloaded/);
  });
});
