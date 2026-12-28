// Synthetic plans and scripted providers for tests.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FIXTURES } from "../contracts/fixtures.generated";
import { findingIdentity, type ProviderDescriptor, type TargetManifest } from "../contracts/index";
import { approvalKey } from "../providers/index";
import { scriptedProvider, toToml } from "../providers/testing";
import { parsePlan, targetApprovalKey, type RunPlan } from "./plan";

export const fixture = <T>(name: string) => structuredClone(FIXTURES.find(([key]) => key === name)![1]) as T;

const HOUR = 3_600_000;
const at = (offset: number) => new Date(Date.now() + offset).toISOString();

/** A manifest that is authorized now. The fixtures are dated in the past. */
export function currentManifest(): TargetManifest {
  const manifest = fixture<TargetManifest>("target-manifest.valid.external-l1");
  manifest.window_utc = { start: at(-HOUR), end: at(12 * HOUR) };
  manifest.ownership_proof.approved_at = at(-HOUR);
  manifest.ownership_proof.checks = manifest.ownership_proof.checks.map((check) => ({
    ...check,
    verified_at: at(-HOUR),
    expires_at: at(12 * HOUR),
  }));
  return manifest;
}

export function planDocument(providers: string[], overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    plan_version: 1,
    target_manifest: currentManifest(),
    level: "L1",
    code_revision: "0123456",
    token_budget_usd: 1,
    steps: providers.map((provider) => ({ provider })),
    ...overrides,
  };
}

export const planFor = (providers: string[], overrides: Record<string, unknown> = {}): RunPlan =>
  parsePlan(JSON.stringify(planDocument(providers, overrides)));

export const targetKey = (plan: RunPlan) => targetApprovalKey(plan.target_manifest);

/** Writes `providers.d/<id>/plugin.toml` for a scripted provider. */
export function installProvider(
  directory: string,
  id: string,
  behavior: string,
  limits: Partial<ProviderDescriptor["limits"]> = {},
): { descriptor: ProviderDescriptor; approval: string } {
  const descriptor = scriptedProvider(directory, id, behavior, limits);
  mkdirSync(join(directory, "providers.d", id), { recursive: true });
  writeFileSync(join(directory, "providers.d", id, "plugin.toml"), toToml(descriptor));
  return { descriptor, approval: approvalKey(descriptor) };
}

export interface Records {
  evidence?: boolean;
  findings?: unknown[];
  coverage?: { ref: string; status: string; llm_status?: string; guarantee_level?: string }[];
}

/** Behavior lines that send records of the running run. */
export function sends(id: string, { evidence = false, findings = [], coverage = [] }: Records): string {
  const lines: string[] = [];
  if (evidence) {
    const record = fixture<object>("evidence-record.valid.http-exchange");
    lines.push(`await send("on_evidence", { evidence: { ...${JSON.stringify(record)}, run_id: start.run_id } });`);
  }
  for (const finding of findings) {
    lines.push(`await send("on_finding", { finding: { ...${JSON.stringify(finding)}, run_id: start.run_id } });`);
  }
  for (const { ref, status, llm_status = null, guarantee_level = "sandbox" } of coverage) {
    const entry = {
      ...fixture<object>("coverage-ledger.valid.pass"),
      source: id,
      coverage_ref: ref,
      status,
      llm_status,
      guarantee_level,
      reason: status === "pass" ? null : "Synthetic gap",
      evidence_id: null,
    };
    lines.push(`await send("on_coverage", { coverage: { ...${JSON.stringify(entry)}, run_id: start.run_id } });`);
  }
  return lines.join("\n");
}

export const commit = (evidence: number, findings: number, coverage: number) =>
  `await send("commit", { outcome: "completed", counts: { evidence: ${evidence}, findings: ${findings}, coverage: ${coverage} } });`;

export const progress = (phase: string, completed = "0") =>
  `await send("on_progress", { phase: "${phase}", completed: ${completed}, total: null, message: null });`;

/** A distinct candidate finding per location. */
export function candidate(location: string, title = "Order of another user is readable"): object {
  const finding = fixture<Parameters<typeof findingIdentity>[0] & { normalized_payload: string }>(
    "finding.valid.candidate",
  );
  return { ...finding, ...findingIdentity({ ...finding, location, payload: finding.normalized_payload }), title };
}

export const passing = (id: string) => `${sends(id, { coverage: [{ ref: "route:/orders", status: "pass" }] })}
${commit(0, 0, 1)}`;

export function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    // A zombie still answers signal 0 until it is reaped.
    const status = `/proc/${pid}/status`;
    return !existsSync(status) || !/^State:\s+Z/m.test(readFileSync(status, "utf8"));
  } catch {
    return false;
  }
}
