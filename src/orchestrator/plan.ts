// A run plan is what a human hands to the orchestrator: the target manifest and
// the providers to run against it. A manifest grants nothing by itself: its key
// must be listed in the "Approved targets" setting.
import { z } from "zod";
import {
  LEVELS,
  canonicalJson,
  parseContract,
  parseJson,
  parseUtc,
  sanitizeBeforeHash,
  sha256Hex,
  validateContract,
  type Level,
  type TargetManifest,
} from "../contracts/index";
import { policyProblems } from "./policy-compiler";

export const MAX_PLAN_BYTES = 1024 * 1024;
export const MAX_STEPS = 16;
/** The host writes its own coverage under this source. No provider may use it. */
export const ORCHESTRATOR_SOURCE = "orchestrator";

const integer = (min: number, max: number) => z.number().int().min(min).max(max);

const stepId = z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/);
/** Typed facts: what a step establishes for the steps that depend on it. */
const facts = z.array(z.string().regex(/^[a-z][a-z0-9_.-]{0,63}$/)).max(16);

const limits = z
  .object({
    max_duration_s: integer(1, 86_400).default(3_600),
    /** Records and progress frames of one run, resumes included. */
    max_records: integer(1, 100_000).default(10_000),
    /** How often one unchanged record or progress frame may repeat. */
    max_repeats: integer(1, 10_000).default(100),
    /** Failed attempts after which a step is given up. */
    max_attempts: integer(1, 10).default(3),
  })
  .strict();

const planSchema = z
  .object({
    plan_version: z.literal(1),
    target_manifest: z.record(z.string(), z.unknown()),
    level: z.enum(LEVELS),
    code_revision: z.string().regex(/^[0-9a-f]{7,64}$/),
    token_budget_usd: z.number().min(0).max(1_000_000),
    steps: z
      .array(
        z
          .object({
            provider: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/),
            parameters: z
              .record(
                z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
                z.union([z.string().max(4096), z.number(), z.boolean()]).refine(
                  (value) => !Number.isInteger(value) || Number.isSafeInteger(value),
                  "An integral parameter must be a safe integer",
                ),
              )
              .refine((params) => Object.keys(params).length <= 64, "At most 64 parameters are allowed")
              .default({}),
            id: stepId.optional(),
            depends_on: z.array(stepId).max(MAX_STEPS).optional(),
            produces_facts: facts.optional(),
            requires_facts: facts.optional(),
          })
          .strict(),
      )
      .min(1)
      .max(MAX_STEPS),
    limits: limits.prefault({}),
  })
  .strict();

export type RunPlan = Omit<z.infer<typeof planSchema>, "target_manifest" | "level"> & {
  target_manifest: TargetManifest;
  level: Level;
};

export class PlanError extends Error {
  override readonly name = "PlanError";
}

/**
 * The manifest as it is hashed. Only the contact address may hold personal
 * data: it is redacted first, so changing it keeps the approval.
 */
function hashable(manifest: TargetManifest): TargetManifest {
  const { emergency_contact: contact } = manifest;
  return { ...manifest, emergency_contact: { ...contact, address: sanitizeBeforeHash(contact.address) } };
}

/** `<target_id>@<sha256>` over the whole manifest. Any change needs a new approval. */
export function targetApprovalKey(manifest: TargetManifest): string {
  return `${manifest.target_id}@${sha256Hex(canonicalJson(hashable(manifest)))}`;
}

/** Parses the approval setting: one `<target_id>@<sha256>` per line. */
export function parseTargetApprovals(text: string): Set<string> {
  const lines = text.split(/\s+/).filter((line) => line !== "");
  return new Set(lines.filter((line) => /^[a-z0-9][a-z0-9._-]{0,127}@[0-9a-f]{64}$/.test(line)));
}

/** A resume must present exactly the plan the run started with. */
export function planDigest(plan: RunPlan): string {
  return sha256Hex(canonicalJson({ ...plan, target_manifest: hashable(plan.target_manifest) }));
}

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  return typeof value === "object" && value !== null ? Object.values(value).flatMap(strings) : [];
}

/**
 * Values are judged one by one: the key `installation_key_id` of a manifest is
 * not a secret. The emergency contact is judged apart.
 */
export function manifestHoldsSecret(manifest: TargetManifest): boolean {
  const { emergency_contact: _contact, ...scope } = manifest;
  return strings(scope).some((value) => sanitizeBeforeHash(value) !== value);
}

/** Validates a plan. Problems name the field, never the value. */
export function parsePlan(text: string): RunPlan {
  if (Buffer.byteLength(text) > MAX_PLAN_BYTES) throw new PlanError("The plan is larger than 1 MiB");
  let document: unknown;
  try {
    document = parseJson(text);
  } catch {
    throw new PlanError("The plan is not valid or not unambiguous JSON");
  }
  const shape = planSchema.safeParse(document);
  if (!shape.success) {
    const problems = shape.error.issues.slice(0, 8).map((issue) => `${issue.path.join(".")}: ${issue.message}`);
    throw new PlanError(`The plan is invalid: ${problems.join("; ")}`);
  }
  const checked = validateContract("target-manifest", shape.data.target_manifest);
  if (!checked.ok) throw new PlanError(`The target manifest is invalid: ${checked.problems.join("; ")}`);
  const manifest = parseContract("target-manifest", checked.value);
  const plan: RunPlan = { ...shape.data, target_manifest: manifest };

  if (LEVELS.indexOf(plan.level) > LEVELS.indexOf(manifest.max_level)) {
    throw new PlanError("The level exceeds max_level of the manifest");
  }
  if (manifest.network_profile !== "dast-passthrough" && LEVELS.indexOf(plan.level) < LEVELS.indexOf("L2")) {
    throw new PlanError(`The ${manifest.network_profile} profile needs level L2 or higher`);
  }
  if (plan.steps.some((step) => step.provider === ORCHESTRATOR_SOURCE)) {
    throw new PlanError(`${ORCHESTRATOR_SOURCE} is a reserved provider id`);
  }
  requireConsistentPolicy(plan);

  // Parameters are free-form, so their names count as well.
  const flagged = manifestHoldsSecret(manifest);
  const parameters = canonicalJson(plan.steps);
  if (flagged || sanitizeBeforeHash(parameters) !== parameters) {
    throw new PlanError("The plan contains a recognizable secret or personal data outside the emergency contact");
  }
  return plan;
}

/** Fail closed: a plan with contradicting rules never starts. */
export function requireConsistentPolicy(plan: RunPlan): void {
  const problems = policyProblems(plan.target_manifest, plan.level, plan.steps);
  if (problems.length > 0) throw new PlanError(`The policy is inconsistent: ${problems.join("; ")}`);
}

/** The end of the authorized time, after checking that `now` lies inside it. */
export function requireAuthorizedNow(plan: RunPlan, now: Date): number {
  const { window_utc: window, ownership_proof: proof } = plan.target_manifest;
  const at = BigInt(now.getTime()) * 1_000_000n;
  const start = parseUtc(window.start)!;
  const end = parseUtc(window.end)!;
  if (at < start || at >= end) throw new PlanError("The current time is outside window_utc of the manifest");
  // L0 is static analysis without traffic.
  if (plan.level !== "L0") {
    if (proof.checks.length === 0) throw new PlanError("The manifest has no ownership check");
    if (proof.checks.some((check) => parseUtc(check.expires_at)! <= at)) {
      throw new PlanError("An ownership check of the manifest has expired");
    }
  }
  return Number(end / 1_000_000n);
}
