// Deterministic HTTP checks from a local specification file. Credentials live
// only in that file: a plan holds no secret. The provider reports candidates;
// the core alone decides `reproduced` from the completion line of the evidence.
import { z } from "zod";
import { buildFinding } from "../adapters/dast/records";
import { SEVERITIES, parseJson } from "../contracts/index";
import { VerificationRunner } from "../probes/http/verification-runner";
import type { ProbeCheck } from "../probes/http/types";
import { readInput, requiredString } from "./input";
import { Refusal, type Job } from "./runtime";
import { requireActiveLevel, requireInScope, requireProxy } from "./scope";

const MAX_CHECKS = 32;

const headers = z.record(z.string(), z.string());
const session = z.strictObject({ headers });
const method = z.enum(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]);
const step = z.strictObject({ method, path: z.string(), body: z.unknown().optional(), headers: headers.optional() });
const statuses = z.array(z.number()).optional();
const resource = z.strictObject({ id: z.string(), marker: z.string() });
// The proxy and the allowed hosts are not part of a check: the plan and the manifest give them.
const common = {
  baseUrl: z.string(),
  asset: z.string().optional(),
  timeoutMs: z.number().optional(),
  title: z.string().min(1).max(256).optional(),
  severity: z.enum(SEVERITIES).optional(),
};

const checkSchema = z.discriminatedUnion("kind", [
  z.strictObject({
    ...common,
    kind: z.literal("bola"),
    method: method.optional(),
    pathTemplate: z.string(),
    resources: z.strictObject({ a: resource, b: resource }),
    sessions: z.strictObject({ a: session, b: session }),
    headers: headers.optional(),
  }),
  z.strictObject({
    ...common,
    kind: z.literal("mass-assignment"),
    path: z.string(),
    readbackPath: z.string().optional(),
    method: z.enum(["PATCH", "PUT"]).optional(),
    session,
    field: z.string(),
    baselineValue: z.unknown(),
    assignedValue: z.unknown(),
    headers: headers.optional(),
  }),
  z.strictObject({
    ...common,
    kind: z.literal("session-revocation"),
    checkPath: z.string(),
    session,
    block: step,
    adminSession: session.optional(),
    restore: step.optional(),
    confirm: z
      .strictObject({ path: z.string(), field: z.string(), blockedValue: z.unknown(), headers: headers.optional() })
      .optional(),
    expectRevokedStatuses: statuses,
  }),
  z.strictObject({
    ...common,
    kind: z.literal("webhook-signature"),
    path: z.string(),
    method: z.enum(["POST", "PUT"]).optional(),
    payload: z.unknown(),
    headers: headers.optional(),
    signatureHeader: z.string().optional(),
    expectRejectStatuses: statuses,
  }),
  z.strictObject({
    ...common,
    kind: z.literal("rate-limit-xff"),
    path: z.string(),
    method: method.optional(),
    headers: headers.optional(),
    body: z.unknown().optional(),
    session: session.optional(),
    maxRequests: z.number(),
    spoofHeader: z.string().optional(),
    spoofAddresses: z.array(z.string()),
    rateLimitedStatuses: statuses,
  }),
]);

const specSchema = z.strictObject({ checks: z.array(checkSchema).min(1).max(MAX_CHECKS) });
type SpecCheck = z.infer<typeof checkSchema>;

interface Requests {
  /** Method and path of the candidate. */
  route: [string, string];
  /** Every request the check can send, controls aside: they are siblings of these. */
  all: [string, string][];
  payload: string;
  title: string;
}

function requestsOf(check: SpecCheck): Requests {
  switch (check.kind) {
    case "bola": {
      const verb = check.method ?? "GET";
      const path = (id: string) => check.pathTemplate.replaceAll("{id}", id);
      return {
        route: [verb, check.pathTemplate],
        all: [[verb, path(check.resources.a.id)], [verb, path(check.resources.b.id)]],
        payload: "cross-session read between two test users",
        title: "A resource of another user is readable",
      };
    }
    case "mass-assignment": {
      const verb = check.method ?? "PATCH";
      return {
        route: [verb, check.path],
        all: [[verb, check.path], ["GET", check.readbackPath ?? check.path]],
        payload: `write of the field ${check.field}`,
        title: "A protected field can be set by its owner",
      };
    }
    case "session-revocation":
      return {
        route: ["GET", check.checkPath],
        all: [
          ["GET", check.checkPath],
          [check.block.method, check.block.path],
          ...(check.restore === undefined ? [] : [[check.restore.method, check.restore.path] as [string, string]]),
          ...(check.confirm === undefined ? [] : [["GET", check.confirm.path] as [string, string]]),
        ],
        payload: "request with a session after it was blocked",
        title: "A blocked session keeps access",
      };
    case "webhook-signature": {
      const verb = check.method ?? "POST";
      return {
        route: [verb, check.path],
        all: [[verb, check.path]],
        payload: "unsigned webhook event",
        title: "An unsigned webhook event is accepted",
      };
    }
    case "rate-limit-xff": {
      const verb = check.method ?? "GET";
      return {
        route: [verb, check.path],
        all: [[verb, check.path]],
        payload: "spoofed client address against the rate limit",
        title: "The rate limit can be bypassed with a forwarded address",
      };
    }
  }
}

async function readChecks(job: Job): Promise<SpecCheck[]> {
  const text = await readInput(requiredString(job.start.parameters, "check_path"), "check_path");
  let document: unknown;
  try {
    document = parseJson(text);
  } catch {
    throw new Refusal("no_data", "the check file is not valid or not unambiguous JSON");
  }
  const parsed = specSchema.safeParse(document);
  if (!parsed.success) {
    // Names of fields only: values may be credentials.
    const where = parsed.error.issues.slice(0, 5).map((issue) => issue.path.join(".") || "the document");
    throw new Refusal("no_data", `the check file is invalid at ${[...new Set(where)].join(", ")}`);
  }
  return parsed.data.checks;
}

export async function httpVerifyModule(job: Job): Promise<void> {
  requireActiveLevel(job);
  const proxyUrl = requireProxy(job.start.parameters);
  const checks = await readChecks(job);
  const { run_id: runId, target_manifest: manifest } = job.start;
  const runner = new VerificationRunner({ sink: { put: (record) => job.evidence(record) } });

  for (const [index, check] of checks.entries()) {
    await job.progress("http-verify", index, checks.length);
    const requests = requestsOf(check);
    const ref = `route:${requests.route[0]} ${requests.route[1]}`.replace(/[\r\n]+/g, " ").slice(0, 2048);
    try {
      let target: URL | undefined;
      for (const [verb, path] of requests.all) {
        const base = requireInScope(manifest, check.baseUrl, []);
        target = requireInScope(manifest, `${base.origin}${path.startsWith("/") ? path : `/${path}`}`, [verb]);
      }
      const { title, severity, ...spec } = check;
      const candidate = buildFinding({
        runId,
        attackClass: check.kind,
        asset: check.asset ?? target!.hostname,
        location: `${requests.route[0]} ${requests.route[1]}`,
        payload: requests.payload,
        title: title ?? requests.title,
        severity: severity ?? "high",
      });
      const result = await runner.verify(runId, candidate, {
        ...spec,
        proxyUrl,
        allowedHosts: manifest.allowed_hosts,
      } as ProbeCheck);
      const settled = result.finding.status === "blocked" ? result.finding : null;
      await job.finding(
        settled ?? { ...candidate, evidence_ids: result.finding.evidence_ids, updated_at: result.finding.updated_at },
      );
      job.coverage(result.coverage);
      if (result.cleanupCoverage !== null) job.coverage(result.cleanupCoverage);
    } catch (error) {
      // One refused check does not stop the others.
      const { name, message } = error as Error;
      if (error instanceof Refusal) job.gap(ref, error.status, error.message);
      else if (name === "ProbeError") job.gap(ref, "no_data", message);
      else throw error;
    }
  }
  await job.progress("http-verify", checks.length, checks.length);
}
