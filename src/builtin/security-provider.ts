// The built-in NDJSON provider of the TypeScript security modules. The core
// starts it like any other provider: by a descriptor a human approved. One job
// runs one module, named by the parameter `module` of the plan step.
import { configAuditModule } from "./config-audit";
import { dastModule } from "./dast";
import { httpVerifyModule } from "./http-verify";
import { BUILTIN_MODULES, type BuiltinOptions } from "./options";
import { Refusal, serveJob, type Job } from "./runtime";
import { sastModule } from "./sast";

const MODULES: Record<(typeof BUILTIN_MODULES)[number], (job: Job, options: BuiltinOptions) => Promise<void>> = {
  config_audit: configAuditModule,
  sast: sastModule,
  dast: dastModule,
  http_verify: httpVerifyModule,
};

/** Runs one module. A refusal becomes a gap in the coverage ledger. */
export async function runModule(job: Job, options: BuiltinOptions): Promise<void> {
  const name = job.start.parameters.module;
  const run = BUILTIN_MODULES.find((known) => known === name);
  if (run === undefined) {
    job.gap("module:unknown", "not_supported", `the parameter module is one of ${BUILTIN_MODULES.join(", ")}`);
    return;
  }
  try {
    await MODULES[run](job, options);
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    job.gap(`module:${run}`, error.status, error.message);
  }
}

export async function runSecurityProvider(options: BuiltinOptions): Promise<void> {
  const capabilities = BUILTIN_MODULES.map((name) => `x-redline-${name.replaceAll("_", "-")}`);
  await serveJob(options, capabilities, (job) => runModule(job, options));
}
