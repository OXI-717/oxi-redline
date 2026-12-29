// Deterministic audit of local configuration files.
import { basename } from "node:path";
import { detectConfigFileKind, runConfigAudit } from "../probes/config/index";
import { collectFiles, optionalString, readInput, resolveInput } from "./input";
import { Refusal, type Job } from "./runtime";

export async function configAuditModule(job: Job): Promise<void> {
  const { parameters, run_id: runId, target_manifest: manifest } = job.start;
  const directory = optionalString(parameters, "target_dir");
  const single = optionalString(parameters, "config_path");
  if ((directory === null) === (single === null)) {
    throw new Refusal("no_data", "exactly one of the parameters target_dir and config_path is required");
  }
  let files: { path: string; content: string }[];
  let unread = 0;
  if (directory !== null) {
    const root = await resolveInput(directory, "target_dir", "directory");
    ({ files, unread } = await collectFiles(root, (path) => detectConfigFileKind(path) !== null));
  } else {
    files = [{ path: basename(single!), content: await readInput(single!, "config_path") }];
  }

  await job.progress("config-audit", 0, files.length);
  const asset = optionalString(parameters, "asset") ?? manifest.target_id;
  const result = runConfigAudit(files, { runId, asset });
  for (const record of result.evidence) await job.evidence(record);
  for (const finding of result.findings) await job.finding(finding);
  for (const entry of result.coverage) job.coverage(entry);
  if (unread > 0) job.gap("module:config_audit", "no_data", `${unread} configuration files were not read`);
  await job.metric("files_scanned", files.length);
  await job.progress("config-audit", files.length, files.length);
}
