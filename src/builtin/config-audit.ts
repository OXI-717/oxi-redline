// Deterministic audit of local configuration files.
import { sha256Hex } from "../contracts/index";
import { basename } from "node:path";
import { detectConfigFileKind, runConfigAudit, type ConfigFileInput } from "../probes/config/index";
import { collectFiles, optionalString, readInput, resolveInput } from "./input";
import { Refusal, type Job } from "./runtime";

export async function configAuditModule(job: Job): Promise<void> {
  const { parameters, run_id: runId, target_manifest: manifest } = job.start;
  const directory = optionalString(parameters, "target_dir");
  const single = optionalString(parameters, "config_path");
  if ((directory === null) === (single === null)) {
    throw new Refusal("no_data", "exactly one of the parameters target_dir and config_path is required");
  }
  let files: ConfigFileInput[];
  let unread = 0;
  if (directory !== null) {
    const root = await resolveInput(directory, "target_dir", "directory");
    ({ files, unread } = await collectFiles(root, (path) => detectConfigFileKind(path) !== null));
  } else {
    const kind = detectConfigFileKind(single!);
    files = [{ ...(kind ? { kind } : {}), path: basename(single!), content: await readInput(single!, "config_path") }];
  }

  await job.progress("config-audit", 0, files.length);
  const asset = optionalString(parameters, "asset") ?? manifest.target_id;
  const result = runConfigAudit(files, { runId, asset });
  // A fresh capture is a separate immutable observation, even for identical bytes.
  const ids = new Map<string, string>();
  for (const record of result.evidence) {
    const id = `evd_${sha256Hex(record.evidence_id + ":" + record.captured_at).slice(0, 24)}`;
    ids.set(record.evidence_id, id);
    await job.evidence({ ...record, evidence_id: id });
  }
  const observation = (id: string) => ids.get(id) ?? id;
  for (const finding of result.findings) {
    await job.finding({ ...finding, evidence_ids: finding.evidence_ids.map(observation) });
  }
  for (const entry of result.coverage) {
    job.coverage({ ...entry, evidence_id: entry.evidence_id === null ? null : observation(entry.evidence_id) });
  }
  if (unread > 0) job.gap("module:config_audit", "no_data", `${unread} configuration files were not read`);
  await job.metric("files_scanned", files.length);
  await job.progress("config-audit", files.length, files.length);
}
