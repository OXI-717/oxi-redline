import { constants, type Dirent } from "node:fs";
import { open, readdir } from "node:fs/promises";
import { join } from "node:path";
import { parse } from "smol-toml";
import { canonicalJson, sanitizeField, sha256Hex, validateContract, type ProviderDescriptor } from "../contracts/index";

const MAX_DESCRIPTOR_BYTES = 64 * 1024;
const MAX_PROVIDERS = 64;
/** Limits of the problem list: other plugins and directory names feed it. */
export const MAX_PROBLEMS = 32;
export const MAX_PROBLEM_BYTES = 8 * 1024;
const MAX_REASON_CHARACTERS = 512;

export interface DiscoveredProvider {
  descriptor: ProviderDescriptor;
  /** What a human approves: any change to the descriptor changes it. */
  approval: string;
  approved: boolean;
  /** `providers.d`, or the id of the BB plugin that announced it. */
  origin: string;
}

/** Descriptors that another BB plugin offers. They need approval as well. */
export interface Announcement {
  plugin_id: string;
  /** Read from storage, so they are validated again. */
  descriptors: readonly unknown[];
}

export interface Problem {
  entry: string;
  reason: string;
}

export interface Discovery {
  providers: DiscoveredProvider[];
  /** Entries that were ignored, with a reason. Never silent. */
  problems: Problem[];
  /** Problems that did not fit the limits of the list. */
  truncated_count: number;
}

const size = (problem: Problem) => Buffer.byteLength(problem.entry) + Buffer.byteLength(problem.reason);

/** Keeps the list within its count and byte limits and counts what it skips. */
function report(found: Discovery, entry: string, reason: string): void {
  const problem = { entry, reason: sanitizeField(reason, MAX_REASON_CHARACTERS) };
  const bytes = found.problems.reduce((sum, stored) => sum + size(stored), 0);
  if (found.problems.length >= MAX_PROBLEMS || bytes + size(problem) > MAX_PROBLEM_BYTES) found.truncated_count += 1;
  else found.problems.push(problem);
}

/** `<id>@<sha256>` over the canonical descriptor, including the binary hash. */
export function approvalKey(descriptor: ProviderDescriptor): string {
  return `${descriptor.id}@${sha256Hex(canonicalJson(descriptor))}`;
}

/** Parses the approval setting: one `<id>@<sha256>` per line. */
export function parseApprovals(text: string): Set<string> {
  const lines = text.split(/\s+/).filter((line) => line !== "");
  return new Set(lines.filter((line) => /^[a-z0-9][a-z0-9._-]{0,63}@[0-9a-f]{64}$/.test(line)));
}

export function parseDescriptor(toml: string): ProviderDescriptor {
  let document: unknown;
  try {
    document = parse(toml);
  } catch {
    throw new Error("plugin.toml is not valid TOML");
  }
  const result = validateContract("provider-descriptor", document);
  if (!result.ok) throw new Error(result.problems.join("; "));
  return result.value;
}

async function readDescriptor(path: string): Promise<string> {
  const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size > MAX_DESCRIPTOR_BYTES) throw new Error("plugin.toml is not a small regular file");
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

/** Never includes a file system path. */
function explain(error: unknown): string {
  const { code } = error as NodeJS.ErrnoException;
  if (code === "ENOENT") return "plugin.toml is missing";
  if (code !== undefined) return `plugin.toml cannot be read (${code})`;
  return error instanceof Error ? error.message : "plugin.toml cannot be read";
}

/** A directory name is untrusted text, too. */
const label = (name: string) => sanitizeField(name, 64);

/** Reads `<directory>/<id>/plugin.toml`. A missing directory means no providers. */
export async function discoverProviders(directory: string, approvals: ReadonlySet<string>): Promise<Discovery> {
  const found: Discovery = { providers: [], problems: [], truncated_count: 0 };
  let entries: Dirent[];
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return found;
    throw error;
  }
  const directories = entries
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  for (const name of directories.slice(MAX_PROVIDERS)) {
    report(found, label(name), `only the first ${MAX_PROVIDERS} providers are read`);
  }
  for (const name of directories.slice(0, MAX_PROVIDERS)) {
    try {
      const descriptor = parseDescriptor(await readDescriptor(join(directory, name, "plugin.toml")));
      if (descriptor.id !== name) throw new Error("the directory name must equal the provider id");
      const approval = approvalKey(descriptor);
      found.providers.push({ descriptor, approval, approved: approvals.has(approval), origin: "providers.d" });
    } catch (error) {
      report(found, label(name), explain(error));
    }
  }
  return found;
}

/** Adds announced providers. An installed provider keeps its id. */
export function mergeAnnouncements(
  found: Discovery,
  announcements: readonly Announcement[],
  approvals: ReadonlySet<string>,
): Discovery {
  const merged: Discovery = {
    providers: [...found.providers],
    problems: [...found.problems],
    truncated_count: found.truncated_count,
  };
  const { providers } = merged;
  for (const { plugin_id: origin, descriptors } of announcements) {
    for (const document of descriptors) {
      const result = validateContract("provider-descriptor", document);
      if (!result.ok) {
        report(merged, label(origin), `an announced descriptor is invalid: ${result.problems.join("; ")}`);
        continue;
      }
      const descriptor = result.value;
      if (providers.some((provider) => provider.descriptor.id === descriptor.id)) {
        report(merged, descriptor.id, `${label(origin)} announced an id that is already taken`);
      } else if (providers.length >= MAX_PROVIDERS) {
        report(merged, descriptor.id, `only ${MAX_PROVIDERS} providers are kept`);
      } else {
        const approval = approvalKey(descriptor);
        providers.push({ descriptor, approval, approved: approvals.has(approval), origin });
      }
    }
  }
  return merged;
}
