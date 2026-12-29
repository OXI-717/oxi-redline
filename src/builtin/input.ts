// Parameters of a plan step and the local files they name. A problem names the
// parameter, never its value: the reason ends up in the coverage ledger.
import { constants, type Dirent } from "node:fs";
import { open, readdir, realpath, stat } from "node:fs/promises";
import { isAbsolute, join, parse as parsePath, relative, sep } from "node:path";
import type { RunStart } from "../contracts/index";
import { Refusal } from "./runtime";

export type Parameters = RunStart["parameters"];

const MAX_FILES = 2_000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_DEPTH = 16;
/** Version control and package caches never hold reviewable first-party files. */
const SKIPPED_DIRECTORIES = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__"]);

export function optionalString(parameters: Parameters, name: string): string | null {
  const value = parameters[name];
  if (value === undefined) return null;
  if (typeof value !== "string" || value.trim() === "" || /[\r\n\0]/.test(value)) {
    throw new Refusal("no_data", `the parameter ${name} must be a non-empty single-line string`);
  }
  return value;
}

export function requiredString(parameters: Parameters, name: string): string {
  const value = optionalString(parameters, name);
  if (value === null) throw new Refusal("no_data", `the parameter ${name} is required`);
  return value;
}

/** The real path of an existing file or directory named by a parameter. */
export async function resolveInput(path: string, name: string, kind: "file" | "directory"): Promise<string> {
  const refuse = (why: string) => new Refusal("no_data", `the parameter ${name} ${why}`);
  if (!isAbsolute(path)) throw refuse("must be an absolute path");
  const real = await realpath(path).catch(() => {
    throw refuse("names nothing that can be read");
  });
  const stats = await stat(real);
  if (kind === "file" ? !stats.isFile() : !stats.isDirectory()) throw refuse(`must name a ${kind}`);
  if (real === parsePath(real).root) throw refuse("must not be the root of the file system");
  return real;
}

/** A regular file of bounded size as UTF-8 text, or null when it is not text. */
async function readText(path: string): Promise<string | null> {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0));
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size > MAX_FILE_BYTES) return null;
    const bytes = await file.readFile();
    if (bytes.includes(0)) return null;
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch (error) {
    if (error instanceof TypeError) return null;
    throw error;
  } finally {
    await file.close();
  }
}

/** A file named by a parameter. */
export async function readInput(path: string, name: string): Promise<string> {
  const text = await readText(await resolveInput(path, name, "file"));
  if (text === null) throw new Refusal("no_data", `the parameter ${name} must name a UTF-8 file of at most 1 MiB`);
  return text;
}

export interface CollectedFiles {
  /** Paths are relative to the root and use `/`. */
  files: { path: string; content: string }[];
  /** Files that were wanted but not read: a link, too large, not text or over a cap. */
  unread: number;
}

/** Reads the wanted files of a tree. Symbolic links are never followed. */
export async function collectFiles(
  root: string,
  wanted: (path: string) => boolean,
  skippedAtTop: ReadonlySet<string> = new Set(),
): Promise<CollectedFiles> {
  const found: CollectedFiles = { files: [], unread: 0 };
  let total = 0;
  const walk = async (directory: string, depth: number): Promise<void> => {
    const entries: Dirent[] = await readdir(directory, { withFileTypes: true });
    for (const entry of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(directory, entry.name);
      const path = relative(root, full).split(sep).join("/");
      if (entry.isDirectory()) {
        if (SKIPPED_DIRECTORIES.has(entry.name) || (depth === 0 && skippedAtTop.has(entry.name))) continue;
        if (depth >= MAX_DEPTH) found.unread += 1;
        else await walk(full, depth + 1);
      } else if (wanted(path)) {
        const content =
          entry.isFile() && found.files.length < MAX_FILES && total < MAX_TOTAL_BYTES ? await readText(full) : null;
        if (content === null) {
          found.unread += 1;
        } else {
          total += Buffer.byteLength(content);
          found.files.push({ path, content });
        }
      }
    }
  };
  await walk(root, 0);
  return found;
}
