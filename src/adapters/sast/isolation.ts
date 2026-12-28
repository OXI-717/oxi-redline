import { copyFile, lstat, mkdir, mkdtemp, readdir, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";

export interface IsolatedWorkspace {
  /** Fresh temporary directory with its own isolated root and zero parent .git directories. */
  rootDir: string;
  copiedFiles: string[];
  skippedEntries: { path: string; reason: string }[];
  cleanup(): Promise<void>;
}

export interface IsolationOptions {
  /** Additional directory names to skip when staging (e.g. build artifacts). */
  excludeDirs?: readonly string[];
  /** Maximum single file size copied into the isolated workspace (default 10 MiB). */
  maxFileBytes?: number;
  /** Maximum total files copied into the isolated workspace (default 20_000). */
  maxFiles?: number;
}

const ALWAYS_EXCLUDED_DIRS = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__", "target", "dist"]);
const SENSITIVE_FILE_PATTERN = /^(\.env(\..*)?|.+\.(pem|key|p12|pfx|jks)|id_rsa|id_ed25519)$/i;

/**
 * Skip reasons that mean a source file existed in the target but was NOT
 * staged into the isolated workspace, so no scanner ever looked at it.
 * Coverage must record these as `no_data` instead of claiming a full pass.
 */
const COVERAGE_RELEVANT_SKIP_REASONS = new Set([
  "symlink excluded for isolation",
  "file exceeds isolation byte cap",
  "workspace file count cap reached",
]);

/** Returns the skip reasons that represent unstaged source files (coverage gaps). */
export function coverageRelevantSkips(skippedEntries: readonly { path: string; reason: string }[]): {
  path: string;
  reason: string;
}[] {
  return skippedEntries.filter((entry) => COVERAGE_RELEVANT_SKIP_REASONS.has(entry.reason));
}

/**
 * Stages a read-only-intent isolated copy of `sourceDir` inside a fresh temporary
 * directory whose ancestry contains NO `.git` directory from the source repository.
 * Prevents Opengrep interfile mode from walking parent `.git` trees or escaping via symlinks.
 */
export async function createIsolatedCopy(
  sourceDir: string,
  options: IsolationOptions = {},
): Promise<IsolatedWorkspace> {
  const canonicalSource = await realpath(resolve(sourceDir));
  const excludedDirs = new Set([...ALWAYS_EXCLUDED_DIRS, ...(options.excludeDirs ?? [])]);
  const maxFileBytes = options.maxFileBytes ?? 10 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 20_000;

  // Create a two-level temp root so the scanned workspace has a clean isolated parent without .git.
  const outerTemp = await mkdtemp(join(tmpdir(), "redline-isolated-"));
  const rootDir = join(outerTemp, "workspace");
  await mkdir(rootDir, { mode: 0o700 });

  const copiedFiles: string[] = [];
  const skippedEntries: { path: string; reason: string }[] = [];

  async function walk(currentSource: string, currentDest: string): Promise<void> {
    const entries = await readdir(currentSource, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      const srcPath = join(currentSource, entry.name);
      const relPath = relative(canonicalSource, srcPath).split(sep).join("/");

      if (entry.name === ".git" || excludedDirs.has(entry.name)) {
        skippedEntries.push({ path: relPath, reason: "excluded directory" });
        continue;
      }

      const info = await lstat(srcPath);

      // The target repository's .semgrepignore must never reach the isolated
      // copy: a one-line `*` would make opengrep scan nothing and report pass.
      // We stage our own empty .semgrepignore below instead.
      if (entry.name === ".semgrepignore" && info.isFile()) {
        skippedEntries.push({ path: relPath, reason: "untrusted target .semgrepignore excluded" });
        continue;
      }
      if (info.isSymbolicLink()) {
        // Refuse all symlinks in isolated SAST staging to guarantee zero root escape.
        skippedEntries.push({ path: relPath, reason: "symlink excluded for isolation" });
        continue;
      }

      if (info.isDirectory()) {
        const destSub = join(currentDest, entry.name);
        await mkdir(destSub, { mode: 0o700 });
        await walk(srcPath, destSub);
        continue;
      }

      if (!info.isFile()) {
        skippedEntries.push({ path: relPath, reason: "non-regular file" });
        continue;
      }

      if (SENSITIVE_FILE_PATTERN.test(entry.name)) {
        skippedEntries.push({ path: relPath, reason: "sensitive host credential file excluded" });
        continue;
      }

      if (info.size > maxFileBytes) {
        skippedEntries.push({ path: relPath, reason: "file exceeds isolation byte cap" });
        continue;
      }

      if (copiedFiles.length >= maxFiles) {
        skippedEntries.push({ path: relPath, reason: "workspace file count cap reached" });
        continue;
      }

      const destPath = join(currentDest, entry.name);
      await copyFile(srcPath, destPath);
      copiedFiles.push(relPath);
    }
  }

  try {
    await walk(canonicalSource, rootDir);
    // Stage OUR OWN empty .semgrepignore at the isolated root so opengrep uses
    // no target-controlled ignore rules at all (fail-closed: scan everything
    // that was staged). Only written when the scan root is otherwise usable.
    await writeFile(join(rootDir, ".semgrepignore"), "", { mode: 0o600 });
  } catch (error) {
    await rm(outerTemp, { recursive: true, force: true });
    throw error;
  }

  return {
    rootDir,
    copiedFiles,
    skippedEntries,
    async cleanup(): Promise<void> {
      await rm(outerTemp, { recursive: true, force: true });
    },
  };
}
