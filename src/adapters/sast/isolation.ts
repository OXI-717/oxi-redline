import { copyFile, cp, lstat, mkdir, mkdtemp, readdir, realpath, rm, stat, writeFile } from "node:fs/promises";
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
  /** File names that are never staged (repo-controlled scanner-suppression files). */
  excludeFiles?: readonly string[];
  /** Maximum single file size copied into the isolated workspace (default 10 MiB). */
  maxFileBytes?: number;
  /** Maximum total files copied into the isolated workspace (default 20_000). */
  maxFiles?: number;
  /** Skip host-credential-looking files like `.env` (default true; secret scanners pass false). */
  skipSensitiveFiles?: boolean;
  /**
   * Copy the top-level `.git` directory wholesale (git history is required by
   * gitleaks `git` mode). The copy still drops repo-controlled scanner
   * suppression files (`.gitleaksignore`, `.gitattributes`, `.gitleaks.toml`,
   * `.git/info/attributes`).
   */
  includeGitDir?: boolean;
  /** Maximum total bytes of the `.git` directory when `includeGitDir` is set (default 2 GiB). */
  maxGitDirBytes?: number;
}

/**
 * Directory names excluded at ANY depth: version control internals, package
 * caches and Python bytecode never contain reviewable first-party source.
 */
const ANY_DEPTH_EXCLUDED_DIRS = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "__pycache__"]);
/**
 * Directory names excluded only at the TOP level of the target: they are
 * build-output conventions there, but `src/target/` or `src/dist/` are
 * ordinary source directories and must be staged and scanned.
 */
const TOP_LEVEL_ONLY_EXCLUDED_DIRS = new Set(["target", "dist"]);
const SENSITIVE_FILE_PATTERN = /^(\.env(\..*)?|.+\.(pem|key|p12|pfx|jks)|id_rsa|id_ed25519)$/i;

/** Default byte cap for copying the .git directory in git-history scans. */
const DEFAULT_MAX_GIT_DIR_BYTES = 2 * 1024 * 1024 * 1024;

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

/** Total size in bytes of a directory tree (symlinks not followed). */
async function directorySize(startDir: string): Promise<number> {
  let total = 0;
  const stack = [startDir];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(path);
      } else if (entry.isFile()) {
        total += (await stat(path)).size;
      }
    }
  }
  return total;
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
  const anyDepthExcluded = new Set([...ANY_DEPTH_EXCLUDED_DIRS, ...(options.excludeDirs ?? [])]);
  const excludedFiles = new Set(options.excludeFiles ?? []);
  const maxFileBytes = options.maxFileBytes ?? 10 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 20_000;
  const skipSensitiveFiles = options.skipSensitiveFiles ?? true;

  // Create a two-level temp root so the scanned workspace has a clean isolated parent without .git.
  const outerTemp = await mkdtemp(join(tmpdir(), "redline-isolated-"));
  const rootDir = join(outerTemp, "workspace");
  await mkdir(rootDir, { mode: 0o700 });

  const copiedFiles: string[] = [];
  const skippedEntries: { path: string; reason: string }[] = [];

  // git-history scans need the repository object database; copy it wholesale
  // (repo-controlled suppression files are dropped by the copy filter) after
  // a size sanity check.
  if (options.includeGitDir) {
    const sourceGitDir = join(canonicalSource, ".git");
    try {
      const gitStat = await lstat(sourceGitDir);
      if (gitStat.isDirectory()) {
        const maxGitBytes = options.maxGitDirBytes ?? DEFAULT_MAX_GIT_DIR_BYTES;
        if ((await directorySize(sourceGitDir)) > maxGitBytes) {
          skippedEntries.push({ path: ".git", reason: "git directory exceeds isolation byte cap" });
        } else {
          await cp(sourceGitDir, join(rootDir, ".git"), {
            recursive: true,
            verbatimSymlinks: false,
            filter: (src) => {
              const rel = relative(sourceGitDir, src);
              return rel !== "info" && rel !== join("info", "attributes");
            },
          });
        }
      }
    } catch {
      // no .git directory: history scans will report honestly downstream
    }
  }

  async function walk(currentSource: string, currentDest: string): Promise<void> {
    const entries = await readdir(currentSource, { withFileTypes: true });
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      const srcPath = join(currentSource, entry.name);
      const relPath = relative(canonicalSource, srcPath).split(sep).join("/");
      const isTopLevel = currentSource === canonicalSource;

      if (entry.name === ".git" || anyDepthExcluded.has(entry.name)) {
        skippedEntries.push({ path: relPath, reason: "excluded directory" });
        continue;
      }
      // `target/` and `dist/` are build-output conventions ONLY at the top
      // level: nested directories with those names are ordinary source trees.
      if (isTopLevel && TOP_LEVEL_ONLY_EXCLUDED_DIRS.has(entry.name)) {
        skippedEntries.push({ path: relPath, reason: "excluded directory" });
        continue;
      }

      const info = await lstat(srcPath);

      // The target repository's ignore/suppression files must never reach the
      // isolated copy: `.semgrepignore` could disable opengrep, and the
      // caller may exclude gitleaks suppression files the same way.
      if (info.isFile() && (entry.name === ".semgrepignore" || excludedFiles.has(entry.name))) {
        skippedEntries.push({ path: relPath, reason: `untrusted target ${entry.name} excluded` });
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

      if (skipSensitiveFiles && SENSITIVE_FILE_PATTERN.test(entry.name)) {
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
    // that was staged).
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
