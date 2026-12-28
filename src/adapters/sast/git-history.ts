/**
 * Stages the history of the repository that holds a target, for gitleaks `git`
 * mode. The target may be a checkout, a linked worktree, a submodule checkout
 * or a subdirectory of any of them.
 *
 * Only objects and refs are copied, next to a config written here: the
 * repository's own config, hooks, `info/` and alternates never reach the scan.
 * Anything that would leave history unread is an error or a reported gap, so
 * it can never look like a clean scan.
 */
import { execFile } from "node:child_process";
import { cp, lstat, mkdir, readdir, readFile, realpath, writeFile } from "node:fs/promises";
import { dirname, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

/** Default byte cap for the staged object database. */
const DEFAULT_MAX_GIT_BYTES = 2 * 1024 * 1024 * 1024;
const GIT_QUERY_TIMEOUT_MS = 60_000;
/** Parts of the common git directory that history consists of. */
const HISTORY_ENTRIES = ["objects", "refs", "packed-refs", "shallow"] as const;
const SAFE_EXTENSIONS = new Set(["objectformat", "compatobjectformat", "worktreeconfig", "relativeworktrees", "noop", "preciousobjects"]);
const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** The history cannot be staged completely and safely. */
export class GitHistoryError extends Error {}

interface GitLayout {
  /** Top of the checkout that contains the target. */
  root: string;
  /** Per-checkout git directory (holds HEAD). */
  gitDir: string;
  /** Shared git directory (holds objects and refs). */
  commonDir: string;
}

async function readIfPresent(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/** `section.key` → value; enough to read `core.worktree` and `extensions.*`. */
function parseGitConfig(text: string): Map<string, string> {
  const values = new Map<string, string>();
  let section = "";
  for (const line of text.split(/\r?\n/)) {
    const header = /^\s*\[\s*([A-Za-z0-9.-]+)/.exec(line);
    if (header) {
      section = header[1]!.toLowerCase();
      continue;
    }
    const entry = /^\s*([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*?))?\s*$/.exec(line);
    if (entry) values.set(`${section}.${entry[1]!.toLowerCase()}`, (entry[2] ?? "true").replace(/^"(.*)"$/, "$1"));
  }
  return values;
}

/**
 * Follows a `.git` FILE. The git directory it names must point back to this
 * checkout, so a planted file cannot send the scan into another repository.
 */
async function followGitFile(root: string, dotGit: string): Promise<GitLayout> {
  const pointer = /^gitdir: (.+?)\r?\n?$/.exec(await readFile(dotGit, "utf8"));
  if (!pointer) throw new GitHistoryError("the .git file does not name a git directory");
  const gitDir = await realpath(resolve(root, pointer[1]!));
  const common = await readIfPresent(join(gitDir, "commondir"));

  if (common !== null) {
    // Linked worktree: <common>/worktrees/<name>, with a `gitdir` back-link.
    const commonDir = await realpath(resolve(gitDir, common.trim()));
    const backLink = await readIfPresent(join(gitDir, "gitdir"));
    if (
      dirname(gitDir) === join(commonDir, "worktrees") &&
      backLink !== null &&
      (await realpath(resolve(gitDir, backLink.trim()))) === dotGit
    ) {
      return { root, gitDir, commonDir };
    }
  } else {
    // Submodule checkout: its git directory records the working tree.
    const config = await readIfPresent(join(gitDir, "config"));
    const worktree = config === null ? undefined : parseGitConfig(config).get("core.worktree");
    if (worktree !== undefined && (await realpath(resolve(gitDir, worktree))) === root) {
      return { root, gitDir, commonDir: gitDir };
    }
  }
  throw new GitHistoryError("the git directory named by the .git file does not point back to this checkout");
}

/** Finds the repository that holds `target`, without running git on it. */
async function findRepository(target: string): Promise<GitLayout> {
  for (let dir = target; ; dir = dirname(dir)) {
    const dotGit = join(dir, ".git");
    const info = await lstat(dotGit).catch(() => null);
    if (info !== null) {
      // Same rule as git's safe.directory: never adopt a stranger's enclosing repository.
      if (dir !== target && process.getuid !== undefined && info.uid !== process.getuid()) {
        throw new GitHistoryError("the enclosing repository belongs to another user");
      }
      if (info.isDirectory()) return { root: dir, gitDir: dotGit, commonDir: dotGit };
      if (info.isFile()) return followGitFile(dir, dotGit);
      throw new GitHistoryError(".git is neither a directory nor a file");
    }
    if (dirname(dir) === dir) throw new GitHistoryError("the target is not a git repository");
  }
}

async function treeSize(path: string): Promise<number> {
  const info = await lstat(path).catch(() => null);
  if (info === null) return 0;
  if (!info.isDirectory()) return info.isFile() ? info.size : 0;
  let total = 0;
  for (const name of await readdir(path)) total += await treeSize(join(path, name));
  return total;
}

export interface StagedGitHistory {
  /** Reasons why the staged history is incomplete (findings still count). */
  gaps: string[];
}

export interface StageGitHistoryOptions {
  /** Directory the operator asked to scan. */
  target: string;
  /** Empty directory that becomes the scan root. */
  destination: string;
  /** Trusted git binary. */
  gitBinary: string;
  maxBytes?: number;
}

export async function stageGitHistory(options: StageGitHistoryOptions): Promise<StagedGitHistory> {
  const target = await realpath(resolve(options.target));
  const { root, gitDir, commonDir } = await findRepository(target);
  const gaps: string[] = [];

  const config = parseGitConfig((await readIfPresent(join(commonDir, "config"))) ?? "");
  let objectFormat: string | null = null;
  for (const [name, value] of config) {
    if (!name.startsWith("extensions.")) continue;
    const extension = name.slice("extensions.".length);
    if (extension === "partialclone") {
      throw new GitHistoryError("a partial clone does not hold the objects of its history");
    }
    if (extension === "objectformat") objectFormat = value.toLowerCase();
    const filesRefs = extension === "refstorage" && value.toLowerCase() === "files";
    if (!SAFE_EXTENSIONS.has(extension) && !filesRefs) {
      throw new GitHistoryError(`unsupported repository extension ${extension}`);
    }
  }
  if (objectFormat !== null && objectFormat !== "sha1" && objectFormat !== "sha256") {
    throw new GitHistoryError("unsupported object format");
  }
  if ((await lstat(join(commonDir, "objects", "info", "alternates")).catch(() => null)) !== null) {
    throw new GitHistoryError("objects are borrowed from another repository (alternates)");
  }

  let bytes = 0;
  for (const name of HISTORY_ENTRIES) bytes += await treeSize(join(commonDir, name));
  if (bytes > (options.maxBytes ?? DEFAULT_MAX_GIT_BYTES)) {
    throw new GitHistoryError("git directory exceeds isolation byte cap");
  }

  const staged = join(options.destination, ".git");
  await mkdir(join(staged, "refs"), { recursive: true, mode: 0o700 });
  await mkdir(join(staged, "objects"), { recursive: true, mode: 0o700 });
  const symlinks: string[] = [];
  for (const name of HISTORY_ENTRIES) {
    const source = join(commonDir, name);
    if ((await lstat(source).catch(() => null)) === null) continue;
    await cp(source, join(staged, name), {
      recursive: true,
      filter: async (path) => {
        if (!(await lstat(path)).isSymbolicLink()) return true;
        symlinks.push(relative(commonDir, path).split(sep).join("/"));
        return false;
      },
    });
  }
  if (symlinks.length > 0) gaps.push(`symlinked git data was not staged: ${symlinks.slice(0, 10).join(", ")}`);

  const headInfo = await lstat(join(gitDir, "HEAD")).catch(() => null);
  if (headInfo === null || !headInfo.isFile()) throw new GitHistoryError("the repository has no readable HEAD");
  await writeFile(join(staged, "HEAD"), await readFile(join(gitDir, "HEAD")), { mode: 0o600 });

  // `git log --all` also walks detached HEADs of other worktrees: keep them reachable.
  const worktrees = await readdir(join(commonDir, "worktrees")).catch(() => [] as string[]);
  for (const [index, name] of worktrees.entries()) {
    const head = (await readIfPresent(join(commonDir, "worktrees", name, "HEAD")))?.trim() ?? "";
    if (!OBJECT_ID.test(head)) continue;
    await mkdir(join(staged, "refs", "redline-worktrees"), { recursive: true, mode: 0o700 });
    await writeFile(join(staged, "refs", "redline-worktrees", String(index)), `${head}\n`, { mode: 0o600 });
  }

  const sha256 = objectFormat === "sha256";
  await writeFile(
    join(staged, "config"),
    `[core]\n\trepositoryformatversion = ${sha256 ? 1 : 0}\n\tbare = false\n\tuseReplaceRefs = false\n` +
      (sha256 ? "[extensions]\n\tobjectformat = sha256\n" : ""),
    { mode: 0o600 },
  );

  if ((await treeSize(join(commonDir, "shallow"))) > 0) {
    gaps.push("shallow clone: commits before the shallow boundary were not scanned");
  }

  // An untracked directory inside some repository has no history of its own.
  const inside = relative(root, target).split(sep).join("/");
  let commit = "";
  try {
    const result = await run(
      options.gitBinary,
      ["-C", options.destination, "rev-list", "--max-count=1", "--full-history", "--all", "--", ...(inside ? [`:(literal)${inside}`] : [])],
      {
        env: { PATH: dirname(options.gitBinary), GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_NO_LAZY_FETCH: "1" },
        timeout: GIT_QUERY_TIMEOUT_MS,
      },
    );
    commit = result.stdout.trim();
  } catch {
    throw new GitHistoryError("git could not read the staged history");
  }
  if (commit === "") throw new GitHistoryError("no commit in the repository history holds the target");

  return { gaps };
}
