// Runs the marketplace check of BB and fails on everything that is not expected.
// The command itself reports most problems as warnings and exits with code 0.
//   node scripts/check-publish.mjs             on a branch or a pull request
//   node scripts/check-publish.mjs v1.2.3      on the release tag
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/**
 * A branch has no release tag of its own. The last two appear only after the
 * first release: the branch is ahead of it, and its version is raised later.
 */
const EXPECTED_ON_A_BRANCH = new Set(["no-release-tag", "release-behind-head", "version-mismatch"]);

/** Problems of a `bb plugin publish --check --json` report. */
export function publishProblems(report, releaseTag) {
  if (!Array.isArray(report?.findings) || typeof report.github !== "object" || report.github === null) {
    return ["the report has an unknown format"];
  }
  const problems = report.findings
    .filter(({ severity, code }) => {
      if (severity === "info") return false;
      return severity !== "warning" || releaseTag !== undefined || !EXPECTED_ON_A_BRANCH.has(code);
    })
    .map(({ severity, code, message }) => `${severity} ${code}: ${message}`);
  if (report.ok !== true && problems.length === 0) problems.push("the check failed without a reason");
  if (releaseTag !== undefined) {
    if (report.github.headTag !== releaseTag) problems.push(`HEAD is not tagged ${releaseTag}`);
    if (report.github.tagPushed !== true) problems.push(`the tag ${releaseTag} is not confirmed on GitHub`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const releaseTag = process.argv[2];
  const { stdout, stderr } = spawnSync(
    "npx",
    ["--no-install", "bb", "plugin", "publish", "--check", ".", "--json"],
    { encoding: "utf8", cwd: fileURLToPath(new URL("..", import.meta.url)) },
  );
  let report;
  try {
    report = JSON.parse(stdout);
  } catch {
    console.error(`The publish check gave no report.\n${stderr}`);
    process.exit(1);
  }
  const problems = publishProblems(report, releaseTag);
  for (const problem of problems) console.error(problem);
  if (problems.length > 0) process.exit(1);
  console.log(releaseTag === undefined ? "Ready to publish, except for a release tag." : `${releaseTag} is ready to publish.`);
}
