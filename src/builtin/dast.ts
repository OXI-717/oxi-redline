// Network scanners. Fail closed: no proxy, no target in scope or no pinned
// binary means that nothing is started.
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { z } from "zod";
import {
  DastAdapterError,
  buildHttpxCommand,
  buildKatanaCommand,
  buildNucleiCommand,
  buildPlaywrightCaptureCommand,
  convertHttpxOutput,
  convertKatanaOutput,
  convertNucleiOutput,
  convertPlaywrightOutput,
  pinScannerBinary,
  proxyEnvironment,
  resolveOpenApiRefs,
  runDastCommand,
  runSchemathesisAdapter,
  type DastCommand,
  type DastConversionResult,
  type DastTool,
  type ScannerPins,
} from "../adapters/dast/index";
import { parseJson, sha256Hex } from "../contracts/index";
import { optionalString, readInput, requiredString, resolveInput } from "./input";
import { ACTIVE_SCANNERS, type BuiltinOptions } from "./options";
import { Refusal, type Job } from "./runtime";
import { requireActiveLevel, requireInScope, requireProxy, requireTraffic } from "./scope";

const TOOLS = ["katana", "httpx", "nuclei", "schemathesis", "playwright"] as const;
const VERSION_TIMEOUT_MS = 15_000;

const role = z.strictObject({ label: z.string(), headers: z.record(z.string(), z.string()) });
const schemathesisSpec = z.strictObject({
  schemaPath: z.string(),
  baseUrl: z.string(),
  roles: z.array(role).length(2),
  maxExamples: z.number().optional(),
  workers: z.number().optional(),
});
const playwrightSpec = z.strictObject({
  captureScriptPath: z.string(),
  captureScriptSha256: z.string().regex(/^[0-9a-f]{64}$/),
  targetUrls: z.array(z.string()).min(1),
  roles: z
    .array(
      z.strictObject({ label: z.string(), storageStatePath: z.string().optional(), headersFile: z.string().optional() }),
    )
    .length(2),
});

async function readSpec<T>(job: Job, schema: z.ZodType<T>): Promise<T> {
  const text = await readInput(requiredString(job.start.parameters, "spec_path"), "spec_path");
  try {
    return schema.parse(parseJson(text));
  } catch {
    throw new Refusal("no_data", "the scanner specification file is invalid");
  }
}

const methodsOf = ["GET"];
const OPERATIONS = ["get", "head", "options", "post", "put", "patch", "delete", "trace"];

/** Every operation a schema test can call, held against the manifest before it starts. */
async function requireSchemaInScope(job: Job, baseUrl: string, document: unknown, proxyUrl: string): Promise<void> {
  const { target_manifest: manifest } = job.start;
  const resolved = await resolveOpenApiRefs(document, { allowedHosts: manifest.allowed_hosts, proxyUrl });
  const paths = (resolved.document as { paths?: unknown } | null)?.paths;
  if (typeof paths !== "object" || paths === null) throw new Refusal("no_data", "the API schema lists no paths");
  const base = requireInScope(manifest, baseUrl, methodsOf).href.replace(/\/$/, "");
  for (const [path, operations] of Object.entries(paths)) {
    const methods = Object.keys((operations ?? {}) as object).filter((key) => OPERATIONS.includes(key.toLowerCase()));
    requireInScope(manifest, `${base}${path.startsWith("/") ? path : `/${path}`}`, methods.map((name) => name.toUpperCase()));
  }
}

function targetUrls(job: Job): string[] {
  const urls = requiredString(job.start.parameters, "target_url")
    .split(",")
    .map((url) => url.trim());
  for (const url of urls) requireInScope(job.start.target_manifest, url, methodsOf);
  return urls;
}

/** A copy of a pinned file, verified against the digest the plan names. */
async function stagedCopy(path: string, name: string, sha256: string, directory: string, file: string): Promise<string> {
  const content = await readInput(path, name);
  if (sha256Hex(content) !== sha256) throw new Refusal("not_supported", `${name} does not match its SHA-256`);
  const copy = join(directory, file);
  await writeFile(copy, content, { mode: 0o600 });
  return copy;
}

/** Give the verified entry its original module URL for relative imports and
 * package lookup. Node reads the entry only from the private staged copy.
 * Helpers and packages keep their own normal resolution contexts. */
async function captureLoader(original: string, staged: string, directory: string): Promise<string> {
  const loader = join(directory, "capture-loader.mjs");
  const source = `
import { registerHooks } from "node:module";
const original = ${JSON.stringify(pathToFileURL(original).href)};
const staged = ${JSON.stringify(pathToFileURL(await realpath(staged)).href)};
registerHooks({
  resolve(specifier, context, next) {
    const result = next(specifier, context);
    return result.url === staged ? { ...result, url: original } : result;
  },
  load(url, context, next) {
    return next(url === original ? staged : url, context);
  },
});
`;
  await writeFile(loader, source, { flag: "wx", mode: 0o600 });
  return pathToFileURL(loader).href;
}

interface Scanner {
  binary: string;
  version: string;
}

async function prepare(
  job: Job,
  options: BuiltinOptions,
  tool: DastTool,
  proxyUrl: string,
  staging: string,
): Promise<Scanner> {
  const configured =
    optionalString(job.start.parameters, "binary_path") ??
    (tool === "playwright" ? process.execPath : `/usr/local/bin/${tool}`);
  const pinned = await pinScannerBinary(tool, configured, options.pins as ScannerPins, staging);
  const flag = tool === "schemathesis" || tool === "playwright" ? "--version" : "-version";
  const answer = await runDastCommand(
    {
      tool,
      argv: [pinned.path, flag],
      env: proxyEnvironment(proxyUrl),
      proxyUrl,
      outputFormat: "json",
      templateSha256: null,
    },
    { cwd: staging, timeoutMs: VERSION_TIMEOUT_MS, signal: job.signal },
  );
  const version = /\d+\.\d+\.\d+/.exec(`${answer.stdout}\n${answer.stderr}`)?.[0];
  if (version === undefined) throw new Refusal("no_data", `${tool} did not report its version`);
  return { binary: pinned.path, version };
}

async function emit(job: Job, result: Omit<DastConversionResult, "evidence">, evidence: DastConversionResult["evidence"][]) {
  for (const record of evidence) await job.evidence(record);
  for (const finding of result.findings) await job.finding(finding);
  for (const entry of result.coverage) job.coverage(entry);
}

async function run(job: Job, options: BuiltinOptions, tool: DastTool, proxyUrl: string, staging: string) {
  const { parameters, run_id: runId, target_manifest: manifest } = job.start;
  const allowedHosts = manifest.allowed_hosts;
  const rateLimit = Math.min(manifest.global_rps_cap, 1_000);
  const scan = async (command: DastCommand) => runDastCommand(command, { cwd: staging, signal: job.signal });

  if (tool === "schemathesis") {
    const spec = await readSpec(job, schemathesisSpec);
    let schemaDocument: unknown;
    try {
      schemaDocument = parseJson(await readInput(spec.schemaPath, "schemaPath"));
    } catch {
      throw new Refusal("no_data", "the API schema is not a readable JSON document");
    }
    await requireSchemaInScope(job, spec.baseUrl, schemaDocument, proxyUrl);
    const scanner = await prepare(job, options, tool, proxyUrl, staging);
    const result = await runSchemathesisAdapter(
      {
        ...spec,
        runId,
        proxyUrl,
        allowedHosts,
        schemaDocument,
        toolVersion: scanner.version,
        binaryPath: scanner.binary,
      },
      { signal: job.signal },
    );
    await emit(job, result, result.evidence);
    return;
  }

  if (tool === "playwright") {
    const spec = await readSpec(job, playwrightSpec);
    for (const url of spec.targetUrls) requireInScope(manifest, url, methodsOf);
    const original = await resolveInput(spec.captureScriptPath, "captureScriptPath", "file");
    const captureScriptPath = await stagedCopy(
      original, "captureScriptPath", spec.captureScriptSha256, staging,
      "capture-script" + extname(original),
    );
    const scanner = await prepare(job, options, tool, proxyUrl, staging);
    const outputPath = join(staging, "capture.ndjson");
    const command = buildPlaywrightCaptureCommand({
      ...spec,
      captureScriptPath,
      proxyUrl,
      allowedHosts,
      outputPath,
      binaryPath: scanner.binary,
    });
    const loader = await captureLoader(original, captureScriptPath, staging);
    command.argv.splice(1, 0, "--import", loader);
    const answer = await scan(command);
    const rawOutput = await readFile(outputPath, "utf8").catch(() => {
      throw new Refusal("no_data", "the capture wrote no output");
    });
    const result = convertPlaywrightOutput({
      runId,
      tool,
      toolVersion: scanner.version,
      argv: command.argv,
      rawOutput,
      targets: spec.targetUrls,
      exitCode: answer.exitCode,
      expectedRoles: spec.roles.map((entry) => entry.label),
      command,
    });
    await emit(job, result, [result.evidence]);
    return;
  }

  const urls = targetUrls(job);
  let templatePath: string | undefined;
  let templateSha256: string | undefined;
  if (tool === "nuclei") {
    templateSha256 = requiredString(parameters, "template_sha256");
    const source = requiredString(parameters, "template_path");
    templatePath = await stagedCopy(source, "template_path", templateSha256, staging, "template.yaml");
  }
  const scanner = await prepare(job, options, tool, proxyUrl, staging);
  const common = { proxyUrl, targetUrls: urls, allowedHosts, rateLimit, binaryPath: scanner.binary };
  const command =
    tool === "katana"
      ? buildKatanaCommand(common)
      : tool === "httpx"
        ? buildHttpxCommand(common)
        : buildNucleiCommand({
            ...common,
            templatePath: templatePath!,
            templateSha256: templateSha256!,
            contour: manifest.contour,
          });
  const answer = await scan(command);
  const convert =
    tool === "katana" ? convertKatanaOutput : tool === "httpx" ? convertHttpxOutput : convertNucleiOutput;
  const result = convert({
    runId,
    tool,
    toolVersion: scanner.version,
    argv: command.argv,
    rawOutput: answer.stdout,
    targets: urls,
    exitCode: answer.exitCode,
    command,
    ...(templateSha256 === undefined ? {} : { templateSha256 }),
  });
  await emit(job, result, [result.evidence]);
}

export async function dastModule(job: Job, options: BuiltinOptions): Promise<void> {
  requireTraffic(job);
  const proxyUrl = requireProxy(job.start.parameters);
  const tool = requiredString(job.start.parameters, "tool") as (typeof TOOLS)[number];
  if (!TOOLS.includes(tool)) throw new Refusal("no_data", `the parameter tool is one of ${TOOLS.join(", ")}`);
  if (ACTIVE_SCANNERS.includes(tool)) requireActiveLevel(job);
  await job.progress(tool, 0, null);
  const staging = await mkdtemp(join(tmpdir(), "redline-scan-"));
  try {
    await run(job, options, tool, proxyUrl, staging);
  } catch (error) {
    if (!(error instanceof DastAdapterError)) throw error;
    const missing = ["pin_mismatch", "not_supported", "proxy_required", "invalid_proxy"].includes(error.code);
    throw new Refusal(missing ? "not_supported" : "no_data", error.message);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}
