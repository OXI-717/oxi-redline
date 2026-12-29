// Writes the descriptors of the built-in providers into `providers.d`. Writing
// one approves nothing: only the user adds a key to the settings.
import { execFile } from "node:child_process";
import { constants, createReadStream } from "node:fs";
import { access, chmod, mkdir, open, readFile, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { stringify } from "smol-toml";
import { parseScannerPins } from "../adapters/dast/binary-pin";
import { SCHEMA_VERSION, parseJson, sha256Hex, type ProviderDescriptor } from "../contracts/index";
import { approvalKey, parseDescriptor } from "../providers/descriptors";
import { launcherConfig, launcherSource, type LauncherConfig } from "./launcher";
import { BUILTIN_PROVIDER_ID, PINNABLE_TOOLS, type ToolPins } from "./options";

const PACKAGE_NAME = "bb-plugin-oxi-redline";
const RUST_PROVIDERS = ["redline-engine", "outpost-agent"] as const;
const MAX_PIN_BYTES = 64 * 1024;

export class RegisterError extends Error {
  override readonly name = "RegisterError";
}

export interface Installation {
  providersDirectory: string;
  /** Directory of the installed plugin, with `dist/server.js` and `rules/`. */
  pluginRoot: string;
  version: string;
}

export interface RegisterOptions {
  pins?: ToolPins;
  /** Directory with `redline-engine` and `outpost-agent`, when they are installed. */
  binariesDirectory?: string;
}

export interface Registration {
  id: string;
  approval: string;
}

/** A foreign or damaged `package.json` above the plugin must not stop it from loading. */
function packageName(manifest: string): unknown {
  try {
    return (parseJson(manifest) as { name?: unknown } | null)?.name;
  } catch {
    return undefined;
  }
}

/** The installed plugin that holds this code, or null. */
export async function findPluginRoot(moduleUrl: string): Promise<string | null> {
  let directory = dirname(fileURLToPath(moduleUrl));
  for (;;) {
    const manifest = await readFile(join(directory, "package.json"), "utf8").catch(() => null);
    if (manifest !== null && packageName(manifest) === PACKAGE_NAME) return directory;
    const parent = dirname(directory);
    if (parent === directory) return null;
    directory = parent;
  }
}

export async function readPinFile(path: string): Promise<ToolPins> {
  if (!isAbsolute(path)) throw new RegisterError("The pin file path must be absolute on the plugin host");
  const unreadable = () => new RegisterError("The pin file cannot be read as a regular file of at most 64 KiB");
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK).catch(() => {
    throw unreadable();
  });
  try {
    const stats = await file.stat();
    if (!stats.isFile() || stats.size > MAX_PIN_BYTES) throw unreadable();
    return parseScannerPins(await file.readFile("utf8"), PINNABLE_TOOLS) as ToolPins;
  } finally {
    await file.close();
  }
}

async function fileSha256(path: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk as Buffer);
  return hash.digest("hex");
}

/** What the current installation would write as a launcher. */
async function currentConfig(installation: Installation, pins: ToolPins): Promise<LauncherConfig> {
  const bundle = join(installation.pluginRoot, "dist", "server.js");
  const sha256 = await fileSha256(bundle).catch(() => {
    throw new RegisterError("The built server bundle of the plugin is missing");
  });
  const directory = join(installation.pluginRoot, "rules", "opengrep");
  const names = await readdir(directory).catch(() => [] as string[]);
  const files: Record<string, string> = {};
  for (const name of names.filter((entry) => entry.endsWith(".yaml")).sort()) {
    files[name] = sha256Hex(await readFile(join(directory, name)));
  }
  return {
    id: BUILTIN_PROVIDER_ID,
    version: installation.version,
    pins,
    rules: Object.keys(files).length === 0 ? null : { directory, files },
    bundle: { path: bundle, sha256 },
  };
}

function descriptorFor(
  id: string,
  name: string,
  version: string,
  path: string,
  args: string[],
  sha256: string,
): ProviderDescriptor {
  return {
    schema_version: SCHEMA_VERSION,
    id,
    name,
    version,
    license: "Apache-2.0",
    exec: { path, args, sha256, env_allowlist: [] },
    limits: { handshake_timeout_ms: 30_000, idle_timeout_ms: 120_000, kill_grace_ms: 2_000 },
    required_capabilities: ["handshake"],
  };
}

const securityDescriptor = (version: string, path: string, source: string) =>
  descriptorFor(BUILTIN_PROVIDER_ID, "OXI Redline security modules", version, path, [], sha256Hex(source));

/** Replaces a file in one step, so a reader never sees half of it. */
async function replace(path: string, content: string, mode: number): Promise<void> {
  const temporary = `${path}.${process.pid}.tmp`;
  try {
    await writeFile(temporary, content, { mode: 0o600, flag: "wx" });
    await chmod(temporary, mode);
    await rename(temporary, path);
  } finally {
    await rm(temporary, { force: true });
  }
}

/** The launcher starts with this Node, so it must be able to stand in for the plugin SDK. */
async function requireUsableNode(node: string): Promise<void> {
  if (/\s/.test(node)) throw new RegisterError("The path of Node on the plugin host must not contain spaces");
  const probe = "process.exit(typeof require('node:module').registerHooks === 'function' ? 0 : 3)";
  await promisify(execFile)(node, ["-e", probe], { env: {}, timeout: 15_000 }).catch(() => {
    throw new RegisterError("The built-in provider needs Node.js 22.15 or newer on the plugin host");
  });
}

export async function registerBuiltinProviders(
  installation: Installation,
  options: RegisterOptions = {},
): Promise<{ registered: Registration[]; missing: string[] }> {
  if (process.platform === "win32") throw new RegisterError("Providers cannot run on Windows yet");
  const node = process.execPath;
  await requireUsableNode(node);
  const { providersDirectory, version } = installation;
  const pins = parseScannerPins(JSON.stringify(options.pins ?? {}), PINNABLE_TOOLS) as ToolPins;
  const source = launcherSource(node, await currentConfig(installation, pins));
  const launcher = join(providersDirectory, BUILTIN_PROVIDER_ID, "launcher");
  const descriptors = [securityDescriptor(version, launcher, source)];
  const missing: string[] = [];
  const binaries = options.binariesDirectory ?? join(installation.pluginRoot, "rust", "target", "release");
  if (!isAbsolute(binaries)) throw new RegisterError("The binaries directory must be absolute");
  for (const id of RUST_PROVIDERS) {
    const path = join(binaries, id);
    const found = await stat(path)
      .then(async (stats) => stats.isFile() && (await access(path, constants.X_OK).then(() => true)))
      .catch(() => false);
    if (!found) {
      missing.push(id);
      continue;
    }
    const descriptor = descriptorFor(id, id, version, path, ["serve", "--stdio"], await fileSha256(path));
    descriptors.push(descriptor);
  }
  // Verify all inputs and compute approvals before replacing any installed file.
  const prepared = descriptors.map(descriptor => {
    const text = stringify(descriptor);
    const checked = parseDescriptor(text);
    return { text, id: checked.id, approval: approvalKey(checked) };
  });
  await mkdir(join(providersDirectory, BUILTIN_PROVIDER_ID), { recursive: true, mode: 0o700 });
  await replace(launcher, source, 0o700);
  const registered: Registration[] = [];
  for (const { text, id, approval } of prepared) {
    await mkdir(join(providersDirectory, id), { recursive: true, mode: 0o700 });
    await replace(join(providersDirectory, id, "plugin.toml"), text, 0o600);
    registered.push({ id, approval });
  }
  return { registered, missing };
}

/**
 * Whether a descriptor is the built-in provider exactly as this installation
 * would write it now. Only such a provider runs the deterministic re-executor
 * of the core, so only its completion lines can set `reproduced`.
 */
export async function isBuiltinProvider(installation: Installation, descriptor: ProviderDescriptor): Promise<boolean> {
  const launcher = join(installation.providersDirectory, BUILTIN_PROVIDER_ID, "launcher");
  if (descriptor.id !== BUILTIN_PROVIDER_ID || descriptor.exec.path !== launcher) return false;
  try {
    const written = await readFile(launcher, "utf8");
    const config = launcherConfig(written) as { pins?: ToolPins } | null;
    if (config === null || config.pins === undefined) return false;
    const source = launcherSource(process.execPath, await currentConfig(installation, config.pins));
    if (written !== source) return false;
    return approvalKey(descriptor) === approvalKey(securityDescriptor(installation.version, launcher, source));
  } catch {
    return false;
  }
}
