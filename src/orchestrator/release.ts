import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { mkdtemp, open, rmdir, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";
import { promisify } from "node:util";
import { version } from "../../package.json";
import { compareReleases, parseContract, parseJson } from "../contracts/index";

const run = promisify(execFile);
const workflow = "https://github.com/OXI-717/oxi-redline/.github/workflows/release.yml@refs/tags/";
const issuer = "https://token.actions.githubusercontent.com";

async function regularFile(path: string) {
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile()) throw new Error("Expected a regular release file");
    return { file, size: stat.size };
  } catch (error) {
    await file.close();
    throw error;
  }
}

async function snapshot(path: string) {
  const { file, size } = await regularFile(path);
  try {
    if (!size || size > 1024 * 1024) throw new Error("Invalid release metadata size");
    const bytes = Buffer.alloc(size);
    if ((await file.read(bytes)).bytesRead !== size) throw new Error("Incomplete release metadata");
    return bytes;
  } finally {
    await file.close();
  }
}

// Verify precisely the bytes we parse, even if the download directory changes.
async function verifySignature(bytes: Buffer, bundle: Buffer, identity: string) {
  const directory = await mkdtemp(join(tmpdir(), "redline-verify-"));
  const manifest = join(directory, "binaries.json");
  const signature = join(directory, "bundle.json");
  try {
    await writeFile(manifest, bytes, { flag: "wx" });
    await writeFile(signature, bundle, { flag: "wx" });
    await run("cosign", [
      "verify-blob", "--bundle", signature, "--certificate-identity", identity,
      "--certificate-oidc-issuer", issuer, manifest,
    ], { timeout: 30_000, maxBuffer: 64 * 1024, killSignal: "SIGKILL" });
  } catch {
    throw new Error("Cosign verification failed");
  } finally {
    await Promise.allSettled([unlink(manifest), unlink(signature)]);
    await rmdir(directory);
  }
}

/** Point-in-time integrity receipt. Never grants provider approval or permission to execute. */
export async function verifyOfficialArtifact(path: string, minimum = version) {
  if (!isAbsolute(path)) throw new Error("Expected an absolute artifact path");
  const metadata = join(dirname(path), "binaries.json");
  const bytes = await snapshot(metadata);
  const manifest = parseContract("binaries-manifest", parseJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  const identity = workflow + manifest.release;
  if (manifest.workflow_identity !== identity) throw new Error("Unexpected release workflow");
  if (!/^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){2}$/.test(minimum) ||
      compareReleases(manifest.release, minimum) < 0 || compareReleases(manifest.release, version) < 0) {
    throw new Error("Release below minimum version");
  }
  await verifySignature(bytes, await snapshot(metadata + ".sigstore.json"), identity);
  const artifact = manifest.artifacts.find((entry) => entry.file === basename(path));
  if (!artifact) throw new Error("Unlisted artifact");
  const suffix = artifact.target.endsWith("-windows-msvc") ? ".exe" : "";
  if (artifact.file !== artifact.name + "-" + artifact.target + suffix) throw new Error("Wrong artifact name");

  const { file, size } = await regularFile(path);
  try {
    if (size !== artifact.bytes || !size) throw new Error("Artifact size mismatch");
    const hash = createHash("sha256");
    for await (const chunk of file.createReadStream({ end: size - 1, autoClose: false })) hash.update(chunk);
    if (hash.digest("hex") !== artifact.sha256 || (await file.stat()).size !== size) {
      throw new Error("Artifact digest mismatch");
    }
    return { origin: "official-release", release: manifest.release, file: artifact.file, sha256: artifact.sha256 };
  } finally {
    await file.close();
  }
}
