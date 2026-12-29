// A scanner binary runs only when its SHA-256 is on an allowlist a human
// approved. The bytes are copied to a private directory while they are hashed,
// so what starts is exactly what was checked.
//
// Limit of that guarantee: it covers one file. For a script (schemathesis is a
// Python launcher) or an interpreter (playwright runs on Node) the pin covers
// only that entry point; the interpreter, its modules and whatever the script
// imports are not pinned. `covers` says which of the two a pin is.
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { chmod, open, unlink } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { parseJson } from "../../contracts/index";
import { DastAdapterError, type DastTool } from "./types";

const TOOLS: readonly DastTool[] = ["katana", "httpx", "nuclei", "schemathesis", "playwright"];
const MAX_BINARY_BYTES = 512 * 1024 * 1024;
const SHA256_HEX = /^[0-9a-f]{64}$/;
/** Tools whose pinned file loads more code at run time. */
const INTERPRETED_TOOLS: readonly DastTool[] = ["schemathesis", "playwright"];

export interface PinnedBinary {
  path: string;
  sha256: string;
  /** `entry-point`: code loaded by the pinned file is outside the guarantee. */
  covers: "whole-binary" | "entry-point";
}

/** Allowed digests of each scanner. A tool without an entry never starts. */
export type ScannerPins = Partial<Record<DastTool, readonly string[]>>;

export function parseScannerPins(text: string, tools: readonly string[] = TOOLS): ScannerPins {
  const refuse = () =>
    new DastAdapterError("pin_mismatch", `the pin manifest must map ${tools.join(", ")} to lists of SHA-256 digests`);
  let document: unknown;
  try {
    document = parseJson(text);
  } catch {
    throw refuse();
  }
  if (typeof document !== "object" || document === null || Array.isArray(document)) throw refuse();
  for (const [tool, digests] of Object.entries(document)) {
    const valid = Array.isArray(digests) && digests.every((digest) => typeof digest === "string" && SHA256_HEX.test(digest));
    if (!tools.includes(tool) || !valid) throw refuse();
  }
  return document as ScannerPins;
}

/** Returns the verified private copy to start. Throws, and leaves no copy, otherwise. */
export async function pinScannerBinary(
  tool: DastTool,
  binaryPath: string,
  pins: ScannerPins,
  stagingDirectory: string,
): Promise<PinnedBinary> {
  const refuse = (why: string) => new DastAdapterError("pin_mismatch", `${tool}: ${why}`);
  const allowed = pins[tool] ?? [];
  if (allowed.length === 0) throw refuse("no SHA-256 is pinned for this scanner");
  if (!isAbsolute(binaryPath)) throw refuse("the binary path must be absolute");
  const source = await open(binaryPath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)).catch(() => {
    throw refuse("the binary cannot be opened");
  });
  const copy = join(stagingDirectory, tool);
  let created = false;
  let verified = false;
  let script = false;
  try {
    const stats = await source.stat();
    if (!stats.isFile() || stats.size > MAX_BINARY_BYTES) throw refuse("the binary is not a regular file of acceptable size");
    const target = await open(copy, "wx", 0o600);
    created = true;
    const hash = createHash("sha256");
    try {
      const buffer = Buffer.allocUnsafe(1024 * 1024);
      let total = 0;
      let head = "";
      for (;;) {
        const { bytesRead } = await source.read(buffer, 0, buffer.length, null);
        if (bytesRead === 0) break;
        if (total === 0) head = buffer.toString("latin1", 0, Math.min(2, bytesRead));
        total += bytesRead;
        if (total > MAX_BINARY_BYTES) throw refuse("the binary is too large");
        hash.update(buffer.subarray(0, bytesRead));
        await target.writeFile(buffer.subarray(0, bytesRead));
      }
      script = head === "#!";
    } finally {
      await target.close();
    }
    const sha256 = hash.digest("hex");
    if (!allowed.includes(sha256)) throw refuse("the binary does not match a pinned SHA-256");
    await chmod(copy, 0o500);
    verified = true;
    const covers = script || INTERPRETED_TOOLS.includes(tool) ? "entry-point" : "whole-binary";
    return { path: copy, sha256, covers };
  } finally {
    await source.close();
    if (created && !verified) await unlink(copy);
  }
}
