// Manifests saved from the panel. Saving one grants nothing: only its key in the
// "Approved targets" setting does.
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { parseJson, sanitizeBeforeHash, validateContract, type TargetManifest } from "./contracts/index";
import { manifestHoldsSecret, targetApprovalKey } from "./orchestrator/plan";

const PREFIX = "targets/";
export const MAX_TARGETS = 64;
export const MAX_MANIFEST_BYTES = 64 * 1024;
/** The only redactions a contact address may need: personal data, not credentials. */
const PERSONAL = /\[REDACTED:(?:email|phone)\]/g;

export class TargetError extends Error {
  override readonly name = "TargetError";
}

export interface SavedTarget {
  manifest: TargetManifest;
  updated_at: string;
}

/** A manifest as it may be stored. Problems name the field, never the value. */
export function parseManifest(text: string): TargetManifest {
  if (Buffer.byteLength(text) > MAX_MANIFEST_BYTES) throw new TargetError("The manifest is too large: 64 KiB at most");
  let document: unknown;
  try {
    document = parseJson(text);
  } catch {
    throw new TargetError("The manifest is not valid or not unambiguous JSON");
  }
  const checked = validateContract("target-manifest", document);
  if (!checked.ok) throw new TargetError(`The target manifest is invalid: ${checked.problems.join("; ")}`);
  const manifest = checked.value;
  const contact = manifest.emergency_contact;
  const address = sanitizeBeforeHash(contact.address);
  const redacted = (value: string) => value.match(/\[REDACTED:[a-z-]+\]/g)?.length ?? 0;
  const secret =
    manifestHoldsSecret(manifest) ||
    sanitizeBeforeHash(contact.role) !== contact.role ||
    redacted(address.replace(PERSONAL, "")) > redacted(contact.address.replace(PERSONAL, ""));
  if (secret) throw new TargetError("The manifest contains a recognizable secret or misplaced personal data");
  // Sanitized before it is stored. The approval key is computed the same way.
  return { ...manifest, emergency_contact: { ...contact, address } };
}

export function targetStore(kv: BbPluginApi["storage"]["kv"], now: () => Date = () => new Date()) {
  const get = async (targetId: string): Promise<SavedTarget | null> => {
    const stored = await kv.get<SavedTarget>(PREFIX + targetId);
    // A stored value is checked again: the contract may have been tightened.
    if (stored === undefined || !validateContract("target-manifest", stored.manifest).ok) return null;
    return stored;
  };
  return {
    get,
    async list(): Promise<SavedTarget[]> {
      const keys = (await kv.list(PREFIX)).sort();
      const found = await Promise.all(keys.map((key) => get(key.slice(PREFIX.length))));
      return found.filter((entry) => entry !== null);
    },
    /** The caller serializes writes, so the limit holds. */
    async save(manifest: TargetManifest): Promise<SavedTarget> {
      const key = PREFIX + manifest.target_id;
      const keys = await kv.list(PREFIX);
      if (!keys.includes(key) && keys.length >= MAX_TARGETS) {
        throw new TargetError(`At most ${MAX_TARGETS} targets are saved; delete one first`);
      }
      const saved = { manifest, updated_at: now().toISOString() };
      await kv.set(key, saved);
      return saved;
    },
    async delete(targetId: string): Promise<boolean> {
      const key = PREFIX + targetId;
      if (!(await kv.list(PREFIX)).includes(key)) return false;
      await kv.delete(key);
      return true;
    },
    key: (saved: SavedTarget) => targetApprovalKey(saved.manifest),
  };
}
