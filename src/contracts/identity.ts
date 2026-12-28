import { sanitizeBeforeHash, sha256Hex } from "./sanitize";

/** Domain tag and length prefixes: moving a separator cannot collide. */
function taggedHash(domain: string, fields: readonly string[]): string {
  const body = fields.map((field) => `${Buffer.byteLength(field, "utf8")}:${field}\n`).join("");
  return sha256Hex(`oxi-redline:${domain}:v1\n${body}`);
}

const trim = (text: string) => text.replace(/^[ \t\r\n]+/, "").replace(/[ \t\r\n]+$/, "");
const lowerAscii = (text: string) => text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

export interface FindingSource {
  attack_class: string;
  asset: string;
  location: string;
  payload: string;
}

export interface FindingIdentity {
  attack_class: string;
  asset: string;
  location: string;
  normalized_payload: string;
  finding_id: string;
  dedup_key: string;
}

/** Sanitizes, normalizes and hashes. The same input always gives the same id. */
export function findingIdentity(source: FindingSource): FindingIdentity {
  const attackClass = lowerAscii(trim(source.attack_class));
  const asset = lowerAscii(trim(sanitizeBeforeHash(source.asset)));
  const location = trim(sanitizeBeforeHash(source.location));
  const payload = trim(sanitizeBeforeHash(source.payload.replace(/\r\n?/g, "\n")));
  return {
    attack_class: attackClass,
    asset,
    location,
    normalized_payload: payload,
    finding_id: taggedHash("finding-id", [attackClass, asset, location, payload]),
    dedup_key: taggedHash("dedup-key", [attackClass, asset, location]),
  };
}
