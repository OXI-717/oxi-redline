// Synthetic Opengrep fixture (positive + sanitized cases).
interface FakeRequest {
  body: Record<string, unknown>;
}

interface UserRecord {
  displayName: string;
  role: string;
}

function pickAllowedFields(body: Record<string, unknown>, allowed: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of allowed) {
    if (key in body) out[key] = body[key];
  }
  return out;
}

export function vulnerableProfileUpdate(req: FakeRequest, user: UserRecord): UserRecord {
  // ruleid: oxi-redline.ts.mass-assignment
  return Object.assign(user, req.body);
}

export function safeProfileUpdate(req: FakeRequest, user: UserRecord): UserRecord {
  const clean = pickAllowedFields(req.body, ["displayName"]);
  // ok: oxi-redline.ts.mass-assignment
  return Object.assign(user, clean);
}
