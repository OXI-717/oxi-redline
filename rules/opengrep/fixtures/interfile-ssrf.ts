// Synthetic Opengrep fixture (positive + sanitized cases).
interface FakeRequest {
  query: Record<string, string>;
}

function assertAllowedOutboundUrl(raw: string): string {
  const parsed = new URL(raw);
  if (parsed.hostname !== "api.example.invalid") {
    throw new Error("disallowed outbound host");
  }
  return parsed.toString();
}

async function fetchRemotePreview(targetUrl: string): Promise<Response> {
  // ruleid: oxi-redline.ts.interfile-ssrf
  return fetch(targetUrl);
}

export async function vulnerablePreviewHandler(req: FakeRequest): Promise<Response> {
  const target = req.query.webhookUrl ?? "https://api.example.invalid/ping";
  return fetchRemotePreview(target);
}

export async function safePreviewHandler(req: FakeRequest): Promise<Response> {
  const validated = assertAllowedOutboundUrl(req.query.webhookUrl ?? "https://api.example.invalid/ping");
  // ok: oxi-redline.ts.interfile-ssrf
  return fetch(validated);
}
