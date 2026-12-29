// Regression tests for the wave 2 security review: R10, R11 and R16.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../../contracts/index";
import { convertPlaywrightOutput, pinScannerBinary, resolveOpenApiRefs } from "./index";

const HOST = "127.0.0.1";
const RUN = "run_00000000wav2";
const NOW = "2026-01-15T10:00:00Z";
const DOCUMENT = { a: { $ref: "https://example.com/schema.json" } };

describe("R10: an external reference is never fetched around the scope proxy", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("is refused without a proxy, and nothing is requested", async () => {
    const direct = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", direct);
    await expect(resolveOpenApiRefs(DOCUMENT, { allowedHosts: ["example.com"] })).rejects.toMatchObject({
      reason: "fetch_failed",
    });
    expect(direct).not.toHaveBeenCalled();
  });

  describe("with a proxy", () => {
    let proxy: http.Server;
    let proxyUrl: string;
    const seen: string[] = [];
    let connect: (path: string) => string;
    beforeAll(async () => {
      proxy = http.createServer();
      proxy.on("connect", (request, socket) => {
        seen.push(request.url!);
        socket.end(connect(request.url!));
      });
      await new Promise<void>((resolve) => proxy.listen(0, HOST, resolve));
      proxyUrl = `http://${HOST}:${(proxy.address() as AddressInfo).port}`;
    });
    afterAll(() => {
      proxy.closeAllConnections();
      proxy.close();
    });

    it("goes through the proxy and fails closed on its refusal", async () => {
      const direct = vi.fn(async () => new Response("{}"));
      vi.stubGlobal("fetch", direct);
      connect = () => "HTTP/1.1 403 Forbidden\r\n\r\n";
      await expect(
        resolveOpenApiRefs(DOCUMENT, { allowedHosts: ["example.com"], proxyUrl }),
      ).rejects.toMatchObject({ reason: "fetch_failed" });
      expect(seen).toEqual(["example.com:443"]);
      expect(direct).not.toHaveBeenCalled();
    });
  });
});

describe("R11: a playwright request passes only when the target answered it", () => {
  const convert = (...statuses: number[]) =>
    convertPlaywrightOutput({
      runId: RUN,
      tool: "playwright",
      toolVersion: "1.2.3",
      argv: ["/opt/tools/node", "capture.cjs"],
      rawOutput: statuses
        .map((status, index) =>
          JSON.stringify({ type: "xhr", method: "GET", url: `https://example.com/r${index}`, status }),
        )
        .join("\n"),
      capturedAt: NOW,
    });
  const statusOf = (result: ReturnType<typeof convert>, ref: string) =>
    result.coverage.find((entry) => entry.coverage_ref === ref)?.status;

  it.each([400, 403, 407, 408, 413, 429, 431, 500, 502, 503])("records status %i as no_data", (status) => {
    const result = convert(status);
    expect(statusOf(result, "route:GET /r0")).toBe("no_data");
    expect(statusOf(result, "module:playwright")).toBe("no_data");
  });

  it.each([200, 204, 302, 401, 404])("records status %i as pass", (status) => {
    const result = convert(status);
    expect(statusOf(result, "route:GET /r0")).toBe("pass");
    expect(statusOf(result, "module:playwright")).toBe("pass");
  });

  it("keeps the gap of one route beside the pass of another", () => {
    const result = convert(200, 403);
    expect(statusOf(result, "route:GET /r0")).toBe("pass");
    expect(statusOf(result, "route:GET /r1")).toBe("no_data");
  });
});

describe("R16: a pin says how much of a scanner it covers", () => {
  let directory: string;
  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), "redline-pin-wave-"));
  });
  afterEach(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  it.each([
    ["katana", "\x7fELF synthetic", "whole-binary"],
    ["katana", "#!/bin/sh\nexec other\n", "entry-point"],
    ["schemathesis", "\x7fELF synthetic", "entry-point"],
    ["playwright", "\x7fELF synthetic", "entry-point"],
  ] as const)("%s with %j", async (tool, content, covers) => {
    const source = join(directory, "source");
    writeFileSync(source, content);
    const staging = mkdtempSync(join(directory, "staging-"));
    const pinned = await pinScannerBinary(tool, source, { [tool]: [sha256Hex(content)] }, staging);
    expect(pinned.covers).toBe(covers);
  });
});
