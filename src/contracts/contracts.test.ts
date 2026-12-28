import { readdirSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FIXTURES } from "./fixtures.generated";
import {
  BUILT_IN_CAPABILITIES,
  CONTACT_CHANNELS,
  CONTOURS,
  COVERAGE_STATUSES,
  FINDING_STATUSES,
  GUARANTEE_LEVELS,
  HTTP_METHODS,
  LEVELS,
  LLM_STATUSES,
  MAX_LINE_BYTES,
  MAX_SLICE_BYTES,
  NETWORK_PROFILES,
  OWNERSHIP_METHODS,
  PRIVACY_CLASSES,
  REFUTER_KINDS,
  RUN_PHASES,
  SCHEMAS,
  SCHEMA_VERSION,
  SEVERITIES,
  findingIdentity,
  parseUtc,
  prepareEvidence,
  sanitizeBeforeHash,
  sanitizeField,
  sha256Hex,
  validateContract,
  verifyContracts,
  type ContractKind,
  type EvidenceRecord,
} from "./index";

const fixture = (name: string) => structuredClone(FIXTURES.find(([key]) => key === name)![1]) as Record<string, unknown>;

describe("golden fixtures", () => {
  it("indexes every fixture file", () => {
    const files = readdirSync(new URL("../../schemas/v1/fixtures/", import.meta.url))
      .filter((name) => !name.startsWith("vectors."))
      .map((name) => name.replace(/\.json$/, ""))
      .sort();
    expect(FIXTURES.map(([name]) => name)).toEqual(files);
  });

  it.each(FIXTURES.map(([name, document]) => ({ name, document })))("$name", ({ name, document }) => {
    const [kind, verdict] = name.split(".") as [ContractKind, string];
    const result = validateContract(kind, document);
    expect(result.ok, result.ok ? "accepted" : result.problems.join("; ")).toBe(verdict === "valid");
  });

  it("passes the bundled self-check", () => {
    const report = verifyContracts();
    expect(report.problems).toEqual([]);
    expect(report.checked.fixtures).toBeGreaterThan(60);
    expect(report.checked.sanitizer_vectors).toBeGreaterThan(25);
  });

  it("requires every field, nullable ones included", () => {
    for (const name of ["target-manifest.valid.external-l1", "run-state.valid.running", "finding.valid.candidate", "evidence-record.valid.http-exchange", "coverage-ledger.valid.pass", "provider-protocol.valid.welcome"]) {
      const kind = name.split(".")[0] as ContractKind;
      for (const key of Object.keys(fixture(name))) {
        const copy = fixture(name);
        delete copy[key];
        expect(validateContract(kind, copy).ok, `${name} without ${key}`).toBe(false);
      }
    }
  });

  it("does not echo rejected values", () => {
    const copy = { ...fixture("finding.valid.candidate"), severity: "MARKER-value" };
    const result = validateContract("finding", copy);
    expect(JSON.stringify(result)).not.toContain("MARKER");
  });
});

describe("type parity with the schemas", () => {
  const at = (file: keyof typeof SCHEMAS, path: string): unknown =>
    path.split("/").reduce<unknown>((node, key) => (node as Record<string, unknown>)[key], SCHEMAS[file]);

  it.each([
    ["common.schema.json", "$defs/level/enum", LEVELS],
    ["target-manifest.schema.json", "properties/contour/enum", CONTOURS],
    ["target-manifest.schema.json", "properties/network_profile/enum", NETWORK_PROFILES],
    ["target-manifest.schema.json", "properties/privacy_class/enum", PRIVACY_CLASSES],
    ["target-manifest.schema.json", "properties/allowed_methods/items/enum", HTTP_METHODS],
    ["target-manifest.schema.json", "properties/ownership_proof/properties/checks/items/properties/method/enum", OWNERSHIP_METHODS],
    ["target-manifest.schema.json", "properties/emergency_contact/properties/channel/enum", CONTACT_CHANNELS],
    ["run-state.schema.json", "properties/state/enum", RUN_PHASES],
    ["finding.schema.json", "properties/severity/enum", SEVERITIES],
    ["finding.schema.json", "properties/status/enum", FINDING_STATUSES],
    ["finding.schema.json", "properties/refuted_by/anyOf/0/properties/kind/enum", REFUTER_KINDS],
    ["coverage-ledger.schema.json", "properties/status/enum", COVERAGE_STATUSES],
    ["coverage-ledger.schema.json", "properties/llm_status/enum", [...LLM_STATUSES, null]],
    ["coverage-ledger.schema.json", "properties/guarantee_level/enum", GUARANTEE_LEVELS],
  ] as const)("%s %s", (file, path, expected) => {
    expect(at(file, path)).toEqual(expected);
  });

  it("keeps constants and capability bits", () => {
    expect(at("common.schema.json", "$defs/schema_version/const")).toBe(SCHEMA_VERSION);
    expect(at("provider-protocol.schema.json", "$defs/hello/properties/max_line_bytes/const")).toBe(MAX_LINE_BYTES);
    expect(at("evidence-record.schema.json", "properties/verbatim_slice/maxLength")).toBe(MAX_SLICE_BYTES);
    const pattern = at("provider-protocol.schema.json", "$defs/capability/pattern") as string;
    expect(pattern.startsWith(`^(${BUILT_IN_CAPABILITIES.join("|")}|x-`)).toBe(true);
  });
});

describe("sanitizer", () => {
  const marker = "MARKERTOKEN0123456789";

  it("keeps a marker token out of the slice and the public hash", () => {
    const one = prepareEvidence(`Authorization: Bearer ${marker}\r\nok`);
    const two = prepareEvidence(`Authorization: Bearer other-${marker}\r\nok`);
    expect(one.verbatim_slice).not.toContain(marker);
    expect(one.redacted_sha256).toBe(two.redacted_sha256);
    expect(one.raw_sha256).not.toBe(two.raw_sha256);
  });

  it("does not leak a secret that straddles the cut", () => {
    for (let shift = 0; shift < 48; shift += 1) {
      const raw = `${"x".repeat(MAX_SLICE_BYTES - 40 + shift)} password=${marker} ${"y".repeat(100)}`;
      const slice = prepareEvidence(raw);
      expect(slice.truncated).toBe(true);
      expect(slice.verbatim_slice).not.toContain("MARK");
      expect(Buffer.byteLength(slice.verbatim_slice)).toBeLessThanOrEqual(MAX_SLICE_BYTES);
      expect(sanitizeBeforeHash(slice.verbatim_slice)).toBe(slice.verbatim_slice);
    }
  });

  it("bounds text and binary slices", () => {
    const text = prepareEvidence(`a${"я".repeat(MAX_SLICE_BYTES)}`);
    expect([text.slice_encoding, text.slice_end]).toEqual(["utf-8", MAX_SLICE_BYTES - 1]);
    const bytes = Buffer.concat([Buffer.from([0xff, 0]), Buffer.from(`token=${marker} `), Buffer.alloc(200_000, 0xfe)]);
    const binary = prepareEvidence(bytes);
    expect(binary.slice_encoding).toBe("base64");
    expect(binary.verbatim_slice.length).toBeLessThanOrEqual(MAX_SLICE_BYTES);
    const decoded = Buffer.from(binary.verbatim_slice, "base64");
    expect(decoded.includes(marker)).toBe(false);
    expect(sha256Hex(decoded)).toBe(binary.redacted_sha256);
  });

  it("counts the slice limit in bytes", () => {
    const base = fixture("evidence-record.valid.binary") as unknown as EvidenceRecord;
    for (const [slice, accepted] of [
      ["a".repeat(65_536), true],
      ["a".repeat(65_537), false],
      ["я".repeat(32_768), true],
      ["я".repeat(32_769), false],
    ] as const) {
      const record: EvidenceRecord = {
        ...base,
        slice_encoding: "utf-8",
        verbatim_slice: slice,
        slice_end: base.slice_start + Buffer.byteLength(slice),
        redacted_sha256: sha256Hex(slice),
      };
      expect(validateContract("evidence-record", record).ok).toBe(accepted);
    }
  });

  it("handles large hostile input quickly", () => {
    const size = 256 * 1024;
    const inputs = ["a", "eyJ", "-", "://", "password", `-----BEGIN ${"PRIVATE"} KEY-----`, "a@", "\\\"", "bearer ", "a-token"].map((unit) =>
      unit.repeat(Math.ceil(size / unit.length)),
    );
    for (const input of inputs) {
      const started = performance.now();
      sanitizeBeforeHash(input);
      expect(performance.now() - started, input.slice(0, 30)).toBeLessThan(3_000);
    }
  }, 60_000);

  it("limits fields after redaction", () => {
    expect(sanitizeField("token=a ".repeat(100), 256)).toHaveLength(256);
  });
});

describe("identity and time", () => {
  it("does not depend on a secret in the payload", () => {
    const id = (secret: string) =>
      findingIdentity({ attack_class: "idor", asset: "a", location: "/", payload: `token=${secret}` }).finding_id;
    expect(id("one")).toBe(id("two"));
  });

  it("rejects impossible dates and orders fractions", () => {
    expect(parseUtc("2026-02-30T00:00:00Z")).toBeNull();
    expect(parseUtc("2026-01-01T24:00:00Z")).toBeNull();
    expect(parseUtc("2026-01-01T00:00:00+00:00")).toBeNull();
    expect(parseUtc("2026-01-15T10:00:00.09Z")! < parseUtc("2026-01-15T10:00:00.1Z")!).toBe(true);
  });
});
