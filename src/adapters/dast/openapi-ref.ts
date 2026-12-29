// Validates every `$ref` in an OpenAPI document before Schemathesis or
// Playwright sees it. `file://` and local relative references are refused
// outright; an external reference is allowed only on an allowlisted host.
import { parseJson } from "../../contracts/index";
import { sendHttp } from "../../probes/http/client";
import { hostMatchesAllowed } from "./scope";
import { DastAdapterError } from "./types";

const MAX_DOCUMENT_DEPTH = 256;
/** Bounds how many `$ref` hops may be followed, not how deep the JSON tree is. */
const MAX_INLINE_DEPTH = 16;
/** Bounds the inlined copy, so references that fan out cannot grow without limit. */
const MAX_INLINED_NODES = 200_000;
const MAX_EXTERNAL_DOCUMENTS = 32;
const MAX_DOCUMENT_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 15_000;

// The same lists as rust/crates/redline-engine/src/sandbox/openapi.rs.
const REFERENCE_FIELDS = ["$ref", "$dynamicRef", "$recursiveRef", "operationRef", "externalValue"] as const;
const DIALECT_FIELDS = ["$schema", "jsonSchemaDialect"] as const;
/** Dialect identifiers that validators carry themselves and never fetch. */
const KNOWN_DIALECTS = new Set([
  "https://json-schema.org/draft/2020-12/schema",
  "https://json-schema.org/draft/2019-09/schema",
  "http://json-schema.org/draft-07/schema#",
  "http://json-schema.org/draft-04/schema#",
  "https://spec.openapis.org/oas/3.1/dialect/base",
]);

export type OpenApiRefReason =
  | "file_ref_forbidden"
  | "relative_ref_forbidden"
  | "scheme_forbidden"
  | "host_not_allowed"
  | "invalid_ref"
  | "parse_failed"
  | "too_deep"
  | "too_large"
  | "cycle"
  | "fetch_failed";

export class OpenApiRefError extends DastAdapterError {
  override readonly name = "OpenApiRefError";
  constructor(
    readonly reason: OpenApiRefReason,
    message: string,
  ) {
    super("unsafe_openapi_ref", message);
  }
}

export interface OpenApiRefOptions {
  allowedHosts: readonly string[];
}

interface RefClassification {
  kind: "local" | "external";
  url: URL | null;
}

function classifyRef(ref: string, options: OpenApiRefOptions): RefClassification {
  // URL parsers drop tabs and newlines and read a backslash as a slash, so
  // such a reference means something else to the consumer than to us.
  if (ref === "" || /[\s\p{Cc}\\]/u.test(ref)) {
    throw new OpenApiRefError(
      "invalid_ref",
      "an OpenAPI reference is empty or contains whitespace, control characters or a backslash",
    );
  }
  if (ref.startsWith("#")) return { kind: "local", url: null };
  if (/^file:/i.test(ref)) {
    throw new OpenApiRefError("file_ref_forbidden", "file:// references are forbidden in an OpenAPI document");
  }
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(ref)) {
    let url: URL;
    try {
      url = new URL(ref);
    } catch {
      throw new OpenApiRefError("invalid_ref", "an OpenAPI reference is not a valid URL");
    }
    if (url.protocol !== "https:" || !/^https:\/\//i.test(ref)) {
      throw new OpenApiRefError("scheme_forbidden", "only https:// remote references are allowed");
    }
    if (url.username !== "" || url.password !== "") {
      throw new OpenApiRefError("invalid_ref", "an OpenAPI reference must not contain credentials");
    }
    if (url.hostname === "") throw new OpenApiRefError("invalid_ref", "an OpenAPI reference has no host");
    if (!hostMatchesAllowed(url.hostname, options.allowedHosts)) {
      throw new OpenApiRefError("host_not_allowed", "an OpenAPI reference points to a host outside the allowlist");
    }
    return { kind: "external", url };
  }
  throw new OpenApiRefError(
    "relative_ref_forbidden",
    "relative file references are forbidden; inline the schema or use an allowlisted https URL",
  );
}

/** Names a `discriminator` mapping may use instead of a reference. */
function componentNames(document: unknown): Set<string> {
  const schemas = asObject(asObject(asObject(document)?.components)?.schemas);
  return new Set(schemas === null ? [] : Object.keys(schemas));
}

function asObject(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** Checks every field of one object that a consumer may load or resolve against. */
function checkNode(record: Record<string, unknown>, components: Set<string>, options: OpenApiRefOptions): void {
  // `$id` moves the base of every relative and local reference.
  if (typeof record.$id === "string") {
    throw new OpenApiRefError("invalid_ref", "an OpenAPI document must not declare $id");
  }
  if (Object.hasOwn(record, "$ref") && typeof record.$ref !== "string") {
    throw new OpenApiRefError("invalid_ref", "an OpenAPI $ref is not a string");
  }
  for (const field of REFERENCE_FIELDS) {
    const value = record[field];
    if (typeof value === "string") classifyRef(value, options);
  }
  for (const field of DIALECT_FIELDS) {
    const value = record[field];
    if (typeof value === "string" && !KNOWN_DIALECTS.has(value)) classifyRef(value, options);
  }
  const discriminator = asObject(record.discriminator);
  if (discriminator !== null) {
    const targets = [...Object.values(asObject(discriminator.mapping) ?? {}), discriminator.defaultMapping];
    for (const target of targets) {
      if (typeof target === "string" && !components.has(target)) classifyRef(target, options);
    }
  }
}

/** Throws on the first unsafe or malformed reference. Never returns a problem list. */
export function validateOpenApiRefs(document: unknown, options: OpenApiRefOptions): void {
  if (options.allowedHosts.length === 0) {
    throw new OpenApiRefError("host_not_allowed", "an explicit allowed-hosts list is required for $ref validation");
  }
  const components = componentNames(document);
  const seen = new WeakSet<object>();
  const stack: { value: unknown; depth: number }[] = [{ value: document, depth: 0 }];
  while (stack.length > 0) {
    const { value, depth } = stack.pop()!;
    if (depth > MAX_DOCUMENT_DEPTH) {
      throw new OpenApiRefError("too_deep", "the OpenAPI document is nested too deeply");
    }
    if (typeof value !== "object" || value === null) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    if (Array.isArray(value)) {
      for (const child of value) stack.push({ value: child, depth: depth + 1 });
      continue;
    }
    const record = value as Record<string, unknown>;
    checkNode(record, components, options);
    for (const child of Object.values(record)) stack.push({ value: child, depth: depth + 1 });
  }
}

export function parseOpenApiDocument(raw: string): unknown {
  try {
    return parseJson(raw);
  } catch {
    throw new OpenApiRefError("parse_failed", "the OpenAPI document is not valid JSON");
  }
}

function resolveJsonPointer(document: unknown, fragment: string): unknown {
  if (fragment === "#" || fragment === "") return document;
  if (!fragment.startsWith("#/")) {
    throw new OpenApiRefError("invalid_ref", "an OpenAPI $ref fragment is not a JSON pointer");
  }
  let current: unknown = document;
  for (const raw of fragment.slice(2).split("/")) {
    const key = raw.replaceAll("~1", "/").replaceAll("~0", "~");
    if (typeof current !== "object" || current === null || Array.isArray(current) || !(key in current)) {
      throw new OpenApiRefError("invalid_ref", "an OpenAPI $ref points to a missing fragment");
    }
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

export interface ResolveOpenApiOptions extends OpenApiRefOptions {
  /** Injected transport for tests or an offline sandbox. */
  fetchDocument?: (url: string) => Promise<string>;
  /** The scope proxy external references are read through. Without it they are refused. */
  proxyUrl?: string;
}

export interface ResolvedOpenApi {
  document: unknown;
  externalRefs: number;
}

/**
 * Reads an external document through the scope proxy, which applies the ports,
 * excluded paths, testing window and address rules of the manifest. The body is
 * cut off at the size limit while it arrives, and redirects are not followed.
 * Without a proxy there is no way to read it: a direct request would bypass all
 * of those rules.
 */
function proxiedFetch(options: ResolveOpenApiOptions): (url: string) => Promise<string> {
  return async (href) => {
    const { proxyUrl } = options;
    if (proxyUrl === undefined) {
      throw new OpenApiRefError("fetch_failed", "an external OpenAPI $ref cannot be read without a scope proxy");
    }
    const url = new URL(href);
    const { response } = await sendHttp({
      baseUrl: url.origin,
      allowedHosts: options.allowedHosts,
      proxyUrl,
      method: "GET",
      path: `${url.pathname}${url.search}`,
      headers: { accept: "application/json" },
      timeoutMs: FETCH_TIMEOUT_MS,
      maxResponseBytes: MAX_DOCUMENT_BYTES,
    });
    if (response !== null && response.status >= 300 && response.status < 400) {
      throw new OpenApiRefError("fetch_failed", "an OpenAPI $ref redirected to another location");
    }
    if (response === null || response.status < 200 || response.status >= 300) {
      throw new OpenApiRefError("fetch_failed", "an OpenAPI $ref could not be fetched");
    }
    if (response.truncated) throw new OpenApiRefError("too_large", "an external OpenAPI document is too large");
    return response.body;
  };
}

/**
 * Validates the document and inlines allowed external references into one
 * local document, so the scanner receives a copy that needs no network access.
 */
export async function resolveOpenApiRefs(
  document: unknown,
  options: ResolveOpenApiOptions,
): Promise<ResolvedOpenApi> {
  validateOpenApiRefs(document, options);
  const fetchDocument = options.fetchDocument ?? proxiedFetch(options);
  const cache = new Map<string, unknown>();
  const state = { externalRefs: 0, fetches: 0 };

  const fetchRoot = async (url: URL): Promise<{ root: unknown; baseHref: string }> => {
    const base = new URL(url.href);
    base.hash = "";
    const baseHref = base.href;
    let root = cache.get(baseHref);
    if (root === undefined) {
      state.fetches += 1;
      if (state.fetches > MAX_EXTERNAL_DOCUMENTS) {
        throw new OpenApiRefError("too_large", "too many external OpenAPI documents");
      }
      let text: string;
      try {
        text = await fetchDocument(baseHref);
      } catch (error) {
        if (error instanceof OpenApiRefError) throw error;
        throw new OpenApiRefError("fetch_failed", "an external OpenAPI document could not be fetched");
      }
      if (Buffer.byteLength(text, "utf8") > MAX_DOCUMENT_BYTES) {
        throw new OpenApiRefError("too_large", "an external OpenAPI document is too large");
      }
      root = parseOpenApiDocument(text);
      validateOpenApiRefs(root, options);
      cache.set(baseHref, root);
    }
    return { root, baseHref };
  };

  interface WalkContext {
    /** Root of the current document when walking inlined external content; null for the caller document. */
    root: unknown | null;
    docKey: string;
  }

  let nodes = 0;
  const walk = async (
    value: unknown,
    depth: number,
    stack: Set<string>,
    context: WalkContext,
  ): Promise<unknown> => {
    // `stack` holds one entry per `$ref` hop on the way to this node.
    if (stack.size > MAX_INLINE_DEPTH) {
      throw new OpenApiRefError("too_deep", "OpenAPI $ref nesting is too deep");
    }
    if (depth > MAX_DOCUMENT_DEPTH) {
      throw new OpenApiRefError("too_deep", "the OpenAPI document is nested too deeply");
    }
    nodes += 1;
    if (nodes > MAX_INLINED_NODES) {
      throw new OpenApiRefError("too_large", "the inlined OpenAPI document is too large");
    }
    if (Array.isArray(value)) {
      return Promise.all(value.map((child) => walk(child, depth + 1, stack, context)));
    }
    if (typeof value !== "object" || value === null) return value;
    const record = value as Record<string, unknown>;
    if (Object.prototype.hasOwnProperty.call(record, "$ref")) {
      const ref = record.$ref;
      if (typeof ref !== "string") throw new OpenApiRefError("invalid_ref", "an OpenAPI $ref is not a string");
      const classification = classifyRef(ref, options);
      const siblings = await Promise.all(
        Object.entries(record)
          .filter(([key]) => key !== "$ref")
          .map(async ([key, child]) => [key, await walk(child, depth + 1, stack, context)] as const),
      );
      const siblingObject = Object.fromEntries(siblings);
      if (classification.kind === "local") {
        if (context.root === null) {
          return { $ref: ref, ...siblingObject };
        }
        const pointerKey = `${context.docKey}${ref}`;
        if (stack.has(pointerKey)) {
          throw new OpenApiRefError("cycle", "a local OpenAPI $ref inside an external document forms a cycle");
        }
        const target = resolveJsonPointer(context.root, ref);
        const nextStack = new Set(stack);
        nextStack.add(pointerKey);
        const resolved = await walk(target, depth + 1, nextStack, context);
        if (Object.keys(siblingObject).length === 0) return resolved;
        if (typeof resolved !== "object" || resolved === null || Array.isArray(resolved)) {
          throw new OpenApiRefError("invalid_ref", "a local OpenAPI $ref must resolve to an object when it has siblings");
        }
        return { ...(resolved as Record<string, unknown>), ...siblingObject };
      }
      const url = classification.url!;
      const stackKey = `url:${url.href}`;
      if (stack.has(stackKey)) {
        throw new OpenApiRefError("cycle", "an external OpenAPI $ref forms a cycle");
      }
      const { root, baseHref } = await fetchRoot(url);
      const fragment = url.hash === "" ? root : resolveJsonPointer(root, url.hash);
      const nextStack = new Set(stack);
      nextStack.add(stackKey);
      const resolved = await walk(fragment, depth + 1, nextStack, { root, docKey: `local:${baseHref}` });
      state.externalRefs += 1;
      if (Object.keys(siblingObject).length === 0) return resolved;
      if (typeof resolved !== "object" || resolved === null || Array.isArray(resolved)) {
        throw new OpenApiRefError("invalid_ref", "an external OpenAPI $ref must resolve to an object");
      }
      return { ...(resolved as Record<string, unknown>), ...siblingObject };
    }
    const entries = await Promise.all(
      Object.entries(record).map(async ([key, child]) => [key, await walk(child, depth + 1, stack, context)] as const),
    );
    return Object.fromEntries(entries);
  };

  const resolvedDocument = await walk(document, 0, new Set(), { root: null, docKey: "root" });
  return { document: resolvedDocument, externalRefs: state.externalRefs };
}
