import { Ajv2020, type ErrorObject, type ValidateFunction } from "ajv/dist/2020.js";
import common from "../../schemas/v1/common.schema.json";
import coverageLedger from "../../schemas/v1/coverage-ledger.schema.json";
import evidenceRecord from "../../schemas/v1/evidence-record.schema.json";
import findingSchema from "../../schemas/v1/finding.schema.json";
import index from "../../schemas/v1/index.json";
import providerProtocol from "../../schemas/v1/provider-protocol.schema.json";
import runState from "../../schemas/v1/run-state.schema.json";
import targetManifest from "../../schemas/v1/target-manifest.schema.json";
import { semanticProblems } from "./semantics";
import type { ContractKind, ContractTypes } from "./types";

export const SCHEMAS = {
  "common.schema.json": common,
  "coverage-ledger.schema.json": coverageLedger,
  "evidence-record.schema.json": evidenceRecord,
  "finding.schema.json": findingSchema,
  "provider-protocol.schema.json": providerProtocol,
  "run-state.schema.json": runState,
  "target-manifest.schema.json": targetManifest,
} as const;

export const CONTRACT_KINDS = Object.keys(index.kinds) as ContractKind[];

const BASE = common.$id.replace(/common\.schema\.json$/, "");
const MAX_PROBLEMS = 8;

let compiler: Ajv2020 | undefined;

function schemaFor(location: string): ValidateFunction {
  if (compiler === undefined) {
    compiler = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false });
    compiler.addSchema(Object.values(SCHEMAS));
  }
  const validate = compiler.getSchema(BASE + location);
  if (validate === undefined) throw new Error(`No schema at ${location}`);
  return validate;
}

/** Validates a message against its own definition: clearer than the oneOf. */
function location(kind: ContractKind, value: unknown): string {
  if (kind === "provider-protocol" && typeof value === "object" && value !== null && "type" in value) {
    const reference = `#/$defs/${String(value.type)}`;
    if (providerProtocol.oneOf.some((entry) => entry.$ref === reference)) {
      return `provider-protocol.schema.json${reference}`;
    }
  }
  return index.kinds[kind];
}

/** Names the place and the rule, never the offending value. */
function describe(error: ErrorObject): string {
  const place = error.instancePath === "" ? "document" : error.instancePath.slice(1).replaceAll("/", ".");
  return `${place} ${error.message ?? "is invalid"}`;
}

export type Validation<T> = { ok: true; value: T } | { ok: false; problems: string[] };

export function validateContract<Kind extends ContractKind>(
  kind: Kind,
  value: unknown,
): Validation<ContractTypes[Kind]> {
  const validate = schemaFor(location(kind, value));
  if (!validate(value)) {
    return { ok: false, problems: (validate.errors ?? []).slice(0, MAX_PROBLEMS).map(describe) };
  }
  const typed = value as ContractTypes[Kind];
  const problems = semanticProblems(kind, typed);
  return problems.length === 0 ? { ok: true, value: typed } : { ok: false, problems: problems.slice(0, MAX_PROBLEMS) };
}

export class ContractViolation extends Error {
  override readonly name = "ContractViolation";
  constructor(
    readonly kind: ContractKind,
    readonly problems: readonly string[],
  ) {
    super(`${kind}: ${problems.join("; ")}`);
  }
}

export function parseContract<Kind extends ContractKind>(kind: Kind, value: unknown): ContractTypes[Kind] {
  const result = validateContract(kind, value);
  if (!result.ok) throw new ContractViolation(kind, result.problems);
  return result.value;
}
