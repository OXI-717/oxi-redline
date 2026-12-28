import findingVectors from "../../schemas/v1/fixtures/vectors.finding-id.json";
import sanitizerVectors from "../../schemas/v1/fixtures/vectors.sanitizer.json";
import { FIXTURES } from "./fixtures.generated";
import { findingIdentity } from "./identity";
import { sanitizeArgv, sanitizeBeforeHash } from "./sanitize";
import { SCHEMA_VERSION, type ContractKind } from "./types";
import { CONTRACT_KINDS, validateContract } from "./validate";

export interface ContractReport {
  ok: boolean;
  schema_version: string;
  checked: { fixtures: number; sanitizer_vectors: number; finding_id_vectors: number };
  problems: string[];
}

const same = (left: unknown, right: unknown) => JSON.stringify(left) === JSON.stringify(right);

/** Self-check behind `bb redline verify-contracts`: runs every golden vector. */
export function verifyContracts(): ContractReport {
  const problems: string[] = [];
  for (const [name, document] of FIXTURES) {
    const [kind, verdict] = name.split(".") as [ContractKind, string];
    if (!CONTRACT_KINDS.includes(kind)) {
      problems.push(`${name}: unknown contract kind`);
      continue;
    }
    const result = validateContract(kind, document);
    if (result.ok !== (verdict === "valid")) {
      problems.push(`${name}: ${result.ok ? "was accepted" : result.problems.join("; ")}`);
    }
  }
  for (const { name, input, expected } of sanitizerVectors.cases) {
    const output = sanitizeBeforeHash(input.join(""));
    if (output !== expected || sanitizeBeforeHash(output) !== output) problems.push(`sanitizer ${name}: mismatch`);
  }
  for (const { name, input, expected } of sanitizerVectors.argv) {
    if (!same(sanitizeArgv(input), expected)) problems.push(`sanitizer argv ${name}: mismatch`);
  }
  for (const { name, input, expected } of findingVectors.cases) {
    const identity = findingIdentity(input);
    const matches = Object.entries(expected).every(([key, value]) => identity[key as keyof typeof identity] === value);
    if (!matches) problems.push(`finding-id ${name}: mismatch`);
  }
  return {
    ok: problems.length === 0,
    schema_version: SCHEMA_VERSION,
    checked: {
      fixtures: FIXTURES.length,
      sanitizer_vectors: sanitizerVectors.cases.length + sanitizerVectors.argv.length,
      finding_id_vectors: findingVectors.cases.length,
    },
    problems,
  };
}
