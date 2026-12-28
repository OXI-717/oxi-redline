// Fast, dependency-light gate of ci-schemas.yml: compiles every schema in
// strict mode and checks the schema-level verdict of every fixture.
import { readFileSync, readdirSync } from "node:fs";
import { Ajv2020 } from "ajv/dist/2020.js";

const base = new URL("../schemas/v1/", import.meta.url);
const read = (name) => JSON.parse(readFileSync(new URL(name, base), "utf8"));
const problems = [];

const ajv = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false, allErrors: false });
const schemaFiles = readdirSync(base).filter((name) => name.endsWith(".schema.json"));
const ids = new Map();
for (const file of schemaFiles) {
  const schema = read(file);
  if (!schema.$id?.endsWith(`/schemas/v1/${file}`)) problems.push(`${file}: $id does not match the file name`);
  ids.set(file, schema.$id);
  ajv.addSchema(schema);
}

const { kinds } = read("index.json");
const validators = new Map();
for (const [kind, location] of Object.entries(kinds)) {
  const [file, fragment] = location.split("#");
  const validate = ajv.getSchema(ids.get(file) + (fragment ? `#${fragment}` : ""));
  if (!validate) problems.push(`index.json: ${kind} points to a missing schema`);
  else validators.set(kind, validate);
}

const seen = new Map();
let checked = 0;
for (const name of readdirSync(new URL("fixtures/", base)).sort()) {
  const [kind, verdict, , extension] = name.split(".");
  if (kind === "vectors") continue;
  const validate = validators.get(kind);
  if (!validate || extension !== "json" || !["valid", "invalid", "semantic"].includes(verdict)) {
    problems.push(`${name}: unexpected fixture name`);
    continue;
  }
  const accepted = validate(read(`fixtures/${name}`));
  if (accepted !== (verdict !== "invalid")) {
    problems.push(`${name}: expected ${verdict}, schema says ${accepted ? "valid" : ajv.errorsText(validate.errors)}`);
  }
  seen.set(kind, new Set([...(seen.get(kind) ?? []), verdict]));
  checked += 1;
}
for (const kind of validators.keys()) {
  for (const verdict of ["valid", "invalid"]) {
    if (!seen.get(kind)?.has(verdict)) problems.push(`${kind}: no ${verdict} fixture`);
  }
}

// The sanitizer rules must stay inside the syntax that means the same in Rust
// and JavaScript.
const rules = read("sanitizer-rules.json");
for (const { id, pattern, ignore_case: ignoreCase } of rules.rules) {
  new RegExp(pattern, ignoreCase ? "gi" : "g");
  const outsideClasses = pattern.replace(/\\./g, "").replace(/\[[^\]]*\]/g, "");
  if (/\(\?(?!:)/.test(pattern)) problems.push(`sanitizer ${id}: only (?: groups are portable`);
  if (/\\[sSwWdDpPkuBAzZ1-9]/.test(pattern)) problems.push(`sanitizer ${id}: non-portable escape`);
  if (outsideClasses.includes(".")) problems.push(`sanitizer ${id}: unescaped dot`);
  if (/[^\x20-\x7e]/.test(pattern)) problems.push(`sanitizer ${id}: non-ASCII pattern`);
}

if (problems.length > 0) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`${schemaFiles.length} schemas, ${checked} fixtures and ${rules.rules.length} sanitizer rules are consistent.`);
