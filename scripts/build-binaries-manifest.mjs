// Writes binaries.json and SHA256SUMS for a directory of release binaries.
//   node scripts/build-binaries-manifest.mjs <directory> <tag> <commit> <workflow identity>
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";

const EXPECTED = [
  "outpost-agent-aarch64-apple-darwin",
  "outpost-agent-aarch64-unknown-linux-musl",
  "outpost-agent-x86_64-pc-windows-msvc.exe",
  "outpost-agent-x86_64-unknown-linux-musl",
  "redline-engine-aarch64-unknown-linux-musl",
  "redline-engine-x86_64-unknown-linux-musl",
];

const [directory, release, commit, identity] = process.argv.slice(2);
if (identity === undefined) {
  console.error("Usage: build-binaries-manifest.mjs <directory> <tag> <commit> <workflow identity>");
  process.exit(2);
}

const version = /^v((0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8}))$/.exec(release);
if (version === null) {
  console.error("A release tag must be vX.Y.Z without a suffix.");
  process.exit(1);
}

const files = readdirSync(directory).sort();
if (JSON.stringify(files) !== JSON.stringify(EXPECTED)) {
  console.error(`Expected exactly these files:\n${EXPECTED.join("\n")}\nFound:\n${files.join("\n")}`);
  process.exit(1);
}

const artifacts = files.map((file) => {
  const bytes = readFileSync(join(directory, file));
  const [, name, target] = /^(redline-engine|outpost-agent)-(.+?)(?:\.exe)?$/.exec(file);
  return { name, target, file, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") };
});
const manifest = {
  schema_version: "1.0.0",
  release,
  channel: version[2] === "0" ? "current" : "stable",
  minimum_version: version[1],
  source_commit: commit,
  workflow_identity: identity,
  generated_at: new Date().toISOString(),
  artifacts,
};

const schemas = new URL("../schemas/v1/", import.meta.url);
const ajv = new Ajv2020({ strict: true, strictRequired: false, strictTypes: false });
for (const name of readdirSync(schemas).filter((entry) => entry.endsWith(".schema.json"))) {
  ajv.addSchema(JSON.parse(readFileSync(new URL(name, schemas), "utf8")));
}
const { $id: base } = JSON.parse(readFileSync(new URL("provider-protocol.schema.json", schemas), "utf8"));
const validate = ajv.getSchema(`${base}#/$defs/binaries_manifest`);
if (!validate(manifest)) {
  console.error(`binaries.json is invalid: ${ajv.errorsText(validate.errors)}`);
  process.exit(1);
}

writeFileSync(join(directory, "binaries.json"), `${JSON.stringify(manifest, null, 2)}\n`);
writeFileSync(join(directory, "SHA256SUMS"), artifacts.map(({ file, sha256 }) => `${sha256}  ${file}\n`).join(""));
console.log(`${artifacts.length} artifacts of ${release} recorded.`);
