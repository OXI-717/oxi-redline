// Regenerates THIRD_PARTY_NOTICES.md from the installed npm packages and the
// crates of the released binaries. Needs `npm ci` and cargo.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const json = (path) => JSON.parse(readFileSync(path, "utf8"));
const LICENSE_FILE = /^(licen[cs]e|copying|notice|unlicense)/i;
const TARGETS = [
  "x86_64-unknown-linux-musl",
  "aarch64-unknown-linux-musl",
  "aarch64-apple-darwin",
  "x86_64-pc-windows-msvc",
];

// Development packages that are compiled into dist/ as well.
const BUNDLED_DEV_PACKAGES = ["class-variance-authority", "clsx", "tailwind-merge"];
const PROVIDED_BY_HOST = new Set(["react", "react-dom"]);

function npmPackages() {
  const found = new Map();
  const visit = (name, from) => {
    if (PROVIDED_BY_HOST.has(name) || name.startsWith("@types/")) return;
    let directory = from;
    while (!existsSync(join(directory, "node_modules", name, "package.json"))) {
      if (directory === root) return;
      directory = dirname(directory);
    }
    const path = join(directory, "node_modules", name);
    const { version, license, dependencies = {} } = json(join(path, "package.json"));
    if (found.has(`${name} ${version}`)) return;
    found.set(`${name} ${version}`, { name, version, license, path });
    for (const dependency of Object.keys(dependencies)) visit(dependency, path);
  };
  const { dependencies } = json(join(root, "package.json"));
  for (const name of [...Object.keys(dependencies), ...BUNDLED_DEV_PACKAGES]) visit(name, root);
  return [...found.values()];
}

function crates() {
  const found = new Map();
  for (const target of TARGETS) {
    const args = ["metadata", "--format-version", "1", "--locked", "--filter-platform", target];
    const options = { cwd: join(root, "rust"), encoding: "utf8", maxBuffer: 64 * 1024 * 1024 };
    const metadata = JSON.parse(execFileSync("cargo", args, options));
    const packages = new Map(metadata.packages.map((entry) => [entry.id, entry]));
    const nodes = new Map(metadata.resolve.nodes.map((entry) => [entry.id, entry]));
    const queue = [...metadata.workspace_members];
    const seen = new Set(queue);
    for (let id = queue.pop(); id !== undefined; id = queue.pop()) {
      const { name, version, license, source, manifest_path: manifest } = packages.get(id);
      if (source !== null) found.set(`${name} ${version}`, { name, version, license, path: dirname(manifest) });
      for (const { pkg, dep_kinds: kinds } of nodes.get(id).deps) {
        if (seen.has(pkg) || kinds.every(({ kind }) => kind === "dev")) continue;
        seen.add(pkg);
        queue.push(pkg);
      }
    }
  }
  return [...found.values()];
}

const texts = new Map();

function section(title, packages) {
  const rows = packages.sort((left, right) => left.name.localeCompare(right.name, "en"));
  for (const { name, version, path } of rows) {
    const files = readdirSync(path).filter((entry) => LICENSE_FILE.test(entry));
    for (const file of files.sort()) {
      const text = readFileSync(join(path, file), "utf8").replaceAll("\r\n", "\n").replace(/[ \t]+$/gm, "").trim();
      texts.set(text, new Set([...(texts.get(text) ?? []), `${name} ${version}`]));
    }
  }
  const lines = rows.map(({ name, version, license }) => `- ${name} ${version}: ${license}`);
  return `## ${title}\n\n${lines.join("\n")}\n`;
}

const registry = json(new URL("../src/ui/components/origin.json", import.meta.url));
const npm = section("Packages bundled into the plugin", npmPackages());
const rust = section("Crates linked into the released binaries", crates());
const block = (text) => `\`\`\`text\n${text}\n\`\`\`\n`;
const licenses = [...texts].map(([text, users]) => `### ${[...users].join(", ")}\n\n${block(text)}`);

writeFileSync(
  join(root, "THIRD_PARTY_NOTICES.md"),
  `# Third-party notices

OXI Redline is licensed under Apache-2.0. It includes the third-party work
listed here under its own terms. Regenerate this file with
\`node scripts/generate-notices.mjs\`.

## Source files copied into this repository

The files in \`src/ui/components\` and \`src/ui/lib\` come from the plugin
registry of ${registry.repository} at ${registry.revision}, with changed import paths.

${block(registry.license.join("\n"))}
${npm}
${rust}
## License texts

${licenses.join("\n")}`,
);
console.log(`${texts.size} license texts written.`);
