// Fails when a file that Git would publish contains a local path, a real
// address, an unexpected host, a personal e-mail or something token-shaped.
// It prints the place and the rule, never the matched text.
//
// REDLINE_PRIVATE_TERMS may name a local file with one private term per line.
// Keep that file outside the repository.
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import { BlockList } from "node:net";

const MAX_FILE_BYTES = 1024 * 1024;
const FORBIDDEN_FILE = /(^|\/)(\.env(\..*)?|\.gh-account|id_[a-z0-9]+|.*\.(pem|key|p12|pfx|db|sqlite3?))$/;
// Registry URLs and generated notices are third-party text.
const THIRD_PARTY = new Set(["package-lock.json", "rust/Cargo.lock", "THIRD_PARTY_NOTICES.md", "LICENSE"]);
// Exercises the first and last address around every special-purpose range.
const RANGE_BOUNDARIES = new Set(["rust/crates/redline-core/src/net.rs"]);

const HOSTS = new Set([
  "github.com",
  "raw.githubusercontent.com",
  "token.actions.githubusercontent.com",
  "json-schema.org",
  "spec.openapis.org",
  "www.apache.org",
  "www.w3.org",
]);
const RESERVED_HOST = /(^|\.)(example\.(com|net|org)|example|invalid|test|localhost)$/;
const PUBLIC_EMAIL = /@(users\.noreply\.github\.com|(.*\.)?example\.(com|net|org)|(.*\.)?(example|invalid|test))$/i;

const special = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 3],
]) {
  special.addSubnet(network, prefix);
}

const isPublicAddress = (text) => {
  const octets = text.split(".").map(Number);
  return octets.every((octet) => octet <= 255) && !special.check(octets.join("."));
};

const RULES = [
  { id: "local-path", pattern: /(?:\/home\/|\/Users\/|[A-Za-z]:\\+Users\\+)[A-Za-z0-9._-]+/g },
  {
    id: "public-ip",
    pattern: /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g,
    allow: (text, file) => RANGE_BOUNDARIES.has(file) || !isPublicAddress(text),
  },
  {
    id: "unexpected-host",
    pattern: /https?:\/\/(?:[^\s/@"'`]+@)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi,
    allow: (_text, _file, host) => HOSTS.has(host.toLowerCase()) || RESERVED_HOST.test(host.toLowerCase()),
  },
  {
    id: "personal-email",
    pattern: /[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/gi,
    allow: (text) => PUBLIC_EMAIL.test(text),
  },
  {
    id: "token",
    pattern:
      /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{24,}|xox[abprs]-[A-Za-z0-9-]{12,}|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|\d{8,10}:[A-Za-z0-9_-]{35})\b|-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/g,
  },
];

const termsFile = process.env.REDLINE_PRIVATE_TERMS;
const terms = termsFile
  ? readFileSync(termsFile, "utf8")
      .split("\n")
      .map((line) => line.trim().toLowerCase())
      .filter((line) => line !== "")
  : [];

const files = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" })
  .split("\0")
  .filter((file) => file !== "");
const problems = [];

for (const file of files) {
  if (FORBIDDEN_FILE.test(file)) problems.push(`${file}: forbidden-file`);
  const stats = lstatSync(file, { throwIfNoEntry: false });
  if (stats === undefined) continue;
  if (!stats.isFile() || stats.size > MAX_FILE_BYTES) {
    problems.push(`${file}: not a regular file below ${MAX_FILE_BYTES} bytes`);
    continue;
  }
  const lines = readFileSync(file, "utf8").split("\n");
  for (const [index, line] of lines.entries()) {
    const lower = line.toLowerCase();
    if (terms.some((term) => lower.includes(term))) problems.push(`${file}:${index + 1}: private-term`);
    for (const { id, pattern, allow } of RULES) {
      if (THIRD_PARTY.has(file) && id !== "local-path" && id !== "token") continue;
      for (const match of line.matchAll(pattern)) {
        if (!allow?.(match[0], file, match[1])) problems.push(`${file}:${index + 1}: ${id}`);
      }
    }
  }
}

if (problems.length > 0) {
  console.error([...new Set(problems)].join("\n"));
  process.exit(1);
}
console.log(`${files.length} files are fit for a public repository.`);
