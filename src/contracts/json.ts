// Reads and writes JSON so that every reader sees the same document. Rust
// applies the same rules in redline-core/src/json.rs, and vectors.ndjson.json
// proves it on both sides.

/** Contracts nest less than ten levels deep. */
const MAX_DEPTH = 64;
const NUMBER_CHARACTERS = /[0-9.eE+-]*/y;
const LONE_SURROGATE = /\p{Surrogate}/u;

/** `JSON.parse` already checked the syntax and rounded the number. */
function checkNumber(token: string): void {
  const value = Number(token);
  if (!Number.isFinite(value)) throw new SyntaxError("a number is out of range");
  if (!Number.isInteger(value)) return;
  const [mantissa = "", exponent = "0"] = token.split(/[eE]/);
  const [whole = "", fraction = ""] = mantissa.replace("-", "").split(".");
  const digits = whole + fraction;
  const stripped = digits.replace(/0+$/, "");
  if (stripped === "") return;
  // Exact only for short exponents. A longer one decides on its own.
  const scale = Number(exponent) - fraction.length + (digits.length - stripped.length);
  if (scale < 0) throw new SyntaxError("a number loses its fraction");
}

/** Index after the closing quote of the string that starts at `start`. */
function endOfString(text: string, start: number): number {
  let at = start + 1;
  while (text[at] !== '"') at += text[at] === "\\" ? 2 : 1;
  return at + 1;
}

/**
 * Parses untrusted JSON. Unlike `JSON.parse` it refuses what readers disagree
 * on: duplicate keys, lone surrogates and fractions that a double rounds away.
 */
export function parseJson(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const keys: Set<string>[] = [];
  let at = 0;
  while (at < text.length) {
    const character = text[at]!;
    if (character === '"') {
      const end = endOfString(text, at);
      const token = text.slice(at, end);
      const content = token.includes("\\") ? (JSON.parse(token) as string) : token.slice(1, -1);
      if (LONE_SURROGATE.test(content)) throw new SyntaxError("a string has a lone surrogate");
      at = end;
      while (" \t\r\n".includes(text[at] ?? "x")) at += 1;
      if (text[at] === ":") {
        const seen = keys.at(-1)!;
        if (seen.has(content)) throw new SyntaxError("duplicate key");
        seen.add(content);
      }
      continue;
    }
    if (character === "{" || character === "[") {
      keys.push(new Set());
      if (keys.length > MAX_DEPTH) throw new SyntaxError("nested too deeply");
    } else if (character === "}" || character === "]") {
      keys.pop();
    } else if (character === "-" || (character >= "0" && character <= "9")) {
      NUMBER_CHARACTERS.lastIndex = at;
      const token = NUMBER_CHARACTERS.exec(text)![0];
      checkNumber(token);
      at += token.length;
      continue;
    }
    at += 1;
  }
  return value;
}

function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (typeof value !== "object" || value === null) return value;
  return Object.fromEntries(
    Object.entries(value)
      .sort(([left], [right]) => (left < right ? -1 : 1))
      .map(([key, child]) => [key, sorted(child)]),
  );
}

/** The same text for equal documents: object keys are sorted at every depth. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sorted(value));
}
