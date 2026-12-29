/**
 * Decides whether a JavaScript file embeds a secret. The sanitizer is not used
 * for that: it redacts on purpose far more than is a leak. A hit here is either
 * a provider token format or a string literal with the shape of a secret.
 */
import rules from "../../../schemas/v1/sanitizer-rules.json";

export type SecretKind = "private-key" | "token" | "url-credentials" | "jwt" | "header" | "secret";

export interface SecretHit {
  kind: SecretKind;
  /** Offset of the hit in the file. */
  index: number;
  length: number;
  /** A literal the sanitizer may not fully redact; the caller has to remove it. */
  literal: string | null;
}

const ruleSource = (id: string): string => rules.rules.find((rule) => rule.id === id)!.pattern;

const TOKEN_RULES = [
  "github-token",
  "gitlab-token",
  "aws-access-key-id",
  "slack-token",
  "google-api-key",
  "registry-token",
  "bot-token",
];

const FORMATS: readonly (readonly [SecretKind, RegExp])[] = [
  // A bare PEM header is how parsers name the format; only a header with key material counts.
  ["private-key", /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?-----[^-]{0,256}?[A-Za-z0-9+/]{32,}/g],
  ...TOKEN_RULES.map((id) => ["token", new RegExp(ruleSource(id), "g")] as const),
  // `sk-`/`pk_` also start CSS class names: require one long mixed run.
  ["token", /\b(?:sk|rk|pk)[-_](?:[A-Za-z0-9]{1,16}[-_]){0,4}(?=[A-Za-z]{0,64}[0-9])[A-Za-z0-9]{16,}[A-Za-z0-9_-]{0,200}/g],
  ["jwt", /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g],
  ["url-credentials", /:\/\/[^\s/:@"'`<>\\$]{1,128}:[^\s/@"'`<>\\$]{1,256}@[A-Za-z0-9[]/g],
];

const KEYWORD =
  "password|passwd|passphrase|pwd|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|[_-]key|session[_-]?id|authorization|cookie|x-auth-token";

/** `key = "literal"`, `key: "literal"`, `key === "literal"`, with or without escaped quotes. */
const ASSIGNMENT = new RegExp(
  `((?:${KEYWORD})[A-Za-z0-9_-]{0,32})\\\\{0,3}["'\`]?[ \\t]*(?:[!=]==?|[:=])[ \\t]*\\\\{0,3}(["'\`])((?:(?:Bearer|Basic|Token|ApiKey) )?(?:\\\\.|(?!\\2)[^\\\\\\r\\n\\t ]){8,512}?)\\\\{0,3}\\2`,
  "gi",
);

/** `Bearer …` written directly in a literal. */
const SCHEME_LITERAL = /["'`](?:Bearer|Basic) ([A-Za-z0-9._~+/=-]{16,512})\\{0,3}["'`]/g;

/** A key that names a setting about a secret, not the secret itself. */
const DESCRIPTIVE_KEY =
  /(?:name|field|label|type|url|uri|endpoint|header|param|path|selector|regex|pattern|prefix|placeholder|hint|title|message|msg|error|storage_?key|cache_?key|token_?key)$/i;

function entropy(value: string): number {
  const counts = new Map<string, number>();
  for (const character of value) counts.set(character, (counts.get(character) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) bits -= (count / value.length) * Math.log2(count / value.length);
  return bits;
}

/** Whether a literal looks like a generated or chosen secret rather than text or an identifier. */
export function looksLikeSecret(value: string): boolean {
  if (value.length < 8 || value.includes("${")) return false;
  if (/^(?:https?:|wss?:|\/|\.\/|\.\.\/|#|\[REDACTED:)/i.test(value)) return false;
  // Words, dotted paths, snake/kebab identifiers and CONSTANT_NAMES.
  if (/^[A-Za-z_.:-]+$/.test(value) && !(value.length >= 32 && entropy(value) >= 4)) return false;
  if (/^[a-z]+(?:[_.:-][a-z0-9]+)+$/.test(value) || /^[A-Z0-9]+(?:_[A-Z0-9]+)+$/.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[!@#$%^&*+=~?]/].filter((pattern) => pattern.test(value)).length;
  return classes >= 2 ? entropy(value) >= 2.5 : entropy(value) >= 3.5 && value.length >= 20;
}

export function detectSecrets(content: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const [kind, pattern] of FORMATS) {
    for (const match of content.matchAll(pattern)) {
      hits.push({ kind, index: match.index, length: match[0].length, literal: null });
    }
  }
  const overlaps = (index: number, length: number) =>
    hits.some((hit) => index < hit.index + hit.length && hit.index < index + length);

  const literals: SecretHit[] = [];
  const addLiteral = (kind: SecretKind, match: RegExpExecArray, value: string) => {
    const index = match.index + match[0].lastIndexOf(value);
    if (!overlaps(index, value.length)) literals.push({ kind, index, length: value.length, literal: value });
  };

  for (const match of content.matchAll(ASSIGNMENT)) {
    const key = match[1]!;
    const value = match[3]!;
    const header = /^(?:authorization|cookie|x-auth-token|x[_-]?api[_-]?key)/i.test(key);
    if (DESCRIPTIVE_KEY.test(key)) continue;
    const secret = value.replace(/^(?:Bearer|Basic|Token|ApiKey) /, "");
    if (looksLikeSecret(secret)) addLiteral(header ? "header" : "secret", match, secret);
  }
  for (const match of content.matchAll(SCHEME_LITERAL)) {
    const value = match[1]!;
    if (looksLikeSecret(value) && !literals.some((hit) => hit.literal === value)) addLiteral("header", match, value);
  }
  return [...hits, ...literals];
}
