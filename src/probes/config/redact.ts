import rules from "../../../schemas/v1/sanitizer-rules.json";

const COMPILED = rules.rules.map(
  (rule) => [new RegExp(rule.pattern, rule.ignore_case ? "gi" : "g"), rule.replacement] as const,
);

const newlines = (text: string): number => text.split("\n").length - 1;

/**
 * The canonical sanitizer rules applied to a whole file without moving any line:
 * a match that spans lines (a private key body) is replaced together with as
 * many newlines as it covered. Excerpts are cut from this text, so a window can
 * never start inside a secret whose header lies above it.
 */
export function sanitizePreservingLines(input: string): string {
  return COMPILED.reduce(
    (text, [pattern, replacement]) =>
      text.replace(pattern, (match: string, prefix: unknown) => {
        // The shared rules use no other group reference than `$1`.
        const clean = replacement.replace("$1", () => (typeof prefix === "string" ? prefix : ""));
        return clean + "\n".repeat(Math.max(0, newlines(match) - newlines(clean)));
      }),
    input,
  );
}
