// What registration writes into the launcher. The descriptor hashes the
// launcher, so the human approval covers every value here.

export const BUILTIN_PROVIDER_ID = "redline-ts-security";
export const BUILTIN_MODULES = ["config_audit", "sast", "dast", "http_verify"] as const;

/** Scanners that can send active requests: fuzzing, templates and capture scripts. */
export const ACTIVE_SCANNERS: readonly string[] = ["nuclei", "schemathesis", "playwright"];

export const PINNABLE_TOOLS = ["katana", "httpx", "nuclei", "schemathesis", "playwright", "gitleaks", "opengrep"] as const;
export type PinnableTool = (typeof PINNABLE_TOOLS)[number];

/** Allowed SHA-256 digests of each scanner. A tool without an entry never starts. */
export type ToolPins = Partial<Record<PinnableTool, readonly string[]>>;

export interface BuiltinOptions {
  id: string;
  version: string;
  pins: ToolPins;
  /** Rule pack of the installed plugin with the digest of every file. */
  rules: { directory: string; files: Record<string, string> } | null;
}
