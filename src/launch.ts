// What the panel can start: one module of one of the providers this project ships.
// Shared by the server and the browser, so it imports types only.
import type { Level } from "./contracts/types";

export interface LaunchField {
  name: string;
  label: string;
  /** A whole number; everything else is sent as text. */
  integer?: boolean;
}

export interface LaunchModule {
  provider: "redline-ts-security" | "redline-engine" | "outpost-agent";
  /** Name of the step parameter that selects the module. */
  selector: "module" | "action";
  /** The lowest level that lets it work on a passive profile. */
  lowest: Level;
  fields: readonly LaunchField[];
}

const builtin = (lowest: Level, fields: LaunchField[]): LaunchModule => ({
  provider: "redline-ts-security",
  selector: "module",
  lowest,
  fields,
});
const engine = (lowest: Level, fields: LaunchField[]): LaunchModule => ({
  provider: "redline-engine",
  selector: "action",
  lowest,
  fields,
});
const outpost = (fields: LaunchField[]): LaunchModule => ({
  provider: "outpost-agent",
  selector: "module",
  lowest: "L0",
  fields,
});

const text = (name: string, label: string): LaunchField => ({ name, label });
const integer = (name: string, label: string): LaunchField => ({ name, label, integer: true });
const inputPath = text("input_path", "Input file (absolute path)");
const reportPath = text("report_path", "Report file (absolute path, instead of the input file)");

export const LAUNCH_MODULES: Readonly<Record<string, LaunchModule>> = {
  config_audit: builtin("L0", [
    text("target_dir", "Directory to audit (absolute path)"),
    text("config_path", "Or one configuration file (absolute path)"),
  ]),
  sast: builtin("L0", [
    text("target_dir", "Source directory (absolute path)"),
    text("tools", "Tools (gitleaks, opengrep, code_audit; all when empty)"),
  ]),
  dast: builtin("L1", [
    text("tool", "Tool (katana, httpx, nuclei, schemathesis, playwright)"),
    text("proxy_url", "Scope proxy URL"),
    text("target_url", "Target URL (katana, httpx, nuclei)"),
    text("binary_path", "Scanner binary (absolute path, optional)"),
    text("spec_path", "Specification file (schemathesis, playwright)"),
    text("template_path", "Template file (nuclei)"),
    text("template_sha256", "Template SHA-256 (nuclei)"),
  ]),
  http_verify: builtin("L2", [text("check_path", "Check file (absolute path)"), text("proxy_url", "Scope proxy URL")]),
  tls_probe: engine("L1", [text("host", "Host from the manifest"), integer("port", "Port (443 when empty)")]),
  ownership_verify: engine("L1", []),
  load: engine("L2", [
    text("scenario_path", "Scenario file (absolute path)"),
    integer("virtual_users", "Virtual users"),
    text("proxy_addr", "Proxy address (optional)"),
  ]),
  "self-test": outpost([text("cache_dir", "Cache directory (optional)")]),
  baseline: outpost([inputPath, reportPath, text("api_kind", "Report source (wazuh or fleet, with a report file)")]),
  "active-directory": outpost([inputPath]),
  "docker-user": outpost([inputPath]),
  backups: outpost([inputPath]),
  vulnerabilities: outpost([inputPath, reportPath]),
  osquery: outpost([inputPath]),
};
