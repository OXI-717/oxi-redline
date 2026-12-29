import { execFileSync } from "node:child_process";
import { readFileSync, existsSync, cpSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { expect, it } from "vitest";
import { version } from "../../package.json";
import { ProviderHost } from "../providers/index";
import { registerBuiltinProviders } from "./register";

// Opt in because npm ci needs a package registry or a warmed package cache.
it.runIf(process.env.REDLINE_PRODUCTION_BUILD === "1")(
  "builds and probes the installed launcher without dev packages",
  async () => {
    const root = mkdtempSync(join(tmpdir(), "redline-production-"));
    const directory = join(root, "providers.d");
    const approvals = new Set<string>();
    const host = new ProviderHost({ directory, host: { name: "test-host", version }, approvals: () => approvals });
    try {
      for (const name of [
        "package.json",
        "package-lock.json",
        "src",
        "rules",
        "schemas",
        "icons",
        "skills",
        "tsconfig.json",
        "PLUGIN_OVERVIEW.md",
        "README.md",
      ]) {
        cpSync(resolve(name), join(root, name), { recursive: true });
      }
      execFileSync("npm", ["ci", "--omit=dev", "--no-audit", "--no-fund"], { cwd: root });
      for (const name of ["class-variance-authority", "clsx", "tailwind-merge"]) {
        expect(existsSync(join(root, "node_modules", name, "package.json")), name).toBe(true);
      }
      execFileSync(resolve("node_modules/.bin/bb"), ["plugin", "build", "."], { cwd: root });
      const { registered } = await registerBuiltinProviders({
        providersDirectory: directory,
        pluginRoot: root,
        version,
      });
      approvals.add(registered[0]!.approval);
      expect((await host.probe(registered[0]!.id)).provider.version).toBe(version);
    } finally {
      await host.dispose();
      rmSync(root, { recursive: true, force: true });
    }
  },
  120000,
);

it("documents the available Rust sessions and the lab prerequisite", () => {
  for (const name of ["README.md", "PLUGIN_OVERVIEW.md", "skills/oxi-redline/SKILL.md"]) {
    const doc = readFileSync(name, "utf8");
    for (const command of [
      "hello --stdio",
      "serve --stdio",
      "tls_probe",
      "ownership_verify",
      "self-test",
      "lab-loopback",
    ]) {
      expect(doc.includes(command), name + " " + command).toBe(true);
    }
    if (name === "PLUGIN_OVERVIEW.md") expect(doc.length).toBeLessThanOrEqual(4000);
  }
  expect(readFileSync("README.md", "utf8")).toContain("--example lab-engine --features lab-loopback");
});
