// Regression tests for the wave 2 security review: R14, R15, R17 and R18.
import { describe, expect, it } from "vitest";
import { sanitizeBeforeHash } from "../../contracts/index";
import { auditDockerCompose, auditJsBundle, auditNginxConfig, type ConfigAuditResult } from "./index";

const OPTS = { runId: "run_00000000wav2", asset: "app.example.invalid", capturedAt: "2026-01-15T10:00:00Z" };
const status = (result: ConfigAuditResult) => result.coverage[0]!.status;
const classes = (result: ConfigAuditResult) => result.findings.map((finding) => finding.attack_class);

const compose = (body: string) => auditDockerCompose("docker-compose.yml", `services:\n  db:\n    image: x\n${body}`, OPTS);

describe("R14: a wide port range is checked without expanding it", () => {
  it.each(["1000-9999:1000-9999", "1-65535:1-65535", "20000-30000:1000-9999"])("flags %s", (range) => {
    const result = compose(`    ports:\n      - "${range}"\n`);
    expect(status(result)).toBe("fail");
    expect(classes(result)).toEqual(["config/docker-port-ufw-bypass"]);
  });

  it("passes a wide range with no sensitive port", () => {
    expect(status(compose('    ports:\n      - "30000-39999:30000-39999"\n'))).toBe("pass");
  });

  it.each(["9999-1000:9999-1000", "80:web", "70000-80000:70000-80000"])("does not pass the unreadable %s", (value) => {
    expect(status(compose(`    ports:\n      - "${value}"\n`))).toBe("no_data");
  });

  it("flags a wide range in long syntax", () => {
    expect(status(compose("    ports:\n      - target: 1000-9999\n        published: 1000-9999\n"))).toBe("fail");
  });
});

describe("R17: every YAML spelling of privileged is read", () => {
  it.each(["true", "True", "yes", "YES", "on", "y", '"yes"'])("fails %s", (value) => {
    const result = compose(`    privileged: ${value}\n`);
    expect(status(result)).toBe("fail");
    expect(classes(result)).toEqual(["config/docker-privileged-container"]);
  });

  it.each(["false", "no", "off", "n"])("passes %s", (value) => {
    expect(status(compose(`    privileged: ${value}\n`))).toBe("pass");
  });

  it.each(["1", "enabled", "!!bool true", "~", "${FLAG}"])("does not pass %s", (value) => {
    expect(status(compose(`    privileged: ${value}\n`))).toBe("no_data");
  });

  it("reads the flow mapping form", () => {
    const result = auditDockerCompose("docker-compose.yml", "services:\n  db: {image: x, privileged: yes}\n", OPTS);
    expect(status(result)).toBe("fail");
    const odd = auditDockerCompose("docker-compose.yml", "services:\n  db: {image: x, privileged: maybe}\n", OPTS);
    expect(status(odd)).toBe("no_data");
  });
});

describe("R18: a regex location never passes unread", () => {
  const nginx = (location: string, body = "proxy_pass http://app;") =>
    auditNginxConfig(
      "nginx.conf",
      `server {\n  add_header X-Content-Type-Options "nosniff" always;\n  location ${location} {\n    ${body}\n  }\n}\n`,
      OPTS,
    );

  it.each([
    "~ ^/(auth|login)",
    "~* ^/(?:api/)?(auth|login)/?$",
    "~ ^/v1/(otp|token)$",
  ])("flags the missing rate limit of %s", (location) => {
    const result = nginx(location);
    expect(classes(result)).toContain("config/missing-rate-limit");
    expect(status(result)).toBe("fail");
  });

  it("flags docs behind an alternation", () => {
    expect(classes(nginx("~ ^/(docs|redoc)$"))).toContain("config/exposed-api-docs");
  });

  it.each(["~ ^/api/.*", "~ /[a-z]+/session", "~ admin", "~ ^/v[0-9]+/items", "~ \\.php$"])(
    "does not pass the unread %s",
    (location) => {
      expect(status(nginx(location))).toBe("no_data");
    },
  );

  it("still flags an unread regex that names a sensitive route", () => {
    expect(status(nginx("~ ^/v[0-9]+/login"))).toBe("fail");
  });

  describe("a static suffix on one branch of a regex says nothing about the others", () => {
    const files = (location: string) => nginx(location, "expires 30d;");

    it.each(["~ ^/docs/|\\.css$", "~ ^/docs|\\.css$", "~* \\.css$|^/redoc$"])("keeps the docs finding of %s", (location) => {
      const result = files(location);
      expect(classes(result)).toContain("config/exposed-api-docs");
      expect(status(result)).toBe("fail");
    });

    it.each(["~ ^/api/|\\.css$", "~ \\.css$|^/files", "~ (\\.js)$|x"])("does not pass %s", (location) => {
      expect(status(files(location))).toBe("no_data");
    });

    it.each(["~ \\.css$|\\.js$", "~* \\.(png|jpg)$|\\.(css|js)$", "~ ^/a(b|c)/.*\\.css$"])(
      "passes %s, where every branch is static",
      (location) => {
        expect(status(files(location))).toBe("pass");
      },
    );
  });

  it("reads a modifier written without a space", () => {
    expect(classes(nginx("~^/(auth|login)"))).toContain("config/missing-rate-limit");
  });

  it.each([
    ["an enumerable harmless regex", "~ ^/(static|assets)/", "proxy_pass http://app;"],
    ["a static file suffix", "~* \\.(png|jpg|css|js)$", "expires 30d;"],
    ["an unread regex that is restricted", "~ ^/api/.*", "deny all;"],
  ])("passes %s", (_name, location, body) => {
    expect(status(nginx(location, body))).toBe("pass");
  });
});

describe("R15: a PGP private key block is a private key", () => {
  // Assembled in parts per the repository hygiene policy.
  const begin = ["-----BEGIN PGP", "PRIVATE KEY BLOCK-----"].join(" ");
  const end = ["-----END PGP", "PRIVATE KEY BLOCK-----"].join(" ");
  const body = ["SYNTHETICPGPBODY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"].join("");
  const block = `${begin}\n\n${body}\n=Ab1d\n${end}`;

  it("is redacted before hashing, and only the block is", () => {
    expect(sanitizeBeforeHash(`before\n${block}\nafter`)).toBe("before\n[REDACTED:private-key]\nafter");
  });

  it("is a finding in a JavaScript bundle and never reaches the record", () => {
    const result = auditJsBundle("public/app.js", `const k = \`\n${block}\n\`;\n`, OPTS);
    expect(status(result)).toBe("fail");
    expect(result.findings).toHaveLength(1);
    expect(JSON.stringify(result)).not.toContain(body);
  });
});
