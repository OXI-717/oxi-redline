import { describe, expect, it } from "vitest";
import { validateContract } from "../../contracts/index";
import { auditDockerCompose, auditNginxConfig, runConfigAudit, type ConfigAuditResult } from "./index";

const OPTS = { runId: "run_00000000rule", asset: "app.example.invalid", capturedAt: "2026-01-15T10:00:00Z" };
const status = (result: ConfigAuditResult) => result.coverage[0]!.status;
const classes = (result: ConfigAuditResult) => result.findings.map((finding) => finding.attack_class);
const valid = (result: ConfigAuditResult) => {
  for (const finding of result.findings) expect(validateContract("finding", finding).ok).toBe(true);
  for (const record of result.evidence) expect(validateContract("evidence-record", record).ok).toBe(true);
  expect(validateContract("coverage-ledger", result.coverage[0]!).ok).toBe(true);
};

const nginx = (body: string) =>
  auditNginxConfig(
    "nginx.conf",
    `server {
  listen 443 ssl;
  server_name app.example.invalid;
  add_header Strict-Transport-Security "max-age=63072000" always;
  add_header X-Content-Type-Options nosniff always;
  ${body}
}
`,
    OPTS,
  );

describe.each([
  [
    "config/nginx-autoindex",
    "medium",
    ["autoindex on;", "location /files { autoindex ON; }"],
    ["autoindex off;", "# autoindex on;"],
  ],
  [
    "config/nginx-weak-tls",
    "high",
    [
      "ssl_protocols SSLv2;",
      "ssl_protocols SSLv3 TLSv1.2;",
      "ssl_protocols TLSv1 TLSv1.2;",
      "ssl_protocols TLSv1.2 tlsv1.1;",
    ],
    ["ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;"],
  ],
  [
    "config/nginx-untrusted-xff",
    "medium",
    [
      "proxy_set_header X-Forwarded-For $http_x_forwarded_for;",
      'location /a { proxy_set_header x-forwarded-for "$HTTP_X_Forwarded_For"; }',
      'proxy_set_header X-Forwarded-For "${http_x_forwarded_for}";',
    ],
    [
      "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
      "proxy_set_header X-Forwarded-For $remote_addr;",
      "proxy_set_header X-Original-For $http_x_forwarded_for;",
    ],
  ],
] as const)("%s", (attackClass, severity, bad, good) => {
  it.each(bad)("flags %s", (body) => {
    const result = nginx(body);
    expect(classes(result)).toEqual([attackClass]);
    expect(result.findings[0]!.severity).toBe(severity);
    expect(status(result)).toBe("fail");
    valid(result);
  });

  it.each(good)("passes %s", (body) => {
    const result = nginx(body);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("pass");
  });
});

const compose = (body: string) => auditDockerCompose("compose.yaml", `services:\n  app:\n    image: x\n${body}`, OPTS);

describe("config/compose-dangerous-cap", () => {
  it.each([
    ["a block list", "    cap_add:\n      - SYS_ADMIN\n"],
    ["a list at the property indent", "    cap_add:\n    - net_admin\n"],
    ["a prefixed name", "    cap_add:\n      - CAP_SYS_PTRACE\n"],
    ["a quoted prefixed name", '    cap_add: ["cap_sys_module"]\n'],
    ["an inline list", "    cap_add: [DAC_OVERRIDE]\n"],
    ["a multiline list", "    cap_add: [\n      ALL\n    ]\n"],
    ["a default", "    cap_add:\n      - ${CAP:-SYS_ADMIN}\n"],
  ])("flags %s", (_name, body) => {
    const result = compose(body);
    expect(classes(result)).toEqual(["config/compose-dangerous-cap"]);
    expect(result.findings[0]!.severity).toBe("high");
    expect(status(result)).toBe("fail");
    valid(result);
  });

  it("flags a flow service and every dangerous capability", () => {
    const flow = auditDockerCompose("compose.yaml", "services:\n  app: {cap_add: [SYS_ADMIN, NET_ADMIN]}\n", OPTS);
    expect(classes(flow)).toEqual(["config/compose-dangerous-cap", "config/compose-dangerous-cap"]);
    expect(new Set(flow.findings.map((finding) => finding.finding_id)).size).toBe(2);
  });

  it.each([
    ["a harmless capability", "    cap_add: [NET_BIND_SERVICE]\n"],
    ["cap_drop", "    cap_drop: [ALL]\n"],
    ["a key under labels", "    labels:\n      cap_add: SYS_ADMIN\n"],
    ["a list under environment", "    environment:\n      cap_add:\n        - SYS_ADMIN\n"],
    ["a commented item", "    cap_add:\n      - CHOWN # - SYS_ADMIN\n"],
  ])("passes %s", (_name, body) => {
    const result = compose(body);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("pass");
  });

  it.each([
    ["a variable", "    cap_add:\n      - $CAP\n"],
    ["an alias value", "    cap_add: *caps\n"],
    ["an alias item", "    cap_add:\n      - *cap\n"],
    ["an unterminated list", "    cap_add: [CHOWN,\n"],
  ])("is no_data for %s", (_name, body) => {
    const result = compose(body);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("no_data");
  });
});

describe("config/compose-hardcoded-secret", () => {
  // Invented values with no provider format, so only this rule can hide them.
  const VALUE = "Plain-Demo-Value-41";

  it.each([
    ["a map", `    environment:\n      DB_PASSWORD: ${VALUE}\n`],
    ["a quoted map value", `    environment:\n      APP_SECRET: "${VALUE}"\n`],
    ["a list", `    environment:\n      - API_TOKEN=${VALUE}\n`],
    ["a quoted list item", `    environment:\n    - "SERVICE_API_KEY=${VALUE}"\n`],
    ["an inline map", `    environment: {PRIVATE_KEY: ${VALUE}}\n`],
    ["an inline list", `    environment: ["DB_PASSWORD=${VALUE}"]\n`],
    ["a multiline list", `    environment: [\n      "DB_PASSWORD=${VALUE}"\n    ]\n`],
    ["a block scalar", `    environment:\n      PRIVATE_KEY: |\n        ${VALUE}\n`],
    ["a value on the next line", `    environment:\n      DB_PASSWORD:\n        ${VALUE}\n`],
    ["an escaped dollar", `    environment:\n      DB_PASSWORD: ${VALUE}$$x\n`],
  ])("flags and redacts %s", (_name, body) => {
    const result = compose(body);
    expect(classes(result)).toEqual(["config/compose-hardcoded-secret"]);
    expect(result.findings[0]!.severity).toBe("high");
    expect(status(result)).toBe("fail");
    expect(JSON.stringify(result)).not.toContain(VALUE);
    expect(result.evidence[0]!.verbatim_slice).toContain("[REDACTED:secret]");
    valid(result);
  });

  it("redacts a flow service", () => {
    const result = auditDockerCompose(
      "compose.yaml",
      `services:\n  app: {environment: {DB_PASSWORD: ${VALUE}}}\n`,
      OPTS,
    );
    expect(classes(result)).toEqual(["config/compose-hardcoded-secret"]);
    expect(JSON.stringify(result)).not.toContain(VALUE);
  });

  it("keeps the value out of the evidence of neighbouring findings and repeated uses", () => {
    const result = compose(
      `    privileged: true\n    environment:\n      DB_PASSWORD: ${VALUE}\n    command: run --pw ${VALUE}\n    network_mode: host\n`,
    );
    expect(classes(result).sort()).toEqual([
      "config/compose-hardcoded-secret",
      "config/docker-network-mode-host",
      "config/docker-privileged-container",
    ]);
    expect(JSON.stringify(result)).not.toContain(VALUE);
  });

  it.each([
    ["a variable", "DB_PASSWORD: ${DB_PASSWORD}"],
    ["a bare variable", "DB_PASSWORD: $DB_PASSWORD"],
    ["a required variable", "DB_PASSWORD: ${DB_PASSWORD:?set it}"],
    ["an empty default", "DB_PASSWORD: ${DB_PASSWORD:-}"],
    ["a secrets file", "DB_PASSWORD_FILE: /run/secrets/db_pass"],
    ["a secrets path", "DB_PASSWORD: /run/secrets/db_pass"],
    ["an empty value", 'DB_PASSWORD: ""'],
    ["no value", "DB_PASSWORD:"],
    ["a null", "DB_PASSWORD: null"],
    ["a boolean", 'ALLOW_EMPTY_PASSWORD: "no"'],
    ["a lifetime", "TOKEN_TTL: 3600"],
    ["a URL", "TOKEN_URL: https://id.example.invalid/token"],
    ["a host", "DB_HOST: postgres"],
    ["a port", "PORT: 8080"],
    ["a mode", "NODE_ENV: production"],
  ])("passes %s", (_name, line) => {
    const result = compose(`    environment:\n      ${line}\n`);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("pass");
  });

  it.each([
    ["a pass-through name", "    environment:\n      - DB_PASSWORD\n"],
    ["an empty list value", "    environment:\n      - DB_PASSWORD=\n"],
    ["a comment", "    # DB_PASSWORD=changeme\n    environment:\n      A: b # TOKEN: changeme\n"],
    ["labels", `    labels:\n      DB_PASSWORD: ${VALUE}\n`],
  ])("passes %s", (_name, body) => {
    const result = compose(body);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("pass");
  });

  it.each([
    ["a literal default of a secret", `    environment:\n      DB_PASSWORD: \${DB_PASSWORD:-${VALUE}}\n`],
    ["an alias of the block", "    environment: *env\n"],
    ["an alias value", "    environment:\n      DB_PASSWORD: *secret\n"],
    ["an alias item", "    environment:\n      - *entry\n"],
  ])("is no_data for %s", (_name, body) => {
    const result = compose(`    privileged: false\n${body}`);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("no_data");
    expect(JSON.stringify(result)).not.toContain(VALUE);
  });
});

describe("secret values the line reader must not cut short", () => {
  const VALUE = "Plain-Demo-Value-41";
  const TAIL = "#SensitiveSuffix42";
  const NEIGHBOUR = "    network_mode: host\n";

  it.each([
    ["a block scalar with a # line", `    environment:\n      DB_PASSWORD: |\n        ${VALUE}\n        ${TAIL}\n`],
    ["a # line after a blank one", `    environment:\n      DB_PASSWORD: |-\n        ${VALUE}\n\n        ${TAIL}\n`],
    ["a scalar that starts with #", `    environment:\n      DB_PASSWORD: >\n        ${TAIL}\n        ${VALUE}\n`],
    ["an indicator on the next line", `    environment:\n      DB_PASSWORD:\n        |\n        ${VALUE}\n        ${TAIL}\n`],
    ["a tagged block scalar", `    environment:\n      DB_PASSWORD: !!str |\n        ${VALUE}\n        ${TAIL}\n`],
    ["a list block scalar", `    environment:\n      - |-\n        DB_PASSWORD=${VALUE}\n        ${TAIL}\n`],
    ["a quoted value over two lines", `    environment:\n      DB_PASSWORD: "${VALUE}\n        ${TAIL}"\n`],
    ["a quoted list item over two lines", `    environment:\n      - "DB_PASSWORD=${VALUE}\n        ${TAIL}"\n`],
  ])("redacts all of %s", (_name, body) => {
    const result = compose(`${body}${NEIGHBOUR}`);
    expect(classes(result)).toContain("config/compose-hardcoded-secret");
    expect(classes(result)).toContain("config/docker-network-mode-host");
    for (const secret of [VALUE, TAIL.slice(1)]) expect(JSON.stringify(result)).not.toContain(secret);
    valid(result);
  });

  it("hides a flow value cut by a # line, which it cannot read", () => {
    const result = compose(`    environment: {DB_PASSWORD: "${VALUE}\n      ${TAIL}"}\n${NEIGHBOUR}`);
    expect(status(result)).toBe("fail");
    expect(result.coverage[0]!.reason).toContain("not fully checked");
    for (const secret of [VALUE, TAIL.slice(1)]) expect(JSON.stringify(result)).not.toContain(secret);
  });

  it("still reads the property after a block scalar", () => {
    const result = compose(`    environment:\n      DB_PASSWORD: |\n        ${VALUE}\n      # note\n      API_TOKEN: ${VALUE}-2\n`);
    expect(classes(result)).toEqual(["config/compose-hardcoded-secret", "config/compose-hardcoded-secret"]);
    expect(JSON.stringify(result)).not.toContain(VALUE);
  });

  it.each([
    ["single quotes", "DB_PASSWORD: 'Plain$word'", "Plain$word"],
    ["double quotes", 'DB_PASSWORD: "Plain$word"', "Plain$word"],
    ["no quotes", "DB_PASSWORD: Plain$word", "Plain$word"],
    ["text after a reference", "DB_PASSWORD: ${PREFIX}Tail-Demo", "${PREFIX}Tail-Demo"],
    ["text after a dollar pair", "DB_PASSWORD: 'Demo$$word'", "Demo$$word"],
  ])("flags literal text next to a dollar in %s", (_name, line, secret) => {
    const result = compose(`    environment:\n      ${line}\n${NEIGHBOUR}`);
    expect(classes(result).sort()).toEqual(["config/compose-hardcoded-secret", "config/docker-network-mode-host"]);
    expect(JSON.stringify(result)).not.toContain(secret);
  });

  it.each([
    "DB_PASSWORD: ${DB_PASSWORD}",
    "DB_PASSWORD: $DB_PASSWORD",
    "DB_PASSWORD: '${DB_PASSWORD}'",
    'DB_PASSWORD: "$DB_PASSWORD"',
    "DB_PASSWORD: ${FIRST}${SECOND}",
    "DB_PASSWORD: ${FIRST:-${SECOND}}",
  ])("passes the reference %s", (line) => {
    const result = compose(`    environment:\n      ${line}\n`);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("pass");
  });

  it.each([
    ["a single-quoted bare name", "DB_PASSWORD: '$word'"],
    ["a single-quoted list item", "- 'DB_PASSWORD=$word'"],
    ["a nested literal default", "DB_PASSWORD: ${FIRST:-x${SECOND}}"],
    ["a literal replacement", "DB_PASSWORD: ${FIRST:+Demo-Value}"],
  ])("is no_data for %s", (_name, line) => {
    const result = compose(`    environment:\n      ${line}\n`);
    expect(result.findings).toEqual([]);
    expect(status(result)).toBe("no_data");
  });
});

it("reports the new findings of several files with one coverage entry each", () => {
  const result = runConfigAudit(
    [
      { path: "nginx.conf", content: "server {\n  listen 80;\n  autoindex on;\n  autoindex on;\n}\n" },
      { path: "compose.yaml", content: "services:\n  a:\n    cap_add: [ALL, ALL]\n" },
    ],
    OPTS,
  );
  expect(result.coverage.map((entry) => entry.status)).toEqual(["fail", "fail"]);
  expect(classes(result).filter((name) => name === "config/compose-dangerous-cap")).toHaveLength(1);
  expect(classes(result).filter((name) => name === "config/nginx-autoindex")).toHaveLength(2);
});
