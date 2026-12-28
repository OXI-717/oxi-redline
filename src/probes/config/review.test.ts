import { describe, expect, it } from "vitest";
import { sanitizeBeforeHash } from "../../contracts/index";
import {
  auditDockerCompose,
  auditDockerUserRules,
  auditJsBundle,
  auditNginxConfig,
  type ConfigAuditResult,
} from "./index";
import { sanitizePreservingLines } from "./redact";

const OPTS = { runId: "run_00000000cfg2", asset: "app.example.invalid", capturedAt: "2026-12-28T12:00:00Z" };
// Synthetic PEM markers, assembled in parts per repository hygiene policy.
const BEGIN = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
const END = ["-----END", "PRIVATE KEY-----"].join(" ");
const KEY_BODY = ["SYNTHETICKEYBODY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAA"].join("");
const KEY_TAIL = ["SYNTHETICKEYTAIL", "BBBBBBBBBBBBBBBBBBBBBBBBBBBB"].join("");
const PEM = `${BEGIN}\n${KEY_BODY}\n${KEY_TAIL}\n${END}`;

const statuses = (result: ConfigAuditResult) => result.coverage.map((entry) => entry.status);
const noKeyMaterial = (result: ConfigAuditResult) => {
  const stored = JSON.stringify(result);
  expect(stored).not.toContain(KEY_BODY);
  expect(stored).not.toContain(KEY_TAIL);
};

describe("F1: multi-line private keys never reach evidence", () => {
  it("redacts the whole key block of a JS bundle and keeps line numbers", () => {
    const result = auditJsBundle("public/app.js", `const k = \`\n${PEM}\n\`;\nconst after = 1;`, OPTS);
    expect(result.findings.map((f) => f.location)).toEqual(["public/app.js:2"]);
    expect(result.findings[0]!.severity).toBe("critical");
    noKeyMaterial(result);
  });

  it("redacts key lines when the excerpt window starts inside the key", () => {
    const compose = `services:\n  db:\n    environment:\n      KEY: |\n        ${BEGIN}\n        ${KEY_BODY}\n        ${KEY_TAIL}\n        ${END}\n    ports:\n      - "5432:5432"\n`;
    const result = auditDockerCompose("docker-compose.yml", compose, OPTS);
    expect(result.findings).toHaveLength(1);
    noKeyMaterial(result);

    const nginx = `server {\n  set $key "${PEM}";\n  location /docs { proxy_pass http://app; }\n}\n`;
    const audited = auditNginxConfig("nginx.conf", nginx, OPTS);
    expect(audited.findings.length).toBeGreaterThan(0);
    noKeyMaterial(audited);
  });

  it("keeps the line count and matches the canonical sanitizer on single lines", () => {
    const text = `a\n${PEM}\nz`;
    expect(sanitizePreservingLines(text).split("\n")).toHaveLength(text.split("\n").length);
    for (const line of [`password=${"hunter2" + "hunter2"}`, "Authorization: Bearer abcdefghij123456", "plain text"]) {
      expect(sanitizePreservingLines(line)).toBe(sanitizeBeforeHash(line));
    }
  });
});

describe("F8: ordinary minified code is not an embedded secret", () => {
  it.each([
    "const a={password:e,remember:t};",
    "this.token=null;",
    "var s={apiKey:config.apiKey};",
    "headers.token=getToken();",
    'const x={csrfToken:""};',
    "e.password=t.target.value;",
    'o={tokenType:"Bearer",passwordField:"current-password",name:"password"};',
    'const k={tokenKey:"auth_token_v2",tokenHeader:"X-CSRF-Token",tokenUrl:"https://example.com/oauth2/token"};',
    'i.type="password";i.autocomplete="new-password";s.secretError="Invalid password";',
    'const pem=s.replace("' + BEGIN + '","");',
    ["el.className=\"sk", "circle-fading-dot-before-animation\";"].join("-"),
  ])("stays clean: %s", (line) => {
    const result = auditJsBundle("dist/main.js", line, OPTS);
    expect(result.findings).toEqual([]);
    expect(statuses(result)).toEqual(["pass"]);
  });

  const password = ["Sup3r", "-s3cret!", "Pa55"].join("");
  const apiKey = ["a8Fk2LmQ", "9xZ4bN7t", "R1wY"].join("");
  it.each([
    ["password literal", `const c={password:"${password}"};`, password],
    ["assigned api key", `t.apiKey="${apiKey}";`, apiKey],
    ["compared in client code", `if(e.password==="${password}")go();`, password],
    ["escaped source map", `{"sourcesContent":["const apiKey = \\"${apiKey}\\";"]}`, apiKey],
    ["authorization header", `h={authorization:"Bearer ${apiKey}"};`, apiKey],
    ["connection string", `u="postgres://svc:${password}@db.example.invalid/x";`, password],
  ])("still reports a %s and redacts it", (_name, line, secret) => {
    const result = auditJsBundle("dist/main.js", line, OPTS);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(statuses(result)).toEqual(["fail"]);
    expect(JSON.stringify(result)).not.toContain(secret);
  });
});

describe("F3: DOCKER-USER follows chain order", () => {
  const audit = (rules: string) => auditDockerUserRules("fw/docker-user.rules", rules, OPTS);
  const drop = "-A DOCKER-USER -i eth0 -j DROP\n";

  it.each([
    ["unconditional accept first", `-A DOCKER-USER -j ACCEPT\n${drop}`],
    ["interface accept first", `-A DOCKER-USER -i eth0 -j ACCEPT\n${drop}`],
    ["inserted accept", `${drop}-I DOCKER-USER -j ACCEPT\n`],
    ["inserted accept at position one", `${drop}-I DOCKER-USER 1 -j ACCEPT\n`],
    ["inserted through the iptables command", `${drop}iptables -I DOCKER-USER -j ACCEPT\n`],
    ["goto", `-A DOCKER-USER -g OPEN\n${drop}`],
    ["match-all source", `-A DOCKER-USER -s 0.0.0.0/0 -j ACCEPT\n${drop}`],
    ["comment naming podman", `# not used with podman\n-A DOCKER-USER -j ACCEPT\n`],
    ["comment option naming rootless", `-A DOCKER-USER -m comment --comment "not rootless" -j ACCEPT\n`],
    ["negated internal interface accept", `-A DOCKER-USER ! -i docker0 -j ACCEPT\n${drop}`],
  ])("fails on %s", (_name, rules) => {
    const result = audit(`-N DOCKER-USER\n${rules}`);
    expect(result.coverage[0]!.status).toBe("fail");
    expect(result.findings).toHaveLength(1);
  });

  it.each([
    ["a jump to an unexamined chain", `-A DOCKER-USER -j OPEN\n-A OPEN -j ACCEPT\n${drop}`],
    ["a negated source accept", `-A DOCKER-USER ! -s 10.0.0.0/8 -j ACCEPT\n${drop}`],
    ["a flush command", `${drop}-F DOCKER-USER\n`],
    ["an insert past the end", `${drop}-I DOCKER-USER 9 -j ACCEPT\n`],
  ])("is no_data after %s", (_name, rules) => {
    const result = audit(`-N DOCKER-USER\n${rules}`);
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.findings).toEqual([]);
  });

  it("passes a hardened chain, including an internal accept and an inserted established rule", () => {
    const result = audit(
      `-N DOCKER-USER\n-A DOCKER-USER -i docker0 -j ACCEPT\n${drop}-I DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n-A DOCKER-USER -j RETURN\n`,
    );
    expect(result.coverage[0]!.status).toBe("pass");
    expect(result.findings).toEqual([]);
  });

  it("records IPv6 as no_data and never lets an ip6 table satisfy IPv4", () => {
    const hardened = audit(`-N DOCKER-USER\n${drop}`);
    expect(hardened.coverage.map((c) => [c.coverage_ref, c.status])).toEqual([
      ["file:fw/docker-user.rules", "pass"],
      ["file:fw/docker-user.rules#ipv6", "no_data"],
    ]);
    const nft = audit(
      "table ip filter {\n chain DOCKER-USER {\n  accept\n }\n}\ntable ip6 filter {\n chain DOCKER-USER {\n  drop\n }\n}\n",
    );
    expect(nft.coverage[0]!.status).toBe("fail");
  });

  it("applies an nftables drop policy after the rules and treats jumps as unexamined", () => {
    const policy = audit("chain DOCKER-USER {\n  type filter hook forward priority 0; policy drop;\n  accept\n}\n");
    expect(policy.coverage[0]!.status).toBe("fail");
    const jump = audit("chain DOCKER-USER {\n  jump OPEN\n  drop\n}\n");
    expect(jump.coverage[0]!.status).toBe("no_data");
  });

  it("still reports a runtime without a DOCKER-USER chain as not_supported", () => {
    for (const content of ["runtime podman\n", "runtime rootless-docker\n-A DOCKER-USER -j ACCEPT\n"]) {
      expect(audit(content).coverage.map((c) => c.status)).toEqual(["not_supported"]);
    }
  });
});

describe("F7: compose constructs that cannot be resolved are never a silent pass", () => {
  const audit = (yaml: string) => auditDockerCompose("docker-compose.yml", yaml, OPTS);
  const db = (ports: string) => `services:\n  db:\n    image: postgres:16\n    ports:\n      - ${ports}\n`;

  it("substitutes interpolation defaults", () => {
    for (const port of ['"${DB_BIND:-0.0.0.0}:5432:5432"', '"${DB_PORT:-5432}:5432"', '"${DB_BIND-${ALT:-0.0.0.0}}:5432:5432"']) {
      const result = audit(db(port));
      expect(result.findings.map((f) => f.attack_class), port).toContain("config/docker-port-ufw-bypass");
    }
  });

  const service = (body: string) => `services:\n  web:\n    image: nginx:1.27\n${body}`;

  it.each([
    ["a loopback default in a port", db('"${DB_BIND:-127.0.0.1}:5432:5432"')],
    ["a default without a colon", db('"${DB_BIND-127.0.0.1}:5432:5432"')],
    ["an inline port list", service('    ports: ["${BIND:-127.0.0.1}:8080:80"]\n')],
    ["a multiline port list", service('    ports: [\n      "${BIND:-127.0.0.1}:8080:80"\n    ]\n')],
    ["a long port", service('    ports:\n      - target: 80\n        published: "8080"\n        host_ip: ${BIND:-127.0.0.1}\n')],
    ["a flow service", 'services:\n  web: {ports: ["${BIND:-127.0.0.1}:8080:80"]}\n'],
    ["privileged", service("    privileged: ${PRIV:-false}\n")],
    ["network_mode", service("    network_mode: ${NET:-bridge}\n")],
    ["a volume", service("    volumes:\n      - ${DATA:-./data}:/data\n")],
    ["cap_add", service("    cap_add:\n      - ${CAP:-CHOWN}\n")],
    ["cap_add without a default", service("    cap_add: [\"${CAP}\"]\n")],
    ["security_opt", service("    security_opt:\n    - ${OPT:-no-new-privileges:true}\n")],
  ])("is no_data, never pass, for a variable in %s", (_name, yaml) => {
    const result = audit(yaml);
    expect(result.findings).toEqual([]);
    expect(statuses(result)).toEqual(["no_data"]);
    expect(result.coverage[0]!.reason).toContain("deployment value");
  });

  it.each([
    ["a wildcard default in a port", db('"${DB_BIND:-0.0.0.0}:5432:5432"')],
    ["privileged by default", service("    privileged: ${PRIV:-true}\n")],
    ["host networking by default", service("    network_mode: ${NET:-host}\n")],
    ["a literal finding next to a safe default", service("    privileged: true\n    network_mode: ${NET:-bridge}\n")],
  ])("stays fail for %s", (_name, yaml) => {
    expect(statuses(audit(yaml))).toEqual(["fail"]);
  });

  it.each([
    ["an unresolved port variable", db('"${DB_BIND}:5432:5432"')],
    ["a required port variable", db('"${DB_BIND:?set it}:5432:5432"')],
    ["a bare variable", db('"$DB_PORT:5432"')],
    ["an unresolved network mode", "services:\n  db:\n    network_mode: ${NET}\n"],
    ["extends", "services:\n  db:\n    extends:\n      file: base.yml\n      service: db\n"],
    ["a flow extends", "services:\n  db: {extends: {file: base.yml, service: db}}\n"],
    ["include before services", "include:\n  - base.yml\nservices:\n  web:\n    image: nginx:1.27\n"],
    ["include after services", "services:\n  web:\n    image: nginx:1.27\ninclude:\n  - base.yml\n"],
  ])("is no_data for %s", (_name, yaml) => {
    expect(statuses(audit(yaml))).toEqual(["no_data"]);
  });

  it.each([
    ["network_mode in a block scalar", service("    network_mode: >-\n      ${NET:-}\n")],
    ["privileged in a block scalar", service("    privileged: >-\n      ${PRIV:-}\n")],
    ["cap_add on its own line", service("    cap_add:\n      ${CAP:-}\n")],
    ["a multiline port list", service('    ports: [\n      ${P:-}\n    ]\n')],
  ])("is no_data for an empty default in %s", (_name, yaml) => {
    const result = audit(yaml);
    expect(statuses(result)).toEqual(["no_data"]);
    expect(result.coverage[0]!.reason).toContain("deployment value");
  });

  it.each([
    ["a folded network_mode", service("    network_mode: >-\n      host\n")],
    ["a privileged value on the next line", service("    privileged:\n      true\n")],
  ])("is no_data for %s", (_name, yaml) => {
    expect(statuses(audit(yaml))).toEqual(["no_data"]);
  });

  it.each([
    ["an unknown network mode", service("    privileged: true\n    network_mode: $NET\n")],
    ["an unknown volume source", service('    privileged: ${PRIV:-true}\n    volumes: ["${DATA}:/data"]\n')],
    ["an include", `include:\n  - base.yml\n${service("    privileged: true\n")}`],
    ["a long port with a variable host port", "services:\n  db:\n    ports:\n      - target: 5432\n        published: ${P}\n"],
    ["a short port with a variable host port", db('"0.0.0.0:${P}:5432"')],
  ])("keeps a confirmed finding as fail next to %s", (_name, yaml) => {
    const result = audit(yaml);
    expect(statuses(result)).toEqual(["fail"]);
    expect(result.coverage[0]!.reason).toMatch(/^detected \d+ /);
  });

  it.each([
    ["the whole host part", db('"$BIND:5432"')],
    ["the container port", db('"5432:${TARGET}"')],
    ["the long target", "services:\n  db:\n    ports:\n      - published: 5432\n        target: ${T}\n"],
  ])("does not confirm a finding when a variable decides %s", (_name, yaml) => {
    expect(statuses(audit(yaml))).toEqual(["no_data"]);
  });

  it("does not read a nested key as a service property next to an unknown one", () => {
    const result = audit(service('    network_mode: $NET\n    environment:\n      privileged: "true"\n'));
    expect(result.findings).toEqual([]);
    expect(statuses(result)).toEqual(["no_data"]);
  });

  it.each([
    ["privileged under environment", '    environment:\n      privileged: "true"\n'],
    ["network_mode under labels", "    labels:\n      network_mode: host\n"],
    ["ports under environment", '    environment:\n      ports:\n        - "5432:5432"\n'],
    ["an inline port list under build", '    build:\n      args:\n        ports: ["5432:5432"]\n'],
    ["volumes under deploy", "    deploy:\n      volumes:\n        - /var/run/docker.sock:/var/run/docker.sock\n"],
  ])("ignores %s", (_name, body) => {
    const result = audit(service(body));
    expect(result.findings).toEqual([]);
    expect(statuses(result)).toEqual(["pass"]);
  });

  it.each([
    ["a long port", "    ports:\n      - target: 5432\n        published: 5432\n        host_ip: 0.0.0.0\n"],
    ["a long volume", "    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /sock\n"],
    [
      "a volume listed after a nested map",
      "    volumes:\n      - type: bind\n        source: ./a\n        target: /a\n        bind:\n          create_host_path: true\n      - /var/run/docker.sock:/var/run/docker.sock\n",
    ],
  ])("still reads %s", (_name, body) => {
    expect(statuses(audit(service(body)))).toEqual(["fail"]);
  });

  it("ignores escaped dollars and variables outside exposure settings", () => {
    const result = audit('services:\n  web:\n    image: nginx:${TAG}\n    environment:\n      - A=${SECRET}\n    ports:\n      - "127.0.0.1:8080:80"\n');
    expect(statuses(result)).toEqual(["pass"]);
    expect(statuses(audit("services:\n  web:\n    volumes:\n      - ./a$$b:/data\n"))).toEqual(["pass"]);
  });
});

describe("F26: nginx include and auth_basic inheritance", () => {
  const headers = [
    'add_header Strict-Transport-Security "max-age=63072000" always;',
    "add_header X-Content-Type-Options nosniff always;",
  ].join("\n");
  const server = (body: string) => `server {\n listen 443 ssl;\n server_name example.com;\n ${headers}\n ${body}\n}\n`;
  const audit = (body: string) => auditNginxConfig("nginx.conf", server(body), OPTS);

  it("is no_data for an include that was not read", () => {
    for (const body of ["include snippets/locations.conf;", "location /a { include snippets/x.conf; }"]) {
      expect(statuses(audit(body)), body).toEqual(["no_data"]);
    }
  });

  it("keeps a fail when a finding exists next to an include", () => {
    expect(statuses(audit("include x.conf;\n location /docs { proxy_pass http://app; }"))).toEqual(["fail"]);
  });

  it("takes the nearest auth_basic value", () => {
    const off = audit('auth_basic "x";\n location /docs { auth_basic off; proxy_pass http://app; }');
    expect(off.findings.map((f) => f.attack_class)).toContain("config/exposed-api-docs");
    const nested = audit('auth_basic "x";\n location /api { auth_basic off; location /api/docs { proxy_pass http://app; } }');
    expect(nested.findings.map((f) => f.attack_class)).toContain("config/exposed-api-docs");
    const restored = audit('auth_basic off;\n location /docs { auth_basic "x"; proxy_pass http://app; }');
    expect(restored.findings).toEqual([]);
  });
});
