import { describe, expect, it } from "vitest";
import { validateContract } from "../../contracts/index";
import {
  auditDockerCompose,
  auditDockerUserRules,
  auditJsBundle,
  auditNginxConfig,
  runConfigAudit,
} from "./index";

const BASE_OPTS = {
  runId: "run_00000000cfg1",
  asset: "app.example.invalid",
  capturedAt: "2026-12-28T12:00:00Z",
};

const VULNERABLE_NGINX = `
http {
  server {
    listen 443 ssl;
    server_name api.example.invalid;

    add_header Access-Control-Allow-Origin * always;
    add_header Access-Control-Allow-Credentials true always;

    location /openapi.json {
      proxy_pass http://localhost:8000;
    }

    location /docs {
      proxy_pass http://localhost:8000;
    }

    location /auth/otp {
      proxy_pass http://localhost:8000;
    }
  }
}
`;

const HARDENED_NGINX = `
http {
  limit_req_zone $binary_remote_addr zone=auth_limit:10m rate=5r/m;

  server {
    listen 80;
    server_name api.example.invalid;
    return 301 https://$host$request_uri;
  }

  server {
    listen 443 ssl;
    server_name api.example.invalid;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Access-Control-Allow-Origin "https://portal.example.invalid" always;
    add_header Access-Control-Allow-Credentials "true" always;

    location = /openapi.json {
      allow 127.0.0.1;
      allow 10.0.0.0/8;
      deny all;
      proxy_pass http://localhost:8000;
    }

    location /docs {
      return 404;
    }

    location /auth/otp {
      limit_req zone=auth_limit burst=3 nodelay;
      proxy_pass http://localhost:8000;
    }
  }
}
`;

const VULNERABLE_COMPOSE = `
services:
  postgres:
    image: postgres:16
    ports:
      - "0.0.0.0:5432:5432"
  redis:
    image: redis:7
    ports:
      - "6379:6379"
  worker:
    image: app/worker:1.0
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
`;

const HARDENED_COMPOSE = `
services:
  postgres:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
  redis:
    image: redis:7
    ports:
      - target: 6379
        published: 6379
        host_ip: 127.0.0.1
  web:
    image: app/web:1.0
    ports:
      - "443:8443"
`;

const VULNERABLE_DOCKER_USER = `
-N DOCKER-USER
-A DOCKER-USER -j RETURN
`;

const HARDENED_DOCKER_USER = `
-N DOCKER-USER
-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A DOCKER-USER -s 10.0.0.0/8 -j RETURN
-A DOCKER-USER -i eth0 -j DROP
-A DOCKER-USER -j RETURN
`;

describe("config probes", () => {
  it("flags vulnerable nginx directives with valid contract records", () => {
    const result = auditNginxConfig("deploy/nginx.conf", VULNERABLE_NGINX, BASE_OPTS);
    const classes = new Set(result.findings.map((f) => f.attack_class));

    expect(classes.has("config/cors-credentials-wildcard")).toBe(true);
    expect(classes.has("config/exposed-api-docs")).toBe(true);
    expect(classes.has("config/missing-rate-limit")).toBe(true);
    expect(classes.has("config/missing-hsts")).toBe(true);
    expect(classes.has("config/missing-security-header")).toBe(true);

    for (const finding of result.findings) {
      expect(finding.status).toBe("candidate");
      expect(finding.reproduced_by).toBeNull();
      expect(validateContract("finding", finding).ok).toBe(true);
    }
    for (const evd of result.evidence) {
      expect(validateContract("evidence-record", evd).ok).toBe(true);
    }
    for (const cov of result.coverage) {
      expect(validateContract("coverage-ledger", cov).ok).toBe(true);
    }
  });

  it("reports zero findings on a hardened nginx configuration", () => {
    const result = auditNginxConfig("deploy/nginx.conf", HARDENED_NGINX, BASE_OPTS);
    expect(result.findings).toHaveLength(0);
    expect(result.coverage).toHaveLength(1);
    expect(result.coverage[0]!.status).toBe("pass");
  });

  it("detects nginx add_header override in a child location dropping parent HSTS/nosniff", () => {
    const overridingNginx = `
server {
  listen 443 ssl;
  add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
  add_header X-Content-Type-Options "nosniff" always;

  location /api {
    add_header Cache-Control "no-store";
    proxy_pass http://localhost:8000;
  }
}
`;
    const result = auditNginxConfig("nginx.conf", overridingNginx, BASE_OPTS);
    const classes = result.findings.map((f) => f.attack_class);
    expect(classes).toContain("config/missing-hsts");
    expect(classes).toContain("config/missing-security-header");
  });

  it("flags 0.0.0.0 database ports, privileged containers, and docker.sock mounts in compose", () => {
    const result = auditDockerCompose("docker-compose.yml", VULNERABLE_COMPOSE, BASE_OPTS);
    const classes = result.findings.map((f) => f.attack_class);

    expect(classes).toContain("config/docker-port-ufw-bypass");
    expect(classes).toContain("config/docker-privileged-container");
    expect(classes).toContain("config/docker-socket-mount");
    expect(result.findings.filter((f) => f.attack_class === "config/docker-port-ufw-bypass")).toHaveLength(2);
  });

  it("reports zero findings on a hardened docker-compose configuration", () => {
    const result = auditDockerCompose("docker-compose.yml", HARDENED_COMPOSE, BASE_OPTS);
    expect(result.findings).toHaveLength(0);
    expect(result.coverage[0]!.status).toBe("pass");
  });

  it("audits DOCKER-USER rulesets and marks rootless runtimes as not_supported", () => {
    const vuln = auditDockerUserRules("firewall/docker-user.rules", VULNERABLE_DOCKER_USER, BASE_OPTS);
    expect(vuln.findings).toHaveLength(1);
    expect(vuln.findings[0]!.attack_class).toBe("config/docker-user-open-return");

    const clean = auditDockerUserRules("firewall/docker-user.rules", HARDENED_DOCKER_USER, BASE_OPTS);
    expect(clean.findings).toHaveLength(0);
    expect(clean.coverage[0]!.status).toBe("pass");

    const rootless = auditDockerUserRules("firewall/docker-user.rules", "runtime rootless-docker", BASE_OPTS);
    expect(rootless.findings).toHaveLength(0);
    expect(rootless.coverage[0]!.status).toBe("not_supported");
    expect(validateContract("coverage-ledger", rootless.coverage[0]!).ok).toBe(true);
  });

  it("detects secrets in static JS bundles and redacts raw values before storing evidence", () => {
    // Construct synthetic token-shaped inputs in parts per repository hygiene policy.
    const fakeGithub = ["ghp_", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"].join("");
    const fakeAws = ["AKIA", "0123456789ABCDEF"].join("");
    const bundle = `
const config = {
  endpoint: "https://api.example.invalid/v1",
  ghToken: "${fakeGithub}",
  awsKey: "${fakeAws}",
};
`;
    const result = auditJsBundle("dist/app.bundle.js", bundle, BASE_OPTS);
    expect(result.findings.length).toBeGreaterThanOrEqual(2);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain(fakeGithub);
    expect(serialized).not.toContain(fakeAws);
    expect(serialized).toContain("[REDACTED:token]");

    for (const evd of result.evidence) {
      expect(validateContract("evidence-record", evd).ok).toBe(true);
    }
  });

  it("reports zero findings on a clean static JS bundle and hardened full config set", () => {
    const cleanBundle = `
export const APP_CONFIG = {
  apiBase: "https://api.example.invalid/v1",
  supportEmail: "support@example.invalid",
  featureFlags: { darkMode: true },
};
`;
    const result = runConfigAudit(
      [
        { path: "deploy/nginx.conf", content: HARDENED_NGINX },
        { path: "docker-compose.yml", content: HARDENED_COMPOSE },
        { path: "firewall/docker-user.rules", content: HARDENED_DOCKER_USER },
        { path: "dist/main.js", content: cleanBundle },
      ],
      BASE_OPTS,
    );

    const highOrCritical = result.findings.filter((f) => f.severity === "high" || f.severity === "critical");
    expect(highOrCritical).toHaveLength(0);
    expect(result.findings).toHaveLength(0);
    // IPv6 firewall rules are never evaluated and are recorded as such.
    expect(result.coverage.filter((c) => c.status !== "pass").map((c) => [c.coverage_ref, c.status])).toEqual([
      ["file:firewall/docker-user.rules#ipv6", "no_data"],
    ]);
  });
});

// ---------------------------------------------------------------------------
// Track C1 review regression tests (N14): compose and DOCKER-USER constructs
// that previously produced a false `pass`.
// ---------------------------------------------------------------------------

describe("Track C1 regression: docker-compose honest parsing (N14)", () => {
  const vulnerableCompose = (yaml: string) => auditDockerCompose("docker-compose.yml", yaml, BASE_OPTS);

  it("N14: a service name carrying a YAML anchor is still a service", () => {
    const result = vulnerableCompose('services:\n  db: &db\n    ports:\n      - "5432:5432"\n  web:\n    image: x\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });

  it("N14: long-syntax ports starting with name: are parsed", () => {
    const result = vulnerableCompose('services:\n  db:\n    ports:\n      - name: pg\n        target: 5432\n        published: 5432\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });

  it("N14: flow-mapping port items are parsed", () => {
    const result = vulnerableCompose('services:\n  db:\n    ports:\n      - {target: 5432, published: 5432}\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });

  it("N14: a port range covering a sensitive port is flagged", () => {
    const result = vulnerableCompose('services:\n  db:\n    ports:\n      - "5430-5440:5430-5440"\n');
    const portFindings = result.findings.filter((f) => f.attack_class === "config/docker-port-ufw-bypass");
    expect(portFindings.length).toBeGreaterThanOrEqual(1);
    expect(portFindings[0]!.normalized_payload).toContain("5432");
  });

  it("N14: network_mode host is flagged (ports bypass ufw and port isolation)", () => {
    const result = vulnerableCompose('services:\n  db:\n    image: postgres\n    network_mode: host\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-network-mode-host")).toBe(true);
  });

  it("N14: long-syntax volume mounting docker.sock is flagged", () => {
    const result = vulnerableCompose(
      "services:\n  agent:\n    volumes:\n      - type: bind\n        source: /var/run/docker.sock\n        target: /var/run/docker.sock\n",
    );
    expect(result.findings.some((f) => f.attack_class === "config/docker-socket-mount")).toBe(true);
  });

  it("N14: anchor/alias references the parser cannot evaluate yield no_data, never pass", () => {
    const result = vulnerableCompose('x-ports: &p\n  - "5432:5432"\nservices:\n  db:\n    ports: *p\n');
    expect(result.findings).toHaveLength(0);
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("alias");
  });

  it("R2-15: a multiline inline ports array is parsed", () => {
    const result = vulnerableCompose('services:\n  db:\n    ports: [\n      "5432:5432"\n    ]\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });

  it("R2-15: a whole service as a flow mapping is parsed", () => {
    const result = vulnerableCompose('services:\n  db: {image: postgres, ports: ["5432:5432"]}\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
    expect(result.findings[0]!.normalized_payload).toContain("service=db");
  });

  it("R2-15: a service aliased to an anchor yields no_data (it may expand to anything)", () => {
    const result = vulnerableCompose('x-db: &d\n  image: postgres\n  ports:\n    - "5432:5432"\nservices:\n  db: *d\n  web:\n    image: app\n');
    expect(result.coverage[0]!.status).toBe("no_data");
    expect(result.coverage[0]!.reason).toContain("alias");
  });

  it("R2-15: an anchored list item is parsed as a port binding", () => {
    const result = vulnerableCompose('services:\n  db:\n    ports:\n      - &p "5432:5432"\n');
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });

  it("R2-15: long syntax starting with an unknown key (app_protocol) is parsed", () => {
    const result = vulnerableCompose(
      "services:\n  db:\n    ports:\n      - app_protocol: tcp\n        target: 5432\n        published: 5432\n",
    );
    expect(result.findings.some((f) => f.attack_class === "config/docker-port-ufw-bypass")).toBe(true);
  });
});

describe("Track C1 regression: DOCKER-USER broad ingress block (N14)", () => {
  const auditRules = (text: string) => auditDockerUserRules("firewall/docker-user.rules", text, BASE_OPTS);

  it("N14: a DROP scoped to one external IP does not count as blocking ingress", () => {
    const result = auditRules("-N DOCKER-USER\n-A DOCKER-USER -s 203.0.113.5/32 -j DROP\n-A DOCKER-USER -j RETURN\n");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.attack_class).toBe("config/docker-user-open-return");
    expect(result.coverage[0]!.status).toBe("fail");
  });

  it("N14: a DROP scoped to one port/protocol does not count as blocking ingress", () => {
    const result = auditRules("-N DOCKER-USER\n-A DOCKER-USER -p udp --dport 53 -j DROP\n-A DOCKER-USER -j RETURN\n");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.attack_class).toBe("config/docker-user-open-return");
  });

  it("N14: a wide DROP on the external interface still counts (hardened case stays clean)", () => {
    const result = auditRules(
      "-N DOCKER-USER\n-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n-A DOCKER-USER -s 10.0.0.0/8 -j RETURN\n-A DOCKER-USER -i eth0 -j DROP\n-A DOCKER-USER -j RETURN\n",
    );
    expect(result.findings).toHaveLength(0);
    expect(result.coverage[0]!.status).toBe("pass");
  });

  it("N14: a broad nftables drop counts while a port-scoped drop does not", () => {
    const broad = auditRules('chain DOCKER-USER {\n  ct state established,related accept\n  iifname "eth0" drop\n  return\n}\n');
    expect(broad.findings).toHaveLength(0);
    expect(broad.coverage[0]!.status).toBe("pass");

    const portScoped = auditRules("chain DOCKER-USER {\n  udp dport 53 drop\n  return\n}\n");
    expect(portScoped.findings).toHaveLength(1);
    expect(portScoped.coverage[0]!.status).toBe("fail");
  });

  it("R2-14: ctstate-, protocol-, and destination-scoped drops are not broad ingress blocks", () => {
    const cases: [string, string][] = [
      ["ctstate-invalid", "-N DOCKER-USER\n-A DOCKER-USER -m conntrack --ctstate INVALID -j DROP\n-A DOCKER-USER -j RETURN\n"],
      ["protocol-udp", "-N DOCKER-USER\n-A DOCKER-USER -p udp -j DROP\n-A DOCKER-USER -j RETURN\n"],
      ["protocol-icmp", "-N DOCKER-USER\n-A DOCKER-USER -p icmp -j DROP\n-A DOCKER-USER -j RETURN\n"],
      ["destination-scoped", "-N DOCKER-USER\n-A DOCKER-USER -d 172.18.0.2/32 -j DROP\n-A DOCKER-USER -j RETURN\n"],
    ];
    for (const [label, rules] of cases) {
      const result = auditRules(rules);
      expect(result.findings, label).toHaveLength(1);
      expect(result.findings[0]!.attack_class, label).toBe("config/docker-user-open-return");
      expect(result.coverage[0]!.status, label).toBe("fail");
    }
  });

  it("R2-14: nftables state-, protocol-, and destination-scoped drops are not broad either", () => {
    const result = auditRules('chain DOCKER-USER {\n  ct state invalid drop\n  return\n}\n');
    expect(result.findings).toHaveLength(1);
  });
});

describe("Track C1 R3-9: only explicitly allowed conditions keep a DROP broad", () => {
  const audit = (rule: string) =>
    auditDockerUserRules("firewall/docker-user.rules", `-N DOCKER-USER\n-A DOCKER-USER ${rule}\n-A DOCKER-USER -j RETURN\n`, BASE_OPTS);

  it.each([
    "-m state --state INVALID -j DROP",
    "-m set --match-set blocklist src -j DROP",
    "-m mark --mark 0x1 -j DROP",
    "-m geoip --src-cc ZZ -j DROP",
    "-i eth0 -m limit --limit 5/min -j DROP",
    "-i eth0 -o docker0 -j DROP",
    "! -i eth0 -j DROP",
    "-m string --string x --algo bm -j DROP",
  ])("iptables %s is not broad", (rule) => {
    expect(audit(rule).coverage[0]!.status).toBe("fail");
  });

  it.each([
    "-j DROP",
    "-i eth0 -j DROP",
    "--in-interface eth+ -j REJECT --reject-with icmp-port-unreachable",
    '-i eth0 -m comment --comment "default -s deny" -j DROP',
  ])("iptables %s is broad", (rule) => {
    expect(audit(rule).coverage[0]!.status).toBe("pass");
  });

  const auditNft = (rule: string) =>
    auditDockerUserRules("firewall/docker-user.nft", `chain DOCKER-USER {\n  ${rule}\n  return\n}\n`, BASE_OPTS);

  it.each([
    "meta mark 0x1 drop",
    "ip saddr @blocklist drop",
    "iif eth0 limit rate 5/second drop",
    'iifname != "eth0" drop',
    'log prefix "drop: " accept',
    'iifname "eth0" counter comment "drop"',
  ])("nftables %s is not broad", (rule) => {
    expect(auditNft(rule).coverage[0]!.status).toBe("fail");
  });

  it("a commented unconditional RETURN still ends the chain before the DROP", () => {
    const result = auditDockerUserRules(
      "firewall/docker-user.rules",
      '-N DOCKER-USER\n-A DOCKER-USER -m comment --comment "x" -j RETURN\n-A DOCKER-USER -i eth0 -j DROP\n',
      BASE_OPTS,
    );
    expect(result.coverage[0]!.status).toBe("fail");
  });

  it.each([
    "drop",
    'iifname "eth0" counter packets 0 bytes 0 drop',
    'iifname != "docker0" log prefix "deny " drop comment "default"',
    "iif eth0 reject with icmp type port-unreachable",
  ])("nftables %s is broad", (rule) => {
    expect(auditNft(rule).coverage[0]!.status).toBe("pass");
  });
});

describe("Track C1 R3-10: an unrecognized compose service line never yields pass", () => {
  const audit = (yaml: string) => auditDockerCompose("docker-compose.yml", yaml, BASE_OPTS);
  const WEB = "services:\n  web:\n    image: nginx\n";

  it.each([
    ["anchor before a flow mapping", '  db: &d {image: postgres, ports: ["5432:5432"]}\n'],
    ["quoted service name", '  "db": {image: postgres, ports: ["5432:5432"]}\n'],
    ["anchored inline ports", '  db:\n    ports: &p ["5432:5432"]\n'],
    ["quoted keys in a flow mapping", '  db: {"image": "postgres", "ports": ["5432:5432"]}\n'],
  ])("%s is parsed and flagged", (_label, service) => {
    const result = audit(WEB + service);
    expect(result.findings.map((f) => f.attack_class)).toEqual(["config/docker-port-ufw-bypass"]);
    expect(result.coverage[0]!.status).toBe("fail");
  });

  it.each([
    ["multiline flow mapping", '  db: {\n      image: postgres,\n      ports: ["5432:5432"]\n    }\n'],
    ["tagged service", "  db: !reset {}\n"],
    ["scalar service", "  db: something\n"],
    ["explicit key", "  ? db\n  : {image: postgres}\n"],
    ["merge key inside a flow mapping", "  db: {<<: *base}\n"],
    ["unterminated list", '  db:\n    ports: [\n      "5432:5432"\n'],
    ["tagged ports", '  db:\n    ports: !override ["5432:5432"]\n'],
  ])("%s yields no_data", (_label, service) => {
    expect(audit(WEB + service).coverage[0]!.status).toBe("no_data");
  });

  it("block scalars, nested maps and document markers stay readable", () => {
    const yaml =
      '---\nservices:\n  web:\n    image: nginx\n    command: >\n      {{ template }}\n      * glob\n    environment:\n      ports: 8080\n    ports:\n      - "8080:80"\n---\n';
    expect(audit(yaml).coverage[0]!.status).toBe("pass");
  });

  it.each(['    ports:\n      ["5432:5432"]\n', "    ports:\n      *published\n", '    {ports: ["5432:5432"]}\n'])(
    "a service body written as %j yields no_data",
    (body) => {
      expect(audit(`services:\n  db:\n${body}`).coverage[0]!.status).toBe("no_data");
    },
  );

  it("an unrecognized first service line yields no_data", () => {
    expect(audit('services:\n  ? db\n  : {ports: ["5432:5432"]}\n').coverage[0]!.status).toBe("no_data");
  });

  it("long-syntax items of a flow array keep their host_ip", () => {
    const loopback = audit(WEB + '  db:\n    ports: [{host_ip: "127.0.0.1", target: 5432, published: 5432}]\n');
    expect(loopback.coverage[0]!.status).toBe("pass");
    const open = audit(WEB + "  db:\n    ports: [{published: 5432, target: 5432}]\n");
    expect(open.coverage[0]!.status).toBe("fail");
  });
});
