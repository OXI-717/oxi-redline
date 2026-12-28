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

    const rootless = auditDockerUserRules("firewall/docker-user.rules", "# rootless Docker mode active", BASE_OPTS);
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
    expect(result.coverage.every((c) => c.status === "pass")).toBe(true);
  });
});
