import { auditDockerCompose } from "./docker-compose";
import { auditDockerUserRules } from "./docker-user";
import { auditJsBundle } from "./js-bundle";
import { auditNginxConfig } from "./nginx";
import {
  buildCoverageEntry,
  deduplicateResult,
  normalizeAssetPath,
  type ConfigAuditOptions,
  type ConfigAuditResult,
  type ConfigFileInput,
  type ConfigFileKind,
} from "./types";

export * from "./docker-compose";
export * from "./docker-user";
export * from "./js-bundle";
export * from "./nginx";
export * from "./types";

export function detectConfigFileKind(filePath: string): ConfigFileKind | null {
  const lower = filePath.toLowerCase();
  if (/(^|\/)(nginx\.conf|[^/]*nginx[^/]*\.conf|sites-(enabled|available)\/[^/]+|conf\.d\/[^/]+\.conf)$/.test(lower)) {
    return "nginx";
  }
  if (/(^|\/)(docker-)?compose(\.[a-z0-9_-]+)?\.ya?ml$/.test(lower)) {
    return "docker-compose";
  }
  if (/(^|\/)(docker-user|iptables|nftables)(\.[a-z0-9_-]+)?$/.test(lower)) {
    return "docker-user";
  }
  if (/\.(m?js|cjs|js\.map)$/.test(lower)) {
    return "js-bundle";
  }
  return null;
}

export function runConfigAudit(
  files: readonly ConfigFileInput[],
  options: ConfigAuditOptions,
): ConfigAuditResult {
  const combined: ConfigAuditResult = { findings: [], evidence: [], coverage: [] };

  if (files.length === 0) {
    combined.coverage.push(
      buildCoverageEntry(options, "module:config-probe", "no_data", "no configuration files were supplied", null),
    );
    return combined;
  }

  for (const file of files) {
    const kind = file.kind ?? detectConfigFileKind(file.path);
    if (kind === null) {
      combined.coverage.push(
        buildCoverageEntry(
          options,
          `file:${normalizeAssetPath(file.path)}`,
          "not_supported",
          "unsupported configuration file type",
          null,
        ),
      );
      continue;
    }

    let part: ConfigAuditResult;
    switch (kind) {
      case "nginx":
        part = auditNginxConfig(file.path, file.content, options);
        break;
      case "docker-compose":
        part = auditDockerCompose(file.path, file.content, options);
        break;
      case "docker-user":
        part = auditDockerUserRules(file.path, file.content, options);
        break;
      case "js-bundle":
        part = auditJsBundle(file.path, file.content, options);
        break;
    }

    combined.findings.push(...part.findings);
    combined.evidence.push(...part.evidence);
    combined.coverage.push(...part.coverage);
  }

  return deduplicateResult(combined);
}
