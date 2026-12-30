// Constants of the sandbox contract that the browser needs too. No imports, so
// that the app bundle carries no validator.
export const PROXY_STRATEGIES = ["sticky", "round-robin", "random", "failover"] as const;
export const PROXY_SCHEMES = ["http", "https", "socks5"] as const;
export const MAX_PROXY_TEXT = 512 * 1024;

/** Refusals of this plugin. The panel translates exactly these texts. */
export const SANDBOX_REFUSALS = {
  userOnly: "Only the user can manage sandboxes",
  pluginOnly: "Only a BB plugin can announce a sandbox host",
  hostGone: "The sandbox plugin is not available; reload the panel",
  hostSilent: "The sandbox plugin did not answer",
  providerNotAllowed: "This provider is not an allowed sandbox provider",
  providerChanged: "BB started another provider than the sandbox one, so the thread was stopped",
  standaloneOnly: "Proxy groups and inboxes need a sandbox plugin",
  noProxyManagement: "The sandbox plugin does not manage proxies",
  proxyImportFailed: "The sandbox plugin refused the proxy list",
  stopFailed: "The sandbox thread could not be stopped; try again",
  spawnFailed: "The sandbox thread could not be started",
  noReports: "The sandbox plugin does not provide session reports",
} as const;
