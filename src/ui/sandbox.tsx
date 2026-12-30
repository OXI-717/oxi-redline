// The Sandbox tab: start an isolated thread, watch the running ones and, when
// the sandbox plugin offers it, manage its proxy pools. A refusal of the server
// is shown as it is; nothing here decides what is allowed.
import { useCallback, useEffect, useId, useRef, useState, type ComponentProps } from "react";
import {
  experimental_NewThreadComposer as NewThreadComposer,
  experimental_copyToClipboard,
  useBbContext,
  useBbNavigate,
  useRpc,
} from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import type { SandboxPreset, SandboxSession, SandboxState, ProxyGroup } from "../sandbox-api";
import { PROXY_SCHEMES, PROXY_STRATEGIES, SANDBOX_REFUSALS } from "../sandbox-shared";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Choice, Field, Json } from "./fields";
import { known, readStored, useI18n, writeStored, type MessageKey, type Translate } from "./i18n";
import { Failure, Loaded, Note, Time, message, useAction, useLoad, type Rpc } from "./shared";

const POLL_MS = 10_000;
const TARGET_DELAY_MS = 400;
const STORED = {
  group: "oxi-redline.sandbox.proxyGroup",
  inbox: "oxi-redline.sandbox.inbox",
  provider: "oxi-redline.sandbox.provider",
};

type ComposerRequest = Parameters<ComponentProps<typeof NewThreadComposer>["onSubmit"]>[0];

/** A refusal of this plugin in the language of the panel; any other text stays. */
function refusal(t: Translate, text: string): string {
  const found = Object.entries(SANDBOX_REFUSALS).find(([, known]) => known === text);
  return found === undefined ? text : t(`refusal.${found[0]}` as MessageKey);
}

/** The prompt of a preset with its target line. */
function promptOf(t: Translate, prompt: string, target: string): string {
  if (prompt.includes("{target}")) return prompt.replaceAll("{target}", () => target || t("sandbox.targetPlaceholder"));
  return target === "" ? prompt : `${t("sandbox.targetLine", { target })}\n\n${prompt}`;
}

/** A draft belongs to the text it was seeded with. */
function hashOf(text: string): string {
  let hash = 0x811c9dc5;
  for (let index = 0; index < text.length; index += 1) hash = Math.imul(hash ^ text.charCodeAt(index), 0x01000193);
  return (hash >>> 0).toString(36);
}

function useDelayed(value: string, delay: number): string {
  const [kept, setKept] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setKept(value), delay);
    return () => clearTimeout(timer);
  }, [value, delay]);
  return kept;
}

function Check({ label, checked, onChange }: { label: string; checked: boolean; onChange: (checked: boolean) => void }) {
  const id = useId();
  return (
    <label htmlFor={id} className="flex items-center gap-2 self-end py-2">
      <input id={id} type="checkbox" checked={checked} onChange={(event) => onChange(event.target.checked)} />
      {label}
    </label>
  );
}

function Providers({ data }: { data: SandboxState }) {
  const { locale, t } = useI18n();
  return (
    <div className="space-y-1">
      <p className="text-xs text-muted-foreground">
        {t("sandbox.allowed")}. {t("sandbox.onlyAllowed")}
      </p>
      <ul className="flex flex-col gap-1">
        {data.allowed_providers.map((provider) => (
          <li key={provider.id} className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="break-all font-medium">{provider.label}</span>
            <Badge variant="secondary">{t("sandbox.isolated")}</Badge>
            {provider.requires_proxy ? <Badge variant="outline">{t("sandbox.needsProxy")}</Badge> : null}
            {provider.supports_inbox ? <Badge variant="outline">{t("sandbox.inboxSupported")}</Badge> : null}
            {provider.description === undefined ? null : (
              <span className="text-xs text-muted-foreground">{provider.description[locale]}</span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function LaunchForm({ data, reload }: { data: SandboxState; reload: () => void }) {
  const rpc = useRpc<typeof panelContract>();
  const navigate = useBbNavigate();
  const context = useBbContext();
  const { locale, t } = useI18n();
  const [storedGroup, setGroup] = useState(() => readStored(STORED.group));
  const [inbox, setInbox] = useState(() => readStored(STORED.inbox) === "1");
  const [presetId, setPresetId] = useState("");
  const [targetText, setTargetText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const target = useDelayed(targetText.trim(), TARGET_DELAY_MS);

  const { capabilities, proxy_groups: groups, presets } = data;
  const wanted = storedGroup ?? data.default_proxy_group ?? "";
  const group = groups.some((entry) => entry.name === wanted) ? wanted : "";
  const preset: SandboxPreset | undefined = presets.find((entry) => entry.id === presetId) ?? presets[0];
  const prompt = preset === undefined ? "" : promptOf(t, preset.prompt[locale], target);
  const draftKey = `oxi-redline:sandbox:${hashOf(prompt)}`;
  const last = readStored(STORED.provider);
  const provider = data.allowed_providers.find((entry) => entry.id === last) ?? data.allowed_providers[0];
  const projectId = data.default_project_id ?? context.projectId ?? undefined;

  const launch = async (request: ComposerRequest) => {
    setError(null);
    try {
      const { pluginSubmission, ...rest } = request;
      // Sent on as an ordinary message, a saved draft would start at once.
      if (pluginSubmission !== undefined) throw new Error(t("sandbox.unsupportedSend"));
      const started = await rpc.call("sandbox_launch", {
        host_plugin_id: data.host_plugin_id,
        proxy_group: capabilities.proxy_groups && group !== "" ? group : null,
        enable_inbox: capabilities.disposable_inbox && inbox,
        ...(preset === undefined ? {} : { preset_id: preset.id }),
        ...(preset === undefined || target === ""
          ? {}
          : { title: `${preset.label[locale]}: ${target}`.slice(0, 120) }),
        request: rest as never,
      });
      writeStored(STORED.provider, request.providerId);
      reload();
      navigate.toThread(started.thread_id);
    } catch (cause) {
      setError(refusal(t, message(cause, t("sandbox.launchFailed"))));
      // The composer keeps the draft only when the submission fails.
      throw cause;
    }
  };

  return (
    <div className="space-y-3">
      <Providers data={data} />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {capabilities.proxy_groups ? (
          <Choice
            label={t("sandbox.proxyGroup")}
            value={group}
            onChange={(value) => {
              setGroup(value);
              writeStored(STORED.group, value);
            }}
            options={[
              ["", t("sandbox.noProxyGroup")],
              ...groups.map((entry) => [entry.name, `${entry.name} (${entry.alive}/${entry.total})`] as const),
            ]}
          />
        ) : null}
        {capabilities.disposable_inbox ? (
          <Check
            label={t("sandbox.inbox")}
            checked={inbox}
            onChange={(checked) => {
              setInbox(checked);
              writeStored(STORED.inbox, checked ? "1" : "0");
            }}
          />
        ) : null}
        {preset === undefined ? null : (
          <Choice
            label={t("sandbox.preset")}
            value={preset.id}
            onChange={setPresetId}
            options={presets.map((entry) => [entry.id, entry.label[locale]] as const)}
            hint={preset.description[locale]}
          />
        )}
        <Field label={t("sandbox.target")} value={targetText} onChange={setTargetText} placeholder="shop.example.com" />
      </div>
      <p className="text-xs text-muted-foreground">{t("sandbox.draftHint")}</p>
      <NewThreadComposer
        key={draftKey}
        draftKey={draftKey}
        initialPrompt={prompt}
        layout="contained"
        placeholder={t("sandbox.composerPlaceholder")}
        {...(projectId === undefined ? {} : { defaultProjectId: projectId })}
        {...(provider === undefined ? {} : { defaultProviderId: provider.id })}
        onSubmit={launch}
      />
      {error === null ? null : <Failure>{error}</Failure>}
    </div>
  );
}

function Mailbox({ address }: { address: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState<boolean | null>(null);
  return (
    <span className="flex w-full min-w-0 flex-wrap items-center gap-2">
      <span className="text-muted-foreground">{t("sandbox.mailbox")}</span>
      <span className="break-all font-mono text-xs">{address}</span>
      <Button
        variant="ghost"
        size="sm"
        aria-label={t("sandbox.copyNamed", { value: address })}
        onClick={() => void experimental_copyToClipboard({ text: address }).then(setCopied)}
      >
        {t("sandbox.copy")}
      </Button>
      {copied === null ? null : (
        <span role="status" className="text-xs text-muted-foreground">
          {t(copied ? "sandbox.copied" : "sandbox.copyFailed")}
        </span>
      )}
    </span>
  );
}

function Session({ data, session, reload }: { data: SandboxState; session: SandboxSession; reload: () => void }) {
  const rpc = useRpc<typeof panelContract>();
  const navigate = useBbNavigate();
  const { t } = useI18n();
  const { pending, error, act } = useAction(t("sandbox.cleanFailed"));
  const title = session.title || session.session_id;
  return (
    <li data-session={session.session_id}>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
          <span className="min-w-0 break-words font-medium">{title}</span>
          <Badge variant={session.status === "error" ? "destructive" : "secondary"}>
            {known(t, "sessionStatus", session.status)}
          </Badge>
          <Time at={session.created_at} />
          <span className="w-full break-all text-muted-foreground">
            {t("sandbox.model", { provider: session.provider_id, model: session.model })}
          </span>
          {session.proxy_group === null ? null : (
            <span className="w-full text-muted-foreground">{t("sandbox.proxy", { group: session.proxy_group })}</span>
          )}
          {session.mailbox === null ? null : <Mailbox address={session.mailbox} />}
          <span className="ml-auto flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              aria-label={t("sandbox.openNamed", { title })}
              onClick={() => navigate.toThread(session.thread_id)}
            >
              {t("sandbox.open")}
            </Button>
            {data.capabilities.session_cleanup ? (
              <Button
                variant="destructive"
                size="sm"
                disabled={pending}
                aria-label={t("sandbox.cleanNamed", { title })}
                onClick={() =>
                  act(async () => {
                    await rpc.call("sandbox_cleanup", {
                      host_plugin_id: data.host_plugin_id,
                      session_id: session.session_id,
                    });
                    reload();
                  })
                }
              >
                {t("sandbox.clean")}
              </Button>
            ) : null}
          </span>
          {error === null ? null : <Failure>{refusal(t, error)}</Failure>}
        </CardContent>
      </Card>
    </li>
  );
}

function ProxyRow({ host, group }: { host: string; group: ProxyGroup }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const check = useAction(t("proxies.checkFailed"));
  const remove = useAction(t("proxies.removeFailed"));
  const [confirming, setConfirming] = useState(false);
  const { name } = group;
  const error = check.error ?? remove.error;
  return (
    <li data-proxy-group={name} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-border p-3">
      <span className="break-all font-medium">{name}</span>
      <Badge variant="outline">{known(t, "strategy", group.strategy)}</Badge>
      {group.dynamic ? <Badge variant="outline">{t("proxies.dynamic")}</Badge> : null}
      <span className="text-muted-foreground">
        {t("proxies.counts", { alive: group.alive, failed: group.failed, total: group.total })}
        {group.unchecked === 0 ? "" : `, ${t("proxies.unchecked", { count: group.unchecked })}`}
      </span>
      {group.sample === null ? null : (
        <span className="w-full break-all font-mono text-xs text-muted-foreground">{group.sample}</span>
      )}
      <span className="ml-auto flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={check.pending}
          aria-label={t("proxies.checkNamed", { group: name })}
          onClick={() => check.act(() => rpc.call("sandbox_proxies_check", { host_plugin_id: host, group: name }))}
        >
          {t(check.pending ? "proxies.checking" : "proxies.check")}
        </Button>
        {confirming ? (
          <>
            <Button
              variant="destructive"
              size="sm"
              disabled={remove.pending}
              aria-label={t("proxies.confirmRemoveNamed", { group: name })}
              onClick={() =>
                remove.act(() => rpc.call("sandbox_proxies_remove", { host_plugin_id: host, group: name }))
              }
            >
              {t("proxies.confirmRemove")}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
              {t("common.cancel")}
            </Button>
          </>
        ) : (
          <Button
            variant="ghost"
            size="sm"
            aria-label={t("proxies.removeNamed", { group: name })}
            onClick={() => setConfirming(true)}
          >
            {t("proxies.remove")}
          </Button>
        )}
      </span>
      {error === null ? null : <Failure>{refusal(t, error)}</Failure>}
    </li>
  );
}

function ProxyImport({ host }: { host: string }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const { pending, error, act } = useAction(t("proxies.importFailed"));
  const [group, setGroup] = useState("");
  const [strategy, setStrategy] = useState<string>("sticky");
  const [scheme, setScheme] = useState<string>("http");
  const [dynamic, setDynamic] = useState(false);
  const [text, setText] = useState("");
  const [imported, setImported] = useState<string | null>(null);
  return (
    <details className="rounded-lg border border-border p-3">
      <summary className="cursor-pointer">{t("proxies.import")}</summary>
      <div className="mt-3 space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label={t("proxies.group")} value={group} onChange={setGroup} />
          <Choice
            label={t("proxies.strategy")}
            value={strategy}
            onChange={setStrategy}
            options={PROXY_STRATEGIES.map((entry) => [entry, t(`strategy.${entry}`)] as const)}
          />
          <Choice label={t("proxies.scheme")} value={scheme} onChange={setScheme} options={PROXY_SCHEMES} />
          <Check label={t("proxies.isDynamic")} checked={dynamic} onChange={setDynamic} />
        </div>
        <Json label={t("proxies.list")} value={text} onChange={setText} hint={t("proxies.listHint")} />
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            disabled={pending || group.trim() === "" || text.trim() === ""}
            onClick={() => {
              setImported(null);
              act(async () => {
                await rpc.call("sandbox_proxies_import", {
                  host_plugin_id: host,
                  group: group.trim(),
                  text,
                  strategy: strategy as (typeof PROXY_STRATEGIES)[number],
                  defaultScheme: scheme as (typeof PROXY_SCHEMES)[number],
                  dynamic,
                });
                // The list holds passwords: it does not stay on the screen.
                setText("");
                setImported(group.trim());
              });
            }}
          >
            {t("proxies.submit")}
          </Button>
          {imported === null ? null : <span role="status">{t("proxies.imported", { group: imported })}</span>}
          {error === null ? null : <Failure>{refusal(t, error)}</Failure>}
        </div>
      </div>
    </details>
  );
}

function Content({ data, reload }: { data: SandboxState; reload: () => void }) {
  const { t } = useI18n();
  const host = data.host_plugin_id;
  return (
    <div className="space-y-6 text-sm">
      <section aria-labelledby="redline-sandbox-launch">
        <h3 id="redline-sandbox-launch" className="mb-2 font-medium">
          {t("sandbox.launchTitle")}
        </h3>
        <Card>
          <CardContent className="space-y-3 p-3">
            <p className="text-muted-foreground">
              {host === null
                ? t("sandbox.standalone")
                : t("sandbox.hostedBy", { name: data.host_name ?? host, plugin: host })}
            </p>
            {data.host_error !== null ? (
              <Failure>{t("sandbox.hostError", { plugin: host ?? "" })}</Failure>
            ) : !data.available || data.allowed_providers.length === 0 ? (
              <Note>{t(host === null ? "sandbox.unconfigured" : "sandbox.unavailable")}</Note>
            ) : (
              <LaunchForm data={data} reload={reload} />
            )}
          </CardContent>
        </Card>
      </section>
      <section aria-labelledby="redline-sandbox-sessions">
        <h3 id="redline-sandbox-sessions" className="mb-2 font-medium">
          {t("sandbox.sessions")}
        </h3>
        {data.sessions.length === 0 ? (
          <Note>{t("sandbox.noSessions")}</Note>
        ) : (
          <ul className="space-y-2">
            {data.sessions.map((session) => (
              <Session key={session.session_id} data={data} session={session} reload={reload} />
            ))}
          </ul>
        )}
      </section>
      {host === null || !data.capabilities.proxy_management ? null : (
        <details>
          <summary className="cursor-pointer font-medium">{t("proxies.title")}</summary>
          <div className="mt-2 space-y-2">
            {data.proxy_groups.length === 0 ? (
              <Note>{t("proxies.none")}</Note>
            ) : (
              <ul className="space-y-2">
                {data.proxy_groups.map((group) => (
                  <ProxyRow key={group.name} host={host} group={group} />
                ))}
              </ul>
            )}
            <ProxyImport host={host} />
          </div>
        </details>
      )}
    </div>
  );
}

export function Sandbox({ active }: { active: boolean }) {
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("sandbox_state", null), []));
  const { reload = () => {} } = state;
  const left = useRef(false);
  // Threads change their status without a signal to this plugin: ask while seen.
  useEffect(() => {
    if (!active) {
      left.current = true;
      return;
    }
    if (left.current) reload();
    const timer = setInterval(() => {
      if (!document.hidden) reload();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [active, reload]);
  return <Loaded state={state}>{(data) => <Content data={data} reload={reload} />}</Loaded>;
}
