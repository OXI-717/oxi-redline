// The Sandbox tab: start an isolated thread, watch the running ones and, when
// the sandbox plugin offers it, manage its proxy pools. A refusal the panel
// knows is translated, any other one is shown as it is; nothing here decides
// what is allowed.
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ComponentProps } from "react";
import {
  experimental_NewThreadComposer as NewThreadComposer,
  experimental_copyToClipboard,
  useBbContext,
  useBbNavigate,
  useRpc,
} from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import type {
  SandboxPreset,
  SandboxReport,
  SandboxSession,
  SandboxState,
  ProxiesResult,
  ProxyGroup,
} from "../sandbox-api";
import { PROXY_SCHEMES, PROXY_STRATEGIES, SANDBOX_REFUSALS } from "../sandbox-shared";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Choice, Field, Json } from "./fields";
import { known, readStored, useI18n, writeStored, type MessageKey, type Translate } from "./i18n";
import { HOST_REFUSALS } from "./messages";
import { Failure, Loaded, Note, Time, message, useAction, useLoad, type Rpc } from "./shared";

const POLL_MS = 10_000;
const TARGET_DELAY_MS = 400;
const STORED = {
  group: "oxi-redline.sandbox.proxyGroup",
  inbox: "oxi-redline.sandbox.inbox",
  provider: "oxi-redline.sandbox.provider",
  project: "oxi-redline.sandbox.projectId",
};
const REFUSALS = [
  ["refusal", SANDBOX_REFUSALS],
  ["hostRefusal", HOST_REFUSALS],
] as const;

type ComposerRequest = Parameters<ComponentProps<typeof NewThreadComposer>["onSubmit"]>[0];

/** A known refusal in the language of the panel; any other text stays. */
function refusal(t: Translate, text: string): string {
  for (const [prefix, texts] of REFUSALS) {
    const found = Object.entries(texts).find(([, known]) => known === text);
    if (found !== undefined) return t(`${prefix}.${found[0]}` as MessageKey);
  }
  return text;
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
    <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs">
      <span className="text-muted-foreground">{t("sandbox.allowed")}:</span>
      <ul className="flex min-w-0 flex-wrap gap-1">
        {data.allowed_providers.map((provider) => (
          <li
            key={provider.id}
            title={provider.description?.[locale]}
            className="flex min-w-0 flex-wrap items-center gap-1 rounded-md border border-border py-0.5 pl-2 pr-0.5"
          >
            <span className="break-all font-medium">{provider.label}</span>
            <Badge variant="secondary">{t("sandbox.isolated")}</Badge>
            {provider.requires_proxy ? <Badge variant="outline">{t("sandbox.needsProxy")}</Badge> : null}
            {provider.supports_inbox ? <Badge variant="outline">{t("sandbox.inboxSupported")}</Badge> : null}
          </li>
        ))}
      </ul>
      <span className="text-muted-foreground">{t("sandbox.onlyAllowed")}</span>
    </div>
  );
}

function LaunchForm({ data, reload }: { data: SandboxState; reload: () => void }) {
  const rpc = useRpc<typeof panelContract>();
  const navigate = useBbNavigate();
  const context = useBbContext();
  const { locale, t } = useI18n();
  const [storedGroup, setGroup] = useState(() => readStored(STORED.group));
  // On unless the user turned it off.
  const [inbox, setInbox] = useState(() => readStored(STORED.inbox) !== "0");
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
  // Read once per composer: a default that changes under an open composer
  // resets every selection the user made in it.
  const remembered = useMemo(() => readStored(STORED.project), [draftKey]);
  const projectId = data.default_project_id || context.projectId || remembered || undefined;

  const launch = async (request: ComposerRequest) => {
    setError(null);
    if (request.projectId) writeStored(STORED.project, request.projectId);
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
      // Kept as sent and translated when shown, so that it follows the language.
      setError(message(cause, t("sandbox.launchFailed")));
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
              setError(null);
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
              setError(null);
              setInbox(checked);
              writeStored(STORED.inbox, checked ? "1" : "0");
            }}
          />
        ) : null}
        {preset === undefined ? null : (
          <Choice
            label={t("sandbox.preset")}
            value={preset.id}
            onChange={(value) => {
              setError(null);
              setPresetId(value);
            }}
            options={presets.map((entry) => [entry.id, entry.label[locale]] as const)}
            hint={preset.description[locale]}
          />
        )}
        <Field
          label={t("sandbox.target")}
          value={targetText}
          onChange={(value) => {
            setError(null);
            setTargetText(value);
          }}
          placeholder="shop.example.com"
        />
      </div>
      <p className="text-xs text-muted-foreground">{t("sandbox.draftHint")}</p>
      {projectId === undefined ? (
        <p className="text-xs text-muted-foreground">{t("sandbox.projectHint")}</p>
      ) : null}
      {/* Above the composer: below it a refusal would be off the screen. */}
      {error === null ? null : <Failure>{refusal(t, error)}</Failure>}
      {/*
        The composer does not shrink to a bounded parent, it overflows upwards. So
        its editor is capped: a long prompt scrolls and the send button stays on
        screen. Should BB lay it out differently, the composer is only taller.
      */}
      <div className="[&_form_.overflow-y-auto]:!max-h-[13rem]">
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
      </div>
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

/** Saves text as a file of the browser; nothing is sent anywhere. */
function download(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  // Some browsers read the address only after the click has returned.
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

function Report({ report, onClose }: { report: SandboxReport; onClose: () => void }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState<boolean | null>(null);
  return (
    <div data-report className="flex w-full min-w-0 flex-col gap-2 rounded-md border border-border p-2">
      {report.found ? (
        <>
          <span className="break-all font-mono text-xs text-muted-foreground">{report.filename}</span>
          {report.truncated ? <p className="text-xs text-muted-foreground">{t("sandbox.reportTruncated")}</p> : null}
          <pre className="m-0 max-h-80 min-w-0 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-2 font-mono text-xs">
            {report.markdown}
          </pre>
        </>
      ) : (
        <p role="status" className="text-muted-foreground">
          {t("sandbox.reportMissing")}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {report.found ? (
          <>
            <Button
              variant="outline"
              size="sm"
              aria-label={t("sandbox.reportCopyNamed")}
              onClick={() => void experimental_copyToClipboard({ text: report.markdown }).then(setCopied)}
            >
              {t("sandbox.reportCopy")}
            </Button>
            <Button variant="outline" size="sm" onClick={() => download(report.filename, report.markdown)}>
              {t("sandbox.reportDownload")}
            </Button>
          </>
        ) : null}
        <Button variant="ghost" size="sm" onClick={onClose}>
          {t("sandbox.reportClose")}
        </Button>
        {copied === null ? null : (
          <span role="status" className="text-xs text-muted-foreground">
            {t(copied ? "sandbox.copied" : "sandbox.copyFailed")}
          </span>
        )}
      </div>
    </div>
  );
}

function Session({ data, session, reload }: { data: SandboxState; session: SandboxSession; reload: () => void }) {
  const rpc = useRpc<typeof panelContract>();
  const navigate = useBbNavigate();
  const { t } = useI18n();
  const { pending, error, act } = useAction(t("sandbox.cleanFailed"));
  const reading = useAction(t("sandbox.reportFailed"));
  const [report, setReport] = useState<SandboxReport | null>(null);
  const title = session.title || session.session_id;
  const progress = session.progress?.trim() ?? "";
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
          {progress === "" ? null : (
            <span
              data-progress
              className="flex w-full min-w-0 items-baseline gap-1 text-xs text-muted-foreground"
            >
              <span className="shrink-0 font-medium">{t("sandbox.progress")}</span>
              <span aria-hidden="true">·</span>
              <span className="min-w-0 truncate" title={progress}>
                {progress}
              </span>
            </span>
          )}
          <span className="ml-auto flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              aria-label={t("sandbox.openNamed", { title })}
              onClick={() => navigate.toThread(session.thread_id)}
            >
              {t("sandbox.open")}
            </Button>
            {data.capabilities.session_reports ? (
              <Button
                variant="outline"
                size="sm"
                disabled={reading.pending}
                aria-label={t("sandbox.reportNamed", { title })}
                onClick={() => {
                  // An earlier answer must not pass for this one.
                  setReport(null);
                  reading.act(async () =>
                    setReport(await rpc.call("sandbox_report", { session_id: session.session_id })),
                  );
                }}
              >
                {t("sandbox.report")}
              </Button>
            ) : null}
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
          {reading.error === null ? null : <Failure>{refusal(t, reading.error)}</Failure>}
          {report === null || !data.capabilities.session_reports ? null : (
            <Report report={report} onClose={() => setReport(null)} />
          )}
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
  const [result, setResult] = useState<ProxiesResult | null>(null);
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
      {result === null ? null : (
        <Badge role="status" variant={result.failed ? "destructive" : "secondary"}>
          {result.checked === null || result.alive === null || result.failed === null
            ? t("proxies.checkDone")
            : t("proxies.checked", { checked: result.checked, alive: result.alive, failed: result.failed })}
        </Badge>
      )}
      <span className="ml-auto flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={check.pending}
          aria-label={t("proxies.checkNamed", { group: name })}
          onClick={() => {
            // The result of an earlier check must not pass for this one.
            setResult(null);
            check.act(async () =>
              setResult(await rpc.call("sandbox_proxies_check", { host_plugin_id: host, group: name })),
            );
          }}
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
        <div className="mb-2 flex min-w-0 flex-wrap items-baseline gap-x-3">
          <h3 id="redline-sandbox-launch" className="font-medium">
            {t("sandbox.launchTitle")}
          </h3>
          <p className="min-w-0 break-words text-xs text-muted-foreground">
            {host === null
              ? t("sandbox.standalone")
              : t("sandbox.hostedBy", { name: data.host_name ?? host, plugin: host })}
          </p>
        </div>
        <Card>
          <CardContent className="space-y-3 p-3">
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
