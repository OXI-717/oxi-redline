// A form for a TargetManifest. The server alone decides whether it is valid.
import { useId, useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import { CONTOURS, LEVELS, NETWORK_PROFILES, PRIVACY_CLASSES } from "../contracts/types";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Choice, Field, Json } from "./fields";
import { useI18n, type MessageKey, type Translate } from "./i18n";
import { Failure, message, useAction } from "./shared";

/** L4 needs a contract of its own: it is left to pasted JSON. */
const FORM_LEVELS = LEVELS.slice(0, LEVELS.indexOf("L3") + 1);
/** A refusal that names one of these opens the advanced settings. */
const ADVANCED =
  /authorization|contact|cidr|network_profile|allowed_ip_cidrs|allowed_ports|allowed_methods|excluded_paths|global_rps_cap|max_concurrency|privacy_class|window|emergency_contact|ownership|approved_at|verified_at|expires_at|secret/i;
const CHANNELS = ["email", "phone", "pager", "chat"] as const;
const METHODS = ["dns-txt", "well-known-pinned-ip", "lab-attestation"] as const;

const labelled = <Value extends string>(t: Translate, prefix: string, values: readonly Value[]) =>
  values.map((value) => [value, t(`${prefix}.${value}` as MessageKey)] as const);

const HOUR = 3_600_000;
/** A browser clock ahead of the plugin host must not put the window in the future. */
const SKEW = 5 * 60_000;

const INITIAL = {
  targetId: "",
  contour: "external-owned",
  profile: "dast-passthrough",
  level: "L0",
  hosts: "",
  cidrs: "",
  ports: "443",
  methods: "GET, HEAD, OPTIONS",
  excluded: "",
  rps: "5",
  concurrency: "2",
  privacy: "deterministic-only",
  hours: "24",
  start: "",
  end: "",
  contactRole: "operator",
  channel: "email",
  contact: "",
  authorizationRef: "",
  authorizationSha: "",
  method: "dns-txt",
  subject: "",
  nonce: "",
  keyId: "",
};
type Values = typeof INITIAL;

const items = (text: string, separator = /[\s,]+/) => text.split(separator).filter((item) => item !== "");

function manifestOf(values: Values, now: number, hoursError: string) {
  const at = (time: number) => new Date(time).toISOString();
  const from = now - SKEW;
  const proven = values.level !== "L0" && [values.subject, values.nonce, values.keyId].some((text) => text.trim() !== "");
  const hours = Number(values.hours);
  if (values.end.trim() === "" && !(hours > 0 && hours <= 24 * 366)) {
    throw new Error(hoursError);
  }
  return {
    schema_version: "1.0.0",
    target_id: values.targetId.trim(),
    contour: values.contour,
    allowed_hosts: items(values.hosts),
    allowed_ip_cidrs: items(values.cidrs),
    allowed_ports: items(values.ports).map(Number),
    allowed_methods: items(values.methods).map((method) => method.toUpperCase()),
    excluded_paths: items(values.excluded, /\s+/),
    max_level: values.level,
    network_profile: values.profile,
    global_rps_cap: Number(values.rps),
    max_concurrency: Number(values.concurrency),
    privacy_class: values.privacy,
    ownership_proof: {
      authorization_ref: values.authorizationRef.trim(),
      authorization_sha256: values.authorizationSha.trim().toLowerCase(),
      approved_at: at(from),
      checks: proven
        ? [
            {
              method: values.method,
              subject: values.subject.trim(),
              nonce_sha256: values.nonce.trim().toLowerCase(),
              installation_key_id: values.keyId.trim(),
              verified_at: at(from),
              // The contract allows at most 24 hours.
              expires_at: at(from + 24 * HOUR),
            },
          ]
        : [],
    },
    window_utc: {
      start: values.start.trim() || at(from),
      end: values.end.trim() || at(now + hours * HOUR),
    },
    emergency_contact: { role: values.contactRole.trim(), channel: values.channel, address: values.contact.trim() },
  };
}

async function sha256Of(file: File): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function TargetForm({ onSaved }: { onSaved: () => void }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const { pending, error, act } = useAction(t("targets.saveFailed"));
  const [values, setValues] = useState(INITIAL);
  const [raw, setRaw] = useState<string | null>(null);
  const [advanced, setAdvanced] = useState(false);
  const advancedId = useId();
  const bind = (name: keyof Values) => ({
    value: values[name],
    onChange: (value: string) => setValues((old) => ({ ...old, [name]: value })),
  });
  const save = async () => {
    // The only thing the form itself checks sits in the advanced settings.
    let manifest = raw;
    if (manifest === null) {
      try {
        manifest = JSON.stringify(manifestOf(values, Date.now(), t("form.hoursError")));
      } catch (cause) {
        setAdvanced(true);
        throw cause;
      }
    }
    try {
      await rpc.call("targets_save", { manifest });
    } catch (cause) {
      // Opened before the refusal shows, so that its field is already there.
      if (ADVANCED.test(message(cause, ""))) setAdvanced(true);
      throw cause;
    }
    onSaved();
  };
  return (
    <Card className="mb-3">
      <CardContent className="space-y-3 p-3 text-sm">
        <Button variant="ghost" size="sm" onClick={() => setRaw(raw === null ? "" : null)}>
          {t(raw === null ? "form.pasteJson" : "form.useForm")}
        </Button>
        {raw === null ? (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t("form.targetId")} {...bind("targetId")} placeholder="demo-shop" />
              <Field label={t("form.hosts")} {...bind("hosts")} placeholder="shop.example.com" />
              <Choice label={t("form.maxLevel")} {...bind("level")} options={FORM_LEVELS} hint={t("form.levelHint")} />
              <Choice label={t("form.contour")} {...bind("contour")} options={labelled(t, "contour", CONTOURS)} />
            </div>
            {values.level === "L0" ? null : <p className="text-muted-foreground">{t("form.proofHint")}</p>}
            <p className="text-xs text-muted-foreground">{t("form.requiredHint")}</p>
            <Button
              variant="outline"
              size="sm"
              aria-expanded={advanced}
              aria-controls={advancedId}
              onClick={() => setAdvanced(!advanced)}
            >
              {t("form.advanced")}
            </Button>
            <div id={advancedId} hidden={!advanced}>
              {!advanced ? null : (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Choice label={t("form.profile")} {...bind("profile")} options={labelled(t, "profile", NETWORK_PROFILES)} />
                  <Field label={t("form.cidrs")} {...bind("cidrs")} hint={t("form.cidrsHint")} />
                  <Field label={t("form.ports")} {...bind("ports")} />
                  <Field label={t("form.methods")} {...bind("methods")} />
                  <Field label={t("form.excluded")} {...bind("excluded")} placeholder="/admin/delete" />
                  <Field label={t("form.rps")} {...bind("rps")} />
                  <Field label={t("form.concurrency")} {...bind("concurrency")} />
                  <Choice label={t("form.privacy")} {...bind("privacy")} options={labelled(t, "privacy", PRIVACY_CLASSES)} />
                  <Field label={t("form.hours")} {...bind("hours")} />
                  <Field label={t("form.start")} {...bind("start")} placeholder="2026-01-15T10:00:00Z" />
                  <Field label={t("form.end")} {...bind("end")} hint={t("form.endHint")} />
                  <Field label={t("form.contactRole")} {...bind("contactRole")} />
                  <Choice label={t("form.channel")} {...bind("channel")} options={labelled(t, "channel", CHANNELS)} />
                  <Field label={t("form.contact")} {...bind("contact")} hint={t("form.contactHint")} />
                  <Field
                    label={t("form.authorizationRef")}
                    {...bind("authorizationRef")}
                    hint={t("form.authorizationRefHint")}
                  />
                  <Field label={t("form.authorizationSha")} {...bind("authorizationSha")} />
                  <label className="flex min-w-0 flex-col gap-1 text-xs text-muted-foreground sm:col-span-2">
                    {t("form.authorizationFile")}
                    <input
                      type="file"
                      className="min-w-0 text-xs"
                      onChange={(event) => {
                        const file = event.target.files?.[0];
                        if (file !== undefined) void sha256Of(file).then(bind("authorizationSha").onChange);
                      }}
                    />
                  </label>
                  {values.level === "L0" ? null : (
                    <>
                      <Choice label={t("form.proofMethod")} {...bind("method")} options={labelled(t, "proof", METHODS)} />
                      <Field label={t("form.proofSubject")} {...bind("subject")} placeholder="shop.example.com" />
                      <Field label={t("form.nonce")} {...bind("nonce")} />
                      <Field label={t("form.keyId")} {...bind("keyId")} />
                    </>
                  )}
                </div>
              )}
            </div>
          </>
        ) : (
          <Json label={t("form.json")} value={raw} onChange={setRaw} />
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            disabled={pending}
            onClick={() => act(save)}
          >
            {t("form.save")}
          </Button>
          {error === null ? null : <Failure>{error}</Failure>}
        </div>
      </CardContent>
    </Card>
  );
}
