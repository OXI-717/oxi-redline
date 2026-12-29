// A form for a TargetManifest. The server alone decides whether it is valid.
import { useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import { LEVELS } from "../contracts/types";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Choice, Field, Json } from "./fields";
import { Failure, useAction } from "./shared";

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

function manifestOf(values: Values, now: number) {
  const at = (time: number) => new Date(time).toISOString();
  const from = now - SKEW;
  const proven = values.level !== "L0" && [values.subject, values.nonce, values.keyId].some((text) => text.trim() !== "");
  const hours = Number(values.hours);
  if (values.end.trim() === "" && !(hours > 0 && hours <= 24 * 366)) {
    throw new Error("Window hours from now: enter a positive number");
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
  const { pending, error, act } = useAction("The target could not be saved");
  const [values, setValues] = useState(INITIAL);
  const [raw, setRaw] = useState<string | null>(null);
  const bind = (name: keyof Values) => ({
    value: values[name],
    onChange: (value: string) => setValues((old) => ({ ...old, [name]: value })),
  });
  return (
    <Card className="mb-3">
      <CardContent className="space-y-3 p-3 text-sm">
        <Button variant="ghost" size="sm" onClick={() => setRaw(raw === null ? "" : null)}>
          {raw === null ? "Paste JSON instead" : "Use the form instead"}
        </Button>
        {raw === null ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Target ID" {...bind("targetId")} placeholder="demo-shop" />
            <Choice label="Contour" {...bind("contour")} options={["external-owned", "staging-copy", "internal-contour", "local-lab"]} />
            <Choice label="Network profile" {...bind("profile")} options={["dast-passthrough", "dast-mitm", "load"]} />
            <Choice label="Max level" {...bind("level")} options={LEVELS} hint="L0 reads files and sends nothing." />
            <Field label="Allowed hosts" {...bind("hosts")} placeholder="shop.example.com" />
            <Field label="Allowed IP ranges (CIDR)" {...bind("cidrs")} hint="Required from L2 and for internal contours." />
            <Field label="Allowed ports" {...bind("ports")} />
            <Field label="Allowed methods" {...bind("methods")} />
            <Field label="Excluded paths" {...bind("excluded")} placeholder="/admin/delete" />
            <Field label="Requests per second cap" {...bind("rps")} />
            <Field label="Max concurrency" {...bind("concurrency")} />
            <Choice label="Privacy class" {...bind("privacy")} options={["deterministic-only", "local-only", "zdr-contract", "cloud-allowed"]} />
            <Field label="Window hours from now" {...bind("hours")} />
            <Field label="Window start (UTC, optional)" {...bind("start")} placeholder="2026-01-15T10:00:00Z" />
            <Field label="Window end (UTC, optional)" {...bind("end")} hint="An exact end replaces the hours." />
            <Field label="Contact role" {...bind("contactRole")} />
            <Choice label="Contact channel" {...bind("channel")} options={["email", "phone", "pager", "chat"]} />
            <Field label="Contact address" {...bind("contact")} hint="Stored redacted." />
            <Field label="Authorization reference" {...bind("authorizationRef")} hint="An identifier of your signed authorization." />
            <Field label="Authorization SHA-256" {...bind("authorizationSha")} />
            <label className="flex min-w-0 flex-col gap-1 text-xs text-muted-foreground sm:col-span-2">
              Or compute it from the authorization file (the file stays in this browser)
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
                <p className="text-muted-foreground sm:col-span-2">
                  L1 and higher start only with an ownership check. It expires after 24 hours.
                </p>
                <Choice label="Proof method" {...bind("method")} options={["dns-txt", "well-known-pinned-ip", "lab-attestation"]} />
                <Field label="Proof subject" {...bind("subject")} placeholder="shop.example.com" />
                <Field label="Nonce SHA-256" {...bind("nonce")} />
                <Field label="Installation key id" {...bind("keyId")} />
              </>
            )}
          </div>
        ) : (
          <Json label="TargetManifest JSON" value={raw} onChange={setRaw} />
        )}
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            disabled={pending}
            onClick={() =>
              act(async () => {
                await rpc.call("targets_save", { manifest: raw ?? JSON.stringify(manifestOf(values, Date.now())) });
                onSaved();
              })
            }
          >
            Save target
          </Button>
          {error === null ? null : <Failure>{error}</Failure>}
        </div>
      </CardContent>
    </Card>
  );
}
