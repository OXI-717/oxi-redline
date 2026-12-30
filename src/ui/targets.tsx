import { useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { TargetView, panelContract } from "../api";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Json } from "./fields";
import { known, useI18n } from "./i18n";
import { Failure, Note, Time, useAction } from "./shared";
import { TargetForm } from "./target-form";

/** Approval lets checks reach a system: it takes two clicks. */
function Approval({ target }: { target: TargetView }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const { pending, error, act } = useAction(t("common.approvalFailed"));
  const [confirming, setConfirming] = useState(false);
  const change = (method: "targets_approve" | "targets_revoke") =>
    act(async () => {
      await rpc.call(method, { approval: target.approval });
      setConfirming(false);
    });
  return (
    <div className="flex w-full flex-wrap items-center gap-2">
      {target.approved ? (
        <Button
          variant="outline"
          size="sm"
          disabled={pending}
          aria-label={t("common.revokeNamed", { name: target.target_id })}
          onClick={() => change("targets_revoke")}
        >
          {t("common.revoke")}
        </Button>
      ) : confirming ? (
        <>
          <span className="w-full text-muted-foreground">
            {t("targets.onlyOwned")}
          </span>
          <Button
            variant="destructive"
            size="sm"
            disabled={pending}
            aria-label={t("common.confirmApprovalOf", { name: target.target_id })}
            onClick={() => change("targets_approve")}
          >
            {t("common.confirmApproval")}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
            {t("common.cancel")}
          </Button>
        </>
      ) : (
        <Button
          variant="outline"
          size="sm"
          aria-label={t("common.approveNamed", { name: target.target_id })}
          onClick={() => setConfirming(true)}
        >
          {t("common.approve")}
        </Button>
      )}
      {error === null ? null : <Failure>{error}</Failure>}
    </div>
  );
}

function Details({ target }: { target: TargetView }) {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const save = useAction(t("targets.saveFailed"));
  const remove = useAction(t("targets.deleteFailed"));
  const [draft, setDraft] = useState(() => JSON.stringify(target.manifest, null, 2));
  const [deleting, setDeleting] = useState(false);
  const id = target.target_id;
  return (
    <div className="w-full space-y-2">
      <Json
        label={t("targets.manifestOf", { id })}
        value={draft}
        onChange={setDraft}
        hint={t("targets.manifestHint")}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          disabled={save.pending}
          aria-label={t("targets.saveNamed", { id })}
          onClick={() => save.act(() => rpc.call("targets_save", { manifest: draft }))}
        >
          {t("targets.save")}
        </Button>
        {save.error === null ? null : <Failure>{save.error}</Failure>}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {deleting ? (
          <>
            <span className="w-full text-muted-foreground">
              {t("targets.deleteHint")}
            </span>
            <Button
              variant="destructive"
              size="sm"
              disabled={remove.pending}
              aria-label={t("targets.confirmDeleteNamed", { id })}
              onClick={() => remove.act(() => rpc.call("targets_delete", { target_id: id }))}
            >
              {t("targets.confirmDelete")}
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setDeleting(false)}>
              {t("common.cancel")}
            </Button>
          </>
        ) : (
          <Button
            variant="ghost"
            size="sm"
            aria-label={t("targets.deleteNamed", { id })}
            onClick={() => setDeleting(true)}
          >
            {t("targets.delete")}
          </Button>
        )}
        {remove.error === null ? null : <Failure>{remove.error}</Failure>}
      </div>
    </div>
  );
}

function Target({ target }: { target: TargetView }) {
  const [open, setOpen] = useState(false);
  const { t } = useI18n();
  const { manifest } = target;
  return (
    <li data-target={target.target_id} tabIndex={-1}>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
          <span className="min-w-0 break-all font-medium">{target.target_id}</span>
          <Badge variant={target.approved ? "secondary" : "outline"}>
            {t(target.approved ? "common.approved" : "common.waiting")}
          </Badge>
          {manifest === null ? (
            <span className="w-full text-muted-foreground">{t("targets.noManifest")}</span>
          ) : (
            <>
              <span className="text-muted-foreground">
                {t("targets.upTo", {
                  contour: known(t, "contour", manifest.contour),
                  profile: known(t, "profile", manifest.network_profile),
                  level: manifest.max_level,
                })}
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto"
                aria-expanded={open}
                aria-label={t(open ? "targets.hideNamed" : "targets.showNamed", { id: target.target_id })}
                onClick={() => setOpen(!open)}
              >
                {t(open ? "common.hide" : "targets.details")}
              </Button>
              <span className="w-full break-all">
                {t("targets.ports", {
                  hosts: manifest.allowed_hosts.join(", "),
                  ports: manifest.allowed_ports.join(", "),
                })}
              </span>
              <span className="w-full text-muted-foreground">
                {t(Date.parse(manifest.window_utc.end) <= Date.now() ? "targets.windowEnded" : "targets.windowEnds")}{" "}
                <Time at={manifest.window_utc.end} />
              </span>
            </>
          )}
          <span className="w-full break-all font-mono text-xs text-muted-foreground">{target.approval}</span>
          <Approval target={target} />
          {open && manifest !== null ? <Details target={target} /> : null}
        </CardContent>
      </Card>
    </li>
  );
}

export function Targets({ targets }: { targets: TargetView[] }) {
  const [adding, setAdding] = useState(false);
  const { t } = useI18n();
  return (
    <section aria-labelledby="redline-targets">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 id="redline-targets" className="text-sm font-medium">
          {t("targets.title")}
        </h3>
        <Button variant="outline" size="sm" aria-expanded={adding} onClick={() => setAdding(!adding)}>
          {t(adding ? "targets.closeForm" : "targets.new")}
        </Button>
      </div>
      {adding ? <TargetForm onSaved={() => setAdding(false)} /> : null}
      {targets.length === 0 ? (
        <Note>{t("targets.none")}</Note>
      ) : (
        <ul className="space-y-2">
          {targets.map((target) => (
            // A changed manifest has a new key: confirmation and draft start over.
            <Target key={target.approval} target={target} />
          ))}
        </ul>
      )}
    </section>
  );
}
