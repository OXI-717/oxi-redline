import { useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { TargetView, panelContract } from "../api";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Json } from "./fields";
import { Failure, Note, Time, useAction } from "./shared";
import { TargetForm } from "./target-form";

/** Approval lets checks reach a system: it takes two clicks. */
function Approval({ target }: { target: TargetView }) {
  const rpc = useRpc<typeof panelContract>();
  const { pending, error, act } = useAction("The approval could not be changed");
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
          aria-label={`Revoke ${target.target_id}`}
          onClick={() => change("targets_revoke")}
        >
          Revoke
        </Button>
      ) : confirming ? (
        <>
          <span className="w-full text-muted-foreground">
            Only approve systems you own or have written permission to test.
          </span>
          <Button
            variant="destructive"
            size="sm"
            disabled={pending}
            aria-label={`Confirm approval of ${target.target_id}`}
            onClick={() => change("targets_approve")}
          >
            Confirm approval
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
            Cancel
          </Button>
        </>
      ) : (
        <Button variant="outline" size="sm" aria-label={`Approve ${target.target_id}`} onClick={() => setConfirming(true)}>
          Approve
        </Button>
      )}
      {error === null ? null : <Failure>{error}</Failure>}
    </div>
  );
}

function Details({ target }: { target: TargetView }) {
  const rpc = useRpc<typeof panelContract>();
  const save = useAction("The target could not be saved");
  const remove = useAction("The target could not be deleted");
  const [draft, setDraft] = useState(() => JSON.stringify(target.manifest, null, 2));
  const [deleting, setDeleting] = useState(false);
  const id = target.target_id;
  return (
    <div className="w-full space-y-2">
      <Json
        label={`Manifest of ${id}`}
        value={draft}
        onChange={setDraft}
        hint="A changed manifest has a new key and needs a new approval. The contact address is stored redacted."
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          disabled={save.pending}
          aria-label={`Save changes to ${id}`}
          onClick={() => save.act(() => rpc.call("targets_save", { manifest: draft }))}
        >
          Save changes
        </Button>
        {save.error === null ? null : <Failure>{save.error}</Failure>}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {deleting ? (
          <>
            <span className="w-full text-muted-foreground">
              Runs stay in the history. An approval stays until you revoke it.
            </span>
            <Button
              variant="destructive"
              size="sm"
              disabled={remove.pending}
              aria-label={`Confirm deletion of ${id}`}
              onClick={() => remove.act(() => rpc.call("targets_delete", { target_id: id }))}
            >
              Confirm deletion
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setDeleting(false)}>
              Cancel
            </Button>
          </>
        ) : (
          <Button variant="ghost" size="sm" aria-label={`Delete ${id}`} onClick={() => setDeleting(true)}>
            Delete
          </Button>
        )}
        {remove.error === null ? null : <Failure>{remove.error}</Failure>}
      </div>
    </div>
  );
}

function Target({ target }: { target: TargetView }) {
  const [open, setOpen] = useState(false);
  const { manifest } = target;
  return (
    <li data-target={target.target_id} tabIndex={-1}>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
          <span className="min-w-0 break-all font-medium">{target.target_id}</span>
          <Badge variant={target.approved ? "secondary" : "outline"}>
            {target.approved ? "approved" : "waiting for approval"}
          </Badge>
          {manifest === null ? (
            <span className="w-full text-muted-foreground">No saved manifest. Its key is still approved.</span>
          ) : (
            <>
              <span className="text-muted-foreground">
                {manifest.contour}, {manifest.network_profile}, up to {manifest.max_level}
              </span>
              <Button
                variant="ghost"
                size="sm"
                className="ml-auto"
                aria-expanded={open}
                aria-label={`${open ? "Hide" : "Show"} target ${target.target_id}`}
                onClick={() => setOpen(!open)}
              >
                {open ? "Hide" : "Details"}
              </Button>
              <span className="w-full break-all">
                {manifest.allowed_hosts.join(", ")} (ports {manifest.allowed_ports.join(", ")})
              </span>
              <span className="w-full text-muted-foreground">
                Window {Date.parse(manifest.window_utc.end) <= Date.now() ? "ended" : "ends"}{" "}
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
  return (
    <section aria-labelledby="redline-targets">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 id="redline-targets" className="text-sm font-medium">
          Targets
        </h3>
        <Button variant="outline" size="sm" aria-expanded={adding} onClick={() => setAdding(!adding)}>
          {adding ? "Close form" : "New target"}
        </Button>
      </div>
      {adding ? <TargetForm onSaved={() => setAdding(false)} /> : null}
      {targets.length === 0 ? (
        <Note>No targets are saved.</Note>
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
