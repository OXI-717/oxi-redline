import { useCallback, useState } from "react";
import { useRpc } from "@get-bb/plugin-sdk/app";
import type { ProviderView, panelContract } from "../api";
import { Badge } from "./components/badge";
import { Button } from "./components/button";
import { Card, CardContent } from "./components/card";
import { Failure, Loaded, Note, message, useLoad, type Rpc } from "./shared";

/** Approval starts a program with the permissions of the user: it takes two clicks. */
function Approval({ provider }: { provider: ProviderView }) {
  const rpc = useRpc<typeof panelContract>();
  const [confirming, setConfirming] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const call = (method: "providers_approve" | "providers_revoke") => {
    setPending(true);
    setError(null);
    rpc.call(method, { approval: provider.approval }).then(
      () => {
        setPending(false);
        setConfirming(false);
      },
      (cause: unknown) => {
        setPending(false);
        setError(message(cause, "The approval could not be changed"));
      },
    );
  };
  return (
    <span className="ml-auto flex flex-wrap items-center gap-2">
      {provider.approved ? (
        <Button
          variant="outline"
          size="sm"
          disabled={pending}
          aria-label={`Revoke ${provider.id}`}
          onClick={() => call("providers_revoke")}
        >
          Revoke
        </Button>
      ) : confirming ? (
        <>
          <span className="text-muted-foreground">It will run with your permissions.</span>
          <Button
            variant="destructive"
            size="sm"
            disabled={pending}
            aria-label={`Confirm approval of ${provider.id}`}
            onClick={() => call("providers_approve")}
          >
            Confirm approval
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
            Cancel
          </Button>
        </>
      ) : (
        <Button variant="outline" size="sm" aria-label={`Approve ${provider.id}`} onClick={() => setConfirming(true)}>
          Approve
        </Button>
      )}
      {error === null ? null : <Failure>{error}</Failure>}
    </span>
  );
}

function List({ title, providers }: { title: string; providers: ProviderView[] }) {
  if (providers.length === 0) return null;
  return (
    <section className="mb-4">
      <h3 className="mb-2 text-sm font-medium">{title}</h3>
      <ul className="space-y-2">
        {providers.map((provider) => (
          // A changed descriptor has a new key: the confirmation starts over.
          <li key={provider.approval}>
            <Card>
              <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 p-3 text-sm">
                <span className="font-medium">{provider.name}</span>
                <span className="font-mono text-xs">
                  {provider.id} {provider.version}
                </span>
                <Badge variant={provider.approved ? "secondary" : "outline"}>
                  {provider.approved ? "approved" : "waiting for approval"}
                </Badge>
                <span className="text-muted-foreground">from {provider.origin}</span>
                <Approval provider={provider} />
                <span className="w-full text-muted-foreground">
                  Requires: {provider.capabilities.join(", ") || "no capability"}
                </span>
                <span className="w-full break-all font-mono text-xs text-muted-foreground">{provider.approval}</span>
              </CardContent>
            </Card>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Providers() {
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("providers_list", null), []));
  return (
    <Loaded state={state}>
      {({ providers, problems, truncated_count }) => (
        <>
          {providers.length === 0 ? <Note>No providers are installed.</Note> : null}
          <List title="Waiting for approval" providers={providers.filter((provider) => !provider.approved)} />
          <List title="Approved" providers={providers.filter((provider) => provider.approved)} />
          {problems.length === 0 && truncated_count === 0 ? null : (
            <section className="text-sm">
              <h3 className="mb-2 font-medium">Ignored entries</h3>
              <ul className="space-y-1">
                {problems.map((problem, index) => (
                  <li key={index} className="break-words text-muted-foreground">
                    <span className="font-mono text-xs">{problem.entry}</span>: {problem.reason}
                  </li>
                ))}
              </ul>
              {truncated_count === 0 ? null : <p className="mt-1">{truncated_count} more are not listed.</p>}
            </section>
          )}
        </>
      )}
    </Loaded>
  );
}
