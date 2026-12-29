import { useCallback } from "react";
import type { RunView } from "../api";
import { Loaded, useLoad, type Rpc } from "./shared";
import { StartCheck } from "./start";
import { Targets } from "./targets";

export type StartedRun = Pick<RunView, "run_id" | "target_id">;

export function Launch({ onStarted }: { onStarted: (run: StartedRun) => void }) {
  const state = useLoad(useCallback((rpc: Rpc) => rpc.call("targets_list", null), []));
  return (
    <Loaded state={state}>
      {({ targets }) => (
        <div className="space-y-6">
          <Targets targets={targets} />
          <StartCheck targets={targets} onStarted={onStarted} />
        </div>
      )}
    </Loaded>
  );
}
