import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useRealtime, useRpc } from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import { CHANGED } from "../changed";
import { Button } from "./components/button";

const localTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const PAGE = 50;
export type Rpc = ReturnType<typeof useRpc<typeof panelContract>>;
export type Load<T> = { data: T | null; error: string | null };

export const message = (cause: unknown, fallback: string) => (cause instanceof Error ? cause.message : fallback);

/**
 * Loads data, and again after every change signal. An answer to an earlier
 * question is never shown: a new `load` starts from nothing.
 */
export function useLoad<T>(load: (rpc: Rpc) => Promise<T>): Load<T> {
  const rpc = useRpc<typeof panelContract>();
  const [state, setState] = useState<Load<T> & { load: unknown }>({ data: null, error: null, load });
  const [version, setVersion] = useState(0);
  useRealtime(
    CHANGED,
    useCallback(() => setVersion((current) => current + 1), []),
  );
  useEffect(() => {
    let current = true;
    load(rpc).then(
      (data) => current && setState({ data, error: null, load }),
      (cause: unknown) => current && setState({ data: null, error: message(cause, "Loading failed"), load }),
    );
    return () => {
      current = false;
    };
  }, [rpc, load, version]);
  return state.load === load ? state : { data: null, error: null };
}

export function Note({ children }: { children: ReactNode }) {
  return (
    <p
      role="status"
      className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-sm text-muted-foreground"
    >
      {children}
    </p>
  );
}

export function Failure({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="text-sm text-destructive">
      {children}
    </p>
  );
}

export function Loaded<T>({ state, children }: { state: Load<T>; children: (data: T) => ReactNode }) {
  if (state.error !== null) return <Failure>{state.error}</Failure>;
  return state.data === null ? <Note>Loading…</Note> : children(state.data);
}

export function Pager({ offset, shown, onChange }: { offset: number; shown: number; onChange: (offset: number) => void }) {
  if (offset === 0 && shown < PAGE) return null;
  return (
    <div className="mt-3 flex justify-end gap-2">
      <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => onChange(offset - PAGE)}>
        Previous
      </Button>
      <Button variant="outline" size="sm" disabled={shown < PAGE} onClick={() => onChange(offset + PAGE)}>
        Next
      </Button>
    </div>
  );
}

/** Local time to the minute; the element keeps the full instant. */
export function Time({ at }: { at: string }) {
  return (
    <time className="text-muted-foreground" dateTime={at}>
      {localTime.format(new Date(at))}
    </time>
  );
}
