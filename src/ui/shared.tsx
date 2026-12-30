import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useRealtime, useRpc } from "@get-bb/plugin-sdk/app";
import type { panelContract } from "../api";
import { CHANGED } from "../changed";
import { Button } from "./components/button";
import { useI18n } from "./i18n";

export const PAGE = 50;
export type Rpc = ReturnType<typeof useRpc<typeof panelContract>>;
export type Load<T> = { data: T | null; error: string | null; reload?: () => void };

export const message = (cause: unknown, fallback: string) => (cause instanceof Error ? cause.message : fallback);

/**
 * Loads data, and again after every change signal. An answer to an earlier
 * question is never shown: a new `load` starts from nothing.
 */
export function useLoad<T>(load: (rpc: Rpc) => Promise<T>): Load<T> {
  const rpc = useRpc<typeof panelContract>();
  const { t } = useI18n();
  const failed = useRef("");
  failed.current = t("common.loadingFailed");
  const [state, setState] = useState<Load<T> & { load: unknown }>({ data: null, error: null, load });
  const refresh = useRef<(() => void) | null>(null);
  const reload = useCallback(() => refresh.current?.(), []);
  useRealtime(CHANGED, reload);
  useEffect(() => {
    let current = true;
    let busy = false;
    let queued = false;
    const request = async () => {
      if (busy) {
        queued = true;
        return;
      }
      busy = true;
      do {
        queued = false;
        try {
          const data = await load(rpc);
          if (current) setState({ data, error: null, load });
        } catch (cause) {
          if (current) setState({ data: null, error: message(cause, failed.current), load });
        }
      } while (current && queued);
      busy = false;
    };
    refresh.current = request;
    void request();
    return () => {
      current = false;
      refresh.current = null;
    };
  }, [rpc, load]);
  return state.load === load ? { ...state, reload } : { data: null, error: null, reload };
}

/** One call of a button at a time, with its refusal kept next to it. */
export function useAction(fallback: string) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const act = (work: () => Promise<unknown>) => {
    setPending(true);
    setError(null);
    work().then(
      () => setPending(false),
      (cause: unknown) => {
        setPending(false);
        setError(message(cause, fallback));
      },
    );
  };
  return { pending, error, act, fail: setError };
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
    <p role="alert" className="min-w-0 break-words text-sm text-destructive">
      {children}
    </p>
  );
}

export function Loaded<T>({ state, children }: { state: Load<T>; children: (data: T) => ReactNode }) {
  const { t } = useI18n();
  if (state.error !== null) return <Failure>{state.error}</Failure>;
  return state.data === null ? <Note>{t("common.loading")}</Note> : children(state.data);
}

export function Pager({ offset, hasNext, onChange }: { offset: number; hasNext: boolean; onChange: (offset: number) => void }) {
  const { t } = useI18n();
  if (offset === 0 && !hasNext) return null;
  return (
    <div className="mt-3 flex justify-end gap-2">
      <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => onChange(offset - PAGE)}>
        {t("common.previous")}
      </Button>
      <Button variant="outline" size="sm" disabled={!hasNext} onClick={() => onChange(offset + PAGE)}>
        {t("common.next")}
      </Button>
    </div>
  );
}

/** Local time to the minute; the element keeps the full instant. */
export function Time({ at }: { at: string }) {
  const { dateLocale } = useI18n();
  const format = useMemo(
    () => new Intl.DateTimeFormat(dateLocale, { dateStyle: "medium", timeStyle: "short" }),
    [dateLocale],
  );
  const time = Date.parse(at);
  return (
    <time className="text-muted-foreground" dateTime={at}>
      {Number.isNaN(time) ? at : format.format(time)}
    </time>
  );
}
