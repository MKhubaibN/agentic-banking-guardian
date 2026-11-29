import { useEffect, useState } from "react";

export type Loaded<T> = { data?: T; error?: string; loading: boolean };

// Load once per dependency change; ignores results that arrive after a newer request.
export function useLoad<T>(load: () => Promise<T>, deps: unknown[]): Loaded<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true });
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    load().then(
      (data) => live && setState({ data, loading: false }),
      (e: unknown) => live && setState({ error: e instanceof Error ? e.message : String(e), loading: false }),
    );
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

export type Polled<T> = Loaded<T> & { refresh: () => void };

// Load now, then again every `ms` milliseconds (and on refresh()). Keeps the last data while reloading.
export function usePoll<T>(load: () => Promise<T>, ms: number, deps: unknown[]): Polled<T> {
  const [state, setState] = useState<Loaded<T>>({ loading: true });
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    const run = () => load().then(
      (data) => live && setState({ data, loading: false }),
      (e: unknown) => live && setState((s) => ({ ...s, error: e instanceof Error ? e.message : String(e), loading: false })),
    );
    run();
    const t = setInterval(run, ms);
    return () => { live = false; clearInterval(t); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  return { ...state, refresh: () => setN((x) => x + 1) };
}
