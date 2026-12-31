"use client";

import { useCallback, useEffect, useState, useSyncExternalStore } from "react";

// The one way a screen reads pentrail: GET /api/..., which 'pentrail studio' answers by
// running the matching command with --json. A failing command comes back as 502 with its
// own message, which the screen shows as it is.

export type Query<T> = {
  data: T | null;
  error: string | null;
  loading: boolean;
  reload: () => void;
};

export const NO_KEY = "This window lost its key. Open the link pentrail studio printed in your terminal again.";
export const NO_SERVER = "The studio does not answer. Is pentrail studio still running in your terminal?";

export async function getJson<T>(path: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/${path}`, { credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new Error(NO_SERVER);
  }
  if (res.status === 401) throw new Error(NO_KEY);
  const text = await res.text();
  if (!res.ok) {
    let why = text;
    try {
      why = (JSON.parse(text) as { error?: string }).error || text;
    } catch {
      /* not JSON: show it as it came */
    }
    throw new Error(why || `pentrail answered ${res.status}`);
  }
  return JSON.parse(text) as T;
}

// Live: one stream per project (GET /api/p/<name>/events). When the record changes, every
// screen of that project reads its view again; a burst of changes is read once.
export type LiveState = "live" | "reconnecting";
type Stream = { es: EventSource; subs: Set<() => void>; watchers: Set<() => void>; state: LiveState; timer?: number };
const streams = new Map<string, Stream>();

function tell(s: Stream) {
  window.clearTimeout(s.timer);
  s.timer = window.setTimeout(() => s.subs.forEach((f) => f()), 250);
}

function setState(s: Stream, state: LiveState) {
  if (s.state === state) return;
  const back = s.state === "reconnecting" && state === "live";
  s.state = state;
  s.watchers.forEach((f) => f());
  if (back) tell(s); // what changed while the stream was down
}

function join(project: string): Stream {
  let s = streams.get(project);
  if (!s) {
    const es = new EventSource(`/api/${projectPath(project, "events")}`);
    const made: Stream = { es, subs: new Set(), watchers: new Set(), state: "reconnecting" };
    es.addEventListener("change", () => tell(made));
    es.onopen = () => setState(made, "live");
    es.onerror = () => setState(made, "reconnecting");
    streams.set(project, made);
    s = made;
  }
  return s;
}

function leave(project: string) {
  const s = streams.get(project);
  if (s && !s.subs.size && !s.watchers.size) {
    window.clearTimeout(s.timer);
    s.es.close();
    streams.delete(project);
  }
}

/** Whether the window hears the project live, for the status strip. */
export function useLive(project: string | null | undefined): LiveState | null {
  return useSyncExternalStore(
    (notify) => {
      if (!project) return () => {};
      const s = join(project);
      s.watchers.add(notify);
      return () => {
        s.watchers.delete(notify);
        leave(project);
      };
    },
    () => (project ? (streams.get(project)?.state ?? "reconnecting") : null),
    () => null,
  );
}

/** Read one view, and again whenever its project's record changes (live) or the window
 *  comes back into focus. */
export function useApi<T>(path: string | null): Query<T> {
  const [state, setState] = useState<{ data: T | null; error: string | null; loading: boolean }>({
    data: null,
    error: null,
    loading: path !== null,
  });
  const [tick, setTick] = useState(0);
  const reload = useCallback(() => setTick((n) => n + 1), []);

  useEffect(() => {
    if (path === null) return;
    let live = true;
    setState((s) => ({ ...s, loading: true }));
    getJson<T>(path).then(
      (data) => live && setState({ data, error: null, loading: false }),
      (e: Error) => live && setState({ data: null, error: e.message, loading: false }),
    );
    return () => {
      live = false;
    };
  }, [path, tick]);

  useEffect(() => {
    const again = () => document.visibilityState === "visible" && reload();
    document.addEventListener("visibilitychange", again);
    return () => document.removeEventListener("visibilitychange", again);
  }, [reload]);

  const project = path ? /^p\/([^/]+)\//.exec(path)?.[1] : undefined;
  useEffect(() => {
    if (!project) return;
    const name = decodeURIComponent(project);
    const s = join(name);
    s.subs.add(reload);
    return () => {
      s.subs.delete(reload);
      leave(name);
    };
  }, [project, reload]);

  return { ...state, reload };
}

/** The view of one project: /api/p/<name>/<view>. */
export function projectPath(project: string, view: string): string {
  return `p/${encodeURIComponent(project)}/${view}`;
}
