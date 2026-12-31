import type { ReactNode } from "react";
import type { Query } from "@/lib/api";

/** Nothing yet: what to do next, with the terminal command that does it. */
export function Empty({ children, cmd }: { children: ReactNode; cmd?: string }) {
  return (
    <p className="empty">
      {children}
      {cmd ? (
        <>
          {" "}
          <code>{cmd}</code>
        </>
      ) : null}
    </p>
  );
}

/** A command that failed: its own words, never a blank card. */
export function ErrorNote({ error, onRetry }: { error: string; onRetry?: () => void }) {
  return (
    <div className="note-bad" role="alert">
      {error}
      {onRetry ? (
        <>
          {" "}
          <button type="button" className="link-btn" onClick={onRetry}>
            Try again
          </button>
        </>
      ) : null}
    </div>
  );
}

/** Loading, failed, or the data: the same three states on every screen. */
export function Loadable<T>({ q, children }: { q: Query<T>; children: (data: T) => ReactNode }) {
  if (q.error) return <ErrorNote error={q.error} onRetry={q.reload} />;
  if (q.data === null) return <p className="loading">Reading the record…</p>;
  return <>{children(q.data)}</>;
}
