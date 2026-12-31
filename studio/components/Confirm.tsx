"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { lineFor, type Fields, type Said as SaidT } from "@/lib/act";

/** What a command said, as one line next to the control that ran it; the rest folds open. */
export function Said({ said }: { said: SaidT | null }) {
  if (!said) return null;
  const lines = said.text.split("\n").filter((l) => l.trim());
  return (
    <div className={said.ok ? "said" : "said bad"} role="status">
      <span>{lines[0]}</span>
      {lines.length > 1 ? (
        <details>
          <summary>All it said</summary>
          <pre>{said.text}</pre>
        </details>
      ) : null}
    </div>
  );
}

/** Asks before a command that stops, narrows or widens something: names the exact command
 *  line pentrail will run (from pentrail itself), with the fields it needs above it. */
export function Confirm({
  project,
  action,
  fields,
  title,
  yes,
  busy,
  said,
  onYes,
  onClose,
  children,
}: {
  project: string;
  action: string;
  fields: Fields;
  title: string;
  yes: string;
  busy?: boolean;
  said?: SaidT | null;
  onYes: () => void;
  onClose: () => void;
  children?: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [line, setLine] = useState<{ line?: string; error?: string } | null>(null);
  const key = JSON.stringify(fields);

  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
  }, []);

  useEffect(() => {
    let live = true;
    setLine(null); // the fields changed: no yes until the line shown is the one that runs
    const t = window.setTimeout(() => {
      lineFor(project, action, JSON.parse(key) as Fields).then((l) => live && setLine(l));
    }, 150);
    return () => {
      live = false;
      window.clearTimeout(t);
    };
  }, [project, action, key]);

  return (
    <dialog ref={ref} className="dialog" onClose={onClose} aria-labelledby="confirm-title">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (line?.line && !busy) onYes();
        }}
      >
        <h2 id="confirm-title">{title}</h2>
        {children}
        <div>
          <p className="small muted">pentrail runs, as you:</p>
          <pre className="dialog-line">{line?.line ?? line?.error ?? "…"}</pre>
        </div>
        {said && !said.ok ? <Said said={said} /> : null}
        <div className="dialog-end">
          <button type="button" className="btn" onClick={() => ref.current?.close()}>
            Cancel
          </button>
          <button type="submit" className="btn danger" disabled={!line?.line || busy}>
            {busy ? "Running…" : yes}
          </button>
        </div>
      </form>
    </dialog>
  );
}
