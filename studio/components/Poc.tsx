"use client";

import { useEffect, useRef, useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import type { Poc } from "@/lib/types";
import { Said } from "./Confirm";
import { CmdLine } from "./CmdLine";
import { Loadable } from "./Loadable";

const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}.`;

/** One finding for a developer (pentrail poc): what would be missing, the text as it will be, then
 *  copy it for a ticket or save the page. pentrail sends nothing. */
export function PocDialog({ project, id, onClose }: { project: string; id: string; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const q = useApi<Poc>(projectPath(project, `poc/${id}`));
  const { run, busy, said } = useAct(project);
  const [copied, setCopied] = useState<"" | "Copied" | "Could not copy">("");

  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
  }, []);

  useEffect(() => {
    if (!copied) return;
    const t = window.setTimeout(() => setCopied(""), 1800);
    return () => window.clearTimeout(t);
  }, [copied]);

  const copy = (text: string) => {
    if (!navigator.clipboard) return setCopied("Could not copy");
    navigator.clipboard.writeText(text).then(
      () => setCopied("Copied"),
      () => setCopied("Could not copy"),
    );
  };

  return (
    <dialog ref={ref} className="dialog wide" onClose={onClose} aria-labelledby="poc-title">
      <div className="dialog-body">
        <h2 id="poc-title">{id} for a developer</h2>
        <Loadable q={q}>
          {(p) =>
            p.ready ? (
              <>
                {p.gaps.length ? (
                  <ul className="poc-gaps">
                    {p.gaps.map((g) => (
                      <li key={g}>{sentence(g)}</li>
                    ))}
                  </ul>
                ) : null}
                <pre className="poc-text" tabIndex={0} aria-label="The text as the developer gets it">
                  {p.markdown}
                </pre>
                {said?.ok && p.files ? (
                  <div className="said" role="status">
                    <span>Saved. The page to send:</span>
                    <CmdLine cmd={p.files.html} what="path" />
                  </div>
                ) : (
                  <>
                    <p className="small muted">Read it before you send it. pentrail sends nothing.</p>
                    <Said said={said} />
                  </>
                )}
                <div className="dialog-end">
                  <button type="button" className="btn" onClick={() => ref.current?.close()}>
                    Close
                  </button>
                  <button type="button" className="btn" onClick={() => copy(p.markdown)}>
                    <span aria-live="polite">{copied || "Copy as Markdown"}</span>
                  </button>
                  <button type="button" className="btn primary" disabled={busy} onClick={() => run("poc", { id })}>
                    {busy ? "Saving…" : "Save as a page"}
                  </button>
                </div>
              </>
            ) : (
              <>
                <p>Nothing to send yet. {sentence(p.why)}</p>
                <div className="dialog-end">
                  <button type="button" className="btn" onClick={() => ref.current?.close()}>
                    Close
                  </button>
                </div>
              </>
            )
          }
        </Loadable>
      </div>
    </dialog>
  );
}
