"use client";

import { useState } from "react";
import type { Fields } from "@/lib/act";
import { getJson, projectPath } from "@/lib/api";
import type { Draft, Handoff } from "@/lib/types";

/** A message a running worker reads at its next step: typed, or filled in with what the others
 * found since it started (pentrail fleet steer <id> --from-record), read and sent by you.
 * One line of text: Enter sends, as in the terminal. A draft the round's Observer wrote for
 * this worker stands under it: you take it into the box (and change it or not), or drop it. */
export function SteerBox({
  project,
  id,
  run,
  busy,
  onSent,
  className,
  lead,
  draft,
}: {
  project: string;
  id: string;
  run: (action: string, fields: Fields) => Promise<boolean>;
  busy: boolean;
  onSent?: () => void;
  className?: string;
  lead?: string;
  draft?: Draft;
}) {
  const [text, setText] = useState("");
  const [used, setUsed] = useState<Draft | null>(null); // the draft the box's text started from
  const [filling, setFilling] = useState(false);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const fill = () => {
    setFilling(true);
    setNote(null);
    getJson<Handoff>(projectPath(project, `fleet_handoff/${id}`))
      .then((h) => (h.items ? setText(h.text) : setNote({ ok: true, text: "Nothing new in the record since it started." })))
      .catch((e: Error) => setNote({ ok: false, text: e.message }))
      .finally(() => setFilling(false));
  };
  return (
    <form
      className={className ? `steer ${className}` : "steer"}
      onSubmit={(e) => {
        e.preventDefault();
        if (text.trim())
          (used
            ? run("fleet_draft", { n: used.id, do: "send", ...(text.trim() === used.text ? {} : { note: text.trim() }) })
            : run("fleet_steer", { agent: id, text })
          ).then((ok) => {
            if (ok) {
              setText("");
              setUsed(null);
              setNote(null);
              onSent?.();
            }
          });
      }}
    >
      <div className="steer-field">
        {lead ? <span className="steer-lead" aria-hidden="true">{lead}</span> : null}
        <textarea className="input input-sm steer-text" value={text} maxLength={500} autoFocus disabled={busy}
        rows={text.length > 70 ? 3 : 1} aria-label={`A message for ${id}`}
        placeholder={`A message ${id} reads at its next step`}
        onChange={(e) => setText(e.target.value.replace(/[\r\n]+/g, " "))}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            e.currentTarget.form?.requestSubmit();
          }
        }} />
      </div>
      <div className="steer-under">
        <button type="button" className="link-btn" onClick={fill} disabled={filling || busy}
          title={`What the others recorded since ${id} started: pentrail fleet steer ${id} --from-record`}>
          Fill in what the others found
        </button>
        {note ? <span className={note.ok ? "muted" : "bad-ink"}>{note.text}</span> : null}
      </div>
      {draft ? (
        <div className="steer-draft">
          <span className="muted">
            {used?.id === draft.id ? `Draft ${draft.id} by ${draft.by} is in the box: Enter sends it as your message.` : `${draft.by} drafted, after ${id} stalled (${draft.why}):`}
          </span>
          {used?.id === draft.id ? null : <q>{draft.text}</q>}
          <span className="steer-draft-acts">
            {used?.id === draft.id ? null : (
              <button type="button" className="link-btn" disabled={busy}
                title={`Into the box, to send or change: pentrail fleet draft ${draft.id} send`}
                onClick={() => {
                  setText(draft.text);
                  setUsed(draft);
                  setNote(null);
                }}>
                Use it
              </button>
            )}
            <button type="button" className="link-btn" disabled={busy} title={`Nothing is sent: pentrail fleet draft ${draft.id} drop`}
              onClick={() =>
                run("fleet_draft", { n: draft.id, do: "drop" }).then((ok) => {
                  if (ok && used?.id === draft.id) {
                    setText("");
                    setUsed(null);
                  }
                })
              }>
              Drop it
            </button>
          </span>
        </div>
      ) : null}
    </form>
  );
}
