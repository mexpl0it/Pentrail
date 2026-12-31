"use client";

import { useState } from "react";
import { CmdId } from "./Inspector";
import { Who } from "./Trail";

/** Why something has the state it has, in one quiet line. An agent's words are said to be its
 *  own, and a recorded command the reason names (on) opens from it. */
export function WhyLine({ label, why, by, on = [] }: { label: string; why: string; by?: string; on?: number[] }) {
  if (!why) return null;
  return (
    <p className="small muted" style={{ overflowWrap: "anywhere" }}>
      {label}
      {by && by !== "you" ? (
        <>
          {" "}
          by <Who by={by} />
        </>
      ) : null}
      :{" "}
      {why.split(/(\(#\d+\))/).map((part, i) => {
        const n = Number(/^\(#(\d+)\)$/.exec(part)?.[1]);
        return n && on.includes(n) ? <CmdId key={i} id={n} /> : part;
      })}
    </p>
  );
}

/** One line to say why. save resolves to whether pentrail took it; then the line closes. */
export function WhyForm({
  label,
  was,
  busy,
  save,
  cancel,
}: {
  label: string;
  was: string;
  busy: boolean;
  save: (text: string) => Promise<boolean>;
  cancel: () => void;
}) {
  const [text, setText] = useState(was);
  return (
    <form
      className="form-row"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await save(text.trim())) cancel();
      }}
    >
      <label className="field">
        <span>{label}</span>
        <input className="input" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} placeholder="In a few words; (#12) names the command that shows it" />
      </label>
      <button type="submit" className="btn" disabled={busy || !text.trim()}>
        Save
      </button>
      <button type="button" className="link-btn quiet" onClick={cancel}>
        Cancel
      </button>
    </form>
  );
}
