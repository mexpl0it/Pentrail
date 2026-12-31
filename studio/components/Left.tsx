"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import type { Left } from "@/lib/types";
import { Said } from "./Confirm";
import { CmdId } from "./Inspector";
import { Loadable } from "./Loadable";
import { Section } from "./Section";
import { HostRef, Who } from "./Trail";
import { WhyForm, WhyLine } from "./Why";

const STATES: { state: Left["state"]; label: string }[] = [
  { state: "there", label: "Still there" },
  { state: "stays", label: "Stays" },
  { state: "gone", label: "Removed" },
];

/** One thing the test left: what and where, the command that made it, and its state. What stays asks for its reason first. */
function LeftRow({ project, x }: { project: string; x: Left }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState<Left["state"] | null>(null);
  return (
    <div className="pad lead">
      <div style={{ display: "flex", gap: 10, alignItems: "baseline" }}>
        <span className="muted">L{x.id}</span>
        <span style={{ flex: 1, overflowWrap: "anywhere" }}>{x.what}</span>
        <select
          className="input input-sm"
          aria-label={`State of L${x.id}`}
          value={x.state}
          disabled={busy}
          onChange={(e) => {
            const state = e.target.value as Left["state"];
            if (state === "stays") setAsking(state);
            else void run("left_set", { id: x.id, state });
          }}
        >
          {STATES.map((s) => (
            <option key={s.state} value={s.state}>
              {s.label}
            </option>
          ))}
        </select>
      </div>
      <p className="small muted">
        {x.kind}
        {x.host ? (
          <>
            , <HostRef host={x.host} />
          </>
        ) : null}
        {x.by ? (
          <>
            , made by <CmdId id={x.by} />
          </>
        ) : null}
        {x.who !== "you" && !(x.why && x.state_by === x.who) ? (
          <>
            , recorded by <Who by={x.who} />
          </>
        ) : null}
        {x.state !== "there" && !asking ? (
          <>
            {" "}
            <button type="button" className="link-btn quiet on-hover" onClick={() => setAsking(x.state)} title={`pentrail left ${x.state} ${x.id} <why>`}>
              {x.why ? "Change why" : x.state === "gone" ? "Say how" : "Say why"}
            </button>
          </>
        ) : null}
      </p>
      {asking ? (
        <WhyForm
          label={asking === "gone" ? `How L${x.id} was removed` : `Why L${x.id} stays`}
          was={x.state === asking ? x.why : ""}
          busy={busy}
          save={(note) => run("left_set", { id: x.id, state: asking, note })}
          cancel={() => setAsking(null)}
        />
      ) : (
        <WhyLine label={x.state === "gone" ? "Removed" : "Stays"} why={x.why} by={x.state_by} on={x.rests_on} />
      )}
      <Said said={said} />
    </div>
  );
}

/** Put something on the list: what it is, with the command that made it. */
function AddLeft({ project }: { project: string }) {
  const { run, busy, said } = useAct(project);
  const [text, setText] = useState("");
  return (
    <form
      className="stack-sm"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run("left_add", { text: text.trim() })) setText("");
      }}
    >
      <div className="form-row">
        <label className="field">
          <span>What the test left on the target</span>
          <input className="input" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. account svc_test on DC01 (#12)" />
        </label>
        <button type="submit" className="btn" disabled={busy || !text.trim()}>
          Add
        </button>
      </div>
      <Said said={said} />
    </form>
  );
}

/** What the test left on the target: the list when there is one, else a quiet way to start it. */
export function LeftOnTarget({ project }: { project: string }) {
  const q = useApi<Left[]>(projectPath(project, "left"));
  const [adding, setAdding] = useState(false);
  const add = (
    <button type="button" className="link-btn quiet" onClick={() => setAdding(!adding)} aria-expanded={adding}>
      Add what the test left on the target
    </button>
  );
  return (
    <Loadable q={q}>
      {(xs) => {
        if (!xs.length && !adding) return <p className="small muted">{add}</p>;
        const there = xs.filter((x) => x.state === "there").length;
        return (
          <Section title="Left on the target" id="rp-left" end={xs.length ? <span className="muted">{there ? `${there} still there` : "nothing still there"}</span> : null}>
            {xs.length ? (
              <div className="card rows">
                {xs.map((x) => (
                  <LeftRow key={x.id} project={project} x={x} />
                ))}
              </div>
            ) : null}
            {adding ? <AddLeft project={project} /> : <p className="small">{add}</p>}
          </Section>
        );
      }}
    </Loadable>
  );
}
