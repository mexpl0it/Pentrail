"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { count, when } from "@/lib/format";
import type { Decision, Objective, Status, TrailFacts } from "@/lib/types";
import { CmdLine, UNSEEN_NOTE } from "../CmdLine";
import { Said } from "../Confirm";
import { Empty, Loadable } from "../Loadable";
import { Section } from "../Section";
import { Go, HostRef, LinkLead, Ref, useTrailQuery, Who } from "../Trail";
import { TrailMap } from "../TrailMap";
import type { ViewProps } from "./types";

/** One decision that waits: the exact command, why it was asked, and your answer. One
 *  click answers this decision only; there is no "approve all". */
function WaitingDecision({ project, d }: { project: string; d: Decision }) {
  const { run, busy, said } = useAct(project);
  const [note, setNote] = useState<string | null>(null);
  const answer = (action: "approve" | "deny") => run(action, { n: d.n, note: note?.trim() || undefined });
  return (
    <div className="pad for-you" id={`decision-${d.n}`}>
      <span>
        <span className="muted" title={`${d.rule}, asked ${when(d.ts)}`}>
          <Who by={d.by} /> asks to run
        </span>{" "}
        <CmdLine cmd={d.line} />
        {d.why ? <span className="small muted for-you-why">{d.why}</span> : null}
        {d.outside ? <span className="small bad-ink for-you-why">As root, outside the cell: it can read your files and reach any address.</span> : null}
        {d.hidden ? <span className="small bad-ink for-you-why">{UNSEEN_NOTE}</span> : null}
      </span>
      <span className="btn-row">
        <button type="button" className="btn primary" disabled={busy} onClick={() => answer("approve")} title={`pentrail approve ${d.n}`}>
          Approve once
        </button>
        <button type="button" className="btn" disabled={busy} onClick={() => answer("deny")} title={`pentrail deny ${d.n}`}>
          Deny
        </button>
        {note === null ? (
          <button type="button" className="link-btn quiet" onClick={() => setNote("")}>
            Add a note
          </button>
        ) : null}
      </span>
      {note !== null ? (
        <input className="input" autoFocus maxLength={200} aria-label="Your note, kept with the answer" placeholder="Your note, kept with the answer" value={note} onChange={(e) => setNote(e.target.value)} />
      ) : null}
      <Said said={said} />
    </div>
  );
}

/** What waits for your yes or no. */
export function Waiting({ project, decisions }: { project: string; decisions: Decision[] }) {
  if (!decisions.length) return <p className="muted">Nothing waits for you.</p>;
  return (
    <div className="card rows">
      {decisions.map((d) => (
        <WaitingDecision key={d.n} project={project} d={d} />
      ))}
    </div>
  );
}

const OBJ_STATUS: Objective["status"][] = ["open", "active", "blocked", "met", "dropped"];
const met = (os: Objective[]) => os.filter((o) => o.status === "met").length;

/** One objective, with its status menu. */
function ObjectiveRow({ project, o }: { project: string; o: Objective }) {
  const { run, busy, said } = useAct(project);
  return (
    <div className="pad" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <div style={{ display: "flex", gap: 10, alignItems: "baseline" }}>
        <span className="muted">O{o.id}</span>
        <span style={{ flex: 1 }}>
          {o.text}
          {o.host ? (
            <span className="small">
              {" "}
              <HostRef host={o.host} />
            </span>
          ) : null}
        </span>
        <select
          className="input input-sm"
          aria-label={`Status of objective ${o.id}`}
          value={o.status}
          disabled={busy}
          onChange={(e) => run("objective_set", { id: o.id, status: e.target.value })}
        >
          {OBJ_STATUS.map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>
      </div>
      {o.status === "blocked" && o.blocker ? <p className="small muted">Blocked: {o.blocker}</p> : null}
      {o.status === "met" && (o.evidence || o.findings?.length) ? (
        <div className="obj-found small muted">
          {o.evidence ? <span>Met: {o.evidence}</span> : null}
          {o.findings?.map((f) => <Ref key={f.id} kind="finding" id={f.id} />)}
        </div>
      ) : null}
      <Said said={said} />
    </div>
  );
}

/** Say what this engagement should achieve. */
function AddObjective({ project }: { project: string }) {
  const { run, busy, said } = useAct(project);
  const [text, setText] = useState("");
  const [host, setHost] = useState("");
  return (
    <form
      className="stack-sm"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run("objective_add", { text: text.trim(), host: host.trim() || undefined })) {
          setText("");
          setHost("");
        }
      }}
    >
      <div className="form-row">
        <label className="field">
          <span>New objective</span>
          <input className="input" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} />
        </label>
        <label className="field" style={{ flex: "0 1 160px" }}>
          <span>On host (optional)</span>
          <input className="input mono" maxLength={300} value={host} onChange={(e) => setHost(e.target.value)} placeholder="e.g. 10.10.10.5" />
        </label>
        <button type="submit" className="btn" disabled={busy || !text.trim()}>
          Add
        </button>
      </div>
      <Said said={said} />
    </form>
  );
}

/** Everything else that waits for you, a line each, with the button or the place that moves it on. */
function ForYou({ items }: { items: TrailFacts["waiting"] }) {
  const [all, setAll] = useState(false);
  const shown = all || items.length <= 4 ? items : items.slice(0, 3);
  return (
    <div className="card rows">
      {shown.map((w) => (
        <div key={`${w.kind}-${w.id}`} className="pad for-you">
          <span>{w.text}</span>
          {w.kind === "round" || w.kind === "draft" ? (
            <Ref kind="round" id={w.round ?? w.id}>
              Open round {w.round ?? w.id}
            </Ref>
          ) : w.kind === "lead" ? (
            <LinkLead lead={Number(w.id)} finding={w.cmd.split(" ").pop() ?? ""} />
          ) : w.cmd.includes("report") ? (
            <Go tab="report" place="rp-ready">
              Open the report
            </Go>
          ) : (
            <Ref kind="finding" id={w.id}>
              Open {w.id}
            </Ref>
          )}
        </div>
      ))}
      {items.length > shown.length ? (
        <div className="pad">
          <button type="button" className="link-btn" onClick={() => setAll(true)}>
            {items.length - shown.length} more
          </button>
        </div>
      ) : null}
    </div>
  );
}

/** Where the project stands, in one sentence. What is as usual is not said. */
function Standing({ s, t }: { s: Status; t: TrailFacts | null }) {
  const c = s.counts;
  const last = t?.latest[0];
  if (!c) return null;
  return (
    <p className="lede">
      {s.target ? (
        <>
          <HostRef host={s.target} />,{" "}
        </>
      ) : null}
      {s.phase}.{" "}
      <Go tab="findings" className="ref">
        {count(c.findings, "finding")}
      </Go>
      ,{" "}
      <Go tab="leads" className="ref">
        {count(c.leads_open, "open lead")}
      </Go>
      ,{" "}
      <Go tab="audit" className="ref">
        {count(c.commands, "command")}
      </Go>
      {last ? `, last at ${when(last.ts)}` : ""}.
      {c.left_there ? (
        <>
          {" "}
          <Go tab="report" place="rp-left" className="ref">
            {c.left_there} still on the target
          </Go>
          .
        </>
      ) : null}
    </p>
  );
}

/** What this engagement should achieve: the list when there is one, else a quiet way to start it. */
function Objectives({ project, os }: { project: string; os: Objective[] }) {
  const [adding, setAdding] = useState(false);
  const add = (
    <button type="button" className="link-btn quiet" onClick={() => setAdding(!adding)} aria-expanded={adding}>
      Add an objective
    </button>
  );
  if (!os.length && !adding) return <p className="small muted">{add}</p>;
  return (
    <Section title="Objectives" id="ov-obj" end={os.length ? <span className="muted">{met(os)} of {os.length} met</span> : null}>
      {os.length ? (
        <div className="card rows">
          {os.map((o) => (
            <ObjectiveRow key={o.id} project={project} o={o} />
          ))}
        </div>
      ) : null}
      {adding ? <AddObjective project={project} /> : <p className="small">{add}</p>}
    </Section>
  );
}

/** A project's central page: where it stands, what waits for you, and what led to what. */
export function Overview({ project, status }: ViewProps) {
  const decisions = useApi<Decision[]>(projectPath(project, "approvals"));
  const objectives = useApi<Objective[]>(projectPath(project, "objectives"));
  const trail = useTrailQuery();
  const asks = (decisions.data ?? []).filter((d) => d.status === "waiting");
  if (!trail) return null;
  const rest = (trail.data?.waiting ?? []).filter((w) => w.kind !== "decision");
  return (
    <div className="stack overview">
      <div>
        <h1 className="title">{project}</h1>
        <Loadable q={status}>{(s) => <Standing s={s} t={trail.data} />}</Loadable>
      </div>
      <Section title="Waiting for you" id="ov-waiting">
        <Loadable q={decisions}>{() => (asks.length ? <Waiting project={project} decisions={asks} /> : null)}</Loadable>
        <Loadable q={trail}>
          {() => (rest.length ? <ForYou items={rest} /> : asks.length || !decisions.data ? null : <p className="muted">Nothing waits for you.</p>)}
        </Loadable>
      </Section>
      <Section title="The trail" id="ov-trail">
        <Loadable q={trail}>
          {(t) =>
            t.threads.length || t.hosts.length ? (
              <TrailMap t={t} />
            ) : (
              <Empty cmd="pentrail capture">It starts with the first host or lead. Record your shell with</Empty>
            )
          }
        </Loadable>
      </Section>
      <Loadable q={objectives}>{(os) => <Objectives project={project} os={os} />}</Loadable>
    </div>
  );
}
