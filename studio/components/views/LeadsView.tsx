"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import type { Lead } from "@/lib/types";
import { Said } from "../Confirm";
import { CmdId } from "../Inspector";
import { Empty, Loadable } from "../Loadable";
import { HostRef, Line, LinkLead, Ref, threadsOf, useTrail, Who } from "../Trail";
import { WhyForm, WhyLine } from "../Why";
import type { ViewProps } from "./types";

const COLUMNS: { status: Lead["status"]; label: string; none: string }[] = [
  { status: "open", label: "Open", none: "No open leads." },
  { status: "working", label: "Working", none: "Nothing you are working on." },
  { status: "dead", label: "Dead", none: "Nothing ruled out yet." },
  { status: "done", label: "Done", none: "Nothing confirmed yet." },
];

/** How a lead that came to no finding ended, in pentrail's words. */
const ENDED: Partial<Record<Lead["status"], string>> = { dead: "Ruled out", done: "Done, no finding" };

/** A lead: what it is, and under it where it came from and why it ended. Moving it, and saying why, are there when you point at it. */
function LeadRow({ project, l, hosts }: { project: string; l: Lead; hosts: boolean }) {
  const { run, busy, said } = useAct(project);
  const [saying, setSaying] = useState(false);
  const ended = l.finding ? undefined : ENDED[l.status];
  const t = useTrail();
  const x = threadsOf(t, { lead: l.id })[0];
  const like = x?.maybe.includes(l.id) ? x.finding : null; // looks like this finding
  const src = t?.leads[l.id];
  return (
    <article className="pad lead" id={`lead-${l.id}`}>
      <div className="lead-top">
        <p style={{ overflowWrap: "anywhere" }}>{l.desc}</p>
        <select
          className="input input-sm on-hover"
          aria-label={`Status of lead ${l.id}`}
          value={l.status}
          disabled={busy}
          onChange={(e) => run("lead", { id: l.id, status: e.target.value })}
        >
          {COLUMNS.map((c) => (
            <option key={c.status} value={c.status}>
              {c.label}
            </option>
          ))}
        </select>
      </div>
      <p className="small muted">
        Lead {l.id}
        {hosts && l.host ? (
          <>
            , <HostRef host={l.host} />
          </>
        ) : null}
        {src?.from ? (
          <>
            {src.after ? ", after " : ", from "}
            <CmdId id={src.from} />
          </>
        ) : null}
        {l.who !== "you" ? (
          <>
            {" "}
            by <Who by={l.who} />
          </>
        ) : null}
        {l.finding ? (
          <>
            {" "}
            <Line /> <Ref kind="finding" id={l.finding} />{" "}
            <button type="button" className="link-btn quiet on-hover" disabled={busy} onClick={() => run("lead_unlink", { id: l.id, finding: l.finding ?? "" })}
              title={`pentrail vector unlink ${l.id}`}>
              Not part of it
            </button>
          </>
        ) : null}
        {ended && !saying ? (
          <>
            {" "}
            <button type="button" className="link-btn quiet on-hover" onClick={() => setSaying(true)} title={`pentrail vector ${l.status} ${l.id} <why>`}>
              {l.why ? "Change why" : "Say why"}
            </button>
          </>
        ) : null}
      </p>
      {saying && ended ? (
        <WhyForm label={`Why lead ${l.id} ended`} was={l.why} busy={busy} save={(note) => run("lead", { id: l.id, status: l.status, note })} cancel={() => setSaying(false)} />
      ) : (
        <WhyLine label={ended ?? "Why"} why={l.why} by={l.status_by} on={l.rests_on} />
      )}
      {like ? (
        <div className="lead-of small">
          <span>
            Looks like <Ref kind="finding" id={like} />
          </span>
          <LinkLead lead={l.id} finding={like} label="It is" />
        </div>
      ) : null}
      <Said said={said} />
    </article>
  );
}

export function LeadsView({ project }: ViewProps) {
  const q = useApi<Lead[]>(projectPath(project, "leads"));
  return (
    <div className="stack">
      <div>
        <h1 className="title">Leads</h1>
        <p className="lede">The ways in you follow. Point at one to move it.</p>
      </div>
      <Loadable q={q}>
        {(leads) =>
          leads.length ? (
            <div className="board">
              {COLUMNS.map((col) => {
                const ls = leads.filter((l) => l.status === col.status);
                return (
                  <section key={col.status} className="board-col" aria-label={col.label}>
                    <div className="sect-head">
                      <h2>{col.label}</h2>
                      <span className="counter">{ls.length}</span>
                    </div>
                    {ls.length ? (
                      <div className="card rows">
                        {ls.map((l) => (
                          <LeadRow key={l.id} project={project} l={l} hosts={new Set(leads.map((x) => x.host)).size > 1} />
                        ))}
                      </div>
                    ) : (
                      <p className="muted small">{col.none}</p>
                    )}
                  </section>
                );
              })}
            </div>
          ) : (
            <Empty cmd={'pentrail vector add "<what you saw>" -t <type>'}>
              No leads yet. Tools add them as they find something; add one yourself with
            </Empty>
          )
        }
      </Loadable>
    </div>
  );
}
