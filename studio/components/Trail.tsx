"use client";

import Link from "next/link";
import { createContext, useContext, type ReactNode } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi, type Query } from "@/lib/api";
import { who } from "@/lib/format";
import { PLACES, reveal, workspaceHref } from "@/lib/nav";
import type { Thread, TrailFacts } from "@/lib/types";
import { Said } from "./Confirm";
import { CmdId } from "./Inspector";

// The red thread: what led to what, the same on every screen. pentrail works it out once
// (pentrail trail); this only draws it. A red line means "led to"; it turns grey where the
// thread has not got to yet. Every id, agent, host and round goes to its own place.

const Ctx = createContext<{ project: string; q: Query<TrailFacts> } | null>(null);

/** Read the trail once for all of a project's screens. */
export function TrailProvider({ project, children }: { project: string; children: ReactNode }) {
  const q = useApi<TrailFacts>(projectPath(project, "trail"));
  return <Ctx.Provider value={{ project, q }}>{children}</Ctx.Provider>;
}

export function useTrail(): TrailFacts | null {
  return useContext(Ctx)?.q.data ?? null;
}

export function useTrailQuery(): Query<TrailFacts> | null {
  return useContext(Ctx)?.q ?? null;
}

/** A link to a place on a tab. It also goes there when the page is already on that tab. */
export function Go({
  tab,
  place,
  more,
  title,
  className,
  children,
}: {
  tab: string;
  place?: string;
  more?: Record<string, string>;
  title?: string;
  className?: string;
  children: ReactNode;
}) {
  const project = useContext(Ctx)?.project ?? "";
  return (
    <Link href={workspaceHref(project, tab, more, place)} title={title} className={className} onClick={() => place && reveal(place)}>
      {children}
    </Link>
  );
}

type Kind = keyof typeof PLACES;

/** A thing in the record, by its kind and id: "lead 3", "F01", "decision 2", "round 1", a host. */
export function Ref({ kind, id, children }: { kind: Kind; id: number | string; children?: ReactNode }) {
  const t = useTrail();
  const title = kind === "lead" ? t?.leads[id]?.text : kind === "finding" ? t?.findings[id]?.title : undefined;
  const text = kind === "finding" || kind === "host" ? id : `${kind} ${id}`;
  return (
    <Go {...PLACES[kind](id)} title={title} className={kind === "host" ? "ref mono" : "ref"}>
      {children ?? text}
    </Go>
  );
}

/** Who did it. A worker of the fleet goes to its session in its round. */
export function Who({ by }: { by: string | null | undefined }) {
  const a = useTrail()?.agents[by ?? ""];
  if (!a || !by) return <>{who(by)}</>;
  return (
    <Go tab="fleet" more={{ agent: by }} place={`round-${a.round}`} title={`${a.name}, round ${a.round}: its session`} className="ref">
      {by}
    </Go>
  );
}

/** A host on record, as a link; one that is not, as it is written. */
export function HostRef({ host }: { host: string }) {
  const known = useTrail()?.hosts.some((h) => h.host === host);
  return known ? <Ref kind="host" id={host} /> : <span className="mono">{host}</span>;
}

type Of = { commands?: number[]; lead?: number; finding?: string; agents?: string[]; host?: string; port?: number };

/** The threads that hold a thing. */
export function threadsOf(t: TrailFacts | null, of: Of): Thread[] {
  if (!t) return [];
  return t.threads.filter(
    (x) =>
      of.commands?.some((c) => x.commands.includes(c) || x.also.includes(c) || x.retests.includes(c)) ||
      (of.lead !== undefined && (x.leads.includes(of.lead) || x.maybe.includes(of.lead))) ||
      (of.finding !== undefined && x.finding === of.finding) ||
      of.agents?.some((a) => [...x.commands, ...x.also].some((c) => t.commands[c]?.by === a) || [...x.leads, ...x.maybe].some((l) => t.leads[l]?.by === a)) ||
      (of.host !== undefined && x.host === of.host && (of.port === undefined || x.port === of.port)),
  );
}

/** The red line between two things; grey where the thread has not got to. */
export function Line({ off }: { off?: boolean }) {
  return <i className={off ? "thread-ln off" : "thread-ln"} aria-hidden="true" />;
}

/** What came of a command, an agent's work, a run or a service: its findings, and how many
 *  leads. Nothing when nothing did. */
export function LedTo(of: Of) {
  const t = useTrail();
  // a lead typed after a command did not come from it: the record only says which came last
  const xs = threadsOf(t, of).filter((x) => !of.commands || !x.after);
  const findings = [...new Set(xs.flatMap((x) => (x.finding ? [x.finding] : [])))];
  const leads = [...new Set(xs.filter((x) => !x.finding).flatMap((x) => x.leads))];
  if (!findings.length && !leads.length) return null;
  return (
    <span className="led-to">
      <span className="sr-only">led to </span>
      <Line />
      {findings.slice(0, 3).map((f) => (
        <Ref key={f} kind="finding" id={f} />
      ))}
      {findings.length > 3 ? (
        <Go tab="findings" className="ref">
          {findings.length - 3} more findings
        </Go>
      ) : null}
      {leads.length === 1 ? (
        <Ref kind="lead" id={leads[0]} />
      ) : leads.length ? (
        <Go tab="leads" place={`lead-${leads[0]}`} className="ref">
          {leads.length} leads
        </Go>
      ) : null}
    </span>
  );
}

/** The commands a thread starts with: "#2 #9 curl, a3". */
export function Start({ x }: { x: Thread }) {
  const t = useTrail();
  const first = t?.commands[x.commands[0]];
  if (!x.commands.length) return <span className="muted">no command</span>;
  return (
    <>
      {x.after ? <span className="muted">after </span> : null}
      {x.commands.map((c) => (
        <CmdId key={c} id={c} />
      ))}{" "}
      {first?.prog}
      {first && first.by !== "you" ? (
        <span className="muted">
          , <Who by={first.by} />
        </span>
      ) : null}
    </>
  );
}

/** A finding's thread on one line, on that finding's own place: command, leads, what is next. */
export function ThreadLine({ x }: { x: Thread }) {
  const leads = [...x.leads, ...x.maybe];
  return (
    <span className="thread">
      <span>
        <Start x={x} />
      </span>
      {leads.length ? (
        <>
          <Line />
          <span>
            {x.leads.map((l, i) => (
              <span key={l}>
                {i ? ", " : ""}
                <Ref kind="lead" id={l} />
              </span>
            ))}
            {x.maybe.map((l, i) => (
              <span key={l} className="muted" title="Looks like this finding; yours to say so">
                {i || x.leads.length ? ", " : ""}
                <Ref kind="lead" id={l} />?
              </span>
            ))}
          </span>
        </>
      ) : null}
      {x.next ? (
        <>
          <Line off={x.next.kind !== "ready"} />
          <span className="muted">{x.next.text}</span>
        </>
      ) : null}
    </span>
  );
}

/** "Lead 12 looks like F01": one click ties them together, one says it is not. pentrail only suggests it. */
export function LinkLead({ lead, finding, label = "Link them" }: { lead: number; finding: string; label?: string }) {
  const project = useContext(Ctx)?.project ?? "";
  const { run, busy, said } = useAct(project);
  return (
    <span className="btn-row">
      <button type="button" className="btn" disabled={busy} onClick={() => run("lead_link", { id: lead, finding })}
        title={`pentrail vector link ${lead} ${finding}`}>
        {label}
      </button>
      <button type="button" className="link-btn quiet" disabled={busy} onClick={() => run("lead_unlink", { id: lead, finding })}
        aria-label={`Lead ${lead} is not part of ${finding}`} title={`Stop suggesting it: pentrail vector unlink ${lead} ${finding}`}>
        No
      </button>
      {said && !said.ok ? <Said said={said} /> : null}
    </span>
  );
}
