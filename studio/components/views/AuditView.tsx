"use client";

import { useSearchParams } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { projectPath, useApi } from "@/lib/api";
import { actorClass, count, duration, when, who } from "@/lib/format";
import { commandsOf, type Blocked, type Command, type Grep, type Run, type Trace, type Verify } from "@/lib/types";
import { Chip } from "../Chip";
import { CmdLine } from "../CmdLine";
import { CmdId } from "../Inspector";
import { Empty, Loadable } from "../Loadable";
import { Section } from "../Section";
import { LedTo, Ref, useTrail, Who } from "../Trail";
import type { ViewProps } from "./types";

type Step = { kind: "cmd"; c: Command } | { kind: "blocked"; b: Blocked; n: number };

/** Commands and what the guards stopped, in the order they happened. */
function stepsOf(t: Trace): Step[] {
  const steps: Step[] = commandsOf(t).map((c) => ({ kind: "cmd", c }));
  (t.blocked ?? []).forEach((b, n) => steps.push({ kind: "blocked", b, n }));
  const ts = (s: Step) => (s.kind === "cmd" ? s.c.ts : s.b.ts);
  return steps.sort((x, y) => ts(x).localeCompare(ts(y)) || (x.kind === "cmd" && y.kind === "cmd" ? x.c.id - y.c.id : 0));
}

/** An attempt a guard stopped: a crossed red point on the trail, with the guard and why. */
function BlockedStep({ b, guards }: { b: Blocked; guards: Record<string, string> }) {
  const named = (b.guard === "pete-rule" || b.guard === "your-rule") && b.why; // the reason names the rule
  return (
    <li className="trail-step blocked">
      <div className="trail-row">
        <span className="trail-dot" aria-hidden="true" />
        <div className="trail-body">
          <div className="trail-meta">
            <b>
              <Who by={b.by} />
            </b>
            <span className="muted">{when(b.ts)}</span>
          </div>
          <CmdLine cmd={b.line} className="trail-cmd" what="command it tried" />
          <p className="small blocked-why">
            {named ? (
              `Blocked by ${b.why}`
            ) : (
              <>
                Blocked by {guards[b.guard] ?? b.guard}
                {b.why ? <span className="muted">: {b.why}</span> : null}
              </>
            )}
          </p>
        </div>
      </div>
    </li>
  );
}

/** The trail: one line through every command, who ran it, why, and how it ended; and every
 *  attempt a guard stopped. */
function Trail({ t, runOf, newest }: { t: Trace; runOf: Map<number, string>; newest: boolean }) {
  const steps = stepsOf(t);
  const list = newest ? steps.reverse() : steps;
  const facts = useTrail();
  const allowed = (id: number) => facts?.commands[id]?.decision ?? null;
  let last: string | undefined;
  return (
    <ol className="trail">
      {list.map((s) => {
        if (s.kind === "blocked") return <BlockedStep key={`b${s.n}`} b={s.b} guards={t.guards ?? {}} />;
        const c = s.c;
        const run = runOf.get(c.id) ?? "";
        const head = run !== last ? run : null;
        last = run;
        return (
          <li key={c.id} className={`trail-step ${actorClass(c.by)}`}>
            {head ? <p className="trail-run">{head}</p> : null}
            <div className="trail-row">
              <span className="trail-dot" aria-hidden="true" />
              <div className="trail-body">
                <div className="trail-meta">
                  <CmdId id={c.id} />
                  <b>
                    <Who by={c.by} />
                  </b>
                  <span className="muted">
                    {when(c.ts)}, {c.source}
                    {c.dur ? `, ${duration(c.dur)}` : ""}
                  </span>
                  {c.rc === null ? null : c.rc === 0 ? null : <Chip tone="bad">exit {c.rc}</Chip>}
                  <LedTo commands={[c.id]} />
                </div>
                <CmdLine cmd={c.cmd} className="trail-cmd" />
                {c.why ? <p className="small muted">why: {c.why}</p> : null}
                {c.dropped?.length ? <p className="small bad-ink">the cell kept it from {c.dropped.slice(0, 6).join(", ")}{c.dropped.length > 6 ? ` and ${c.dropped.length - 6} more` : ""}</p> : null}
                {allowed(c.id) ? (
                  <p className="small muted">
                    after your yes: <Ref kind="decision" id={allowed(c.id)!} />
                  </p>
                ) : null}
              </div>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function Chain({ project }: { project: string }) {
  const [n, setN] = useState(0);
  const q = useApi<Verify>(n ? `${projectPath(project, "verify")}?n=${n}` : projectPath(project, "verify"));
  return (
    <Section title="Logbook chain" id="au-chain" end={<button type="button" className="btn" onClick={() => setN(n + 1)}>Verify now</button>}>
      <Loadable q={q}>
        {(v) => (
          <div className="card pad">
            <p style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <Chip tone={v.ok ? "ok" : "bad"}>{v.ok ? "intact" : "changed"}</Chip>
              <span>
                {count(v.logbook.entries, "logbook line")} since {when(v.logbook.start)}, {count(v.evidence.ok, "evidence file")} as recorded
              </span>
            </p>
            {!v.ok ? (
              <ul className="small" style={{ margin: "8px 0 0", paddingLeft: 18 }}>
                {v.logbook.changed.map(([n2, l]) => (
                  <li key={`c${n2}`}>line {n2} changed: {l}</li>
                ))}
                {v.logbook.added.map(([n2, l]) => (
                  <li key={`a${n2}`}>line {n2} added outside pentrail: {l}</li>
                ))}
                {v.logbook.removed ? <li>{count(v.logbook.removed, "line")} removed</li> : null}
                {v.evidence.changed.map((f) => (
                  <li key={f}>evidence changed: {f}</li>
                ))}
                {v.evidence.missing.map((f) => (
                  <li key={f}>evidence missing: {f}</li>
                ))}
              </ul>
            ) : null}
            <p className="small muted" style={{ marginTop: 8 }}>
              Head <span className="mono">{v.logbook.head.slice(0, 16)}</span>. The same check in the terminal: <code>pentrail verify</code>
            </p>
          </div>
        )}
      </Loadable>
    </Section>
  );
}

function Search({ project }: { project: string }) {
  const asked = useSearchParams().get("q") ?? ""; // the palette's "Search the recorded output for …"
  const [text, setText] = useState(asked);
  useEffect(() => setText(asked), [asked]);
  const [q, setQ] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setQ(text.trim()), 300);
    return () => clearTimeout(t);
  }, [text]);
  const res = useApi<Grep>(q ? `${projectPath(project, "grep")}?q=${encodeURIComponent(q)}` : null);
  return (
    <Section title="Search the recorded output" id="au-grep">
      <input
        className="input"
        type="search"
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="A word or a regular expression, e.g. signing|anonymous"
        aria-label="Search the recorded output"
        spellCheck={false}
      />
      {q ? (
        <Loadable q={res}>
          {(g) =>
            g.matches.length ? (
              <div className="stack" style={{ gap: 8 }}>
                {g.matches.map((m) => (
                  <div key={m.id} className="card">
                    <div className="pad" style={{ display: "flex", gap: 8, alignItems: "baseline", flexWrap: "wrap" }}>
                      <CmdId id={m.id} />
                      <CmdLine cmd={m.cmd} />
                      <span className="muted small">
                        <Who by={m.by} />, {when(m.ts)}
                      </span>
                      <LedTo commands={[m.id]} />
                    </div>
                    <pre className="term grep">
                      {m.lines.map((l) => (
                        <span key={l.n} className={l.match ? "hit" : ""}>
                          <span className="ln">{l.n}</span>
                          {l.text}
                          {"\n"}
                        </span>
                      ))}
                    </pre>
                  </div>
                ))}
              </div>
            ) : (
              <p className="muted">Nothing recorded matches {q}.</p>
            )
          }
        </Loadable>
      ) : (
        <p className="small muted">
          Searches every command&apos;s recorded output, the same as <code>pentrail trace --grep</code>.
        </p>
      )}
    </Section>
  );
}

export function AuditView({ project }: ViewProps) {
  const trace = useApi<Trace>(projectPath(project, "trace"));
  const runs = useApi<Run[]>(projectPath(project, "runs"));
  const [newest, setNewest] = useState(true);
  const runOf = useMemo(() => {
    const m = new Map<number, string>();
    for (const r of runs.data ?? []) for (const id of r.ids) if (!m.has(id)) m.set(id, r.label.toLowerCase().includes(who(r.who).toLowerCase()) ? r.label : `${r.label}, ${who(r.who)}`);
    return m;
  }, [runs.data]);
  return (
    <div className="grid2 audit">
      <div className="stack">
        <div>
          <h1 className="title">Audit trail</h1>
          <p className="lede">
            Every recorded command and every attempt a guard stopped: who, why, and how it ended. Open an id to read its
            output.
          </p>
        </div>
        <Loadable q={trace}>
          {(t) => {
            return commandsOf(t).length || t.blocked?.length ? (
              <>
                <div className="seg" role="group" aria-label="Order">
                  <button type="button" aria-pressed={newest} onClick={() => setNewest(true)}>
                    Newest first
                  </button>
                  <button type="button" aria-pressed={!newest} onClick={() => setNewest(false)}>
                    Oldest first
                  </button>
                </div>
                <Trail t={t} runOf={runOf} newest={newest} />
              </>
            ) : (
              <Empty cmd="pentrail capture">Nothing recorded yet. Record your shell with</Empty>
            );
          }}
        </Loadable>
      </div>
      <div className="stack">
        <Chain project={project} />
        <Search project={project} />
      </div>
    </div>
  );
}
