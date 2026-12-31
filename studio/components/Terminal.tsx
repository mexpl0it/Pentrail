"use client";

import { useSearchParams } from "next/navigation";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { count, kilo } from "@/lib/format";
import { withParam } from "@/lib/nav";
import type { FleetRound, FleetWorker, TimelineRow } from "@/lib/types";
import { Said } from "./Confirm";
import { useOpenCommand } from "./Inspector";
import { SteerBox } from "./SteerBox";

// A round's trace as a terminal, the way Claude Code shows a session in verbose mode: ● before
// what a worker says and before each tool call, ⎿ before what came back, every output whole.
// It reads pentrail fleet log --round <n> --full --json, once a second while the round runs.

const TOOL: Record<string, string> = { runs: "Shot", pentrail: "Bash", shell: "Bash", fetches: "WebFetch", reads: "Read" };
const CALLS = new Set([...Object.keys(TOOL), "uses"]);
const RESULTS: Record<string, Tone> = {
  output: "ok", refused: "warn", held: "warn", asks: "warn", claude: "warn", error: "warn", blocked: "bad", failed: "bad",
};
// what "3 problems" walks through; a line Claude Code printed itself is often just a warning
const PROBLEMS = new Set(["refused", "held", "asks", "error", "blocked", "failed", "stalled"]);
const SAID: Record<string, string> = {
  refused: "Refused", held: "Held", asks: "Waits for you", claude: "Claude Code", error: "Error", blocked: "Blocked", failed: "Failed", stalled: "Stalled",
};
type Tone = "ok" | "warn" | "bad" | "pending" | "say" | "dim";
/** A line's text, in parts: plain, the tool's name (b), an aside (dim) or one below it (block). */
type Part = { t: string; as?: "b" | "dim" | "block" };
/** step: the call (or line of its own) it belongs to; call: how many parts name the call, a
 * link when it is command id on the record. */
type Line = { key: string; step: string; agent?: string; mark: "dot" | "elbow" | "prompt"; tone: Tone; parts: Part[];
  call?: number; id?: number; problem?: boolean; ts?: string | null; end?: boolean };

const going = (s?: string) => s === "running" || s === "waiting";
const below = (el: HTMLElement) => el.scrollHeight - el.scrollTop - el.clientHeight;
const text = (l: Line) => l.parts.map((x) => x.t).join("");
/** A step as Claude Code names a tool call: the tool in bold, what it was given in brackets. */
function call(r: TimelineRow): Part[] {
  let tool = TOOL[r.verb];
  let args = `${r.verb === "pentrail" ? "pentrail " : ""}${r.what}`;
  if (r.verb === "uses") {
    const m = /^(\S+)\s*([\s\S]*)$/.exec(r.what);
    tool = m ? (m[1] === "skill" ? "Skill" : m[1]) : r.what;
    args = m ? m[2] : "";
  }
  return [{ t: tool, as: "b" }, { t: `(${args})` }];
}
const clock = (since: string | null | undefined) => {
  const t = since ? new Date(since.replace(" ", "T")).getTime() : NaN;
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};
const spent = (a: FleetWorker) =>
  `${a.turns ?? 0} turn${a.turns === 1 ? "" : "s"}, ${kilo(a.tokens)} tokens${a.cost ? `, $${a.cost.toFixed(2)}` : ""}`;

/** The worker's end, as its last line: done, stopped or failed, with what it spent. */
function ending(w: string, a: FleetWorker): Line | null {
  const end = { key: `${w}-end`, step: `${w}-end`, agent: w, mark: "dot" as const, ts: a.ended, end: true };
  const says = (t: string) => [{ t }];
  if (a.status === "done") return { ...end, tone: "ok", parts: says(`Done: ${spent(a)}`) };
  if (a.status === "stopped") return { ...end, tone: "dim", parts: says(`Stopped${a.why_stopped ? ` by ${a.why_stopped}` : ""}: ${spent(a)}`) };
  if (a.status === "failed") return { ...end, tone: "bad", parts: says(`Failed${a.error ? `: ${a.error}` : ""}`), problem: true };
  return null;
}

/** The rows as terminal lines: a call takes the colour of what came back (grey while it waits),
 * and a command running now shows under its own call with the output so far and a clock.
 * pentrail numbers each worker's calls: a result, and what runs now, carry their call's. */
function lines(rows: TimelineRow[], round: FleetRound, zoom: string | null): Line[] {
  const own = rows.filter((r) => !zoom || r.agent === zoom);
  const running = own.filter((r) => r.verb === "running");
  const steps = own.filter((r) => r.verb !== "running");
  const callOf = (r: TimelineRow) => `${r.agent}#${r.call}`;
  const owner = new Map<string, string>(); // a call's number -> its line, for what came back
  const keys = new Map<TimelineRow, string>(); // counted per worker: the same in All and in its own tab
  const counts = new Map<string | undefined, number>();
  for (const r of steps) {
    const n = counts.get(r.agent) ?? 0;
    counts.set(r.agent, n + 1);
    keys.set(r, `${r.agent}-${n}`);
    if (CALLS.has(r.verb)) owner.set(callOf(r), `${r.agent}-${n}`);
  }
  const under = new Map(running.filter((r) => r.call && owner.has(callOf(r))).map((r) => [owner.get(callOf(r))!, r]));
  const merged = new Set(under.values());
  const last = new Map<string | undefined, string>(); // each worker's last step, for what answers no call
  const out: Line[] = [];
  for (const r of steps) {
    const key = keys.get(r)!;
    const base = { key, step: key, agent: r.agent, ts: r.ts };
    if (CALLS.has(r.verb)) {
      const now = under.get(key);
      const parts = call(r);
      out.push({
        ...base, mark: "dot", call: parts.length, id: r.id,
        tone: now ? "pending" : r.got ? RESULTS[r.got] ?? "ok" : going(round.agents[r.agent ?? ""]?.status) ? "pending" : "ok",
        parts: [
          ...parts,
          ...(now ? [{ t: ` ${clock(now.ts)}`, as: "dim" as const }] : []),
          ...(r.note ? [{ t: r.verb === "runs" ? `why: ${r.note}` : r.note, as: "block" as const }] : []),
        ],
      });
      last.set(r.agent, key);
      if (now) out.push(streaming(now, key));
      continue;
    }
    const step = (r.call && owner.get(callOf(r))) || (last.get(r.agent) ?? key);
    if (r.verb === "says" || r.verb === "reports") {
      out.push({ ...base, mark: "dot", tone: "say", parts: [{ t: [r.what, ...r.lines].join("\n") }] });
      last.set(r.agent, key);
    } else if (r.verb === "told") {
      out.push({ ...base, mark: "prompt", tone: "say", parts: [{ t: r.what }] });
      last.set(r.agent, key);
    } else if (r.verb === "output") {
      out.push({ ...base, step, mark: "elbow", tone: "dim", parts: [{ t: r.lines.join("\n") }] });
    } else {
      const alone = r.verb === "stalled"; // no call of its own: a stall stands by itself
      out.push({
        ...base, step: alone ? key : step, mark: alone ? "dot" : "elbow", tone: alone ? "warn" : RESULTS[r.verb] ?? "dim",
        problem: PROBLEMS.has(r.verb),
        parts: [{ t: `${SAID[r.verb] ?? r.verb}: ${r.what}` }, ...(r.note ? [{ t: ` ${r.note}`, as: "dim" as const }] : [])],
      });
    }
  }
  for (const w of zoom ? [zoom] : round.workers) {
    const end = round.agents[w] ? ending(w, round.agents[w]) : null;
    if (end) {
      const at = out.findIndex((l) => (l.ts ?? "") > (end.ts ?? "~"));
      out.splice(at < 0 ? out.length : at, 0, end);
    }
  }
  running.forEach((r, j) => {
    if (merged.has(r)) return;
    const key = `${r.agent}-run-${j}`;
    const parts = call({ ...r, verb: "runs" });
    out.push({ key, step: key, agent: r.agent, mark: "dot", tone: "pending", ts: r.ts, call: parts.length,
      parts: [...parts, { t: ` ${clock(r.ts)}`, as: "dim" }] });
    out.push(streaming(r, key));
  });
  return out;
}

function streaming(r: TimelineRow, step: string): Line {
  return { key: `${step}-now`, step, agent: r.agent, mark: "elbow", tone: "dim", ts: r.ts, parts: [{ t: r.lines.join("\n") || "…" }] };
}

/** Text with each place the filter found marked. */
function Marked({ t, find }: { t: string; find: string }) {
  if (!find) return t;
  const low = t.toLowerCase();
  const out = [];
  let from = 0;
  for (let at = low.indexOf(find); at >= 0; at = low.indexOf(find, from)) {
    out.push(t.slice(from, at), <mark key={at}>{t.slice(at, at + find.length)}</mark>);
    from = at + find.length;
  }
  return [...out, t.slice(from)];
}

/** One line's text; the call of a command on the record opens it (output, evidence, hash). */
function Text({ l, find }: { l: Line; find: string }) {
  const params = useSearchParams();
  const open = useOpenCommand();
  const show = (x: Part, i: number) => {
    const t = <Marked t={x.t} find={find} />;
    return x.as === "b" ? <b key={i}>{t}</b> : x.as ? <span key={i} className={x.as === "block" ? "console-dim console-block" : "console-dim"}>{t}</span> : <Fragment key={i}>{t}</Fragment>;
  };
  const named = l.parts.slice(0, l.call ?? 0).map(show);
  const { id } = l;
  return (
    <span className="console-text">
      {named.length ? (
        <span className="console-call">
          {id && open ? (
            <a href={withParam(params, "cmd", id)} title={`Open command #${id}: its output and evidence`}
              onClick={(e) => {
                if (e.metaKey || e.ctrlKey || e.shiftKey) return; // a new tab, as with any link
                e.preventDefault();
                open(id);
              }}>
              {named}
            </a>
          ) : (
            named
          )}
        </span>
      ) : null}
      {l.parts.slice(l.call ?? 0).map((x, i) => show(x, i + named.length))}
    </span>
  );
}

export function Terminal({
  project,
  round,
  names,
  zoom,
  onZoom,
  own,
}: {
  project: string;
  round: FleetRound;
  names: Record<string, string>;
  zoom: string | null;
  onZoom: (id: string | null) => void;
  own?: boolean;
}) {
  const q = useApi<TimelineRow[]>(projectPath(project, `fleet_trace/${round.n}`));
  const live = going(round.status);
  const { reload, loading } = q;
  useEffect(() => {
    if (!live || loading) return; // the next read once this one is in: a slow one never piles up
    let t = 0;
    const tick = () => {
      if (document.visibilityState === "visible") reload();
      else t = window.setTimeout(tick, 1000); // a hidden tab reads nothing, and reads again once shown
    };
    t = window.setTimeout(tick, 1000);
    return () => clearTimeout(t);
  }, [live, loading, reload, q.data]);
  const act = useAct(project);
  const body = useRef<HTMLDivElement>(null);
  const [follow, setFollow] = useState(true);
  const [filter, setFilter] = useState("");
  const [here, setHere] = useState<string | null>(null); // the problem you jumped to
  const jumped = useRef(0); // when the pane last moved by itself: the scroll that follows is not yours
  const find = filter.trim().toLowerCase();
  useLayoutEffect(() => {
    if (follow && body.current) body.current.scrollTop = body.current.scrollHeight;
  }, [q.data, zoom, follow, find]);
  const name = (w: string) => names[round.agents[w]?.profile] ?? round.agents[w]?.profile ?? w;
  const every = q.data ? lines(q.data, round, zoom) : [];
  const hits = new Set(every.filter((l) => text(l).toLowerCase().includes(find)).map((l) => l.step));
  const shown = find ? every.filter((l) => hits.has(l.step)) : every;
  const problems = shown.filter((l) => l.problem).map((l) => l.key);
  const at = here ? problems.indexOf(here) : -1;
  const sift = (words: string) => {
    jumped.current = Date.now(); // fewer lines, a shorter pane: that is no scroll to the end
    setFilter(words);
  };
  const next = () => {
    const key = problems[(at + 1) % problems.length];
    const pane = body.current;
    const el = pane?.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"]`);
    if (pane && el) {
      jumped.current = Date.now();
      pane.scrollTop += el.getBoundingClientRect().top - pane.getBoundingClientRect().top - pane.clientHeight / 3;
      setFollow(!live && below(pane) < 32); // more may come: stay at the problem
    }
    setHere(key);
  };
  const zoomed = zoom ? round.agents[zoom] : undefined;
  const page = `/trace/?p=${encodeURIComponent(project)}&n=${round.n}${zoom ? `&a=${zoom}` : ""}`;
  return (
    <div className={own ? "console own" : "console"}>
      <div className="console-bar">
        {own ? (
          <span className="console-title">
            Round {round.n} <span>{project}</span>
          </span>
        ) : null}
        <div className="console-tabs" role="group" aria-label={`Round ${round.n}: whose steps`}>
          <button type="button" aria-pressed={!zoom} onClick={() => onZoom(null)}>
            All
          </button>
          {round.workers.map((w) => (
            <button key={w} type="button" aria-pressed={zoom === w} onClick={() => onZoom(w)} title={`Only ${w}: its session`}>
              {name(w)} <span>{w}</span>
            </button>
          ))}
        </div>
        {problems.length ? (
          <button type="button" className="console-problems" onClick={next} title="Go to the next refusal, block, failure, stall or question">
            <span aria-live="polite">
              {at >= 0 ? `${at + 1} of ` : ""}
              {count(problems.length, "problem")}
            </span>
          </button>
        ) : null}
        <label className="console-filter">
          <span className="sr-only">Filter steps</span>
          <input type="text" value={filter} placeholder="Filter steps" spellCheck={false} autoComplete="off"
            onChange={(e) => sift(e.target.value)} onKeyDown={(e) => e.key === "Escape" && sift("")} />
        </label>
        {!own ? (
          <a className="console-link" href={page} target="_blank" rel="noopener" title="The same terminal on a page of its own">
            Own window
          </a>
        ) : null}
      </div>
      <div className="console-view">
      <div className="console-body" ref={body} tabIndex={0} aria-label={`Round ${round.n}'s trace`}
        onScroll={(e) => {
          const el = e.currentTarget;
          if (Date.now() - jumped.current > 200) setFollow(below(el) < 32);
        }}>
        {zoomed ? (
          <div className="console-line prompt task">
            <span className="console-mark prompt" aria-hidden="true">&gt;</span>
            <span className="console-text">{zoomed.task}</span>
          </div>
        ) : null}
        {q.error ? <p className="console-dim">{q.error}</p> : null}
        {q.data && !shown.length ? (
          <p className="console-dim">
            {find ? `No step contains "${filter.trim()}".` : zoomed && zoomed.status === "queued" ? (zoomed.profile === "observer" ? "On call: it looks when a worker stalls." : "Queued: it starts when a place is free.") : "Nothing yet: no step taken."}
          </p>
        ) : null}
        {shown.map((l, i) => (
          <div key={l.key} data-key={l.key}
            className={`console-line ${l.mark} ${l.tone}${l.end ? " end" : ""}${l.key === here ? " here" : ""}`}>
            {zoom ? null : <span className="console-who">{i === 0 || shown[i - 1].agent !== l.agent ? l.agent : ""}</span>}
            <span className={`console-mark ${l.mark}`} aria-hidden="true">
              {l.mark === "prompt" ? ">" : null}
            </span>
            <Text l={l} find={find} />
          </div>
        ))}
        {!q.data && !q.error ? <p className="console-dim">Reading the record…</p> : null}
      </div>
      {!follow ? (
        <button type="button" className="console-jump" onClick={() => setFollow(true)}>
          Jump to latest
        </button>
      ) : null}
      </div>
      {zoom && zoomed && going(zoomed.status) ? (
        <div className="console-input">
          <SteerBox project={project} id={zoom} run={act.run} busy={act.busy} className="console-steer" lead=">"
            draft={round.drafts.find((x) => x.for === zoom && x.status === "waiting")} />
          <Said said={act.said} />
        </div>
      ) : null}
    </div>
  );
}
