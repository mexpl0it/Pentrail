"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { useAct, type Fields } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { hostOf, kilo as k, when, who } from "@/lib/format";
import { workspaceHref } from "@/lib/nav";
import type { Models, Decision, Draft, FleetAgent, FleetProfile, FleetRound, FleetWorker } from "@/lib/types";
import { Chip } from "../Chip";
import { CmdLine, UNSEEN_NOTE } from "../CmdLine";
import { Confirm, Said } from "../Confirm";
import { Empty, Loadable } from "../Loadable";
import { Section } from "../Section";
import { SteerBox } from "../SteerBox";
import { Terminal } from "../Terminal";
import { LedTo } from "../Trail";
import type { ViewProps } from "./types";

// The fleet, as 'pentrail fleet' shows it: rounds of workers you approve, each worker live
// (its command, its budget, what it waits for, whether it is stuck), and its transcript.
// Everything here is a command you could type: approve, run, steer, stop, answer.

export function FleetView({ project }: ViewProps) {
  const rounds = useApi<FleetRound[]>(projectPath(project, "fleet_rounds"));
  const agents = useApi<FleetAgent[]>(projectPath(project, "fleet"));
  const decisions = useApi<Decision[]>(projectPath(project, "approvals"));
  const profiles = useApi<FleetProfile[]>(projectPath(project, "fleet_profiles"));
  const { run, busy, said } = useAct(project);
  const models = useApi<Models>(projectPath(project, "models"));
  const live = Object.fromEntries((agents.data ?? []).map((a) => [a.name, a]));
  const names = Object.fromEntries((profiles.data ?? []).map((p) => [p.key, p.name]));
  const waiting = (decisions.data ?? []).filter((d) => d.status === "waiting");
  return (
    <div className="stack">
      <div>
        <h1 className="title">Fleet</h1>
        <p className="lede">
          Rounds of workers you approve. Each runs as a Claude Code session under its own id, through the guardrail, and
          stops at its budget.
        </p>
        <div className="btn-row">
          <button type="button" className="btn" disabled={busy} onClick={() => run("fleet_propose")}>
            Propose a round
          </button>
          <Said said={said} />
        </div>
      </div>
      <Loadable q={rounds}>
        {(rs) =>
          rs.length ? (
            <>
              {rs
                .slice()
                .reverse()
                .map((r) => (
                  <Round key={r.n} project={project} r={r} live={live} names={names} waiting={waiting} models={models.data} modelsError={models.error} />
                ))}
            </>
          ) : (
            <Empty cmd="pentrail fleet propose">No round yet. Propose one from what is left in scope:</Empty>
          )
        }
      </Loadable>
      <Loadable q={profiles}>{(ps) => <Team profiles={ps} />}</Loadable>
    </div>
  );
}

type Ask = null | "approve" | "run" | "stop" | "answer";

/** One round: who proposed and approved it, its workers, and what you can do with it now. */
function Round({
  project,
  r,
  live,
  names,
  waiting,
  models,
  modelsError,
}: {
  project: string;
  r: FleetRound;
  live: Record<string, FleetAgent>;
  names: Record<string, string>;
  waiting: Decision[];
  models: Models | null;
  modelsError: string | null;
}) {
  const { run, busy, said, clear } = useAct(project);
  const [ask, setAsk] = useState<Ask>(null);
  const [why, setWhy] = useState("");
  const [trace, setTrace] = useState(false);
  const [zoom, setZoom] = useState<string | null>(null);
  const asked = useSearchParams().get("agent"); // a link to one worker opens its session
  useEffect(() => {
    if (asked && r.workers.includes(asked)) {
      setZoom(asked);
      setTrace(true);
    }
  }, [asked]); // eslint-disable-line react-hooks/exhaustive-deps
  const started = r.workers.some((w) => !["proposed", "approved", "queued"].includes(r.agents[w]?.status ?? "proposed"));
  const questions = waiting.filter((d) => r.workers.includes(d.by));
  // what the answer dialog lists, fixed when it opens: a question that comes in later waits
  const [seen, setSeen] = useState<Decision[]>([]);
  const later = questions.filter((d) => !seen.some((s) => s.n === d.n)).length;
  const going = r.status === "running" || r.status === "waiting";
  // a model has another address than you approved: nothing runs there without a new yes
  const moved = r.status !== "running" && r.workers.some((w) => r.agents[w].moved);
  const known = (m?: string) => m === "claude" || models?.endpoints.some((e) => e.name === m);
  const modelOf = (w: string) => (moved && known(r.agents[w].model) ? r.agents[w].model : models?.profiles[r.agents[w].profile]) ?? "claude";
  const on = (w: string) => models?.labels[modelOf(w)] ?? modelOf(w);
  const host = (w: string) => models?.endpoints.find((e) => e.name === modelOf(w))?.host ?? modelOf(w);
  // the workers this approval is about, and where what they read goes: exactly this goes along with the yes
  const about = moved && r.status !== "proposed" ? r.workers.filter((w) => r.agents[w].moved) : r.workers;
  const [to, setTo] = useState<string[]>([]);
  const close = () => {
    setAsk(null);
    setWhy("");
    clear();
  };
  const yes = (action: string, fields: Fields) => run(action, fields).then((ok) => ok && setAsk(null));
  const status = r.status === "done" ? null : r.status + (r.why_stopped ? ` by ${r.why_stopped}` : "");
  return (
    <Section
      id={`round-${r.n}`}
      className="round"
      title={
        <>
          Round {r.n} {status ? <Chip tone={r.status === "stopped" ? "neutral" : "warn"}>{status}</Chip> : null}
        </>
      }
      end={
        <span className="round-end">
          <span className="muted small">
            proposed by {who(r.by)} {when(r.ts)}
            {r.approved ? `, approved by ${who(r.approved.by)}` : ""}
          </span>
          {started || trace ? (
            <span className="seg" role="group" aria-label={`Round ${r.n}`}>
              <button type="button" aria-pressed={!trace} onClick={() => setTrace(false)}>
                Workers
              </button>
              <button type="button" aria-pressed={trace} onClick={() => setTrace(true)}
                title={`Every worker's steps as a live terminal: pentrail fleet log --follow`}>
                Trace
              </button>
            </span>
          ) : null}
        </span>
      }
    >
      {trace ? (
        <Terminal project={project} round={r} names={names} zoom={zoom} onZoom={setZoom} />
      ) : (
        <div className="card rows">
          {r.workers.map((w) => (
            <Worker
              key={w}
              project={project}
              id={w}
              a={r.agents[w]}
              l={live[w]}
              draft={r.drafts.find((x) => x.for === w && x.status === "waiting")}
              name={names[r.agents[w]?.profile] ?? r.agents[w]?.profile ?? w}
              onOpen={() => {
                setZoom(w);
                setTrace(true);
              }}
            />
          ))}
        </div>
      )}
      <div className="btn-row">
        {r.status === "proposed" || moved ? (
          <button type="button" className="btn primary" disabled={!models}
            onClick={() => {
              setTo([...new Set(about.map(host))].sort());
              setAsk("approve");
            }}
            title={!models ? "Reading where its models are" : moved ? "Its model has another address than the one you approved" : undefined}>
            Approve round {r.n}
            {moved ? " again" : ""}
          </button>
        ) : null}
        {r.status === "approved" && !moved ? (
          <button type="button" className="btn primary" onClick={() => setAsk("run")}>
            Run round {r.n}
          </button>
        ) : null}
        {questions.length ? (
          <button
            type="button"
            className="btn primary"
            onClick={() => {
              setSeen(questions);
              setAsk("answer");
            }}
          >
            Answer round {r.n}&apos;s {questions.length === 1 ? "question" : `questions (${questions.length})`}
          </button>
        ) : null}
        {going ? (
          <button type="button" className="btn on-hover" onClick={() => setAsk("stop")}>
            Stop round {r.n}
          </button>
        ) : null}
        {modelsError && (r.status === "proposed" || moved) ? (
          <span className="small bad-ink">Where its models are could not be read: {modelsError}</span>
        ) : null}
        {!ask ? <Said said={said} /> : null}
      </div>
      {ask === "approve" ? (
        <Confirm project={project} action="fleet_approve" fields={{ n: r.n, to }} title={`Approve round ${r.n}?`}
          yes="Approve" busy={busy} said={said} onYes={() => yes("fleet_approve", { n: r.n, to })} onClose={close}>
          <ul className="plain-list">
            {r.workers.map((w) => (
              <li key={w}>
                <strong>{names[r.agents[w].profile] ?? r.agents[w].profile}</strong> <span className="mono muted">{w}</span>:{" "}
                {r.agents[w].task}
                <span className="muted small">
                  {" "}
                  {k(r.agents[w].budget.tokens)} tokens, {r.agents[w].budget.turns} turns
                  {on(w) !== "claude" ? `, on ${on(w)}` : ""}
                </span>
              </li>
            ))}
          </ul>
          <p className="small">
            What they read, target data too, goes to:{" "}
            {to.map((h, i) => (
              <span key={h}>
                {i ? ", " : ""}
                <b>{h === "claude" ? "Claude" : h}</b>
              </span>
            ))}
          </p>
          <p className="small muted">Approving starts nothing yet. Each step a worker takes still passes the scope and the rules.</p>
        </Confirm>
      ) : null}
      {ask === "run" ? (
        <Confirm project={project} action="fleet_run" fields={{ n: r.n }} title={`Run round ${r.n}?`}
          yes="Run" busy={busy} said={said} onYes={() => yes("fleet_run", { n: r.n })} onClose={close}>
          <p>
            Its workers start as Claude Code sessions in the background, {r.workers.length === 1 ? "one worker" : `${r.workers.length} workers`},
            and run on if you close this window. Stop round, or the kill switch, stops them.
          </p>
        </Confirm>
      ) : null}
      {ask === "stop" ? (
        <Confirm project={project} action="fleet_stop" fields={{ round: r.n, why }} title={`Stop round ${r.n}?`}
          yes="Stop" busy={busy} said={said} onYes={() => yes("fleet_stop", { round: r.n, why })} onClose={close}>
          <WhyField value={why} onChange={setWhy} />
        </Confirm>
      ) : null}
      {ask === "answer" ? (
        <Confirm project={project} action="approve_round" fields={{ n: r.n, seen: seen.map((d) => d.n) }}
          title={seen.length === 1 ? "Allow this step once?" : `Allow these ${seen.length} steps, once each?`}
          yes="Allow" busy={busy} said={said}
          onYes={() => yes("approve_round", { n: r.n, seen: seen.map((d) => d.n) })} onClose={close}>
          <ul className="plain-list">
            {seen.map((d) => (
              <li key={d.n}>
                <span className="muted small">
                  Decision {d.n}, from {d.by}
                </span>
                <CmdLine cmd={d.line} />
                {d.hidden ? <p className="small bad-ink">{UNSEEN_NOTE}</p> : null}
                {d.why ? <p className="small muted">why: {d.why}</p> : null}
              </li>
            ))}
          </ul>
          {later ? (
            <p className="small">
              {later === 1 ? "1 more question came in after this opened; it waits." : `${later} more questions came in after this opened; they wait.`}
            </p>
          ) : null}
          <p className="small muted">A question that comes after this waits for its own answer. One at a time: Decisions.</p>
        </Confirm>
      ) : null}
    </Section>
  );
}

function WhyField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <label className="field">
      <span>Why (kept in the record)</span>
      <input className="input" value={value} maxLength={200} required autoFocus onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

/** One worker: what it does now, what it spent against its budget, and, on hover, steer and stop.
 * A draft the Observer wrote for it is one quiet link, which opens it under the steer box. */
function Worker({
  project,
  id,
  a,
  l,
  draft,
  name,
  onOpen,
}: {
  project: string;
  id: string;
  a: FleetWorker | undefined;
  l: FleetAgent | undefined;
  draft: Draft | undefined;
  name: string;
  onOpen: () => void;
}) {
  const { run, busy, said, clear } = useAct(project);
  const [steer, setSteer] = useState(false);
  const [stop, setStop] = useState(false);
  const [why, setWhy] = useState("");
  if (!a) return null;
  const status = l?.status && l.status !== "idle" ? l.status : a.status;
  const running = status === "running" || status === "waiting";
  const budget = l?.budget ?? a.budget;
  const tokens = l?.tokens ?? a.tokens ?? 0;
  const turns = l?.turns ?? a.turns ?? 0;
  const wrap = l?.wrap_at ?? 0;
  const onCall = a.profile === "observer" && status === "queued"; // the Observer between two looks: its task says so
  const started = !["proposed", "approved", "queued"].includes(status) || (onCall && Boolean(a.started));
  const now = l?.now || l?.last;
  return (
    <div className="worker-wrap">
      <div className="worker">
        <button type="button" className="worker-name" onClick={onOpen}
          title={`Its session in Trace: pentrail fleet log ${id} --follow -v`}>
          {name}
          <small>{id}</small>
        </button>
        <div className="worker-what">
          <div className="worker-line">{a.task}</div>
          <div className="worker-meta small muted">
            {running && now ? <span className="mono">{now}</span> : null}
            {running && l?.since ? <span>since {l.since.slice(11, 16)}</span> : null}
            {status === "stopped" ? <span>stopped{a.why_stopped ? ` by ${a.why_stopped}` : ""}</span> : null}
            {status === "failed" ? <span className="bad-ink">failed{a.error ? `: ${a.error}` : ""}</span> : null}
            {status === "queued" && !onCall ? <span>queued</span> : null}
            {started ? <LedTo agents={[id]} /> : null}
            {!started && a.why ? <span>{a.why}</span> : null}
            {a.model && a.model !== "claude" ? (
              <span>
                on {a.address ? `${a.model} ${a.address[1]} at ${hostOf(a.address[0])}` : a.model}
              </span>
            ) : null}
            {l?.waiting?.length ? (
              <Link href={workspaceHref(project, "decisions", {}, "dc-wait")}>
                waits on decision {l.waiting.join(", ")}
              </Link>
            ) : null}
            {l?.stalled ? (
              running ? (
                <button type="button" className="chip-btn" onClick={() => setSteer(true)} title={`Steer ${id}`}>
                  <Chip tone="warn">stalled: {l.stalled}</Chip>
                </button>
              ) : (
                <Chip tone="warn">stalled: {l.stalled}</Chip>
              )
            ) : null}
            {draft && running ? (
              <button type="button" className="link-btn" onClick={() => setSteer(true)} aria-expanded={steer}
                title={`What ${draft.by} would tell ${id}: pentrail fleet draft ${draft.id}`}>
                {draft.by} drafted a message
              </button>
            ) : null}
          </div>
        </div>
        <div className="worker-spend">
          {started && budget?.tokens ? (
            <div className="budget">
              <div className="meter" role="progressbar" aria-label={`${id} tokens`} aria-valuemin={0}
                aria-valuemax={budget.tokens} aria-valuenow={Math.min(tokens, budget.tokens)}
                aria-valuetext={`${k(tokens)} of ${k(budget.tokens)} tokens`}>
                <span className={tokens >= wrap && wrap ? "wrap" : undefined}
                  style={{ width: `${Math.min(100, (tokens / budget.tokens) * 100)}%` }} />
              </div>
              {wrap ? <i style={{ left: `${(wrap / budget.tokens) * 100}%` }} title={`told to wrap up at ${k(wrap)}`} /> : null}
            </div>
          ) : null}
          {started ? (
            <span>
              {k(tokens)} of {k(budget?.tokens)} tokens, {turns} of {budget?.turns ?? "?"} turns
              {a.cost ? `, $${a.cost.toFixed(2)}` : ""}
            </span>
          ) : (
            <span>
              up to {k(budget?.tokens)} tokens, {budget?.turns ?? "?"} turns
            </span>
          )}
        </div>
        {running ? (
          <div className="worker-acts on-hover">
            <button type="button" className="link-btn" onClick={() => setSteer(!steer)} aria-expanded={steer}>
              Steer
            </button>
            <button type="button" className="link-btn" onClick={() => setStop(true)}>
              Stop
            </button>
          </div>
        ) : null}
      </div>
      {steer || said ? (
        <div className="worker-steer">
          {steer ? <SteerBox project={project} id={id} run={run} busy={busy} draft={draft} onSent={() => setSteer(false)} /> : null}
          {!stop ? <Said said={said} /> : null}
        </div>
      ) : null}
      {stop ? (
        <Confirm project={project} action="fleet_stop" fields={{ agent: id, why }} title={`Stop ${name} (${id})?`}
          yes="Stop" busy={busy} said={said}
          onYes={() => run("fleet_stop", { agent: id, why }).then((ok) => ok && setStop(false))}
          onClose={() => {
            setStop(false);
            setWhy("");
            clear();
          }}>
          <WhyField value={why} onChange={setWhy} />
        </Confirm>
      ) : null}
    </div>
  );
}

/** The profiles a round can have, in the order of the work. */
function Team({ profiles }: { profiles: FleetProfile[] }) {
  return (
    <Section title="The team" count={profiles.length} id="fleet-team">
      <details className="card">
        <summary className="pad muted">The profiles a round can have, in the order of the work</summary>
        <div className="scroll">
          <table className="t">
            <tbody>
              {profiles.map((p) => (
                <tr key={p.key}>
                  <td className="nowrap">
                    {p.name} <span className="mono muted small">{p.key}</span>
                  </td>
                  <td>{p.does}</td>
                  <td className="nowrap muted small">
                    {k(p.budget.tokens)} tokens, {p.budget.turns} turns{p.record_only ? ", reads only" : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </Section>
  );
}
