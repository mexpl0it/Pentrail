"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { when, who } from "@/lib/format";
import { SEVERITIES, type Finding } from "@/lib/types";
import { Chip, SevChip, StatusChip } from "../Chip";
import { Said } from "../Confirm";
import { CmdIds } from "../Inspector";
import { Empty, Loadable } from "../Loadable";
import { PocDialog } from "../Poc";
import { Section } from "../Section";
import { LinkLead, Ref, threadsOf, ThreadLine, useTrail } from "../Trail";
import type { ViewProps } from "./types";

// How far a finding is proven, as pentrail measures it (pentrail finding, the P column).
export const PROOF = [
  "names no recorded command",
  "names the command it rests on",
  "quotes that command's output",
  "a retest reproduced it",
  "you confirmed it",
];

export function Proof({ level }: { level: number }) {
  return (
    <span className="proof" title={`Proof ${level} of 4: ${PROOF[level] ?? ""}`}>
      <span className="proof-bar" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <i key={n} className={n <= level ? "on" : ""} />
        ))}
      </span>
      <span className="small muted">proof {level} of 4</span>
    </span>
  );
}

type Retest = Finding["retests"][number];

/** "No longer seen, 14:05: 2 of 2 lines gone", in pentrail's own words. */
function RetestLine({ r }: { r: Retest }) {
  return (
    <span>
      {r.word}, {when(r.ts)}
      {r.detail ? `: ${r.detail}` : ""}
    </span>
  );
}

/** Confirm a finding (you checked it yourself); retest it: run the commands it rests on again,
 *  through the scope guard, and record what is still there; or make a PoC of it for a developer. */
function FindingActions({ project, f }: { project: string; f: Finding }) {
  const { run, busy, said } = useAct(project);
  const [doing, setDoing] = useState<string | null>(null);
  const [poc, setPoc] = useState(false);
  const go = async (action: string, label: string) => {
    setDoing(label);
    await run(action, { id: f.id });
    setDoing(null);
  };
  const terminal = [
    ...(f.confirmed ? [] : [`pentrail finding ${f.id} --confirm`]),
    ...(f.commands.length ? [`pentrail retest ${f.id}`] : []),
  ];
  if (!terminal.length) return null;
  // a retest prints each command it ran first; what it found is the line that names the finding
  const lines = said?.text.split("\n") ?? [];
  const found = lines.find((l) => /^\S\s/.test(l) && l.slice(2).startsWith(`${f.id} `));
  const verdict = said && found ? { ...said, text: [found, ...lines.filter((l) => l !== found)].join("\n") } : said;
  return (
    <div className="stack-sm">
      <div className="btn-row">
        {f.confirmed ? null : (
          <button type="button" className="btn" disabled={busy} onClick={() => go("finding_confirm", "Confirming…")}>
            {doing === "Confirming…" ? doing : "Confirm"}
          </button>
        )}
        {f.commands.length ? (
          <button type="button" className="btn" disabled={busy} onClick={() => go("retest", "Retesting…")}>
            {doing === "Retesting…" ? doing : "Retest"}
          </button>
        ) : null}
        <button type="button" className="btn" disabled={busy} onClick={() => setPoc(true)}>
          Make PoC
        </button>
        <span className="small muted">
          or{" "}
          {terminal.map((line, i) => (
            <span key={line}>
              {i ? ", " : ""}
              <code>{line}</code>
            </span>
          ))}
        </span>
      </div>
      <Said said={verdict} />
      {poc ? <PocDialog project={project} id={f.id} onClose={() => setPoc(false)} /> : null}
    </div>
  );
}

function FindingItem({ project, f }: { project: string; f: Finding }) {
  const t = useTrail();
  const x = threadsOf(t, { finding: f.id })[0];
  const last = f.retests[f.retests.length - 1];
  return (
    <details className="card run" id={`finding-${f.id}`}>
      <summary className="pad">
        <span className="run-title">
          <span className="mono muted">{f.id}</span>
          <b>{f.title}</b>
        </span>
        <span className="run-meta">
          <SevChip sev={f.severity} />
          <span className="mono">{f.asset}</span>
          {last?.news ? <span className="small">{last.word}</span> : null}
          <Proof level={f.proof.level} />
        </span>
      </summary>
      <div className="pad run-body">
        <dl className="facts">
          <dt>Status</dt>
          <dd>
            <StatusChip status={f.confirmed ? "confirmed" : f.status} />
            {f.confirmed ? (
              <span className="muted">
                {" "}
                by {who(f.confirmed.by)}, {when(f.confirmed.ts)}
              </span>
            ) : null}
          </dd>
          <dt>Proof</dt>
          <dd>{f.proof.why}</dd>
          {f.cvss ? (
            <>
              <dt>CVSS</dt>
              <dd className="mono">{f.cvss}</dd>
            </>
          ) : null}
          <dt>The trail</dt>
          <dd>{x ? <ThreadLine x={x} /> : f.commands.length ? <CmdIds ids={f.commands} /> : <span className="muted">names no recorded command</span>}</dd>
          {x?.maybe.length ? (
            <>
              <dt>Looks like it</dt>
              <dd className="stack-sm">
                {x.maybe.map((l) => (
                  <span key={l} className="lead-of">
                    <span>
                      <Ref kind="lead" id={l} /> {t?.leads[l]?.text}
                    </span>
                    <LinkLead lead={l} finding={f.id} label="It is" />
                  </span>
                ))}
              </dd>
            </>
          ) : null}
          {last ? (
            <>
              <dt>Last retest</dt>
              <dd>
                <RetestLine r={last} />
                {f.retests.length > 1 ? (
                  <details className="earlier">
                    <summary>{f.retests.length - 1} earlier</summary>
                    {f.retests.slice(0, -1).reverse().map((r) => (
                      <RetestLine key={r.ts} r={r} />
                    ))}
                  </details>
                ) : null}
              </dd>
            </>
          ) : null}
          <dt>File</dt>
          <dd className="mono">{f.file}</dd>
        </dl>
        <FindingActions project={project} f={f} />
      </div>
    </details>
  );
}

export function FindingsView({ project }: ViewProps) {
  const q = useApi<{ findings: Finding[] }>(projectPath(project, "findings"));
  const [by, setBy] = useState<"severity" | "asset">("severity");
  return (
    <div className="stack">
      <div>
        <h1 className="title">Findings</h1>
        <p className="lede">
          What goes into the report, with how far each is proven. Confirm one when you checked it yourself; a retest
          runs its commands again; a PoC is one finding for a developer.
        </p>
      </div>
      <Loadable q={q}>
        {({ findings }) => {
          if (!findings.length) {
            return <Empty cmd='pentrail finding "<title>"'>No findings yet. Turn a confirmed lead into one:</Empty>;
          }
          const groups =
            by === "severity"
              ? SEVERITIES.map((s) => ({ key: s, items: findings.filter((f) => f.severity === s) }))
              : [...new Set(findings.map((f) => f.asset || "no asset"))].sort().map((a) => ({
                  key: a,
                  items: findings.filter((f) => (f.asset || "no asset") === a),
                }));
          return (
            <>
              <div className="seg" role="group" aria-label="Group findings by">
                {(["severity", "asset"] as const).map((k) => (
                  <button key={k} type="button" aria-pressed={by === k} onClick={() => setBy(k)}>
                    By {k}
                  </button>
                ))}
              </div>
              {groups
                .filter((g) => g.items.length)
                .map((g) => (
                  <Section key={g.key} title={by === "asset" ? <span className="mono">{g.key}</span> : g.key} count={g.items.length}>
                    <div className="stack" style={{ gap: 8 }}>
                      {g.items.map((f) => (
                        <FindingItem key={f.id} project={project} f={f} />
                      ))}
                    </div>
                  </Section>
                ))}
            </>
          );
        }}
      </Loadable>
    </div>
  );
}
