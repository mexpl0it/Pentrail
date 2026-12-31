"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import type { Scope } from "@/lib/types";
import { Chip } from "../Chip";
import { Confirm, Said } from "../Confirm";
import { Empty, Loadable } from "../Loadable";
import { Section } from "../Section";
import { LedTo, Ref } from "../Trail";
import type { ViewProps } from "./types";

/** Add a target, or mark one out of scope (asks first: it narrows what anyone may test). */
function ChangeScope({ project }: { project: string }) {
  const { run, busy, said } = useAct(project);
  const [target, setTarget] = useState("");
  const [asking, setAsking] = useState(false);
  const t = target.trim();
  const done = (ok: boolean) => ok && setTarget("");
  return (
    <Section title="Change the scope" id="sc-change">
      <form
        className="card pad stack-sm"
        onSubmit={async (e) => {
          e.preventDefault();
          if (t) done(await run("scope_add", { target: t }));
        }}
      >
        <div className="form-row">
          <label className="field">
            <span>An IP, a range, a domain, *.domain or a URL</span>
            <input className="input mono" maxLength={300} value={target} onChange={(e) => setTarget(e.target.value)} placeholder="e.g. 10.10.10.0/24" />
          </label>
          <span className="btn-row">
            <button type="submit" className="btn" disabled={busy || !t}>
              Add to scope
            </button>
            <button type="button" className="btn danger" disabled={busy || !t} onClick={() => setAsking(true)}>
              Mark out of scope
            </button>
          </span>
        </div>
        <Said said={said} />
        <p className="small muted">
          Or in your terminal: <code>pentrail scope add &lt;target&gt;</code>, <code>pentrail scope out &lt;target&gt;</code>; check one
          first with <code>pentrail scope check &lt;target&gt;</code>.
        </p>
      </form>
      {asking ? (
        <Confirm
          project={project}
          action="scope_out"
          fields={{ target: t }}
          title={`Mark ${t} out of scope?`}
          yes="Mark out of scope"
          busy={busy}
          said={said}
          onYes={async () => {
            const ok = await run("scope_out", { target: t });
            done(ok);
            if (ok) setAsking(false);
          }}
          onClose={() => setAsking(false)}
        >
          <p>From then on the scope guard stops every command aimed at it, yours and every agent&apos;s. Out of scope wins over in scope.</p>
        </Confirm>
      ) : null}
    </Section>
  );
}

export function ScopeView({ project }: ViewProps) {
  const q = useApi<Scope>(projectPath(project, "scope"));
  return (
    <Loadable q={q}>
      {(sc) => (
        <div className="stack">
          <div>
            <h1 className="title">Scope</h1>
            <p className="lede">
              What you may test, from <code>{sc.doc}</code>. The scope guard is <b>{sc.guard}</b>: it {sc.guard_text}.
            </p>
          </div>
          {sc.conflicts.length ? (
            <div className="note-bad">
              <b>Out of scope wins until you settle these:</b>
              <ul style={{ margin: "6px 0 0", paddingLeft: 18 }}>
                {sc.conflicts.map((c) => (
                  <li key={c}>{c}</li>
                ))}
              </ul>
            </div>
          ) : null}
          {sc.defined ? (
            <Section title="Targets" count={sc.in.length + sc.out.length} id="sc-list">
              <div className="scroll">
                <table className="t">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Kind</th>
                      <th>Verdict</th>
                      <th>On record</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sc.in.map((e) => (
                      <tr key={`in-${e.raw}`}>
                        <td className="mono">{e.raw}</td>
                        <td>{e.kind}</td>
                        <td>
                          <Chip tone="ok">in scope</Chip>
                        </td>
                        <td>
                          {e.hosts.length ? (
                            <ul className="plain-list">
                              {e.hosts.slice(0, 8).map((h) => (
                                <li key={h}>
                                  <Ref kind="host" id={h} /> <LedTo host={h} />
                                </li>
                              ))}
                              {e.hosts.length > 8 ? <li className="muted">{e.hosts.length - 8} more hosts</li> : null}
                            </ul>
                          ) : (
                            <span className="muted">nothing seen yet</span>
                          )}
                        </td>
                      </tr>
                    ))}
                    {sc.out.map((e) => (
                      <tr key={`out-${e.raw}`}>
                        <td className="mono">{e.raw}</td>
                        <td>{e.kind}</td>
                        <td>
                          <Chip tone="bad">out of scope</Chip>
                        </td>
                        <td />
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Section>
          ) : (
            <Empty cmd="pentrail scope add <ip|range|domain|*.domain|url>">
              No scope yet: nothing is blocked, and everything parsed is logged. Say what you may test:
            </Empty>
          )}
          <ChangeScope project={project} />
          {sc.resolved.length ? (
            <Section title="Names that resolve into the scope" count={sc.resolved.length} id="sc-res">
              <div className="scroll">
                <table className="t">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Points at</th>
                      <th>In scope through</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sc.resolved.map((r) => (
                      <tr key={r.name}>
                        <td className="mono">{r.name}</td>
                        <td className="mono">{r.ips.join(", ")}</td>
                        <td className="mono">{r.entry}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Section>
          ) : null}
          {sc.notes.length ? (
            <ul className="muted" style={{ margin: 0, paddingLeft: 18 }}>
              {sc.notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          ) : null}
        </div>
      )}
    </Loadable>
  );
}
