"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi, type Query } from "@/lib/api";
import { count, when } from "@/lib/format";
import { SEVERITIES, type ReportFacts, type Readiness } from "@/lib/types";
import { Chip, SevChip } from "../Chip";
import { Confirm, Said } from "../Confirm";
import { LeftOnTarget } from "../Left";
import { Loadable } from "../Loadable";
import { Section } from "../Section";
import { HostRef, Ref, threadsOf, ThreadLine, useTrail } from "../Trail";
import { Proof } from "./FindingsView";
import type { ViewProps } from "./types";

/** A text that starts with a finding's id ("F01 CVSS"), the id as a link. */
function Named({ text }: { text: string }) {
  const m = /^(F\d+)\b(.*)$/.exec(text);
  return m ? (
    <>
      <Ref kind="finding" id={m[1]} />
      {m[2]}
    </>
  ) : (
    <>{text}</>
  );
}

function Ready({ q }: { q: Query<Readiness> }) {
  return (
    <Section title="Ready for a final version?" id="rp-ready">
      <Loadable q={q}>
        {(r) => (
          <div className="card pad stack" style={{ gap: 10 }}>
            <p style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <Chip tone={r.ready ? "ok" : "bad"}>{r.ready ? "ready" : "not yet"}</Chip>
              <span>
                {count(r.errors, "error")}, {count(r.warnings, "warning")}
              </span>
            </p>
            {r.items.length ? (
              <ul className="checklist">
                {[...r.items]
                  .sort((a, b) => (a.level === b.level ? 0 : a.level === "error" ? -1 : 1))
                  .map((x, i) => (
                    <li key={i}>
                      <Chip tone={x.level === "error" ? "bad" : "warn"}>{x.level}</Chip>
                      <span>
                        <b>
                          <Named text={x.where} />
                        </b>{" "}
                        {x.what}
                      </span>
                    </li>
                  ))}
              </ul>
            ) : null}
            <p className="small muted">
              The same check in the terminal: <code>pentrail report --check</code>
            </p>
          </div>
        )}
      </Loadable>
    </Section>
  );
}

function AttackPath({ path }: { path: ReportFacts["path"] }) {
  if (!path.hosts.length) {
    return <p className="muted">No host has more than reconnaissance yet, so there is no path to draw.</p>;
  }
  return (
    <div className="scroll">
      <table className="t path">
        <thead>
          <tr>
            <th>Host</th>
            {path.stages.map((s) => (
              <th key={s}>{s}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {path.hosts.map((h) => (
            <tr key={h.host}>
              <td className="nowrap">
                <HostRef host={h.host} />
                {h.name ? <span className="muted"> {h.name}</span> : null}
                {h.owned ? (
                  <>
                    {" "}
                    <Chip tone="ok">owned</Chip>
                  </>
                ) : null}
              </td>
              {h.stages.map((cell, i) => (
                <td key={i}>
                  {cell.map((x, k) => (
                    <p key={k} className={x.kind === "finding" ? "" : "muted small"}>
                      <Named text={x.text} />
                    </p>
                  ))}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {path.pivots.length ? (
        <p className="small muted">
          Pivots: {path.pivots.map(([a, b]) => `${a} to ${b}`).join(", ")}
        </p>
      ) : null}
      {path.more ? <p className="small muted">{count(path.more, "more host")} in the PDF&apos;s appendix.</p> : null}
    </div>
  );
}

/** Make the report: a draft PDF, the evidence bundle, or (after a clean check, asked first)
 *  the final version. */
function MakeReport({ project, ready }: { project: string; ready: boolean | null }) {
  const { run, busy, said } = useAct(project);
  const [mask, setMask] = useState(true);
  const [doing, setDoing] = useState<"pdf" | "bundle" | null>(null);
  const [asking, setAsking] = useState(false);
  const [note, setNote] = useState("");
  const make = async (what: "pdf" | "bundle") => {
    setDoing(what);
    await run("report", { [what]: true, mask });
    setDoing(null);
  };
  const final = { final: true, mask, note: note.trim() || undefined };
  return (
    <div className="card pad stack" style={{ gap: 12 }}>
      <label className="switch">
        <input type="checkbox" checked={mask} onChange={(e) => setMask(e.target.checked)} />
        <span>Mask secrets in the PDF</span>
      </label>
      {!mask ? (
        <p className="note-bad">Without masking, the PDF holds the credentials as they were recorded. Share it only with the client.</p>
      ) : null}
      <div className="btn-row">
        <button type="button" className="btn" disabled={busy} onClick={() => make("pdf")}>
          {doing === "pdf" ? "Making the PDF…" : "Make draft PDF"}
        </button>
        <button type="button" className="btn" disabled={busy} onClick={() => make("bundle")}>
          {doing === "bundle" ? "Making the bundle…" : "Make evidence bundle"}
        </button>
        <button type="button" className="btn primary" disabled={busy || !ready} onClick={() => setAsking(true)}>
          Issue final version
        </button>
      </div>
      {ready === false ? <p className="small muted">A final version needs a clean check: see below what is not ready yet.</p> : null}
      <Said said={said} />
      <p className="small muted">
        Or in your terminal: <code>pentrail report --pdf{mask ? " --mask" : ""}</code>; the final version is{" "}
        <code>pentrail report --final</code>.
      </p>
      {asking ? (
        <Confirm
          project={project}
          action="report"
          fields={final}
          title="Issue the final version?"
          yes="Issue final version"
          busy={busy}
          said={said}
          onYes={async () => {
            if (await run("report", final)) {
              setAsking(false);
              setNote("");
            }
          }}
          onClose={() => setAsking(false)}
        >
          <p>
            pentrail checks the report once more, leaves out the findings you did not confirm, and issues the next
            version (1.0, 1.1 …) with its SHA-256 in the logbook. An issued version stays in the record.
          </p>
          <label className="field">
            <span>A line for the document control table (optional)</span>
            <input className="input" maxLength={200} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
        </Confirm>
      ) : null}
    </div>
  );
}

export function ReportView({ project }: ViewProps) {
  const q = useApi<ReportFacts>(projectPath(project, "report"));
  const readiness = useApi<Readiness>(projectPath(project, "readiness"));
  const trail = useTrail();
  return (
    <div className="stack">
      <div>
        <h1 className="title">Report</h1>
        <p className="lede">What the report rests on: every finding with its proof and evidence, the attack path, and the versions you issued.</p>
      </div>
      <MakeReport project={project} ready={readiness.data ? readiness.data.ready : null} />
      <Ready q={readiness} />
      <LeftOnTarget project={project} />
      <Loadable q={q}>
        {(r) => (
          <>
            <Section title="Attack path" id="rp-path">
              <AttackPath path={r.path} />
            </Section>
            <Section title="Findings" count={r.findings.length} id="rp-find">
              {r.findings.length ? (
                <div className="stack" style={{ gap: 8 }}>
                  {SEVERITIES.flatMap((sev) => r.findings.filter((f) => f.severity === sev)).map((f) => (
                    <article key={f.id} className="card pad stack" style={{ gap: 8 }}>
                      <div className="run-title">
                        <Ref kind="finding" id={f.id} />
                        <b>{f.title}</b>
                        <SevChip sev={f.severity} />
                        <Proof level={f.proof.level} />
                      </div>
                      <p className="small muted">Proof: {f.proof.why}</p>
                      {threadsOf(trail, { finding: f.id }).map((x) => (
                        <p key={f.id} className="small">
                          <ThreadLine x={x} />
                        </p>
                      ))}
                      {f.evidence?.length ? (
                        <ul className="evidence">
                          {f.evidence.map((e) => (
                            <li key={e.path}>
                              <span className="mono" style={{ overflowWrap: "anywhere" }}>
                                {e.path}
                              </span>
                              <span className="mono muted" title={e.sha256}>
                                {e.sha256.slice(0, 12)}
                              </span>
                              {e.as_recorded ? (
                                <Chip tone="ok">as recorded</Chip>
                              ) : e.recorded ? (
                                <Chip tone="bad">changed since</Chip>
                              ) : (
                                <Chip>not in the logbook</Chip>
                              )}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </article>
                  ))}
                </div>
              ) : (
                <p className="muted">No findings yet; the report has none to show.</p>
              )}
            </Section>
            <Section title="Versions issued" count={r.versions.length} id="rp-ver">
              {r.versions.length ? (
                <div className="scroll">
                  <table className="t">
                    <thead>
                      <tr>
                        <th>Version</th>
                        <th>Date</th>
                        <th>Author</th>
                        <th>Note</th>
                      </tr>
                    </thead>
                    <tbody>
                      {r.versions.map((v) => (
                        <tr key={v.version}>
                          <td className="mono">{v.version}</td>
                          <td>{v.date}</td>
                          <td>{v.author}</td>
                          <td>{v.note}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className="muted">No final version yet; drafts are numbered 0.1, 0.2 and so on.</p>
              )}
              <p className="small muted">
                Read {when(r.made)}, pentrail {r.pentrail}, logbook at line {r.logbook.entries} (head{" "}
                <span className="mono">{r.logbook.head.slice(0, 12)}</span>). Everything that ran is on the Audit tab and in the PDF&apos;s appendix.
              </p>
            </Section>
          </>
        )}
      </Loadable>
    </div>
  );
}
