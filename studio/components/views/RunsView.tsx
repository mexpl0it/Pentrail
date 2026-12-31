"use client";

import { projectPath, useApi } from "@/lib/api";
import { count, when } from "@/lib/format";
import type { Run } from "@/lib/types";
import { CmdLine } from "../CmdLine";
import { Chip } from "../Chip";
import { CmdId, CmdIds } from "../Inspector";
import { Empty, Loadable } from "../Loadable";
import { LedTo, Ref, Who } from "../Trail";
import type { ViewProps } from "./types";

function RunItem({ r }: { r: Run }) {
  return (
    <details className="card run">
      <summary className="pad">
        <span className="run-title">
          <b>{r.label}</b>
          <span className="muted">
            {when(r.ts)} by <Who by={r.who} />
          </span>
          {r.stopped ? <Chip tone="bad">stopped</Chip> : null}
        </span>
        <span className="run-meta">
          {r.hosts.length ? <span className="mono">{r.hosts.join(", ")}</span> : null}
          <span>{r.outcome}</span>
          <LedTo commands={r.ids} />
        </span>
      </summary>
      <div className="pad run-body">
        {r.steps.length ? (
          <table className="t">
            <thead>
              <tr>
                <th>Step</th>
                <th>Command</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {r.steps.map((s) => (
                <tr key={s.n}>
                  <td>{s.title}</td>
                  <td>
                    <CmdLine cmd={s.line} />
                  </td>
                  <td>{s.outcome}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
        {r.cmds.length ? (
          <table className="t">
            <thead>
              <tr>
                <th>Id</th>
                <th>Command</th>
                <th>Exit</th>
              </tr>
            </thead>
            <tbody>
              {r.cmds.map((c) => (
                <tr key={c.id}>
                  <td>
                    <CmdId id={c.id} />
                  </td>
                  <td>
                    <CmdLine cmd={c.cmd} />
                    {c.why ? <p className="small muted">why: {c.why}</p> : null}
                  </td>
                  <td>{c.rc === null ? "" : <Chip tone={c.rc === 0 ? "neutral" : "bad"}>{c.rc}</Chip>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
        {r.n !== null && r.kind === "fleet" ? (
          <p className="small">
            <Ref kind="round" id={r.n}>
              Its workers and their sessions
            </Ref>
          </p>
        ) : null}
        {r.ids.length ? (
          <p className="small muted">
            {count(r.ids.length, "command")}: <CmdIds ids={r.ids} />. To run it again through the scope guard:{" "}
            <code>pentrail runbook --ids {r.ids.join(",")}</code>
          </p>
        ) : null}
      </div>
    </details>
  );
}

export function RunsView({ project }: ViewProps) {
  const q = useApi<Run[]>(projectPath(project, "runs"));
  return (
    <div className="stack">
      <div>
        <h1 className="title">Runs</h1>
        <p className="lede">What ran together, newest first: your rounds, PeTe&apos;s, the fleet&apos;s, and your captures.</p>
      </div>
      <Loadable q={q}>
        {(runs) =>
          runs.length ? (
            <div className="stack" style={{ gap: 10 }}>
              {runs.map((r) => (
                <RunItem key={`${r.kind}-${r.label}-${r.ts}`} r={r} />
              ))}
            </div>
          ) : (
            <Empty cmd="pentrail round <host>">Nothing ran together yet. Run a round of the standard steps with</Empty>
          )
        }
      </Loadable>
    </div>
  );
}
