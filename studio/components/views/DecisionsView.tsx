"use client";

import { projectPath, useApi } from "@/lib/api";
import { when, who } from "@/lib/format";
import type { Decision } from "@/lib/types";
import { StatusChip } from "../Chip";
import { CmdLine, UNSEEN_NOTE } from "../CmdLine";
import { Empty, Loadable } from "../Loadable";
import { CmdId } from "../Inspector";
import { Section } from "../Section";
import { LedTo, Who } from "../Trail";
import { Waiting } from "./Overview";
import type { ViewProps } from "./types";

export function DecisionsView({ project }: ViewProps) {
  const q = useApi<Decision[]>(projectPath(project, "approvals"));
  return (
    <div className="stack">
      <div>
        <h1 className="title">Decisions</h1>
        <p className="lede">
          Every time an agent asked for your yes or no, and what you answered. The record is append-only: an answer
          cannot be changed afterwards.
        </p>
      </div>
      <Loadable q={q}>
        {(ds) => {
          const waiting = ds.filter((d) => d.status === "waiting");
          const rest = ds.filter((d) => d.status !== "waiting").reverse();
          return (
            <>
              <Section title="Waiting for you" count={waiting.length} id="dc-wait">
                <Waiting project={project} decisions={waiting} />
              </Section>
              <Section title="Answered" count={rest.length} id="dc-done">
                {rest.length ? (
                  <div className="scroll">
                    <table className="t">
                      <thead>
                        <tr>
                          <th>Decision</th>
                          <th>Command</th>
                          <th>Rule</th>
                          <th>Asked</th>
                          <th>Answer</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rest.map((d) => (
                          <tr key={d.n} id={`decision-${d.n}`}>
                            <td className="nowrap">{d.n}</td>
                            <td>
                              <CmdLine cmd={d.line} />
                              {d.hidden ? <p className="small bad-ink">{UNSEEN_NOTE}</p> : null}
                              {d.why ? <p className="small muted">why: {d.why}</p> : null}
                              {d.used?.cmd ? (
                                <p className="small muted">
                                  ran as <CmdId id={d.used.cmd} /> <LedTo commands={[d.used.cmd]} />
                                </p>
                              ) : null}
                            </td>
                            <td>{d.rule}</td>
                            <td className="nowrap">
                              {when(d.ts)} <span className="muted">
                                by <Who by={d.by} />
                              </span>
                            </td>
                            <td className="nowrap">
                              <StatusChip status={d.status} />
                              {d.decided ? (
                                <span className="muted small">
                                  {" "}
                                  {who(d.decided.by)}, {when(d.decided.at)}
                                </span>
                              ) : null}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <Empty>Nothing answered yet.</Empty>
                )}
              </Section>
            </>
          );
        }}
      </Loadable>
    </div>
  );
}
