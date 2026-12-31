"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { Chip, SevCounts } from "@/components/Chip";
import { Frame } from "@/components/Frame";
import { Empty, Loadable } from "@/components/Loadable";
import { useApi } from "@/lib/api";
import { when, who } from "@/lib/format";
import { workspaceHref } from "@/lib/nav";
import { SEVERITIES, type Project } from "@/lib/types";

function Findings({ p }: { p: Project }) {
  const found = SEVERITIES.filter((s) => p.findings[s] > 0);
  if (!found.length) return <span className="muted">None yet</span>;
  return <SevCounts counts={p.findings} />;
}

export default function ProjectsPage() {
  const q = useApi<Project[]>("projects");
  const router = useRouter();
  const open = (name: string) => workspaceHref(name);
  return (
    <Frame>
      <div className="stack">
        <div>
          <h1 className="title">Projects</h1>
          <p className="lede">Every engagement pentrail keeps on this machine. Open one to see where it stands.</p>
        </div>
        <Loadable q={q}>
          {(projects) =>
            projects.length ? (
              <div className="scroll">
                <table className="t">
                  <thead>
                    <tr>
                      <th>Project</th>
                      <th>Target</th>
                      <th>Phase</th>
                      <th>Findings</th>
                      <th>Waiting for you</th>
                      <th>Last activity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {projects.map((p) => (
                      <tr key={p.name} className="go" onClick={() => router.push(open(p.name))}>
                        <td className="nowrap">
                          <Link href={open(p.name)} style={{ fontWeight: 600 }} onClick={(e) => e.stopPropagation()}>
                            {p.name}
                          </Link>
                          {p.active ? (
                            <>
                              {" "}
                              <Chip title="The project your terminal works in">current</Chip>
                            </>
                          ) : null}
                        </td>
                        <td className="mono nowrap">{p.target || <span className="muted">none</span>}</td>
                        <td>{p.phase}</td>
                        <td>
                          <Findings p={p} />
                        </td>
                        <td className="nowrap">
                          {p.for_you ? <Chip tone="warn">{p.for_you} to decide</Chip> : <span className="muted">nothing</span>}
                        </td>
                        <td className="nowrap">
                          {p.last ? (
                            <>
                              {when(p.last.ts)} <span className="muted">by {who(p.last.by)}</span>
                            </>
                          ) : (
                            <span className="muted">nothing ran yet</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty cmd="pentrail new <name> <target>">No projects yet. Start one in the terminal:</Empty>
            )
          }
        </Loadable>
      </div>
    </Frame>
  );
}
