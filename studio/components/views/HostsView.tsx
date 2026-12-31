"use client";

import { projectPath, useApi } from "@/lib/api";
import { actorClass, sentence } from "@/lib/format";
import type { Coverage, Hosts } from "@/lib/types";
import { Chip } from "../Chip";
import { CmdId, CmdIds } from "../Inspector";
import { Empty, Loadable } from "../Loadable";
import { Section } from "../Section";
import { LedTo, Who } from "../Trail";
import type { ViewProps } from "./types";

type Host = Hosts["hosts"][number];
type Cov = Coverage["hosts"][number];

/** Who tested a service, each with the commands that did: "you #1, PeTe #4 #5". */
function TestedBy({ by }: { by: Record<string, number[]> }) {
  const who_ = Object.entries(by);
  if (!who_.length) return <Chip tone="warn">not tested yet</Chip>;
  return (
    <span style={{ display: "inline-flex", flexWrap: "wrap", gap: "2px 10px" }}>
      {who_.map(([name, ids]) => (
        <span key={name}>
          <Who by={name} /> <CmdIds ids={ids} />
        </span>
      ))}
    </span>
  );
}

function HostCard({ h, cov }: { h: Host; cov?: Cov }) {
  const todo = cov?.checks.filter((c) => !c.done) ?? [];
  const service = (port: number, proto: string) => cov?.services.find((s) => s.port === port && s.proto === proto);
  return (
    <Section
      title={
        <>
          <span className="mono">{h.ip}</span>
          {h.name && h.name !== h.ip ? <span className="muted"> {h.name}</span> : null}
        </>
      }
      id={`host-${h.ip}`}
      end={
        <span style={{ display: "inline-flex", gap: 6 }}>
          {h.active_box ? <Chip>active box</Chip> : null}
          {h.owned ? <Chip tone="ok">owned</Chip> : null}
          {h.os ? <Chip>{h.os}</Chip> : null}
        </span>
      }
    >
      {h.ports.length ? (
        <div className="scroll">
          <table className="t">
            <thead>
              <tr>
                <th>Port</th>
                <th>Service</th>
                <th>Version</th>
                <th>Tested by</th>
                <th>Found by</th>
                <th>Led to</th>
              </tr>
            </thead>
            <tbody>
              {h.ports.map((p) => (
                <tr key={`${p.port}/${p.proto}`}>
                  <td className="mono nowrap">
                    {p.port}/{p.proto}
                  </td>
                  <td>{p.service}</td>
                  <td>{p.version || <span className="muted">unknown</span>}</td>
                  <td>
                    <TestedBy by={service(p.port, p.proto)?.tested_by ?? {}} />
                  </td>
                  <td>{p.by ? <CmdId id={p.by} /> : <span className="muted">you</span>}</td>
                  <td>
                    <LedTo host={h.ip} port={p.port} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Empty cmd={`pentrail shot -- nmap -sV ${h.ip}`}>No open ports recorded yet. Scan it:</Empty>
      )}
      {todo.length ? (
        <p className="small muted">
          {todo.length} {todo.length === 1 ? "check" : "checks"} still to do, see Coverage. What to run: <code>pentrail next {h.ip}</code>
        </p>
      ) : null}
      {h.web.length ? (
        <details className="fold">
          <summary>{h.web.length === 1 ? "1 web path" : `${h.web.length} web paths`}</summary>
          <div className="scroll">
            <table className="t">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Web path</th>
                  <th>Found by</th>
                </tr>
              </thead>
              <tbody>
                {h.web.map((w) => (
                  <tr key={w.url}>
                    <td className="mono">{w.status ?? ""}</td>
                    <td className="mono" style={{ overflowWrap: "anywhere" }}>
                      {w.url}
                      {w.note ? <span className="muted"> {w.note}</span> : null}
                    </td>
                    <td>{w.by ? <CmdId id={w.by} /> : <span className="muted">you</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}
      {h.names.length ? (
        <p className="small muted">
          Also known as <span className="mono">{h.names.join(", ")}</span>
        </p>
      ) : null}
    </Section>
  );
}

/** Coverage at a glance: a row per host, a column per playbook check, and how many of its
 *  services were tested. A done check says who did it, with the command. */
function CoverageMatrix({ cov }: { cov: Coverage }) {
  const rows = cov.hosts.filter((h) => h.services.length || h.checks.some((c) => c.done));
  if (!rows.length) return null;
  const cols: { id: string; title: string }[] = [];
  for (const h of rows) for (const c of h.checks) if (!cols.some((x) => x.id === c.id)) cols.push({ id: c.id, title: c.title });
  return (
    <Section title="Coverage" id="hs-cov" end={<span className="muted mono">pentrail coverage</span>}>
      <div className="scroll">
        <table className="t cov">
          <thead>
            <tr>
              <th>Host</th>
              <th>Services tested</th>
              {cols.map((c) => (
                <th key={c.id}>{sentence(c.title)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((h) => {
              const tested = h.services.filter((s) => !s.untested).length;
              return (
                <tr key={h.host}>
                  <td className="nowrap">
                    <span className="mono">{h.host}</span>
                    {h.name && h.name !== h.host ? <span className="muted"> {h.name}</span> : null}
                  </td>
                  <td className="nowrap">
                    {tested} of {h.services.length}
                  </td>
                  {cols.map((col) => {
                    const c = h.checks.find((x) => x.id === col.id);
                    if (!c) return <td key={col.id} className="muted">does not apply</td>;
                    if (!c.done) return <td key={col.id} className="muted">to do</td>;
                    return (
                      <td key={col.id} className="nowrap">
                        {(c.by.length ? c.by : ["you"]).map((b) => (
                          <span key={b} className={`cov-by ${actorClass(b)}`}>
                            <span className="cov-dot" aria-hidden="true" />
                            <Who by={b} />
                          </span>
                        ))}
                        {c.ids.length ? <CmdId id={c.ids[0]} /> : null}
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Section>
  );
}

export function HostsView({ project }: ViewProps) {
  const hosts = useApi<Hosts>(projectPath(project, "hosts"));
  const cov = useApi<Coverage>(projectPath(project, "coverage"));
  return (
    <div className="stack">
      <div>
        <h1 className="title">Hosts</h1>
        <p className="lede">Every host the record knows, its open ports, and who tested each service with which command.</p>
      </div>
      {cov.data ? <CoverageMatrix cov={cov.data} /> : null}
      <Loadable q={hosts}>
        {({ hosts: hs }) =>
          hs.length ? (
            <div className="stack">
              {hs.map((h) => (
                <HostCard key={h.ip} h={h} cov={cov.data?.hosts.find((c) => c.host === h.ip)} />
              ))}
            </div>
          ) : (
            <Empty cmd="pentrail capture">
              No hosts yet. Captures and shots add them as tools find them; record your shell with
            </Empty>
          )
        }
      </Loadable>
    </div>
  );
}
