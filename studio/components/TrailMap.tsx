"use client";

import type { Thread, TrailFacts } from "@/lib/types";
import { SevChip } from "./Chip";
import { Go, Line, Ref, Start } from "./Trail";

// The project as threads, calm on purpose: a line for each finding and each lead in hand, from the
// command it came from to what is next. Leads nobody opened yet are a number, and so are the
// services nothing came of. Everything else is one click away.

const FEW = 2; // so many open leads of a service stand there by name

function Row({ t, x }: { t: TrailFacts; x: Thread }) {
  const f = t.findings[x.finding ?? ""];
  const lead = t.leads[x.leads[0]];
  return (
    <li className="tmap-row">
      <span className="tmap-cell">
        <span className="tmap-text">
          <Start x={x} />
        </span>
        <Line off={!x.finding && x.state === "open"} />
      </span>
      <span className="tmap-text" title={f?.title ?? lead?.text}>
        {x.finding && f ? (
          <>
            <SevChip sev={f.severity} />{" "}
            <Ref kind="finding" id={x.finding}>
              {x.finding} {f.title}
            </Ref>
          </>
        ) : (
          <Ref kind="lead" id={x.leads[0]}>
            {lead?.text}
          </Ref>
        )}
      </span>
      <span className="tmap-next">{x.next?.text}</span>
    </li>
  );
}

function Service({ t, title, xs }: { t: TrailFacts; title: string; xs: Thread[] }) {
  const open = xs.filter((x) => x.state === "open");
  const kept = [...xs.filter((x) => x.finding), ...xs.filter((x) => x.state === "working"), ...(open.length <= FEW ? open : [])];
  return (
    <div className="tmap-svc">
      <span className="tmap-name">{title}</span>
      <ul>
        {kept.map((x, i) => (
          <Row key={`${x.finding ?? ""}-${x.leads[0] ?? i}`} t={t} x={x} />
        ))}
        {open.length > FEW ? (
          <li className="tmap-more">
            <Go tab="leads" className="ref">
              {open.length} open leads
            </Go>
          </li>
        ) : null}
      </ul>
    </div>
  );
}

export function TrailMap({ t }: { t: TrailFacts }) {
  const live = t.threads.filter((x) => x.finding || x.state === "working" || x.state === "open");
  const known = new Set(t.hosts.map((h) => h.host));
  const loose = [...new Set(live.map((x) => x.host).filter((h) => !known.has(h)))];
  const hosts = [...t.hosts, ...loose.map((host) => ({ host, name: "", owned: false, services: [] }))];
  const busy = hosts.filter((h) => live.some((x) => x.host === h.host));
  const untested = hosts.flatMap((h) => h.services.filter((s) => s.untested).map((s) => ({ ...s, host: h.host })));
  return (
    <div className="tmap">
      {busy.map((h) => {
        const mine = live.filter((x) => x.host === h.host);
        const ports = [...new Set(h.services.map((s) => s.port))].filter((p) => mine.some((x) => x.port === p));
        const rest = mine.filter((x) => x.port === null || !ports.includes(x.port));
        return (
          <section key={h.host} className="tmap-host" aria-label={h.host || "No host"}>
            {hosts.length > 1 ? (
              <h3>
                {known.has(h.host) ? <Ref kind="host" id={h.host} /> : <span className="mono">{h.host || "No host"}</span>}
                {h.name && h.name !== h.host ? <span className="muted"> {h.name}</span> : null}
              </h3>
            ) : null}
            {ports.map((p) => (
              <Service key={p} t={t} title={`${p} ${h.services.find((s) => s.port === p)?.service ?? ""}`} xs={mine.filter((x) => x.port === p)} />
            ))}
            {rest.length ? <Service t={t} title={h.services.length ? "Other" : ""} xs={rest} /> : null}
          </section>
        );
      })}
      {untested.length ? (
        <p className="tmap-foot muted">
          Not tested yet:{" "}
          <Go tab="hosts" className="ref">
            {untested.length <= 3
              ? untested.map((s) => `${s.port} ${s.service}${hosts.length > 1 ? ` on ${s.host}` : ""}`).join(", ")
              : `${untested.length} services`}
          </Go>
        </p>
      ) : null}
    </div>
  );
}
