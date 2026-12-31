"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";
import { useAct } from "@/lib/act";
import { useLive, type Query } from "@/lib/api";
import { when, who } from "@/lib/format";
import { workspaceHref } from "@/lib/nav";
import type { Status } from "@/lib/types";
import { Chip } from "./Chip";
import { Confirm, Said } from "./Confirm";
import { Logo, Slash } from "./Logo";
import { ThemeToggle } from "./ThemeToggle";

/** What the header says about a project: the VPN, the scope guard, the exploitation gate,
 *  and what runs now. The halt is said louder, under the header. */
function StatusStrip({ s, project }: { s: Status; project: string }) {
  const running = s.running?.length ?? 0;
  const live = useLive(project);
  return (
    <div className="strip" aria-label="Project status">
      {/* said only when it is not as usual: the window follows the record, and has no VPN of its own */}
      {live === "live" ? null : (
        <span title="Lost the studio; trying again">
          <span className="led" />
          <span className="wide">Reconnecting</span>
        </span>
      )}
      {s.vpn.up ? (
        <span className="wide" title={`The VPN tunnel is up${s.vpn.dev ? ` on ${s.vpn.dev}` : ""}`}>
          <span className="led on" />
          VPN {s.vpn.ip ? <span className="mono">{s.vpn.ip}</span> : "up"}
        </span>
      ) : null}
      {/* the guard and the gate are named here only when they are not as usual (strict, off) */}
      {s.guard && s.guard !== "strict" ? (
        <span title="The scope guard checks every target command before it runs (pentrail guard)">
          <Chip tone="warn">Guard {s.guard}</Chip>
        </span>
      ) : null}
      {s.exploitation && s.exploitation !== "off" ? (
        <span title="The exploitation gate: yours to open (pentrail gate)">
          <Chip tone="warn">Exploitation {s.exploitation}</Chip>
        </span>
      ) : null}
      {s.pete && s.cell === false ? (
        <span title="Agents' commands read your files and reach any address. Back on: pentrail config agent_cell on">
          <Chip tone="warn">No cell</Chip>
        </span>
      ) : null}
      {running ? <Chip tone="warn">{running} running</Chip> : null}
      {s.halted ? <Chip tone="crit">Halted</Chip> : null}
    </div>
  );
}

/** The kill switch, in the header: asks what you saw, then halts everything. */
function StopEverything({ project }: { project: string }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  return (
    <>
      <button type="button" className="btn danger" onClick={() => setAsking(true)} aria-label="Stop everything">
        Stop<span className="wide"> everything</span>
      </button>
      {asking ? (
        <Confirm
          project={project}
          action="panic"
          fields={{ reason }}
          title="Stop everything?"
          yes="Stop everything"
          busy={busy}
          said={said}
          onYes={async () => {
            if (await run("panic", { reason })) {
              setAsking(false);
              setReason("");
            }
          }}
          onClose={() => setAsking(false)}
        >
          <p>
            pentrail halts this project: the commands in flight get a stop signal, its VPN goes down, and every target
            command and everything PeTe asks is refused until you lift the halt. Reading the record keeps working.
          </p>
          <label className="field">
            <span>What you saw</span>
            <input
              className="input"
              autoFocus
              maxLength={200}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
        </Confirm>
      ) : null}
    </>
  );
}

/** The kill switch is on: first thing on the page, with the way to resume. */
function HaltNote({ s, project }: { s: Status; project: string }) {
  const { run, busy, said } = useAct(project);
  if (!s.halted) return null;
  const h = s.halted;
  return (
    <div className="halt" role="status">
      <strong>Pentrail is halted.</strong>
      <span>
        Since {when(h.at)} by {who(h.by)}
        {h.reason ? `: ${h.reason}` : ""}. No command reaches a target until you lift it.
      </span>
      <span className="halt-end">
        <button type="button" className="btn" disabled={busy} onClick={() => run("panic_clear")}>
          {busy ? "Lifting…" : "Lift the halt"}
        </button>
        <span className="small muted">
          or <code>pentrail panic --clear</code>
        </span>
      </span>
      <Said said={said} />
    </div>
  );
}

/** Every page: the header with the breadcrumb and the project's status, optional tabs,
 *  the halt note, then the page. */
export function Frame({
  project,
  here,
  status,
  tabs,
  search,
  children,
}: {
  project?: string | null;
  here?: string;
  status?: Query<Status>;
  tabs?: ReactNode;
  /** the palette's button, on a project's pages */
  search?: ReactNode;
  children: ReactNode;
}) {
  const s = status?.data ?? null;
  const crumbs: { label: string; href?: string }[] = [{ label: "Projects", href: "/" }];
  if (project) crumbs.push({ label: project, href: here ? workspaceHref(project) : undefined });
  if (here) crumbs.push({ label: here });
  return (
    <>
      <header className="hdr">
        <Link href="/" className="hdr-brand" aria-label="Pentrail studio, all projects">
          <Logo />
          <b>Pentrail</b>
          <span>studio</span>
        </Link>
        <Slash />
        <nav className="crumbs" aria-label="Breadcrumb">
          {crumbs.map((c, i) => {
            const last = i === crumbs.length - 1;
            return (
              <span key={c.label} style={{ display: "contents" }}>
                {i > 0 ? <Slash size={18} /> : null}
                {last ? (
                  <span aria-current="page">{c.label}</span>
                ) : (
                  <Link href={c.href ?? "/"}>{c.label}</Link>
                )}
              </span>
            );
          })}
        </nav>
        <span className="grow" />
        {s?.project ? <StatusStrip s={s} project={s.project} /> : null}
        {search}
        {s?.project && !s.halted ? <StopEverything project={s.project} /> : null}
        <ThemeToggle />
      </header>
      {tabs}
      <main className="main">
        {s?.project ? <HaltNote s={s} project={s.project} /> : null}
        {children}
      </main>
    </>
  );
}
