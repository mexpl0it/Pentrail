"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useRef, type ReactNode } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { duration, when } from "@/lib/format";
import { withParam } from "@/lib/nav";
import type { Shown } from "@/lib/types";
import { Chip } from "./Chip";
import { Copy } from "./CmdLine";
import { Said } from "./Confirm";
import { Loadable } from "./Loadable";
import { HostRef, LedTo, Ref, useTrail, Who } from "./Trail";

// Any command id (#12) anywhere in a project opens that command: who ran it and why, how it
// ended, and its output as it was recorded (pentrail show 12). It is in the URL (&cmd=12), so
// a link opens it and Back closes it. Escape closes it too, and focus goes back to the id
// that opened it.

/** A recorded 'pentrail http' request: send it again, and see what changed. */
function Replay({ project, id }: { project: string; id: number }) {
  const { run, busy, said } = useAct(project);
  return (
    <div className="stack-sm">
      <div className="btn-row">
        <button type="button" className="btn" disabled={busy} onClick={() => run("http_replay", { id })}>
          {busy ? "Sending…" : "Replay"}
        </button>
        <span className="small muted">
          sends it again, records it, and says what changed. In the terminal: <code>pentrail http --replay {id}</code>
        </span>
      </div>
      <Said said={said} />
    </div>
  );
}

type Open = (id: number) => void;
const Ctx = createContext<Open | null>(null);

function Panel({ project, id, onClose }: { project: string; id: number; onClose: () => void }) {
  const q = useApi<Shown>(projectPath(project, `show/${id}`));
  const close = useRef<HTMLButtonElement>(null);
  const t = useTrail();
  const allowed = t?.commands[id]?.decision;
  const again = t?.threads.find((x) => x.retests.includes(id))?.finding;
  const led = t?.threads.some((x) => !x.after && (x.commands.includes(id) || x.also.includes(id)));
  useEffect(() => {
    close.current?.focus();
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <>
      <div className="drawer-veil" onClick={onClose} aria-hidden="true" />
      <aside className="drawer" role="dialog" aria-modal="true" aria-labelledby="inspector-title">
        <div className="drawer-head">
          <h2 id="inspector-title" style={{ fontSize: 15, fontWeight: 600 }}>
            Command <span className="mono">#{id}</span>
            {q.data?.prog ? <span className="muted"> {q.data.prog}</span> : null}
          </h2>
          <span className="grow" />
          <button ref={close} type="button" className="btn" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="drawer-body">
          <Loadable q={q}>
            {(c) => (
              <>
                <div className="term-wrap">
                  <pre className="term" aria-label="Command line">
                    <span style={{ color: "var(--term-dim)" }}>$ </span>
                    {c.cmd}
                  </pre>
                  <Copy text={c.cmd} />
                </div>
                <dl className="facts">
                  <dt>Ran</dt>
                  <dd>
                    {when(c.ts)} by <Who by={c.by} />
                    <span className="muted">, {c.source}</span>
                  </dd>
                  {c.why ? (
                    <>
                      <dt>Why</dt>
                      <dd>{c.why}</dd>
                    </>
                  ) : null}
                  <dt>Ended</dt>
                  <dd>
                    {c.rc === null ? (
                      <span className="muted">no exit code recorded</span>
                    ) : (
                      <Chip tone={c.rc === 0 ? "ok" : "bad"}>exit {c.rc}</Chip>
                    )}
                    {c.dur ? <span className="muted"> after {duration(c.dur)}</span> : null}
                  </dd>
                  {c.hosts.length ? (
                    <>
                      <dt>Hosts</dt>
                      <dd>
                        {c.hosts.map((h, i) => (
                          <span key={h}>
                            {i ? ", " : ""}
                            <HostRef host={h} />
                          </span>
                        ))}
                      </dd>
                    </>
                  ) : null}
                  {c.dropped?.length ? (
                    <>
                      <dt>Kept from</dt>
                      <dd className="mono">{c.dropped.join(", ")}</dd>
                    </>
                  ) : null}
                  {allowed ? (
                    <>
                      <dt>After your yes</dt>
                      <dd>
                        <Ref kind="decision" id={allowed} />
                      </dd>
                    </>
                  ) : null}
                  {again ? (
                    <>
                      <dt>Retest of</dt>
                      <dd>
                        <Ref kind="finding" id={again} />
                      </dd>
                    </>
                  ) : led ? (
                    <>
                      <dt>Led to</dt>
                      <dd>
                        <LedTo commands={[id]} />
                      </dd>
                    </>
                  ) : null}
                  {c.techniques.length ? (
                    <>
                      <dt>ATT&amp;CK</dt>
                      <dd className="mono">{c.techniques.join(", ")}</dd>
                    </>
                  ) : null}
                  <dt>Evidence</dt>
                  <dd className="mono">{c.file || <span className="muted">none</span>}</dd>
                </dl>
                {c.replay ? <Replay project={project} id={id} /> : null}
                <section className="sect" aria-label="Output">
                  <div className="sect-head">
                    <h3 style={{ fontSize: 13.5, fontWeight: 600 }}>Output</h3>
                    <span className="end muted mono">pentrail show {id}</span>
                  </div>
                  <pre className="term">{c.output.trim() || "(it printed nothing)"}</pre>
                </section>
              </>
            )}
          </Loadable>
        </div>
      </aside>
    </>
  );
}

/** Wrap a project's screens: inside it, CmdId opens the inspector. */
export function InspectorProvider({ project, children }: { project: string; children: ReactNode }) {
  const params = useSearchParams();
  const router = useRouter();
  const n = Number(params.get("cmd"));
  const id = Number.isInteger(n) && n > 0 ? n : null;
  const opener = useRef<HTMLElement | null>(null);
  const pushed = useRef(false); // opened here: closing goes Back; opened from a link: closing drops &cmd
  const open = useCallback<Open>(
    (n2) => {
      opener.current = document.activeElement as HTMLElement | null;
      pushed.current = true;
      router.push(withParam(params, "cmd", n2), { scroll: false });
    },
    [params, router],
  );
  const onClose = useCallback(() => {
    if (pushed.current) router.back();
    else router.replace(withParam(params, "cmd", null), { scroll: false });
  }, [params, router]);
  const was = useRef(id);
  useEffect(() => {
    if (was.current !== null && id === null) {
      pushed.current = false;
      opener.current?.focus();
    }
    was.current = id;
  }, [id]);
  return (
    <Ctx.Provider value={open}>
      {children}
      {id !== null ? <Panel project={project} id={id} onClose={onClose} /> : null}
    </Ctx.Provider>
  );
}

/** Opens a command in the inspector, from anywhere inside InspectorProvider. */
export function useOpenCommand(): Open | null {
  return useContext(Ctx);
}

/** A command id that opens the inspector: #12. */
export function CmdId({ id }: { id: number }) {
  const open = useContext(Ctx);
  if (!open) return <span className="mono">#{id}</span>;
  return (
    <button type="button" className="cmd-id" onClick={() => open(id)} title={`Open command #${id} and its output`}>
      #{id}
    </button>
  );
}

/** Several ids in a row: #12 #13 #14. */
export function CmdIds({ ids }: { ids: number[] }) {
  if (!ids.length) return <span className="muted">none</span>;
  return (
    <span style={{ display: "inline-flex", flexWrap: "wrap", gap: 2 }}>
      {ids.map((n) => (
        <CmdId key={n} id={n} />
      ))}
    </span>
  );
}
