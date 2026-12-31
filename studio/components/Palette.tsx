"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as KeyEvent } from "react";
import { projectPath, useApi } from "@/lib/api";
import { who } from "@/lib/format";
import { reveal, workspaceHref } from "@/lib/nav";
import { commandsOf, type Decision, type Finding, type Hosts, type Lead, type Trace } from "@/lib/types";
import { useOpenCommand } from "./Inspector";
import { threadsOf, useTrail } from "./Trail";

// Ctrl+K (Cmd+K on a Mac) anywhere in a project: type a tab, a host, a port, a finding (F01),
// a lead, a decision or a command (#12, or part of its line). Enter goes there; a command
// opens in the inspector. With nothing to go to, it searches the recorded output instead.

export type PaletteTab = { id: string; label: string; cmd: string };

type Item = {
  key: string;
  kind: string;
  label: string;
  hint?: string;
  mono?: boolean;
  /** where it goes: a tab and a place on it, or a command to open */
  tab?: string;
  more?: Record<string, string>;
  place?: string;
  cmd?: number;
};

const PER_KIND = 6;

function useItems(project: string, tabs: PaletteTab[]): { items: Item[]; loading: boolean } {
  const hosts = useApi<Hosts>(projectPath(project, "hosts"));
  const findings = useApi<{ findings: Finding[] }>(projectPath(project, "findings"));
  const leads = useApi<Lead[]>(projectPath(project, "leads"));
  const decisions = useApi<Decision[]>(projectPath(project, "approvals"));
  const trace = useApi<Trace>(projectPath(project, "trace"));
  const facts = useTrail();
  const items = useMemo(() => {
    const ledTo = (id: number) => [...new Set(threadsOf(facts, { commands: [id] }).flatMap((x) => (x.finding ? [x.finding] : [])))];
    const out: Item[] = tabs.map((t) => ({ key: `t-${t.id}`, kind: "Tab", label: t.label, hint: t.cmd, tab: t.id }));
    for (const h of hosts.data?.hosts ?? []) {
      const place = `host-${h.ip}`;
      out.push({ key: `h-${h.ip}`, kind: "Host", label: h.ip, hint: [h.name !== h.ip ? h.name : "", h.os].filter(Boolean).join(", "), mono: true, tab: "hosts", place });
      for (const p of h.ports)
        out.push({
          key: `p-${h.ip}-${p.port}-${p.proto}`,
          kind: "Port",
          label: `${h.ip} ${p.port}/${p.proto}`,
          hint: [p.service, p.version].filter(Boolean).join(" "),
          mono: true,
          tab: "hosts",
          place,
        });
    }
    for (const f of findings.data?.findings ?? [])
      out.push({ key: `f-${f.id}`, kind: "Finding", label: `${f.id} ${f.title}`, hint: f.severity, tab: "findings", place: `finding-${f.id}` });
    for (const l of leads.data ?? [])
      out.push({ key: `l-${l.id}`, kind: "Lead", label: `Lead ${l.id}: ${l.desc}`, hint: [l.host, l.finding ? `part of ${l.finding}` : l.status].filter(Boolean).join(", "), tab: "leads", place: `lead-${l.id}` });
    for (const d of decisions.data ?? [])
      out.push({ key: `d-${d.n}`, kind: "Decision", label: `Decision ${d.n}: ${d.line}`, hint: d.status, tab: "decisions", place: `decision-${d.n}` });
    for (const c of trace.data ? [...commandsOf(trace.data)].reverse() : [])
      out.push({ key: `c-${c.id}`, kind: "Command", label: `#${c.id} ${c.cmd}`, hint: [who(c.by), ...ledTo(c.id)].join(", "), mono: true, cmd: c.id });
    return out;
  }, [tabs, hosts.data, findings.data, leads.data, decisions.data, trace.data, facts]);
  const loading = [hosts, findings, leads, decisions, trace].some((q) => q.loading);
  return { items, loading };
}

/** What matches every word typed, the best first: an exact id, then in the order of the kinds. */
function match(items: Item[], text: string): Item[] {
  const words = text.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return items.filter((it) => it.kind === "Tab");
  const hay = (it: Item) => `${it.kind} ${it.label} ${it.hint ?? ""}`.toLowerCase();
  const exact = (it: Item) => it.label.toLowerCase().startsWith(`${words[0]} `) || it.label.toLowerCase() === words[0];
  const hits = items.filter((it) => words.every((w) => hay(it).includes(w)));
  const kinds = new Map<string, number>();
  return hits
    .map((it, i) => ({ it, i, first: exact(it) ? 0 : 1 }))
    .sort((a, b) => a.first - b.first || a.i - b.i)
    .map((x) => x.it)
    .filter((it) => {
      const n = (kinds.get(it.kind) ?? 0) + 1;
      kinds.set(it.kind, n);
      return n <= PER_KIND;
    });
}

function PaletteDialog({ project, tabs, onDone }: { project: string; tabs: PaletteTab[]; onDone: (back: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const router = useRouter();
  const openCommand = useOpenCommand();
  const [text, setText] = useState("");
  const [active, setActive] = useState(0);
  const { items, loading } = useItems(project, tabs);
  const q = text.trim();
  const shown = useMemo(() => {
    const hits = match(items, q);
    if (q) hits.push({ key: "grep", kind: "Search", label: `Search the recorded output for “${q}”`, tab: "audit", more: { q }, place: "au-grep" });
    return hits;
  }, [items, q]);
  const chosen = useRef(false);
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
  }, []);
  useEffect(() => setActive(0), [q]);
  useEffect(() => {
    document.getElementById(`pal-${active}`)?.scrollIntoView({ block: "nearest" });
  }, [active]);
  const go = (it: Item) => {
    chosen.current = true;
    ref.current?.close();
    if (it.cmd !== undefined) {
      onDone(true); // focus back where it was, so closing the command returns there
      openCommand?.(it.cmd);
      return;
    }
    onDone(!it.place);
    router.push(workspaceHref(project, it.tab, it.more), { scroll: !it.place });
    if (it.place) reveal(it.place);
  };
  const key = (e: KeyEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = shown.length;
      if (n) setActive((a) => (a + (e.key === "ArrowDown" ? 1 : n - 1)) % n);
    } else if (e.key === "Enter") {
      e.preventDefault();
      const it = shown[active];
      if (it) go(it);
    }
  };
  return (
    <dialog ref={ref} className="dialog palette" aria-label="Search the record" onClose={() => !chosen.current && onDone(true)}>
      <div className="palette-in">
        <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
          <circle cx="7" cy="7" r="4.75" />
          <path d="m10.5 10.5 3.5 3.5" strokeLinecap="round" />
        </svg>
        <input
          className="palette-input"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-list"
          aria-autocomplete="list"
          aria-activedescendant={shown.length ? `pal-${active}` : undefined}
          aria-label="Search the record"
          placeholder="A host, port, finding, lead, decision or #id"
          autoComplete="off"
          spellCheck={false}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={key}
        />
      </div>
      <ul className="palette-list" id="palette-list" role="listbox" aria-label="Places in the record">
        {shown.map((it, i) => (
          <li
            key={it.key}
            id={`pal-${i}`}
            role="option"
            aria-selected={i === active}
            onMouseMove={() => i !== active && setActive(i)}
            onClick={() => go(it)}
          >
            <span className={it.mono ? "pal-label mono" : "pal-label"}>{it.label}</span>
            {it.hint ? <span className="pal-hint">{it.hint}</span> : null}
            <span className="pal-kind">{it.kind}</span>
          </li>
        ))}
      </ul>
      <p className="palette-foot small muted">
        {loading ? "Reading the record… " : null}
        Arrows to choose, Enter to go, Escape to close.
      </p>
    </dialog>
  );
}

/** The button in the header, and the shortcut that opens the same. */
export function Palette({ project, tabs }: { project: string; tabs: PaletteTab[] }) {
  const [open, setOpen] = useState(false);
  const [mac, setMac] = useState(false);
  const before = useRef<HTMLElement | null>(null);
  useEffect(() => {
    setMac(/Mac|iPhone|iPad/.test(navigator.userAgent));
    const k = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (!document.querySelector("dialog[open]")) {
          before.current = document.activeElement as HTMLElement | null;
          setOpen(true);
        }
      }
    };
    document.addEventListener("keydown", k);
    return () => document.removeEventListener("keydown", k);
  }, []);
  return (
    <>
      <button
        type="button"
        className="btn search-btn"
        aria-label="Search the record"
        aria-keyshortcuts="Control+K Meta+K"
        onClick={(e) => {
          before.current = e.currentTarget;
          setOpen(true);
        }}
      >
        <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true">
          <circle cx="7" cy="7" r="4.75" />
          <path d="m10.5 10.5 3.5 3.5" strokeLinecap="round" />
        </svg>
        <span className="wide">Search the record</span>
        <kbd className="wide">{mac ? "⌘K" : "Ctrl K"}</kbd>
      </button>
      {open ? (
        <PaletteDialog
          project={project}
          tabs={tabs}
          onDone={(back) => {
            setOpen(false);
            if (back) before.current?.focus();
          }}
        />
      ) : null}
    </>
  );
}
