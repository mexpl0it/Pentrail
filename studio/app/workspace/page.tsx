"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Fragment, Suspense, useEffect, type ComponentType } from "react";
import { Frame } from "@/components/Frame";
import { InspectorProvider } from "@/components/Inspector";
import { Empty } from "@/components/Loadable";
import { Palette } from "@/components/Palette";
import { TrailProvider } from "@/components/Trail";
import { AuditView } from "@/components/views/AuditView";
import { DecisionsView } from "@/components/views/DecisionsView";
import { FindingsView } from "@/components/views/FindingsView";
import { FleetView } from "@/components/views/FleetView";
import { HostsView } from "@/components/views/HostsView";
import { LeadsView } from "@/components/views/LeadsView";
import { Overview } from "@/components/views/Overview";
import { ReportView } from "@/components/views/ReportView";
import { RunsView } from "@/components/views/RunsView";
import { ScopeView } from "@/components/views/ScopeView";
import { SettingsView } from "@/components/views/SettingsView";
import type { ViewProps } from "@/components/views/types";
import { projectPath, useApi } from "@/lib/api";
import { reveal, workspaceHref } from "@/lib/nav";
import { useTitle } from "@/lib/title";
import type { Status } from "@/lib/types";

type Tab = {
  id: string;
  label: string;
  cmd: string;
  badge?: (s: Status) => number | undefined;
  view?: ComponentType<ViewProps>;
  /** the first tab after the divider: what keeps the work in check */
  apart?: boolean;
  /** shown under another tab, on its second row */
  under?: string;
};

// One tab per part of the record, in the order the work goes: what you may test, what ran,
// what it found, the ways in, what is proven, the report. Then what keeps it in check. Each
// tab says which command shows the same in the terminal.
/** Fleet workers at work now, from the running marks in the status; else the rounds that wait for you. */
const fleetBusy = (s: Status) => s.running?.filter((r) => r.source === "fleet").length || (s.counts ? s.counts.for_you - s.counts.waiting : 0) || undefined;

const TABS: Tab[] = [
  { id: "overview", label: "Overview", cmd: "pentrail status", view: Overview },
  { id: "scope", label: "Scope", cmd: "pentrail scope", view: ScopeView },
  { id: "hosts", label: "Hosts", cmd: "pentrail hosts", badge: (s) => s.counts?.hosts, view: HostsView },
  { id: "leads", label: "Leads", cmd: "pentrail vectors", badge: (s) => s.counts?.leads_open, view: LeadsView },
  { id: "findings", label: "Findings", cmd: "pentrail findings", badge: (s) => s.counts?.findings, view: FindingsView },
  { id: "report", label: "Report", cmd: "pentrail report --check", view: ReportView },
  { id: "fleet", label: "Fleet", cmd: "pentrail fleet", badge: fleetBusy, view: FleetView, apart: true },
  { id: "audit", label: "Audit", cmd: "pentrail trace", view: AuditView },
  { id: "runs", label: "Runs", cmd: "pentrail runs", view: RunsView, under: "audit" },
  { id: "decisions", label: "Decisions", cmd: "pentrail approvals --all", badge: (s) => s.counts?.waiting || undefined, view: DecisionsView, under: "audit" },
  { id: "settings", label: "Settings", cmd: "pentrail gate ; pentrail rule list", view: SettingsView },
];
const PALETTE_TABS = TABS.map(({ id, label, cmd }) => ({ id, label, cmd }));

function Workspace() {
  const params = useSearchParams();
  const project = params.get("p") || "";
  const tab = TABS.find((t) => t.id === params.get("tab")) ?? TABS[0];
  const status = useApi<Status>(project ? projectPath(project, "status") : null);
  useTitle(project, status.data?.counts?.for_you);
  const href = (id: string) => workspaceHref(project, id);
  const here = params.toString();
  useEffect(() => {
    const place = decodeURIComponent(location.hash.slice(1)); // a link to a place on a tab
    if (place) reveal(place);
  }, [here]);
  if (!project) {
    return (
      <Frame>
        <Empty>
          No project chosen. <Link href="/">Pick one from the list</Link>.
        </Empty>
      </Frame>
    );
  }
  const tabs = (
    <nav className="tabs" aria-label="Project">
      {TABS.filter((t) => !t.under).map((t) => {
        const n = status.data && t.badge ? t.badge(status.data) : undefined;
        return (
          <Fragment key={t.id}>
            {t.apart ? <span className="tab-sep" aria-hidden="true" /> : null}
            <Link href={href(t.id)} aria-current={t.id === (tab.under ?? tab.id) ? "page" : undefined} title={t.cmd}>
              {t.label}
              {n ? <span className="counter">{n}</span> : null}
            </Link>
          </Fragment>
        );
      })}
    </nav>
  );
  const View = tab.view;
  return (
    <TrailProvider project={project}>
    <InspectorProvider project={project}>
      <Frame project={project} status={status} tabs={tabs} search={<Palette project={project} tabs={PALETTE_TABS} />}>
        {TABS.some((t) => t.under === (tab.under ?? tab.id)) ? (
          <nav className="seg subtabs" aria-label={tab.label}>
            {TABS.filter((t) => t.id === (tab.under ?? tab.id) || t.under === (tab.under ?? tab.id)).map((t) => {
              const n = status.data && t.under && t.badge ? t.badge(status.data) : undefined;
              return (
                <Link key={t.id} href={href(t.id)} aria-current={t.id === tab.id ? "page" : undefined} title={t.cmd}>
                  {t.under ? t.label : "Commands"}
                  {n ? <span className="counter">{n}</span> : null}
                </Link>
              );
            })}
          </nav>
        ) : null}
        {View ? <View project={project} status={status} /> : <Empty cmd={tab.cmd}>This part of the studio is not built yet. In the terminal:</Empty>}
      </Frame>
    </InspectorProvider>
    </TrailProvider>
  );
}

export default function WorkspacePage() {
  return (
    <Suspense fallback={null}>
      <Workspace />
    </Suspense>
  );
}
