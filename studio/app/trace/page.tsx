"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { InspectorProvider } from "@/components/Inspector";
import { Empty, Loadable } from "@/components/Loadable";
import { Terminal } from "@/components/Terminal";
import { projectPath, useApi } from "@/lib/api";
import { useTitle } from "@/lib/title";
import type { FleetProfile, FleetRound, Status } from "@/lib/types";

/** A round's trace on a page of its own, for a second screen: /trace/?p=<project>&n=<round>[&a=<worker>]. */
function TracePage() {
  const params = useSearchParams();
  const project = params.get("p") || "";
  const n = Number(params.get("n")) || 0;
  const [zoom, setZoom] = useState<string | null>(params.get("a"));
  const rounds = useApi<FleetRound[]>(project && n ? projectPath(project, "fleet_rounds") : null);
  const profiles = useApi<FleetProfile[]>(project && n ? projectPath(project, "fleet_profiles") : null);
  const status = useApi<Status>(project && n ? projectPath(project, "status") : null);
  useTitle(project && n ? `Round ${n}, ${project}` : "Trace", status.data?.counts?.waiting);
  const names = Object.fromEntries((profiles.data ?? []).map((p) => [p.key, p.name]));
  if (!project || !n)
    return (
      <main className="trace-page">
        <Empty>Open this from a round&apos;s Trace on the Fleet tab.</Empty>
      </main>
    );
  return (
    <InspectorProvider project={project}>
      <main className="trace-page">
        <Loadable q={rounds}>
          {(rs) => {
            const r = rs.find((x) => x.n === n);
            return r ? (
              <Terminal own project={project} round={r} names={names} zoom={zoom} onZoom={setZoom} />
            ) : (
              <Empty cmd="pentrail fleet rounds">
                No round {n} in {project}:
              </Empty>
            );
          }}
        </Loadable>
      </main>
    </InspectorProvider>
  );
}

export default function Page() {
  return (
    <Suspense fallback={null}>
      <TracePage />
    </Suspense>
  );
}
