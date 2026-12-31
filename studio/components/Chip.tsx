import type { ReactNode } from "react";
import { SEVERITIES, type Severity } from "@/lib/types";

export type Tone = "neutral" | "ok" | "warn" | "bad" | "high" | "crit" | "plain";

/** A 4px status tag. Critical is the only filled one. */
export function Chip({ tone = "neutral", title, children }: { tone?: Tone; title?: string; children: ReactNode }) {
  return (
    <span className={tone === "neutral" ? "chip" : `chip ${tone}`} title={title}>
      {children}
    </span>
  );
}

const SEV_TONE: Record<Severity, Tone> = { Critical: "crit", High: "high", Medium: "warn", Low: "neutral", Info: "neutral" };

export function SevChip({ sev, n }: { sev: Severity; n?: number }) {
  return (
    <Chip tone={SEV_TONE[sev] ?? "neutral"}>
      {sev}
      {n !== undefined ? <b style={{ fontWeight: 600 }}>{n}</b> : null}
    </Chip>
  );
}

/** How many of each severity, worst first: "High 2  Low 1". Nothing when all are 0. */
export function SevCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  return (
    <span className="sev-counts">
      {SEVERITIES.map((s) => (counts[s] ? <SevChip key={s} sev={s} n={counts[s]} /> : null))}
    </span>
  );
}

/** Severities counted, for SevCounts. */
export function tally(sevs: Severity[]): Partial<Record<Severity, number>> {
  const out: Partial<Record<Severity, number>> = {};
  for (const s of sevs) out[s] = (out[s] ?? 0) + 1;
  return out;
}

const STATUS_TONE: Record<string, Tone> = {
  open: "neutral",
  working: "warn",
  active: "warn",
  waiting: "warn",
  blocked: "bad",
  denied: "bad",
  dead: "neutral",
  dropped: "neutral",
  expired: "neutral",
  done: "ok",
  met: "ok",
  allowed: "ok",
  used: "ok",
  confirmed: "ok",
};

/** A status word (a lead, an objective, a decision, a finding) in its colour. */
export function StatusChip({ status }: { status: string }) {
  return <Chip tone={STATUS_TONE[status] ?? "neutral"}>{status}</Chip>;
}
