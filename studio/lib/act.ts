"use client";

import { useCallback, useState } from "react";
import { NO_KEY, NO_SERVER, projectPath } from "./api";

// The one way a screen acts: POST /api/p/<name>/act with an action from pentrail's fixed
// list. pentrail checks the fields and runs the command you could type, as you; the answer
// is that command's own words. The record then changes, and the live stream reads again.

export type Fields = Record<string, string | number | boolean | number[] | string[] | undefined>;
export type Said = { ok: boolean; text: string };
type Answer = { ok?: boolean; out?: string; error?: string; line?: string; rc?: number };

async function post(project: string, body: Fields): Promise<{ status: number; answer: Answer }> {
  let res: Response;
  try {
    res = await fetch(`/api/${projectPath(project, "act")}`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    return { status: 0, answer: { error: NO_SERVER } };
  }
  if (res.status === 401) return { status: 401, answer: { error: NO_KEY } };
  try {
    return { status: res.status, answer: (await res.json()) as Answer };
  } catch {
    return { status: res.status, answer: { error: `pentrail answered ${res.status}` } };
  }
}

/** The exact command line an action would run, or why pentrail would not run it. */
export async function lineFor(project: string, action: string, fields: Fields): Promise<{ line?: string; error?: string }> {
  const { answer } = await post(project, { ...fields, action, dry: true });
  return answer.line ? { line: answer.line } : { error: answer.error || "pentrail would not run this." };
}

/** Act as the tester. run() resolves to whether the command ran; said is what it said, for
 *  one line next to the control that ran it. */
export function useAct(project: string) {
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState<Said | null>(null);
  const run = useCallback(
    async (action: string, fields: Fields = {}) => {
      setBusy(true);
      setSaid(null);
      const { status, answer } = await post(project, { ...fields, action });
      const ok = status === 200;
      setSaid({ ok, text: (ok ? answer.out : answer.error)?.trim() || (ok ? "Done." : `pentrail answered ${status}`) });
      setBusy(false);
      return ok;
    },
    [project],
  );
  return { run, busy, said, clear: useCallback(() => setSaid(null), []) };
}
