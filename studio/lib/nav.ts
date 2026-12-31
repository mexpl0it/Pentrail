// Where things are in the studio. Every link to a project's page is built here, so a tab, an
// open command (&cmd=12) or a search (&q=) is always the same URL, and Back works on it.

/** A project's page: its tab, plus what it opens. */
export function workspaceHref(
  project: string,
  tab = "overview",
  more: Record<string, string | number | undefined> = {},
  hash = "",
): string {
  const q = new URLSearchParams({ p: project });
  if (tab !== "overview") q.set("tab", tab);
  for (const [k, v] of Object.entries(more)) if (v !== undefined && v !== "") q.set(k, String(v));
  return `/workspace/?${q.toString()}${hash ? `#${encodeURIComponent(hash)}` : ""}`;
}

/** Where each kind of thing in the record lives: its tab, its place there, and what to open. */
export const PLACES = {
  lead: (id: number | string) => ({ tab: "leads", place: `lead-${id}` }),
  finding: (id: number | string) => ({ tab: "findings", place: `finding-${id}` }),
  decision: (id: number | string) => ({ tab: "decisions", place: `decision-${id}` }),
  round: (id: number | string) => ({ tab: "fleet", place: `round-${id}` }),
  host: (id: number | string) => ({ tab: "hosts", place: `host-${id}` }),
} as const;

/** The page we are on, with one parameter set (or dropped, given null). */
export function withParam(params: URLSearchParams | { toString(): string }, key: string, value: string | number | null): string {
  const q = new URLSearchParams(params.toString());
  if (value === null) q.delete(key);
  else q.set(key, String(value));
  return `?${q.toString()}`;
}

/** Go to a place on the page once it is there (its data may still be loading): open it if it
 *  folds, scroll to it and move focus to it. */
export function reveal(id: string, wait = 4000) {
  const start = Date.now();
  const look = () => {
    const el = document.getElementById(id);
    if (!el) {
      if (Date.now() - start < wait) window.setTimeout(look, 100);
      return;
    }
    if (el instanceof HTMLDetailsElement) el.open = true;
    if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");
    el.scrollIntoView({ block: "start" });
    el.focus({ preventScroll: true });
  };
  look();
}
