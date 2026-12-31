// Small words for times and people, the same on every screen.

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "16:46" today, "22 Dec 16:46" this year, "22 Dec 2025" before. pentrail writes local time. */
export function when(ts: string | null | undefined, now: Date = new Date()): string {
  const m = /^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)/.exec(ts || "");
  if (!m) return ts || "";
  const [, y, mo, d, h, mi] = m;
  const day = `${Number(d)} ${MONTHS[Number(mo) - 1]}`;
  if (Number(y) !== now.getFullYear()) return `${day} ${y}`;
  const today = Number(mo) === now.getMonth() + 1 && Number(d) === now.getDate();
  return today ? `${h}:${mi}` : `${day} ${h}:${mi}`;
}

/** Who did it, as the tester says it: you, PeTe, or an agent's name. */
export function who(by: string | null | undefined): string {
  if (!by || by === "you") return "you";
  return by === "pete" ? "PeTe" : by;
}

/** "1 host", "3 hosts". */
/** "all TCP ports" as a heading: "All TCP ports" (pentrail writes its words in lower case). */
export function sentence(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** How a person is drawn: you, PeTe, or another agent (a CSS class). */
export function actorClass(by: string): "you" | "pete" | "agent" {
  return by === "you" ? "you" : by === "pete" ? "pete" : "agent";
}

export function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export function count(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** "2.4 s", "3 min" for a command's duration in seconds. */
export function duration(s: number | null | undefined): string {
  if (s === null || s === undefined) return "";
  if (s < 60) return `${Math.round(s * 10) / 10} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  return `${Math.round((s / 3600) * 10) / 10} h`;
}

/** A count of tokens, short: 950, 1.2k, 100k. */
export function kilo(n: number | undefined | null): string {
  return !n ? "0" : n < 1000 ? String(n) : `${(n / 1000).toFixed(n < 10000 ? 1 : 0)}k`;
}
