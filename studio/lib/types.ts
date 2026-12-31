// What the pentrail commands print with --json, as the studio reads it. Each type names
// the command it comes from; pentrail masks every credential before it gets here.

export const SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** pentrail list --json */
export type Project = {
  name: string;
  target: string;
  phase: string;
  active: boolean;
  findings: Record<Severity, number>;
  waiting: number;
  /** decisions and fleet rounds that wait for you */
  for_you: number;
  last: { ts: string; by: string } | null;
};

/** one entry of what runs now (status, trace) */
export type Running = {
  running: true;
  since: string;
  by: string;
  source: string;
  label: string;
  prog: string;
  cmd: string;
  hosts: string[];
};

/** pentrail status --json */
export type Status = {
  project: string | null;
  target: string;
  phase: string;
  vpn: { up: boolean; dev: string | null; ip: string | null };
  guard?: "strict" | "warn" | "off";
  exploitation?: string;
  gates?: Record<string, string>;
  /** what each gate opens, from the PeTe rules */
  gate_text?: Record<string, string>;
  halted?: { at: string; by: string; reason: string } | null;
  running?: Running[];
  counts?: {
    hosts: number;
    owned: number;
    ports: number;
    web: number;
    names: number;
    leads: number;
    leads_open: number;
    findings: number;
    commands: number;
    waiting: number;
    /** decisions and fleet rounds that wait for you */
    for_you: number;
    /** what the test left on the target and is still there */
    left_there: number;
  };
  pete?: boolean;
  /** agents' commands run in the closed cell */
  cell?: boolean;
};

/** pentrail rule list --json: your own rules, for every agent */
export type OwnRule = { n: number; match?: string; prefix?: string[]; value: "ask" | "deny"; why?: string; at?: string };
export type OwnRules = { project: string; rules: OwnRule[] };

/** One thread: what led to what (pentrail trail --json). Worked out by pentrail, only drawn here. */
export type Thread = {
  host: string;
  port: number | null;
  commands: number[];
  /** commands its leads came from that the finding does not name */
  also: number[];
  /** the command is only the last one before the lead was typed, not the one that found it */
  after: boolean;
  leads: number[];
  /** leads that look like this finding; yours to say so */
  maybe: number[];
  finding: string | null;
  retests: number[];
  state: string;
  next: { kind: string; text: string; cmd: string } | null;
};

/** pentrail trail --json: the whole project, tied together */
export type TrailFacts = {
  project: string;
  /** round: for a draft, the round it belongs to */
  waiting: { kind: "decision" | "draft" | "round" | "finding" | "lead"; id: number | string; text: string; cmd: string; round?: number }[];
  hosts: {
    host: string;
    name: string;
    owned: boolean;
    services: { port: number; proto: string; service: string; untested: boolean }[];
  }[];
  threads: Thread[];
  agents: Record<string, { name: string; round: number }>;
  latest: { ts: string; by: string; kind: "command" | "lead" | "decision" | "round" | "finding"; id: number | string; text: string }[];
  commands: Record<string, { prog: string; by: string; ts: string; decision: number | null; cmd: string }>;
  /** by: the agent that typed it; from: its command, or (after) the last one before it was typed */
  leads: Record<string, { text: string; status: string; type: string; by: string; from: number | null; after: boolean }>;
  findings: Record<string, { title: string; severity: Severity; level: number }>;
};

/** pentrail scope --json */
export type Scope = {
  doc: string;
  defined: boolean;
  guard: string;
  guard_text: string;
  /** hosts: those on record that this entry covers */
  in: { raw: string; kind: string; hosts: string[] }[];
  out: { raw: string; kind: string }[];
  resolved: { name: string; ips: string[]; entry: string }[];
  conflicts: string[];
  notes: string[];
};

/** a lead: vector --json, and hosts --json per host */
export type Lead = {
  id: number;
  type: string;
  status: "open" | "working" | "dead" | "done";
  desc: string;
  finding: string | null;
  by: number | null;
  who: string;
  host: string;
  added: string;
  sev: string;
  url: string;
  /** why it has this status, when someone set it by hand; status_by: you or an agent */
  why: string;
  status_at: string;
  status_by: string;
  /** the recorded commands the reason names */
  rests_on: number[];
};

/** pentrail left --json: one thing the test left on the target */
export type Left = {
  id: number;
  what: string;
  kind: string;
  host: string;
  added: string;
  /** the command that made it */
  by: number | null;
  /** who recorded it: you or an agent */
  who: string;
  state: "there" | "stays" | "gone";
  why: string;
  state_at: string;
  state_by: string;
  rests_on: number[];
};

/** pentrail hosts --json */
export type Hosts = {
  project: string;
  active_box: string;
  hosts: {
    ip: string;
    name: string;
    os: string;
    owned: boolean;
    active_box: boolean;
    names: string[];
    ports: { port: number; proto: string; service: string; version: string; by: number | null }[];
    web: { url: string; status: number | null; note: string; by: number | null }[];
    leads: Lead[];
    notes: { id: number; phase: string; ts: string; text: string }[];
  }[];
};

/** pentrail coverage --json */
export type Coverage = {
  project: string;
  hosts: {
    host: string;
    name: string;
    scans: number[];
    checks: { id: string; title: string; done: boolean; ids: number[]; by: string[] }[];
    services: {
      port: number;
      proto: string;
      service: string;
      version: string;
      tested_by: Record<string, number[]>;
      untested: boolean;
      commands: number[];
    }[];
  }[];
};

/** a recorded command: trace --json, runs --json */
export type Command = {
  id: number;
  ts: string;
  phase: string;
  by: string;
  source: string;
  rc: number | null;
  dur: number | null;
  prog: string;
  cmd: string;
  file: string;
  shot: string | null;
  hosts: string[];
  why: string;
  /** what the cell kept it from: addresses and names out of scope */
  dropped: string[];
};

/** pentrail show <id> --json */
/** pentrail show <id> --json; replay: a pentrail http request, which http --replay sends again */
export type Shown = Command & { techniques: string[]; output: string; replay?: boolean };

/** pentrail runs --json */
export type Run = {
  kind: "round" | "capture" | "fleet";
  label: string;
  /** a fleet round: its number */
  n: number | null;
  who: string;
  ts: string;
  hosts: string[];
  ids: number[];
  stopped: boolean;
  outcome: string;
  steps: { n: number; title: string; line: string; kind: string; outcome: string }[];
  cmds: Command[];
};

/** pentrail trace --json */
/** an attempt a guard stopped (trace --json, blocked) */
export type Blocked = { ts: string; by: string; line: string; why: string; guard: string };

export type Trace = {
  project: string;
  hosts: { host: string; name: string; commands: Command[] }[];
  running: Running[];
  blocked: Blocked[];
  /** what each guard is called */
  guards: Record<string, string>;
};

/** Every command once, oldest first (trace lists a command under each host it touched). */
export function commandsOf(t: Trace): Command[] {
  const seen = new Map<number, Command>();
  for (const h of t.hosts) for (const c of h.commands) seen.set(c.id, c);
  return [...seen.values()].sort((a, b) => a.id - b.id);
}

/** pentrail trace --grep <q> --json */
export type Grep = {
  project: string;
  pattern: string;
  matches: { id: number; ts: string; by: string; cmd: string; lines: { n: number; text: string; match: boolean }[] }[];
};

/** pentrail finding --json (and report --json per finding) */
export type Finding = {
  id: string;
  title: string;
  severity: Severity;
  cvss: string;
  asset: string;
  status: string;
  file: string;
  commands: number[];
  proof: { level: number; why: string };
  confirmed: { ts: string; by: string } | null;
  /** word and detail: what it found, as the terminal says it ("No longer seen", "2 of 2 lines gone"); news: not as it was */
  retests: { ts: string; by: string; result: string; word: string; detail: string; news: boolean; runs: Record<string, number>; missing: number }[];
  evidence?: { path: string; sha256: string; recorded: boolean; as_recorded: boolean }[];
};

/** pentrail poc F01 --json: one finding for a developer; writes nothing */
export type Poc = {
  id: string;
  title: string;
  severity: Severity;
  ready: boolean;
  why: string;
  gaps: string[];
  markdown: string;
  files: { html: string; md: string } | null;
};

/** pentrail approvals --all --json */
export type Decision = {
  n: number;
  gate: string;
  kind: string;
  by: string;
  ts: string;
  rule: string;
  asked_by: string;
  line: string;
  why: string;
  status: "waiting" | "allowed" | "denied" | "used" | "expired";
  decided: { at: string; by: string; reason?: string } | null;
  /** when it ran, and as which command */
  used: { at: string; cmd?: number } | null;
  decided_by: string | null;
  /** it runs as root, so outside the cell */
  outside?: boolean;
  /** its line or its why held a character that cannot be seen: written out in them, as <ESC> or <U+202E> */
  hidden?: boolean;
};

/** pentrail objective --json */
export type Objective = {
  id: number;
  text: string;
  status: "open" | "active" | "blocked" | "met" | "dropped";
  host: string;
  blocker: string;
  evidence: string;
  added: string;
  by: string | null;
  /** the findings its evidence names (F01) */
  findings: { id: string; title: string; severity: Severity }[];
};

/** pentrail verify --json */
export type Verify = {
  ok: boolean;
  logbook: {
    entries: number;
    chained: boolean;
    adopted: number;
    start: string;
    head: string;
    changed: [number, string][];
    added: [number, string][];
    removed: number;
  };
  evidence: { ok: number; changed: string[]; missing: string[]; unhashed: number };
  reports: unknown[];
};

/** pentrail report --json */
export type ReportFacts = {
  project: string;
  made: string;
  pentrail: string;
  logbook: { entries: number; head: string };
  versions: { version: string; date: string; author: string; note: string }[];
  findings: Finding[];
  path: {
    stages: string[];
    pivots: [string, string][];
    more: number;
    hosts: { host: string; name: string; owned: boolean; stages: { kind: string; text: string }[][] }[];
  };
};

/** pentrail report --check --json */
export type Readiness = {
  ready: boolean;
  errors: number;
  warnings: number;
  items: { level: "error" | "warning"; where: string; what: string }[];
};

/** A worker's budget: tokens and turns. */
export type Budget = { tokens: number; turns: number };

/** pentrail fleet --json: one row per agent (you, PeTe, the fleet's workers), with what each does now. */
export type FleetAgent = {
  name: string;
  status: string;
  now: string;
  prog: string;
  since: string;
  commands: number;
  last: string;
  /** decisions it waits on */
  waiting: number[];
  profile?: string;
  round?: number | null;
  task?: string;
  model?: string;
  turns?: number;
  tokens?: number;
  cost?: number | null;
  why_stopped?: string | null;
  budget?: Budget;
  /** tokens at which it is told to wrap up */
  wrap_at?: number;
  last_at?: string | null;
  /** a call of its is in flight */
  busy?: boolean;
  /** why it looks stuck, only when it does */
  stalled?: string | null;
};

/** A worker as its round records it (pentrail fleet rounds --json). */
export type FleetWorker = {
  profile: string;
  round: number;
  host: string;
  task: string;
  why: string;
  budget: Budget;
  model?: string;
  /** where it was approved to run: the address and the model there */
  address?: [string, string] | null;
  /** its model has another address now: the round needs your approval again */
  moved?: boolean;
  status: string;
  started: string | null;
  ended: string | null;
  why_stopped: string | null;
  turns?: number;
  tokens?: number;
  cost?: number | null;
  last?: string;
  /** why it failed */
  error?: string;
};

/** What a round's Observer drafted for a stalled worker: it waits until you send it, change it or drop it. */
export type Draft = {
  id: number;
  /** the worker it is for, and the Observer that wrote it */
  for: string;
  by: string;
  ts: string;
  /** how pentrail saw the worker stall */
  why: string;
  text: string;
  status: "waiting" | "sent" | "dropped" | "replaced" | "lapsed";
  done?: { at: string; by: string; edited?: boolean; text?: string; why?: string };
};

/** pentrail fleet rounds --json */
export type FleetRound = {
  n: number;
  by: string;
  ts: string;
  status: string;
  workers: string[];
  approved: { at: string; by: string } | null;
  started?: string | null;
  ended?: string | null;
  why_stopped?: string | null;
  agents: Record<string, FleetWorker>;
  drafts: Draft[];
};

/** pentrail fleet profiles --json */
export type FleetProfile = { key: string; name: string; stage: string; record_only: boolean; does: string; budget: Budget };

/** pentrail model --json: what the workers and PeTe run on, and the addresses this machine knows. */
export type Models = {
  default: string;
  profiles: Record<string, string>;
  own: Record<string, string>; // the profiles with a model of their own
  labels: Record<string, string>;
  endpoints: { name: string; host: string; model: string; key_env: string; key: "none" | "set" | "missing"; key_header: string;
    context: number | null; yours: boolean }[];
};

/** pentrail config fleet_alerts --json: what a round alerts you to, on this machine. */
export type Alerts = { key: string; on: string[]; known: { event: string; text: string }[]; desktop: boolean };

/** pentrail fleet steer <id> --from-record --dry-run --json: what the others found, as a message. */
export type Handoff = { text: string; items: number };

/** pentrail fleet log <id> --full --json: one step of a worker's transcript. */
export type TimelineRow = {
  agent?: string; // in a round's trace (fleet log --round <n> --full --json): whose step
  ts: string | null;
  verb: string;
  what: string;
  note: string;
  level: "" | "warn" | "error";
  lines: string[];
  id?: number; // a shot on the record: its command
  call?: number; // a call's number for its worker; what came back, and what runs now, carry it too
  got?: string; // a call: the verb of what came back; none while it runs
};
