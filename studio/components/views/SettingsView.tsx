"use client";

import { useState } from "react";
import { useAct } from "@/lib/act";
import { projectPath, useApi } from "@/lib/api";
import { sentence, when } from "@/lib/format";
import type { Alerts, FleetProfile, Models, OwnRule, OwnRules } from "@/lib/types";
import { Chip } from "../Chip";
import { Confirm, Said } from "../Confirm";
import { Empty, Loadable } from "../Loadable";
import { PeteMark } from "../Logo";
import { Section } from "../Section";
import type { ViewProps } from "./types";

const GATE_NAMES: Record<string, string> = {
  exploitation: "Exploitation",
  credentialed_enum: "Enumeration with credentials",
  vuln_scripts: "Scripts that probe for known flaws",
  browser_login: "A browser window to log in",
  root_commands: "Commands that need sudo",
};
const CHOICES = [
  { value: "off", label: "Off" },
  { value: "ask", label: "Ask" },
  { value: "allow", label: "Allow" },
] as const;

/** One gate: off, ask or allow. Allow asks first: it widens what PeTe may do. */
function Gate({ project, rule, value, text }: { project: string; rule: string; value: string; text: string }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState(false);
  const now = value === "deny" ? "off" : value;
  return (
    <div className="pad gate">
      <div className="gate-text">
        <b>{GATE_NAMES[rule] ?? rule}</b>
        <span className="muted small">
          {sentence(text)} <span className="mono">({rule})</span>
        </span>
        <Said said={said} />
      </div>
      <div className="seg" role="group" aria-label={GATE_NAMES[rule] ?? rule}>
        {CHOICES.map((c) => (
          <button
            key={c.value}
            type="button"
            aria-pressed={now === c.value}
            disabled={busy}
            onClick={() => (c.value === now ? null : c.value === "allow" ? setAsking(true) : run("gate", { rule, value: c.value }))}
          >
            {c.label}
          </button>
        ))}
      </div>
      {asking ? (
        <Confirm
          project={project}
          action="gate"
          fields={{ rule, value: "allow" }}
          title={`Allow ${(GATE_NAMES[rule] ?? rule).toLowerCase()}?`}
          yes="Allow"
          busy={busy}
          said={said}
          onYes={async () => {
            if (await run("gate", { rule, value: "allow" })) setAsking(false);
          }}
          onClose={() => setAsking(false)}
        >
          <p>
            PeTe may then propose these steps and run them after one go from you per round, instead of asking for each.
            It stays in scope, goes through pentrail, and every step is recorded. On this project only.
          </p>
        </Confirm>
      ) : null}
    </div>
  );
}

function ruleText(r: OwnRule) {
  return r.prefix ? (
    <>
      starts with <code>{r.prefix.join(" ")}</code>
    </>
  ) : (
    <>
      matches <code>{r.match}</code>
    </>
  );
}

/** One of your rules, with its remove button (asks first). */
function RuleRow({ project, r }: { project: string; r: OwnRule }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState(false);
  return (
    <tr>
      <td className="nowrap mono">{r.n}</td>
      <td>
        <Chip tone={r.value === "deny" ? "bad" : "warn"}>{r.value}</Chip>
      </td>
      <td style={{ overflowWrap: "anywhere" }}>
        A command that {ruleText(r)}
        {r.why ? <p className="small muted">{r.why}</p> : null}
        <Said said={said} />
      </td>
      <td className="nowrap muted">{r.at ? when(r.at) : ""}</td>
      <td className="nowrap">
        <button type="button" className="link-btn" disabled={busy} onClick={() => setAsking(true)}>
          Remove
        </button>
        {asking ? (
          <Confirm
            project={project}
            action="rule_rm"
            fields={{ n: r.n }}
            title={`Remove rule ${r.n}?`}
            yes="Remove"
            busy={busy}
            said={said}
            onYes={async () => {
              if (await run("rule_rm", { n: r.n })) setAsking(false);
            }}
            onClose={() => setAsking(false)}
          >
            <p>Agents are then no longer stopped by it. The PeTe rules and the other rules stay.</p>
          </Confirm>
        ) : null}
      </td>
    </tr>
  );
}

/** Add a rule: what it catches (the start of a command, or a pattern) and what happens then. */
function AddRule({ project }: { project: string }) {
  const { run, busy, said } = useAct(project);
  const [kind, setKind] = useState<"prefix" | "match">("prefix");
  const [what, setWhat] = useState("");
  const [verdict, setVerdict] = useState<"ask" | "deny">("ask");
  const [why, setWhy] = useState("");
  return (
    <form
      className="card pad stack-sm"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await run("rule_add", { [kind]: what.trim(), verdict, why: why.trim() || undefined })) {
          setWhat("");
          setWhy("");
        }
      }}
    >
      <div className="form-row">
        <div className="seg" role="group" aria-label="What the rule looks at">
          <button type="button" aria-pressed={kind === "prefix"} onClick={() => setKind("prefix")}>
            Starts with
          </button>
          <button type="button" aria-pressed={kind === "match"} onClick={() => setKind("match")}>
            Matches a pattern
          </button>
        </div>
        <div className="seg" role="group" aria-label="What happens">
          <button type="button" aria-pressed={verdict === "ask"} onClick={() => setVerdict("ask")}>
            Ask me
          </button>
          <button type="button" aria-pressed={verdict === "deny"} onClick={() => setVerdict("deny")}>
            Deny
          </button>
        </div>
      </div>
      <div className="form-row">
        <label className="field">
          <span>{kind === "prefix" ? "The first words of the command" : "A regular expression, searched in the command"}</span>
          <input
            className="input mono"
            maxLength={200}
            value={what}
            onChange={(e) => setWhat(e.target.value)}
            placeholder={kind === "prefix" ? "e.g. git push" : "e.g. \\bsqlmap\\b"}
          />
        </label>
        <label className="field">
          <span>Why (optional)</span>
          <input className="input" maxLength={200} value={why} onChange={(e) => setWhy(e.target.value)} />
        </label>
        <button type="submit" className="btn" disabled={busy || !what.trim()}>
          Add rule
        </button>
      </div>
      <Said said={said} />
    </form>
  );
}

/** One choice of model, for the project or a kind of worker. Anything but Claude asks first: it
 * decides where what the workers read goes. */
function ModelPick({ project, m, profile, label, reload }: { project: string; m: Models; profile?: string; label: string; reload: () => void }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState<string | null>(null);
  const now = profile ? (m.own[profile] ?? "default") : m.default;
  const names = ["claude", ...m.endpoints.map((e) => e.name)];
  const set = async (name: string) => {
    if (await run("model_set", { name, profile })) {
      setAsking(null);
      reload();
    }
  };
  const to = m.endpoints.find((e) => e.name === asking);
  return (
    <div className={profile ? "pad gate model-kind" : "pad gate"}>
      <label className="gate-text" htmlFor={`model-${profile ?? "project"}`}>
        {profile ? <span>{label}</span> : <b>{label}</b>}
        {!profile ? <span className="muted small">What PeTe and the workers run on in this project.</span> : null}
        {said && !said.ok && !asking ? <Said said={said} /> : null}
      </label>
      <select id={`model-${profile ?? "project"}`} className="input" value={now} disabled={busy}
        onChange={(e) => (["claude", "default"].includes(e.target.value) ? set(e.target.value) : setAsking(e.target.value))}>
        {profile ? <option value="default">As the project</option> : null}
        {names.map((n) => (
          <option key={n} value={n}>
            {n === "claude" ? "Claude" : (m.labels[n] ?? n)}
          </option>
        ))}
        {now !== "default" && !names.includes(now) ? <option value={now}>{now} (not on this machine)</option> : null}
      </select>
      {asking && to ? (
        <Confirm project={project} action="model_set" fields={{ name: asking, profile }} title={`Run ${profile ? label : "this project"} on ${asking}?`}
          yes="Choose" busy={busy} said={said} onYes={() => set(asking)} onClose={() => setAsking(null)}>
          <p>
            What they read, target data too, then goes to <b className="mono">{to.host}</b>. Check that your engagement allows it. Your
            Claude login does not go there.
          </p>
          {to.key === "missing" ? <p className="small muted">{to.key_env} is not set where the studio started: a round will not run until it is.</p> : null}
        </Confirm>
      ) : null}
    </div>
  );
}

/** One address: where it is, whether its key is there, a test and a way out. */
function EndpointRow({ project, e, reload }: { project: string; e: Models["endpoints"][number]; reload: () => void }) {
  const { run, busy, said } = useAct(project);
  const [asking, setAsking] = useState<"test" | "rm" | null>(null);
  const yes = async (action: string) => {
    if (await run(action, { name: e.name }) && action === "model_rm") reload();
    setAsking(null);
  };
  return (
    <div className="pad gate">
      <div className="gate-text">
        <b>{e.name}</b>
        <span className="muted small">
          <span className="mono">{e.model}</span> at <span className="mono">{e.host}</span>
          {e.context ? `, ${Math.round(e.context / 1000)}k context` : ""}
        </span>
        {e.key === "missing" ? <span className="small">{e.key_env} is not set where the studio started</span> : null}
        <Said said={said} />
      </div>
      <div className="btn-row">
        <button type="button" className="btn" disabled={busy || e.key === "missing"} onClick={() => setAsking("test")}>
          {busy && !asking ? "Asking…" : "Test"}
        </button>
        {e.yours ? (
          <button type="button" className="btn" disabled={busy} onClick={() => setAsking("rm")}>
            Remove
          </button>
        ) : null}
      </div>
      {asking ? (
        <Confirm project={project} action={asking === "rm" ? "model_rm" : "model_test"} fields={{ name: e.name }}
          title={asking === "rm" ? `Remove ${e.name}?` : `Test ${e.name}?`} yes={asking === "rm" ? "Remove" : "Test"} busy={busy} said={said}
          onYes={() => yes(asking === "rm" ? "model_rm" : "model_test")} onClose={() => setAsking(null)}>
          <p>
            {asking === "rm"
              ? "What still runs on it starts nothing until you choose another model. It never falls back to Claude."
              : "One small question with a made-up tool, nothing of this project. It can cost a little."}
          </p>
        </Confirm>
      ) : null}
    </div>
  );
}

function AddEndpoint({ project, reload }: { project: string; reload: () => void }) {
  const { run, busy, said } = useAct(project);
  const empty = { name: "", url: "", model: "", key_env: "", context: "" };
  const [f, setF] = useState(empty);
  const [header, setHeader] = useState<"bearer" | "x-api-key">("bearer");
  const field = (k: keyof typeof empty, label: string, placeholder: string) => (
    <label className="field">
      <span>{label}</span>
      <input className="input mono" maxLength={k === "url" ? 300 : 128} value={f[k]} placeholder={placeholder} spellCheck={false}
        autoComplete="off" onChange={(e) => setF({ ...f, [k]: e.target.value })} />
    </label>
  );
  return (
    <form
      className="card pad stack-sm"
      onSubmit={async (e) => {
        e.preventDefault();
        const fields = Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.trim() || undefined]));
        if (await run("model_add", { ...fields, key_header: f.key_env.trim() ? header : undefined })) {
          setF(empty);
          reload();
        }
      }}
    >
      <div className="form-row">
        {field("name", "Name", "e.g. local")}
        {field("url", "Address", "e.g. http://localhost:11434")}
        {field("model", "Model there", "e.g. qwen3-coder")}
      </div>
      <div className="form-row">
        {field("key_env", "Variable that holds its key (optional)", "e.g. WORK_KEY")}
        {field("context", "Context (optional)", "e.g. 64k")}
        <button type="submit" className="btn" disabled={busy || !f.name.trim() || !f.url.trim() || !f.model.trim()}>
          Add address
        </button>
      </div>
      {f.key_env.trim() ? (
        <div className="seg" role="group" aria-label="How it wants the key">
          <button type="button" aria-pressed={header === "bearer"} onClick={() => setHeader("bearer")}>
            As a bearer token
          </button>
          <button type="button" aria-pressed={header === "x-api-key"} onClick={() => setHeader("x-api-key")}>
            As x-api-key
          </button>
        </div>
      ) : null}
      {said && !said.ok ? <Said said={said} /> : null}
    </form>
  );
}

function ModelList({ project, m, profiles, reload }: { project: string; m: Models; profiles: FleetProfile[]; reload: () => void }) {
  const pick = (p: FleetProfile) => (
    <ModelPick key={p.key} project={project} m={m} profile={p.key} label={p.key === "lead" ? "PeTe" : p.name} reload={reload} />
  );
  // Kimi is built in: it has a row when it is of use here
  const used = new Set(Object.values(m.profiles));
  const rows = m.endpoints.filter((e) => e.yours || e.key === "set" || used.has(e.name));
  return (
    <>
      <div className="card rows">
        <ModelPick project={project} m={m} label="This project" reload={reload} />
        {profiles.filter((p) => m.own[p.key]).map(pick)}
        <details className="model-more">
          <summary className="pad">Another model for a kind of worker</summary>
          {profiles.filter((p) => !m.own[p.key]).map(pick)}
        </details>
      </div>
      {rows.length ? (
        <div className="card rows">
          {rows.map((e) => (
            <EndpointRow key={e.name} project={project} e={e} reload={reload} />
          ))}
        </div>
      ) : null}
      <AddEndpoint project={project} reload={reload} />
      <p className="small muted">
        Any address that speaks Anthropic&apos;s Messages API: a gateway, OpenRouter, Ollama or vLLM on your own machine. Claude Code stays
        the client, so the guardrail and the scope hold; Anthropic does not support other models in it. Your Claude login and keys never go to
        these addresses, and a key stays in its variable. In the terminal: <code>pentrail model</code>
      </p>
    </>
  );
}

/** What a round alerts you to: one switch an event, saved as you flip it. */
function AlertList({ project, a, reload }: { project: string; a: Alerts; reload: () => void }) {
  const { run, busy, said } = useAct(project);
  const flip = async (event: string) => {
    const on = a.known.map((k) => k.event).filter((e) => (e === event ? !a.on.includes(e) : a.on.includes(e)));
    if (await run("alerts", { on })) reload();
  };
  return (
    <>
      <div className="card pad stack-sm">
        {a.known.map((k) => (
          <label key={k.event} className="switch">
            <input type="checkbox" checked={a.on.includes(k.event)} disabled={busy} onChange={() => flip(k.event)} />
            <span>{sentence(k.text)}</span>
          </label>
        ))}
      </div>
      {said && !said.ok ? <Said said={said} /> : null}
      <p className="small muted">
        {a.desktop
          ? "On your desktop, also with this window closed. A change shows one, so you see that they arrive."
          : "Nothing shows on the desktop here: that needs notify-send (libnotify-bin) and a desktop session where the studio started."}{" "}
        An alert never names a target, a command or the project. For every project on this machine. In the terminal:{" "}
        <code>pentrail config fleet_alerts</code>
      </p>
    </>
  );
}

export function SettingsView({ project, status }: ViewProps) {
  const rules = useApi<OwnRules>(projectPath(project, "rules"));
  const alerts = useApi<Alerts>(projectPath(project, "alerts"));
  const models = useApi<Models>(projectPath(project, "models"));
  const profiles = useApi<FleetProfile[]>(projectPath(project, "fleet_profiles"));
  return (
    <div className="stack">
      <div>
        <h1 className="title">Settings</h1>
        <p className="lede">
          What agents may do in this project, what it runs on, and what a round alerts you to. PeTe does recon, enumeration, triage and reporting; a gate lets it go
          further, and your rules stop or hold any agent on top of that.
        </p>
      </div>
      <Loadable q={status}>
        {(s) => (
          <Section title="PeTe gates" id="st-gates">
            <div className="card rows">
              {Object.entries(s.gates ?? {}).map(([rule, value]) => (
                <Gate key={rule} project={project} rule={rule} value={value} text={s.gate_text?.[rule] ?? ""} />
              ))}
            </div>
            <p className="small muted">
              Off: never. Ask: PeTe asks you for each command. Allow: after one go from you per round. Brute force,
              password spraying, DoS, mitm and cracking stay off whatever you choose. In the terminal:{" "}
              <code>pentrail gate</code>
            </p>
          </Section>
        )}
      </Loadable>
      <Loadable q={rules}>
        {({ rules: rs }) => (
          <Section title="Your rules" count={rs.length} id="st-rules">
            <p className="muted">For every agent, PeTe and workers, on top of the PeTe rules. A command you type yourself is never held.</p>
            {rs.length ? (
              <div className="scroll">
                <table className="t">
                  <thead>
                    <tr>
                      <th>Rule</th>
                      <th>Then</th>
                      <th>Catches</th>
                      <th>Added</th>
                      <th>
                        <span className="sr-only">Remove</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rs.map((r) => (
                      <RuleRow key={r.n} project={project} r={r} />
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <Empty>No rules of your own yet.</Empty>
            )}
            <AddRule project={project} />
          </Section>
        )}
      </Loadable>
      <Loadable q={models}>
        {(m) => (
          <Section title="Models" id="st-models">
            <ModelList project={project} m={m} profiles={profiles.data ?? []} reload={models.reload} />
          </Section>
        )}
      </Loadable>
      <Loadable q={alerts}>
        {(a) => (
          <Section title="Alerts" id="st-alerts">
            <p className="muted">What a round of workers tells you about while it runs.</p>
            <AlertList project={project} a={a} reload={alerts.reload} />
          </Section>
        )}
      </Loadable>
      <Loadable q={status}>
        {(s) => (
          <Section title="PeTe in this project" id="st-pete">
            <div className="card pad pete-card">
              <PeteMark size={28} />
              <div className="stack-sm" style={{ gap: 4 }}>
              {s.pete ? (
                <p>PeTe is installed here. It works inside the gates above and your rules, and every step it takes is recorded.</p>
              ) : (
                <p>
                  PeTe is not installed in this project. To add it, in your terminal: <code>pentrail pete install</code>
                </p>
              )}
              {s.pete && s.cell === false ? (
                <p>
                  Agents&apos; commands run without the cell: they read your files and reach any address. To close it again:{" "}
                  <code>pentrail config agent_cell on</code>
                </p>
              ) : s.pete ? (
                <p className="small muted">Its commands run in a closed cell: this project&apos;s files and the scope&apos;s addresses, nothing else of yours.</p>
              ) : null}
              <p className="small muted">The PeTe rules themselves are in 0-scope/scope.md, where you can read and edit them.</p>
              </div>
            </div>
          </Section>
        )}
      </Loadable>
    </div>
  );
}
