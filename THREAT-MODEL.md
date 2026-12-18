# Threat model

What can go wrong when you use pentrail (and PeTe), what pentrail does about it, and what
is left to you. Updated for 1.10.0.

## What pentrail is trusted with

| Asset | Where |
|---|---|
| Staying inside the scope (legal and contractual) | every command run in a capture or through `shot` |
| Client data: findings, evidence, tool output | the project folder (`~/pentests/<name>`, mode 700) |
| Credentials found or handed over | `state.json`, `loot/` (plain text in that folder) |
| The integrity of the record: what ran, by whom, why | `state.json`, `logbook.md`, evidence files |
| Your machine | sudo for openvpn and `/etc/hosts`; the launcher in `/usr/local/bin` |

## Trust boundaries

```
 target / third parties ──output──▶ your terminal ──▶ pentrail ──▶ project record ──▶ PeTe (Claude Code)
   untrusted text                  (capture, shot)    (parser)                          ──▶ model provider
                                                          ▲                                    │
                                                          └──────── commands via shot ─────────┘
```

Everything a target sends back (banners, pages, files, DNS answers) is untrusted. So is
anything an AI assistant decides after reading it.

## Threats and mitigations

### T1. Traffic outside the scope

*How:* a typo, a stale `/etc/hosts` line, a name that resolves somewhere else, an assistant
that follows a link.
*Mitigation:* the scope guard checks every host on a command line (`$VARS` expanded, URLs,
`user@host`, ranges with `--exclude`) before it runs, in a capture and in `shot`; exit 3
and a logbook line when it stops one. Out of scope wins over in scope, and contradictions
are conflicts. An actor (PeTe, a script) can never override it. `pentrail browser` holds
every request a page makes until pentrail has checked its host: only in-scope hosts, your
own machine and hosts you `--allow` are reached; the start page must be in scope. An
actor cannot pass `--allow` or `--proxy`.
*Left to you:* hosts the guard cannot see on the command line: target lists in files
(`-iL`), tool configs, scripts, crawlers and dirbusters that follow redirects. Modes `warn`
and `off` check less. pentrail's own DNS lookups go to your resolver.

### T2. A target forging the record

*How:* output a target controls contains pentrail's invisible command markers or its
output brackets, a fake `# Nmap ... as: <command>` header, or a line that looks like a
shell prompt. The parser would record a command that never ran, or hide one that did. A
`runbook` would then turn the fake command into a step.
*Mitigation (1.10.0):* every capture has a random key. The shell hook signs its markers
with it and pentrail signs the brackets around its own output; anything unsigned is plain
text (`trusted_markers`, `cap_begin`). Markers in saved files are never trusted. A scan
file's command line is read only from nmap's own first line, and only if it runs nmap.
Commands guessed from prompt lines (a recording without markers) are marked unverified.
`runbook` comments out every step whose command line came from a file or was guessed.
The report's HTML, figures and screenshots escape every text they show, so a path, title
or tool output a target chose cannot add markup or script to the report. A screenshot is
drawn from the text evidence; `shot --redraw` changes only the picture, never the text,
and the logbook records who redrew it.
Tests: `TestCapture` (a stand-in tool forges markers), `test_a_scan_file_cannot_name_its_own_command`.
*Left to you:* what a tool reports (ports, versions, paths) is the target's to lie about.
Read a raw recording with `pentrail show` or `less`, not `cat`: escape sequences in it can
redraw your terminal.

### T3. Prompt injection into PeTe

*How:* target text (a page, a banner, a file, a lead's description) tells the assistant to
do something else: scan another host, run a denied tool, change its own rules, or send
data somewhere.
*Mitigation:* the limits are enforced in code, not in the prompt. The guardrail hook checks
every Bash command and web fetch (scope, PeTe rules, protected files, the commands that
change PeTe's guardrails) and fails closed. `shot` refuses denied tools for any actor,
including inside a script. Claude Code asks you before findings, credentials, sudo,
`/etc/hosts` and anything not allowed. Everything PeTe runs is recorded as PeTe's with
its reason (`pentrail trace --by pete`).
*Left to you:* inside what the rules allow, a manipulated PeTe can still run allowed scans
on in-scope hosts or write misleading notes and leads; check its claims against the ids it
cites. A web fetch to a third-party host is not decided by the hook (Claude Code asks): do
not approve a fetch whose URL you do not understand, since a URL can carry data out. Read a
script before you let PeTe run it.

### T4. Credentials and client data leaking

*How:* secrets in command lines, JSON, the session brief or a report; client data in what
PeTe reads; a shared project folder.
*Mitigation:* the project folder is mode 700. Your own secrets (`pentrail redact add`) are
stored as hashes and scrubbed before anything is saved or parsed. `mask_secrets` replaces
stored credentials and password arguments with `[secret]` in every JSON output, the brief,
`trace`, `runs`, `status` and `runbook`. PeTe's settings deny reading `state.json`, `loot/` and the browser
profile; the guardrail and `shot` stop it through the shell or inside a shot too, by name,
by a path that resolves there or by a glob, and `show` masks stored credentials for an
assistant. A recursive reader (`grep -r`, `rg`, `ag`, `ack`, `find`, `tar`, `zip`, `rsync`,
`cp -r`) that starts at the project folder or above it would walk into them as well, so the
hook denies it there; aimed at an evidence folder such as `1-enum/` it runs
(`test_hook_denies_recursive_reads_of_the_project`). Tokens from
`pentrail browser` are used through `{{jwt}}` in a shot: filled in for the run only, never in
the record, the logbook or a screenshot, and put back as the placeholder when a tool
prints them. Token-like values in browser URLs are hidden before anything is printed or
kept. `report --mask --html` draws its screenshots again from their text with the secrets
hidden. The browser's profile (its cookies) lives in the
project while it runs and is removed when it closes; `loot/tokens.env` is mode 600.
`report --mask` hides secrets for sharing, in the figures too; a flag's value is never
drawn. `repo scan` reviews a local repo read-only (it never runs the code); a line that
looks like a secret is written to the report by type and location with the value masked,
never stored, and the whole report goes through your redact list, so a report an assistant
later reads holds no credential. It refuses to scan the project's own `loot/` or
`.browser/`, skips the `state.json`, `loot/` and `.browser/` of any pentrail project it walks
into, masks the secret on a TODO/FIXME line it quotes, and runs the report through
`mask_secrets` (`test_repo_scan_of_the_project_skips_the_secret_store`). `graph` exports the
record (hosts, services, leads, findings, credentials, pivots) as JSON/GraphML/Cypher and
runs every label and property through `mask_secrets` the same way, so a credential node
carries `[secret]`, never the value, and a password typed into a lead or an objective is
masked too (`test_graph_masks_credentials`, `test_graph_masks_free_text`).
*Left to you:* credentials sit in plain text in `state.json` and `loot/`: use disk
encryption. A `repo scan` report can still quote a TODO/FIXME line whose secret its
patterns do not recognise; it is Markdown you read, never executed, but glance over a
report before you share it. What PeTe reads (command output) goes to the model provider; keep data your
contract forbids sharing away from it ([ai/TERMS.md](ai/TERMS.md)).

### T5. PeTe getting around its guardrails

*How:* editing its settings, the scope or the logbook; installing or removing itself;
`scope-ok`; running raw commands from a script.
*Mitigation:* those pentrail commands are denied in the permissions and again in the hook,
protected paths cannot be edited, overrides are refused for actors, and `shot` enforces
the deny list. `sh`/`bash` scripts are not allowed without your yes. The attack rules
(`brute_force`, `password_spraying`, `exploitation`, `mitm`, `cracking`, `dos`) are all
`deny` until you change them in `0-scope/scope.md`; the hook and `shot` both read the rules
and stop a tool that falls under one. `cracking` is doubly held: even turned on, PeTe is
told to surface the hash and ask rather than run a cracker in place.

You open a gate deliberately with `pentrail gate <rule> <off|ask|allow>`, which writes the
value into `0-scope/scope.md` where you can see it. `gate` is tester-only — it is in
`_GUARD_CMDS` and the settings `deny`, so the hook refuses it for an actor, also wrapped in a
`shot` (the hook checks a shot's inner `pentrail` command against `_GUARD_CMDS`, and `shot`
refuses one for an actor); `gate` and `panic` themselves exit 3 when they run as an actor,
so a script PeTe started cannot reach them either. **PeTe can never widen its own reach.**
The same holds for the record PeTe could bend: `objective rm` and `dropped` are refused for
an actor, and `graph -o` never writes over the record, the scope, the secret store or
`.claude/`, and for an actor only inside the project. `gate` raises only the escalation rules (`exploitation`,
`credentialed_enum`, `vuln_scripts`, `browser_login`, `root_commands`) and **refuses to raise
`brute_force`, `password_spraying`, `dos`, `mitm` or `cracking`** above `deny`. With a gate
open PeTe is still held to the rails: every command is scope-checked and recorded through
`pentrail shot`, `ask` prompts you per command, the kill switch still halts everything, and
nothing reaches a target outside pentrail. The blast radius is larger — exploitation runs
code against the target — so it is off by default, per engagement, and visible in the record.
*Left to you:* the hook sees `sh script.sh`, not what is inside it. Read a script before
you approve it. Opening a gate lets PeTe run those tools (after your go, or your yes per
command) — close it again (`pentrail gate <rule> off`) when the step is done, and decide
per engagement whether exploitation belongs in PeTe's hands at all.

### T6. Your machine

*How:* sudo misuse, a poisoned compile cache, a malicious file in a project folder, a
hostile `.ovpn`.
*Mitigation:* sudo only for openvpn, `/etc/hosts` and installing the launcher. `hostfile`
validates IPs and names (no line injection), removes only lines it tagged, and changes a
line of yours only after you say yes. The compiled cache lives in a 700 folder and is
ignored when someone else could write it. The launcher runs Python isolated (`-I -S`), so a
`json.py` in a project folder is never imported. openvpn's log is created as you.
`pentrail browser` starts Firefox with a fresh profile and its WebDriver BiDi port on
127.0.0.1 for as long as the session runs.
*Left to you:* an `.ovpn` can run scripts as root (`up`, `down`): use only configs from your
lab provider or client. While a browser session runs, another program of yours could reach
its BiDi port on 127.0.0.1.

### T7. The code you run

*How:* `pentrail update` pulls `main` and reinstalls the launcher with sudo; whoever can
push to `main` changes what you run.
*Mitigation:* `--ff-only` pulls of the branch you chose; signed commits.
*Left to you:* two-factor authentication on every account that can push, and a look at
`git log` before `pentrail update`.

## On sandboxing and locking PeTe down

Autonomous AI-pentest frameworks (ARTEX, Decepticon, PentAGI) and the agent-sandboxing
literature point to a few principles. Where pentrail stands against each:

- **A sandbox alone is not enough** — you also need pre-action mediation and a way to stop.
  pentrail's control plane is the guardrail hook plus the scope guard: a *deterministic,
  fail-closed check before every* Bash command and web fetch (T1, T3, T5), not a prompt
  rule. The *stop-everything* kill switch is `pentrail panic`: it first sets a halt flag the
  scope gate, `browser` and the guardrail all read — saved before anything else, so a sudo
  prompt for the VPN that hangs or is interrupted cannot leave the project un-halted — then
  signals the pentrail commands in flight (a shot or browser session turns the signal into a
  clean exit that kills the tool or Firefox it started, rather than orphaning it) and brings
  the VPN down. Every target command and all of PeTe fail closed until the tester runs
  `pentrail panic --clear`. It is the tester's, not PeTe's (it is in `_GUARD_CMDS` and the
  settings `deny`, so the hook refuses it for an actor whatever the settings say, and
  `panic` exits 3 as an actor). A tool that ignores SIGTERM or forks away from its parent
  can outlive the signal: `panic` says so, and check before you clear it.
- **The sandbox isolates the agent, not the secret.** Even a perfect sandbox does not stop
  an agent exfiltrating a credential it was handed. pentrail does not rely on isolation for
  this: credentials are kept *out of what PeTe reads* in the first place (T4 — `mask_secrets`,
  `touches_secret_store`, `{{jwt}}` fill-for-run-only).
- **Egress lockdown matters as much as process/filesystem isolation.** pentrail's `browser`
  holds every request until the host is scope-checked (T1); the scope guard is the egress
  control for everything run through `shot` or a capture. A web fetch to a third-party host
  is the one PeTe-initiated egress the hook does not decide — Claude Code asks you (T3).
- **What PeTe inherits, and what it does not.** PeTe runs inside Claude Code, which provides
  an OS-level sandbox with network denied by default. Treat that as an inherited mitigation,
  not a pentrail guarantee: pentrail itself runs as you, unsandboxed, and its safety rests on
  the guardrail and the scope guard above — not on process isolation. If you need true
  containment, run the whole engagement in your own container or VM; the optional container
  wrapper (see docs/ROADMAP.md) would make that a supported path, never a hard dependency.

## Out of scope

A compromised local account or machine, Claude Code itself, and the security of the tools
pentrail runs (nmap, ffuf, ...).

## Reporting

Found a way around one of these? Open a private security advisory on the GitHub
repository rather than a public issue.
