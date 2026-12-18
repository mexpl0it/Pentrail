# pentrail

The pentest logbook. One command sets up a project; after that pentrail guards your scope,
records every command with its output, reads what your tools find into Markdown docs, and
builds the report from it.

For labs, engagements and bug bounty programs you are **authorized** to test. One Python
file (3.8+), standard library only, built for Kali/Linux.

```bash
python3 pentrail.py setup               # launcher on PATH, missing tools, config
pentrail new box1 10.10.10.5            # project + scope; an IP asks about the VPN and /etc/hosts
cd "$(pentrail dir)"
pentrail capture recon                  # work as usual: scope-checked, recorded, read into the docs
pentrail next                           # per port: what you ran, what is untouched
pentrail finding 3                      # lead #3 is real: write it up
pentrail report --html                  # 5-report/report.md + report.html
```

Bug bounty: `pentrail new acme '*.acme.com' api.acme.io` (domains only: no VPN, no
questions). `pentrail` alone shows the home screen, `pentrail help <command>` the details.

## A project

```
~/pentests/box1/                mode 700
├── 0-scope/scope.md            in / out of scope, rules of engagement
├── 1-enum/enum.md              per host: ports, web paths, names, leads, notes
│   ├── scans/                  tool output files, read automatically
│   └── evidence/               recordings and screenshots of this phase
├── 2-foothold/ 3-privesc/ 4-lateral/   a doc + evidence/ per phase
├── 5-report/findings/F01-*.md  one file per finding; report.md
├── notes.md  logbook.md        your notes (linked to hosts, leads, findings); the timeline
└── state.json  loot/  .env     what pentrail knows; exported credentials; $TARGET, $VPN_IP
```

Docs are plain Markdown. pentrail writes only between its `<!-- pentrail:auto ... -->`
markers and keeps everything else you write. `pentrail phase <name>` (or
`capture <phase>`) decides where evidence goes.

## Scope

```bash
pentrail scope add 10.10.10.0/24        # or: an IP, 10.10.10.1-50, a domain, *.domain, a URL
pentrail scope out blog.acme.com        # out of scope always wins
pentrail scope check nmap -sV 10.10.10.5   # exit 0 in, 3 out / not listed / conflict, 2 no host, 4 no scope
pentrail scope resolve                  # names that point into your ranges join the scope; conflicts listed
pentrail scope guard strict|warn|off    # stop, only report, or don't check
```

Before a command runs in a capture or through `shot`, pentrail finds every host in it
(variables expanded, URLs, `user@host`, ranges with `--exclude`) and stops it when one is
outside the scope; the stop goes into the logbook. Results about out-of-scope hosts are
never recorded. `scope-ok <command>` runs one anyway, logged. Contradictions (an
out-of-scope name inside an in-scope range) are conflicts until you settle them.

## Recording your work

```bash
pentrail capture recon                  # a recording shell (zsh or bash); exit to stop
pentrail shot -l smb -- enum4linux-ng -A 10.10.10.5   # run one command, keep it as evidence
pentrail shot --last                    # in a capture: keep what you just ran
pentrail shot --redraw 12 --mark 'signing.*not required'   # mark the lines that matter, afterwards
pentrail ingest scan.xml                # read a saved tool file
```

Every finished command is read within seconds: ports and versions, web paths, hostnames,
leads and credentials land in the docs with the command that found them. pentrail reads
nmap (normal, greppable, XML), rustscan, masscan, the common dirbusters, vhost and
subdomain tools, httpx, whatweb, nuclei, nikto, curl and wget. Output a target controls
cannot add or hide commands in the record (see [THREAT-MODEL.md](THREAT-MODEL.md)).
A shot is a terminal screenshot (PNG and SVG) that pentrail draws itself: the tool's
colours, your command at a prompt, who ran it and why. `--mark`, `--ok` and `--dim` turn
lines red, green or grey; long output is cut to the start, the marked lines and the end.
A finding shows the screenshot of the command that found it. The PNG uses the console
font Terminus (`console-setup-linux`, on Kali and Ubuntu by default).
`pentrail config auto_shot on` keeps every command that found something as a screenshot.
`pentrail redact add <value>` keeps your own secrets out of every recording.

## Logging in to a web app

```bash
pentrail browser https://app.box.htb/login            # log in by hand; close the window when done
pentrail browser https://app.corp.com --allow login.microsoftonline.com   # an SSO page outside the scope
pentrail shot -- curl -s -H 'Authorization: Bearer {{jwt}}' https://app.box.htb/api/users
```

pentrail opens Firefox (driven over WebDriver BiDi, with a fresh profile) and lets a page
reach only what the scope allows: everything else is blocked and listed. While you log
in it keeps the JWTs, bearer tokens and session cookies it sees on in-scope hosts, the API
paths the pages call, and a screenshot whenever a page settles. Tokens become credentials
and `loot/tokens.env`; a JWT is decoded, and what deserves a look (alg none, HS256, `kid`,
no expiry) becomes a lead. `{{jwt}}`, `{{bearer}}` and `{{cookie}}` in a `shot` use the
newest token without it ever showing in the record. `--headless` takes screenshots during
recon without a window; `--proxy 127.0.0.1:8080` sends it all through Burp.

## Looking it up instead of running it again

```bash
pentrail hosts [host] [--json]          # hosts, ports, versions, who found them
pentrail seen 10.10.10.5 gobuster       # ran (or running) against that host? exit 0, else 1
pentrail trace -H 10.10.10.5 [--by pete]   # what ran: when, phase, who, why, output file
pentrail runs [-v]                      # rounds (yours and PeTe's) and captures, newest first
pentrail show 12                        # the output of command #12
pentrail runbook -H 10.10.10.5 -o rerun.sh   # all of it as a script that runs each step again
pentrail next [host] [--steps]          # per port what ran against it; --steps: the standard steps
pentrail vectors [--status open]        # leads grouped: open, working, dead, done
pentrail notes   pentrail log
```

`seen` counts the dirbusters as one tool and matches nmap scripts (`-sC` is `default`). A
runbook reruns every step through `shot`, so the scope is checked again and the rerun is
recorded next to the original; steps that need a credential, interactive sessions and
command lines read from files stay commented out for you to check.

## Enumerating without AI

```bash
pentrail step add smb "enum4linux-ng -A {t}"   # your own step: {t} IP, {name} host, {url}, {p} port
pentrail round 10.10.10.5 --go          # run the not-yet-done steps of 'next', each through shot
```

`pentrail round` takes the per-port steps `next` would show, drops the ones already run,
checks each against the PeTe rules and runs them one at a time through `shot` — the same
scope-checked, recorded path PeTe uses, but driven by you (`--go` to skip the prompt,
`--skip 3,5` to leave steps out). Your own `step`s show up for every matching host in
`next --steps`, in `round` and in PeTe's plan, so you can add a tool once and let the
harness — or PeTe, within the rules — run it. `pentrail runs` lists each round afterwards:
its ids and what came of every step (ran, by hand, waits for you).

## Findings and the report

```bash
pentrail finding 3                      # 5-report/findings/F01-....md from lead #3, prefilled
pentrail finding F01                    # print it clean, ready for a bug bounty platform
pentrail report [--mask] [--html] [--pdf]
```

A finding gets the asset, a starting severity and CWE, the command that found it, its
output and the evidence file; you write the summary, impact and fix. The report collects
the scope, findings by severity, your phase docs and an appendix (hosts, credentials,
commands with who ran them, evidence, timeline). `--mask` hides secrets.

It also draws figures from the record (SVG in `5-report/figures/`, inline in the HTML):
the **attack path**, per host from reconnaissance to initial access, privilege escalation
and the pivots to the next host; a **map of each web site** with the paths found, their
status codes and the findings and leads on them; and the **findings by severity**. Keep
`flag`, `host own` and `pivot <from> <to> --via "<how>"` current and the attack path
draws itself.

## Objectives

```bash
pentrail objective add "read the backups dump" -t 10.10.10.5
pentrail objective active O1              # being worked
pentrail objective blocked O1 "needs valid creds"
pentrail objective met O1 F02             # with the evidence that proves it
pentrail objectives                       # the list, outcomes and what's still open
```

Record what the engagement should **achieve**, not just the steps — borrowed from an
operation plan (OPPLAN). An objective has a goal, the host it's on, and a status it moves
through: `active`, `blocked` (give the blocker), `met` (give the evidence — a finding `F02`
or a command `#12`), `open` again, or `dropped`. Objectives head the **report** (aims and
outcomes) and become `Objective` nodes in `pentrail graph` that `TARGETS` their host. PeTe
may propose and advance them; dropping and removing are yours.

## The record as a graph

```bash
pentrail graph                               # JSON {nodes, edges} to stdout
pentrail graph --format cypher -o box.cypher # load into Neo4j: cypher-shell < box.cypher
pentrail graph --format graphml -o box.graphml  # open in Gephi or yEd
```

Everything you recorded already forms a graph — the project holds hosts, a host exposes
services and web paths, commands run against hosts, leads point at findings, credentials
authenticate to hosts, and `pivot` moves between them. `pentrail graph` writes that out so
it opens in **Neo4j, a BloodHound-style viewer or Gephi**, without pentrail depending on any
database. The node and edge names follow the usual knowledge-graph convention (`Host`,
`Service`, `Finding`, …; `EXPOSES`, `HAS_VULN`, `LEADS_TO`, `PIVOTS_TO`). It is read-only and
credentials are masked, the same as `trace` and `--json`, so the export holds no secret. It
is the terminal twin of the studio GUI's **Explore** graph.

## ATT&CK techniques

```bash
pentrail shot -T T1046 --why "service discovery on 445" -- nmap -p445 10.10.10.5
pentrail techniques                      # coverage, grouped by tactic, with the commands
```

Tag a step with its **MITRE ATT&CK** technique id when you run it (`-T`/`--technique`,
repeatable; `T1046`, a sub-technique `T1021.002`, or just `1046`). `pentrail techniques` then
shows what the engagement exercised, grouped by tactic, with the command ids behind each so
you can read them with `pentrail show`. The id rides on the command record, the **report**
gets an ATT&CK techniques table, and `pentrail graph` adds a `Technique` node per id with a
`USES_TECHNIQUE` edge from the command. A common set of ids carry a name and tactic; an
unknown id is still recorded and shown by its id — no bundled database to go stale. PeTe may
tag its own steps, which is good for the trail.

## The kill switch

```bash
pentrail panic -m "client asked us to stop"   # stop everything and lock the project down
pentrail panic --clear                          # resume
```

When something goes wrong — a command hitting the wrong host, a tool running away, a call to
stop — `pentrail panic` stops it all at once: it signals the pentrail commands in flight,
brings the VPN down to cut the route to the lab, and halts the project. While halted the
scope guard refuses every target command (`shot`, `capture`) and the guardrail denies
everything PeTe does — **both fail closed** — so nothing new touches a target until you run
`pentrail panic --clear`. Read-only commands (`status`, `trace`, `runs`, `graph`, `show`)
still work, so you can see what happened; `status` opens with HALTED, who and why. It is yours, not PeTe's: PeTe can neither set nor clear it. A
tool you started yourself in your own shell is not pentrail's to kill — check it has really
stopped.

## Opting into exploitation

By default PeTe does recon, enumeration, triage and reporting and stops at the finding —
exploiting it is yours to decide. When you want PeTe to go further on a project you are
authorized to exploit, you open a gate:

```bash
pentrail gate exploitation ask       # PeTe may propose exploits; each one asks for your go
pentrail gate credentialed_enum allow  # use creds already found, after one "go" per round
pentrail gate exploitation off       # close it again (off = deny)
```

`gate` writes the rule into `0-scope/scope.md`, where you can see and edit it. Gateable
rules: `exploitation` (run a known exploit, confirm a web finding), `credentialed_enum`,
`vuln_scripts`, `browser_login`, `root_commands`. Even with a gate open PeTe stays on the
rails — in scope, through `pentrail shot`, asking per command, every step recorded — and it
can never open a gate itself: `gate` is the tester's, like the scope and the kill switch.
`brute_force`, `password_spraying`, `dos`, `mitm` and `cracking` stay `deny` whatever you
pass; a tester who truly wants one edits `scope.md` by hand.

## Reviewing a local repo

```bash
pentrail repo scan ~/code/myapp         # inventory, deps, TODO/FIXME, secrets, improvements
pentrail repo scan . --name webapp      # scan the current folder under a chosen name
pentrail repo list                      # what you scanned in this project
pentrail repo report webapp             # print the report's path (repo/webapp.md)
```

Static, read-only analysis of a repo or folder you own: it counts files and lines per
language, finds dependency manifests, TODO/FIXME markers and the largest files, and flags
lines that look like a key, token or password — shown by type and location with the value
**masked** (never stored, and the whole report runs through your redact list). The report
in `repo/<name>.md` ranks improvements High/Medium/Low (missing tests, README or LICENSE,
oversized files, secrets to rotate, markers to triage). It never runs your code and
refuses to scan the project's own `loot/` or `.browser/`. PeTe can read the report (after
your yes) and turn the real suggestions into patches.

## PeTe, the AI layer (optional)

PeTe is an assistant for [Claude Code](https://code.claude.com) that does scoping, recon,
enumeration, triage and reporting the pentrail way. It does not exploit anything.

```bash
pentrail pete install [project]         # CLAUDE.md, 14 skills, settings and hooks into the project
cd ~/pentests/box1 && claude            # trust the folder
pentrail pete                           # status, and what to do next
```

- Every target command it runs goes through `pentrail shot --by pete --why "<reason>"`.
- A guardrail hook checks each command and fetch before it runs (scope, the PeTe rules in
  `scope.md`, protected files); `shot` enforces the rules too. Brute force, spraying,
  exploitation and DoS are `deny`; vuln scripts, credentials and sudo `ask`.
- `pentrail trace --by pete` shows what it did and why; `pentrail runs` shows its rounds next
  to yours; `pentrail runbook --by pete` repeats it.

Details: [ai/README.md](ai/README.md). Terms: [ai/TERMS.md](ai/TERMS.md).

## Hosts, VPN and /etc/hosts

```bash
pentrail hostfile add 10.10.10.5 dc01.box.htb box.htb   # one tagged line per name; says if it is in scope
pentrail hostfile [rm <name|ip> | clean [--all]]        # list or remove pentrail's lines, never yours
pentrail up | down | restart | status | check [ip] | watch
pentrail target dc01   pentrail host own 10.10.10.7   pentrail pivot 10.10.10.5 10.10.10.7
pentrail creds [users|hashes|export]   pentrail flag user <value>
```

openvpn runs as a root daemon that survives the terminal. `up` counts the tunnel as up when
openvpn reports it or a new tun device gets an address. `new` asks about the VPN only when a
target is an IP or range (`--vpn`: without asking, `--no-vpn`: never).

## Install, update, remove

```bash
python3 pentrail.py setup [--dry-run]   # asks before each change; sudo only to install and apt
pentrail update                         # git pull the checkout, reinstall the launcher, refresh PeTe's copy
pentrail uninstall [--config]           # launcher, cache, shell helper; projects are never deleted
pentrail doctor                         # tools, config, launcher version
```

Run pentrail as your normal user; it uses sudo only for openvpn, `/etc/hosts` and the
launcher. Config: `~/.config/pentrail/config.json`. Colours follow `NO_COLOR`; without a
UTF-8 terminal the symbols fall back to `[+] [*] [!]`.

## More

- `pentrail help` for every command, `pentrail help <command>` for one.
- [THREAT-MODEL.md](THREAT-MODEL.md): what can go wrong and what pentrail does about it.
- [CHANGELOG.md](CHANGELOG.md): what changed per release.
- [CONTRIBUTING.md](CONTRIBUTING.md): branches, versions, releases, tests
  (`python3 -m unittest discover -s tests -v`).
