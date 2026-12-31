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
pentrail report --pdf                   # 5-report/report.md + a PDF draft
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
├── notes.md                    your notes (linked to hosts, leads, findings)
├── logbook.md  logbook.chain   the timeline; each entry chained to the one before (SHA-256)
└── state.json  loot/  .env     what pentrail knows; exported credentials; $TARGET, $VPN_IP
```

Docs are plain Markdown. pentrail writes only between its `<!-- pentrail:auto ... -->`
markers and keeps everything else you write. `pentrail phase <name>` (or
`capture <phase>`) decides where evidence goes.

## Scope

```bash
pentrail scope add 10.10.10.0/24        # or: an IP, 10.10.10.1-50, a domain, *.domain, a URL
pentrail scope out blog.acme.com        # out of scope always wins
pentrail scope import scope.csv --dry-run  # a bug bounty platform's scope export; without --dry-run it adds it
pentrail scope check nmap -sV 10.10.10.5   # exit 0 in, 3 out / not listed / conflict, 2 no host, 4 no scope
pentrail scope resolve                  # names that point into your ranges join the scope; conflicts listed
pentrail scope guard strict|warn|off    # stop, only report, or don't check
```

Before a command runs in a capture or through `shot`, pentrail finds every host in it
(variables expanded, URLs, `user@host`, ranges with `--exclude`) and stops it when one is
outside the scope; the stop goes into the logbook. Results about out-of-scope hosts are
never recorded. `scope-ok <command>` runs one anyway, logged. Contradictions (an
out-of-scope name inside an in-scope range) are conflicts until you settle them.

`scope import` reads the CSV a bug bounty platform exports (HackerOne, Bugcrowd, Intigriti):
the asset column, in or out of scope, and the rows it skips because they are no host or URL
(mobile apps, source code, hardware), each with the reason. A program that wants a header on
every request, or its own User-Agent, says so in two PeTe rules in `0-scope/scope.md`:

```
- required_header: `X-Bug-Bounty: alice`
- user_agent: `alice-research`
```

`pentrail http` and the browser send them to the target (a header the request sets itself
wins). An agent's curl, ffuf, feroxbuster, gobuster, nuclei, httpx, wfuzz or sqlmap line
without the header is refused with the `-H` to add; yours gets a warning.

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
pentrail http -H 'Authorization: Bearer {{jwt}}' https://app.box.htb/api/users
pentrail http --replay 14                             # send request #14 again: what changed?
```

pentrail opens Firefox (driven over WebDriver BiDi, with a fresh profile) and lets a page
reach only what the scope allows: everything else is blocked and listed. While you log
in it keeps the JWTs, bearer tokens and session cookies it sees on in-scope hosts, the API
paths the pages call, and a screenshot whenever a page settles. Tokens become credentials
and `loot/tokens.env`; a JWT is decoded, and what deserves a look (alg none, HS256, `kid`,
no expiry) becomes a lead. `{{jwt}}`, `{{bearer}}` and `{{cookie}}` in a `shot` use the
newest token without it ever showing in the record. `--headless` takes screenshots during
recon without a window; `--proxy 127.0.0.1:8080` sends it all through Burp.

`pentrail http` is one request as a `shot` step: the scope guard checks the host, and the
evidence holds the request and the response the way `curl -v` shows them, with the body's
SHA-256 (a request body is counted, never shown). `--replay <id>` sends a recorded request
again, records it and compares the status, the headers that matter and the body: after the
client's fix, that is the retest.

## Looking it up instead of running it again

```bash
pentrail hosts [host] [--json]          # hosts, ports, versions, who found them
pentrail seen 10.10.10.5 gobuster       # ran (or running) against that host? exit 0, else 1
pentrail trace -H 10.10.10.5 [--by pete]   # what ran: when, phase, who, why, output file; and what was blocked
pentrail trail [F01 | 'lead 3' | host]  # what led to what: command, lead, finding, report; what waits for you
pentrail runs [-v]                      # rounds (yours, PeTe's, the fleet's) and captures, newest first
pentrail fleet [log pete]               # who works here (you, PeTe, agents) and what each does now
pentrail fleet profiles                 # the workers a round can have: Recon, Web, SMB & AD, Verifier, ...
pentrail fleet propose                  # a round from what is left in scope; PeTe may propose too
pentrail fleet approve 1                # yours: the workers of round 1 may start
pentrail fleet run 1                    # yours: its workers run as Claude Code sessions under the guardrail
pentrail fleet run 1 --detach           # the same in the background; pentrail fleet follows it
pentrail approve --round 1               # every question round 1's workers wait on, one yes for all
pentrail approve --round 1 --only 4,7    # just those of them
pentrail fleet resume 1                 # watch round 1's questions again: an answer resumes its worker
pentrail fleet steer a1 "look at /admin" # yours: the worker reads it at its next step
pentrail fleet steer a1 --from-record   # yours: tell it what the others found since it started (--dry-run: just show)
pentrail config fleet_observer on       # a round gets an Observer on call: when a worker stalls it reads its steps and drafts a message
pentrail fleet draft                    # yours: the drafts that wait; fleet draft 1 send (or: send "your words"), fleet draft 1 drop
pentrail fleet stop a1 --why "enough"   # yours: ends a worker now (--round <n>: all of a round)
pentrail fleet log a1 --full            # a worker's transcript: what it said, ran and handed back (--last 20: only its last steps)
pentrail fleet log --follow             # the running round live, every worker in one list, until it ends (-v: every output whole)
pentrail fleet log --round 1 --full --json   # round 1's steps as one list, each with its worker
pentrail config fleet_alerts waits,failed    # what a round alerts you to (default: waits, blocked, failed, stalled, ended; off)
pentrail fleet rounds                   # every round, who proposed it and who approved it
pentrail model kimi                     # yours: workers and PeTe run on Kimi (Kimi Code, KIMI_API_KEY); --profile for one
pentrail model add local --url http://localhost:11434 --model qwen3-coder --context 64k   # or your gateway, OpenRouter, vLLM
pentrail model test local               # does it answer, and use tools? then: pentrail model local --profile recon
pentrail live -v                        # follow it as it happens: commands, who, why, and their output
pentrail show 12                        # the output of command #12
pentrail trace --grep 'signing' -i      # search every recorded command and its output
pentrail runbook -H 10.10.10.5 -o rerun.sh   # all of it as a script that runs each step again
pentrail next [host] [--steps]          # per port what ran against it; --steps: the standard steps
pentrail coverage [host]                # per service: tested by whom, or still untested
pentrail vectors [--status open]        # leads grouped: open, working, dead, done
pentrail notes   pentrail log
```

`list`, `status`, `vectors`, `objectives`, `runs` and `show <id>` also take `--json`, as
`hosts`, `trace`, `coverage`, `finding` and `report` do: the same facts for a script or the
studio, with every credential masked.

`seen` counts the dirbusters as one tool and matches nmap scripts (`-sC` is `default`). A
runbook reruns every step through `shot`, so the scope is checked again and the rerun is
recorded next to the original; steps that need a credential, interactive sessions and
command lines read from files stay commented out for you to check.


`pentrail live` follows the project in a second terminal while PeTe or a round works: each
command as it starts, with who runs it and why, and each logbook entry as it lands (what a
command found, leads, findings, questions for you, what was blocked). `-v` adds the output of
running commands as it streams; `--by pete` keeps one agent. `shot` itself now prints a
tool's output as it comes, and records its exit code and how long it ran.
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
pentrail finding                        # the list, with how far each is proven: P0 to P4
pentrail finding F01 --confirm          # yours only: it holds (Status confirmed, recorded)
pentrail poc F01                        # yours only: this finding for a developer, one page and Markdown
pentrail report --pdf                   # report.md, and a PDF draft (0.1, 0.2 ...)
pentrail report --check                 # what is not ready for a final version
pentrail report --final --note "to the client"   # yours only: version 1.0, kept as report-v1.0.pdf
```

A finding gets the asset, a starting severity and CWE, the command that found it, its
output and the evidence file; you write the summary, impact and fix. The report collects
the scope, the risk rating, findings by severity, your phase docs and an appendix (hosts,
credentials, commands with who ran them, the evidence the findings rest on with its
SHA-256, the key events). Each finding carries its trace: the commands named in its
`Commands` row, with when, who, why and the exit code. `--mask` hides secrets.

**Proof** comes from the record, never from what anyone types, each level on top of the one
before: P0 a finding names no recorded command, P1 it names one, P2 it quotes that command's
output in a code block and every quoted line is really in it (`report --check` names a quote
that is not), P3 the last `pentrail retest` reproduced it, P4 you confirmed it
(`finding F01 --confirm`, which PeTe cannot run). The report states each finding's level
above its trace, with what would raise it.

**A PoC for the developer.** The report comes at the end; a developer needs one finding, now.
`pentrail poc F01` (or **Make PoC** in the studio) writes `5-report/poc/F01-....html`, a page
that opens anywhere, and the same as Markdown for a ticket: what is wrong, why it matters, the
steps with their commands as lines to copy (`pentrail http` as `curl`), what you should see, when
it was recorded with the evidence's SHA-256, how to fix it and how to check the fix. It holds what
the finding says and quotes, never the output around it: what you left out of a quote stays out.
A stored credential goes out by name only (`<password of svc-web>`), however the line spells it; what
stands where a password usually stands goes out as `<hidden>`. Your project's folder, your files and
your other findings are not in it. Below P2 there is none: it would be a claim. pentrail cannot know
every password (`bob:hunter2` in the middle of a line looks like anything), so read it before you send
it; pentrail sends nothing.

**The PDF** is a document to hand over: a cover, document control, contents with page
numbers, numbered sections, one finding per page, a running header and `Page n of N`, and
terminal screenshots as sharp text. pentrail lays out the pages itself and a headless
Firefox prints them, kept off the network (Chromium, wkhtmltopdf or pandoc stand in
without Firefox). Every PDF is a **draft** until you issue a final version:
`report --check` lists what stands in the way (an empty summary, a finding without impact
or remediation, a High without CVSS; unconfirmed findings, filler phrases, emoji, TODOs as
warnings), and `report --final` needs a clean check, leaves unconfirmed findings out and
records the version, its date, your note and the PDF's SHA-256. PeTe cannot issue it.

Your house style: the cover reads an `## Engagement` list in `0-scope/scope.md`
(engagement, client, authors, classification, distribution), and `pentrail config` takes
`report_logo` (a .png, .jpg or .svg), `report_accent` (`#0b5cad`), `report_css` (your CSS
after pentrail's) and `report_leave_out` (parts to switch off, such as `timeline,commands`).

It also draws figures from the record (SVG in `5-report/figures/`, inline in the HTML):
the **attack path**, per host from reconnaissance to initial access, privilege escalation
and the pivots to the next host; a **map of each web site** with the paths found, their
status codes and the findings and leads on them; and the **findings by severity**. Keep
`flag`, `host own` and `pivot <from> <to> --via "<how>"` current and the attack path
draws itself.

## Checking the record

```bash
pentrail verify                         # has anything in the record changed since it was written?
pentrail retest F01                     # run a finding's commands again: does its quoted output come back?
pentrail report --final --bundle        # the report with its evidence, logbook and manifest, in one zip
pentrail verify box1-v1.0-bundle.zip    # check a bundle anywhere, without the project
```

Every logbook entry is chained to the one before it by SHA-256 (`logbook.chain`), and the
evidence an entry made is hashed in that entry: a shot's text and pictures, a capture's
recording when it ends, a browser run, a final report. `pentrail verify` reads it all again
and names what changed: an entry edited, added by hand or removed, an evidence file changed
or missing, a final version whose file or logbook no longer matches what it recorded. It
repairs nothing; exit 1 means something changed. A final version records the logbook's
entries and last hash, and its evidence appendix states them, so whoever holds the report
can hold the record to it. A logbook from before the chain is taken in at its next entry,
as it is then; `verify` says how many entries that was.

`report --bundle` packs what the report rests on into
`5-report/<project>-v<version>-bundle.zip`: the report, `report.md`, its findings, the
evidence they cite, the logbook and its chain, `manifest.json` and `MANIFEST.sha256`. It
prints the manifest's SHA-256: send that apart from the bundle. Whoever receives it runs
`pentrail verify <zip>` (or `sha256sum -c MANIFEST.sha256` in its folder) and sees whether
any file changed, whether the logbook still holds its chain, and whether each piece of
evidence is the file the logbook hashed when it was made. `--mask` hides secrets in the
text and leaves the pictures out. `report --json` prints the same facts (findings with their
proof, evidence hashes, the logbook head) and writes nothing.

`pentrail retest F01` runs the commands a finding names again through `shot` (the scope,
the rules and the kill switch hold as always) and looks for the lines the finding quotes in
the new output. It says what it found in words: **still there**, **no longer seen** with the lines
that did not come back (what a retest after the client's fix should show), **changed** when only
some are gone, or **could not tell**: a target that does not answer is not a fix. The result is
recorded, raises the finding to proof level 3 when it is still there, and stands at the top of a
PoC you make after it. The finding's Status stays yours to change. PeTe may run it.

PeTe reads the evidence only through pentrail: `show <id>` and `trace --grep`, which mask
credentials, also a password a tool printed. It may not open, list or search the `evidence/`
folders itself, or write into them; the guardrail, `shot` and its Claude Code settings refuse
that.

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

## Wrapping up

```bash
pentrail vector dead 3 "login refused, 530 (#14)"       # why a lead ended, and the command that shows it
pentrail vector done 5 "only the default page"          # looked at, no finding
pentrail left add "account svc_test on DC01 (#12)"      # something the test made on the target
pentrail left gone 1 "net user svc_test /delete (#31)"  # removed, and the command that did it
pentrail left stays 2 "the client keeps it for the retest"
pentrail left                                           # still there, stays, removed
```

A lead that came to nothing keeps **why it ended**: what follows the id is the reason, and
`(#14)` names the recorded command that shows it. The report lists these leads with how they
ended, and the ones still open as not followed up, so its reader sees what was tested without
a result. An agent has to give a reason to close a lead, and the list says the words are its own.

**What the test left on the target** (an account, a file, a record) goes on a list with the
command that made it, until it is gone or you say why it stays. `pentrail status` says so in
one line while something is still there, the report states the list, and `report --check`
holds a final version back until each entry is gone or stays. An agent names the command for
what it made and for what it removed; what stays, changing that, and taking an entry off the
list are yours.
No password belongs on it: that is `pentrail creds`.

## The record as a graph

```bash
pentrail graph --tree                        # the web in the terminal; what is new since you last looked
pentrail graph                               # JSON {nodes, edges} to stdout
pentrail graph --format cypher -o box.cypher # load into Neo4j: cypher-shell < box.cypher
pentrail graph --format graphml -o box.graphml  # open in Gephi or yEd
pentrail graph --format mermaid -o box.mmd   # a flowchart for the README, GitHub or your notes
NEO4J_PASSWORD=... pentrail graph --neo4j http://127.0.0.1:7474   # straight into your Neo4j
```

Everything you recorded already forms a graph — the project holds hosts, a host exposes
services and web paths, commands run against hosts, leads point at findings, credentials
authenticate to hosts, and `pivot` moves between them. `pentrail graph` writes that out so
it opens in **Neo4j, a BloodHound-style viewer or Gephi**, without pentrail depending on any
database. The node and edge names follow the usual knowledge-graph convention (`Host`,
`Service`, `Finding`, …; `EXPOSES`, `HAS_VULN`, `LEADS_TO`, `PIVOTS_TO`). It is read-only and
credentials are masked, the same as `trace` and `--json`, so the export holds no secret. It
is the terminal twin of the studio GUI's **Explore** graph.

`graph --tree` draws the web in the terminal, per host: its services and versions, its web
paths per site, its leads, its findings with their proof level, credentials and pivots. What
is new since your last look carries a `✚ new`, so a glance after PeTe's round shows what it
found.

`graph --neo4j <url>` sends the graph to a Neo4j you run, over its HTTP API: no driver, no
dependency. Nodes are merged on their id and the project's name, so several projects can
share one database (`MATCH (h:Host {project: 'box1'})-[r]->(x) RETURN h, r, x`). Only you can
run it; PeTe is stopped, because it sends the record to another program.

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
pentrail gate                        # the five gates, their values and what each opens
```

`gate` writes the rule into `0-scope/scope.md`, where you can see and edit it. Gateable
rules: `exploitation` (run a known exploit, confirm a web finding), `credentialed_enum`,
`vuln_scripts`, `browser_login`, `root_commands`. Even with a gate open PeTe stays on the
rails — in scope, through `pentrail shot`, asking per command, every step recorded — and it
can never open a gate itself: `gate` is the tester's, like the scope and the kill switch.
`brute_force`, `password_spraying`, `dos`, `mitm` and `cracking` stay `deny` whatever you
pass; a tester who truly wants one edits `scope.md` by hand.

## PeTe asks, you answer

A rule on `ask` (vulnerability scripts, credentials, a gate you opened on ask) needs your yes
for each command PeTe, or any other actor, runs under it. In PeTe's own Claude Code session
that is Claude Code's prompt: your yes there lets that one command through once, and the
record says it was allowed in the prompt. Anywhere else (a script, a runbook, a worker) the
step is not run but waits for you:

```bash
pentrail approvals                 # what waits: who, which rule, the command, its why
pentrail approve 3                 # yes, once: the agent may run exactly that command now
pentrail deny 3 "not on prod"      # no, with a reason the agent sees
pentrail approvals --all           # also what you answered, and which command used the yes
```

A yes covers one command, once, for the agent that asked. No answer in 30 minutes counts as
no. `approve` and `deny` are yours: an agent can neither run them nor answer for you.
`status`, PeTe's status line and its session brief show how many decisions wait.

A line can hold characters you cannot see: a terminal code, a line break, a mark that turns the
text around. pentrail shows them written out (`<ESC>`, `<LF>`, `<U+202E>`) and says so under the
line, here and in the studio, so what you approve reads as what runs. An agent's own command line
that holds one is refused: it has to write an escape you can read (`$'\u202e'`). Letters that only
look alike (a Cyrillic а) are not told apart.

### The cell around an agent's commands

What PeTe or a fleet worker runs through `pentrail shot` runs in a closed cell: it sees this project
and your tools, not your home, your keys, the credentials or another client's project, and it reaches
only the scope, also from inside a script. What it tried to reach outside is refused and stands with
the command in `pentrail trace`. It writes its output in `1-enum/scans/`; pentrail takes over plain
files only. Your own commands run as they always did.

```bash
sudo apt install bubblewrap passt nftables   # what it needs; pentrail setup does it too
pentrail doctor                              # can a cell be built here?
pentrail config cell_paths ~/tools/mytool    # show agents a tool that lives in your home (read-only)
pentrail config agent_cell off               # without it: agents read your files and reach any address
```

Without those three programs an agent's command does not run. A line with `sudo` runs outside the cell,
so it always asks you first.

### Your own rules

The PeTe rules go by category. Your own rules go by the command itself, for every agent:

```bash
pentrail rule add --match 'nmap\b.*-p-' --deny --why 'full scans are mine'
pentrail rule add --match '\bsqlmap\b' --ask       # waits for your yes, like a PeTe 'ask'
pentrail rule add --prefix 'git push' --deny        # the words a command starts with, from the program on
pentrail rule list                                  # rule rm <n> takes one out
```

The guardrail and `shot` search the pattern in the command an agent would run. Where your
rule and a PeTe rule both apply, the stricter one decides, so your rules only tighten. They
never hold your own commands. Only you add or remove them; PeTe sees them in its brief.
The loop guard holds an agent that runs the same command three times in a row and gets
the same output (or the same error) each time: the fourth waits for your yes, as an 'ask'
does. Dates, times, durations and headers like Date and Set-Cookie do not count as a
difference. Your own commands are never held.

A `--prefix` rule compares words, not text: `git push` stops `timeout 9 /usr/bin/git push`
and leaves `git pushx` alone. `pentrail approvals` names what asked (a PeTe rule, your rule,
the loop guard) and who answered: you, you in Claude Code's prompt, or pentrail when nobody
did in 30 minutes.

### Noise

How hard web traffic may hit a target is one PeTe rule in `0-scope/scope.md`:

```
- noise: balanced
```

| noise | requests a second | burst | at once |
|---|---|---|---|
| quiet | 2 | 4 | 1 |
| balanced (the default) | 5 | 10 | 2 |
| aggressive | 20 | 40 | 4 |

`pentrail http` and the browser pace themselves to it, with one budget per project for every
agent and for you, and wait when a target answers 429 or 503 (its Retry-After, or twice the
last wait, a minute at most). A web scanner an agent runs is held to it through its own
flags: ffuf `-rate`/`-t`, feroxbuster `--rate-limit`/`-t`, nuclei `-rl`/`-c`, gobuster
`-t`/`--delay`, wfuzz `-t`/`-s`, added when missing, lowered when higher; the line it ran
with is the one recorded. Your own scans are yours. A word pentrail does not know counts as
quiet.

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
pentrail pete install [project]         # CLAUDE.md, 14 skills, 10 fleet agents, settings and hooks into the project
cd ~/pentests/box1 && claude            # trust the folder
pentrail pete                           # status, and what to do next
pentrail pete skills                    # its skills here; off|on <name>, add <folder>, rm <name>
pentrail pete start                     # or: Claude Code in the project, on the model you chose for PeTe
```

- Every target command it runs goes through `pentrail shot --by pete --why "<reason>"`.
- A guardrail hook checks each command and fetch before it runs (scope, the PeTe rules in
  `scope.md`, protected files); `shot` enforces the rules too. Brute force, spraying,
  exploitation and DoS are `deny`; vuln scripts, credentials and sudo `ask`.
- `pentrail trace --by pete` shows what it did and why, and what the guards stopped; `pentrail runs` shows its rounds next
  to yours; `pentrail fleet log pete` its commands, questions, your answers and what was
  blocked; `pentrail runbook --by pete` repeats it.
- A step on an `ask` rule waits for your yes: Claude Code's prompt, or `pentrail approve <n>`
  (see "PeTe asks, you answer").
- `pentrail pete skills` shows each skill's state in the project: up to date, out of date,
  changed by you, off, or yours. Turn one off per project, or add your own: it gets the check
  PeTe's own skills pass (Markdown only, no hooks of its own, no tools beyond PeTe's
  settings, no command the PeTe rules deny). Only you change skills; PeTe can list them.

### A model at your own address

A company's gateway, OpenRouter, or a model on your own machine: PeTe and the workers can run on
any address that speaks Anthropic's Messages API. Claude Code stays the client, so the guardrail,
the scope and the record work the same.

```bash
pentrail model add local --url http://localhost:11434 --model qwen3-coder --context 64k     # Ollama
pentrail model add router --url https://openrouter.ai/api --model <model> --key-env OPENROUTER_API_KEY
pentrail model add work --url https://gateway.example --model <model> --key-env WORK_KEY    # LiteLLM and the like
pentrail model test local               # one small question: does it answer, does it use tools?
pentrail model local --profile recon    # Recon on your own machine, the rest as it was
```

- What they read, target output included, goes to that address and nowhere else: approving a round
  names it, and when it changes before a worker starts, the round needs a new approval.
- Your Claude login never goes there, and a key stays in the variable you named. Your own
  `~/.claude/settings.json` is left out of these sessions, since a gateway in it would win.
- An address that speaks only OpenAI's API needs a gateway that translates, such as LiteLLM.
- Anthropic does not support other models in Claude Code. Small ones may handle its tools badly;
  give a local model a context of 64k or more.

The same is in the studio, under Settings.

### Kimi instead of Claude

With a Kimi plan (Plus and up) PeTe and the fleet's workers can run on Kimi: Claude Code
stays the client, so the hooks, the guardrail and the record work the same; only the model
answering changes.

```bash
export KIMI_API_KEY=...                 # a key from the Kimi Code Console, shown once
pentrail model kimi                     # the project's model; --profile web for one, --profile lead for PeTe
pentrail pete start                     # Claude Code in the project, on PeTe's model
```

- What the workers and PeTe read, target output included, then goes to Kimi's servers:
  check your contract allows it.
- pentrail never stores the key. It reads it from `KIMI_API_KEY` when it starts a worker or
  `pete start` on Kimi and gives it to that Claude Code only; a Kimi one gets none of your
  Claude setup. `shot` and the browser run tools without it, and it is redacted from all
  pentrail records. An agent cannot choose the model or start PeTe, and the guardrail denies it
  the usual ways of reading the environment.
- When `pete start` opens Claude Code on Kimi and it asks whether to use the key it found,
  answer Yes: with No it would send your Claude login to Kimi.
- A round's workers take the model when you approve the round. The logbook, `pentrail fleet`
  and `fleet log --full` say which model each worker ran on; for Kimi there is no dollar figure.
- `pentrail doctor` says whether the key is there; the endpoint and model are `config kimi_url`
  and `config kimi_model`.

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

## The studio

```bash
pentrail studio [project]               # your projects in a browser window, on 127.0.0.1
```

The studio shows the same record in a window: your projects, a project's overview, scope,
runs, the fleet, hosts, leads, findings, the report, decisions, the audit trail and settings. Every
screen shows what a command prints with `--json`, so the window knows nothing the terminal
does not. A project opens on its overview: where it stands, what waits for you, and the trail
(`pentrail trail`), a red line from the command to the finding and what is next. The same line comes
back on the other screens, and each command, lead, finding, agent, round and host is a link to its
place. Runs and decisions are under Audit. It follows the record live: what you or PeTe
record in a terminal shows up without a reload. Ctrl+K searches the record.

It acts too, as you: answer a decision, stop everything or lift the halt, set a gate, add
your own rules, change the scope, move a lead or tie it to a finding, move an objective, confirm or retest a finding,
make a PoC of it, make the report, replay a recorded request. On the Fleet tab you propose, approve and run a
round (in the background, so it runs on when you close the window), see each worker live
(its command, its budget, whether it is stuck), or the whole round as a terminal (Trace),
laid out as Claude Code shows a session: each call, what came back in full, and a command a
worker runs now with its output as it comes. Click a worker's name, or its tab, to see only its
session and steer it from the prompt below it; filter its steps, jump to the next problem, or
click a recorded command for its output and evidence; "Own window" opens the same terminal on a page
of its own. Steer or stop a worker or a round, fill a steer with what the others found
since the worker started (you read it, edit it or not, and send it), and answer a round's
questions with one yes for exactly the ones shown. With `fleet_observer` on, a stalled worker's
row offers what the Observer drafted for it: it opens in the steer box, where you send it, change
it or drop it. Each action is a pentrail command you could type;
the window shows the exact line before anything that stops, narrows or widens, and the
record says it came from the studio. It listens on 127.0.0.1 only; the link it prints opens
it once, in one browser. It is yours: an agent can neither start it nor reach it. Without
it, everything works in the terminal as before.

## Install, update, remove

```bash
python3 pentrail.py setup [--dry-run]   # asks before each change; sudo only to install and apt
pentrail update                         # git pull the checkout, reinstall the launcher, refresh PeTe and the studio
pentrail uninstall [--config]           # launcher, cache, shell helper, copies; projects are never deleted
pentrail doctor                         # tools, config, launcher version, PeTe, the studio
```

Setup brings everything: the launcher, the tools, PeTe and the studio (the window), each
after asking. PeTe and the studio are copied to `~/.local/share/pentrail/`; pentrail works
entirely in the terminal without either.

Run pentrail as your normal user; it uses sudo only for openvpn, `/etc/hosts` and the
launcher. Config: `~/.config/pentrail/config.json`. Colours follow `NO_COLOR`; without a
UTF-8 terminal the symbols fall back to `[+] [*] [!]`.

## More

- `pentrail help` for every command, `pentrail help <command>` for one.
- [ARCHITECTURE.md](ARCHITECTURE.md): how pentrail, PeTe and the studio fit together.
- [THREAT-MODEL.md](THREAT-MODEL.md): what can go wrong and what pentrail does about it.
- [CHANGELOG.md](CHANGELOG.md): what changed per release.
- [CONTRIBUTING.md](CONTRIBUTING.md): branches, versions, releases, tests
  (`python3 -m unittest discover -s tests -v`).
