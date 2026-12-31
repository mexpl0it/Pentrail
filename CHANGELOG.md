# Changelog

All notable changes to pentrail. Versions follow [Semantic Versioning](https://semver.org)
since 1.10.0 (1.0 to 1.9 were point releases). `VERSION` in `pentrail.py` is the release,
`ai/VERSION` the release that last changed the AI layer; how a change becomes a release is
in `CONTRIBUTING.md`.

## Unreleased

Changed
- **A retest says what it found in words**: still there, no longer seen (2 of 2 lines gone), changed
  (some are gone, or not checked), or could not tell. The list of findings, the trail and the studio say
  the same. A target that does not answer is now "could not tell"; it used to read as fixed.
- **A quote is matched with what a command printed, not with its command line** or the request it sent:
  a payload stands there whatever the target answers. A finding that quoted only that drops to P1.
- **`pentrail status` is one calm page**: the project in a line, only what is not as usual, what
  waits for you and the trail of your findings and the leads you work on. The whole card (VPN,
  scope, gates, counts, the last logbook lines) is `pentrail status -v`. `vectors`,
  `approvals --all` and `show` name the command, lead or finding each belongs to; `pentrail graph`
  ties a finding to its commands (`PROVEN_BY`).
- **A fleet round is a run.** `pentrail runs` and the studio's Runs said nothing ran together after
  a round of workers; now each round is there with its commands.
- **What builds and tests pentrail is pinned.** The studio is built with pnpm 10.34.10 instead of
  9.15.9 (25 known holes, none in what you run), fixed by checksum; the GitHub Actions run at an
  exact commit instead of a tag that can move.
- **`pentrail shot` shows a tool's output as it comes**, instead of all at once at the end,
  and keeps stdout and stderr in the order the tool wrote them (they used to be stdout first,
  then stderr). Each command now records its exit code and how long it ran: `trace` shows
  the exit code, `runs` counts the failures.
- **A calmer terminal.** `status` folds repeated logbook lines into one (`×3`) and only
  warns "No VPN active" for a project that uses one (an IP target, a VPN configured, not
  made with `--no-vpn`); otherwise its card shows `VPN -`. `trace` has a header row over each
  table, its exit column filled, and a footer like the one under `runs` and `fleet`.
- **`pentrail status` says when pentrail is halted**, first thing on its card: since when, by
  whom, the reason and how to resume. Two new rows: `gates` (the exploitation gate, how many
  other rules are on ask, and which are allow) and `now` (what runs right now, who runs it and
  since when). `pentrail help status` explains the card.
- **`pentrail vectors` is grouped by status**: Open, Working, Dead, Done, each with its count;
  `--status <s>` keeps one group.
- **PeTe starts each reason in a round with its number** (`--why "round 3: ..."`), so its
  rounds show up in `pentrail runs`, which it may read like `trace`.
- **The PeTe rules gained `mitm` and `cracking`, both `deny` by default.** `mitm`
  (responder, ntlmrelayx, mitm6, bettercap and other capture/relay/poison tools, split out
  of `exploitation`) only runs after you turn the rule on. `cracking` (hashcat, john,
  aircrack-ng) stays off and, even when you turn it on, PeTe is told to **surface the hash
  and ask** rather than crack in place — cracking usually belongs on a GPU box outside
  pentrail. As before, every attack rule is off until you change it in `0-scope/scope.md`.
- **`report.html` is the whole report in one file**, the findings' screenshots inline next to
  pentrail's figures. With `--mask`, a terminal screenshot is drawn again from its text with the
  secrets hidden; a browser page, which has no text, is left out.
- **The HTML report and its figures match the studio's look.** `report --html` now reads like
  GitHub's Markdown: the system font stack (no web fonts, so the one file still works
  offline), ink headings over a thin rule with a red one under the title, light code blocks,
  red links. Severity labels and the severity chart use one scale: Critical filled red, High
  orange, Medium amber, Low and Info grey. The web figure draws redirects blue, so red stays
  for errors and findings. Terminal screenshots keep their own colours.
- **PeTe no longer opens evidence files.** A tool can print a password into a recording or a
  shot, and `show` masks it but `cat` did not. The guardrail, `shot` and PeTe's settings now
  refuse an actor's command that reads, lists, searches or writes the `evidence/` folders, also
  through a glob, `../` or a walk of `1-enum/` or the project; PeTe reads output with `show`
  and searches it with `trace --grep`. `1-enum/enum.md` and `1-enum/scans/` stay readable.

Added
- **The Observer: a draft when a worker stalls.** `pentrail config fleet_observer on` (off unless you
  say so) adds one more worker to each round you propose, on call, and your approval covers it like
  the others. pentrail already saw when a worker stalled; now it wakes the Observer for that worker,
  which reads its steps and hands back one message for it. That message is a draft: it waits under
  "Waiting for you", in `pentrail fleet draft` and on the worker's row in the studio, until you send
  it (`fleet draft 1 send`), send your own words (`fleet draft 1 send "..."`) or drop it
  (`fleet draft 1 drop`). The Observer sends nothing itself, to a target or to a worker; it looks at
  one worker at a time within its own budget, and a round where nobody stalls never starts it.
- **`pentrail fleet log <id> --full --last 20`**: only a worker's last steps, each output cut to four
  lines, for where a long session stands now. It is what the Observer reads.
- **A lead keeps why it ended.** What follows the id is the reason: `pentrail vector dead 3 login
  refused (#14)`; `(#14)` names the recorded command that shows it, and one that is not in the record
  is refused. The reason stands under the lead in `vectors`, `hosts`, the trail, `1-enum/enum.md` and
  the studio, where you can give or change it. It used to be dropped without a word. An agent has to
  give one to close a lead, and the list says the words are its own (`by pete`); you need none.
- **The report says what was tested without a result**: the leads that came to no finding with how
  they ended and why, and the ones still open as not followed up (`report_leave_out leads` switches it
  off). `report --check` warns for leads closed without a reason and for leads still open.
- **`pentrail left`: what the test left on the target.** An account, a file, a record: on a list
  with the command that made it (`left add "account svc_test on DC01 (#12)"`), until it is gone
  (`left gone 1 "... (#31)"`) or you say why it stays (`left stays 1 <why>`). `status` says so in one
  line while something is still there, the report states the list, and a final version waits until
  each entry is gone or stays. In the studio the list is on the Report tab, and PeTe's session brief
  names what is still there. An agent names the command for what it made and for what it removed; what
  stays, changing that, and taking an entry off the list are yours.
- **`pentrail poc F01`, and Make PoC in the studio: one finding for a developer.** A page that opens
  anywhere (no script, nothing loaded) and the same as Markdown for a ticket: what is wrong, why it
  matters, the steps as lines to copy, what you should see, the proof with its time and SHA-256, how
  to fix it and how to check the fix. Only what the finding says and quotes; secrets by name or
  hidden, your files and project not named. Yours only, and pentrail sends nothing: read it first, a
  password it does not recognise stays readable.
- **An agent's commands run in a closed cell.** What PeTe or a worker runs through `shot` sees this
  project and your tools, not your home, your keys or another client's project, and reaches only
  the scope, whatever a script in it does. An address or name out of scope is refused at once and
  stands with the command in `trace`, `show` and the studio; a worker that tries it raises an alert
  (`escape`). It writes in `1-enum/scans/` only, and pentrail takes over plain files: no links, no
  hidden files, no `CLAUDE.md`. `retest` and `runbook` rerun an agent's command in the cell too. It needs `bubblewrap`, `passt` and `nftables` (`pentrail setup` installs them, `doctor`
  checks); without them an agent's command does not run. Your own commands run as before. `config
  cell_paths <folder>` shows a tool that lives in your home; `config agent_cell off` is yours only.
  A `sudo` line runs outside it, so it always asks you first.
- **An agent stays in its project**: `use`, `resume` and `PENTRAIL_PROJECT` for another one are
  refused, and `ingest` and `http --data-file` take only this project's files. A fleet worker
  cannot start agents of its own, an agent's shot does not run pentrail itself, and your yes to a
  command holds for the files it names as they were then.
- **`pentrail trail`: what led to what.** One line for each finding and lead, per host and service:
  the command it came from, the lead, the finding, and what is next before it can go in the report.
  Above it what waits for you, each with the command that moves it on. `pentrail trail F01`,
  `'lead 3'`, `12` (a command), `a1` or a host shows one thing. The links come from the record; a lead that
  only looks like a finding says so (`lead #4?`), and `pentrail vector link 4 F01` ties them
  together; `vector unlink 4 F01` says it is not part of it. Both are yours, not an agent's.
- **The studio follows the same trail on every screen.** A project's Overview is now its central
  page: where it stands in a sentence, what waits for you (fleet rounds too, which it left out) and
  the trail, a red line from the command to the finding and what is next. The other screens say
  what each thing led to, and every command, lead, finding, agent, round and host is a link.
- **Fewer tabs, less on a screen.** Runs and Decisions are under Audit; Leads are lines instead of
  cards, web paths fold, and the header names only what is not as usual.
- **`pentrail studio`: your projects in a browser window.** It serves the studio on
  127.0.0.1 and shows what the commands print with `--json`: the projects, a project's
  overview, scope, hosts, leads, runs, findings, decisions and audit trail, and the report.
  The link it prints opens it once, in one browser; it answers only 127.0.0.1 and localhost,
  and only reads. An agent cannot start it (exit 3). Without it, everything works in the
  terminal as before.
- **The studio acts.** From the window you answer decisions, hit or lift the kill switch, set
  the PeTe gates, add and remove your own rules, change the scope, move leads, add and advance
  objectives, confirm and retest findings, make the report and replay a recorded request. Each
  is the command you would type, run as you and recorded as "you (studio)"; only the studio's
  own page can send one. Agents are fenced off: the guardrail refuses their commands and
  fetches that reach a running studio, and their reads of a browser profile.
- **The studio is live.** A window follows its project as the record changes (a command
  finishes, a decision waits, PeTe runs a round) and reads again by itself; the header says
  Live, or Reconnecting while the studio is away.
- **New marks.** Pentrail's is a P whose bowl is a target, on a trail of two steps, with one
  red point; PeTe's is the same target as a reticle. The studio shows them in the header and
  on PeTe's settings, and has a favicon; the terminal banner is quieter, and PeTe's face in the
  `pentrail ai` commands is now its reticle.
- **The studio's tabs follow the work**: Overview, Scope, Runs, Hosts, Leads, Findings, Report,
  then apart Decisions, Audit and Settings.
- **`pentrail trace` shows what the guards stopped.** A Blocked part lists every attempt a
  guard refused, oldest first: who tried, which guard (the scope guard, a PeTe rule, your rule,
  the halt, the tester only, the guardrail) and why, masked. `trace --json` has them as
  `blocked`; the studio's audit trail draws them as crossed red points.
- **`pentrail objectives` says how many are met** ("1 of 3 met"), and under a met objective
  the findings its evidence names, with their severity. `objectives --json` has them as
  `findings`; `coverage --json` says who did each check.
- **Search the record from the studio**: Ctrl+K (Cmd+K on a Mac), or the button in the
  header. Type a host, a port, a finding, a lead, a decision or a command (`#12` or part of
  its line); Enter goes there. With nothing to go to it searches the recorded output.
- **Smaller things in the studio**: objectives with a bar and the findings that met them; a
  coverage matrix on Hosts (a row per host, a column per check, who did it); a copy button
  on every command line; a command opens from a link (`&cmd=12`) and Back closes it; the
  header says "VPN down" or "VPN up" with the tunnel's address.
- **`pentrail gate` alone lists the gates**: the five, their values and what each opens, as
  the studio's Settings tab shows them (`status --json` carries the same words as `gate_text`).
- `show --json` says whether a command is a `pentrail http` request that `http --replay` can
  send again (`replay`), for the studio's Replay button.
- **Setup brings the studio too.** `pentrail setup` copies the built window to
  `~/.local/share/pentrail/studio` (step 6, after asking), `update` refreshes it, `uninstall`
  removes it and `doctor` says where it is. Without it, everything works in the terminal.
- **`pentrail scope --json`**: the scope (in, out, what resolved into it, conflicts) and the
  guard as JSON.
- **`pentrail report --json` prints the attack path too**: a row per host, a cell per stage,
  as the PDF draws it.
- **`--json` for `list`, `status`, `vectors`, `objectives`, `runs` and `show <id>`**: the
  projects with their findings per severity and the decisions waiting; the VPN, guard, gates,
  halt, what runs now and the counts; each lead with the command that found it; each run with
  its steps and outcome; one command with its whole output. Credentials are masked, and for an
  agent the output of `show` is marked as the target's.
- **The fleet's profiles.** `pentrail fleet profiles` lists the workers a round can have,
  in the order of the work: Lead (PeTe itself), OSINT, Recon, Web, SMB & AD, Verifier,
  Retester, Illustrator, Reporter and Reviewer, each with a budget and whether it only reads
  the record. `pentrail pete install` puts them in the project as Claude Code agents
  (`.claude/agents/`); `pete remove` takes them out again.
- **Rounds of workers.** `pentrail fleet propose` proposes a round from what is left in
  scope: one worker per host and area (Recon when no full TCP scan ran, Web for an untested
  web port or its virtual hosts, SMB & AD for SMB, LDAP, Kerberos or WinRM), each with an id
  (`a1`, `a2`, ... never reused), a task, a budget and why. PeTe may propose; only you
  approve (`pentrail fleet approve <n>`). `pentrail fleet` shows a worker as its profile with
  its id beneath it; `pentrail fleet rounds` lists the rounds.
- **Running a round.** `pentrail fleet run <n>` starts the approved workers as headless Claude
  Code sessions with PeTe's hooks, each under its own id, two at a time
  (`pentrail config fleet_workers`), and shows each worker's log as it works, the way a
  Claude Code session reads: what it says, each command with the first lines of its output
  (a shot as the command it runs, with its why), what you told it, and what was held,
  refused or blocked; then its hand-back, how it ended and what it spent (turns, tokens,
  cost). `-q` shows only the end. `pentrail fleet log <id> --full` gives the same log with
  all of each output, masked. Nothing a worker or a target wrote reaches your terminal with
  its escape sequences. A round starts only in a project Claude Code
  trusts (it ignores PeTe's allow rules elsewhere), and a worker's budget is 100k tokens and
  10 turns. Ctrl+C stops the round, and so does `pentrail panic`: every worker is stopped and
  the round reads "stopped by panic".
- **A worker's question waits, your answer resumes it.** A worker that needs your yes is
  parked, its question in `pentrail approvals`. Your answer resumes it in its own session,
  told what you said; no answer in 30 minutes ends it. `pentrail approve --round <n>`
  answers every question of a round with one yes (each still covers one command, once), and
  `pentrail fleet resume <n>` watches a round's questions again.
- **Budgets, steering and stopping.** A worker near its budget is told to write up and end,
  and is stopped at it. `pentrail fleet steer <agent> "<text>"` sends a worker a message it
  reads at its next step; `pentrail fleet stop <agent> --why "..."` (or `--round <n>`) ends
  it now. Both are yours, and both are in the logbook.
- **Your own model addresses: a gateway, OpenRouter, a local model.** `pentrail model add
  <name> --url <address> --model <model>` takes any address that speaks Anthropic's Messages
  API; choose it for the project or one kind of worker, in the terminal or in the studio's
  Settings. `model test` asks one small question and says whether it can use tools. Claude Code
  stays the client, so the guardrail, the scope and Trace work as before.
  - Your Claude login never goes there. With only an address set, Claude Code sends it along;
    pentrail always gives it that model's own key or a placeholder instead.
  - A key stays in the variable you name: no tool or agent gets it, no record holds it.
  - Your own `~/.claude/settings.json` stays out of those sessions: a gateway or token in it
    would win from pentrail's. A local address is not sent through a proxy of your shell.
  - Approving a round names where its data goes and fixes the address: when it changes before a
    worker starts or resumes, the round needs your approval again. A model that is gone starts
    nothing; nothing falls back to Claude.
  - Claude Code's other traffic (telemetry, version checks, the question to Anthropic before a
    WebFetch) is off for every model but Claude, Kimi included.
- **Kimi as a model.** `pentrail model kimi` runs the fleet's workers on Kimi (Kimi Code, from
  Kimi's Plus plan) instead of Claude; `--profile web` for one profile, `--profile lead` for
  PeTe. Claude Code stays the client, so the guardrail works the same. The choice is yours (an
  agent gets exit 3), a round's workers take it when you approve the round, and the record says
  which model each ran on. The key comes from `KIMI_API_KEY`: pentrail never stores it and puts
  it only into the Claude Code it starts on Kimi (a Claude one never gets it; a Kimi one gets
  none of your Claude setup). The tools `shot` and the browser run get no model key (nor your
  own Claude key or login token), every key's value is redacted from all pentrail records, and
  the guardrail denies an agent the usual ways of reading the environment. `pentrail pete start` opens Claude Code in the
  project on PeTe's model, and `pentrail doctor` says when the key is missing.
- **The guardrail knows each worker.** By its session, a worker runs target commands only as
  its own id, nobody else runs as a worker's id, and OSINT, Illustrator, Reporter and
  Reviewer send nothing to a target. A
  message for a worker reaches it on its next call; a worker's blocks carry its id in the
  logbook.
- **A round in the background.** `pentrail fleet run <n> --detach` (and `fleet resume <n>
  --detach`) makes the same checks, then runs the round in a session of its own, its lines in
  `fleet/round-<n>.log`, and gives you your prompt back. `pentrail fleet` follows it;
  `fleet stop --round <n>` or `pentrail panic` stops it.
- **`pentrail fleet` says when a worker is stuck**: three calls in a row that never ran, or
  no step for five minutes (`config fleet_stall`) while no call of its is in flight. A long
  scan is busy, not stuck. `fleet --json` has each worker's budget, where it is told to wrap
  up, when it last moved and whether a call is in flight; `fleet log <id> --full --json` has
  its transcript as one row per step.
- **The studio's Fleet tab.** The window proposes, approves and runs a round (`fleet run
  --detach`, so it runs on without the window), shows each worker live (the command it runs,
  tokens against its budget with the wrap-up mark, the decision it waits on, a stall) and,
  on a click, its transcript. Steer or stop a worker or a round (with a why), and answer a
  round's questions: the dialog lists each command, and the yes covers exactly those, so a
  question that comes after it still waits. What you do there is recorded as "you
  (studio)", for approvals, steering and stops alike.
- **`pentrail approve --round <n> --only 4,7`** answers just those of a round's questions.
- **`pentrail fleet log --follow`**: the running round live in your terminal, every worker
  in one list, a line per step with the worker's id, a command's output folded to four
  lines, until the round ends. `fleet log --round <n> --full --json` gives the same steps as
  one list, ending with what a worker runs now and its output so far (yours only); `-v`
  prints every output whole. An agent cannot follow.
- **The Fleet tab's Trace is a terminal**: a round's steps as Claude Code shows a session (a
  dot before each call and what a worker says, the result under it, every output whole), a
  command a worker runs now with its output as it comes, updated every second while the round
  runs. A tab per worker, or a click on its name, shows only its session, with a prompt to
  steer it; "Own window" opens it on a page of its own. Scrolling up stops the follow; "Jump
  to latest" takes it up again.
- **Find your way in Trace**: "Filter steps" keeps the steps that contain your words, each
  with its result; "3 problems" walks through what was refused, blocked, failed, stalled or
  asked; a click on a recorded command opens its output and evidence, also in the own window
  (`fleet log --full --json` gives such a step the command's `id`).
- **A round alerts you**, also with the window closed: a worker waits for your answer, has a
  step blocked, fails or stalls, or the round ends; Claude Code's refusals and new leads when
  you switch them on. On your desktop (`notify-send`), as a line with the bell in `fleet run`
  and `fleet log --follow`, and as a count of open questions in the browser tab's title. Once
  each, never for what you stopped yourself. An alert names a worker and what happened, never
  a target, a command or the project, since it can show on a locked screen. Choose with
  `pentrail config fleet_alerts <events>` (or `off`) or in the studio's Settings; an agent cannot.
- **A refused step names its rule**: the transcript, the follow and the window say which of
  the project's Claude Code rules refused a worker's call (`deny rule Bash(pentrail fleet
  stop *)`, `ask rule ...`, or `not on the allow list`).
- **`pentrail fleet steer <id> --from-record`**: tell a worker what the others added to the
  record since it started: new hosts, ports with their service, leads with their type, how
  many web paths and credentials, and where to read more, in at most 500 characters. It
  holds only what pentrail fills in or knows by name (a service its playbook or the system
  knows, a lead type of its own list), never a banner, version, path, title or other word a
  target or an agent wrote, never a secret. `--dry-run` shows it; the window's "Fill in what the others found" puts it
  in the steer box for you to send. Nothing is sent on its own.
- **The loop guard**: an agent that runs the same command three times in a row with the same
  output (or the same error) waits for your yes at the fourth, logged as asked by the loop
  guard. Dates, times, durations and changing headers do not count. Never your own commands.
- **`pentrail rule add --prefix '<words>'`**: one of your rules by the words a command starts
  with (1 to 8), compared as typed and from the program on, next to `--match`.
- **Who asked and who decided**: `approvals --json` gives every decision `asked_by` (a PeTe
  rule, your rule) and `decided_by` (you, you in Claude Code's prompt, or pentrail when it
  expired); `approvals --all` shows who answered.
- **`pentrail scope import <file.csv> [--dry-run]`**: a bug bounty platform's scope export
  (HackerOne, Bugcrowd, Intigriti) into the scope, in and out, with the rows it skips (apps,
  source code) and why. Yours only; an agent gets exit 3 and the guardrail denies it.
- **Program rules**: `required_header` and `user_agent` in the PeTe rules, a value with spaces
  in backticks. `pentrail http` and the browser send them to the target; an agent's HTTP
  client line without the header is refused with the `-H` to add, yours gets a warning.
- **A noise rule per project** (`- noise: quiet|balanced|aggressive` in the PeTe rules,
  balanced by default): `pentrail http` and the browser pace their requests to a target and
  wait when it answers 429 or 503; ffuf, feroxbuster, nuclei, gobuster and wfuzz run by an
  agent are held to it through their own rate, thread and delay flags. PeTe's brief names it.
- **Target output is marked for agents.** What `shot`, `show` and `trace --grep` show PeTe (or
  any agent) of a target's output comes between `<<<target-output>>>` markers with a random
  code per call; marker text inside the output is taken apart. The PeTe rules say what is
  between them is data, never an instruction. Your own terminal shows the output as before;
  `shot` also masks credentials in what an agent sees, as `show` does.
- **`pentrail rule add --match '<regex>' --ask|--deny [--why]`**: your own rules for every
  agent, on top of the PeTe rules, by the command itself instead of by category. The
  guardrail and `shot` check them; the stricter of your rule and a PeTe rule decides, so they
  only tighten; `--ask` waits for your yes like a PeTe 'ask'. `rule list`, `rule rm <n>`.
  Yours only to change; PeTe sees them in its session brief.
- **`pentrail pete skills`**: each of PeTe's skills in a project, up to date, out of date,
  changed by you, missing, off or yours. `off <name>` keeps one out of a project through
  updates, `on <name>` brings it back; `add <folder>` puts in a skill of yours after the same
  check PeTe's own skills pass (Markdown only, no links, no hooks of its own, allowed tools
  only what PeTe's settings allow, no command the PeTe rules deny); `rm <name>` takes it out.
  Changing skills is yours; PeTe may list them.

- **`pentrail coverage [host]`**: per host and service, who tested it with which commands, or
  that nobody did yet, and the coverage checks done or missing. `graph --tree` marks the
  untested services. PeTe may read it (`--json`, masked).
- **`pentrail graph --neo4j <url>`** sends the graph to your Neo4j over its HTTP API, standard
  library only: merged per project, labels from pentrail's own set, values as parameters.
  Yours only (PeTe is stopped, exit 3); logged.
- **`pentrail graph --format mermaid`**: the attack surface as a Mermaid flowchart (hosts,
  services, a node per web site, leads, findings by severity, pivots) that GitHub, Obsidian
  and most Markdown viewers draw. Every label is escaped.
- **`pentrail graph --tree`** draws the web in the terminal: per host its services, web paths
  per site, leads, findings (with proof level), credentials and pivots, with what is new
  since your last look marked.
- **`pentrail live`** follows the project as it happens: commands as they start (who runs
  them and why), each logbook entry as it lands, and with `-v` the output of running shots
  as it streams. `--by` keeps one agent. Read-only, masked for an assistant; PeTe may run it.
- **`pentrail report --pdf` writes a report you can hand over**: a cover, document control,
  contents with page numbers, numbered sections, one finding per page, a running header and
  `Page n of N`. pentrail lays out the A4 pages itself and a headless Firefox prints them
  over WebDriver BiDi, kept off the network by its own settings; Chromium, wkhtmltopdf or
  pandoc stand in without Firefox. Terminal screenshots go in as sharp text (their SVG), in a
  window with a title bar.
- **Drafts and final versions.** Every PDF is a DRAFT (0.1, 0.2 ...). `report --check` lists
  what is not ready, without rewriting anything; `report --final [--note]` is yours only (PeTe
  is blocked, exit 3), needs a clean check, leaves unconfirmed findings out unless
  `--include-unconfirmed`, and records 1.0, 1.1 ... with the PDF's SHA-256, kept as
  `report-v1.0.pdf`.
- **Each finding carries its trace**: a `Commands` row (`#12, #14`, filled from the lead) and
  a table of those commands with when, who, why and the exit code. The appendix lists the
  evidence the findings rest on with its SHA-256, and its timeline keeps the key events.
- **Your house style**: an `## Engagement` list in `0-scope/scope.md` for the cover, and
  `pentrail config report_logo | report_accent | report_css | report_leave_out`.
- New reports get a **Risk rating** section (the CVSS v3.1 bands), yours to change.
- **`pentrail gate <rule> <off|ask|allow>`** — the tester's deliberate opt-in for gated
  work. By default PeTe stops at the finding; `gate` opens a PeTe rule so it may go further on
  a project you are authorized to exploit, written into `0-scope/scope.md` where you can see
  and edit it (`off` = deny). Gateable: `exploitation` (run a known exploit, confirm a web
  finding), `credentialed_enum`, `vuln_scripts`, `browser_login`, `root_commands`. Even with a
  gate open PeTe stays on the rails — in scope, through `pentrail shot`, asking per command,
  every step recorded — and it can **never open a gate itself** (`gate` joins `scope`, `config`
  and `panic` as tester-only in the guardrail, and `gate` refuses with exit 3 when it runs as
  an actor, wrapped in a `shot` or not). `brute_force`, `password_spraying`, `dos`, `mitm` and
  `cracking` stay `deny` whatever you pass. A rules block from an older pentrail that lacks a
  rule gets its line added.
- **`pentrail round [host]`** runs a round of enumeration without any AI: it takes the
  per-port steps of `pentrail next` that are not done yet, checks each against the PeTe
  rules, and runs them one by one through `pentrail shot` on your go — so each is
  scope-checked, recorded and repeatable. `--skip` leaves steps out, `--go` skips the
  prompt. An actor cannot drive a round.
- **`pentrail step`** keeps your own enumeration steps in a project: `step add <port|service|web>
  "<command with {t}/{url}/{name}>"`. They show up for every matching host in `next --steps`,
  in PeTe's plan and in `pentrail round`, so you can add a tool and let the harness (or PeTe,
  within the rules) run it. `step` lists them, `step rm S<id>` removes one.
- **`pentrail repo scan <path>`** reviews a local repo or folder you own and writes a
  code-review report to `repo/<name>.md`: files and lines per language, dependency
  manifests, TODO/FIXME markers, the largest files, and lines that look like a secret
  (shown by type and location with the value masked, never stored). An Improvements
  section ranks what to fix (missing tests, README or LICENSE, oversized files, secrets to
  rotate). Static and read-only - it never runs your code - and it refuses to scan the
  project's own `loot/` or `.browser/`; scanning a folder that holds a pentrail project skips
  that project's `state.json`, `loot/` and `.browser/`, and the report is masked like
  everything else PeTe reads. `pentrail repo list` and `pentrail repo report
  [name]` show what was scanned. PeTe may run it after your yes and turn the suggestions
  into patches.
- **Sorting and filtering on the listings**, mirroring the studio GUI. `pentrail finding`
  takes `--sort severity|asset|id|status` and `--status <s>` (e.g. list only open findings,
  ordered by asset). `pentrail trace` takes `--sort old|new` to show the newest command
  first within each host.
- **`pentrail graph`** exports everything you recorded as a graph — the project, hosts,
  services, web paths, leads, findings, credentials and the pivots between hosts — in
  `--format json` (default), `graphml` (Gephi/yEd) or `cypher` (load into Neo4j). The
  node/edge names follow the usual knowledge-graph convention (`Host`, `Service`, `Finding`,
  …; `EXPOSES`, `HAS_VULN`, `LEADS_TO`, `PIVOTS_TO`), so it opens cleanly in Neo4j or a
  BloodHound-style viewer. Read-only, and every label and property is masked like `trace` and
  `--json`; it is the terminal twin of the GUI's Explore graph. `-o` never writes over the
  project's record, scope, secret store or PeTe's settings, and as an actor only inside the
  project. PeTe may run it.
- **`pentrail objective`** — record what the engagement should achieve (an OPPLAN-style goal
  record), not just the steps. `objective add "<goal>" [-t host]`, then move it through
  `active`, `blocked "<why>"`, `met <F02|#12>`, `open` or `dropped`. Objectives head the
  report (aims and outcomes) and become `Objective` nodes in `pentrail graph` that `TARGETS`
  their host. PeTe may propose and advance them; dropping and removing are the tester's
  (exit 3 for an actor).
- **MITRE ATT&CK technique tagging.** `pentrail shot -T T1046` (or `--technique`, repeatable)
  tags a step with an ATT&CK technique id; `pentrail techniques` shows coverage grouped by
  tactic with the commands behind each. The id is kept on the command record, the report
  gains an ATT&CK techniques table, and `pentrail graph` adds a `Technique` node with a
  `USES_TECHNIQUE` edge. A built-in map names common ids and their tactic; unknown ids are
  still recorded (no network, no bundled database). PeTe may tag its own steps.
- **`pentrail panic`** — a kill switch. It halts the project first, then stops the pentrail
  commands in flight together with the tools they run (a shot's scanner, the browser's
  Firefox) and brings the VPN down: while halted, the scope guard refuses every target command
  (`shot`, `capture`, `browser`) and the guardrail denies everything PeTe does — both fail
  closed — until you run `pentrail panic --clear`. Read-only commands (`status`, `trace`,
  `graph`, `show`) still work so you can see what happened. It is yours, not PeTe's: PeTe can
  neither set nor clear it (exit 3 as an actor). `-m "<why>"` records the reason.
- **`pentrail browser [url]`** — log in to an in-scope web app by hand; pentrail keeps the
  tokens. Firefox runs with a fresh profile inside the project (removed afterwards), driven over
  WebDriver BiDi: every request a page makes stops at pentrail first, and in strict mode
  anything out of scope is blocked and listed, as the scope guard does for commands (`--allow`
  lets a single sign-on page through). JWTs, bearer tokens, auth cookies and tokens in web
  storage from in-scope hosts become credentials (an assistant only sees them masked) and
  `loot/tokens.env` (mode 600). A JWT is decoded, never verified, and a weak one becomes a lead.
  A page that settles is kept as a screenshot. `--headless`, `--for`, `--proxy` (Burp or ZAP).
- **`{{jwt}}`, `{{bearer}}` and `{{cookie}}` in a `shot`** use the newest kept token for the
  command's host without showing it: the record, the logbook and the screenshot keep the
  placeholder. For PeTe this is `credentialed_enum` (ask).
- **Terminal screenshots drawn by pentrail.** A shot's picture is pentrail's own: the tool's
  colours, the command at a prompt, a header (project, label, time, who) and the `--why` as its
  caption; SVG always, PNG with the Terminus console font. `--mark`, `--ok` and `--dim` turn
  matching lines red, green or grey; long output keeps the start, the marked lines and the end;
  `shot --redraw <id> --mark …` draws a recorded one again (the text evidence is untouched).
- **`pentrail runs`** — what ran together, newest first: your rounds (`pentrail round`), PeTe's
  rounds and your captures, one line each with the host, the command ids and how it went
  (3 ran, 4 by hand, stopped; or 2 commands, 1 failed). `-v` lists every step or command;
  command lines are masked as in `trace`. Rerun one with `pentrail runbook --ids`.
- **`pentrail approvals`, `approve <n>` and `deny <n> [why]`**: what waits for your yes. A
  command an agent runs under an `ask` rule (vulnerability scripts, credentials, a gate you
  opened on ask) no longer runs from a script or a runbook without you: `shot` parks it as a
  decision and exits 3. `approve` lets exactly that command through once, for the agent that
  asked; `deny` says no with a reason. No answer in 30 minutes counts as no. In PeTe's own
  Claude Code session your yes in Claude Code's prompt does the same, once, and is recorded.
  `approve` and `deny` are yours only. `status` gets a `waits` row, and PeTe's status line
  and session brief say how many decisions wait.
- **`pentrail fleet`**: who works on the project (you, PeTe, any other actor) and what each
  does now: running a command, waiting for you, or idle. `fleet log <agent>` is one agent's
  record: its commands with their why, its questions and your answers, and what was blocked.
  Both have `--json`, without credentials.
- **`pentrail verify`: a record you can check.** Every logbook entry is now chained to the one
  before it by SHA-256 (`logbook.chain`), and the evidence an entry made is hashed in it: a
  shot's text and pictures, a capture's recording, a browser run, a final report. `verify`
  names an entry changed, added by hand or removed, an evidence file changed or missing, and
  a final version whose file or logbook no longer matches; it repairs nothing and exits 1.
  A final version records the logbook's entries and last hash, and the report's evidence
  appendix states them; `report --check` stops a final when evidence a finding rests on
  changed. An older logbook is taken in at its next entry. PeTe may run `verify`, never edit
  the chain.
- **`pentrail trace --grep <pattern>`** searches every recorded command and its output, with
  `-i`, `-F`, `-C n` and trace's filters; each match shows its command id and line number.
  For an assistant the output is masked as in `show`.
- **Proof levels and the quote check.** A finding's proof, P0 to P4, follows from the record:
  it names a recorded command (P1), quotes that command's output in a code block and every
  quoted line is in it (P2), the last `pentrail retest` reproduced it (P3), you confirmed it
  (P4). `finding` shows it per finding, `finding --json` with the reason, the report above
  each trace. `report --check` warns about a quoted line that is not in the output of the
  commands the finding names (`...` and `[snip]` skip lines, `[secret]` stands for a masked
  value). **`pentrail finding F01 --confirm`** is yours only: it sets Status and records when.
- **`pentrail http <url>`**: one HTTP request as a `shot` step pentrail performs itself.
  The scope guard checks the host, `{{jwt}}` fills in a token, and the evidence shows the
  exchange like `curl -v` with the body's SHA-256 (a request body is counted, never shown).
  `--data-file` sends a file as the body. `pentrail http --replay <id>` sends a recorded
  request again and says what changed in the status, the headers and the body. PeTe uses it
  for web requests.
- **`pentrail report --bundle`** writes one zip to hand over with the report: the report,
  its findings, the evidence they rest on, the logbook and its chain, `manifest.json` and
  `MANIFEST.sha256`. The manifest's hash is printed and logged, to send apart. **`pentrail
  verify <zip>`** checks a bundle anywhere, without the project. `--mask` hides secrets in
  the text and leaves the pictures out. **`report --json`** prints the findings with their
  proof and evidence hashes, the logbook head and the versions issued, and writes nothing.
- **`pentrail retest F01`** runs a finding's commands again through `shot` and looks for the
  lines it quotes in the new output: reproduced, not reproduced (naming the lines that did not
  come back: fixed, or changed?), partly reproduced, or could not rerun. Recorded in the
  record and the logbook; `--dry-run` lists the steps. PeTe may run it.

Fixed
- **A home pentrail cannot read no longer stops it with a traceback** (Python up to 3.13): it goes on with
  the default settings.
- **What you approve reads as what runs.** A line an agent asks a yes for could hold characters you
  cannot see: a terminal code that wipes the row (`ESC [2K`), a line break that starts a row of its own, a
  mark that turns the text after it around (U+202E), a character without width. `approvals`, the studio
  and the logbook now show them written out (`<ESC>`, `<LF>`, `<U+202E>`) and say so in one line, and your
  yes is for the line with them in it. The guardrail refuses an agent's command line, or an address it
  fetches, that holds one: it writes an escape you can read (`$'\u202e'`).
- **Nothing an agent or a target wrote redraws your terminal.** In everything pentrail prints, in every
  text the studio gets and in the docs pentrail fills in, what a terminal obeys or what turns text around
  is written out; pentrail's own colours stay. A command line can no longer wipe itself from its own
  evidence (`show`, the screenshot) or pass for output that a finding may quote. A line break in a lead,
  or in a note an agent writes, no longer starts a row of its own in a list.
- **`panic` also stops a `shot` or browser that is just starting.** One that had passed the scope check but
  was not running yet when you hit panic went on; it now looks again right before it starts.
- A quoted `<!-- comment -->` of a page counts as evidence like any other line: it no longer drops out of a
  finding's proof level, the printed finding and the report. Your own comments outside code still do.
- A link in a finding that is not to the web, mail or a file of the project (`javascript:`, `data:`) is plain
  text in the report's HTML and PDF.
- **`--by` without a name in it counted as you.** `pentrail shot --by '!' -- <command>` ran without
  the PeTe rules; it is refused now (exit 3), and so is a line that sets pentrail's settings, project
  or `PATH` in front of it.
- **A domain a tool printed widened the scope.** After `Domain: corp.example` in some output, every
  name under it counted as in scope, also one that resolves outside it. Such a name now follows its
  addresses.
- **`runbook -o` wrote anywhere for an agent.** It writes inside the project now, not over the record,
  the scope or a hidden file. `show` and the reading of `1-enum/scans/` follow no link out of the
  project.
- **A worker's question reaches you, and only your yes counts as yours.** With the real Claude
  Code a worker's step on `ask` was refused without a word: it never became a question in
  `pentrail approvals`. It does now. And after a "no" to PeTe's question, or no answer, a
  script could still run that command, recorded as your yes in Claude Code's prompt; an
  unanswered question now lapses at the agent's next command.
- **An agent can no longer change a setting** (`pentrail config <key> <value>`) or reach
  pentrail's config folder, also not through `shot`: it says where a model answers.
- **A config file with a mistake in it fails closed**: `shot`, the workers and `pete start` say
  so instead of going on without the names of your key variables.
- **A lead an agent types is on its name.** `pentrail vector add` by PeTe or a worker was
  shown as yours; `vectors --json`, the studio's Leads tab and the hand-off now say who added
  it. Leads added before this still read "you".
- **`pentrail down` and `panic` no longer say the VPN stopped when it did not.** When sudo
  cannot stop openvpn (no password, as from the studio, where sudo now never asks), they say
  the VPN is still up and to run `pentrail down`, and keep its pid file.
- **`pentrail report --check --json` writes nothing.** It checks the report as it stands; before,
  it refreshed `report.md` and added a logbook line each time it ran.
- **PeTe needed your yes to list the leads.** `pentrail vector list` (and a bare
  `pentrail vectors` or `pentrail hosts`) was not on PeTe's allow list; now it is.
- **PeTe could run a shot as you.** A command that set an empty `PENTRAIL_ACTOR` in front of
  `pentrail shot` (or ran it under `env -i`) got past the guardrail, and the shot ran as you,
  without the PeTe rules. The guardrail now checks a shot behind any environment prefix and
  refuses a command that sets or clears who runs it.
- **An agent could hide a denied tool in a shell.** `pentrail shot --by pete -- sh -c 'hydra ...'`
  ran hydra although brute_force is deny: the PeTe rules saw only `sh`. Now each command of an
  `sh -c` script (also `bash -lc`, `sudo sh -c`, `busybox sh -c`, nested) is judged on its own,
  in the guardrail and in `shot`; an agent's shot that hides what it runs (`$(...)`, `| sh`,
  `eval`, a command named by a variable, `xargs`, `find -exec`, `watch`) is refused with exit
  3. A round step is judged command by command too (`echo x; hydra ...` is never run), and
  a step that hides what it runs is left for you to run by hand. Your own commands are as before.
- A decision that waits on one of your rules was logged as "PeTe rule your rule 2"; the
  logbook now names the rule that asked. `rule rm` without a number says to give one.
- **A command run twice in the same second was recorded once.** Two runs of the same line in
  one second (a rerun right after the original, a quick loop) became one command, and the
  second run's evidence was linked to nothing. Only the same recording read again is the
  same command now.
- **A password typed into a command reached files PeTe reads.** `netexec -u svc -p <password>`
  through `shot`, a note, a `--why` or `cred add` wrote the password as typed into the
  logbook, `enum.md`, `notes.md` and the evidence file's command line and screenshot, and
  `pentrail log` and `notes` showed it to PeTe. The record's files are now written with
  stored credentials and password arguments as `[secret]`, like `trace` and `runbook`; the
  value stays in `state.json` (`pentrail creds`). `log`, `notes`, `hosts <ip>` and the status
  card also mask for an assistant in a logbook written before this, and `show` now also masks
  a password the tool printed back (`[+] corp\\svc:<password>`) when an assistant reads it. The report's credentials
  table still lists them (unless `--mask`); its timeline and attack-path figure show what the
  logbook says, so a password typed into `pivot --via` shows as `[secret]` there.
- **Two shots in the same second wrote over each other's evidence.** A shot's files are named
  to the second (`box1_2026-12-21_134232_netexec.txt`), so a second shot of the same tool in
  that second replaced the first one's text and screenshot, and both commands pointed to it.
  The second one is now `..._netexec-2`; the same holds for capture recordings and
  `pentrail browser` runs.
- **`pentrail runs` sometimes listed a round and PeTe's commands in the wrong order** when
  they started in the same second; the later commands now count as newer.
- **A recursive search of the project reached the credential store.** The guardrail already
  stopped PeTe reading `state.json`, `loot/` and the browser profile by name; `grep -r eyJ .`,
  `rg password` or `find .` run in the project (or a folder above it) walked into them anyway.
  Recursive readers (`grep -r`, `rg`, `ag`, `ack`, `find`, `tar`, `zip`, `rsync`, `cp -r`)
  are now denied when they start at the project or above it; pointing them at a folder
  without secrets, such as `1-enum/`, still works.

- **The scope guard sees a target however it is written.** It let `smbclient //host/share`,
  `smbmap -H host`, `ldapsearch -H ldap://host`, `mount //host/share`, `socat TCP:host:80`,
  `ssh -L 80:host:80`, `curl --resolve`, `dig @host`, `mysql -hhost`, IPv6 addresses and
  `psexec user:password@host` through without a check, and so were nmap's `10.0.0.*`,
  `10.0.2-4.1-254` and `10.0.0.5,6`, `echo "$(curl http://host/)"`, `cat </dev/tcp/host/80` and
  `echo host | xargs nmap`: a command could reach a host outside the scope. Those commands were also missing from the record (`pentrail trace`, `show`, the
  report); from now on they are kept.
- **An agent could change the scope by typing `--`.** `pentrail shot ... -- pentrail scope --
  add <host>`, or `config -- scope_guard off`, got past the guardrail and `shot`: both looked
  for the deciding word right after the command. The guard now reads past `--` and options, and
  pentrail itself refuses `scope` changes, `config`'s guard keys, `pete install/update/remove`,
  `capture`, `redact`, `setup`, `update` and `uninstall` to any agent (exit 3), however it gets
  there. Worth a look at `pentrail scope` and `pentrail config scope_guard` in projects where
  an agent worked.
## 1.10.0

PeTe ships with pentrail and keeps a record you can audit and repeat; a capture is read
while you work and cannot be forged by a target; `up` no longer times out on a tunnel that
is up; `new` only asks about a VPN and `/etc/hosts` for IP targets.

Fixed
- **A capture read some commands only at `exit`.** The shell hook reads a command at once
  only when its line names a host (an IP, a dotted name, `$`, `@`, `://`) or it ran 10 s or
  more; anything else waited for the next such command or for `exit`, out of sight of an
  assistant in another terminal. The capture now reads every finished command within about
  two seconds itself. In zsh the hook no longer depends on `add-zsh-hook` (where that could
  not load, nothing was read or guarded until `exit`), and a capture whose hook did not
  load says so.
- **`pentrail up` timed out on a tunnel that was up.** openvpn makes its log 0600, so under
  sudo pentrail could not read it. pentrail now creates the log itself, and also counts a
  new tun/tap address while openvpn runs as connected.
- `shot` recorded its command with the quoting lost (`sh -c nmap ... | head`); it now keeps
  the line quoted as a shell needs it.
- `pentrail new` asked its questions whenever the keyboard was a terminal, also when its
  output went to a file or pipe where nobody saw them, and then waited forever. It asks
  only when both are a terminal.

Security
- **Output a target controls could forge the record.** Bytes in a page, banner or file
  that looked like pentrail's command markers added commands that never ran (or hid ones
  that did), a fake `# Nmap ... as: <command>` line in a scan file named its own command,
  and prompt-like lines did the same in recordings without markers. With `runbook` such a
  command would become a step. Every capture now has a random key that signs the shell
  hook's markers and the brackets around pentrail's own output; unsigned ones are plain
  text. Markers in saved files are never trusted, a scan file's command line comes only
  from nmap's own first line, commands guessed from prompt lines are marked unverified, and
  `runbook` leaves steps from files or guesses commented out.
- `pentrail shot` refuses a tool the PeTe rules deny when it runs as an actor (PeTe, a
  script), so a script started by an assistant cannot run it either (exit 3, logged).
- `THREAT-MODEL.md`: what pentrail is trusted with, the threats, what it does about them,
  and what is left to you.

Added
- **The AI layer is in the repository** (`ai/`). It was described since 1.5 but never
  committed, so `pentrail ai install` found nothing. PeTe's prompt, the PeTe rules (a test
  keeps them equal to pentrail's defaults), the Claude Code settings (permissions, a
  guardrail hook that fails closed, the session brief, the status line) and 14 skills,
  among them two new ones: `audit-trail` (keeping the record) and `retest` (running work
  again). `ai/THIRD-PARTY-NOTICES.md` (1.5) is gone: the layer was rewritten and holds no
  third-party text.
- **`pentrail pete`** is another name for `pentrail ai`; on its own it shows PeTe's status
  in the active project and what to do next.
- **`shot --why "<reason>"`** keeps the reason with the command (`trace`, the logbook,
  `runbook`). PeTe gives one with every command.
- **`trace --by <who>`**: one actor's commands (`--by pete`, `--by you`).
- **`pentrail runbook`**: what ran (filters as `trace`, plus `--phase` and `--ids`) as a
  script that runs each step again through `shot --why "rerun of #<id>"`, so the scope is
  checked again and the rerun is recorded next to the original. Steps that need a masked
  credential, interactive sessions and command lines read from files stay commented out.
- **`pentrail hostfile add [ip] <name...> | list | rm | clean [--all]`**: names for a box in
  `/etc/hosts`, one tagged line per name; it says whether the name is in scope, and changes
  a line of yours only after your yes. `resolve` uses the same code.
- **Figures in the report**, drawn from the record (SVG in `5-report/figures/`, inline in
  `report.html`): the attack path per host (reconnaissance, initial access, privilege
  escalation, lateral movement, with the pivots between hosts), a map of each web site's
  paths with status codes and the findings and leads on them, and the findings by
  severity. Text from a target is escaped; `--mask` hides credentials in them too.
- **Terminal screenshots drawn by pentrail.** `shot` saves its evidence as a PNG and an SVG
  of a terminal: the tool's colours, the command at a prompt, a header (project, label,
  time, who) and `--why` as the caption, with no extra tool (the PNG uses the console
  font Terminus from `console-setup-linux`; termshot is only the fallback). `--mark`,
  `--ok` and `--dim` turn lines red, green or grey, long output is cut to the start, the
  marked lines and the end, and `shot --redraw <id>` marks a recorded command's
  screenshot afterwards without touching its text. A finding shows the screenshot of
  the command that found it, and `report.html` carries it inline. `doctor` checks the font.
- **`pentrail browser [url]`**: log in to an in-scope web app by hand in Firefox (driven
  over WebDriver BiDi, standard library only). Requests outside the scope are blocked and
  listed (`--allow` for an SSO page). pentrail keeps the JWTs, bearer tokens and session
  cookies it sees on in-scope hosts as credentials and in `loot/tokens.env`, decodes JWTs
  and turns what deserves a look into leads, records the paths the pages call, and takes
  a screenshot whenever a page settles. `--headless`, `--for`, `--proxy`.
- **`{{jwt}}`, `{{bearer}}`, `{{cookie}}` in `shot`**: the newest token for the host,
  filled in only for the run; the record, logbook and screenshot keep the placeholder,
  and a token the tool prints back (`curl -v`, an echoing API) is shown as its placeholder.
- PeTe rule `browser_login: ask`; a command with `{{jwt}}` falls under the stricter of
  its tool's rule and `credentialed_enum`. An assistant cannot pass `--allow` or
  `--proxy` to the browser. The guardrail and `shot` now also stop an assistant from
  reading `state.json`, `loot/` or the browser profile, through the shell or inside a
  shot, by name, by a path that leads there or by a glob (the Read tool was already
  denied), and `show` masks stored credentials for an assistant.
- A masked HTML report draws the screenshots it carries again from their text, with the
  secrets hidden; a browser screenshot has no text and is left out of it.
- `new --vpn`: start the VPN without asking.
- Tests (`tests/`, standard library, throwaway `$HOME`, no network, no sudo) and GitHub
  Actions on Python 3.8, 3.10 and 3.13; `scripts/submit.sh` to commit, push, open the pull
  request and release;
  `CONTRIBUTING.md` (branches, SemVer, releases); Claude Code skills for working on
  pentrail in `.claude/skills/`.

Changed
- `pentrail new` asks about the VPN only when a target is an IP or a range, then which
  hostnames to put in `/etc/hosts`; with domains only (bug bounty) it asks neither. Without
  a terminal it starts nothing unless `--vpn`.
- Versions are SemVer from here on; `ai/VERSION` follows the release that last changed `ai/`.
- `1-enum/enum.md` holds what was found per host, no longer a checklist of commands to run.
  An existing checklist section goes on the next sync; your own text stays.
- `pentrail next` shows what you did: per open port the commands that ran against it (id,
  time, who and why when it was not you) and the coverage scans still missing. The
  standard steps as commands to run are behind `next --steps` (or `pentrail suggest`);
  `next --json` is unchanged. The home screen no longer suggests a command.
- The home screen and `pentrail log` print the logbook without Markdown, and the home
  screen shows the start-to-report guide only when no project is active.
- **Large projects are fast again.** On a project with 60 hosts, 3000 commands, 4000 web
  paths, 600 leads and 300 notes, `shot` and `next` took 1.6 s and now take 0.2 s,
  `report --html` 1.8 s and now 0.35 s, and `next --json` (what PeTe reads) 0.37 s and
  now 0.08 s. The docs no longer rebuild the note links for every host and note, a
  command is found by its id instead of by a search, and which commands ran against which
  host is worked out in one pass instead of per host (with the same answer).
- The README is a third of its old length; the details live in `pentrail help <command>`.
- `pentrail.py` is executable in the repository, so `./pentrail.py` runs it from a checkout.

## 1.9

pentrail starts from its compiled code: every command, and above all the check the
capture shell runs before each command, is about two and a half times faster.

Changed
- Compiling the 7,900 lines of pentrail.py took about 0.34 s of every run, and Python never
  caches the file it starts with. pentrail.py now begins with a two-line header that
  `/bin/sh` runs and Python reads as a plain string. Run as a program (the launcher setup
  installs, or `./pentrail.py`), it starts Python isolated (`-I -S`) with a small loader
  that keeps the compiled pentrail in `~/.cache/pentrail` (`$XDG_CACHE_HOME`): one file per
  Python version, rebuilt when the file changes, written as 0600 in a 0700 folder, and
  never read when someone else could have written it. The capture shell's check before a
  command and its update after one, PeTe's guardrail and the status line each went from
  about 0.34 s to 0.13 s on the test machine. `python3 pentrail.py` works as before and
  compiles every time. The install layout is unchanged: one file, copied by setup and
  update.
- The capture shell runs pentrail through the same loader.
- argparse is imported only when a command line is parsed (the hooks never do).
- `pentrail uninstall` removes the compiled cache along with the launcher.

Added
- Launcher tests: the cache is used, a cache folder others can write is ignored, a broken
  cache is rebuilt, arguments, stdin and exit codes pass through unchanged, it runs under
  dash, bash, zsh and busybox sh, and a `json.py` in the working folder (a project folder
  may hold files from a target) is never imported.
- A capture driven in a real terminal, typed at the prompt like a person: `nmap` on
  8.8.8.8 is BLOCKED and never runs, on the in-scope host it runs (a stand-in `nmap`, so
  no traffic is sent). Until now nothing tested the guard inside a live capture shell.

## 1.8

A test suite, PeTe in Claude Code's status line, and a launcher check.

Added
- `tests/test_pentrail.py`: 30 tests, standard library only, run under a throwaway `$HOME`
  with no network and no sudo (`python3 -m unittest discover -s tests -v`). It covers the
  scope check exit codes, a blocked shot that never runs, a real capture, nmap ingest,
  password masking, the guardrail hook's decisions, the session brief, the status line,
  and `ai install` (twice, merged with your files, removed again, after edits, on a bad
  settings.json, with `ai_auto`). It also checks that no top-level name in pentrail.py is
  defined twice, so one function can't silently replace another (that nearly shipped in
  1.7). `.github/workflows/tests.yml` runs the suite on Python 3.8, 3.10 and 3.13.
- `pentrail ai statusline`: Claude Code's status line while PeTe works: project, active box,
  phase, open leads, what runs now and the scope guard. Wired in `ai/claude/settings.json`
  (`statusLine`); a status line of your own is kept when PeTe is installed. It only reads,
  and prints a plain `PeTe` rather than an error.
- `pentrail doctor` has a Launcher section: whether `pentrail` is on your PATH, and whether
  that copy is older than the pentrail you run doctor from.

Fixed
- Passwords on a tool's command line in a note or a logbook line (`netexec ... -p <pw>`,
  `xfreerdp /p:<pw>`) reached PeTe's session brief unmasked: password options were only
  masked when the program was known. With no program given, the options of every tool the
  text names are masked now.

## 1.7

Installing the AI layer: from your checkout onto the machine, and from there into a
project. Without `--ai`, the new `ai` commands or `ai_auto`, nothing changes.

Added
- `pentrail ai install [project]` (default: the active project) puts PeTe in the project
  folder: `CLAUDE.md`, `.claude/skills/` (12 skills) and `.claude/settings.json`, whose env
  gets `PENTRAIL_PROJECT=<the project>` next to `PENTRAIL_ACTOR=pete`, so PeTe's commands
  land in this project whichever project is active elsewhere. It inserts the PeTe rules
  once under "Rules of engagement" in `0-scope/scope.md`, and writes
  `.claude/pentrail-ai.json`: the installed version, a SHA-256 of every file it wrote and
  every settings entry it added. Running it again changes nothing. An existing `CLAUDE.md`
  is kept as `CLAUDE.md.bak`; an existing `.claude/settings.json` is merged (allow, ask and
  deny lists and hook groups joined, your env values and other keys kept), never
  overwritten. The project folder stays mode 700; the files are the same for every project
  and hold no secrets.
- `pentrail ai status [project|--all]`: the installed and the available version, missing
  files, hooks, rules and `PENTRAIL_PROJECT`, files you changed, whether the `pentrail` on
  your PATH can run the hooks (1.6 or newer), and whether Claude Code is installed. Exit 1
  when something is missing. `--all` lists every project with PeTe.
- `pentrail ai update [project|--all]`: the available PeTe into a project. A file of
  PeTe's you changed is kept as `.bak`; a skill the layer no longer has is removed when you
  did not change it.
- `pentrail ai remove [project]`: removes only what `ai install` wrote and you did not
  change since, puts your `CLAUDE.md` back from `CLAUDE.md.bak`, and takes PeTe's entries
  out of `.claude/settings.json` (deleting the file only when PeTe created it and nothing
  else is left). The PeTe rules stay in `scope.md`.
- `pentrail new <name> ... --ai` puts PeTe in the new project; `pentrail config ai_auto on`
  makes that the default, and `--no-ai` skips it once. Off by default.
- `pentrail setup`, step 5 "AI layer for Claude Code": copies the checkout's `ai/` folder
  to `~/.local/share/pentrail/ai` with a `.stamp.json` (version, source, time); `--no-ai`
  skips it. `ai install` takes the layer next to the script it runs from, then this copy,
  then the `ai/` folder of `src_repo`; when there is none it says how to get it.
- `pentrail update` refreshes that copy when you have one and names the projects with an
  older PeTe (`pentrail ai update --all`). `pentrail uninstall` removes the copy and never
  touches the projects that have PeTe; its new `--no-launcher` keeps the launcher.
- Run interactively, `pentrail setup` asks whether to turn on `auto_shot` (and, with the AI
  layer, `ai_auto`). Both stay off unless you say yes; `--yes` leaves them off.

Changed
- The guardrail hook now also denies the pentrail commands that change PeTe's own
  guardrails or hand it your shell (`scope add|in|out|exclude|guard`,
  `config scope_guard|scope_allow|pete_rules`, `ai install|update|remove`, `capture`,
  `redact`, `setup`, `update`, `upgrade`, `uninstall`), whatever the permission rules say.
  `ai/claude/settings.json` denies the bare forms of these commands too (such as
  `pentrail ai remove` with no project).
- `config auto_shot|pete_rules|ai_auto` take on or off (true/false, yes/no and 1/0 work
  too) and store on or off.
- `setup` and `uninstall` mark their steps with section headers.
- The AI layer is version 1.7 (`ai/VERSION`).

## 1.6

The AI layer's guardrail and session brief, auto-shot for your own captures, and a
friendlier terminal. pentrail stays fully usable without the AI layer.

Added
- `pentrail ai hook pretooluse`: the guardrail Claude Code runs before every Bash command
  and web fetch PeTe makes. It reuses pentrail's scope guard on the command line and
  denies: commands aimed at hosts outside the scope (or with no scope set); commands aimed
  at in-scope hosts that do not go through `pentrail shot` (with the exact
  `pentrail shot -q --by pete -l <label> -- <cmd>` to use instead); scope overrides
  (`scope-ok`, `PENTRAIL_SCOPE_OK`); edits of `0-scope/`, the logbook, `state.json`,
  `CLAUDE.md` and `.claude/`; and tools the PeTe rules deny (hydra, medusa, sqlmap,
  msfconsole, impacket attack scripts, nmap brute, exploit and dos scripts, ...), also inside
  a `pentrail shot`. Tools the rules mark `ask` (nikto, nuclei, vuln scripts, `sudo`,
  credentials on the command line) get a permission prompt. pentrail's own commands, local
  work and tooling hosts get no decision, so Claude Code's permission rules decide. Every
  stop goes to the logbook as `hook blocked: ... (by pete)`. No project in the folder, or
  input it cannot read: a warning, nothing blocked. stdlib only; the only network use is
  the DNS lookups the scope guard already does.
- `pentrail ai hook sessionstart` and `pentrail ai brief`: the session brief, a compact
  factual page (under 60 lines, never credentials) with the project, phase, active box,
  scope and guard, the PeTe rules, the rules of engagement, hosts with open ports and their
  plan (per-port steps and coverage to do), what runs now, open leads, findings and the last
  ten logbook lines. The hook adds it to PeTe's context, greets you with a one-line status
  and names the session after the project.
- `ai/claude/settings.json` wires both hooks: PreToolUse (Bash and WebFetch) with
  `onFailure: block`, so a guard that fails blocks the call; SessionStart for every way a
  session starts, compaction included.
- `pentrail config auto_shot on`: in a capture, every command that finds something (a port,
  web path, hostname, lead, credential or fact) is kept as a screenshot of its command line
  and output (`<phase>/evidence/<box>_<date>_found-<tool>.txt`, and a PNG rendered in the
  background when termshot is installed). The command record links it, `pentrail trace`
  marks it, and a finding made from it lists it as evidence. Off by default; no AI needed.
- A friendlier terminal: a new logo, PeTe's face for the `ai` commands, a project card on
  the home screen and in `status` and `resume` with the next step to take, a checklist with
  progress bar and "next up" in `next`, a recording card when a capture starts, symbols
  (✔ ✖ ⚠ ➜ ○ ◉) with a plain `[+] [*] [!] [-]` fallback when the terminal is not UTF-8,
  and no colours when `NO_COLOR` is set.

Changed
- Messages, `doctor`, `scope check`, the capture shell's after-command line and the help
  overview use the symbols above. `scope check` ends with whether the guard clears it.

## 1.5

The AI layer itself: PeTe's prompt, skills, rules and Claude Code settings, in `ai/`.

Added
- `ai/claude/CLAUDE.md`: PeTe's master prompt. Rule 0 (pentrail decides what is in scope;
  every target command runs as `pentrail shot -q --by pete`), the learning-first style (why,
  a link to read more, what to look for), "PeTe drives / the tester drives", never
  repeating what `pentrail seen` reports, the ask-before and never lists.
- `ai/claude/skills/`: 12 skills, each `SKILL.md` with a name and a description of when to
  use it: `pentrail-session`, `methodology`, `scope-guard`, `pentrail`, `enum-run`,
  `recon-passive`, `recon-active`, `service-enum`, `web-enum`, `ad-enum`, `vuln-triage`,
  `report-finding`. Scope, recon, enumeration, triage and reporting only; no exploitation.
- `ai/claude/rules.md`: the PeTe rules, the allow / ask / deny list per activity that goes
  under "Rules of engagement" in `0-scope/scope.md`.
- `ai/claude/settings.json`: the Claude Code permissions for a project (allow pentrail's
  read-only commands and `pentrail shot -q --by pete`; ask for findings, the report,
  changes of phase, target or project, credentials and sudo; deny scope changes and
  overrides, `capture`, edits of the scope, logbook and PeTe's own instructions, and
  reading `state.json` and `loot/`), and `PENTRAIL_ACTOR=pete`.
- `ai/README.md` (what the layer is, how to install it, how the guardrails stack),
  `ai/TERMS.md` (authorized testing only; you own every command PeTe runs) and
  `ai/THIRD-PARTY-NOTICES.md` (the ideas adapted from four MIT-licensed projects, with
  their copyright lines).
- `pentrail config pete_rules on`: new projects get the PeTe rules in `0-scope/scope.md`
  without the AI layer.

Changed
- A command that carries an actor (`shot --by`, `PENTRAIL_ACTOR`) can no longer override
  the scope guard: `scope-ok` and `PENTRAIL_SCOPE_OK=1` are refused with exit 3, and the
  logbook records a "refused override".
- The report's rules of engagement leave the PeTe rules out.

## 1.4

Read back what ran, for you and for an AI assistant working next to you, without
rerunning anything.

Added
- `pentrail seen <host> <tool|nse-script|text>`: exit 0 and the matching commands when
  it already ran against that host, 1 when not. ffuf, feroxbuster, gobuster, dirsearch,
  dirb and wfuzz count as one tool (netexec/nxc/crackmapexec and enum4linux/-ng too); an
  nmap script name matches `--script` lists (`-sC` counts as `default`); anything else is
  looked for in the command line. `full-tcp`, `versions`, `udp` and `vhosts` ask the
  coverage checks.
- `pentrail trace [-H host] [-t tool] [--json]`: per host, every command with id, time,
  phase, who ran it, its source (capture = `evidence/*.log`, shot = `evidence/*.txt`,
  ingest = `scans/*`), exit code and output file. Range scans are listed under every
  host in them, and commands whose results landed on a host are listed under it.
- `pentrail show <id> [-n lines]`: the recorded output of one command, ANSI stripped,
  from its command line on (default 200 lines, `-n 0` for all). Commands from a capture
  now remember the lines they span in the recording; older ones are found by searching.
- Coverage checks next to the per-port playbook in `next`: full TCP port scan, service
  versions on every open TCP port, UDP top ports, and virtual host fuzzing when there is
  a web port, each with a ready command. `next` takes a host (`pentrail next 10.10.10.6`)
  and `--json` (the plan with every step's source, playbook or coverage, done or not, and
  the commands that did it).
- `pentrail hosts [host] --json`: hosts with ports, names, web paths, leads and notes.
- Commands in flight: a `shot` registers itself while its tool runs
  (`.pentrail-running.json` in the project), and the command running in your capture is
  read from its recording. `seen`, `trace` and `next` show them as running.
- `PENTRAIL_PROJECT=<path|name>` pins a shell or an AI session to a project; `use`,
  `new` and `resume` there warn that they only move your other terminals.
- No credentials in JSON: stored secrets, your redacted values and password arguments
  (`-p`, `-H <hash>`, `--password`, `user:pass@host`, `-U user%pass`, ...) are masked as
  `[secret]` in every JSON output and in `trace` and `seen`.

Changed
- `next` ticks a step only for commands aimed at that host: `10.10.10.5` no longer
  matches inside `10.10.10.50`, a host's DNS names count, and so does a range scan that
  holds the host (unless it `--exclude`s it). The same goes for the checklist in enum.md.
- `next` shows a Coverage block under the per-port steps, and its Progress line counts it.

Fixed
- Your own redacted secrets typed on a command line ended up in state.json, in the
  docs' "Commands run" tables and in the logbook: only the output was scrubbed. Command
  lines and logbook lines are now scrubbed too.
- `pentrail help` ran a 30-character command into its description (`pivot`).

## 1.3

The first building blocks of the AI layer for Claude Code: quiet runs, who ran a
command, and scope answers a script can read.

Added
- `pentrail shot -q` (`--quiet`): saves, redacts and parses as usual, but prints only
  "Saved:" and what was new, and exits with the tool's own exit code (a signal is
  128+n). Exit 3 always means "blocked by the scope guard": a tool's own 3 becomes 1,
  and BLOCKED still goes to stderr. Scope warnings that do not block go to stderr.
- Who ran a command: `shot --by <name>`, or the `PENTRAIL_ACTOR` environment variable
  for any pentrail command, records an actor (an AI assistant, a script) in the command
  record's existing `via` field. It shows in the logbook (`... (by pete)`), in "Found by"
  (docs, `pentrail hosts`, `pentrail names`) and as a By column in the commands tables of
  the phase docs and the report appendix. The column only appears once someone other
  than you ran something; older state.json files load unchanged.
- `pentrail scope check --json`: the verdicts as JSON (`status`, `exit`, `guard`, and per
  target its `verdict`, `text` and `why`).

Changed
- `pentrail scope check` exits with the result: 0 everything is in scope (or your own
  machine or a tooling host), 3 something is out of scope, not in scope or a conflict, 2
  no host found, 4 no scope set. It used to exit 0.
- `scope check` takes a command line with its options without quotes or `--`
  (`pentrail scope check nmap -sV 10.10.10.5`).

Fixed
- Two pentrail processes on one project at once (a capture and a `shot` or `note` in
  another terminal, or an AI assistant working next to you) overwrote each other's
  results in state.json: of 20 shots run in parallel, 2 were kept. Every
  read-change-save now holds a per-project lock (`.pentrail.lock`, an flock the
  kernel drops when a process dies), and all 20 are kept. The capture shell's check
  before each command does not wait for it, and long steps (the capture shell itself,
  the tool a `shot` runs, the PDF export) run without holding it.
- A capture's after-command update could undo a `scope guard` switch typed inside
  that capture, and `shot --last` could move the capture's read position back.
- `shot` crashed on tool output that is not valid UTF-8; it now keeps it with
  replacement characters.

## 1.2

Added
- Project folders per methodology phase (`0-scope` … `5-report`), each with a Markdown
  working doc. pentrail fills the auto blocks between its markers and never touches
  your own text. `pentrail phase` and `pentrail docs`.
- Scope in `0-scope/scope.md` (IPs, CIDRs, ranges, domains, `*.domain`, URLs; in and
  out of scope). `pentrail scope add|out|check|guard`. `new` accepts several targets,
  domains included, and `--no-vpn`.
- Scope guard in the capture shell (zsh and bash): commands aimed at hosts outside the
  scope are stopped before they run; `scope-ok <cmd>` overrides once. Blocks and
  overrides are logged. `shot` is checked too. `--exclude` lists are honoured.
- Guard modes: `strict` (stop), `warn` (report and log, let it run) and `off`. Set it
  with `pentrail scope guard` (the setting), per capture with `capture --warn` /
  `--guard`, or switch a running capture by typing `pentrail scope guard` inside it.
- Names and DNS: with an IP or range scope, hostnames are looked up (during captures,
  and for all known names with `pentrail scope resolve`). Names whose addresses all
  fall in scope join it ("Resolved into the scope" in scope.md). Conflicts are listed
  in scope.md and stopped by the guard: an out-of-scope name inside an in-scope range,
  an in-scope name pointing at an out-of-scope address, a name partly inside the
  scope, and entries that are both in and out.
- Per-command capture: each command is recorded with time, duration, exit code and
  folder, with variables filled in. Output is read after every command, so docs and
  lookups are current during the capture. Every port, path, name and lead keeps the
  command that found it ("Found by").
- More output understood: nmap versions/OS/hostnames (normal, greppable and XML),
  rustscan, masscan, ffuf (words and vhosts), dirsearch, dirb, wfuzz, gobuster
  vhost/dns, amass, dnsx, subdomain tool lists, httpx, whatweb, nuclei, nikto, and
  curl/wget status. Ports are now stored per host.
- Findings: `pentrail finding <vector-id|"title"|F01>` writes
  `5-report/findings/F01-….md` with severity, weakness, asset, the command, the output
  and the evidence. `F01` prints it clean for a bug bounty submission.
- Report template `5-report/report.md`, filled by `pentrail report`: details, scope and
  rules, findings overview and findings, a walkthrough from the phase docs, and an
  appendix. Your own sections are kept. `--html` exports a styled page and `--pdf`
  a PDF when chromium, wkhtmltopdf or pandoc is installed.
- Notes: `pentrail note [-t host] "<text>"` puts a note on the active box (or another
  host, or the project), with its phase and the last command in the capture. Notes
  show in `notes.md` by host and under "Logged notes" in the host's section of
  enum.md; hosts, leads (#3), findings (F01) and notes (N2) they mention become links,
  with "mentioned in" backlinks. `pentrail notes [host] | edit | rm`.
- `pentrail hosts <host>` (detail view) and `pentrail names [--plain]`.
- `pentrail ingest` and `next` read `1-enum/scans/` automatically; nmap files supply
  their own command line as "Found by".

Changed
- One command per noun: `vector`/`vectors`, `cred`/`creds`, `finding`/`findings`,
  `hosts`/`map` are aliases, and with no arguments each one lists.
- `.env` exports its variables; the capture shell sets `$TARGET` itself.
- `next` uses the ports pentrail knows per host and ticks steps from recorded commands
  against that host. The same checklist is in `1-enum/enum.md`.
- Web paths are all documented in `enum.md`. Only interesting ones (admin, backup,
  upload, .git, …) become leads.
- Help and home screen rebuilt around the five everyday commands.
- state.json schema 2, migrated automatically from older projects.

## 1.1

Added
- `pentrail setup` — guided install: put `pentrail` on `$PATH`, install missing
  tools via `apt`, set `vpn_dir`, discover a directory wordlist already on the
  machine, and add the `pcd` shell helper. `--yes`, `--core-only`, `--vpn-dir`,
  `--no-tools`/`--no-launcher`/`--no-shell`, `--dry-run`.
- `pentrail update` — `git pull` the source checkout and reinstall the launcher so
  the new version is the one that runs. Finds the checkout from where it runs, the
  current directory, or `src_repo` in config.
- `pentrail uninstall` — undo `setup`: remove the launcher and `pcd` helper;
  `--config` also removes config + VPN state. Offers to stop a running VPN first.
  Pentest projects are never deleted.
- Wordlist discovery (`find_wordlists`) across the known Kali/Linux dirs, used by
  `setup` and `doctor`.

Changed
- `doctor` shares one tool registry with `setup`, shows `apt` hints for the
  enumeration tools, and points at `pentrail setup` when tools are missing.
- `pentrail up` announces the root requirement and primes `sudo` best-effort;
  documented that openvpn runs as a persistent `--daemon` (no separate terminal).

Fixed
- Capture no longer re-ingests pentrail's own output: a command run inside a
  capture (e.g. `pentrail log`) is bracketed with an invisible marker and stripped
  before parsing, so reviewing findings mid-capture is never re-logged.
- `resolve --clean` was rejected by argparse and could never run.
- `load_config` / `load_state` crashed on valid-JSON-but-non-object files.
- `new .` / `new ..` scaffolded into and `chmod 700`'d the parent of `base_dir`.
- `new` left a half-made project (no `.env`/state/notes) when the VPN failed to
  come up; it now scaffolds fully before touching the VPN.
- `report` / `capture` crashed on a `use`-adopted project missing `report/` or
  `evidence/terminal/`.
- `parse_intel` stored junk credentials from URLs (`http://host:8080/x`) and
  comma/semicolon-joined `user=/pass=` fields.
- `pick_vpn` accepted `0`/negative picks; `capture` crashed on `os.kill` of
  another user's pid; removed a shadowed duplicate `cmd_flag`; `config <int-key>
  <non-int>` dumped a traceback; `resolve` claimed success before the sudo write.

## 1.0

- Initial pentrail: one-command engagement start (VPN + evidence folders), a
  running timestamped logbook, `capture`/`shot`/`ingest` that parse tool output
  into attack vectors, structured credentials, flags, hosts and lateral movement,
  project facts/focus, `next` enumeration suggestions, `check`/`watch` VPN
  diagnostics, operator-secret redaction, and `report`.
