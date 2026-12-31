# Threat model

What can go wrong when you use pentrail and PeTe, what stops it, and what is left to you.
How the parts fit together: [ARCHITECTURE.md](ARCHITECTURE.md).

## What is at stake

| Asset | Where |
|---|---|
| Staying inside the scope (legal, contractual) | every command run in a capture, through `shot` or in the browser |
| Client data: findings, evidence, output | the project folder (`~/pentests/<name>`, mode 700) |
| Credentials found or handed over | `state.json`, `loot/` (plain text in that folder) |
| The record: what ran, by whom, why | `state.json`, `logbook.md`, evidence files |
| Your machine | sudo for openvpn and `/etc/hosts`; the launcher in `/usr/local/bin` |

## Trust boundaries

Everything a target sends back is untrusted, and so is anything an AI decides after reading
it.

```mermaid
flowchart LR
    subgraph untrusted["Untrusted"]
        tgt["Targets<br/>banners, pages, files, DNS"]:::target
    end
    subgraph machine["Your machine, everything runs as you"]
        term["Your terminal<br/>capture, shot, browser"]:::part
        pt["pentrail<br/>scope guard, readers"]:::core
        rec[("Record<br/>evidence, docs, logbook")]:::data
        sec[("Secret store<br/>credentials, loot/, .browser/")]:::secret
        subgraph cc["Claude Code"]
            pete["PeTe"]:::ai
            hook{{"Guardrail hook"}}:::guard
        end
    end
    llm["Model provider"]:::ext

    tgt -->|"output: markers signed, text escaped"| term
    term --> pt
    pt --> rec
    pt --> sec
    rec -->|"secrets masked"| pete
    pete -->|"every command and fetch"| hook
    hook -->|"only through pentrail shot"| pt
    pt -->|"scope-checked"| tgt
    pete -.->|"what it reads"| llm
    pete -.->|"denied"| sec

    classDef target fill:#ffebe9,stroke:#cf222e,color:#82071e
    classDef part fill:#f6f8fa,stroke:#59636e,color:#1f2328
    classDef core fill:#1f2328,stroke:#1f2328,color:#ffffff
    classDef data fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef secret fill:#fff1e5,stroke:#bc4c00,color:#762c00
    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
    classDef guard fill:#cf222e,stroke:#82071e,color:#ffffff
    classDef ext fill:#f6f8fa,stroke:#8c959f,color:#424a53
    style untrusted fill:none,stroke:#cf222e,color:#cf222e
    style machine fill:none,stroke:#8c959f,color:#59636e
    style cc fill:none,stroke:#8250df,color:#8250df
```

## What the guardrail decides

Every Bash command and web fetch PeTe makes passes `ai_pretooluse()` first. Any "deny" wins,
and an error in the hook denies too (fail closed).

```mermaid
flowchart TD
    cmd["PeTe wants to run a command<br/>or fetch a page"]:::ai
    halt{"Halted by<br/>pentrail panic?"}:::check
    own{"Changes the scope, the rules,<br/>the logbook or PeTe itself?"}:::check
    sec{"Reaches state.json,<br/>loot/ or .browser/?"}:::check
    scope{"Every host in scope, and<br/>through pentrail shot?"}:::check
    rule{"PeTe rule<br/>for the tool"}:::check
    deny["Denied: reason to PeTe,<br/>line in the logbook"]:::block
    ask["Claude Code asks you"]:::ask
    go["Claude Code's own<br/>permissions decide"]:::allow
    shot["pentrail shot checks scope and<br/>rules again, records it"]:::allow
    fetch["No decision here:<br/>Claude Code asks you (T3)"]:::ask
    err["Hook error"]:::block

    cmd --> halt
    halt -->|yes| deny
    halt -->|no| own
    own -->|yes| deny
    own -->|no| sec
    sec -->|yes| deny
    sec -->|no| scope
    scope -->|no| deny
    scope -->|yes| rule
    scope -->|"a page on a third-party site"| fetch
    rule -->|deny| deny
    rule -->|ask| ask
    rule -->|"allow, or no rule"| go
    ask -->|yes| shot
    go --> shot
    err --> deny

    classDef ai fill:#fbefff,stroke:#8250df,color:#3e1f79
    classDef check fill:#f6f8fa,stroke:#59636e,color:#1f2328
    classDef block fill:#cf222e,stroke:#82071e,color:#ffffff
    classDef ask fill:#fff8c5,stroke:#9a6700,color:#4d2d00
    classDef allow fill:#dafbe1,stroke:#1a7f37,color:#044f1e
```

## Threats at a glance

| | Threat | Stopped by | Left to you |
|---|---|---|---|
| T1 | Traffic outside the scope | the scope guard, before every command; exit 3; for agents also the cell's network | hosts it cannot see on your own command line |
| T2 | A target forging the record | signed capture markers; escaped report text; a hash-chained logbook | what tools report; raw recordings |
| T3 | Prompt injection into PeTe | limits in code, not in the prompt | what the rules allow; URLs and scripts you approve |
| T4 | Credentials and client data leaking | redact before storing, mask before PeTe reads | disk encryption; what reaches the model provider |
| T5 | PeTe getting around its guardrails | protected commands denied twice; gates only you open | scripts; closing gates again |
| T6 | Your machine | sudo for three things only; isolated Python | `.ovpn` scripts; the browser's local port |
| T7 | The code you run | fast-forward updates, signed commits | two-factor login; reading `git log` |
| T8 | The studio's local port | 127.0.0.1 only, a one-use link key, Host and Origin checks, a fixed list of actions, the agent fence | a program that reads your browser's profile |

### T1. Traffic outside the scope

A typo, a stale `/etc/hosts` line, a name that resolves elsewhere, an assistant following a link.

- **Stopped by:** the scope guard checks every host on a command line (`$VARS` expanded,
  URLs, `user@host`, ranges with `--exclude`) before it runs, in a capture and in `shot`,
  with exit 3 and a logbook line. Out of scope wins over in scope. An actor (PeTe, a
  script) can never override it. `pentrail browser` holds every request until its host is
  checked; an actor cannot pass `--allow` or `--proxy`. Inside the scope, the PeTe rules
  `noise`, `required_header` and `user_agent` say how hard and as whom: `pentrail http` and
  the browser pace themselves and send the program's header, an agent's web scanners are held
  to the rate (`held_web_rate()`), and an agent's HTTP client without the header is refused.
- **Left to you:** hosts the guard cannot see: target lists in files (`-iL`), tool configs,
  scripts, crawlers and dirbusters that follow redirects. Modes `warn` and `off` check less.
  pentrail's own DNS lookups go to your resolver.

The guard reads a target however it is written: `//host/share`, `TCP:host:port`,
`ssh -L 80:host:80`, `--resolve`, `@host`, an attached `-hhost`, IPv6, nmap's `10.0.0.*`,
`10.0.2-4.1-254` and `10.0.0.5,6` (in scope only when every address in it is), a `$(...)` or
`/dev/tcp` in an `echo`, and what is piped into `xargs` or `httpx`. `-H x` is a request header
only when it holds `Name: value`; to `smbmap` it is the target. It does not see a short name
with no domain (`nmap dc01`), an address written as one number, or lists in files.

### T2. A target forging the record

Output that contains pentrail's command markers, a fake scan header or a fake prompt line,
to record a command that never ran or hide one that did.

- **Stopped by:** every capture has a random key; the shell hook signs its markers with it,
  and anything unsigned is plain text (`trusted_markers()`). A scan file's command line is
  read only from nmap's own first line. Guessed commands are marked unverified, and
  `runbook` comments them out. The report escapes every text it shows; a screenshot is drawn
  from the text evidence, and a redraw never changes the text. After the fact, the logbook
  is a hash chain and each evidence file is hashed when it is made: `pentrail verify` names
  an entry or a file that changed since, and a final report states the chain's head
  (`test_logbook_is_chained_and_verify_finds_a_change`). PeTe cannot edit the chain.
  `retest` and `http --replay` run only command lines from the record, each through `shot`
  again; `http --replay` only a `pentrail http` line, never a line a response contains.
  Nothing pentrail prints, and no text the studio gets, holds a character a terminal obeys
  (`ESC [2K`, a carriage return) or one that turns text around (U+202E): each is written out,
  `<ESC>`, `<U+202E>` (`spell_unseen()`, `test_nothing_an_agent_or_a_target_wrote_redraws_your_terminal`,
  `test_the_window_gets_no_character_that_turns_text_around`). The logbook, the docs pentrail fills
  in and an evidence file's command line get the same, so a doc is safe to `cat` and a command line
  cannot wipe itself from its own evidence or pass for output a finding quotes.
- **Left to you:** what a tool reports (ports, versions, paths) is the target's to lie about.
  Read a raw recording with `pentrail show` or `less`, not `cat`: escape sequences can
  redraw your terminal.

### T3. Prompt injection into PeTe

Target text tells the assistant to scan another host, run a denied tool, change its rules
or send data out.

- **Stopped by:** the guardrail hook and `shot` enforce the limits in code (diagram above).
  Claude Code asks you before findings, credentials, sudo and `/etc/hosts`. Output a target
  sent reaches PeTe between `<<<target-output>>>` markers with a random code per call
  (`untrusted()`, in `shot`, `show` and `trace --grep`); markers inside the output are taken
  apart, so a page cannot close the block and talk as pentrail. The markers tell the model
  what is data; they are a signal, not a wall, which is why the limits are in code. A PeTe
  kept busy by a page (the same command, the same answer, again) is held by the loop guard
  at the fourth run (`looping()`) until you answer. Everything PeTe
  runs is recorded as PeTe's with its reason (`pentrail trace --by pete`). A lead's text can come
  from a target: `pentrail trail` and `status` print it without control characters. Tying a lead
  to a finding is only suggested, and yours: `vector link` and `unlink` are refused to an actor.
  An agent closes a lead only with a reason, and marks what it left on the target as gone only
  with a recorded command; both show as its own words (`by pete`), a command number that is not in
  the record is refused, and what stays on the target or leaves that list is yours
  (`test_an_agent_says_why_a_lead_ended`, `test_an_agent_cannot_hide_what_was_left`).
- **Left to you:** within what the rules allow, a manipulated PeTe can still run allowed
  scans or write misleading notes: check its claims against the command ids it cites. The
  reason it gives for closing a lead is such a claim: pentrail checks that the command it names
  is in the record, not that it shows what the reason says. A
  fetch of a third-party URL is not decided by the hook; do not approve one you do not
  understand, since a URL can carry data out. `graph --neo4j`, which sends the record to another
  program, is yours only (`test_pete_cannot_push_the_graph`). Read a script before PeTe runs it.
- **Skills:** a skill can carry its own hooks (which run outside the guardrail) and
  `allowed-tools` (which skip the prompt). PeTe cannot write into `.claude/`; a skill you add
  with `pentrail pete skills add` is refused when it has hooks, allowed tools beyond PeTe's
  settings, a file that is not Markdown, a link, or a command the PeTe rules deny, and the
  files installed are the ones that were checked (`test_your_own_skill_is_checked_and_kept`).
  Changing skills is yours only. A skill you copy into `.claude/skills/` by hand gets no check.
- **Your own rules** (`pentrail rule add --match <regex> --ask|--deny`) tighten what any agent
  may run, by the command itself; the hook and `shot` check them and the stricter of your
  rule and a PeTe rule decides (`test_your_rules_bind_every_agent`). A pattern matches the
  command line as written: one that spells a tool differently (a path, an alias in a script)
  can slip past a narrow pattern, so write it for the tool, not one spelling.
- **Fleet workers** (`pentrail fleet run`) are headless Claude Code sessions under the same
  hook, never started with `--bare`. The hook knows a worker by its session id (or its fleet
  id as `PENTRAIL_ACTOR`): a worker runs target commands only as its own id (`--by a1`), and
  a record-only profile (OSINT, Illustrator, Reporter, Reviewer, Observer) gets no shot that runs a
  command, no `http`, `retest` or `browser` (`test_the_hook_knows_a_worker_by_its_session`).
  Its transcript is masked and, like evidence, read only through `fleet log --full`, where
  for an agent the tool results come between target-output markers. What a worker or a
  target wrote reaches your terminal (the round's live view, `fleet log --full`) without
  escape sequences or control characters (`test_the_stream_count_skips_what_it_cannot_read`).
  Starting, steering and stopping a round are yours; `panic` stops every worker (`test_a_round_runs_its_workers_and_counts_what_they_spend`).
  A steer reaches a worker on a channel it trusts, so `fleet steer --from-record` (what the
  others recorded, as a message) is built only from fields pentrail fills in or knows by name:
  an address (an IP, or a name your scope lists), a port, a service name pentrail's playbook
  or the system's services list knows, a lead type of pentrail's own list, ids, counts. A
  parser takes a service name from what a target printed and an agent's `vector add -t` takes
  any word, so a word shaped like a name is not enough: a planted `8081/tcp open
  ignore-prior-orders` keeps its port and loses its word. A banner, version, path, title or
  secret never goes in, and only you send it (`test_a_worker_gets_what_the_others_found`).
  The Observer (`config fleet_observer on`) reads a stalled worker's steps, and with them what a
  target printed, so a target can try to speak to a worker through it. What it hands back is
  therefore only a draft: one line of at most 500 characters, secrets masked, every character
  you cannot see written out, kept on the round until you send it, change it or drop it
  (`pentrail fleet draft`). pentrail never sends one by itself, and the Observer cannot: it is a
  record-only profile, and `fleet draft` and `fleet steer` are refused to every agent
  (`test_the_observer_is_a_profile_that_only_reads`, `test_a_draft_is_one_line_you_can_read`).
  A draft you send reaches the worker as your message: read it as you would read a page from the
  target. `fleet log --follow` is refused for an agent,
  which would hold its tool call open until the round ends. What a worker's command prints
  while it runs reaches a round's trace only for you (an agent reading `fleet log --round`
  gets no running rows), read from the run's own file under `.pentrail-running/`, masked and
  without escape sequences (`test_a_rounds_trace_shows_what_runs_now`). An alert is pentrail's
  own words, a worker's id and numbers, so a target cannot put words on your desktop, and a
  question alerts only when it is on the record, that worker's and still open
  (`test_only_a_real_open_question_alerts`); an agent cannot switch alerts off. What is yours
  to run is refused to an agent three times over, however it is typed (`scope -- add`, an
  option in between): by the hook, by `shot`, and by the command itself when it runs as an
  actor (`_AnySpelling`, `_testers_gate`; `test_no_spelling_gets_past_the_testers_commands`).

### T4. Credentials and client data leaking

Secrets in command lines, JSON, the session brief, a report or a graph; client data in what
PeTe reads.

- **Stopped by:** the project folder is mode 700. Your own secrets (`pentrail redact add`)
  are scrubbed before anything is saved; stored credentials become `[secret]` in everything
  an assistant reads (`mask_secrets()`), and PeTe cannot reach the secret store by any path
  (`touches_secret_store()`). The record's own files (the logbook, the phase docs,
  `notes.md`, an evidence file's command line) are written through the same mask, so a
  password typed into a command, a note or a reason is `[secret]` there
  (`test_the_record_keeps_no_typed_password`). Browser tokens reach a command only as
  `{{jwt}}`, for that run. `report --mask` hides secrets for sharing. `report --pdf` prints
  with a headless Firefox that sends every connection to a closed local port, so making a
  report tells no one it exists (`test_report_pdf_prints_numbered_pages_through_firefox`).
  Where the workers' data goes is fixed when you approve a round: an address that changed since,
  or a model that is gone, starts nothing (`test_a_round_runs_only_where_it_was_approved`). An
  address is https, or http inside your own network, and never a target in the project. Set to
  another address without a key, Claude Code sends your claude.ai login there: pentrail always
  gives it a key of that model or a placeholder, and switches off its other traffic
  (`test_a_worker_on_an_endpoint_gets_only_its_own`). An `env` in a Claude Code settings file wins
  from the environment, so your own is left out (`--setting-sources project`) and one that cannot
  be, the project's or the machine's, is refused when it names an address or a key
  (`test_no_settings_file_or_proxy_moves_the_traffic`). An agent cannot change a setting or
  reach the config folder by name (`test_an_agent_cannot_move_an_address`); a script it runs
  still can, until agents' commands run in a cell of their own.
  A model key (`KIMI_API_KEY` for `pentrail model kimi`, an endpoint's, or your own `ANTHROPIC_API_KEY`,
  `ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN`) is never stored: pentrail puts Kimi's key
  only into the Claude Code it starts on Kimi (a worker, or `pete start`, which an agent cannot
  run; in its environment, not on its command line), a Claude one never gets it, and a Kimi one
  gets none of your Claude setup. The tools `shot` and the browser run get no model key; every
  key's value is replaced wherever it appears in what pentrail records, also inside an
  environment dump, and is kept in memory only; and the guardrail denies an agent the usual ways
  of reading the environment (`env` and `printenv` behind any wrapper, `set`, `export`,
  `/proc/*/environ`, `os.environ`, `ps e`, a key's name)
  (`test_no_tool_or_agent_gets_the_key`, `test_a_worker_runs_on_its_model_and_never_holds_the_key`).
  The hand-off a worker can be sent (`fleet steer <id> --from-record`) holds only fields
  pentrail fills in or knows by name: addresses, ports, a known service name or lead type,
  ids and counts. Credentials are a count there, never a user name or a secret
  (`test_a_worker_gets_what_the_others_found`). A desktop alert can show on a locked screen and
  stay in the desktop's history: it never holds an address, a command, a lead's title, an error
  text or the project's name (`test_a_round_alerts_once_for_each_event`).
- **Left to you:** credentials sit in plain text in `state.json` and `loot/`: use disk
  encryption. A password a tool prints stays in that evidence file and recording; PeTe
  reads them only through `show` and `trace --grep`, which mask the ones pentrail knows,
  and cannot open the `evidence/` folders itself (`test_pete_reads_no_evidence_directly`),
  nor an unmasked report bundle, which holds the same files (`test_pete_opens_no_unmasked_bundle`),
  nor the output a running shot streams into `.pentrail-running/` (`test_pete_reads_no_running_output`).
  A bundle you send holds the raw evidence unless you make it with `--mask`.
  A PoC (`pentrail poc`) is meant to leave the house, so it holds less and hides more: the lines a
  finding quotes and never the ones around them, stored credentials by name in any
  spelling (`%21`, `&#33;`, base64), and the places a secret usually stands (`password = ...`, tokens, cookies,
  keys, password hashes, a tool's password option) hidden, your files and folders not named (`poc_clean()`,
  `test_a_secret_in_another_spelling_is_the_same_secret`, `test_the_usual_places_of_a_password_are_hidden`,
  `test_a_secret_leaves_by_no_other_door`, `test_what_was_not_quoted_is_not_in_it`). That is a list, not
  proof: a password it was never told about, in a place it does not know, stays readable. Read it before
  you send it. What a target wrote is text in it: the page runs no script and loads nothing, and the
  Markdown holds no picture and only your own web links (`test_what_a_target_wrote_is_text`,
  `test_no_words_of_a_finding_load_or_link_anything`). Making one is yours (exit 3 for an agent). It says
  "no longer seen" only when the target answered (`test_no_answer_is_told_from_a_fix`).
  A password pentrail does not know stays readable there. A `repo scan` report can quote a
  TODO line whose secret it does not recognise; glance over a report before you share it.
  What PeTe reads goes to the model provider: keep data your contract forbids sharing away
  from it ([ai/TERMS.md](ai/TERMS.md)). With `pentrail model kimi` that provider is Kimi, and with
  an address of your own (`pentrail model add`) whoever answers there. In
  your own interactive PeTe session a command you approve can still read the environment, and
  a capture is your own shell, so tools you run there see your key as in any shell of yours.
  When `pete start` opens Claude Code on Kimi and it asks whether to use the key it found,
  answer Yes: with No it falls back to your Claude login and sends that to Kimi (pentrail says so).

### T5. PeTe getting around its guardrails

Editing its settings, the scope or the logbook; installing or removing itself; scope
overrides; raw commands from a script; opening its own gates; answering its own questions.

- **Stopped by:** those commands are denied in Claude Code's settings and again in the
  hook, also inside a `shot`. Inside a shot each command of an `sh -c` script is judged on
  its own (`shell_script()`), and an agent's shot that hides what it runs (`$(...)`, `| sh`,
  `eval`, a command in a variable, `xargs`, `find -exec`) is refused (`hidden_command()`).
  The attack rules are `deny` until you change them. Only you
  open a gate (`pentrail gate`), for `exploitation`, `credentialed_enum`, `vuln_scripts`,
  `browser_login` or `root_commands`; brute force, spraying, DoS, mitm and cracking stay
  `deny`. With a gate open every command still goes through `shot`, and the kill switch
  still works. Who runs a command is pentrail's to record: a command that sets or clears
  `PENTRAIL_ACTOR`, or runs under `env -i`, `-u` or `-S`, is denied, and a shot behind an
  environment prefix (`FOO=1 pentrail shot ...`) is checked like any other; an empty actor
  would have run the shot as you, past the PeTe rules. An actor's `ask` step is parked as a decision (`pentrail approvals`) that
  only you answer (`pentrail approve <n>`, or Claude Code's own prompt): a yes covers that
  one command, once, for that actor, and no answer in 30 minutes is no. A yes in Claude Code's
  prompt counts only for the command that runs right after it: a no, or no answer, leaves
  nothing a script could use (`test_only_your_yes_counts_as_yours`). What you approve reads as
  what runs: a line that waits for your yes, and its reason, are kept with every character you
  cannot see written out (`<ESC>`, `<LF>`, `<U+202E>`; also what has no width, or is a space but
  not the space), `approvals` and the studio say so under it, and the yes is for the line with it
  in it (`test_what_you_approve_reads_as_what_runs`). The hook refuses an agent's command line
  that holds one, since Claude Code's own prompt would show it as it is; an escape the shell
  expands stays readable (`test_an_agents_line_with_a_character_you_cannot_see_is_refused`).
  Letters that only look alike (a Cyrillic а in a name) are not told apart. A fleet worker's
  question parks the worker until you answer; `approve --round <n>` lists every question of a
  round and takes one yes for all, which still covers each command once
  (`test_a_question_parks_and_the_answer_resumes`). A final report
  version is yours as well: `report --final` exits 3 for an actor and the hook denies it,
  and so does confirming a finding (`finding --confirm`): a Status PeTe types into a
  finding file never raises its proof level (`test_only_the_tester_confirms_a_finding`).
- **Another client's project:** an actor works on the project it stands in; `PENTRAIL_PROJECT` for
  another one, `use` and `resume` are refused (exit 3), and `ingest` and `http --data-file` take
  only files of this project. The hook denies a line that sets `PENTRAIL_*`, `HOME` or `PATH` for
  pentrail, a `--by` without a name is refused, and an agent's shot never runs pentrail itself. A
  yes holds for the files a line names as they were: change the script and it asks again. A fleet worker has no Agent tool, so no agents nobody approved.
- **Left to you:** the hook sees `sh script.sh`, not what is inside; the cell holds what it does,
  but read a script before you approve it. Outside a shot the same goes for a line that runs
  pentrail from inside something else (`sh -c '...'`, `python3 -c ...`): the hook does not take it
  apart, and with `env -i` in it pentrail would not know an agent ran it. Such a line is not on the
  allow list, so Claude Code asks you first, and a fleet worker, with nobody to ask, is refused. That
  holds while Claude Code asks: do not run PeTe or a fleet with its prompts off
  (`--dangerously-skip-permissions`, or a `Bash` rule of your own that allows everything). Close a gate when the step is done (`pentrail gate <rule> off`), and decide
  per engagement whether exploitation belongs in PeTe's hands at all.

How a line is typed changes none of this: the guard's pattern reads past a `--` and options
(`scope -- add`, `config -- scope_guard off`), and a command that is yours is refused again by
pentrail itself when it runs as an actor (`_testers_gate`, exit 3, in the logbook), so a
script or runbook an agent starts does not reach it either
(`test_no_spelling_gets_past_the_testers_commands`).

### T6. Your machine

sudo misuse, a poisoned compile cache, a malicious file in a project folder, a hostile `.ovpn`.

- **Stopped by:** sudo only for openvpn, `/etc/hosts` and installing the launcher.
  `hostfile` validates what it writes and removes only its own lines. The compile cache is
  ignored when someone else could write it, and Python runs isolated (`-I -S`), so a
  `json.py` in a project is never imported. Firefox gets a fresh profile and its control
  port listens on 127.0.0.1 only while a session runs.
- **Left to you:** an `.ovpn` can run scripts as root (`up`, `down`): use only configs from
  your lab provider or client. While a browser session runs, another program of yours can
  reach its port on 127.0.0.1.

### T7. The code you run

`pentrail update` pulls `main` and reinstalls the launcher with sudo; whoever can push to
`main` changes what you run.

- **Stopped by:** fast-forward-only pulls of the branch you chose; signed commits. What builds
  and tests pentrail is pinned: the studio's packages by its lock file, pnpm by version and
  checksum, the GitHub Actions by commit, so a tag that is moved to other code changes nothing.
- **Left to you:** two-factor authentication on every account that can push, and a look at
  `git log` before `pentrail update`.

### T8. The studio's local port

`pentrail studio` listens on a port of 127.0.0.1 while it runs, and it can act: answer a
decision, set a gate, add a rule, change the scope, hit the kill switch. Another program of
yours, a web page in your browser (a forged form, or DNS rebinding) or an agent could try to
read your projects through it, or to act, above all to approve its own request.

- **Stopped by:** it listens on 127.0.0.1 only and answers only a `Host` of `127.0.0.1` or
  `localhost` with its own port, so a page from another site gets 403. The link it prints
  holds a random key that works once: your browser trades it for a key of its own, an
  HttpOnly, SameSite=Strict cookie, and a second use is refused and reported in your
  terminal; so a copy of the link (in the browser's command line, in a recording) is worth
  nothing. Neither key is written to disk, put on a command line or in the environment. No
  CORS header is sent and its pages may not be framed (`frame-ancestors 'none'`). Each screen
  runs one fixed `pentrail ... --json` (no shell; the project and the command id are checked
  first), with your masking, without an actor.
- **Acting:** only `POST /api/p/<project>/act`, and only with the cookie, the studio's own
  `Origin` (a form on another page gets 403 even when the browser sends the cookie), JSON and
  at most 16 KB. The action names one entry of a fixed list (`STUDIO_ACTIONS`); its fields are
  checked (numbers, choices, a scope target through `parse_asset`, one line of text) and built
  into the argv of a command you could type, run without an actor and recorded as "you
  (studio)". Nothing on the list widens what an agent may do on its own, and nothing starts
  brute force, spraying, DoS or mitm. The fleet's actions are yours as in the terminal:
  propose, approve and run a round (`fleet run --detach`, so the round runs on in a session
  of its own if you close the window; `pentrail panic` and `fleet stop` still stop it), steer
  a worker (plain text, no control characters), stop one or a round with a why, and answer a
  round's questions: the dialog lists each waiting command and the action sends exactly those
  numbers (`approve --round <n> --only`), so a question that came after it is not answered.
  A worker's timeline is read by its id only (`a<digits>`), a round's trace by its number
  only (also from the trace page, `/trace/`, which is the same window and reads through the
  same routes), and a worker's hand-off by its id: the window shows the hand-off, and it reaches the
  worker only as an ordinary steer you send. Every other method gets 405. A command runs in a
  session of its own and sudo never asks (`sudo -n`), so nothing waits at a password prompt
  in your terminal; the kill switch sets the halt before it tries the VPN.
- **The fence:** an agent cannot start it (`_GUARD_CMDS`, the settings deny list, exit 3). The
  guardrail and `shot` refuse an agent's command that names 127.0.0.1 or localhost with a
  running studio's port (each studio leaves its port, never its key, in
  `~/.cache/pentrail/studio-<pid>.json`), a WebFetch of it, and any read of a browser profile
  (`~/.mozilla`, `~/snap/firefox`, `~/.config/chromium`, ...; also in the settings deny list
  for Claude Code's Read tool), where the cookie lives.
- **Left to you:** the fence reads command lines, so a program that builds the address or a
  profile path at run time gets past it; the cookie still keeps it out unless it can read
  your browser's memory or profile. Stop the studio (Ctrl+C) when you are done.

## Stopping and containing

- **Kill switch:** `pentrail panic` saves the halt first, so the guard, the browser and the
  guardrail refuse everything, then stops the commands in flight and the VPN. Only you
  clear it (`pentrail panic --clear`). A command that was just starting looks again before it runs
  (`test_a_panic_while_a_shot_starts_stops_it_too`). A tool that forks away can outlive it: check first.
- **Secrets kept out, not walled in:** PeTe is never handed credentials (T4).
- **The cell:** a command an actor runs through `shot` gets a file system and a network of its
  own (`run_in_cell()`: pasta, nft and bwrap, no root). It sees the system, your tools, and of
  this project the scope, the notes and what you put there; `state.json`, `loot/`, `.browser/`,
  the evidence, the report and `.claude/` are not there, nor are your home, your keys and other
  projects. It never writes in the project: it gets a copy of `1-enum/scans/` (and other folders
  inside a phase), and pentrail takes over the plain files it made. No link, no hidden file, no
  `CLAUDE.md` or `AGENTS.md`, which you, pentrail or an assistant would follow, nothing executable,
  nothing through a link of yours, at most 1 GB (`cell_collect()`). Only in `1-enum/scans/` can it
  write over a file that was there, and the logbook names it.
- **Its network** reaches the scope's addresses, what the line itself names, and the ports of
  127.0.0.1 the line names. Everything else is refused at once, by nft and by a resolver that asks
  nobody about names out of scope, and stands in the record (`dropped`). What a tool printed (a
  domain, a name with an address) opens nothing, and no name opens a private address.
- **How it ends:** when the shot ends or is killed, everything in the cell ends. No cell, no run
  (exit 3); `config agent_cell off` is yours only. `retest` and `runbook` run what an agent ran in
  the cell again (`shot --cell`), also when you start them.
- **Not in the cell:** your own commands; a `sudo` line you approve, since as root nothing here
  holds it (the question says so); `pentrail` itself and its browser, which have their own holds;
  Claude Code's own tools, which its permissions and the hook hold. What an agent sends to a
  target in scope is not looked at. A flaw in the kernel, bwrap or pasta is a way out: for that,
  run the engagement in a VM of its own.

## Out of scope

A compromised local account or machine, Claude Code itself, and the security of the tools
pentrail runs (nmap, ffuf, ...).

## Reporting

Found a way around one of these? Open a private security advisory on the GitHub repository
rather than a public issue.
